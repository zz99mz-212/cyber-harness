#include "cyber/obj_cache.hpp"

#include "cyber/child_env.hpp"
#include "cyber/core.hpp"
#include "cyber/worktree_sandbox.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <spawn.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace cyber::control {
namespace {

namespace fs = std::filesystem;

const char* kind_name(ObjectKind kind) noexcept {
    switch (kind) {
        case ObjectKind::PrecompiledHeader: return "pch";
        case ObjectKind::OracleBaseObject: return "oracle_base";
    }
    return "unknown";
}

std::string lowercase(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool is_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* Strictly increasing wall-clock nanoseconds within the process, so two
 * operations in the same nanosecond still get a deterministic LRU order. */
std::uint64_t now_ns() {
    static std::atomic<std::uint64_t> last{0};
    const std::uint64_t raw = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    std::uint64_t prev = last.load(std::memory_order_relaxed);
    for (;;) {
        const std::uint64_t next = raw > prev ? raw : prev + 1;
        if (last.compare_exchange_weak(prev, next, std::memory_order_relaxed)) {
            return next;
        }
    }
}

/* Exclusive inter-process lock guarding every cache mutation. */
class FileLock {
public:
    explicit FileLock(const fs::path& path) {
        fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        if (fd_ >= 0) {
            while (::flock(fd_, LOCK_EX) != 0 && errno == EINTR) {
            }
        }
    }
    ~FileLock() {
        if (fd_ >= 0) {
            (void)::flock(fd_, LOCK_UN);
            (void)::close(fd_);
        }
    }
    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;
    bool ok() const noexcept { return fd_ >= 0; }

private:
    int fd_ = -1;
};

bool write_all(int fd, const char* data, std::size_t n) {
    std::size_t off = 0;
    while (off < n) {
        const ssize_t w = ::write(fd, data + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<std::size_t>(w);
    }
    return true;
}

/* tmp + fsync + rename. Returns an empty string on success, or
 * "EIO:<step>:<errno>" on failure. */
std::string atomic_write(const fs::path& path, std::string_view data) {
    static std::atomic<std::uint64_t> counter{0};
    const fs::path tmp = path.string() + ".tmp." + std::to_string(::getpid()) + "." +
                         std::to_string(counter.fetch_add(1));
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return std::string("EIO:open:") + std::strerror(errno);
    }
    if (!write_all(fd, data.data(), data.size())) {
        const int err = errno;
        (void)::close(fd);
        (void)::unlink(tmp.c_str());
        return std::string("EIO:write:") + std::strerror(err);
    }
    if (::fsync(fd) != 0) {
        const int err = errno;
        (void)::close(fd);
        (void)::unlink(tmp.c_str());
        return std::string("EIO:fsync:") + std::strerror(err);
    }
    if (::close(fd) != 0) {
        const int err = errno;
        (void)::unlink(tmp.c_str());
        return std::string("EIO:close:") + std::strerror(err);
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        const int err = errno;
        (void)::unlink(tmp.c_str());
        return std::string("EIO:rename:") + std::strerror(err);
    }
    /* Best-effort durability of the directory entry. */
    const fs::path dir = path.parent_path();
    const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)::fsync(dfd);
        (void)::close(dfd);
    }
    return {};
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::ostringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

/* meta file: "<key> <kind> <bytes> <last_used_ns> <meta_len>\n<metadata>" */
std::string encode_meta(const CacheEntry& e) {
    std::ostringstream head;
    head << e.key << ' ' << static_cast<int>(e.kind) << ' ' << e.bytes << ' ' << e.last_used_ns
         << ' ' << e.metadata.size() << '\n';
    std::string out = head.str();
    out += e.metadata;
    return out;
}

bool decode_meta(std::string_view blob, CacheEntry* out) {
    const std::size_t nl = blob.find('\n');
    if (nl == std::string_view::npos) return false;
    std::istringstream head{std::string(blob.substr(0, nl))};
    int kind = 0;
    std::uint64_t meta_len = 0;
    if (!(head >> out->key >> kind >> out->bytes >> out->last_used_ns >> meta_len)) {
        return false;
    }
    if (kind < 0 || kind > 1) return false;
    out->kind = static_cast<ObjectKind>(kind);
    if (blob.size() < nl + 1 + meta_len) return false;
    out->metadata = std::string(blob.substr(nl + 1, meta_len));
    return true;
}

/* ---- process spawn (never a shell) ---------------------------------- */

struct ProcResult {
    bool spawned = false;
    int exit_code = -1;
    std::string out;
};

ProcResult run_process(const fs::path& cwd, const std::vector<std::string>& args) {
    ProcResult result;
    if (args.empty()) return result;

    std::vector<std::string> full;
    full.reserve(args.size() + 3);
    bool use_cwd = !cwd.empty();
    if (use_cwd) {
        if (args.front() == "git") {
            full = {"git", "-C", cwd.string()};
            full.insert(full.end(), args.begin() + 1, args.end());
        } else {
            full = args;
        }
    } else {
        full = args;
    }

    std::vector<char*> argv;
    argv.reserve(full.size() + 1);
    for (std::string& s : full) argv.push_back(s.data());
    argv.push_back(nullptr);

    int pipefd[2] = {-1, -1};
    if (::pipe(pipefd) != 0) return result;

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        return result;
    }
    (void)posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    (void)posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
    (void)posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    (void)posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    if (use_cwd && args.front() != "git") {
        (void)posix_spawn_file_actions_addchdir_np(&actions, cwd.c_str());
    }

    pid_t pid = -1;
    /* Zero-trust child environment: the compiler/git child never inherits a
     * SKIP_* escape hatch. */
    const cyber::childenv::ChildEnv child_env(environ);
    const int spawn_rc = posix_spawnp(&pid, full.front().c_str(), &actions, nullptr, argv.data(),
                                     child_env.data());
    posix_spawn_file_actions_destroy(&actions);
    ::close(pipefd[1]);
    if (spawn_rc != 0) {
        ::close(pipefd[0]);
        return result;
    }
    result.spawned = true;

    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
        if (n > 0) {
            result.out.append(buf, static_cast<std::size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    ::close(pipefd[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.exit_code = 128 + WTERMSIG(status);
    }
    return result;
}

bool parse_first_bad(const std::string& text, std::string* sha) {
    const std::string needle = "is the first bad commit";
    const std::size_t pos = text.find(needle);
    if (pos == std::string::npos) return false;
    std::size_t end = pos;
    while (end > 0 && (text[end - 1] == ' ' || text[end - 1] == '\t' || text[end - 1] == '\n')) {
        --end;
    }
    std::size_t start = end;
    while (start > 0 && text[start - 1] != ' ' && text[start - 1] != '\t' &&
           text[start - 1] != '\n') {
        --start;
    }
    *sha = text.substr(start, end - start);
    return !sha->empty();
}

std::string trim_eol(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

} // namespace

/* ============================================================================
 * ObjectKind / key
 * ========================================================================== */

const char* to_string(ObjectKind kind) noexcept { return kind_name(kind); }

std::string object_cache_key(const CacheKey& key) {
    std::string blob;
    blob.reserve(key.compiler_identity.size() + key.flags.size() + key.preprocessed_tu.size() + 2);
    blob.append(key.compiler_identity);
    blob.push_back('\0');
    blob.append(key.flags);
    blob.push_back('\0');
    blob.append(key.preprocessed_tu);
    return cyber::core::sha256_hex(std::string_view(blob));
}

/* ============================================================================
 * ObjCache
 * ========================================================================== */

ObjCache::ObjCache(ObjCacheConfig config) : config_(std::move(config)) {
    if (config_.root.empty()) {
        config_.root = "/tmp/opencode/objcache";
    }
    std::error_code ec;
    fs::create_directories(config_.root, ec);
}

bool ObjCache::valid_key(std::string_view key) noexcept {
    if (key.size() != 64) return false;
    for (const char c : key) {
        if (!is_hex(c)) return false;
    }
    return true;
}

fs::path ObjCache::kind_dir(ObjectKind kind) const { return config_.root / kind_name(kind); }

fs::path ObjCache::payload_path(ObjectKind kind, const std::string& key) const {
    return kind_dir(kind) / key.substr(0, 2) / (key + ".bin");
}

fs::path ObjCache::meta_path(ObjectKind kind, const std::string& key) const {
    return kind_dir(kind) / key.substr(0, 2) / (key + ".meta");
}

namespace {

std::optional<CacheEntry> read_entry_at(const fs::path& meta, const fs::path& payload) {
    const std::string blob = read_file(meta);
    if (blob.empty()) return std::nullopt;
    CacheEntry entry;
    if (!decode_meta(blob, &entry)) return std::nullopt;
    std::error_code ec;
    if (!fs::exists(payload, ec)) return std::nullopt;
    const auto size = fs::file_size(payload, ec);
    if (ec || size != entry.bytes) return std::nullopt;
    entry.path = payload;
    return entry;
}

std::vector<CacheEntry> scan_entries_locked(const ObjCacheConfig& config) {
    std::vector<CacheEntry> out;
    for (const ObjectKind kind : {ObjectKind::PrecompiledHeader, ObjectKind::OracleBaseObject}) {
        const fs::path dir = config.root / kind_name(kind);
        std::error_code ec;
        if (!fs::is_directory(dir, ec)) continue;
        for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
            if (!it->is_directory()) continue;
            for (fs::directory_iterator sub(it->path(), ec), send; !ec && sub != send;
                 sub.increment(ec)) {
                if (!sub->is_regular_file()) continue;
                const fs::path meta = sub->path();
                if (meta.extension() != ".meta") continue;
                fs::path payload = meta;
                payload.replace_extension(".bin");
                if (auto entry = read_entry_at(meta, payload)) {
                    out.push_back(std::move(*entry));
                }
            }
        }
    }
    std::sort(out.begin(), out.end(), [](const CacheEntry& a, const CacheEntry& b) {
        if (a.last_used_ns != b.last_used_ns) return a.last_used_ns < b.last_used_ns;
        if (a.kind != b.kind) return static_cast<int>(a.kind) < static_cast<int>(b.kind);
        return a.key < b.key;
    });
    return out;
}

std::uint64_t total_bytes_locked(const ObjCacheConfig& config) {
    std::uint64_t total = 0;
    for (const CacheEntry& e : scan_entries_locked(config)) total += e.bytes;
    return total;
}

} // namespace

std::optional<CacheEntry> ObjCache::lookup(ObjectKind kind, std::string_view key) {
    const std::string k = lowercase(std::string(key));
    if (!valid_key(k)) {
        ++stats_.misses;
        return std::nullopt;
    }
    FileLock lock(config_.root / "lock");
    const fs::path meta = meta_path(kind, k);
    const fs::path payload = payload_path(kind, k);
    auto entry = read_entry_at(meta, payload);
    if (!entry) {
        ++stats_.misses;
        return std::nullopt;
    }
    entry->last_used_ns = now_ns();
    const std::string encoded = encode_meta(*entry);
    (void)atomic_write(meta, encoded); // a failed touch keeps the entry usable
    ++stats_.hits;
    return entry;
}

std::optional<std::string> ObjCache::lookup_bytes(ObjectKind kind, std::string_view key) {
    const auto entry = lookup(kind, key);
    if (!entry) return std::nullopt;
    std::string data = read_file(entry->path);
    if (data.size() != entry->bytes) return std::nullopt;
    return data;
}

std::expected<CacheEntry, std::string> ObjCache::store(ObjectKind kind, std::string_view key,
                                                      std::string_view payload,
                                                      std::string_view metadata) {
    const std::string k = lowercase(std::string(key));
    if (!valid_key(k)) {
        return std::unexpected("EREJECT:invalid-key");
    }
    std::error_code ec;
    const fs::path incoming = config_.root / "incoming";
    fs::create_directories(incoming, ec);
    if (ec) {
        return std::unexpected("EIO:mkdir-incoming:" + ec.message());
    }
    const fs::path tmp =
        incoming / (k + "." + std::to_string(::getpid()) + "." + std::to_string(now_ns()));
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            return std::unexpected("EIO:open-incoming");
        }
        out.write(payload.data(), static_cast<std::streamsize>(payload.size()));
        if (!out) {
            fs::remove(tmp, ec);
            return std::unexpected("EIO:write-incoming");
        }
    }
    auto result = store_file(kind, k, tmp, metadata);
    fs::remove(tmp, ec);
    return result;
}

std::expected<CacheEntry, std::string> ObjCache::store_file(
    ObjectKind kind, std::string_view key, const fs::path& payload, std::string_view metadata) {
    const std::string k = lowercase(std::string(key));
    if (!valid_key(k)) {
        return std::unexpected("EREJECT:invalid-key");
    }
    std::error_code ec;
    fs::create_directories(payload_path(kind, k).parent_path(), ec);
    if (ec) {
        return std::unexpected("EIO:mkdir:" + ec.message());
    }

    const fs::path final_payload = payload_path(kind, k);
    const fs::path meta = meta_path(kind, k);

    FileLock lock(config_.root / "lock");

    const auto size = fs::file_size(payload, ec);
    if (ec) {
        return std::unexpected("EIO:file-size:" + ec.message());
    }

    /* Stream the payload through a temp file with an fsync before rename. */
    const fs::path tmp = final_payload.string() + ".tmp." + std::to_string(::getpid()) + "." +
                         std::to_string(now_ns());
    {
        std::ifstream in(payload, std::ios::binary);
        if (!in) return std::unexpected("EIO:open-payload");
        const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0) return std::unexpected(std::string("EIO:open:") + std::strerror(errno));
        char buf[1 << 16];
        bool ok = true;
        while (in) {
            in.read(buf, sizeof(buf));
            const std::streamsize n = in.gcount();
            if (n > 0 && !write_all(fd, buf, static_cast<std::size_t>(n))) {
                ok = false;
                break;
            }
        }
        if (ok && ::fsync(fd) != 0) ok = false;
        (void)::close(fd);
        if (!ok || ::rename(tmp.c_str(), final_payload.c_str()) != 0) {
            (void)::unlink(tmp.c_str());
            return std::unexpected(std::string("EIO:write-payload:") + std::strerror(errno));
        }
    }

    CacheEntry entry;
    entry.kind = kind;
    entry.key = k;
    entry.path = final_payload;
    entry.bytes = static_cast<std::uint64_t>(size);
    entry.last_used_ns = now_ns();
    entry.metadata = std::string(metadata);
    const std::string encoded = encode_meta(entry);
    const std::string meta_err = atomic_write(meta, encoded);
    if (!meta_err.empty()) {
        (void)::unlink(final_payload.c_str());
        return std::unexpected("EIO:write-meta:" + meta_err);
    }
    ++stats_.stores;

    if (total_bytes_locked(config_) > config_.byte_budget) {
        (void)evict_locked();
    }
    if (!fs::exists(final_payload, ec)) {
        return std::unexpected("EREJECT:payload-exceeds-budget");
    }
    return entry;
}

std::uint64_t ObjCache::evict_to_budget() {
    FileLock lock(config_.root / "lock");
    return evict_locked();
}

std::uint64_t ObjCache::evict_locked() {
    std::vector<CacheEntry> all = scan_entries_locked(config_);
    std::uint64_t total = 0;
    for (const CacheEntry& e : all) total += e.bytes;
    std::uint64_t reclaimed = 0;
    for (const CacheEntry& e : all) {
        if (total <= config_.byte_budget) break;
        std::error_code ec;
        fs::remove(e.path, ec);
        fs::path meta = e.path;
        meta.replace_extension(".meta");
        fs::remove(meta, ec);
        total -= e.bytes;
        reclaimed += e.bytes;
        ++stats_.evictions;
    }
    return reclaimed;
}

std::uint64_t ObjCache::total_bytes() const {
    FileLock lock(config_.root / "lock");
    return total_bytes_locked(config_);
}

void ObjCache::clear() {
    FileLock lock(config_.root / "lock");
    for (const ObjectKind kind : {ObjectKind::PrecompiledHeader, ObjectKind::OracleBaseObject}) {
        std::error_code ec;
        fs::remove_all(kind_dir(kind), ec);
    }
}

ObjCacheStats ObjCache::stats() const {
    FileLock lock(config_.root / "lock");
    ObjCacheStats s = stats_;
    s.bytes = total_bytes_locked(config_);
    s.budget = config_.byte_budget;
    return s;
}

void ObjCache::reset_stats() { stats_ = {}; }

std::vector<CacheEntry> ObjCache::entries() const {
    FileLock lock(config_.root / "lock");
    return scan_entries_locked(config_);
}

/* ============================================================================
 * W5 - watchdog
 * ========================================================================== */

AutonomousSelfHealWatchdog::AutonomousSelfHealWatchdog(std::uint32_t threshold,
                                                       std::uint64_t window_ns)
    : threshold_(threshold == 0 ? 1 : threshold), window_ns_(window_ns) {}

std::string AutonomousSelfHealWatchdog::error_code(std::string_view error) {
    return "SELF-HEAL-ERR-" + cyber::core::sha256_hex(error).substr(0, 10);
}

std::optional<SelfHealEvent> AutonomousSelfHealWatchdog::observe_failure(std::string_view error,
                                                                        std::uint64_t now_ns) {
    const std::string key(error);
    Bucket& bucket = buckets_[key];
    if (bucket.count == 0 || now_ns < bucket.last_ns ||
        now_ns - bucket.first_ns > window_ns_) {
        bucket = {};
        bucket.first_ns = now_ns;
    }
    bucket.last_ns = now_ns;
    ++bucket.count;
    if (bucket.count < threshold_ || bucket.fired) {
        return std::nullopt;
    }
    bucket.fired = true;
    SelfHealEvent event;
    event.code = error_code(key);
    event.error = key;
    event.count = bucket.count;
    event.first_ns = bucket.first_ns;
    event.last_ns = bucket.last_ns;
    return event;
}

void AutonomousSelfHealWatchdog::observe_success() { buckets_.clear(); }

std::vector<SelfHealEvent> AutonomousSelfHealWatchdog::active(std::uint64_t now_ns) const {
    std::vector<SelfHealEvent> out;
    for (const auto& [error, bucket] : buckets_) {
        if (bucket.count == 0) continue;
        if (now_ns < bucket.last_ns || now_ns - bucket.first_ns > window_ns_) continue;
        SelfHealEvent event;
        event.code = error_code(error);
        event.error = error;
        event.count = bucket.count;
        event.first_ns = bucket.first_ns;
        event.last_ns = bucket.last_ns;
        out.push_back(std::move(event));
    }
    std::sort(out.begin(), out.end(),
              [](const SelfHealEvent& a, const SelfHealEvent& b) { return a.error < b.error; });
    return out;
}

/* ============================================================================
 * W5 - git bisect driver
 * ========================================================================== */

GitBisectDriver::GitBisectDriver(fs::path repo_root, fs::path worktree_base)
    : repo_root_(std::move(repo_root)), worktree_base_(std::move(worktree_base)) {}

BisectOutcome GitBisectDriver::bisect(std::string_view good_commit, std::string_view bad_commit,
                                      const Predicate& predicate, std::uint32_t max_steps) {
    BisectOutcome out;
    cyber::sandbox::WorktreeSandboxManager manager(repo_root_, worktree_base_);
    auto lease = manager.checkout("w5-bisect");
    if (!lease) {
        out.nodata_reason = "NODATA:worktree-checkout:" + lease.error();
        return out;
    }
    const fs::path wt = lease->wt_path;

    auto git = [&wt](std::initializer_list<std::string> args) {
        std::vector<std::string> full{"git"};
        full.insert(full.end(), args.begin(), args.end());
        return run_process(wt, full);
    };
    auto parse_commit = [&git]() {
        const ProcResult r = git({"rev-parse", "HEAD"});
        return trim_eol(r.out);
    };

    /* Start from a clean session; a stale one from a crashed lane would
     * otherwise poison the search. */
    (void)git({"bisect", "reset"});
    ProcResult r = git({"bisect", "start"});
    if (!r.spawned || r.exit_code != 0) {
        out.nodata_reason = "NODATA:bisect-start-failed";
    }
    if (out.nodata_reason.empty()) {
        r = git({"bisect", "bad", std::string(bad_commit)});
        if (!r.spawned || r.exit_code != 0) out.nodata_reason = "NODATA:bisect-bad-rejected";
    }
    if (out.nodata_reason.empty()) {
        r = git({"bisect", "good", std::string(good_commit)});
        if (!r.spawned || r.exit_code != 0) out.nodata_reason = "NODATA:bisect-good-rejected";
    }

    while (out.nodata_reason.empty() && !out.found) {
        std::string sha;
        if (parse_first_bad(r.out, &sha)) {
            out.found = true;
            out.first_bad_commit = sha;
            break;
        }
        if (r.out.find("only 'skip'ped commits left") != std::string::npos) {
            out.nodata_reason = "NODATA:bisect-only-skipped-commits";
            break;
        }
        if (out.steps >= max_steps) {
            out.nodata_reason = "NODATA:bisect-step-budget-exhausted";
            break;
        }
        const std::string commit = parse_commit();
        if (commit.empty()) {
            out.nodata_reason = "NODATA:bisect-no-head";
            break;
        }
        out.examined.push_back(commit);
        const BisectVerdict verdict = predicate(wt, commit);
        ++out.steps;
        switch (verdict) {
            case BisectVerdict::Good: r = git({"bisect", "good"}); break;
            case BisectVerdict::Bad: r = git({"bisect", "bad"}); break;
            case BisectVerdict::Skip: r = git({"bisect", "skip"}); break;
        }
        if (!r.spawned) {
            out.nodata_reason = "NODATA:bisect-spawn-failed";
            break;
        }
        /* A `skip` may report a remaining range without a verdict; the loop
         * re-tests HEAD. Any git error is a typed failure, not a silently
         * accepted "good". */
        if (r.exit_code != 0 && r.out.find("first bad commit") == std::string::npos) {
            out.nodata_reason = "NODATA:bisect-git-error";
            break;
        }
    }

    (void)git({"bisect", "reset"});
    manager.dispose(*lease, false);
    if (!out.found && out.nodata_reason.empty()) {
        out.nodata_reason = "NODATA:bisect-no-verdict";
    }
    return out;
}

} // namespace cyber::control
