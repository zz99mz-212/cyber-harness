/*
 * U31 · Hermetic Toolchain & Hermetic Sandbox Snapshotter (Plan 31 Wave 9,
 * REQ-31-51, CW_31_09). See include/cyber/hermetic_env.hpp for the contract.
 */

#include "cyber/hermetic_env.hpp"

#include "cyber/child_env.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <mutex>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sstream>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>
extern char** environ;

namespace cyber::env {

namespace {

namespace fs = std::filesystem;

std::string trim(std::string_view text) {
    size_t first = 0;
    while (first < text.size() && (text[first] == ' ' || text[first] == '\t' ||
                                  text[first] == '\r' || text[first] == '\n')) {
        ++first;
    }
    size_t last = text.size();
    while (last > first && (text[last - 1] == ' ' || text[last - 1] == '\t' ||
                           text[last - 1] == '\r' || text[last - 1] == '\n')) {
        --last;
    }
    return std::string(text.substr(first, last - first));
}

std::string sanitize_line(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char c : text) {
        const unsigned char u = static_cast<unsigned char>(c);
        out.push_back((u < 0x20 || u == 0x7f) ? ' ' : c);
    }
    return trim(out);
}

std::string env_value(const char* name) {
    const char* value = std::getenv(name);
    return value == nullptr ? std::string() : std::string(value);
}

std::vector<std::string> split(std::string_view text, char sep) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= text.size()) {
        size_t pos = text.find(sep, start);
        if (pos == std::string_view::npos) {
            out.emplace_back(text.substr(start));
            break;
        }
        out.emplace_back(text.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

/* ---------------------------------------------------------------- hashing */

struct HashCacheEntry {
    uint64_t    device{0};
    uint64_t    inode{0};
    int64_t     mtime_ns{0};
    uint64_t    size{0};
    std::string sha256;
};

std::mutex& cache_mutex() {
    static std::mutex mu;
    return mu;
}

std::unordered_map<std::string, HashCacheEntry>& hash_cache() {
    static std::unordered_map<std::string, HashCacheEntry> cache;
    return cache;
}

std::string hash_file_uncached(const fs::path& path, const struct stat& st) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string bytes;
    const uint64_t size = static_cast<uint64_t>(st.st_size);
    if (size > 0) bytes.reserve(static_cast<size_t>(std::min<uint64_t>(size, 512ull * 1024 * 1024)));
    char buffer[64 * 1024];
    while (in) {
        in.read(buffer, sizeof(buffer));
        const std::streamsize got = in.gcount();
        if (got > 0) bytes.append(buffer, static_cast<size_t>(got));
    }
    if (!in.eof() && in.fail()) return {};
    return cyber::core::sha256_hex(bytes);
}

/* ---------------------------------------------------------- tool lookup */

struct ToolProbe {
    std::string path;
    std::string sha256;
};

ToolProbe probe_tool(const std::string& requested) {
    ToolProbe probe;
    probe.path = detail::resolve_executable(requested);
    if (!probe.path.empty()) probe.sha256 = file_sha256_cached(probe.path);
    return probe;
}

ToolProbe probe_first(const std::vector<std::string>& candidates) {
    ToolProbe last;
    for (const std::string& candidate : candidates) {
        last = probe_tool(candidate);
        if (!last.path.empty()) return last;
    }
    return last;
}

const std::array<const char*, 6>& known_lsps() {
    static const std::array<const char*, 6> names{
        "clangd", "csharp-ls", "rust-analyzer", "pyright", "ts-ls", "gopls"};
    return names;
}

std::map<std::string, std::string> lsp_overrides() {
    std::map<std::string, std::string> out;
    for (const std::string& item : split(env_value("CYBER_LSP_BINS"), ',')) {
        const std::string entry = trim(item);
        if (entry.empty()) continue;
        const size_t pos = entry.find('=');
        if (pos == std::string::npos) continue;
        out[trim(std::string_view(entry).substr(0, pos))] =
            trim(std::string_view(entry).substr(pos + 1));
    }
    return out;
}

/* --------------------------------------------------------------- pins */

std::string pin_value(const std::string& value,
                      const std::map<std::string, std::string>& nodata,
                      const std::string& nodata_key) {
    if (!value.empty()) return value;
    const auto it = nodata.find(nodata_key);
    if (it != nodata.end()) return it->second;
    return "NODATA:not-captured";
}

std::string canonical_pin_text(const std::map<std::string, std::string>& pins) {
    std::string text = "cyber-toolchain-v1\n";
    for (const auto& [key, value] : pins) {
        text += key;
        text += '=';
        text += value;
        text += '\n';
    }
    return text;
}

/* ------------------------------------------------------------ landlock */

namespace ll {

constexpr uint64_t kAccessFsWriteFile = 1ull << 1;
constexpr uint64_t kAccessFsRemoveDir = 1ull << 4;
constexpr uint64_t kAccessFsRemoveFile = 1ull << 5;
constexpr uint64_t kAccessFsMakeChar = 1ull << 6;
constexpr uint64_t kAccessFsMakeDir = 1ull << 7;
constexpr uint64_t kAccessFsMakeReg = 1ull << 8;
constexpr uint64_t kAccessFsMakeSock = 1ull << 9;
constexpr uint64_t kAccessFsMakeFifo = 1ull << 10;
constexpr uint64_t kAccessFsMakeBlock = 1ull << 11;
constexpr uint64_t kAccessFsMakeSym = 1ull << 12;
constexpr uint64_t kAccessFsRefer = 1ull << 13;
constexpr uint64_t kAccessFsTruncate = 1ull << 14;

constexpr int32_t kCreateRulesetVersion = 1;
constexpr int32_t kRulePathBeneath = 1;

struct RulesetAttr {
    uint64_t handled_access_fs;
};

struct PathBeneathAttr {
    uint64_t allowed_access;
    int32_t  parent_fd;
};

uint64_t write_access(uint32_t abi) {
    uint64_t access = kAccessFsWriteFile | kAccessFsRemoveDir | kAccessFsRemoveFile |
                      kAccessFsMakeChar | kAccessFsMakeDir | kAccessFsMakeReg |
                      kAccessFsMakeSock | kAccessFsMakeFifo | kAccessFsMakeBlock |
                      kAccessFsMakeSym;
    if (abi >= 2) access |= kAccessFsRefer;
    if (abi >= 3) access |= kAccessFsTruncate;
    return access;
}

} // namespace ll

/* Syscall-only form, safe to call in a forked child: the ABI is resolved in
 * the parent and passed in, so no allocation, mutex or iostream runs after
 * fork. */
bool apply_landlock_write_jail_raw(const fs::path& root, uint32_t abi) {
#ifdef __NR_landlock_create_ruleset
    if (abi == 0) return false;
    const uint64_t access = ll::write_access(abi);
    ll::RulesetAttr attr{access};
    const long ruleset_fd = ::syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr),
                                      static_cast<long>(0));
    if (ruleset_fd < 0) return false;
    const int dir_fd = ::open(root.c_str(), O_PATH | O_CLOEXEC);
    if (dir_fd < 0) {
        ::close(static_cast<int>(ruleset_fd));
        return false;
    }
    ll::PathBeneathAttr beneath{access, dir_fd};
    bool ok = ::syscall(__NR_landlock_add_rule, ruleset_fd, ll::kRulePathBeneath, &beneath,
                        static_cast<long>(0)) == 0;
    ::close(dir_fd);
    /* Compilers discard output by opening /dev/null for writing. /dev is the
     * one carve-out outside the worktree: it is root-owned, holds no source
     * data, and a non-root child can only touch devices it already could.
     * Everything else remains confined to the scratch tree. */
    if (ok) {
        const int dev_fd = ::open("/dev", O_PATH | O_CLOEXEC);
        if (dev_fd >= 0) {
            ll::PathBeneathAttr dev_beneath{access, dev_fd};
            (void)::syscall(__NR_landlock_add_rule, ruleset_fd, ll::kRulePathBeneath,
                            &dev_beneath, static_cast<long>(0));
            ::close(dev_fd);
        }
    }
    if (ok) {
        ok = ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
    }
    if (ok) {
        ok = ::syscall(__NR_landlock_restrict_self, ruleset_fd, static_cast<long>(0)) == 0;
    }
    ::close(static_cast<int>(ruleset_fd));
    return ok;
#else
    (void)root;
    (void)abi;
    return false;
#endif
}

int64_t mtime_ns(const struct stat& st) {
    return static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000ll +
           static_cast<int64_t>(st.st_mtim.tv_nsec);
}

} // namespace

/* ============================================================== hashing */

std::string file_sha256_cached(const fs::path& path) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return {};
    if (!S_ISREG(st.st_mode)) return {};

    HashCacheEntry entry;
    entry.device = static_cast<uint64_t>(st.st_dev);
    entry.inode = static_cast<uint64_t>(st.st_ino);
    entry.mtime_ns = mtime_ns(st);
    entry.size = static_cast<uint64_t>(st.st_size);

    const std::string key = path.lexically_normal().string();
    {
        const std::lock_guard<std::mutex> lock(cache_mutex());
        auto& cache = hash_cache();
        const auto it = cache.find(key);
        if (it != cache.end() && it->second.device == entry.device &&
            it->second.inode == entry.inode && it->second.mtime_ns == entry.mtime_ns &&
            it->second.size == entry.size) {
            return it->second.sha256;
        }
    }

    entry.sha256 = hash_file_uncached(path, st);
    if (entry.sha256.empty()) return {};

    const std::lock_guard<std::mutex> lock(cache_mutex());
    auto& cache = hash_cache();
    if (cache.size() >= 4096) cache.clear();
    cache[key] = entry;
    return entry.sha256;
}

/* ============================================================ landlock */

uint32_t landlock_abi_version() {
    static std::atomic<uint32_t> cached{0};
    static std::atomic<bool> queried{false};
    if (queried.load(std::memory_order_acquire)) return cached.load(std::memory_order_acquire);

    uint32_t abi = 0;
    std::ifstream sysfs("/sys/kernel/security/landlock/abi_version");
    if (sysfs) {
        uint32_t value = 0;
        if (sysfs >> value) abi = value;
    }
#ifdef __NR_landlock_create_ruleset
    if (abi == 0) {
        const long rc = ::syscall(__NR_landlock_create_ruleset, nullptr,
                                  static_cast<long>(0), ll::kCreateRulesetVersion);
        if (rc > 0) abi = static_cast<uint32_t>(rc);
    }
#endif
    cached.store(abi, std::memory_order_release);
    queried.store(true, std::memory_order_release);
    return abi;
}

/* ============================================================== pins */

std::map<std::string, std::string> toolchain_pins(const ToolchainManifest& manifest) {
    std::map<std::string, std::string> pins;
    pins["cxx_path"] = pin_value(manifest.cxx_path, manifest.nodata, "cxx");
    pins["cxx_version"] = pin_value(manifest.cxx_version, manifest.nodata, "cxx_version");
    pins["cxx_bin_sha256"] = pin_value(manifest.cxx_bin_sha256, manifest.nodata, "cxx");
    pins["ld_sha256"] = pin_value(manifest.ld_sha256, manifest.nodata, "ld");
    pins["z3_sha256"] = pin_value(manifest.z3_sha256, manifest.nodata, "z3");
    pins["git_sha256"] = pin_value(manifest.git_sha256, manifest.nodata, "git");
    pins["kernel_release"] =
        pin_value(manifest.kernel_release, manifest.nodata, "kernel_release");
    pins["landlock_abi"] = manifest.landlock_abi_version == 0
                               ? pin_value(std::string(), manifest.nodata, "landlock_abi")
                               : std::to_string(manifest.landlock_abi_version);
    for (const auto& [name, sha] : manifest.lsp_bin_sha256s) pins["lsp:" + name] = sha;
    for (const auto& [key, reason] : manifest.nodata) {
        if (key.rfind("lsp:", 0) == 0) pins[key] = reason;
    }
    if (!manifest.composite_env_sha256.empty()) {
        pins["composite_env_sha256"] = manifest.composite_env_sha256;
    }
    return pins;
}

std::string object_cache_key_for_pins(const std::map<std::string, std::string>& pins) {
    return cyber::core::sha256_hex("cyber-object-cache-v1\n" + canonical_pin_text(pins));
}

/* ============================================================= capture */

ToolchainManifest capture_toolchain_manifest() {
    ToolchainManifest manifest;

    std::string cxx_request = env_value("CXX");
    ToolProbe cxx;
    if (!cxx_request.empty()) {
        cxx = probe_tool(cxx_request);
    } else {
        cxx = probe_first({"g++", "clang++", "c++"});
    }
    manifest.cxx_path = cxx.path;
    manifest.cxx_bin_sha256 = cxx.sha256;
    if (cxx.path.empty()) manifest.nodata["cxx"] = "NODATA:tool-not-found";

    if (!cxx.path.empty()) {
        const detail::BoundedExecResult version =
            detail::run_bounded({cxx.path, "--version"}, {}, 2000);
        if (version.timed_out) {
            manifest.nodata["cxx_version"] = "NODATA:version-timeout";
        } else if (version.exit_code != 0) {
            manifest.nodata["cxx_version"] =
                "NODATA:version-exit:" + std::to_string(version.exit_code);
        } else {
            std::string first = version.output;
            const size_t newline = first.find('\n');
            if (newline != std::string::npos) first.resize(newline);
            manifest.cxx_version = sanitize_line(first);
            if (manifest.cxx_version.empty()) {
                manifest.nodata["cxx_version"] = "NODATA:version-empty";
            }
        }
    } else {
        manifest.nodata["cxx_version"] = "NODATA:tool-not-found";
    }

    const std::string ld_request = env_value("LD").empty() ? "ld" : env_value("LD");
    const ToolProbe ld = probe_tool(ld_request);
    manifest.ld_sha256 = ld.sha256;
    if (ld.path.empty()) manifest.nodata["ld"] = "NODATA:tool-not-found";

    const std::string z3_request = env_value("Z3").empty() ? "z3" : env_value("Z3");
    const ToolProbe z3 = probe_tool(z3_request);
    manifest.z3_sha256 = z3.sha256;
    if (z3.path.empty()) manifest.nodata["z3"] = "NODATA:tool-not-found";

    const std::string git_request = env_value("GIT").empty() ? "git" : env_value("GIT");
    const ToolProbe git = probe_tool(git_request);
    manifest.git_sha256 = git.sha256;
    if (git.path.empty()) manifest.nodata["git"] = "NODATA:tool-not-found";

    const std::map<std::string, std::string> overrides = lsp_overrides();
    auto probe_lsp = [&](const std::string& name) {
        const auto it = overrides.find(name);
        const ToolProbe probe = probe_tool(it == overrides.end() ? name : it->second);
        if (probe.path.empty() || probe.sha256.empty()) {
            manifest.nodata["lsp:" + name] = "NODATA:tool-not-found";
        } else {
            manifest.lsp_bin_sha256s[name] = probe.sha256;
        }
    };
    for (const char* name : known_lsps()) probe_lsp(name);
    for (const auto& [name, requested] : overrides) {
        if (manifest.lsp_bin_sha256s.count(name) != 0 || manifest.nodata.count("lsp:" + name) != 0) {
            continue;
        }
        const ToolProbe probe = probe_tool(requested);
        if (probe.path.empty() || probe.sha256.empty()) {
            manifest.nodata["lsp:" + name] = "NODATA:tool-not-found";
        } else {
            manifest.lsp_bin_sha256s[name] = probe.sha256;
        }
    }

    struct utsname uts {};
    if (::uname(&uts) == 0) {
        manifest.kernel_release = sanitize_line(uts.release);
    } else {
        manifest.nodata["kernel_release"] = "NODATA:uname-failed";
    }

    manifest.landlock_abi_version = landlock_abi_version();
    if (manifest.landlock_abi_version == 0) {
        manifest.nodata["landlock_abi"] = "NODATA:landlock-unavailable";
    }

    manifest.composite_env_sha256 =
        cyber::core::sha256_hex(canonical_pin_text(toolchain_pins(manifest)));
    return manifest;
}

/* ============================================================ lockfile */

std::string render_toolchain_lock(const ToolchainManifest& manifest) {
    std::string text =
        "# cyber toolchain lock v1\n"
        "# pinned exactly; approved_drift=<key,key> permits named drift\n";
    for (const auto& [key, value] : toolchain_pins(manifest)) {
        text += key;
        text += '=';
        text += value;
        text += '\n';
    }
    return text;
}

std::map<std::string, std::string> parse_toolchain_lock(std::string_view text) {
    std::map<std::string, std::string> pins;
    size_t start = 0;
    while (start <= text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string_view::npos) end = text.size();
        const std::string line = trim(text.substr(start, end - start));
        start = end + 1;
        if (line.empty() || line[0] == '#') continue;
        const size_t pos = line.find('=');
        if (pos == std::string::npos) continue;
        const std::string key = trim(std::string_view(line).substr(0, pos));
        if (key.empty()) continue;
        pins[key] = trim(std::string_view(line).substr(pos + 1));
    }
    return pins;
}

std::expected<bool, std::string> verify_against_lock(const fs::path& lock_path) {
    std::ifstream in(lock_path, std::ios::binary);
    if (!in) return std::unexpected("NODATA:toolchain-lock-absent");
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());

    /* Duplicate keys would let a later line silently override a pin. */
    std::map<std::string, int> seen;
    {
        size_t start = 0;
        while (start <= text.size()) {
            size_t end = text.find('\n', start);
            if (end == std::string::npos) end = text.size();
            const std::string line = trim(std::string_view(text).substr(start, end - start));
            start = end + 1;
            if (line.empty() || line[0] == '#') continue;
            const size_t pos = line.find('=');
            if (pos == std::string::npos) {
                return std::unexpected("NODATA:toolchain-lock-malformed");
            }
            ++seen[trim(std::string_view(line).substr(0, pos))];
        }
    }
    for (const auto& [key, count] : seen) {
        if (count > 1) return std::unexpected("NODATA:toolchain-lock-duplicate-key");
    }

    const std::map<std::string, std::string> pinned = parse_toolchain_lock(text);
    if (pinned.empty()) return std::unexpected("NODATA:toolchain-lock-empty");

    std::vector<std::string> approved;
    if (const auto it = pinned.find("approved_drift"); it != pinned.end()) {
        for (const std::string& raw : split(it->second, ',')) {
            const std::string key = trim(raw);
            if (!key.empty()) approved.push_back(key);
        }
    }

    const ToolchainManifest manifest = capture_toolchain_manifest();
    const std::map<std::string, std::string> live = toolchain_pins(manifest);

    uint32_t compared = 0;
    std::string drift_field;
    std::string drift_pinned;
    std::string drift_actual;
    for (const auto& [key, value] : pinned) {
        if (key == "approved_drift") continue;
        const auto it = live.find(key);
        if (it == live.end()) return std::unexpected("NODATA:toolchain-lock-unknown-key");
        if (value == it->second) {
            if (value.rfind("NODATA:", 0) != 0) ++compared;
            continue;
        }
        if (std::find(approved.begin(), approved.end(), key) != approved.end()) continue;
        /* composite_env_sha256 sorts first and always moves when any pin moves;
         * prefer reporting the concrete field so the drift is actionable. */
        if (drift_field.empty() ||
            (drift_field == "composite_env_sha256" && key != "composite_env_sha256")) {
            drift_field = key;
            drift_pinned = value;
            drift_actual = it->second;
        }
    }
    if (!drift_field.empty()) {
        return std::unexpected("RED:toolchain-drift:" + drift_field + ":pinned=" +
                               drift_pinned + ":actual=" + drift_actual);
    }
    if (compared == 0) return std::unexpected("NODATA:toolchain-unobservable");
    return true;
}

/* ============================================================= process */

namespace detail {

std::string resolve_executable(std::string_view name) {
    if (name.empty()) return {};
    const std::string requested(name);
    const auto usable = [](const std::string& path) {
        struct stat st {};
        return ::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
               ::access(path.c_str(), X_OK) == 0;
    };
    if (requested.find('/') != std::string::npos) {
        return usable(requested) ? requested : std::string();
    }
    for (const std::string& dir : split(env_value("PATH"), ':')) {
        if (dir.empty()) continue;
        const std::string candidate = dir + "/" + requested;
        if (usable(candidate)) return candidate;
    }
    return {};
}

BoundedExecResult run_bounded(const std::vector<std::string>& argv,
                              const fs::path& cwd,
                              uint32_t timeout_ms,
                              const fs::path& sandbox_root) {
    BoundedExecResult result;
    const auto started = std::chrono::steady_clock::now();
    const auto finish = [&]() {
        result.elapsed_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started)
                .count());
        return result;
    };

    if (argv.empty()) {
        result.output = "empty argv";
        return finish();
    }
    const std::string executable = resolve_executable(argv[0]);
    if (executable.empty()) {
        result.exit_code = 127;
        result.output = "executable not found: " + argv[0];
        return finish();
    }

    std::vector<std::string> args = argv;
    args[0] = executable;
    std::vector<char*> argv_c;
    argv_c.reserve(args.size() + 1);
    for (std::string& arg : args) argv_c.push_back(arg.data());
    argv_c.push_back(nullptr);

    std::vector<std::string> env_storage;
    for (char** it = environ; it != nullptr && *it != nullptr; ++it) {
        std::string entry(*it);
        if (entry.rfind("TMPDIR=", 0) == 0) continue;
        /* Zero-trust: no inherited SKIP_* escape hatch reaches the child. */
        if (cyber::childenv::is_stripped(entry)) continue;
        env_storage.push_back(std::move(entry));
    }
    if (!sandbox_root.empty()) env_storage.push_back("TMPDIR=" + sandbox_root.string());
    std::vector<char*> envp_c;
    envp_c.reserve(env_storage.size() + 1);
    for (std::string& entry : env_storage) envp_c.push_back(entry.data());
    envp_c.push_back(nullptr);

    int pipe_fds[2] = {-1, -1};
    if (::pipe2(pipe_fds, O_CLOEXEC) != 0) {
        result.output = std::string("pipe2 failed: ") + std::strerror(errno);
        return finish();
    }

    /* Resolved before fork: the child only issues syscalls. */
    const uint32_t sandbox_abi = sandbox_root.empty() ? 0 : landlock_abi_version();

    /* Landlock domains are per-thread and inherited across exec: jail a
     * short-lived spawner thread, then posix_spawn from it. This confines the
     * child without a fork and leaves the calling thread unrestricted. */
    pid_t pid = -1;
    int spawn_rc = 0;
    {
        std::thread spawner([&] {
            if (!sandbox_root.empty()) {
                (void)apply_landlock_write_jail_raw(sandbox_root, sandbox_abi);
            }
            posix_spawn_file_actions_t actions;
            if (posix_spawn_file_actions_init(&actions) != 0) {
                spawn_rc = ENOMEM;
                return;
            }
            (void)posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO);
            (void)posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDERR_FILENO);
            (void)posix_spawn_file_actions_addclose(&actions, pipe_fds[0]);
            (void)posix_spawn_file_actions_addclose(&actions, pipe_fds[1]);
            if (!cwd.empty()) {
                (void)posix_spawn_file_actions_addchdir_np(&actions, cwd.c_str());
            }
            posix_spawnattr_t attr;
            int rc = posix_spawnattr_init(&attr);
            if (rc == 0) {
                (void)posix_spawnattr_setpgroup(&attr, 0);
                (void)posix_spawnattr_setflags(&attr, static_cast<short>(POSIX_SPAWN_SETPGROUP));
                rc = posix_spawn(&pid, executable.c_str(), &actions, &attr,
                                 argv_c.data(), envp_c.data());
                posix_spawnattr_destroy(&attr);
            }
            posix_spawn_file_actions_destroy(&actions);
            spawn_rc = rc;
        });
        spawner.join();
    }
    if (spawn_rc != 0) {
        ::close(pipe_fds[0]);
        ::close(pipe_fds[1]);
        result.output = std::string("spawn failed: ") + std::strerror(spawn_rc);
        return finish();
    }

    ::close(pipe_fds[1]);
    const auto deadline = started + std::chrono::milliseconds(timeout_ms);
    bool eof = false;
    bool timed_out = false;
    constexpr size_t kOutputCap = 64 * 1024;
    while (!eof) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        struct pollfd pfd {};
        pfd.fd = pipe_fds[0];
        pfd.events = POLLIN;
        const int rc = ::poll(&pfd, 1, static_cast<int>(std::min<int64_t>(remaining, INT_MAX)));
        if (rc == 0) {
            timed_out = true;
            break;
        }
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        char buffer[4096];
        const ssize_t got = ::read(pipe_fds[0], buffer, sizeof(buffer));
        if (got > 0) {
            if (result.output.size() < kOutputCap) {
                const size_t room = kOutputCap - result.output.size();
                result.output.append(buffer, std::min<size_t>(room, static_cast<size_t>(got)));
            }
        } else if (got == 0) {
            eof = true;
        } else if (errno != EINTR) {
            break;
        }
    }
    if (!eof) {
        /* The child leads its own process group (setpgid above), so a hung
         * wrapper's descendants die with it instead of holding the pipe. */
        if (::kill(-pid, SIGKILL) != 0) ::kill(pid, SIGKILL);
        timed_out = true;
    }
    ::close(pipe_fds[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.exit_code = 128 + WTERMSIG(status);
    } else {
        result.exit_code = -1;
    }
    result.timed_out = timed_out;
    return finish();
}

} // namespace detail

} // namespace cyber::env
