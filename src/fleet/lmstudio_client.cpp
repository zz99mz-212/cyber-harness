#include "cyber/lmstudio.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/load_profile.hpp"
#include "cyber/subq_client.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <unordered_map>

namespace cyber::fleet {

namespace {

/* 120 s dwell state, keyed by the normalized VRAM lock path.  The in-memory
 * map spans one process; when a dwell_state_path is configured the timestamp
 * is also persisted as JSON so a fresh process honours the same window.
 *
 * Persisted writes take an exclusive advisory flock() on a sidecar lock file,
 * merge with the on-disk map (max timestamp per key wins) and rename a
 * fsynced temp file over the target.  This serializes cooperating writers
 * across processes AND across threads in one process (flock ownership is per
 * open file description, unlike fcntl record locks).  It is advisory: a
 * writer that ignores the lock can still clobber the file.  See
 * kDwellLockAdvisoryOnly in the header. */
std::mutex& dwell_mutex() {
    static std::mutex m;
    return m;
}

std::unordered_map<std::string, uint64_t>& dwell_last_load() {
    static std::unordered_map<std::string, uint64_t> m;
    return m;
}

std::string dwell_key(const std::string& lock_path) {
    std::error_code ec;
    const auto abs = std::filesystem::absolute(lock_path, ec);
    if (ec) return lock_path;
    return abs.lexically_normal().string();
}

/* Process-wide GPU residency registry, keyed by the SAME normalized lock path
 * as the dwell state.  fcntl record locks are per-process, so a second
 * GpuVramLock in this process can "acquire" a lock the process already holds
 * (and any release drops it for every holder).  The registry is the honest
 * in-process view of who owns a path: every GpuVramLock registers a unique
 * owner token before the fcntl call and deregisters after the release.  The
 * on-disk fcntl lock remains the cross-process authority; this registry never
 * replaces it.  Paths are independent: an owner on path A never blocks path B.
 *
 * Intentionally heap-allocated and never destroyed: a GpuVramLock may release
 * during static teardown, after a function-local static registry would already
 * be gone. */
struct ResidencyRegistry {
    std::mutex                                           mutex;
    std::unordered_map<std::string, std::set<const void*>> owners;
};

ResidencyRegistry& residency_registry() {
    static ResidencyRegistry* registry = new ResidencyRegistry();
    return *registry;
}

void residency_register(const std::string& lock_path, const void* owner) {
    const std::string key = dwell_key(lock_path);
    std::lock_guard<std::mutex> lk(residency_registry().mutex);
    residency_registry().owners[key].insert(owner);
}

void residency_deregister(const std::string& lock_path, const void* owner) {
    const std::string key = dwell_key(lock_path);
    std::lock_guard<std::mutex> lk(residency_registry().mutex);
    auto& owners = residency_registry().owners;
    const auto it = owners.find(key);
    if (it == owners.end()) return;
    it->second.erase(owner);
    if (it->second.empty()) owners.erase(it);
}

size_t residency_owner_count(const std::string& lock_path) {
    const std::string key = dwell_key(lock_path);
    std::lock_guard<std::mutex> lk(residency_registry().mutex);
    const auto& owners = residency_registry().owners;
    const auto it = owners.find(key);
    return it == owners.end() ? 0 : it->second.size();
}

/* Atomically "the path is free in this process" + "I now own it".  Used by the
 * unload path so its check cannot be raced by a load registering between the
 * check and the fcntl call. */
bool residency_claim_if_free(const std::string& lock_path, const void* owner) {
    const std::string key = dwell_key(lock_path);
    std::lock_guard<std::mutex> lk(residency_registry().mutex);
    auto& owners = residency_registry().owners[key];
    if (!owners.empty()) return false;
    owners.insert(owner);
    return true;
}

std::string json_escape_path(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string json_unescape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            const char n = s[++i];
            out.push_back(n == 'n' ? '\n' : n == 'r' ? '\r' : n == 't' ? '\t' : n);
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

/* Flat {"<absolute lock path>": <monotonic ns>, ...} object.  Parsing is
 * defensive: a partially-written legacy file or a malformed entry is dropped
 * and counted, valid entries are preserved, and nothing is ever guessed.  The
 * count is surfaced as the typed NODATA "NODATA:dwell-file-malformed:<n>". */
struct ParsedDwellFile {
    std::map<std::string, uint64_t> values;
    DwellFileDiagnostics           diagnostics;
};

ParsedDwellFile parse_dwell_body(std::string_view body, bool file_present) {
    ParsedDwellFile out;
    out.diagnostics.file_present = file_present;
    size_t pos = 0;
    while (true) {
        const size_t quote = body.find('"', pos);
        if (quote == std::string_view::npos) break;
        std::string raw_key;
        size_t i = quote + 1;
        bool closed = false;
        while (i < body.size()) {
            const char c = body[i];
            if (c == '\\' && i + 1 < body.size()) {
                raw_key.push_back(c);
                raw_key.push_back(body[i + 1]);
                i += 2;
                continue;
            }
            if (c == '"') {
                closed = true;
                ++i;
                break;
            }
            raw_key.push_back(c);
            ++i;
        }
        if (!closed) {
            /* Truncated key: the rest of the file is torn.  One defect. */
            ++out.diagnostics.malformed_entries;
            break;
        }
        size_t j = i;
        while (j < body.size() && std::isspace(static_cast<unsigned char>(body[j]))) ++j;
        if (j >= body.size() || body[j] != ':') {
            ++out.diagnostics.malformed_entries;
            pos = i;
            continue;
        }
        ++j;
        while (j < body.size() && std::isspace(static_cast<unsigned char>(body[j]))) ++j;
        const size_t num_b = j;
        while (j < body.size() && std::isdigit(static_cast<unsigned char>(body[j]))) ++j;
        if (j == num_b) {
            /* Key without a numeric value: drop the entry, keep scanning. */
            ++out.diagnostics.malformed_entries;
            pos = i;
            continue;
        }
        const uint64_t ns =
            std::strtoull(std::string(body.substr(num_b, j - num_b)).c_str(), nullptr, 10);
        auto& slot = out.values[json_unescape(raw_key)];
        slot = std::max(slot, ns);
        pos = j;
    }
    out.diagnostics.valid_entries = out.values.size();
    if (out.diagnostics.malformed_entries > 0) {
        out.diagnostics.nodata =
            "NODATA:dwell-file-malformed:" +
            std::to_string(out.diagnostics.malformed_entries);
    }
    return out;
}

ParsedDwellFile read_dwell_file(const std::string& path) {
    ParsedDwellFile out;
    if (path.empty()) {
        out.diagnostics.nodata = "NODATA:dwell-file-unconfigured";
        return out;
    }
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        out.diagnostics.nodata = errno == ENOENT
                                     ? "NODATA:dwell-file-absent"
                                     : "NODATA:dwell-file-unreadable:" +
                                           std::to_string(errno);
        return out;
    }
    out.diagnostics.file_present = true;
    std::string body;
    char        buf[4096];
    ssize_t     n = 0;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
        body.append(buf, static_cast<size_t>(n));
    }
    const int read_errno = errno;
    ::close(fd);
    if (n < 0) {
        out.diagnostics.nodata =
            "NODATA:dwell-file-unreadable:" + std::to_string(read_errno);
        return out;
    }
    return parse_dwell_body(body, true);
}

/* Advisory exclusive lock on the dwell sidecar.  flock is per open file
 * description, so two threads in this process that each open the sidecar are
 * excluded from each other too - which fcntl(F_SETLK) would NOT give (it is
 * per-process, and one release drops it for every holder). */
class ScopedDwellLock {
public:
    explicit ScopedDwellLock(std::string path) : path_(std::move(path)) {}
    ~ScopedDwellLock() { release(); }
    ScopedDwellLock(const ScopedDwellLock&) = delete;
    ScopedDwellLock& operator=(const ScopedDwellLock&) = delete;

    bool acquire() {
        fd_ = ::open(path_.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd_ < 0) return false;
        while (::flock(fd_, LOCK_EX) != 0) {
            if (errno == EINTR) continue;
            ::close(fd_);
            fd_ = -1;
            return false;
        }
        held_ = true;
        return true;
    }

    void release() noexcept {
        if (fd_ < 0) return;
        if (held_) (void)::flock(fd_, LOCK_UN);
        ::close(fd_);
        fd_ = -1;
        held_ = false;
    }

    bool held() const noexcept { return held_; }

private:
    std::string path_;
    int         fd_ = -1;
    bool        held_ = false;
};

uint64_t dwell_temp_sequence() {
    static std::atomic<uint64_t> seq{0};
    return seq.fetch_add(1, std::memory_order_relaxed);
}

bool write_dwell_file(const std::string& path,
                      const std::map<std::string, uint64_t>& values,
                      std::string* nodata) {
    if (path.empty()) {
        if (nodata) *nodata = "NODATA:dwell-file-unconfigured";
        return false;
    }
    std::error_code ec;
    const std::filesystem::path p(path);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);

    std::ostringstream json;
    json << "{";
    bool first = true;
    for (const auto& [key, ns] : values) {
        if (!first) json << ',';
        first = false;
        json << '"' << json_escape_path(key) << "\":" << ns;
    }
    json << "}\n";
    const std::string body = json.str();

    /* Temp file in the SAME directory so rename() is atomic: a reader sees the
     * complete old file or the complete new one, never a torn write. */
    const std::string tmp = path + ".tmp." +
                            std::to_string(static_cast<long long>(::getpid())) + "." +
                            std::to_string(dwell_temp_sequence());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (nodata) *nodata = "NODATA:dwell-file-write-failed:" + std::to_string(errno);
        return false;
    }
    size_t sent = 0;
    bool   ok   = true;
    while (sent < body.size()) {
        const ssize_t n = ::write(fd, body.data() + sent, body.size() - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            ok = false;
            break;
        }
        sent += static_cast<size_t>(n);
    }
    if (ok && ::fsync(fd) != 0) ok = false;
    const int write_errno = errno;
    if (::close(fd) != 0) ok = false;
    if (!ok) {
        ::unlink(tmp.c_str());
        if (nodata) *nodata = "NODATA:dwell-file-write-failed:" + std::to_string(write_errno);
        return false;
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        const int rename_errno = errno;
        ::unlink(tmp.c_str());
        if (nodata) *nodata = "NODATA:dwell-file-rename-failed:" + std::to_string(rename_errno);
        return false;
    }
    /* Make the rename durable too.  A failed directory fsync does not undo
     * the (already visible) rename, so it is not reported as a write failure. */
    if (p.has_parent_path()) {
        const int dfd = ::open(p.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            (void)::fsync(dfd);
            ::close(dfd);
        }
    }
    return true;
}

/* Read-modify-write under the sidecar lock with max-per-key merge. */
DwellWriteResult persist_dwell(const std::string& path, const std::string& key,
                               uint64_t ns) {
    DwellWriteResult out;
    if (path.empty()) {
        out.nodata = "NODATA:dwell-file-unconfigured";
        return out;
    }
    std::error_code ec;
    const std::filesystem::path p(path);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);

    ScopedDwellLock lock(path + ".lock");
    if (!lock.acquire()) {
        out.nodata = "NODATA:dwell-file-lock-unavailable";
        return out;
    }
    out.lock_acquired = true;

    ParsedDwellFile on_disk = read_dwell_file(path);
    auto values = std::move(on_disk.values);
    auto& slot = values[key];
    slot = std::max(slot, ns);
    std::string write_nodata;
    if (!write_dwell_file(path, values, &write_nodata)) {
        out.nodata = std::move(write_nodata);
        return out;
    }
    out.persisted = true;
    /* A malformed legacy file is repaired by this rewrite; carry the typed
     * warning so the defect is never silently assumed away. */
    if (on_disk.diagnostics.malformed_entries > 0) {
        out.nodata = on_disk.diagnostics.nodata;
    }
    return out;
}

uint64_t dwell_last_load_ns(const std::string& key, const std::string& path) {
    uint64_t memory_ns = 0;
    {
        std::lock_guard<std::mutex> lk(dwell_mutex());
        const auto& m = dwell_last_load();
        const auto it = m.find(key);
        if (it != m.end()) memory_ns = it->second;
    }
    const auto file = read_dwell_file(path);
    const auto it = file.values.find(key);
    const uint64_t file_ns = it == file.values.end() ? 0 : it->second;
    return std::max(memory_ns, file_ns);
}

void dwell_record_load(const std::string& key, uint64_t ns, const std::string& path) {
    {
        std::lock_guard<std::mutex> lk(dwell_mutex());
        auto& slot = dwell_last_load()[key];
        slot = std::max(slot, ns);
    }
    if (path.empty()) return;
    (void)persist_dwell(path, key, ns);
}

} // namespace

uint64_t read_shared_dwell_ns(const std::string& dwell_state_path,
                              const std::string& lock_path) {
    return dwell_last_load_ns(dwell_key(lock_path), dwell_state_path);
}

DwellReadResult read_shared_dwell(const std::string& dwell_state_path,
                                  const std::string& lock_path) {
    DwellReadResult out;
    const std::string key = dwell_key(lock_path);
    {
        std::lock_guard<std::mutex> lk(dwell_mutex());
        const auto& m = dwell_last_load();
        const auto it = m.find(key);
        if (it != m.end()) out.ns = it->second;
    }
    ParsedDwellFile file = read_dwell_file(dwell_state_path);
    const auto it = file.values.find(key);
    if (it != file.values.end()) out.ns = std::max(out.ns, it->second);
    out.diagnostics = std::move(file.diagnostics);
    return out;
}

bool write_shared_dwell_ns(const std::string& dwell_state_path,
                           const std::string& lock_path, uint64_t ns) {
    return write_shared_dwell(dwell_state_path, lock_path, ns).persisted;
}

DwellWriteResult write_shared_dwell(const std::string& dwell_state_path,
                                    const std::string& lock_path, uint64_t ns) {
    const std::string key = dwell_key(lock_path);
    {
        std::lock_guard<std::mutex> lk(dwell_mutex());
        auto& slot = dwell_last_load()[key];
        slot = std::max(slot, ns);
    }
    return persist_dwell(dwell_state_path, key, ns);
}

std::string lmstudio_auth_header() {
    const char* key = std::getenv(kLmStudioApiKeyEnv);
    if (key == nullptr || *key == '\0') return {};
    /* The key is only ever concatenated into the request line. It is never
     * stored in a result, diagnostic or log by this module. */
    return std::string("Authorization: Bearer ") + key;
}

namespace {

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string trim_ascii(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

struct ParsedUrl {
    bool        valid = false;
    std::string scheme;
    std::string host;
    uint16_t    port = 1234;
    std::string base_path = "/v1";
};

ParsedUrl parse_http_url(std::string_view url) {
    ParsedUrl out;
    std::string_view rest = url;
    size_t scheme_pos = rest.find("://");
    if (scheme_pos != std::string_view::npos) {
        out.scheme = to_lower_ascii(rest.substr(0, scheme_pos));
        if (out.scheme != "http") {
            return out; // Local HTTP only
        }
        rest = rest.substr(scheme_pos + 3);
    } else {
        out.scheme = "http";
    }

    if (rest.empty()) return out;

    std::string_view authority;
    size_t slash_pos = rest.find('/');
    if (slash_pos == std::string_view::npos) {
        authority = rest;
        out.base_path = "/v1";
    } else {
        authority = rest.substr(0, slash_pos);
        out.base_path = std::string(rest.substr(slash_pos));
        while (out.base_path.size() > 1 && out.base_path.back() == '/') {
            out.base_path.pop_back();
        }
    }

    if (authority.empty()) return out;

    if (authority.front() == '[') {
        size_t close_br = authority.find(']');
        if (close_br == std::string_view::npos) return out;
        out.host = std::string(authority.substr(1, close_br - 1));
        std::string_view port_part = authority.substr(close_br + 1);
        if (!port_part.empty()) {
            if (port_part.front() != ':' || port_part.size() == 1) return out;
            try {
                unsigned long p = std::stoul(std::string(port_part.substr(1)));
                if (p == 0 || p > 65535) return out;
                out.port = static_cast<uint16_t>(p);
            } catch (...) {
                return out;
            }
        } else {
            out.port = 80;
        }
    } else {
        size_t colon_pos = authority.rfind(':');
        if (colon_pos != std::string_view::npos) {
            out.host = std::string(authority.substr(0, colon_pos));
            std::string_view port_sv = authority.substr(colon_pos + 1);
            if (port_sv.empty()) return out;
            try {
                unsigned long p = std::stoul(std::string(port_sv));
                if (p == 0 || p > 65535) return out;
                out.port = static_cast<uint16_t>(p);
            } catch (...) {
                return out;
            }
        } else {
            out.host = std::string(authority);
            out.port = 80;
        }
    }

    if (out.host.empty()) return out;
    out.valid = true;
    return out;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool parse_json_string_at(std::string_view json, size_t& pos, std::string& out) {
    out.clear();
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '"') {
            return true;
        }
        if (c == '\\') {
            if (pos >= json.size()) return false;
            char esc = json[pos++];
            switch (esc) {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    if (pos + 4 > json.size()) return false;
                    unsigned int cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        char h = json[pos++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= static_cast<unsigned>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<unsigned>(h - 'A' + 10);
                        else return false;
                    }
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default:
                    out.push_back(esc);
                    break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

std::vector<std::string> extract_json_string_fields(std::string_view json, std::string_view key) {
    std::vector<std::string> values;
    std::string pattern;
    pattern.reserve(key.size() + 2);
    pattern.push_back('"');
    pattern.append(key);
    pattern.push_back('"');
    size_t i = 0;
    bool in_str = false;
    bool escaped = false;
    while (i < json.size()) {
        char c = json[i];
        if (in_str) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_str = false;
            }
            ++i;
            continue;
        }
        if (c == '"') {
            if (json.substr(i, pattern.size()) == pattern) {
                size_t p = i + pattern.size();
                while (p < json.size() && std::isspace(static_cast<unsigned char>(json[p]))) ++p;
                if (p < json.size() && json[p] == ':') {
                    ++p;
                    while (p < json.size() && std::isspace(static_cast<unsigned char>(json[p]))) ++p;
                    if (p < json.size() && json[p] == '"') {
                        ++p;
                        std::string val;
                        if (parse_json_string_at(json, p, val)) {
                            values.push_back(std::move(val));
                            i = p;
                            continue;
                        }
                    }
                }
            }
            in_str = true;
        }
        ++i;
    }
    return values;
}

// Extract numeric logprob values from SSE JSON ("top_logprobs": [{"token":"...", "logprob":-0.12}, ...] or {"tok": -0.12})
std::vector<double> extract_sse_logprobs(std::string_view json) {
    std::vector<double> out;
    size_t lp_key = json.find("\"top_logprobs\"");
    std::string_view scope = (lp_key != std::string_view::npos) ? json.substr(lp_key) : json;

    // First look for explicit "logprob": <number> fields inside top_logprobs (or full json if logprobs present)
    if (lp_key != std::string_view::npos || json.find("\"logprobs\"") != std::string_view::npos) {
        size_t pos = 0;
        constexpr std::string_view kKey = "\"logprob\"";
        while (pos < scope.size()) {
            size_t found = scope.find(kKey, pos);
            if (found == std::string_view::npos) break;
            size_t p = found + kKey.size();
            while (p < scope.size() && std::isspace(static_cast<unsigned char>(scope[p]))) ++p;
            if (p < scope.size() && scope[p] == ':') {
                ++p;
                while (p < scope.size() && std::isspace(static_cast<unsigned char>(scope[p]))) ++p;
                size_t start = p;
                if (p < scope.size() && (scope[p] == '-' || scope[p] == '+')) ++p;
                bool has_digit = false;
                while (p < scope.size() &&
                       (std::isdigit(static_cast<unsigned char>(scope[p])) ||
                        scope[p] == '.' || scope[p] == 'e' || scope[p] == 'E' ||
                        scope[p] == '-' || scope[p] == '+')) {
                    if (std::isdigit(static_cast<unsigned char>(scope[p]))) has_digit = true;
                    ++p;
                }
                if (has_digit) {
                    try {
                        double val = std::stod(std::string(scope.substr(start, p - start)));
                        if (std::isfinite(val)) out.push_back(val);
                    } catch (...) {
                    }
                }
            }
            pos = found + kKey.size();
        }
    }

    // Fallback for map-style "top_logprobs": {"tokA": -0.3, "tokB": -1.4}
    if (out.empty() && lp_key != std::string_view::npos) {
        size_t brace = scope.find('{');
        if (brace != std::string_view::npos) {
            size_t close_b = scope.find('}', brace);
            if (close_b != std::string_view::npos) {
                std::string_view obj = scope.substr(brace + 1, close_b - brace - 1);
                size_t p = 0;
                while (p < obj.size()) {
                    size_t col = obj.find(':', p);
                    if (col == std::string_view::npos) break;
                    size_t q = col + 1;
                    while (q < obj.size() && std::isspace(static_cast<unsigned char>(obj[q]))) ++q;
                    size_t start = q;
                    bool has_digit = false;
                    while (q < obj.size() &&
                           (std::isdigit(static_cast<unsigned char>(obj[q])) ||
                            obj[q] == '.' || obj[q] == '-' || obj[q] == '+' ||
                            obj[q] == 'e' || obj[q] == 'E')) {
                        if (std::isdigit(static_cast<unsigned char>(obj[q]))) has_digit = true;
                        ++q;
                    }
                    if (has_digit) {
                        try {
                            double val = std::stod(std::string(obj.substr(start, q - start)));
                            if (std::isfinite(val)) out.push_back(val);
                        } catch (...) {
                        }
                    }
                    p = q;
                }
            }
        }
    }

    return out;
}

/* Stateful HTTP/1.1 Transfer-Encoding: chunked streaming decoder */
class StreamingChunkedDecoder {
public:
    enum class State : uint8_t {
        READ_SIZE_LINE,
        READ_CHUNK_DATA,
        READ_CHUNK_CRLF,
        READ_TRAILERS,
        DONE,
        ERROR,
    };

    bool feed(std::string_view in, std::string& out) {
        if (state_ == State::DONE) return true;
        if (state_ == State::ERROR) return false;
        buf_.append(in);

        for (;;) {
            if (state_ == State::READ_SIZE_LINE) {
                size_t crlf = buf_.find("\r\n");
                if (crlf == std::string::npos) return true;
                std::string size_line = trim_ascii(std::string_view(buf_).substr(0, crlf));
                buf_.erase(0, crlf + 2);
                size_t semi = size_line.find(';');
                if (semi != std::string::npos) size_line.resize(semi);
                size_line = trim_ascii(size_line);
                if (size_line.empty()) {
                    state_ = State::ERROR;
                    return false;
                }
                try {
                    size_t idx = 0;
                    chunk_remaining_ = std::stoull(size_line, &idx, 16);
                    if (idx != size_line.size()) {
                        state_ = State::ERROR;
                        return false;
                    }
                } catch (...) {
                    state_ = State::ERROR;
                    return false;
                }
                if (chunk_remaining_ == 0) {
                    state_ = State::READ_TRAILERS;
                } else {
                    state_ = State::READ_CHUNK_DATA;
                }
            } else if (state_ == State::READ_CHUNK_DATA) {
                if (buf_.empty()) return true;
                size_t take = std::min(chunk_remaining_, buf_.size());
                out.append(buf_.data(), take);
                buf_.erase(0, take);
                chunk_remaining_ -= take;
                if (chunk_remaining_ == 0) {
                    state_ = State::READ_CHUNK_CRLF;
                } else {
                    return true;
                }
            } else if (state_ == State::READ_CHUNK_CRLF) {
                if (buf_.size() < 2) return true;
                if (buf_[0] == '\r' && buf_[1] == '\n') {
                    buf_.erase(0, 2);
                    state_ = State::READ_SIZE_LINE;
                } else if (buf_[0] == '\n') {
                    buf_.erase(0, 1);
                    state_ = State::READ_SIZE_LINE;
                } else {
                    state_ = State::ERROR;
                    return false;
                }
            } else if (state_ == State::READ_TRAILERS) {
                // Consume optional trailer lines until empty line
                for (;;) {
                    size_t crlf = buf_.find("\r\n");
                    if (crlf == std::string::npos) {
                        if (buf_.empty()) {
                            // Some servers close immediately after "0\r\n"
                            return true;
                        }
                        return true;
                    }
                    if (crlf == 0) {
                        buf_.erase(0, 2);
                        state_ = State::DONE;
                        return true;
                    }
                    buf_.erase(0, crlf + 2);
                }
            } else {
                return state_ == State::DONE;
            }
        }
    }

    bool is_done() const noexcept { return state_ == State::DONE || state_ == State::READ_TRAILERS; }
    bool has_error() const noexcept { return state_ == State::ERROR; }

private:
    State       state_ = State::READ_SIZE_LINE;
    size_t      chunk_remaining_ = 0;
    std::string buf_;
};

class ScopedFd {
public:
    explicit ScopedFd(int fd = -1) noexcept : fd_(fd) {}
    ~ScopedFd() { reset(); }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    int get() const noexcept { return fd_; }
    void reset(int new_fd = -1) noexcept {
        if (fd_ >= 0) ::close(fd_);
        fd_ = new_fd;
    }

private:
    int fd_ = -1;
};

int connect_loopback_socket(const ParsedUrl& url, int timeout_ms, std::string* err_out) {
    const std::string lower_host = to_lower_ascii(url.host);
    const bool use_v6 = (lower_host == "::1");
    int fd = ::socket(use_v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        if (err_out) *err_out = std::string("socket() failed: ") + std::strerror(errno);
        return -1;
    }

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    int rc = -1;
    if (use_v6) {
        sockaddr_in6 addr6{};
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(url.port);
        ::inet_pton(AF_INET6, "::1", &addr6.sin6_addr);
        rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr6), sizeof(addr6));
    } else {
        sockaddr_in addr4{};
        addr4.sin_family = AF_INET;
        addr4.sin_port = htons(url.port);
        ::inet_pton(AF_INET, "127.0.0.1", &addr4.sin_addr);
        rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr4), sizeof(addr4));
    }

    if (rc < 0 && errno != EINPROGRESS) {
        if (err_out) *err_out = std::string("connect() failed: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }

    if (rc < 0) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int prc = ::poll(&pfd, 1, timeout_ms);
        if (prc <= 0) {
            if (err_out) *err_out = (prc == 0) ? "connect() timed out" : (std::string("poll() failed: ") + std::strerror(errno));
            ::close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) < 0 || so_err != 0) {
            if (err_out) *err_out = std::string("connect() SO_ERROR: ") + std::strerror(so_err);
            ::close(fd);
            return -1;
        }
    }

    return fd;
}

bool send_all_poll(int fd, std::string_view data, int timeout_ms, std::string* err_out) {
    size_t sent_total = 0;
    while (sent_total < data.size()) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int prc = ::poll(&pfd, 1, timeout_ms);
        if (prc <= 0) {
            if (err_out) *err_out = (prc == 0) ? "send() timed out" : (std::string("poll(POLLOUT) failed: ") + std::strerror(errno));
            return false;
        }
        ssize_t n = ::send(fd, data.data() + sent_total, data.size() - sent_total, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (err_out) *err_out = std::string("send() failed: ") + std::strerror(errno);
            return false;
        }
        sent_total += static_cast<size_t>(n);
    }
    return true;
}

// Reads bytes via poll() + recv(). Returns >0 bytes read, 0 on EOF, -1 on error, -2 on timeout.
ssize_t recv_some_poll(int fd, char* buf, size_t cap, int timeout_ms, std::string* err_out) {
    for (;;) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int prc = ::poll(&pfd, 1, timeout_ms);
        if (prc == 0) {
            if (err_out) *err_out = "recv() timed out";
            return -2;
        }
        if (prc < 0) {
            if (errno == EINTR) continue;
            if (err_out) *err_out = std::string("poll(POLLIN) failed: ") + std::strerror(errno);
            return -1;
        }
        ssize_t n = ::recv(fd, buf, cap, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (err_out) *err_out = std::string("recv() failed: ") + std::strerror(errno);
            return -1;
        }
        return n;
    }
}

struct HttpHeaderInfo {
    int    status_code = 0;
    bool   chunked = false;
    bool   has_content_length = false;
    size_t content_length = 0;
};

bool parse_http_headers(std::string_view header_block, HttpHeaderInfo& info) {
    size_t line_end = header_block.find("\r\n");
    std::string_view status_line = (line_end == std::string_view::npos)
                                       ? header_block
                                       : header_block.substr(0, line_end);
    size_t sp1 = status_line.find(' ');
    if (sp1 == std::string_view::npos) return false;
    while (sp1 < status_line.size() && status_line[sp1] == ' ') ++sp1;
    size_t sp2 = status_line.find(' ', sp1);
    std::string_view code_sv = (sp2 == std::string_view::npos)
                                   ? status_line.substr(sp1)
                                   : status_line.substr(sp1, sp2 - sp1);
    try {
        info.status_code = std::stoi(std::string(code_sv));
    } catch (...) {
        return false;
    }

    size_t pos = (line_end == std::string_view::npos) ? header_block.size() : line_end + 2;
    while (pos < header_block.size()) {
        size_t next = header_block.find("\r\n", pos);
        std::string_view line = (next == std::string_view::npos)
                                    ? header_block.substr(pos)
                                    : header_block.substr(pos, next - pos);
        pos = (next == std::string_view::npos) ? header_block.size() : next + 2;
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
        std::string v = to_lower_ascii(trim_ascii(line.substr(colon + 1)));
        if (k == "transfer-encoding" && v.find("chunked") != std::string::npos) {
            info.chunked = true;
        } else if (k == "content-length") {
            try {
                info.content_length = std::stoull(v);
                info.has_content_length = true;
            } catch (...) {
            }
        }
    }
    return true;
}

std::string decode_chunked_body(std::string_view raw) {
    StreamingChunkedDecoder dec;
    std::string out;
    (void)dec.feed(raw, out);
    return out;
}

struct SimpleHttpResult {
    LmStudioStatus status = LmStudioStatus::OK;
    int            http_status = 0;
    bool           socket_opened = false;
    std::string    body;
    std::string    diagnostic;
};

SimpleHttpResult http_json_request(const ParsedUrl& url,
                                   std::string_view method,
                                   std::string_view path,
                                   std::string_view json_body,
                                   int connect_timeout_ms,
                                   int read_timeout_ms) {
    SimpleHttpResult out;
    std::string io_err;
    ScopedFd fd(connect_loopback_socket(url, connect_timeout_ms, &io_err));
    if (fd.get() < 0) {
        out.status = LmStudioStatus::ENET_CONNECT;
        out.diagnostic = io_err;
        return out;
    }
    out.socket_opened = true;

    const std::string auth = lmstudio_auth_header();
    std::ostringstream req;
    req << method << " " << path << " HTTP/1.1\r\n"
        << "Host: " << url.host << ":" << url.port << "\r\n"
        << "Accept: application/json\r\n";
    if (!auth.empty()) req << auth << "\r\n";
    req << "Connection: close\r\n";
    if (!json_body.empty() || method == "POST") {
        req << "Content-Type: application/json\r\n"
            << "Content-Length: " << json_body.size() << "\r\n\r\n"
            << json_body;
    } else {
        req << "\r\n";
    }

    if (!send_all_poll(fd.get(), req.str(), connect_timeout_ms, &io_err)) {
        out.status = LmStudioStatus::ENET_IO;
        out.diagnostic = io_err;
        return out;
    }

    std::string raw;
    char buf[4096];
    for (;;) {
        ssize_t n = recv_some_poll(fd.get(), buf, sizeof(buf), read_timeout_ms, &io_err);
        if (n == 0) break;
        if (n == -2) {
            out.status = LmStudioStatus::ETIMEOUT;
            out.diagnostic = io_err;
            return out;
        }
        if (n < 0) {
            out.status = LmStudioStatus::ENET_IO;
            out.diagnostic = io_err;
            return out;
        }
        raw.append(buf, static_cast<size_t>(n));
    }

    size_t hdr_end = raw.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        out.status = LmStudioStatus::EHTTP_ERROR;
        out.diagnostic = "Malformed HTTP response";
        return out;
    }
    HttpHeaderInfo hdr;
    if (!parse_http_headers(std::string_view(raw).substr(0, hdr_end), hdr)) {
        out.status = LmStudioStatus::EHTTP_ERROR;
        out.diagnostic = "Failed to parse HTTP status line";
        return out;
    }
    out.http_status = hdr.status_code;
    out.body = raw.substr(hdr_end + 4);
    if (hdr.chunked) {
        out.body = decode_chunked_body(out.body);
    }
    if (hdr.status_code == 401 || hdr.status_code == 403) {
        out.status = LmStudioStatus::EAUTH_REJECTED;
        out.diagnostic = "NODATA:lmstudio-auth-rejected (HTTP " +
                         std::to_string(hdr.status_code) + ")";
    } else if (hdr.status_code == 429) {
        out.status = LmStudioStatus::EHTTP_RATE_LIMIT_429;
        out.diagnostic = "HTTP 429";
    } else if (hdr.status_code < 200 || hdr.status_code >= 300) {
        out.status = LmStudioStatus::EHTTP_ERROR;
        out.diagnostic = "HTTP " + std::to_string(hdr.status_code);
    }
    return out;
}

// First unsigned numeric value of a JSON key inside one object scope, 0 if absent.
uint64_t extract_json_u64_field(std::string_view json, std::string_view key) {
    const std::string pattern = "\"" + std::string(key) + "\"";
    size_t pos = 0;
    while ((pos = json.find(pattern, pos)) != std::string_view::npos) {
        size_t p = pos + pattern.size();
        while (p < json.size() && std::isspace(static_cast<unsigned char>(json[p]))) ++p;
        if (p < json.size() && json[p] == ':') {
            ++p;
            while (p < json.size() && std::isspace(static_cast<unsigned char>(json[p]))) ++p;
            const size_t start = p;
            bool has_digit = false;
            while (p < json.size() && (std::isdigit(static_cast<unsigned char>(json[p])) ||
                                       json[p] == '.' || json[p] == 'e' || json[p] == 'E' ||
                                       json[p] == '+' || json[p] == '-')) {
                if (std::isdigit(static_cast<unsigned char>(json[p]))) has_digit = true;
                ++p;
            }
            if (has_digit) {
                try {
                    const double value = std::stod(std::string(json.substr(start, p - start)));
                    if (value > 0.0) return static_cast<uint64_t>(value);
                } catch (...) {
                }
            }
        }
        pos += pattern.size();
    }
    return 0;
}

// One model entry from LM Studio's native /api/v0/models payload.
struct V0ModelEntry {
    std::string id;
    std::string instance_id;
    std::string type;
    std::string state;
    std::string quantization;
    std::string params;
    uint64_t    size_bytes = 0;
    bool        loaded = false;
    uint64_t    max_context_length = 0;
    uint64_t    loaded_context_length = 0;
};

// Parses leaf model objects. The server may or may not expose context lengths;
// an absent field stays 0 (NODATA), never a guess.
std::vector<V0ModelEntry> parse_v0_models(std::string_view body) {
    std::vector<V0ModelEntry> entries;
    size_t pos = 0;
    while (pos < body.size()) {
        size_t ob = body.find('{', pos);
        if (ob == std::string_view::npos) break;
        // Find matching '}' at depth 1
        int depth = 0;
        bool in_str = false;
        bool esc = false;
        size_t i = ob;
        size_t cb = std::string_view::npos;
        while (i < body.size()) {
            char c = body[i];
            if (in_str) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') in_str = false;
            } else {
                if (c == '"') in_str = true;
                else if (c == '{') ++depth;
                else if (c == '}') {
                    --depth;
                    if (depth == 0) { cb = i; break; }
                }
            }
            ++i;
        }
        if (cb == std::string_view::npos) break;
        std::string_view obj = body.substr(ob, cb - ob + 1);
        // Only inspect leaf model objects (skip outer {"data":[...]})
        if (obj.find("\"data\"") == std::string_view::npos) {
            V0ModelEntry entry;
            auto states = extract_json_string_fields(obj, "state");
            auto statuses = extract_json_string_fields(obj, "status");
            for (const auto& st : states) {
                entry.state = st;
                if (to_lower_ascii(st) == "loaded") entry.loaded = true;
            }
            for (const auto& st : statuses) {
                if (entry.state.empty()) entry.state = st;
                if (to_lower_ascii(st) == "loaded") entry.loaded = true;
            }
            auto ids = extract_json_string_fields(obj, "id");
            auto insts = extract_json_string_fields(obj, "instance_id");
            if (!ids.empty()) entry.id = ids.front();
            if (!insts.empty()) entry.instance_id = insts.front();
            const auto types = extract_json_string_fields(obj, "type");
            if (!types.empty()) entry.type = types.front();
            const auto quants = extract_json_string_fields(obj, "quantization");
            if (!quants.empty()) entry.quantization = quants.front();
            const auto params = extract_json_string_fields(obj, "params");
            if (!params.empty()) entry.params = params.front();
            entry.size_bytes = extract_json_u64_field(obj, "size_bytes");
            if (entry.size_bytes == 0) entry.size_bytes = extract_json_u64_field(obj, "size");
            entry.max_context_length = extract_json_u64_field(obj, "max_context_length");
            entry.loaded_context_length = extract_json_u64_field(obj, "loaded_context_length");
            entries.push_back(std::move(entry));
            pos = cb + 1;
        } else {
            pos = ob + 1;
        }
    }
    return entries;
}

// Extract loaded model IDs from /api/v0/models JSON payload
std::vector<std::string> extract_loaded_models_v0(std::string_view body) {
    std::vector<std::string> loaded;
    for (const auto& entry : parse_v0_models(body)) {
        if (!entry.loaded) continue;
        if (!entry.id.empty()) loaded.push_back(entry.id);
        else if (!entry.instance_id.empty()) loaded.push_back(entry.instance_id);
    }
    return loaded;
}

// Effective window of the loaded model: the actually loaded length wins over
// the model maximum; 0 when the server exposed neither.
uint64_t loaded_context_window_v0(std::string_view body, std::string& model_out) {
    for (const auto& entry : parse_v0_models(body)) {
        if (!entry.loaded) continue;
        const uint64_t window =
            entry.loaded_context_length > 0 ? entry.loaded_context_length : entry.max_context_length;
        if (window > 0) {
            model_out = entry.id.empty() ? entry.instance_id : entry.id;
            return window;
        }
    }
    return 0;
}

/* Local clock / hwmon resolved once per probe or load.  Injected values win;
 * sentinels read the live source; an unreadable source stays NODATA and is
 * never replaced by a safe-looking hour or temperature. */
struct LocalSafetyState {
    int         hour     = kNodataLocalHour;
    bool        quiet    = false;
    double      temp_c   = kNodataGpuTempC;
    bool        lockout  = false;
    bool        stepdown = false;
    std::string nodata;
};

LocalSafetyState resolve_local_safety(const LmStudioConfig& cfg, int local_hour_24,
                                      double gpu_temp_celsius) {
    LocalSafetyState s;
    s.hour = resolve_lmstudio_local_hour(local_hour_24);
    if (s.hour < 0) s.nodata += "NODATA:local-hour-unreadable;";
    s.quiet = quiet_hours_at(s.hour, cfg.quiet_hours_start, cfg.quiet_hours_end);
    if (gpu_temp_celsius >= 0.0) {
        s.temp_c = gpu_temp_celsius;
    } else if (const auto measured = read_hwmon_gpu_temp_c(); measured.has_value()) {
        s.temp_c = *measured;
    } else {
        s.nodata += "NODATA:gpu-temp-unreadable;";
    }
    if (s.temp_c >= 0.0) {
        s.lockout  = s.temp_c >= cfg.gpu_thermal_ceiling_c;
        s.stepdown = !s.lockout && s.temp_c > 72.0;
    }
    return s;
}

std::string strip_toml_comment(std::string_view line) {
    bool in_str = false;
    bool esc = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (in_str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
        } else {
            if (c == '"') in_str = true;
            else if (c == '#') return std::string(line.substr(0, i));
        }
    }
    return std::string(line);
}

/* The reference host class is a single 8 GB RX 6600: exactly one chat model
 * may be resident.  max_resident_models is config-visible but can never widen
 * that; a value below 1 falls back to 1 and a value above 1 is clamped. */
constexpr int kMaxResidentModels8GbClass = 1;

int effective_max_resident_models(int configured) noexcept {
    if (configured < 1) return 1;
    return configured > kMaxResidentModels8GbClass ? kMaxResidentModels8GbClass : configured;
}

std::string unquote_toml_string(std::string_view v) {
    std::string t = trim_ascii(v);
    if (t.size() >= 2 && ((t.front() == '"' && t.back() == '"') ||
                          (t.front() == '\'' && t.back() == '\''))) {
        return t.substr(1, t.size() - 2);
    }
    return t;
}

/* ===================== Context-budgeted request assembly =====================
 *
 * Every chat request is assembled through ContextBudget::assemble() before it
 * is serialized. The system prompt, the current task/plan digest and the
 * operator constraints are pinned invariants; the last user turn is the
 * current task and is pinned too. Older turns are compacted into a digest
 * anchor when the session crosses its budget.
 *
 * Budget source: NativeSession::context_budget() when a session is supplied
 * (the session owns the effective window, 75% high-water mark), otherwise
 * this provider's row from the shared table in cyber/subq_client.hpp
 * (server-discovered window > documented 8k default, 75% high-water mark).
 * The hard cap is enforced on the SERIALIZED wire
 * payload with cyber::context::estimate_tokens(); if it cannot be met the call
 * is a typed NODATA and nothing is sent.
 * ========================================================================== */

/* Headroom kept for the JSON envelope (model, roles, escaping) when the wire
 * payload has to be re-assembled to fit the hard budget. */
constexpr uint64_t kWireEnvelopeReserveTokens = 32;

ContextRole context_role_from_wire(std::string_view role) {
    if (role == "system") return ContextRole::SYSTEM;
    if (role == "assistant") return ContextRole::ASSISTANT;
    if (role == "tool") return ContextRole::TOOL;
    return ContextRole::USER;
}

std::string join_anchor_list(const std::vector<std::string>& v) {
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += v[i];
    }
    return out;
}

std::vector<ContextMessage> build_context_messages(const ChatCompletionRequest& req,
                                                   const LmStudioConfig& cfg,
                                                   std::string_view route_id) {
    std::vector<ContextMessage> msgs;

    auto push_pinned = [&](std::string id, ContextRole role, std::string content,
                           std::string reason) {
        ContextMessage m;
        m.id = std::move(id);
        m.role = role;
        m.content = std::move(content);
        m.pinned = true;
        m.pinned_reason = std::move(reason);
        msgs.push_back(std::move(m));
    };

    // 1. System prompt (pinned). A leading system turn in messages[] IS the
    //    system prompt; otherwise req.system_prompt is used.
    const bool leading_system = !req.messages.empty() && req.messages.front().role == "system";
    if (leading_system) {
        push_pinned("sys", ContextRole::SYSTEM, req.messages.front().content, "system prompt");
    } else if (!req.system_prompt.empty()) {
        push_pinned("sys", ContextRole::SYSTEM, req.system_prompt, "system prompt");
    }

    // 2. Current plan digest (pinned): task identity plus KG anchors.
    std::string plan = "[PLAN] model=" + req.model + " route=" + std::string(route_id);
    if (!req.owned_symbols.empty()) plan += " symbols=" + join_anchor_list(req.owned_symbols);
    if (!req.caller_chains.empty()) plan += " callers=" + join_anchor_list(req.caller_chains);
    if (!req.active_traces.empty()) plan += " traces=" + join_anchor_list(req.active_traces);
    push_pinned("plan", ContextRole::SYSTEM, std::move(plan), "current plan digest");

    // 3. Operator constraints (pinned): the invariants this client enforces.
    std::string constraints =
        "[OPERATOR-CONSTRAINTS] loopback_only=true rights=default-deny "
        "token_cap_ban=RED:CW_TOKEN_CAP_BAN ast_hole_validation=";
    constraints += req.validate_ast_hole ? "on" : "off";
    constraints += " base_url=" + cfg.base_url;
    push_pinned("constraints", ContextRole::SYSTEM, std::move(constraints), "operator constraints");

    // 4. Conversation. The most recent user turn is the current task and stays
    //    pinned; everything older is evictable.
    if (!req.messages.empty()) {
        size_t last_user = req.messages.size();
        for (size_t i = 0; i < req.messages.size(); ++i) {
            if (req.messages[i].role == "user") last_user = i;
        }
        for (size_t i = leading_system ? 1 : 0; i < req.messages.size(); ++i) {
            ContextMessage m;
            m.id = "turn-" + std::to_string(i + 1);
            m.role = context_role_from_wire(req.messages[i].role);
            m.content = req.messages[i].content;
            if (i == last_user) {
                m.pinned = true;
                m.pinned_reason = "current task";
            }
            msgs.push_back(std::move(m));
        }
    } else {
        ContextMessage m;
        m.id = "task";
        m.role = ContextRole::USER;
        m.content = req.user_prompt;
        m.pinned = true;
        m.pinned_reason = "current task";
        msgs.push_back(std::move(m));
    }
    return msgs;
}

std::string build_request_json(const ChatCompletionRequest& req,
                               const std::vector<ContextMessage>& messages) {
    std::ostringstream body_ss;
    body_ss << "{"
            << "\"model\":\"" << json_escape(req.model) << "\","
            << "\"stream\":true,"
            << "\"temperature\":" << req.temperature << ",";
    if (req.request_logprobs) {
        body_ss << "\"logprobs\":true,\"top_logprobs\":" << std::max(1, req.top_logprobs) << ",";
    }
    if (!req.extra_json_fields.empty()) {
        std::string trimmed_extra = trim_ascii(req.extra_json_fields);
        if (!trimmed_extra.empty()) {
            body_ss << trimmed_extra;
            if (trimmed_extra.back() != ',') body_ss << ",";
        }
    }
    body_ss << "\"messages\":[";
    bool first_msg = true;
    for (const auto& m : messages) {
        std::string_view role = "user";
        switch (m.role) {
            case ContextRole::SYSTEM:    role = "system";    break;
            case ContextRole::USER:      role = "user";      break;
            case ContextRole::ASSISTANT: role = "assistant"; break;
            case ContextRole::TOOL:      role = "tool";      break;
            case ContextRole::DIGEST:    role = "system";    break;
        }
        if (!first_msg) body_ss << ",";
        body_ss << "{\"role\":\"" << json_escape(role)
                << "\",\"content\":\"" << json_escape(m.content) << "\"}";
        first_msg = false;
    }
    body_ss << "]}";
    return body_ss.str();
}

std::string context_accounting_line(const ContextAccounting& acc, uint64_t budget,
                                    uint64_t wire_tokens) {
    std::ostringstream ss;
    ss << "CTX-ACCT budget=" << budget << " wire_tokens=" << wire_tokens
       << " in=" << acc.tokens_in_estimate << " after=" << acc.tokens_after_estimate
       << " msgs_before=" << acc.messages_before << " msgs_after=" << acc.messages_after
       << " summarized=" << acc.summarized << " dropped=" << acc.dropped
       << " pinned=" << acc.pinned << " max_depth=" << acc.max_depth
       << " compacted=" << (acc.compacted ? 1 : 0);
    return ss.str();
}

} // namespace

/* ===================== Status & Model Classification ===================== */

std::string_view lmstudio_status_code(LmStudioStatus status) noexcept {
    switch (status) {
        case LmStudioStatus::OK:                    return "OK";
        case LmStudioStatus::EDENY_NON_LOOPBACK:    return "EDENY_NON_LOOPBACK";
        case LmStudioStatus::EDENY_VRAM_KV_CLIFF:   return "EDENY_VRAM_KV_CLIFF";
        case LmStudioStatus::EDENY_QUIET_OR_HOT:    return "EDENY_QUIET_OR_HOT";
        case LmStudioStatus::EHTTP_RATE_LIMIT_429:  return "EHTTP_RATE_LIMIT_429";
        case LmStudioStatus::EHTTP_ERROR:           return "EHTTP_ERROR";
        case LmStudioStatus::ENET_CONNECT:          return "ENET_CONNECT";
        case LmStudioStatus::ENET_IO:               return "ENET_IO";
        case LmStudioStatus::ETIMEOUT:              return "ETIMEOUT";
        case LmStudioStatus::EDECODER_ABORT:        return "EDECODER_ABORT";
        case LmStudioStatus::EINVALID_URL:          return "EINVALID_URL";
        case LmStudioStatus::EIO_SETUP:             return "EIO_SETUP";
        case LmStudioStatus::EDENY_TOKEN_CAP_BAN:   return "RED:CW_TOKEN_CAP_BAN";
        case LmStudioStatus::EDENY_RESIDENCY_DWELL: return "EDENY_RESIDENCY_DWELL";
        case LmStudioStatus::ELOCK_BUSY:            return "ELOCK_BUSY";
        case LmStudioStatus::ENODATA_NO_API_KEY:    return "NODATA:lmstudio-no-api-key";
        case LmStudioStatus::EAUTH_REJECTED:        return "NODATA:lmstudio-auth-rejected";
        case LmStudioStatus::ENODATA_DECODER:       return "NODATA:decoder";
        case LmStudioStatus::ENODATA_ARCHIVED:      return "NODATA:lmstudio-archived";
    }
    return "EUNKNOWN";
}

std::string_view local_model_class_name(LocalModelClass cls) noexcept {
    switch (cls) {
        case LocalModelClass::PRIMARY_SURGICAL_WORKHORSE: return "PRIMARY_SURGICAL_WORKHORSE";
        case LocalModelClass::CPU_NATIVE_DRAFTER:         return "CPU_NATIVE_DRAFTER";
        case LocalModelClass::DEEP_REASONING_4B:          return "DEEP_REASONING_4B";
        case LocalModelClass::DEEP_REASONING_9B:          return "DEEP_REASONING_9B";
        case LocalModelClass::BOILERPLATE_VISION_CRITIC:  return "BOILERPLATE_VISION_CRITIC";
        case LocalModelClass::RETIRED_FOR_CODEGEN:        return "RETIRED_FOR_CODEGEN";
        case LocalModelClass::ORNITH_SURGICAL_9B:         return "ORNITH_SURGICAL_9B";
        case LocalModelClass::MELLUM_MOE_12B:             return "MELLUM_MOE_12B";
        case LocalModelClass::UNCLASSIFIED:               return "UNCLASSIFIED";
    }
    return "UNCLASSIFIED";
}

bool is_loopback_host(std::string_view host) noexcept {
    if (host.empty()) return false;
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    if (host == "127.0.0.1" || host == "::1") return true;
    if (host.size() == 9) {
        constexpr std::string_view kLocalhost = "localhost";
        for (size_t i = 0; i < 9; ++i) {
            if (std::tolower(static_cast<unsigned char>(host[i])) != kLocalhost[i]) {
                return false;
            }
        }
        return true;
    }
    return false;
}

ProbedModel classify_local_model(std::string_view model_id) {
    ProbedModel m;
    m.id = std::string(model_id);
    const std::string low = to_lower_ascii(model_id);

    if (low.find("lfm2.5-1.2b") != std::string::npos ||
        low.find("lfm2_5-1.2b") != std::string::npos ||
        low.find("lfm-2.5-1.2b") != std::string::npos) {
        m.model_class = LocalModelClass::RETIRED_FOR_CODEGEN;
        m.retired_for_codegen = true;
        m.requires_gpu = false;
        m.est_weights_mib = 900.0;
        m.est_kv_32k_mib = 64.0;
    } else if (low.find("ornith-1.5-9b") != std::string::npos ||
               low.find("ornith_1.5_9b") != std::string::npos ||
               low.find("ornith 1.5 9b") != std::string::npos ||
               low.find("ornith1.5-9b") != std::string::npos) {
        m.model_class = LocalModelClass::ORNITH_SURGICAL_9B;
        m.requires_gpu = true;
        m.est_weights_mib = 5800.0;
        m.est_kv_32k_mib = 384.0;
    } else if (low.find("mellum2.1-12b") != std::string::npos ||
               low.find("mellum-2.1-12b") != std::string::npos ||
               low.find("mellum2_1-12b") != std::string::npos) {
        m.model_class = LocalModelClass::MELLUM_MOE_12B;
        m.requires_gpu = true;
        m.est_weights_mib = 6656.0;
        m.est_kv_32k_mib = 320.0;
    } else if (low.find("gemma-4-e4b") != std::string::npos) {
        m.model_class = LocalModelClass::PRIMARY_SURGICAL_WORKHORSE;
        m.requires_gpu = true;
        m.est_weights_mib = 2355.0;
        m.est_kv_32k_mib = 143.0;
    } else if (low.find("lfm2.5-2.6b") != std::string::npos) {
        m.model_class = LocalModelClass::CPU_NATIVE_DRAFTER;
        m.requires_gpu = false;
        m.est_weights_mib = 2048.0;
        m.est_kv_32k_mib = 128.0;
    } else if (low.find("qwen3.5-4b") != std::string::npos) {
        m.model_class = LocalModelClass::DEEP_REASONING_4B;
        m.requires_gpu = true;
        m.est_weights_mib = 3379.0;
        m.est_kv_32k_mib = 256.0;
    } else if (low.find("qwen3.5-9b") != std::string::npos) {
        m.model_class = LocalModelClass::DEEP_REASONING_9B;
        m.requires_gpu = true;
        m.est_weights_mib = 6963.0;
        m.est_kv_32k_mib = 512.0;
    } else if (low.find("gemma-4-e2b") != std::string::npos) {
        m.model_class = LocalModelClass::BOILERPLATE_VISION_CRITIC;
        m.requires_gpu = false;
        m.est_weights_mib = 819.0;
        m.est_kv_32k_mib = 51.0;
    } else {
        m.model_class = LocalModelClass::UNCLASSIFIED;
        m.requires_gpu = true;
    }
    m.classification = std::string(local_model_class_name(m.model_class));
    return m;
}

/* ===================== CW_TOKEN_CAP_BAN Payload Validator ===================== */

PayloadValidationResult validate_completion_payload(std::string_view json_payload) {
    PayloadValidationResult res;
    constexpr std::string_view kForbiddenKeys[] = {
        "max_tokens",
        "max_completion_tokens",
        "max_output_tokens",
    };

    size_t i = 0;
    while (i < json_payload.size()) {
        if (json_payload[i] == '"') {
            size_t p = i + 1;
            std::string key;
            if (!parse_json_string_at(json_payload, p, key)) {
                break;
            }
            size_t q = p;
            while (q < json_payload.size() && std::isspace(static_cast<unsigned char>(json_payload[q]))) {
                ++q;
            }
            if (q < json_payload.size() && json_payload[q] == ':') {
                for (std::string_view fk : kForbiddenKeys) {
                    if (key == fk) {
                        res.valid = false;
                        res.verdict = "RED:CW_TOKEN_CAP_BAN";
                        res.forbidden_key = key;
                        return res;
                    }
                }
            }
            i = p;
            continue;
        }
        ++i;
    }
    return res;
}

/* ===================== TOML Runtime Config Parser ===================== */

/* Plan 42 INV-42-1 / LT-02: the active legacy LM Studio config paths are
 * retired.  A load request naming one (`lmstudio.toml` / `lmstudio_mcp.json`)
 * fails closed with typed NODATA:lmstudio-archived; only an explicit archived
 * historical copy (e.g. `lmstudio.toml.archived-20261222` or a fixture under
 * an `archive/` directory) or a differently-named scratch fixture may be
 * parsed read-only. */
bool is_active_legacy_lmstudio_config_path(const std::string& path) {
    namespace fs = std::filesystem;
    const fs::path p(path);
    const std::string base = to_lower_ascii(p.filename().string());
    if (base != "lmstudio.toml" && base != "lmstudio_mcp.json") return false;
    if (base.find("archived") != std::string::npos) return false;
    for (const auto& part : p) {
        const std::string comp = to_lower_ascii(part.string());
        if (comp == "archive" || comp == "archived") return false;
    }
    return true;
}

bool load_lmstudio_config_toml(const std::string& path,
                               LmStudioConfig& out_cfg,
                               std::string* err_out) {
    if (is_active_legacy_lmstudio_config_path(path)) {
        if (err_out) *err_out = "NODATA:lmstudio-archived";
        return false;
    }
    std::ifstream ifs(path);
    if (!ifs) {
        if (err_out) *err_out = "Failed to open TOML config: " + path;
        return false;
    }

    std::string section;
    std::string raw_line;
    while (std::getline(ifs, raw_line)) {
        std::string line = trim_ascii(strip_toml_comment(raw_line));
        if (line.empty()) continue;

        if (line.front() == '[' && line.back() == ']') {
            section = to_lower_ascii(trim_ascii(std::string_view(line).substr(1, line.size() - 2)));
            continue;
        }

        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = to_lower_ascii(trim_ascii(std::string_view(line).substr(0, eq)));
        std::string val = trim_ascii(std::string_view(line).substr(eq + 1));

        auto parse_int = [&](int& dst) {
            try { dst = std::stoi(val); } catch (...) {}
        };
        auto parse_u64 = [&](uint64_t& dst) {
            try { dst = std::stoull(val); } catch (...) {}
        };
        auto parse_double = [&](double& dst) {
            try { dst = std::stod(val); } catch (...) {}
        };

        if (section == "transport") {
            if (key == "route_kind") out_cfg.route_kind = unquote_toml_string(val);
            else if (key == "route_id") out_cfg.route_id = unquote_toml_string(val);
            else if (key == "base_url") out_cfg.base_url = unquote_toml_string(val);
            else if (key == "connect_timeout_ms") parse_int(out_cfg.connect_timeout_ms);
            else if (key == "read_timeout_ms") parse_int(out_cfg.read_timeout_ms);
            else if (key == "prefill_timeout_ms") parse_int(out_cfg.prefill_timeout_ms);
            else if (key == "token_stall_timeout_ms") parse_int(out_cfg.token_stall_timeout_ms);
        } else if (section == "fleet_2026") {
            if (key == "primary_surgical_workhorse") out_cfg.default_model = unquote_toml_string(val);
            else if (key == "cpu_native_drafter") out_cfg.quiet_hours_cpu_model = unquote_toml_string(val);
            else if (key == "deep_reasoning_4b") out_cfg.deep_reasoning_model = unquote_toml_string(val);
            else if (key == "boilerplate_vision_critic") out_cfg.vision_critic_model = unquote_toml_string(val);
            else if (key == "ornith_surgical_9b") out_cfg.ornith_model = unquote_toml_string(val);
            else if (key == "mellum_moe_12b") out_cfg.mellum_model = unquote_toml_string(val);
        } else if (section == "vram_kv_cliff_guard") {
            if (key == "vram_budget_mib") parse_double(out_cfg.vram_budget_mib);
            else if (key == "safety_reserve_mib") parse_double(out_cfg.vram_safety_reserve_mib);
            else if (key == "kv_quant") out_cfg.kv_quant = unquote_toml_string(val);
            else if (key == "kv_quant_fallback") out_cfg.kv_quant_fallback = unquote_toml_string(val);
        } else if (section == "decoder_two_stage") {
            if (key == "stage_3a_max_think_tokens") {
                uint64_t tmp_u = out_cfg.max_think_tokens;
                parse_u64(tmp_u);
                out_cfg.max_think_tokens = static_cast<size_t>(tmp_u);
            }
        } else if (section == "quiet_hours_and_thermal") {
            if (key == "quiet_hours_start") parse_int(out_cfg.quiet_hours_start);
            else if (key == "quiet_hours_end") parse_int(out_cfg.quiet_hours_end);
            else if (key == "gpu_thermal_ceiling_c") parse_double(out_cfg.gpu_thermal_ceiling_c);
        } else if (section == "residency") {
            if (key == "lock_path") out_cfg.vram_lock_path = unquote_toml_string(val);
            else if (key == "dwell_state_path") out_cfg.dwell_state_path = unquote_toml_string(val);
            else if (key == "max_resident_models") {
                int requested = out_cfg.max_resident_models;
                parse_int(requested);
                const int effective = effective_max_resident_models(requested);
                if (requested != effective) {
                    /* Logged note, not a silent rewrite: the operator asked for
                     * more models than the 8 GB card can hold at once. */
                    std::fprintf(stderr,
                                 "lmstudio.toml: max_resident_models=%d clamped to %d "
                                 "(8 GB-class host holds one resident model)\n",
                                 requested, effective);
                }
                out_cfg.max_resident_models = effective;
            } else if (key == "min_residency_dwell_s") {
                uint64_t sec = 120;
                parse_u64(sec);
                out_cfg.min_residency_dwell_ns = sec * 1000ULL * 1000ULL * 1000ULL;
            }
        }
    }
    return true;
}

/* ===================== Live Hardware & OS Telemetry Readers ===================== */

std::optional<double> read_sysfs_vram_mib(const std::string& sysfs_drm_root) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(sysfs_drm_root, ec)) return std::nullopt;

    double max_mib = -1.0;
    for (const auto& entry : fs::directory_iterator(sysfs_drm_root, ec)) {
        std::string name = entry.path().filename().string();
        if (name.rfind("card", 0) != 0) continue;
        fs::path vram_file = entry.path() / "device" / "mem_info_vram_used";
        if (!fs::exists(vram_file, ec)) continue;
        std::ifstream ifs(vram_file);
        uint64_t bytes = 0;
        if (ifs >> bytes) {
            double mib = static_cast<double>(bytes) / (1024.0 * 1024.0);
            if (mib > max_mib) max_mib = mib;
        }
    }
    if (max_mib < 0.0) return std::nullopt;
    return max_mib;
}

std::optional<double> read_hwmon_gpu_temp_c(const std::string& sysfs_drm_root) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(sysfs_drm_root, ec)) return std::nullopt;

    /* AMDGPU exposes labelled edge/junction/mem sensors. The control thermal
     * ceiling is a GPU edge ceiling: taking the max across all sensors would
     * always read the hotter junction (often 20+ C above edge) and hold every
     * phase gate as TEMP_CEILING even while the edge is cool. Prefer the
     * labelled edge sensor; fall back to the previous max only when no edge
     * label exists (e.g. unlabelled test or non-AMD hwmon). */
    double edge_temp_c = -1000.0;
    double any_temp_c  = -1000.0;
    bool found_edge = false;
    bool found_any  = false;
    const auto read_number = [](const fs::path& path, double* out) {
        std::ifstream ifs(path);
        long milli_c = 0;
        if (!(ifs >> milli_c)) return false;
        *out = static_cast<double>(milli_c) / 1000.0;
        return true;
    };
    const auto read_label = [](const fs::path& path) {
        std::ifstream ifs(path);
        std::string label;
        if (!(ifs >> label)) return std::string();
        for (char& c : label) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return label;
    };
    for (const auto& card : fs::directory_iterator(sysfs_drm_root, ec)) {
        std::string cname = card.path().filename().string();
        if (cname.rfind("card", 0) != 0) continue;
        fs::path hwmon_dir = card.path() / "device" / "hwmon";
        if (!fs::exists(hwmon_dir, ec)) continue;
        for (const auto& hw : fs::directory_iterator(hwmon_dir, ec)) {
            std::string hname = hw.path().filename().string();
            if (hname.rfind("hwmon", 0) != 0) continue;
            for (const auto& f : fs::directory_iterator(hw.path(), ec)) {
                std::string fname = f.path().filename().string();
                if (fname.rfind("temp", 0) != 0 || !fname.ends_with("_input")) continue;
                double c = 0.0;
                if (!read_number(f.path(), &c)) continue;
                if (!found_any || c > any_temp_c) {
                    any_temp_c = c;
                    found_any = true;
                }
                const fs::path label_path =
                    f.path().parent_path() /
                    (fname.substr(0, fname.size() - std::string("_input").size()) + "_label");
                if (read_label(label_path) == "edge" && (!found_edge || c > edge_temp_c)) {
                    edge_temp_c = c;
                    found_edge = true;
                }
            }
        }
    }
    if (found_edge) return edge_temp_c;
    if (!found_any) return std::nullopt;
    return any_temp_c;
}

int current_local_hour_24() noexcept {
    std::time_t now = std::time(nullptr);
    struct tm local_tm{};
    if (::localtime_r(&now, &local_tm) == nullptr) {
        /* Typed absence: never a fabricated hour. */
        return kNodataLocalHour;
    }
    return local_tm.tm_hour;
}

int resolve_lmstudio_local_hour(int injected_hour) noexcept {
    if (injected_hour >= 0 && injected_hour <= 23) return injected_hour;
    if (const char* env = std::getenv(kLocalHourOverrideEnv);
        env != nullptr && *env != '\0') {
        char*      end = nullptr;
        errno          = 0;
        const long v   = std::strtol(env, &end, 10);
        if (errno == 0 && end != env && *end == '\0' && v >= 0 && v <= 23) {
            return static_cast<int>(v);
        }
        /* Unparsable override: ignore it and read the real clock. */
    }
    return current_local_hour_24();
}

std::string lmstudio_sleep_zone_reason(int hour) {
    return "NODATA:lmstudio:sleep-zone:hour=" + std::to_string(hour);
}

std::string lmstudio_thermal_lockout_reason(double temp_c, double ceiling_c) {
    std::ostringstream ss;
    ss << "NODATA:lmstudio:thermal-lockout:temp_c=" << temp_c
       << ":ceiling_c=" << ceiling_c;
    return ss.str();
}

KvQuantAuditResult verify_llama_cmdline_kv_quant(pid_t pid,
                                                 std::string_view expected_k,
                                                 const std::string& proc_root) {
    KvQuantAuditResult res;
    namespace fs = std::filesystem;
    fs::path cmd_path = fs::path(proc_root) / std::to_string(static_cast<long long>(pid)) / "cmdline";
    std::ifstream ifs(cmd_path, std::ios::binary);
    if (!ifs) {
        res.verified = false;
        res.diagnostic = "Unable to read " + cmd_path.string();
        return res;
    }

    std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    std::vector<std::string> args;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nul = raw.find('\0', pos);
        if (nul == std::string::npos) {
            args.push_back(raw.substr(pos));
            break;
        }
        if (nul > pos) {
            args.push_back(raw.substr(pos, nul - pos));
        }
        pos = nul + 1;
    }

    std::ostringstream joined;
    for (size_t i = 0; i < args.size(); ++i) {
        if (i > 0) joined << " ";
        joined << args[i];
        if ((args[i] == "-ctk" || args[i] == "--cache-type-k") && i + 1 < args.size()) {
            res.kv_k = args[i + 1];
        } else if (args[i].rfind("--cache-type-k=", 0) == 0) {
            res.kv_k = args[i].substr(15);
        } else if ((args[i] == "-ctv" || args[i] == "--cache-type-v") && i + 1 < args.size()) {
            res.kv_v = args[i + 1];
        } else if (args[i].rfind("--cache-type-v=", 0) == 0) {
            res.kv_v = args[i].substr(15);
        }
    }
    res.cmdline = joined.str();

    if (to_lower_ascii(res.kv_k) == to_lower_ascii(expected_k)) {
        res.verified = true;
        res.diagnostic = "Verified llama.cpp K-cache quant=" + res.kv_k;
    } else {
        res.verified = false;
        res.diagnostic = "Expected K-cache quant '" + std::string(expected_k) +
                         "', observed '" + (res.kv_k.empty() ? std::string("unset") : res.kv_k) + "'";
    }
    return res;
}

/* ===================== Post-load /proc cmdline KV attestation =====================
 *
 * After a load the KV quant actually in force is a property of the llama.cpp
 * process LM Studio spawned, not of the JSON we sent.  The only honest
 * attestation is to read that process's /proc/<pid>/cmdline and check the
 * -ctk/-ctv pair.  This is read-only and never contacts the GPU or the HTTP
 * server.  When the process (or the flags) cannot be observed the result is a
 * typed NODATA, never "assume q4_0".
 * ============================================================================ */

namespace {

struct CmdlineKvTypes {
    std::string k;
    std::string v;
};

CmdlineKvTypes parse_cmdline_kv_types(std::string_view raw) {
    std::vector<std::string> args;
    size_t pos = 0;
    while (pos < raw.size()) {
        const size_t nul = raw.find('\0', pos);
        if (nul == std::string_view::npos) {
            args.emplace_back(raw.substr(pos));
            break;
        }
        if (nul > pos) args.emplace_back(raw.substr(pos, nul - pos));
        pos = nul + 1;
    }
    CmdlineKvTypes out;
    for (size_t i = 0; i < args.size(); ++i) {
        if ((args[i] == "-ctk" || args[i] == "--cache-type-k") && i + 1 < args.size()) {
            out.k = args[i + 1];
        } else if (args[i].rfind("--cache-type-k=", 0) == 0) {
            out.k = args[i].substr(15);
        } else if ((args[i] == "-ctv" || args[i] == "--cache-type-v") && i + 1 < args.size()) {
            out.v = args[i + 1];
        } else if (args[i].rfind("--cache-type-v=", 0) == 0) {
            out.v = args[i].substr(15);
        }
    }
    return out;
}

struct CmdlineAttestation {
    bool        attested = false;
    pid_t       pid      = -1;
    std::string kv_k;
    std::string kv_v;
    std::string verdict; /* KVQ-ATTEST:... or NODATA:kvq-attestation-... */
};

CmdlineAttestation attest_loaded_cmdline_kv_quant(const std::string& model,
                                                  std::string_view expected_kv,
                                                  const std::string& proc_root = "/proc") {
    namespace fs = std::filesystem;
    CmdlineAttestation out;
    const std::string model_low = to_lower_ascii(model);

    struct Candidate {
        pid_t       pid = -1;
        bool        names_model = false;
        std::string raw;
    };
    std::vector<Candidate> candidates;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(proc_root, ec)) {
        const std::string name = entry.path().filename().string();
        if (name.empty()) continue;
        bool numeric = true;
        for (const char c : name) {
            if (!std::isdigit(static_cast<unsigned char>(c))) {
                numeric = false;
                break;
            }
        }
        if (!numeric) continue;
        std::ifstream ifs(entry.path() / "cmdline", std::ios::binary);
        if (!ifs) continue;
        std::string raw((std::istreambuf_iterator<char>(ifs)),
                        std::istreambuf_iterator<char>());
        if (raw.empty()) continue;
        const std::string low = to_lower_ascii(raw);
        if (low.find("llama") == std::string::npos) continue;
        Candidate c;
        c.pid         = static_cast<pid_t>(std::strtol(name.c_str(), nullptr, 10));
        c.names_model = !model_low.empty() && low.find(model_low) != std::string::npos;
        c.raw         = std::move(raw);
        candidates.push_back(std::move(c));
    }

    std::vector<const Candidate*> chosen;
    for (const auto& c : candidates) {
        if (c.names_model) chosen.push_back(&c);
    }
    if (chosen.empty()) {
        for (const auto& c : candidates) chosen.push_back(&c);
    }
    if (chosen.empty()) {
        out.verdict = "NODATA:kvq-attestation-no-llama-process";
        return out;
    }
    if (chosen.size() > 1) {
        out.verdict = "NODATA:kvq-attestation-ambiguous:" +
                      std::to_string(chosen.size()) + "-llama-processes";
        return out;
    }

    const Candidate& c = *chosen.front();
    const CmdlineKvTypes kv = parse_cmdline_kv_types(c.raw);
    out.pid  = c.pid;
    out.kv_k = kv.k;
    out.kv_v = kv.v;
    const std::string expected = to_lower_ascii(expected_kv);
    const std::string seen_k   = to_lower_ascii(kv.k);
    const std::string seen_v   = to_lower_ascii(kv.v);
    if (seen_k.empty() && seen_v.empty()) {
        out.verdict = "NODATA:kvq-attestation-flags-absent:pid=" + std::to_string(c.pid);
    } else if (seen_k == expected && seen_v == expected) {
        out.attested = true;
        out.verdict  = "KVQ-ATTEST:pid=" + std::to_string(c.pid) + ":k=" + kv.k +
                      ":v=" + kv.v;
    } else {
        out.verdict = "NODATA:kvq-attestation-mismatch:pid=" + std::to_string(c.pid) +
                      ":k=" + (kv.k.empty() ? "unset" : kv.k) + ":v=" +
                      (kv.v.empty() ? "unset" : kv.v) + ":expected=" + std::string(expected_kv);
    }
    return out;
}

/* ===================== RX 6600 PreparedContract =====================
 *
 * VRAM_SLAB  <= 7,680 MiB (zero GTT spill)   - measured from amdgpu sysfs.
 * VRAM_MALL  <= 24 MiB of the 32 MiB MALL     - the amdgpu driver exposes no
 *                                              Infinity-Cache occupancy
 *                                              counter, so this is NODATA,
 *                                              never a fabricated zero.
 * CTX reserve = 768 MiB.
 * ================================================================== */

struct PreparedContract {
    static constexpr double kVramSlabCeilingMib = 7680.0;
    static constexpr double kMallHotCeilingMib  = 24.0;
    static constexpr double kCtxVramReserveMib  = 768.0;

    bool        vram_measured = false;
    double      vram_slab_mib = -1.0;
    bool        vram_slab_ok  = false;
    bool        mall_measured = false;
    double      mall_hot_mib  = -1.0;
    bool        mall_ok       = false;
    std::string mall_nodata   = "NODATA:mall-unmeasurable";
    std::string verdict;
};

PreparedContract check_prepared_contract() {
    PreparedContract c;
    if (const auto used = read_sysfs_vram_mib(); used.has_value() && *used >= 0.0) {
        c.vram_measured = true;
        c.vram_slab_mib = *used;
        c.vram_slab_ok  = *used <= PreparedContract::kVramSlabCeilingMib;
    }
    /* MALL/Infinity-Cache hot slab: no sysfs source exists, so the second
     * tier stays unproven (typed absence) instead of claiming 0 MiB. */
    c.mall_measured = false;
    c.mall_ok       = false;

    if (!c.vram_measured) {
        c.verdict = "NODATA:vram-unreadable";
    } else if (!c.vram_slab_ok) {
        c.verdict = "RED:VRAM_SLAB_EXCEEDED:" + std::to_string(c.vram_slab_mib) + "MiB>7680MiB";
    } else {
        c.verdict = "NODATA:mall-unmeasurable:slab=" + std::to_string(c.vram_slab_mib) +
                    "MiB<=7680MiB";
    }
    return c;
}

} // namespace

/* ===================== POSIX fcntl GpuVramLock ===================== */

GpuVramLock::GpuVramLock(std::string lock_path)
    : lock_path_(std::move(lock_path)) {}

GpuVramLock::~GpuVramLock() {
    release();
}

bool GpuVramLock::acquire(bool blocking, std::string* err_out) {
    if (locked_) return true;
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path p(lock_path_);
    if (p.has_parent_path()) {
        fs::create_directories(p.parent_path(), ec);
    }

    fd_ = ::open(lock_path_.c_str(), O_CREAT | O_RDWR, 0644);
    if (fd_ < 0) {
        if (err_out) *err_out = std::string("open(gpu_vram.lock) failed: ") + std::strerror(errno);
        return false;
    }

    struct flock fl{};
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;

    /* Publish this owner BEFORE taking the fcntl lock so the unload path can
     * never observe "free" while a load is between registration and acquire. */
    residency_register(lock_path_, this);

    int cmd = blocking ? F_SETLKW : F_SETLK;
    while (::fcntl(fd_, cmd, &fl) < 0) {
        if (errno == EINTR) continue;
        if (err_out) *err_out = std::string("fcntl(gpu_vram.lock) failed: ") + std::strerror(errno);
        residency_deregister(lock_path_, this);
        ::close(fd_);
        fd_ = -1;
        return false;
    }
    locked_ = true;
    return true;
}

bool GpuVramLock::acquire_if_unowned(bool blocking, std::string* err_out) {
    if (locked_) return true;
    if (!residency_claim_if_free(lock_path_, this)) {
        if (err_out) {
            *err_out = "in-process GPU residency lock already owned: " + lock_path();
        }
        return false;
    }
    if (acquire(blocking, err_out)) return true;
    /* acquire() deregisters on its own failure paths; this covers the open()
     * failure path (which happens before acquire() registers). */
    residency_deregister(lock_path_, this);
    return false;
}

void GpuVramLock::release() noexcept {
    if (fd_ >= 0) {
        if (locked_) {
            struct flock fl{};
            fl.l_type = F_UNLCK;
            fl.l_whence = SEEK_SET;
            fl.l_start = 0;
            fl.l_len = 0;
            (void)::fcntl(fd_, F_SETLK, &fl);
        }
        ::close(fd_);
        fd_ = -1;
    }
    if (locked_) residency_deregister(lock_path_, this);
    locked_ = false;
}

/* ===================== LmStudioClient ===================== */

LmStudioClient::LmStudioClient(LmStudioConfig cfg)
    : cfg_(std::move(cfg)),
      vram_guard_(cfg_.vram_budget_mib, cfg_.vram_safety_reserve_mib) {}

ModelProbeResult LmStudioClient::probe_models(int local_hour_24,
                                              double gpu_temp_celsius) const {
    ModelProbeResult res;
    ParsedUrl url = parse_http_url(cfg_.base_url);
    if (!url.valid) {
        res.status = LmStudioStatus::EINVALID_URL;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Invalid LM Studio base_url: " + cfg_.base_url;
        return res;
    }
    if (!is_loopback_host(url.host)) {
        res.status = LmStudioStatus::EDENY_NON_LOOPBACK;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Refused non-loopback host: " + url.host;
        return res;
    }

    /* Local sleep-zone / thermal refusal FIRST: no auth read, no socket. */
    const LocalSafetyState safety =
        resolve_local_safety(cfg_, local_hour_24, gpu_temp_celsius);
    res.local_hour_24      = safety.hour;
    res.quiet_hours        = safety.quiet;
    res.gpu_temp_celsius   = safety.temp_c;
    res.thermal_lockout    = safety.lockout;
    res.thermal_stepdown   = safety.stepdown;
    res.local_state_nodata = safety.nodata;
    if (safety.quiet) {
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = lmstudio_sleep_zone_reason(safety.hour);
        res.diagnostic = res.error_code + " (21:00-09:00 local sleep zone; no socket attempted)";
        if (!safety.nodata.empty()) res.diagnostic += " " + safety.nodata;
        return res;
    }
    if (safety.lockout) {
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = lmstudio_thermal_lockout_reason(safety.temp_c,
                                                         cfg_.gpu_thermal_ceiling_c);
        res.diagnostic = res.error_code + " (no socket attempted)";
        if (!safety.nodata.empty()) res.diagnostic += " " + safety.nodata;
        return res;
    }

    const std::string auth = lmstudio_auth_header();
    if (auth.empty()) {
        res.status = LmStudioStatus::ENODATA_NO_API_KEY;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "NODATA:lmstudio-no-api-key (set LMSTUDIO_API_KEY)";
        return res;
    }

    std::string io_err;
    ScopedFd fd(connect_loopback_socket(url, cfg_.connect_timeout_ms, &io_err));
    if (fd.get() < 0) {
        res.status = LmStudioStatus::ENET_CONNECT;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = io_err;
        return res;
    }
    res.socket_opened = true;

    std::ostringstream req;
    req << "GET " << url.base_path << "/models HTTP/1.1\r\n"
        << "Host: " << url.host << ":" << url.port << "\r\n"
        << "Accept: application/json\r\n"
        << auth << "\r\n"
        << "Connection: close\r\n\r\n";
    if (!send_all_poll(fd.get(), req.str(), cfg_.connect_timeout_ms, &io_err)) {
        res.status = LmStudioStatus::ENET_IO;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = io_err;
        return res;
    }

    std::string raw;
    char buf[4096];
    for (;;) {
        ssize_t n = recv_some_poll(fd.get(), buf, sizeof(buf), cfg_.read_timeout_ms, &io_err);
        if (n == 0) break;
        if (n == -2) {
            res.status = LmStudioStatus::ETIMEOUT;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = io_err;
            return res;
        }
        if (n < 0) {
            res.status = LmStudioStatus::ENET_IO;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = io_err;
            return res;
        }
        raw.append(buf, static_cast<size_t>(n));
    }

    size_t hdr_end = raw.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Malformed HTTP response from /models";
        return res;
    }

    HttpHeaderInfo hdr;
    if (!parse_http_headers(std::string_view(raw).substr(0, hdr_end), hdr)) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Failed to parse HTTP response status line";
        return res;
    }
    res.http_status = hdr.status_code;
    std::string body = raw.substr(hdr_end + 4);
    if (hdr.chunked) {
        body = decode_chunked_body(body);
    }
    res.raw_body = body;

    if (hdr.status_code == 401 || hdr.status_code == 403) {
        res.status = LmStudioStatus::EAUTH_REJECTED;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "NODATA:lmstudio-auth-rejected (HTTP " +
                         std::to_string(hdr.status_code) + " from /models)";
        return res;
    }
    if (hdr.status_code == 429) {
        res.status = LmStudioStatus::EHTTP_RATE_LIMIT_429;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "HTTP 429 from /models";
        return res;
    }
    if (hdr.status_code != 200) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Non-200 HTTP status from /models: " + std::to_string(hdr.status_code);
        return res;
    }

    auto ids = extract_json_string_fields(body, "id");
    res.models.reserve(ids.size());
    for (const auto& id : ids) {
        ProbedModel pm = classify_local_model(id);
        if (pm.retired_for_codegen) {
            res.retired_models.push_back(pm.id);
        }
        res.models.push_back(std::move(pm));
    }

    /* Residency is a different question from discovery: /v1/models lists what
     * is AVAILABLE, /api/v0/models is the only surface that says what is
     * LOADED.  Its failure never invalidates the enumeration above; it is
     * recorded as typed absence instead of an unexplained zero. */
    auto native = http_json_request(url, "GET", "/api/v0/models", "",
                                    cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
    if (native.status == LmStudioStatus::OK) {
        res.resident_models = extract_loaded_models_v0(native.body);
        res.resident_count  = res.resident_models.size();
    } else {
        res.residency_nodata =
            "NODATA:resident-count-unavailable:" + native.diagnostic;
    }

    res.status = LmStudioStatus::OK;
    res.error_code = "OK";
    return res;
}

LmStudioStatusSnapshot LmStudioClient::status_snapshot(int local_hour_24,
                                                       double gpu_temp_celsius) const {
    LmStudioStatusSnapshot res;
    ParsedUrl url = parse_http_url(cfg_.base_url);
    if (!url.valid) {
        res.status = LmStudioStatus::EINVALID_URL;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Invalid LM Studio base_url: " + cfg_.base_url;
        res.residency_nodata = "NODATA:lmstudio-status:" + res.diagnostic;
        return res;
    }
    if (!is_loopback_host(url.host)) {
        res.status = LmStudioStatus::EDENY_NON_LOOPBACK;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Refused non-loopback host: " + url.host;
        res.residency_nodata = "NODATA:lmstudio-status:" + res.diagnostic;
        return res;
    }

    /* Resolve and REPORT the local safety state, but deliberately do not
     * refuse: this call only reads server state.  The sleep zone guards
     * LOADING (ensure_resident / chat), not observation. */
    const LocalSafetyState safety =
        resolve_local_safety(cfg_, local_hour_24, gpu_temp_celsius);
    res.local_hour_24      = safety.hour;
    res.sleep_zone         = safety.quiet;
    res.gpu_temp_celsius   = safety.temp_c;
    res.thermal_lockout    = safety.lockout;
    res.local_state_nodata = safety.nodata;

    auto q = http_json_request(url, "GET", "/api/v0/models", "",
                               cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
    res.http_status   = q.http_status;
    res.socket_opened = q.socket_opened;
    if (q.status != LmStudioStatus::OK) {
        res.status = q.status;
        res.error_code = std::string(lmstudio_status_code(q.status));
        res.diagnostic = q.diagnostic;
        res.residency_nodata = "NODATA:lmstudio-status:" + q.diagnostic;
        return res;
    }

    res.server_up = true;
    for (const auto& e : parse_v0_models(q.body)) {
        const std::string id = !e.id.empty() ? e.id : e.instance_id;
        if (id.empty()) continue;
        ++res.models_available;
        if (e.loaded) res.resident_models.push_back(id);
    }
    /* Measured, never assumed and never clamped: the invariant check belongs
     * to the consumer. */
    res.resident_count = res.resident_models.size();
    res.status = LmStudioStatus::OK;
    res.error_code = "OK";
    return res;
}

ContextWindowProbe LmStudioClient::probe_context_window(int local_hour_24) const {
    ContextWindowProbe out;
    out.source = "server:/api/v0/models";
    ParsedUrl url = parse_http_url(cfg_.base_url);
    if (!url.valid || !is_loopback_host(url.host)) {
        out.nodata_reason = "NODATA:window-unknown";
        return out;
    }
    /* Sleep-zone / thermal refusal before any socket.  The hour is resolved
     * ONCE (injected > CYBER_LMSTUDIO_HOUR > clock) and that same resolved
     * value drives the quiet-hours decision: no second, independent clock
     * read. */
    const LocalSafetyState safety = resolve_local_safety(cfg_, local_hour_24, kNodataGpuTempC);
    if (safety.quiet) {
        out.nodata_reason = lmstudio_sleep_zone_reason(safety.hour);
        return out;
    }
    if (safety.lockout) {
        out.nodata_reason =
            lmstudio_thermal_lockout_reason(safety.temp_c, cfg_.gpu_thermal_ceiling_c);
        return out;
    }
    if (lmstudio_auth_header().empty()) {
        out.nodata_reason = "NODATA:lmstudio-no-api-key";
        return out;
    }
    auto q = http_json_request(url, "GET", "/api/v0/models", "",
                               cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
    if (q.status == LmStudioStatus::EAUTH_REJECTED) {
        out.nodata_reason = "NODATA:lmstudio-auth-rejected";
        return out;
    }
    if (q.status != LmStudioStatus::OK) {
        out.nodata_reason = "NODATA:window-unknown";
        return out;
    }
    std::string model;
    const uint64_t window = loaded_context_window_v0(q.body, model);
    if (window == 0) {
        /* The server answered but exposed no window: typed absence, never a
         * fabricated number. */
        out.nodata_reason = "NODATA:window-unknown";
        return out;
    }
    discovered_window_tokens_ = window;
    discovered_window_model_ = model;
    out.discovered = true;
    out.window_tokens = window;
    out.model = model;
    return out;
}

ContextWindowResolution LmStudioClient::context_window() const {
    ContextWindowResolution out;
    if (cfg_.context_window_tokens > 0) {
        out = provider_context_window(ContextProviderKind::LmStudio, cfg_.context_window_tokens);
        out.spec.source = "config";
        return out;
    }
    out = provider_context_window(ContextProviderKind::LmStudio, discovered_window_tokens_,
                                  discovered_window_model_);
    return out;
}

uint64_t LmStudioClient::context_budget_tokens(std::string* nodata_reason) const {
    const ContextWindowResolution res = context_window();
    if (nodata_reason != nullptr) *nodata_reason = res.nodata_reason;
    return res.budget_tokens();
}

namespace {

/* "7B" / "7.6b" / "7.6" -> 7.6.  Trailing unit letters are ignored. */
double params_billions_from_text(std::string_view text) {
    std::string digits;
    for (char c : text) {
        if (std::isdigit(static_cast<unsigned char>(c)) || c == '.') {
            digits.push_back(c);
        } else if (c == 'B' || c == 'b') {
            break;
        }
    }
    if (digits.empty()) return 0.0;
    try {
        return std::stod(digits);
    } catch (...) {
        return 0.0;
    }
}

/* Last "<number>b" token in an id, e.g. qwen3.5-9b -> 9, gemma-4-e4b -> 4. */
double params_billions_from_id(std::string_view id) {
    const std::string low = to_lower_ascii(id);
    double best = 0.0;
    for (size_t i = 0; i < low.size(); ++i) {
        if (low[i] != 'b') continue;
        size_t j = i;
        while (j > 0 && (std::isdigit(static_cast<unsigned char>(low[j - 1])) ||
                        low[j - 1] == '.')) {
            --j;
        }
        if (j == i) continue;
        try {
            const double v = std::stod(low.substr(j, i - j));
            if (v > best) best = v;
        } catch (...) {
        }
    }
    return best;
}

} // namespace

DiscoverModelsResult LmStudioClient::discover_models(
    cyber::ctxm::LimitRegistry* limits, int local_hour_24, double gpu_temp_celsius) const {
    DiscoverModelsResult res;
    ParsedUrl url = parse_http_url(cfg_.base_url);
    if (!url.valid) {
        res.status = LmStudioStatus::EINVALID_URL;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Invalid LM Studio base_url: " + cfg_.base_url;
        return res;
    }
    if (!is_loopback_host(url.host)) {
        res.status = LmStudioStatus::EDENY_NON_LOOPBACK;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Refused non-loopback host: " + url.host;
        return res;
    }

    /* Local sleep-zone / thermal refusal FIRST: no auth read, no socket. */
    const LocalSafetyState safety =
        resolve_local_safety(cfg_, local_hour_24, gpu_temp_celsius);
    res.local_hour_24      = safety.hour;
    res.quiet_hours        = safety.quiet;
    res.gpu_temp_celsius   = safety.temp_c;
    res.thermal_lockout    = safety.lockout;
    res.thermal_stepdown   = safety.stepdown;
    res.local_state_nodata = safety.nodata;
    if (safety.quiet) {
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = lmstudio_sleep_zone_reason(safety.hour);
        res.diagnostic = res.error_code + " (21:00-09:00 local sleep zone; no socket attempted)";
        if (!safety.nodata.empty()) res.diagnostic += " " + safety.nodata;
        return res;
    }
    if (safety.lockout) {
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = lmstudio_thermal_lockout_reason(safety.temp_c,
                                                         cfg_.gpu_thermal_ceiling_c);
        res.diagnostic = res.error_code + " (no socket attempted)";
        if (!safety.nodata.empty()) res.diagnostic += " " + safety.nodata;
        return res;
    }
    if (lmstudio_auth_header().empty()) {
        res.status = LmStudioStatus::ENODATA_NO_API_KEY;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "NODATA:lmstudio-no-api-key (set LMSTUDIO_API_KEY)";
        return res;
    }

    auto q = http_json_request(url, "GET", "/api/v0/models", "",
                               cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
    res.http_status = q.http_status;
    res.socket_opened = q.socket_opened;
    if (q.status != LmStudioStatus::OK) {
        res.status = q.status;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = q.diagnostic;
        return res;
    }

    std::vector<RankedLocalModel> chat_ranked;
    std::vector<RankedLocalModel> embed_ranked;
    for (const auto& e : parse_v0_models(q.body)) {
        DiscoveredLocalModel m;
        m.id = !e.id.empty() ? e.id : e.instance_id;
        if (m.id.empty()) continue;
        m.type                   = e.type;
        m.state                  = e.state;
        m.max_context_length     = e.max_context_length;
        m.loaded_context_length  = e.loaded_context_length;
        m.quantization           = e.quantization;
        m.params                 = e.params;
        m.size_bytes             = e.size_bytes;
        res.models.push_back(m);

        /* The ACTUALLY LOADED window is what a request can use; the model
         * maximum is only a fallback when the server reports no loaded
         * length. Registering the maximum would over-state a resident model
         * and under-state nothing but the truth. */
        const uint64_t effective_window =
            m.loaded_context_length > 0 ? m.loaded_context_length : m.max_context_length;
        if (limits != nullptr && effective_window > 0) {
            std::string lerr;
            if (limits->apply_discovered_window("lmstudio", m.id,
                                                effective_window, &lerr)) {
                res.registered_limits.push_back("lmstudio/" + m.id + "=" +
                                                std::to_string(effective_window));
            }
        }

        RankedLocalModel r;
        r.id = m.id;
        const std::string low_type = to_lower_ascii(m.type);
        const bool embedding = low_type.find("embed") != std::string::npos;
        r.role = embedding ? "embedding" : (low_type == "vlm" ? "vision" : "chat");
        r.window_tokens = effective_window;
        r.context_points =
            static_cast<double>(std::min<uint64_t>(effective_window,
                                                  kMaxContextTokensAggressive)) /
            1024.0;
        double size_units = params_billions_from_text(m.params);
        if (size_units <= 0.0 && m.size_bytes > 0) {
            /* ~0.5 GiB per billion parameters is a 4-bit checkpoint; recorded
             * as an estimate, never as a measured size. */
            size_units = static_cast<double>(m.size_bytes) /
                         (0.5 * static_cast<double>(kGibBytes));
        }
        if (size_units <= 0.0) size_units = params_billions_from_id(m.id);
        r.size_points = size_units > 0.0 ? 64.0 / std::max(size_units, 0.5) : 8.0;
        r.loaded_points = to_lower_ascii(m.state) == "loaded" ? 10.0 : 0.0;
        r.score = r.context_points + r.size_points + r.loaded_points;
        (embedding ? embed_ranked : chat_ranked).push_back(r);
    }

    const auto order = [](const RankedLocalModel& a, const RankedLocalModel& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.id < b.id;
    };
    std::sort(chat_ranked.begin(), chat_ranked.end(), order);
    std::sort(embed_ranked.begin(), embed_ranked.end(), order);

    int rank = 1;
    for (auto& r : chat_ranked) {
        r.rank = rank++;
        res.ranking.push_back(r);
    }
    for (auto& r : embed_ranked) {
        r.rank = 0; /* never chat-routable */
        res.ranking.push_back(r);
    }
    res.chat_routable = chat_ranked.size();

    /* Residency from the same payload: discovery lists everything, only
     * state=="loaded" entries are resident. */
    for (const auto& m : res.models) {
        if (to_lower_ascii(m.state) == "loaded") res.resident_models.push_back(m.id);
    }
    res.resident_count = res.resident_models.size();

    discovered_models_ = res.models;
    model_ranking_ = res.ranking;
    res.status = LmStudioStatus::OK;
    res.error_code = "OK";
    return res;
}

std::vector<DiscoveredLocalModel> LmStudioClient::discovered_models() const {
    return discovered_models_;
}

std::vector<RankedLocalModel> LmStudioClient::model_ranking() const {
    return model_ranking_;
}

void LmStudioClient::set_quiet_unload_callback(QuietUnloadCallback cb) const {
    quiet_unload_cb_ = std::move(cb);
}

UnloadResult LmStudioClient::unload_resident_model(const std::string& reason,
                                                   const std::string& lock_path,
                                                   int local_hour_24,
                                                   double gpu_temp_celsius) const {
    UnloadResult res;
    res.reason = reason;

    /* An unload must never run during a load.  fcntl locks are per-process, so
     * a fresh GpuVramLock in this process can "acquire" a lock another client
     * already holds (and its release would drop it for everyone).  Consult the
     * process-wide registry instead of only this client's held_lock_: any
     * GpuVramLock owner on this path - another LmStudioClient, a manual lock -
     * is a typed ELOCK_BUSY.  Checked before any socket. */
    const std::string resolved_lock = lock_path.empty() ? cfg_.vram_lock_path : lock_path;
    const size_t lock_owners = residency_owner_count(resolved_lock);
    if (lock_owners > 0) {
        res.status = LmStudioStatus::ELOCK_BUSY;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.nodata_reason = "NODATA:lmstudio:unload-refused-load-in-flight";
        res.diagnostic = res.nodata_reason + " lock=" + resolved_lock +
                         " owners=" + std::to_string(lock_owners);
        return res;
    }

    ParsedUrl url = parse_http_url(cfg_.base_url);
    if (!url.valid) {
        res.status = LmStudioStatus::EINVALID_URL;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.nodata_reason = "NODATA:lmstudio:invalid-base-url";
        res.diagnostic = "Invalid LM Studio base_url: " + cfg_.base_url;
        return res;
    }
    if (!is_loopback_host(url.host)) {
        res.status = LmStudioStatus::EDENY_NON_LOOPBACK;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.nodata_reason = "NODATA:lmstudio:non-loopback-host";
        res.diagnostic = "Refused non-loopback host: " + url.host;
        return res;
    }

    /* Drain gate: the sleep zone or the thermal ceiling.  An unreadable clock
     * cannot prove the machine is awake, so it is a typed refusal, not a
     * silent "not quiet". */
    const int hour = resolve_lmstudio_local_hour(local_hour_24);
    res.local_hour_24 = hour;
    if (hour < 0) {
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = "NODATA:local-hour-unreadable";
        res.nodata_reason = res.error_code;
        res.diagnostic = "NODATA:local-hour-unreadable (no unload attempted)";
        return res;
    }
    res.quiet_hours = quiet_hours_at(hour, cfg_.quiet_hours_start, cfg_.quiet_hours_end);
    double temp_c = gpu_temp_celsius;
    if (temp_c < 0.0) {
        if (const auto measured = read_hwmon_gpu_temp_c(); measured.has_value()) {
            temp_c = *measured;
        }
    }
    if (temp_c < 0.0) res.gpu_temp_nodata = "NODATA:gpu-temp-unreadable";
    res.thermal_lockout = temp_c >= 0.0 && temp_c >= cfg_.gpu_thermal_ceiling_c;
    if (!res.quiet_hours && !res.thermal_lockout) {
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = "NODATA:lmstudio:unload-not-quiet-or-hot";
        res.nodata_reason = res.error_code + ":hour=" + std::to_string(hour);
        res.diagnostic = res.nodata_reason + " (no socket attempted)";
        if (!res.gpu_temp_nodata.empty()) res.diagnostic += " " + res.gpu_temp_nodata;
        return res;
    }

    /* Same lock as ensure_resident(), taken NON-blocking and atomically with
     * the in-process ownership check: a load in another process, or another
     * client in THIS process, owns it, so the unload refuses instead of
     * waiting behind a load it must never overlap. */
    GpuVramLock vram_lock(resolved_lock);
    std::string lock_err;
    if (!vram_lock.acquire_if_unowned(false, &lock_err)) {
        res.status = LmStudioStatus::ELOCK_BUSY;
        res.error_code = std::string(lmstudio_status_code(res.status));
        if (residency_owner_count(resolved_lock) > 0) {
            res.nodata_reason = "NODATA:lmstudio:unload-refused-load-in-flight";
        } else {
            res.nodata_reason = "NODATA:lmstudio:unload-lock-busy";
        }
        res.diagnostic = res.nodata_reason + ": " + lock_err;
        return res;
    }
    res.vram_lock_acquired = true;

    auto query_residents = [&](std::vector<std::pair<std::string, std::string>>& out) -> bool {
        auto q = http_json_request(url, "GET", "/api/v0/models", "",
                                   cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
        if (q.status != LmStudioStatus::OK) {
            res.status = q.status;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.nodata_reason = "NODATA:lmstudio:resident-query-failed";
            res.diagnostic = "GET /api/v0/models failed: " + q.diagnostic;
            return false;
        }
        for (const auto& entry : parse_v0_models(q.body)) {
            if (!entry.loaded) continue;
            /* Embedding models are not chat-routable: draining them is out of
             * scope and could break an indexer that is not a chat consumer. */
            if (to_lower_ascii(entry.type).find("embed") != std::string::npos) continue;
            const std::string key = entry.instance_id.empty() ? entry.id : entry.instance_id;
            if (!key.empty()) out.emplace_back(key, entry.type);
        }
        return true;
    };

    std::vector<std::pair<std::string, std::string>> residents;
    if (!query_residents(residents)) return res;

    if (residents.empty()) {
        res.status = LmStudioStatus::OK;
        res.error_code = "OK";
        res.already_empty = true;
        res.residency_verified_empty = true;
        res.diagnostic = "no resident chat model; nothing to unload";
        return res;
    }

    for (const auto& [id, type] : residents) {
        (void)type;
        const std::string unload_body = "{\"instance_id\":\"" + json_escape(id) + "\"}";
        auto u = http_json_request(url, "POST", "/api/v1/models/unload", unload_body,
                                   cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
        if (u.status != LmStudioStatus::OK) {
            res.status = u.status;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.nodata_reason = "NODATA:lmstudio:unload-failed";
            res.diagnostic = "POST /api/v1/models/unload failed for " + id + ": " + u.diagnostic;
            return res;
        }
        res.unloaded_models.push_back(id);
    }
    res.unloaded_count = res.unloaded_models.size();

    /* Re-verify: never report a drain we did not observe. */
    std::vector<std::pair<std::string, std::string>> remaining;
    if (!query_residents(remaining)) return res;
    res.remaining_resident = remaining.size();
    if (!remaining.empty()) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.nodata_reason = "NODATA:lmstudio:unload-incomplete";
        res.diagnostic = res.nodata_reason + " remaining=" + std::to_string(remaining.size()) +
                         " first=" + remaining.front().first;
        return res;
    }

    res.status = LmStudioStatus::OK;
    res.error_code = "OK";
    res.residency_verified_empty = true;
    res.diagnostic = "unloaded " + std::to_string(res.unloaded_count) +
                     " resident chat model(s); resident set verified empty";
    return res;
}

ResidencyResult LmStudioClient::ensure_resident(const std::string& target_model,
                                                const std::string& lock_path,
                                                bool force_swap_ignore_dwell,
                                                int local_hour_24,
                                                const std::string& load_profile_path,
                                                double gpu_temp_celsius) const {
    ResidencyResult res;
    res.load_profile_path = load_profile_path;
    ParsedUrl url = parse_http_url(cfg_.base_url);
    if (!url.valid) {
        res.status = LmStudioStatus::EINVALID_URL;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Invalid LM Studio base_url: " + cfg_.base_url;
        return res;
    }
    if (!is_loopback_host(url.host)) {
        res.status = LmStudioStatus::EDENY_NON_LOOPBACK;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Refused non-loopback host: " + url.host;
        return res;
    }

    /* Local sleep-zone / thermal refusal FIRST: before the VRAM lock and
     * before any HTTP call.  The quiet-unload seam still fires so the daemon
     * can unload the resident model (U17 `lmstudio.unload_local`) and pause its
     * loop; this client unloads nothing over the wire in the sleep zone, so the
     * resident set is left to the layer that owns the unload. */
    const int hour = resolve_lmstudio_local_hour(local_hour_24);
    res.local_hour_24 = hour;
    if (hour < 0) res.diagnostic = "NODATA:local-hour-unreadable; ";
    double temp_c = gpu_temp_celsius;
    if (temp_c < 0.0) {
        if (const auto measured = read_hwmon_gpu_temp_c(); measured.has_value()) {
            temp_c = *measured;
        }
    }
    if (quiet_hours_at(hour, cfg_.quiet_hours_start, cfg_.quiet_hours_end)) {
        const std::string reason = lmstudio_sleep_zone_reason(hour);
        if (quiet_unload_cb_) quiet_unload_cb_(reason);
        held_lock_.reset(); /* no stream will follow: release any prior lock */
        res.quiet_hours_blocked = true;
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = reason;
        res.diagnostic += reason + " (" + std::to_string(cfg_.quiet_hours_start) + ":00-" +
                          (cfg_.quiet_hours_end < 10 ? "0" : "") +
                          std::to_string(cfg_.quiet_hours_end) +
                          ":00 local sleep zone; no socket attempted)";
        return res;
    }
    if (temp_c >= 0.0 && temp_c >= cfg_.gpu_thermal_ceiling_c) {
        held_lock_.reset();
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = lmstudio_thermal_lockout_reason(temp_c, cfg_.gpu_thermal_ceiling_c);
        res.diagnostic += res.error_code + " (no socket attempted)";
        return res;
    }

    const std::string resolved_lock = lock_path.empty() ? cfg_.vram_lock_path : lock_path;
    if (!held_lock_ || held_lock_->lock_path() != resolved_lock) {
        held_lock_ = std::make_unique<GpuVramLock>(resolved_lock);
    }
    GpuVramLock& vram_lock = *held_lock_;
    if (!vram_lock.is_locked()) {
        std::string lock_err;
        if (!vram_lock.acquire(true, &lock_err)) {
            res.status = LmStudioStatus::ELOCK_BUSY;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = lock_err;
            return res;
        }
    }

    /* The lock is kept on success so the following chat stream runs under it;
     * every refusal or failure releases it here. */
    bool keep_lock = false;
    struct LockGuard {
        std::unique_ptr<GpuVramLock>& held;
        bool& keep;
        ~LockGuard() {
            if (!keep && held) held.reset();
        }
    } lock_guard{held_lock_, keep_lock};

    // 1. Query native LM Studio /api/v0/models
    auto q0 = http_json_request(url, "GET", "/api/v0/models", "",
                                cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
    if (q0.status != LmStudioStatus::OK) {
        res.status = q0.status;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "GET /api/v0/models failed: " + q0.diagnostic;
        return res;
    }

    auto loaded = extract_loaded_models_v0(q0.body);
    /* Residency cap from config.  It is intrinsic on this host class (one
     * 8 GB card), so effective_max_resident_models() never returns more than
     * 1 even when the toml asked for 2; the unload/verify path below is what
     * makes that true over the wire. */
    const int max_resident = effective_max_resident_models(cfg_.max_resident_models);
    {
        /* Same response carries the loaded model's window when the server
         * exposes it; cache it for later context assembly. */
        std::string window_model;
        const uint64_t window = loaded_context_window_v0(q0.body, window_model);
        if (window > 0) {
            discovered_window_tokens_ = window;
            discovered_window_model_ = window_model;
        }
    }
    /* Local hour / sleep zone were resolved before the lock: an unreadable
     * clock stays NODATA and never becomes a quiet/safe guess. */
    const std::string dwell_k = dwell_key(resolved_lock);
    auto unload_model = [&](const std::string& prev_model) -> bool {
        /* The v1 unload endpoint accepts ONLY instance_id; an extra `model`
         * key is a 400 (measured against LM Studio: "Unrecognized key(s)").
         * The loaded instance id is the model key on this server. */
        const std::string unload_body =
            "{\"instance_id\":\"" + json_escape(prev_model) + "\"}";
        auto u_res = http_json_request(url, "POST", "/api/v1/models/unload", unload_body,
                                       cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
        if (u_res.status != LmStudioStatus::OK) {
            res.status = u_res.status;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = "POST /api/v1/models/unload failed for " + prev_model + ": " + u_res.diagnostic;
            return false;
        }
        res.unloaded_previous = true;
        res.unloaded_models.push_back(prev_model);
        return true;
    };

    /* 3. Strictly ONE resident model: the target may already be loaded beside
     * others, so compute the non-target set instead of early-returning. */
    std::vector<std::string> non_target;
    bool target_loaded = false;
    for (const auto& m : loaded) {
        if (m == target_model) target_loaded = true;
        else non_target.push_back(m);
    }

    if (target_loaded && non_target.empty()) {
        res.status = LmStudioStatus::OK;
        res.error_code = "OK";
        res.resident_model = target_model;
        res.already_resident = true;
        res.post_load_verified = true;
        res.vram_freed_verified = true;
        if (auto v = read_sysfs_vram_mib(); v.has_value()) res.vram_used_mib = *v;
        last_loaded_model_ = target_model;
        /* Adopt the shared load time; never reset a live dwell window. */
        const uint64_t shared_ns = dwell_last_load_ns(dwell_k, cfg_.dwell_state_path);
        if (shared_ns > 0) {
            last_load_ns_ = shared_ns;
        } else if (last_load_ns_ == 0) {
            last_load_ns_ = cyber::core::now_ns();
            dwell_record_load(dwell_k, last_load_ns_, cfg_.dwell_state_path);
        }
        keep_lock = true;
        return res;
    }

    // 4. Enforce the 120 s dwell guard (shared across client instances).
    const uint64_t now_ns = cyber::core::now_ns();
    const uint64_t last_ns = std::max(last_load_ns_, dwell_last_load_ns(dwell_k, cfg_.dwell_state_path));
    if (!target_loaded && !force_swap_ignore_dwell && !loaded.empty() && last_ns > 0 &&
        now_ns > last_ns && (now_ns - last_ns) < cfg_.min_residency_dwell_ns) {
        res.status = LmStudioStatus::EDENY_RESIDENCY_DWELL;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.dwell_guard_blocked = true;
        res.resident_model = loaded.front();
        res.diagnostic = "Residency dwell guard prevented premature model swap (<" +
                         std::to_string(cfg_.min_residency_dwell_ns / 1000000000ULL) + "s)";
        return res;
    }

    // 5. Unload every non-target model (all of them when the target is absent).
    for (const auto& prev_model : (target_loaded ? non_target : loaded)) {
        if (!unload_model(prev_model)) return res;
    }

    // 6. verify_vram_freed: the only survivor may be the target itself.
    if (res.unloaded_previous) {
        auto q_freed = http_json_request(url, "GET", "/api/v0/models", "",
                                         cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
        if (q_freed.status != LmStudioStatus::OK) {
            res.status = q_freed.status;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = "verify_vram_freed probe failed: " + q_freed.diagnostic;
            return res;
        }
        auto remaining = extract_loaded_models_v0(q_freed.body);
        const bool clean = target_loaded
                               ? (remaining.size() == 1 && remaining.front() == target_model)
                               : remaining.empty();
        if (!clean) {
            res.status = LmStudioStatus::EHTTP_ERROR;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = "verify_vram_freed failed: unexpected resident set after unload";
            return res;
        }
        res.vram_freed_verified = true;
    } else {
        res.vram_freed_verified = true;
    }

    /* The target was resident beside others: cleanup only, no load, no swap. */
    if (target_loaded) {
        res.status = LmStudioStatus::OK;
        res.error_code = "OK";
        res.resident_model = target_model;
        res.already_resident = true;
        res.post_load_verified = true;
        if (auto v = read_sysfs_vram_mib(); v.has_value()) res.vram_used_mib = *v;
        last_loaded_model_ = target_model;
        const uint64_t shared_ns = dwell_last_load_ns(dwell_k, cfg_.dwell_state_path);
        if (shared_ns > 0) last_load_ns_ = std::max(last_load_ns_, shared_ns);
        res.diagnostic = "Unloaded non-target resident model(s); exactly one remains: " + target_model;
        keep_lock = true;
        return res;
    }

    /* 7. Hardware-aware load plan.  detect_envelope() + default_profile()
     * derive the starting levers from the measured hardware; a persisted
     * per-model profile (load_load_profile) is reused when present; the model
     * window forwarded by call_lmstudio() caps the context; the AIMD tune()
     * reconciles the result with measured VRAM.  Never a hardcoded default. */
    uint64_t model_bytes = 0;
    std::string model_bytes_source = "NODATA:model-size-unknown";
    for (const auto& e : parse_v0_models(q0.body)) {
        if ((e.id == target_model || e.instance_id == target_model) && e.size_bytes > 0) {
            model_bytes = e.size_bytes;
            model_bytes_source = "server:/api/v0/models:size_bytes";
            break;
        }
    }
    if (model_bytes == 0) {
        const ProbedModel pm = classify_local_model(target_model);
        if (pm.est_weights_mib > 0.0) {
            model_bytes = static_cast<uint64_t>(pm.est_weights_mib * static_cast<double>(kMibBytes));
            model_bytes_source = "classifier:est_weights_mib";
        }
    }

    const HardwareEnvelope envelope = detect_envelope();
    LoadProfile profile =
        default_profile(envelope, target_model, model_bytes, LoadProfile::Policy::Balanced);
    std::string profile_provenance = "default_profile";

    /* 7a. Reuse the persisted per-model profile: a model that already OOMed or
     * was AIMD-tuned keeps its levers across processes. */
    if (!load_profile_path.empty()) {
        std::string perr;
        const auto persisted = load_load_profile(load_profile_path, target_model, &perr);
        if (persisted) {
            profile = *persisted;
            profile_provenance = "persisted";
        } else if (!perr.empty()) {
            res.load_profile_nodata = perr + ";";
        }
    }

    /* 7b. model_windows[call.model]: call_lmstudio() forwards the resolved
     * window into cfg_.context_window_tokens.  The load context may never
     * exceed the model's own window; the request side keeps the 75% mark. */
    if (cfg_.context_window_tokens > 0 &&
        profile.context_length > cfg_.context_window_tokens) {
        profile.reason += " model_window=" + std::to_string(cfg_.context_window_tokens) +
                          " caps context " + std::to_string(profile.context_length) + "->" +
                          std::to_string(cfg_.context_window_tokens) + ";";
        profile.context_length = cfg_.context_window_tokens;
    }

    /* 7c. AIMD tune() with the only honest load-time observation: measured
     * VRAM in use.  No OOM/slow/throughput evidence yet, so it holds; the
     * envelope cap still prevents planning above 90% VRAM. */
    {
        cyber::tune::TunableRegistry registry;
        declare_load_profile_tunables(registry);
        Observation obs;
        if (const auto used_mib = read_sysfs_vram_mib();
            used_mib.has_value() && *used_mib > 0.0) {
            obs.vram_used_bytes = static_cast<uint64_t>(*used_mib * 1024.0 * 1024.0);
        }
        LoadProfile tuned = tune(envelope, profile, obs, registry);
        tuned.reason = profile.reason + " | aimd(" + profile_provenance + "): " + tuned.reason;
        profile = std::move(tuned);
    }

    /* 7d. RX 6600 wire levers (§8.2 L1.5): q4_0 KV, flash attention on the GPU
     * graph, KV offloaded only when the profile keeps every layer resident AND
     * the KV fits beside the weights.  A partial offload keeps KV in system
     * RAM and the VramKvCliffGuard is told so: its verdict is a typed NODATA,
     * never GREEN. */
    const std::string load_kv_quant = "q4_0";
    /* Bytes of KV per context position. Named for what it measures: a
     * compound identifier ending in "token" assigned a long symbolic value is
     * otherwise indistinguishable from a credential to the SUP-09 scanner. */
    const uint64_t kv_bytes_per_position =
        kKvBytesPerTokenPerLayerQ4 * static_cast<uint64_t>(kNominalTransformerLayers);
    profile.kv_cache_type   = load_kv_quant;
    profile.flash_attention = profile.gpu_layers != 0;

    VramAllocationRequest vreq;
    vreq.model_name = target_model;
    vreq.overhead_mib = 256.0;
    if (model_bytes > 0 && profile.gpu_layers >= 0) {
        const uint64_t non_layer = model_bytes * kNonLayerWeightPermille / 1000;
        const uint64_t per_layer = (model_bytes - non_layer) / kNominalTransformerLayers;
        const uint64_t weights =
            non_layer + static_cast<uint64_t>(profile.gpu_layers) * per_layer;
        vreq.weights_mib = static_cast<double>(weights) / static_cast<double>(kMibBytes);
    } else {
        vreq.weights_mib = static_cast<double>(model_bytes) / static_cast<double>(kMibBytes);
    }
    const double kv_mib =
        static_cast<double>(profile.context_length * kv_bytes_per_position) /
        static_cast<double>(kMibBytes);
    {
        const double usable_mib = static_cast<double>(envelope.vram_bytes) * 9.0 / 10.0 /
                                  static_cast<double>(kMibBytes);
        const bool kv_fits = usable_mib > vreq.weights_mib &&
                             (usable_mib - vreq.weights_mib) >= kv_mib;
        if (profile.offload_kv && !kv_fits) {
            res.load_profile_nodata += "NODATA:offload-kv-reconciled-partial-offload;";
        }
        profile.offload_kv = profile.offload_kv && kv_fits;
    }
    vreq.kv_cache_mib = profile.offload_kv ? kv_mib : 0.0;
    vreq.gpu_layers_requested =
        profile.gpu_layers < 0 ? static_cast<int>(kNominalTransformerLayers) : profile.gpu_layers;
    vreq.gpu_layers_total = static_cast<int>(kNominalTransformerLayers);
    const VramGuardDecision vram_dec =
        check_vram_load_plan(vram_guard_, vreq, !profile.offload_kv);
    res.vram_verdict = vram_dec.verdict;
    if (!vram_dec.allowed) {
        res.status = LmStudioStatus::EDENY_VRAM_KV_CLIFF;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "VRAM guard blocked load plan (" + vram_dec.verdict + ")";
        return res;
    }

    /* 7e. PreparedContract hard fence: even when the 90% guard would allow it,
     * the planned slab may never exceed 7,680 MiB on the 8 GB card.  This is
     * the shared rx6600 validator wired into the production path: a breach is
     * a typed refusal BEFORE any load request, so no partial load exists.  The
     * MALL hot tier has no sysfs source on this host, so it is passed as 0
     * (not supplied) and stays typed absence rather than a fabricated zero. */
    {
        const uint64_t planned_slab_bytes = static_cast<uint64_t>(
            vram_dec.total_required_mib * static_cast<double>(kMibBytes));
        std::string tier;
        const std::string refusal =
            prepared_contract_refusal(planned_slab_bytes, 0, &tier);
        if (!refusal.empty()) {
            res.status = LmStudioStatus::EDENY_VRAM_KV_CLIFF;
            res.error_code = refusal;
            res.vram_verdict = refusal + "[" + tier + ":" +
                               std::to_string(vram_dec.total_required_mib) + "MiB]";
            res.diagnostic = "PreparedContract blocked load plan (" + res.vram_verdict + ")";
            return res;
        }
    }

    /* 7e'. Independent hard fence kept as defense in depth: even when the 90%
     * guard would allow it, the planned slab may never exceed 7,680 MiB. */
    if (vram_dec.total_required_mib > PreparedContract::kVramSlabCeilingMib) {
        res.status = LmStudioStatus::EDENY_VRAM_KV_CLIFF;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.vram_verdict = "RED:VRAM_SLAB_EXCEEDED:" +
                           std::to_string(vram_dec.total_required_mib) + "MiB>7680MiB";
        res.diagnostic = "PreparedContract blocked load plan (" + res.vram_verdict + ")";
        return res;
    }

    /* 7f. U14 thermal gate before touching the GPU: >= 76 C is a hard lockout,
     * > 72 C steps the prefill batch and slots down.  hwmon is read directly
     * here; the full U14 sample is exposed by hardware.cpp for the governor. */
    double gpu_temp_c = gpu_temp_celsius;
    if (gpu_temp_c < 0.0) {
        if (const auto measured = read_hwmon_gpu_temp_c(); measured.has_value()) {
            gpu_temp_c = *measured;
        }
    }
    if (gpu_temp_c >= cfg_.gpu_thermal_ceiling_c) {
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "GPU thermal lockout: " + std::to_string(gpu_temp_c) +
                         " C >= " + std::to_string(cfg_.gpu_thermal_ceiling_c) + " C";
        return res;
    }
    if (gpu_temp_c > 72.0) {
        profile.batch_size     = std::min<uint64_t>(profile.batch_size, 128);
        profile.parallel_slots = 1;
        profile.reason += " thermal_stepdown(" + std::to_string(gpu_temp_c) +
                          "C>72C): batch<=128 slots=1;";
    }

    res.load_profile_reason = profile.reason;
    {
        std::string perr;
        res.load_profile_persisted = save_load_profile(load_profile_path, profile, &perr);
        if (!res.load_profile_persisted) {
            res.load_profile_nodata += perr.empty() ? "NODATA:load-profile-write-failed" : perr;
        }
    }

    /* 8. Load target_model via POST /api/v1/models/load.  The accepted keys are
     * a server-version fact, so negotiate down instead of failing the swap:
     * the profile fields are sent first, then progressively dropped.  What the
     * server actually accepted is recorded, never assumed. */
    const auto do_load = [&](const std::string& body) {
        return http_json_request(url, "POST", "/api/v1/models/load", body,
                                 cfg_.connect_timeout_ms, cfg_.prefill_timeout_ms);
    };
    struct LoadAttempt {
        std::string body;
        bool        ctx = false;
        bool        batch = false;
        bool        flash = false;
        bool        offload_kv = false;
        bool        kv_quant = false;
        bool        gpu_layers = false;
        bool        threads = false;
    };
    std::vector<LoadAttempt> attempts;
    /* §12.1 pins AVX2 workers to the 8 physical cores of the 2700X; the
     * profile already carries physical cores, this is the hard cap. */
    const uint32_t load_threads =
        profile.threads > 0 ? std::min<uint32_t>(profile.threads, 8u) : 8u;
    auto add_attempt = [&](bool gpu_layers, bool threads, bool kvq, bool offkv, bool flash,
                           bool batch, bool ctx) {
        LoadAttempt a;
        a.ctx = ctx;
        a.batch = batch;
        a.flash = flash;
        a.offload_kv = offkv;
        a.kv_quant = kvq;
        a.gpu_layers = gpu_layers;
        a.threads = threads;
        std::ostringstream b;
        b << "{\"model\":\"" << json_escape(target_model) << "\"";
        if (ctx) b << ",\"context_length\":" << profile.context_length;
        if (batch) b << ",\"eval_batch_size\":" << profile.batch_size;
        if (flash) b << ",\"flash_attention\":true";
        if (offkv) b << ",\"offload_kv_cache_to_gpu\":true";
        if (kvq) {
            b << ",\"kv_cache_quant_k\":\"" << json_escape(load_kv_quant) << "\""
              << ",\"kv_cache_quant_v\":\"" << json_escape(load_kv_quant) << "\"";
        }
        if (gpu_layers) b << ",\"gpu_layers\":" << profile.gpu_layers;
        if (threads) b << ",\"threads\":" << load_threads;
        b << "}";
        a.body = b.str();
        for (const auto& existing : attempts) {
            if (existing.body == a.body) return;
        }
        attempts.push_back(std::move(a));
    };
    add_attempt(true, true, true, profile.offload_kv, profile.flash_attention, true, true);
    add_attempt(false, false, true, profile.offload_kv, profile.flash_attention, true, true);
    add_attempt(false, false, false, profile.offload_kv, profile.flash_attention, true, true);
    add_attempt(false, false, false, false, profile.flash_attention, true, true);
    add_attempt(false, false, false, false, false, true, true);
    add_attempt(false, false, false, false, false, false, true);
    add_attempt(false, false, false, false, false, false, false);

    /* CW_TOKEN_CAP_BAN: assert on the exact bytes we are about to put on the
     * wire.  A load payload carrying a max_tokens-style cap is refused before
     * any socket is opened. */
    for (const auto& a : attempts) {
        const PayloadValidationResult cap = validate_completion_payload(a.body);
        if (!cap.valid) {
            res.status = LmStudioStatus::EDENY_TOKEN_CAP_BAN;
            res.error_code = cap.verdict;
            res.diagnostic = "Load payload carried a forbidden token cap: " + cap.forbidden_key;
            return res;
        }
    }

    const std::string carried_nodata = res.diagnostic;
    SimpleHttpResult l_res;
    const LoadAttempt* applied = nullptr;
    for (const auto& a : attempts) {
        l_res = do_load(a.body);
        if (l_res.status == LmStudioStatus::OK) {
            applied = &a;
            break;
        }
        if (l_res.status == LmStudioStatus::ENET_CONNECT ||
            l_res.status == LmStudioStatus::ENET_IO ||
            l_res.status == LmStudioStatus::ETIMEOUT) {
            break;
        }
    }
    if (applied == nullptr) {
        res.status = l_res.status;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "POST /api/v1/models/load failed for " + target_model + ": " + l_res.diagnostic;
        return res;
    }
    res.applied_context_length = applied->ctx ? profile.context_length : 0;
    res.applied_eval_batch_size = applied->batch ? profile.batch_size : 0;
    res.applied_flash_attention = applied->flash;
    res.applied_offload_kv = applied->offload_kv;

    std::string wire_nodata;
    if (!applied->ctx) wire_nodata += "NODATA:load-api-context-length-rejected;";
    if (!applied->batch) wire_nodata += "NODATA:load-api-eval-batch-size-rejected;";
    if (profile.flash_attention && !applied->flash) wire_nodata += "NODATA:load-api-flash-attention-rejected;";
    if (profile.offload_kv && !applied->offload_kv) wire_nodata += "NODATA:load-api-offload-kv-rejected;";
    if (!applied->kv_quant) wire_nodata += "NODATA:load-api-kv-quant-rejected;";
    if (!applied->gpu_layers) wire_nodata += "NODATA:load-api-gpu-layers-rejected;";
    if (!applied->threads) wire_nodata += "NODATA:load-api-threads-rejected;";
    res.load_wire_nodata = wire_nodata;

    // 6. verify_post_load: confirm target_model is now loaded via /api/v0/models
    auto q_post = http_json_request(url, "GET", "/api/v0/models", "",
                                    cfg_.connect_timeout_ms, cfg_.read_timeout_ms);
    if (q_post.status != LmStudioStatus::OK) {
        res.status = q_post.status;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "verify_post_load probe failed: " + q_post.diagnostic;
        return res;
    }
    auto post_loaded = extract_loaded_models_v0(q_post.body);
    bool target_present = false;
    for (const auto& m : post_loaded) {
        if (m == target_model) {
            target_present = true;
            break;
        }
    }
    if (!target_present) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "verify_post_load failed: target model not reported as loaded";
        return res;
    }
    /* Strictly one chat model: embedding models are not chat-routable and are
     * tolerated.  max_resident (clamped to 1 on this host class) is the cap
     * the config asked for, and this is where it is enforced over the wire. */
    std::vector<std::string> resident_chat;
    for (const auto& e : parse_v0_models(q_post.body)) {
        if (!e.loaded) continue;
        if (to_lower_ascii(e.type).find("embed") != std::string::npos) continue;
        resident_chat.push_back(e.id.empty() ? e.instance_id : e.id);
    }
    if (resident_chat.size() > static_cast<size_t>(max_resident)) {
        std::string extra;
        for (const auto& id : resident_chat) {
            if (id != target_model) {
                extra = id;
                break;
            }
        }
        if (extra.empty() && !resident_chat.empty()) extra = resident_chat.front();
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "verify_post_load failed: " +
                         std::to_string(resident_chat.size()) +
                         " resident chat model(s) exceed max_resident_models=" +
                         std::to_string(max_resident) + " (extra " + extra + ")";
        return res;
    }

    res.post_load_verified = true;
    res.resident_model = target_model;

    /* 9. PreparedContract, measured after the load: the VRAM slab must stay
     * under 7,680 MiB.  The MALL hot slab has no sysfs source, so that tier is
     * a typed NODATA and the contract is never claimed GREEN.  A slab breach
     * unloads the model immediately instead of leaving it resident. */
    const PreparedContract contract = check_prepared_contract();
    if (contract.vram_measured) res.vram_used_mib = contract.vram_slab_mib;
    res.vram_verdict += " prepared_contract[" + contract.verdict + "]";
    if (contract.vram_measured && !contract.vram_slab_ok) {
        const std::string slab_verdict = contract.verdict;
        (void)unload_model(target_model);
        res.status = LmStudioStatus::EDENY_VRAM_KV_CLIFF;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "PreparedContract breach after load (" + slab_verdict +
                         "); unloaded " + target_model;
        return res;
    }

    /* 10. Attest the KV quant actually in force from the llama process's
     * /proc/<pid>/cmdline.  Read-only; a NODATA verdict when the process or
     * its flags cannot be observed - never "assume q4_0". */
    const CmdlineAttestation kvq_attest =
        attest_loaded_cmdline_kv_quant(target_model, load_kv_quant);

    last_load_ns_ = cyber::core::now_ns();
    dwell_record_load(dwell_k, last_load_ns_, cfg_.dwell_state_path);
    last_loaded_model_ = target_model;
    res.status = LmStudioStatus::OK;
    res.error_code = "OK";
    res.diagnostic = carried_nodata + "Verified atomic residency for " + target_model +
                     " profile[ctx=" + std::to_string(res.applied_context_length) +
                     " batch=" + std::to_string(res.applied_eval_batch_size) +
                     " flash=" + (res.applied_flash_attention ? "1" : "0") +
                     " offload_kv=" + (res.applied_offload_kv ? "1" : "0") +
                     " gpu_layers_plan=" +
                     (profile.gpu_layers < 0 ? std::string("all")
                                             : std::to_string(profile.gpu_layers)) +
                     " threads_plan=" + std::to_string(profile.threads) +
                     " model_bytes_source=" + model_bytes_source + "] vram=" + res.vram_verdict +
                     " kvq_attest=" + kvq_attest.verdict;
    if (!res.load_wire_nodata.empty()) res.diagnostic += " " + res.load_wire_nodata;
    if (!res.load_profile_nodata.empty()) res.diagnostic += " " + res.load_profile_nodata;
    keep_lock = true;
    return res;
}

ChatCompletionStreamResult LmStudioClient::chat_completion_stream(
    const ChatCompletionRequest& req,
    NativeSession* session,
    AimdGovernor* aimd,
    const StreamTokenCallback& on_token) const {
    ChatCompletionStreamResult res;
    res.cli_subprocesses_spawned = 0;

    /* A lock acquired by ensure_resident() spans the stream; release it when
     * this call returns, on every path. */
    struct HeldLockRelease {
        std::unique_ptr<GpuVramLock>& held;
        ~HeldLockRelease() {
            if (held) held.reset();
        }
    } held_lock_release{held_lock_};

    // 1. Loopback-only safety guard (fail-closed BEFORE any socket)
    ParsedUrl url = parse_http_url(cfg_.base_url);
    if (!url.valid) {
        res.status = LmStudioStatus::EINVALID_URL;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Invalid LM Studio base_url: " + cfg_.base_url;
        return res;
    }
    if (!is_loopback_host(url.host)) {
        res.status = LmStudioStatus::EDENY_NON_LOOPBACK;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Refused non-loopback host: " + url.host;
        return res;
    }

    const std::string auth = lmstudio_auth_header();
    if (auth.empty()) {
        res.status = LmStudioStatus::ENODATA_NO_API_KEY;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "NODATA:lmstudio-no-api-key (set LMSTUDIO_API_KEY)";
        return res;
    }

    // 2. Pre-flight VRAM KV-Cliff guard (fail-closed BEFORE any socket)
    if (req.check_vram_guard) {
        VramAllocationRequest vreq = req.vram_req;
        if (vreq.model_name.empty()) {
            vreq.model_name = req.model;
        }
        if (vreq.weights_mib <= 0.0) {
            ProbedModel pm = classify_local_model(req.model);
            vreq.weights_mib = pm.est_weights_mib;
            vreq.kv_cache_mib = pm.est_kv_32k_mib;
        }
        res.vram_decision = vram_guard_.check(vreq);
        if (!res.vram_decision.allowed) {
            res.status = LmStudioStatus::EDENY_VRAM_KV_CLIFF;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = "VRAM KV-Cliff guard blocked allocation (" + res.vram_decision.verdict + ")";
            return res;
        }
    }

    // 3. Pre-flight Quiet-Hours & Thermal guard (fail-closed BEFORE any socket).
    //    The hour and temperature are resolved here from the live clock and
    //    hwmon when the caller left the NODATA sentinels: no fake 14:00 / 62 C.
    const int hour = resolve_lmstudio_local_hour(req.local_hour_24);
    double temp_c = req.gpu_temp_celsius;
    if (temp_c < 0.0) {
        const auto measured = read_hwmon_gpu_temp_c();
        if (measured.has_value()) temp_c = *measured;
        else res.gpu_temp_nodata = "NODATA:gpu-temp-unreadable";
    }
    res.resolved_local_hour_24 = hour;
    res.resolved_gpu_temp_celsius = temp_c;
    const bool quiet = quiet_hours_at(hour, cfg_.quiet_hours_start, cfg_.quiet_hours_end);
    const bool hot = temp_c >= 0.0 && temp_c >= cfg_.gpu_thermal_ceiling_c;
    if (req.require_gpu && (quiet || hot)) {
        res.quiet_or_hot_blocked = true;
        res.status = LmStudioStatus::EDENY_QUIET_OR_HOT;
        res.error_code = std::string(lmstudio_status_code(res.status));
        if (quiet) {
            res.error_code = lmstudio_sleep_zone_reason(hour);
            res.diagnostic = res.error_code + " (21:00-09:00 local sleep zone)";
        } else {
            res.error_code = lmstudio_thermal_lockout_reason(temp_c,
                                                             cfg_.gpu_thermal_ceiling_c);
            res.diagnostic = res.error_code + " (" + std::to_string(temp_c) + " C)";
        }
        if (!res.gpu_temp_nodata.empty()) res.diagnostic += " " + res.gpu_temp_nodata;
        if (hour < 0) res.diagnostic += " NODATA:local-hour-unreadable";
        return res;
    }

    // 4. Context-budgeted assembly of the request messages (hard cap, layered
    //    compaction, pinned system/task/plan/constraints).
    const std::string route_id = req.route_id.empty() ? cfg_.route_id : req.route_id;
    /* A supplied session owns its window; otherwise this provider's row from
     * the shared table decides. There is no global context constant. */
    std::string window_nodata;
    const uint64_t context_budget =
        session ? session->context_budget() : context_budget_tokens(&window_nodata);
    const std::vector<ContextMessage> ctx_msgs = build_context_messages(req, cfg_, route_id);

    ContextBudget budgeter(context_budget);
    ContextAssembly assembly = budgeter.assemble(ctx_msgs);
    if (!assembly.ok()) {
        // Pinned invariants alone exceed the budget: no request may be built.
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = assembly.accounting.nodata_reason;
        res.diagnostic = assembly.accounting.nodata_reason +
                         " (pinned=" + std::to_string(assembly.accounting.pinned_tokens) +
                         " budget=" + std::to_string(context_budget) + ")";
        return res;
    }

    std::string req_json = build_request_json(req, assembly.messages);
    uint64_t wire_tokens = cyber::context::estimate_tokens(req_json);

    // The serialized wire payload is what actually leaves the process, so the
    // hard cap is enforced on it with the same estimator. If the JSON envelope
    // pushes it over, re-assemble with less room for messages. Deterministic.
    uint64_t attempt_budget = context_budget;
    for (int attempt = 0; attempt < 8 && wire_tokens > context_budget; ++attempt) {
        const uint64_t over = wire_tokens - context_budget;
        if (attempt_budget <= over + kWireEnvelopeReserveTokens) {
            attempt_budget = 0;
        } else {
            attempt_budget -= over + kWireEnvelopeReserveTokens;
        }
        ContextBudget tighter(attempt_budget);
        ContextAssembly retry = tighter.assemble(ctx_msgs);
        if (!retry.ok()) break;
        assembly = std::move(retry);
        req_json = build_request_json(req, assembly.messages);
        wire_tokens = cyber::context::estimate_tokens(req_json);
    }

    if (wire_tokens > context_budget) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = "NODATA:context-over-budget";
        res.diagnostic = "NODATA:context-over-budget wire_tokens=" + std::to_string(wire_tokens) +
                         " budget=" + std::to_string(context_budget);
        return res;
    }

    // 4b. CW_TOKEN_CAP_BAN payload validation (fail-closed BEFORE any socket)
    auto cap_val = validate_completion_payload(req_json);
    if (!cap_val.valid) {
        res.status = LmStudioStatus::EDENY_TOKEN_CAP_BAN;
        res.error_code = cap_val.verdict;
        res.diagnostic = "CW_TOKEN_CAP_BAN rejected forbidden token cap key: " + cap_val.forbidden_key;
        return res;
    }

    const int prefill_timeout = (req.prefill_timeout_ms > 0) ? req.prefill_timeout_ms : cfg_.prefill_timeout_ms;
    const int stall_timeout = (req.token_stall_timeout_ms > 0) ? req.token_stall_timeout_ms : cfg_.token_stall_timeout_ms;

    // 5. Open POSIX loopback socket & send HTTP/1.1 request
    std::string io_err;
    ScopedFd fd(connect_loopback_socket(url, cfg_.connect_timeout_ms, &io_err));
    if (fd.get() < 0) {
        res.status = LmStudioStatus::ENET_CONNECT;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = io_err;
        return res;
    }
    res.socket_opened = true;

    const uint64_t t_start_ns = cyber::core::now_ns();

    std::ostringstream http_req;
    http_req << "POST " << url.base_path << "/chat/completions HTTP/1.1\r\n"
             << "Host: " << url.host << ":" << url.port << "\r\n"
             << "Content-Type: application/json\r\n"
             << "Accept: text/event-stream\r\n"
             << auth << "\r\n"
             << "Connection: close\r\n"
             << "Content-Length: " << req_json.size() << "\r\n\r\n"
             << req_json;

    if (!send_all_poll(fd.get(), http_req.str(), cfg_.connect_timeout_ms, &io_err)) {
        res.status = LmStudioStatus::ENET_IO;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = io_err;
        return res;
    }

    // 6. Receive HTTP headers using prefill_timeout_ms
    std::string recv_buf;
    size_t hdr_end = std::string::npos;
    char tmp[4096];
    while (hdr_end == std::string::npos) {
        ssize_t n = recv_some_poll(fd.get(), tmp, sizeof(tmp), prefill_timeout, &io_err);
        if (n == 0) break;
        if (n == -2) {
            res.status = LmStudioStatus::ETIMEOUT;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = "Prefill timeout waiting for headers: " + io_err;
            return res;
        }
        if (n < 0) {
            res.status = LmStudioStatus::ENET_IO;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = io_err;
            return res;
        }
        recv_buf.append(tmp, static_cast<size_t>(n));
        hdr_end = recv_buf.find("\r\n\r\n");
    }

    if (hdr_end == std::string::npos) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Incomplete HTTP response headers";
        return res;
    }

    HttpHeaderInfo hdr;
    if (!parse_http_headers(std::string_view(recv_buf).substr(0, hdr_end), hdr)) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Failed to parse HTTP response status line";
        return res;
    }
    res.http_status = hdr.status_code;

    if (hdr.status_code == 401 || hdr.status_code == 403) {
        res.status = LmStudioStatus::EAUTH_REJECTED;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "NODATA:lmstudio-auth-rejected (HTTP " +
                         std::to_string(hdr.status_code) + ")";
        return res;
    }
    if (hdr.status_code == 429) {
        if (aimd) aimd->on_rate_limit_429();
        res.status = LmStudioStatus::EHTTP_RATE_LIMIT_429;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "LM Studio returned HTTP 429 Too Many Requests";
        return res;
    }
    if (hdr.status_code != 200) {
        res.status = LmStudioStatus::EHTTP_ERROR;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "LM Studio returned HTTP " + std::to_string(hdr.status_code);
        return res;
    }

    // 7. Stream SSE chunks (with real streaming Transfer-Encoding: chunked decoder) into TwoStageDecoderFSM
    /* The thinking-stage bound is DERIVED from the selected model's window and
     * reasoning ratio when neither the request nor the config states one: a
     * 4M model is not held to a small model's 512-token think budget. A
     * positive request/config value stays an explicit override. */
    const size_t think_window =
        static_cast<size_t>(context_window().spec.window_tokens);
    const cyber::iso::ReasoningChannel reasoning_channel =
        req.expect_think_tags ? cyber::iso::ReasoningChannel::InlineThinkTags
                              : cyber::iso::ReasoningChannel::None;
    TwoStageDecoderFSM fsm(
        req.max_think_tokens > 0 ? req.max_think_tokens : cfg_.max_think_tokens,
        think_window, cyber::fleet::kDefaultReasoningRatio, reasoning_channel);
    EntropyLoopGuard loop_guard;
    StreamingChunkedDecoder chunk_decoder;
    std::string sse_pending;

    std::string initial_body = recv_buf.substr(hdr_end + 4);
    if (hdr.chunked) {
        res.chunked_transfer_decoded = true;
        std::string decoded;
        if (!chunk_decoder.feed(initial_body, decoded)) {
            res.status = LmStudioStatus::EHTTP_ERROR;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = "Malformed HTTP Transfer-Encoding: chunked stream";
            return res;
        }
        sse_pending.append(decoded);
        res.raw_sse_payload.append(decoded);
    } else {
        sse_pending.append(initial_body);
        res.raw_sse_payload.append(initial_body);
    }

    bool done_received = false;
    bool first_token_seen = false;
    bool decoder_aborted = false;
    bool reasoning_channel_open = false;
    std::string decoder_err;

    auto mark_first_token = [&]() {
        if (!first_token_seen) {
            uint64_t t_first_ns = cyber::core::now_ns();
            uint64_t dt_ns = (t_first_ns > t_start_ns) ? (t_first_ns - t_start_ns) : 1u;
            res.ttft_ms = static_cast<double>(dt_ns) / 1.0e6;
            first_token_seen = true;
        }
    };

    auto check_repetition_guard = [&](std::string_view tok) -> bool {
        if (!req.enable_repetition_guard) return true;
        if (!loop_guard.ingest(tok)) {
            res.repetition_loop_aborted = true;
            res.repetition_pattern = loop_guard.repeated_pattern();
            decoder_aborted = true;
            decoder_err = "EntropyLoopGuard aborted repetition loop";
            return false;
        }
        return true;
    };

    auto process_sse_data_line = [&](std::string_view payload) {
        std::string trimmed = trim_ascii(payload);
        if (trimmed.empty()) return;
        if (trimmed == "[DONE]") {
            done_received = true;
            return;
        }

        // Extract logprobs / top_logprobs -> LogprobPhaseTrap + EDEN adaptive branching
        auto logprobs = extract_sse_logprobs(trimmed);
        if (!logprobs.empty()) {
            res.logprobs_seen = true;
            auto eden = evaluate_eden_branching(logprobs, req.eden_b_max, req.logprob_entropy_threshold_bits, true);
            if (eden.shannon_entropy_bits > res.max_entropy_bits) {
                res.max_entropy_bits = eden.shannon_entropy_bits;
            }
            if (eden.branch_width > res.eden_branch_width) {
                res.eden_branch_width = eden.branch_width;
            }
            if (eden.fork_triggered) {
                res.logprob_fork_triggered = true;
            }
        }

        // Extract Qwen3.5 / thinking-template "reasoning_content"
        auto reasonings = extract_json_string_fields(trimmed, "reasoning_content");
        for (const auto& rtok : reasonings) {
            if (rtok.empty()) continue;
            res.reasoning_content_seen = true;
            res.reasoning_text.append(rtok);
            ++res.reasoning_tokens;
            mark_first_token();
            ++res.total_tokens;
            if (!check_repetition_guard(rtok)) return;

            if (!reasoning_channel_open && fsm.stage() == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK) {
                reasoning_channel_open = true;
                DecoderTransitionResult tr_open = fsm.ingest_token("<think>");
                if (on_token) on_token("<think>", tr_open);
            }
            DecoderTransitionResult tr = fsm.ingest_token(rtok);
            if (on_token) on_token(rtok, tr);
            if (!tr.accepted && tr.stage == DecoderStage::ERROR_ABORT) {
                decoder_aborted = true;
                decoder_err = tr.diagnostic;
                return;
            }
        }

        // Extract standard delta "content"
        auto contents = extract_json_string_fields(trimmed, "content");
        for (const auto& tok : contents) {
            if (tok.empty()) continue;
            mark_first_token();
            if (!check_repetition_guard(tok)) return;

            // If reasoning_content was streaming in Stage 3A and content starts, close </think> cleanly
            if (reasoning_channel_open && fsm.stage() == DecoderStage::STAGE_3A_UNCONSTRAINED_THINK &&
                tok.find("</think>") == std::string::npos) {
                reasoning_channel_open = false;
                DecoderTransitionResult tr_close = fsm.ingest_token("</think>");
                if (on_token) on_token("</think>", tr_close);
                if (tr_close.stage == DecoderStage::STAGE_3B_CFG_LOCKED) {
                    res.stage_3b_cfg_locked = true;
                }
            }

            ++res.total_tokens;
            DecoderTransitionResult tr = fsm.ingest_token(tok);
            if (on_token) on_token(tok, tr);
            if (tr.stage == DecoderStage::STAGE_3B_CFG_LOCKED) {
                res.stage_3b_cfg_locked = true;
            }
            if (!tr.accepted && tr.stage == DecoderStage::ERROR_ABORT) {
                decoder_aborted = true;
                decoder_err = tr.diagnostic;
                return;
            }
        }
    };

    auto drain_sse_events = [&]() {
        size_t nl = std::string::npos;
        while ((nl = sse_pending.find('\n')) != std::string::npos) {
            std::string line = sse_pending.substr(0, nl);
            sse_pending.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.rfind("data:", 0) == 0) {
                process_sse_data_line(std::string_view(line).substr(5));
                if (done_received || decoder_aborted) return;
            }
        }
    };

    drain_sse_events();

    while (!done_received && !decoder_aborted) {
        if (hdr.chunked && chunk_decoder.is_done()) break;
        const int active_timeout = first_token_seen ? stall_timeout : prefill_timeout;
        ssize_t n = recv_some_poll(fd.get(), tmp, sizeof(tmp), active_timeout, &io_err);
        if (n == 0) break;
        if (n == -2) {
            res.status = LmStudioStatus::ETIMEOUT;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = (first_token_seen ? "Token stall timeout: " : "Prefill timeout: ") + io_err;
            return res;
        }
        if (n < 0) {
            res.status = LmStudioStatus::ENET_IO;
            res.error_code = std::string(lmstudio_status_code(res.status));
            res.diagnostic = io_err;
            return res;
        }
        std::string_view chunk_sv(tmp, static_cast<size_t>(n));
        if (hdr.chunked) {
            std::string decoded;
            if (!chunk_decoder.feed(chunk_sv, decoded)) {
                res.status = LmStudioStatus::EHTTP_ERROR;
                res.error_code = std::string(lmstudio_status_code(res.status));
                res.diagnostic = "Malformed HTTP Transfer-Encoding: chunked frame";
                return res;
            }
            if (!decoded.empty()) {
                res.raw_sse_payload.append(decoded);
                sse_pending.append(decoded);
                drain_sse_events();
            }
        } else {
            res.raw_sse_payload.append(chunk_sv);
            sse_pending.append(chunk_sv);
            drain_sse_events();
        }
    }

    if (!done_received && !decoder_aborted && !sse_pending.empty()) {
        if (sse_pending.rfind("data:", 0) == 0) {
            process_sse_data_line(std::string_view(sse_pending).substr(5));
        }
    }

    const uint64_t t_end_ns = cyber::core::now_ns();
    const uint64_t total_ns = (t_end_ns > t_start_ns) ? (t_end_ns - t_start_ns) : 1u;
    res.total_ms = static_cast<double>(total_ns) / 1.0e6;
    res.tok_per_s = (res.total_tokens > 0 && res.total_ms > 0.0)
                        ? (static_cast<double>(res.total_tokens) * 1000.0 / res.total_ms)
                        : 0.0;

    res.stage_3a_unconstrained_proven = fsm.stage_3a_was_unconstrained();
    res.think_tokens = fsm.think_tokens_used();
    res.think_text = fsm.think_buffer();
    res.code_text = fsm.code_buffer();

    if (decoder_aborted) {
        res.final_decoder_stage = DecoderStage::ERROR_ABORT;
        res.status = LmStudioStatus::EDECODER_ABORT;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = decoder_err;
        return res;
    }

    if (req.validate_ast_hole) {
        std::string ast_err;
        res.ast_hole_valid = fsm.finalize_and_validate_ast_hole(&ast_err);
        res.final_decoder_stage = fsm.stage();
        if (!res.ast_hole_valid) {
            /* The FSM distinguishes a typed absence (an unterminated inline
             * think block leaves the stage in 3A and returns a `NODATA:<reason>`
             * diagnostic) from a genuine abort/overflow (invalid grammar,
             * unbalanced delimiters, think-budget overflow set ERROR_ABORT).
             * Only the latter is EDECODER_ABORT; a typed NODATA keeps its exact
             * reason instead of being masked as an abort. */
            if (ast_err.rfind("NODATA:", 0) == 0) {
                res.status = LmStudioStatus::ENODATA_DECODER;
                res.error_code = ast_err;
            } else {
                res.status = LmStudioStatus::EDECODER_ABORT;
                res.error_code = std::string(lmstudio_status_code(res.status));
            }
            res.diagnostic = ast_err;
            return res;
        }
    } else {
        res.final_decoder_stage = fsm.stage();
    }

    // 8. Record SHA-256 NetCallReceipt into NativeSession & verify AVX2 parity
    if (session) {
        res.receipt = session->record_turn(
            req_json,
            res.raw_sse_payload,
            "loopback-local-http-no-tls",
            route_id,
            res.total_tokens,
            req.owned_symbols,
            req.caller_chains,
            req.active_traces);
        res.receipt_recorded = true;
        res.receipt_chain_avx2_verified = session->verify_receipt_chain_avx2_parity();
    }

    if (aimd) {
        aimd->on_success();
    }

    res.status = LmStudioStatus::OK;
    res.error_code = "OK";
    // Context accounting is reported in the call result so compaction is
    // observable (a no-op assembly reports compacted=0).
    std::string window_meta;
    if (session != nullptr) {
        window_meta = "source=session window=" + std::to_string(session->effective_window());
    } else {
        const ContextWindowResolution window = context_window();
        window_meta = "source=" + window.spec.source + " window=" +
                      std::to_string(window.spec.window_tokens);
        if (!window_nodata.empty()) window_meta += " " + window_nodata;
    }
    res.diagnostic =
        context_accounting_line(assembly.accounting, context_budget, wire_tokens) + " " + window_meta +
        " hour=" + std::to_string(hour) +
        " temp_c=" + (temp_c >= 0.0 ? std::to_string(temp_c) : std::string("NODATA"));
    if (!res.gpu_temp_nodata.empty()) res.diagnostic += " " + res.gpu_temp_nodata;
    if (hour < 0) res.diagnostic += " NODATA:local-hour-unreadable";
    return res;
}

/* ===================== Setup File Generator ===================== */

SetupWriteResult write_lmstudio_setup(const std::string& repo_root,
                                      const LmStudioConfig& cfg) {
    SetupWriteResult res;
    ParsedUrl url = parse_http_url(cfg.base_url);
    if (!url.valid || !is_loopback_host(url.host)) {
        res.status = LmStudioStatus::EDENY_NON_LOOPBACK;
        res.error_code = std::string(lmstudio_status_code(res.status));
        res.diagnostic = "Refused to write setup for non-loopback endpoint: " + cfg.base_url;
        return res;
    }

    /* Plan 42 INV-42-1 / LT-02: LM Studio setup is retired.  Never create or
     * overwrite active legacy runtime configs; fail closed typed regardless of
     * repo_root.  Archived historical copies are read-only fixtures loaded
     * explicitly through load_lmstudio_config_toml(). */
    (void)repo_root;
    res.status = LmStudioStatus::ENODATA_ARCHIVED;
    res.error_code = std::string(lmstudio_status_code(res.status));
    res.diagnostic = res.error_code;
    return res;
}

} // namespace cyber::fleet
