#include "cyber/workspace.hpp"

#include "cyber/child_env.hpp"
#include "cyber/core.hpp"
#include "cyber/transfer_ledger.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <map>
#include <poll.h>
#include <set>
#include <signal.h>
#include <spawn.h>
#include <sstream>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace fs = std::filesystem;

namespace cyber::workspace {
namespace {

constexpr uint64_t kKiB = 1024ull;
constexpr uint64_t kMiB = 1024ull * 1024ull;
constexpr uint64_t kMaxHashFile = 8ull * kMiB;
constexpr uint64_t kMaxLicenseFile = 256ull * kKiB;
constexpr uint64_t kMaxLicenseTotal = 1ull * kMiB;

bool is_ignored_dir(std::string_view name) {
    return name == ".git" || name == "node_modules" || name == "target" ||
           name == "build" || name == "dist" || name == ".venv" ||
           name == "__pycache__" || name == ".cache";
}

bool is_manifest_name(const std::string& name) {
    if (name == "CMakeLists.txt" || name == "Cargo.toml" || name == "package.json" ||
        name == "pyproject.toml" || name == "go.mod" || name == "Makefile") {
        return true;
    }
    return name.size() > 7 && name.compare(name.size() - 7, 7, ".csproj") == 0;
}

bool is_manifest_rel(const std::string& rel) {
    const auto slash = rel.find_last_of('/');
    const std::string name = (slash == std::string::npos) ? rel : rel.substr(slash + 1);
    if (is_manifest_name(name)) return true;
    constexpr std::string_view kCyberManifest = "/.cyber/project.toml";
    if (rel == ".cyber/project.toml") return true;
    return rel.size() >= kCyberManifest.size() &&
           rel.compare(rel.size() - kCyberManifest.size(), kCyberManifest.size(),
                       kCyberManifest) == 0;
}

std::string manifest_key_of(const std::vector<std::string>& manifests) {
    std::vector<std::string> sorted = manifests;
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
    std::string key;
    for (size_t i = 0; i < sorted.size(); ++i) {
        if (i != 0) key.push_back('\n');
        key += sorted[i];
    }
    return key;
}

std::string rel_generic(const fs::path& base, const fs::path& p) {
    std::string s = p.lexically_relative(base).generic_string();
    if (s == ".") s.clear();
    return s;
}

std::string sub_rel(const std::string& base, const std::string& full) {
    if (base.empty()) return full;
    if (full.size() <= base.size()) return {};
    return full.substr(base.size() + 1);
}

uint64_t stat_mtime_ns(const struct stat& st) {
    if (st.st_mtim.tv_sec < 0) return 0;
    return static_cast<uint64_t>(st.st_mtim.tv_sec) * 1000000000ull +
           static_cast<uint64_t>(st.st_mtim.tv_nsec);
}

bool read_bytes(const fs::path& p, uint64_t max_bytes, std::string& out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    out.resize(static_cast<size_t>(max_bytes));
    if (max_bytes != 0) {
        in.read(out.data(), static_cast<std::streamsize>(max_bytes));
    }
    const std::streamsize got = in.gcount();
    if (got < 0) return false;
    out.resize(static_cast<size_t>(got));
    return true;
}

bool hash_file_bounded(const fs::path& p, uint64_t want, uint64_t& remaining,
                       std::string& out_hex) {
    if (want > remaining) return false;
    std::string data;
    if (!read_bytes(p, want, data) || data.size() != want) return false;
    remaining -= want;
    out_hex = cyber::core::sha256_hex(std::string_view(data));
    return true;
}

std::string trim_copy(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return s.substr(b, e - b);
}

std::string metadata_digest(char kind, uint64_t size, uint64_t mtime_ns, uint64_t blocks) {
    std::string d;
    d.push_back(kind);
    d += ":size=" + std::to_string(size);
    d += ",mtime=" + std::to_string(mtime_ns);
    d += ",blocks=" + std::to_string(blocks);
    return d;
}

std::string read_small_file(const fs::path& p, uint64_t max_bytes) {
    std::string out;
    if (!read_bytes(p, max_bytes, out)) return {};
    return out;
}

std::string resolve_head_sha(const fs::path& gitdir) {
    std::string head = trim_copy(read_small_file(gitdir / "HEAD", 4096));
    if (head.empty()) return {};
    if (head.rfind("ref: ", 0) == 0) {
        const std::string ref = trim_copy(head.substr(5));
        std::string v = trim_copy(read_small_file(gitdir / ref, 4096));
        if (!v.empty()) return v;
        const std::string packed = read_small_file(gitdir / "packed-refs", 4ull * kMiB);
        std::istringstream ss(packed);
        std::string line;
        while (std::getline(ss, line)) {
            if (line.empty() || line[0] == '#' || line[0] == '^') continue;
            const auto sp = line.find(' ');
            if (sp == std::string::npos) continue;
            if (line.substr(sp + 1) == ref) return line.substr(0, sp);
        }
        return {};
    }
    return head;
}

bool find_git_dir(const fs::path& root, fs::path& gitdir) {
    std::error_code ec;
    const fs::path dot = root / ".git";
    const fs::file_status st = fs::status(dot, ec);
    if (ec) return false;
    if (fs::is_directory(st)) {
        gitdir = dot;
        return true;
    }
    if (fs::is_regular_file(st)) {
        const std::string text = read_small_file(dot, 8192);
        const auto pos = text.find("gitdir:");
        if (pos == std::string::npos) return false;
        fs::path gp = trim_copy(text.substr(pos + 7));
        if (gp.is_relative()) gp = root / gp;
        gitdir = gp;
        return true;
    }
    return false;
}

bool find_git_in_path(std::string& out) {
    const char* env = std::getenv("PATH");
    if (env == nullptr) return false;
    const std::string_view p(env);
    size_t start = 0;
    while (start <= p.size()) {
        size_t end = p.find(':', start);
        if (end == std::string_view::npos) end = p.size();
        if (end > start) {
            const std::string cand = std::string(p.substr(start, end - start)) + "/git";
            if (::access(cand.c_str(), X_OK) == 0) {
                out = cand;
                return true;
            }
        }
        if (end == p.size()) break;
        start = end + 1;
    }
    return false;
}

/* Bounded, no-shell, no-network subprocess capture. */
std::string run_capture(const std::string& exe, const fs::path& cwd,
                        const std::vector<std::string>& args, int timeout_ms, bool& ok) {
    ok = false;
    int fds[2];
    if (::pipe(fds) != 0) return {};
    std::vector<std::string> argv_s;
    argv_s.push_back(exe);
    argv_s.push_back("-C");
    argv_s.push_back(cwd.string());
    for (const auto& a : args) argv_s.push_back(a);
    std::vector<char*> argv;
    argv.reserve(argv_s.size() + 1);
    for (auto& s : argv_s) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);

    /* Same environment as the old setenv-in-child, built explicitly: the
     * caller's environment minus any inherited values we force below. */
    std::vector<std::string> env_storage;
    for (char** it = environ; it != nullptr && *it != nullptr; ++it) {
        const std::string_view entry(*it);
        if (entry.rfind("GIT_TERMINAL_PROMPT=", 0) == 0) continue;
        if (entry.rfind("GIT_OPTIONAL_LOCKS=", 0) == 0) continue;
        /* Zero-trust: no inherited SKIP_* escape hatch reaches git. */
        if (cyber::childenv::is_stripped(entry)) continue;
        env_storage.emplace_back(entry);
    }
    env_storage.emplace_back("GIT_TERMINAL_PROMPT=0");
    env_storage.emplace_back("GIT_OPTIONAL_LOCKS=0");
    std::vector<char*> envp;
    envp.reserve(env_storage.size() + 1);
    for (auto& s : env_storage) envp.push_back(s.data());
    envp.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return {};
    }
    (void)posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    (void)posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    (void)posix_spawn_file_actions_addclose(&actions, fds[0]);
    (void)posix_spawn_file_actions_addclose(&actions, fds[1]);

    pid_t pid = -1;
    const int spawn_rc =
        posix_spawn(&pid, exe.c_str(), &actions, nullptr, argv.data(), envp.data());
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return {};
    }
    ::close(fds[1]);
    std::string out;
    constexpr size_t kMaxOut = 64 * 1024;
    bool timed_out = false;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }
        int remain = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (remain < 0) remain = 0;
        struct pollfd pfd {};
        pfd.fd = fds[0];
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, remain);
        if (pr == 0) {
            timed_out = true;
            break;
        }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        char buf[4096];
        const ssize_t n = ::read(fds[0], buf, sizeof buf);
        if (n > 0) {
            if (out.size() < kMaxOut) {
                const size_t take = std::min(static_cast<size_t>(n), kMaxOut - out.size());
                out.append(buf, take);
            }
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    ::close(fds[0]);
    if (timed_out) ::kill(pid, SIGKILL);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (timed_out) return {};
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return {};
    ok = true;
    return out;
}

std::string resolve_git_root_commit(const fs::path& root, const std::string& rel,
                                    std::vector<std::string>& warnings) {
    fs::path gitdir;
    if (!find_git_dir(root, gitdir)) {
        warnings.push_back("NODATA:no-git:" + rel);
        return {};
    }
    const std::string head = resolve_head_sha(gitdir);
    std::string gitbin;
    if (!find_git_in_path(gitbin)) {
        warnings.push_back("NODATA:no-git-binary:" + rel);
        return {};
    }
    std::vector<std::string> args = {"rev-list", "--max-parents=0",
                                     head.empty() ? "HEAD" : head};
    bool ok = false;
    std::string out = run_capture(gitbin, root, args, 2000, ok);
    out = trim_copy(out);
    if (ok && !out.empty()) {
        const auto nl = out.find('\n');
        if (nl != std::string::npos) out = out.substr(0, nl);
        return out;
    }
    warnings.push_back("NODATA:git-root-commit-unavailable:" + rel);
    return {};
}

constexpr const char* kCrockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

std::string crockford_base32(const uint8_t* data, size_t len) {
    std::string out;
    uint32_t buffer = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        buffer = (buffer << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(kCrockford[(buffer >> bits) & 0x1Fu]);
        }
    }
    if (bits > 0) {
        out.push_back(kCrockford[(buffer << (5 - bits)) & 0x1Fu]);
    }
    return out;
}

struct Observation {
    fs::path abs;
    std::string rel;
    uint64_t dev = 0;
    uint64_t ino = 0;
    uint64_t last_seen_ns = 0;
    uint64_t file_count = 0;
    std::string git_root_commit;
    std::string tree_hash;
    std::string manifest_key;
    std::vector<std::string> manifests;
    RightsClass rights = RightsClass::UnknownQuarantine;
    RepoRightsClass repo_rights = RepoRightsClass::Quarantine;
    PrivacyClass privacy = PrivacyClass::LocalOnly;
};

std::string inode_key(uint64_t dev, uint64_t ino) {
    return std::to_string(dev) + ":" + std::to_string(ino);
}

std::string mint_repo_uid(const Observation& o) {
    /* Identity is content, not location (Plan 19 §2).  A symlinked path and
     * its real path therefore mint the same uid, and a byte-identical copy is
     * the same identity.  dev/ino/rel are entropy of last resort only when no
     * stable content fact exists (an empty tree with no manifest and no git),
     * so two distinct empty directories are still two identities. */
    std::string tuple;
    tuple += "cyber-repo-uid-v2\n";
    tuple += o.git_root_commit;
    tuple.push_back('\n');
    tuple += o.tree_hash;
    tuple.push_back('\n');
    tuple += o.manifest_key;
    tuple.push_back('\n');
    if (o.git_root_commit.empty() && o.manifest_key.empty() && o.file_count == 0) {
        tuple += std::to_string(o.dev) + ":" + std::to_string(o.ino);
        tuple.push_back('\n');
        tuple += o.rel;
    }
    const cyber::core::Sha256Digest dig =
        cyber::core::sha256_scalar(tuple.data(), tuple.size());
    const std::string enc = crockford_base32(dig.data(), dig.size());
    return "repo_" + enc.substr(0, 26);
}

bool path_is_under(const std::string& p, const fs::path& root) {
    const std::string r = root.generic_string();
    if (p == r) return true;
    if (p.size() <= r.size()) return false;
    if (p.compare(0, r.size(), r) != 0) return false;
    return r.empty() || r.back() == '/' || p[r.size()] == '/';
}

/* ------------------------------ canonical JSON ----------------------------- */

void json_escape_into(std::string_view s, std::string& out) {
    static constexpr char kHex[] = "0123456789abcdef";
    for (const char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xFu]);
                    out.push_back(kHex[c & 0xFu]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
}

const char* rights_name(RightsClass r) {
    switch (r) {
        case RightsClass::OwnerAuthorized: return "OwnerAuthorized";
        case RightsClass::Permissive: return "Permissive";
        case RightsClass::UnknownQuarantine: return "UnknownQuarantine";
    }
    return "UnknownQuarantine";
}

const char* privacy_name(PrivacyClass p) {
    switch (p) {
        case PrivacyClass::LocalOnly: return "LocalOnly";
        case PrivacyClass::Internal: return "Internal";
        case PrivacyClass::Public: return "Public";
    }
    return "LocalOnly";
}

bool parse_rights(const std::string& s, RightsClass& out) {
    if (s == "OwnerAuthorized") { out = RightsClass::OwnerAuthorized; return true; }
    if (s == "Permissive") { out = RightsClass::Permissive; return true; }
    if (s == "UnknownQuarantine") { out = RightsClass::UnknownQuarantine; return true; }
    return false;
}

bool parse_privacy(const std::string& s, PrivacyClass& out) {
    if (s == "LocalOnly") { out = PrivacyClass::LocalOnly; return true; }
    if (s == "Internal") { out = PrivacyClass::Internal; return true; }
    if (s == "Public") { out = PrivacyClass::Public; return true; }
    return false;
}

struct JsonValue {
    enum class Kind : uint8_t { Null, Bool, Number, String, Array, Object };
    Kind kind = Kind::Null;
    bool boolean = false;
    uint64_t number = 0;
    std::string str;
    std::vector<JsonValue> arr;
    std::vector<std::pair<std::string, JsonValue>> obj;

    const JsonValue* find(std::string_view key) const {
        for (const auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

class JsonParser {
public:
    explicit JsonParser(std::string_view s) : s_(s) {}

    bool parse(JsonValue& out) {
        skip_ws();
        if (!parse_value(out, 0)) return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    std::string_view s_;
    size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consume(char c) {
        if (pos_ < s_.size() && s_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool literal(const char* lit) {
        const size_t n = std::strlen(lit);
        if (pos_ + n > s_.size()) return false;
        if (s_.compare(pos_, n, lit) != 0) return false;
        pos_ += n;
        return true;
    }

    bool parse_value(JsonValue& v, int depth) {
        if (depth > 16) return false;
        skip_ws();
        if (pos_ >= s_.size()) return false;
        const char c = s_[pos_];
        if (c == '{') return parse_object(v, depth + 1);
        if (c == '[') return parse_array(v, depth + 1);
        if (c == '"') {
            v.kind = JsonValue::Kind::String;
            return parse_string(v.str);
        }
        if (c == 't') {
            if (!literal("true")) return false;
            v.kind = JsonValue::Kind::Bool;
            v.boolean = true;
            return true;
        }
        if (c == 'f') {
            if (!literal("false")) return false;
            v.kind = JsonValue::Kind::Bool;
            v.boolean = false;
            return true;
        }
        if (c == 'n') {
            if (!literal("null")) return false;
            v.kind = JsonValue::Kind::Null;
            return true;
        }
        if (c >= '0' && c <= '9') return parse_number(v);
        return false;
    }

    bool parse_number(JsonValue& v) {
        uint64_t n = 0;
        const size_t start = pos_;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
            const uint64_t d = static_cast<uint64_t>(s_[pos_] - '0');
            if (n > (UINT64_MAX - d) / 10ull) return false;
            n = n * 10ull + d;
            ++pos_;
        }
        if (pos_ == start) return false;
        v.kind = JsonValue::Kind::Number;
        v.number = n;
        return true;
    }

    bool parse_hex4(uint32_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        out = v;
        return true;
    }

    bool parse_string(std::string& out) {
        if (!consume('"')) return false;
        out.clear();
        while (pos_ < s_.size()) {
            const unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                const char e = s_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800u && cp <= 0xDBFFu) {
                            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
                                return false;
                            }
                            pos_ += 2;
                            uint32_t low = 0;
                            if (!parse_hex4(low)) return false;
                            if (low < 0xDC00u || low > 0xDFFFu) return false;
                            cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
                        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                            return false;
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: return false;
                }
            } else {
                if (c < 0x20u) return false;
                out.push_back(static_cast<char>(c));
            }
        }
        return false;
    }

    bool parse_array(JsonValue& v, int depth) {
        if (!consume('[')) return false;
        v.kind = JsonValue::Kind::Array;
        skip_ws();
        if (consume(']')) return true;
        for (;;) {
            JsonValue item;
            if (!parse_value(item, depth)) return false;
            v.arr.push_back(std::move(item));
            skip_ws();
            if (consume(']')) return true;
            if (!consume(',')) return false;
            skip_ws();
        }
    }

    bool parse_object(JsonValue& v, int depth) {
        if (!consume('{')) return false;
        v.kind = JsonValue::Kind::Object;
        skip_ws();
        if (consume('}')) return true;
        for (;;) {
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (!consume(':')) return false;
            JsonValue item;
            if (!parse_value(item, depth)) return false;
            v.obj.emplace_back(std::move(key), std::move(item));
            skip_ws();
            if (consume('}')) return true;
            if (!consume(',')) return false;
            skip_ws();
        }
    }
};

bool contains(std::string_view hay, std::string_view needle) {
    return hay.find(needle) != std::string_view::npos;
}

bool contains_owner_phrase(const std::string& lower) {
    return contains(lower, "owner-authorized") || contains(lower, "owner authorized") ||
           contains(lower, "owner-authorization") || contains(lower, "owner authorization");
}

bool contains_permissive_grant(const std::string& lower) {
    if (contains(lower, "permission is hereby granted, free of charge")) return true;
    if (contains(lower, "apache license")) return true;
    if (contains(lower, "redistribution and use in source and binary forms")) return true;
    if (contains(lower, "permission to use, copy, modify, and/or distribute this software")) return true;
    if (contains(lower, "spdx-license-identifier: mit")) return true;
    if (contains(lower, "spdx-license-identifier: apache")) return true;
    if (contains(lower, "spdx-license-identifier: bsd")) return true;
    if (contains(lower, "spdx-license-identifier: isc")) return true;
    return false;
}

/* Copyleft markers.  A GPL obligation is never downgraded by ownership, a
 * rename or a more permissive sibling marker: the strongest one wins. */
bool contains_copyleft_marker(const std::string& lower) {
    if (contains(lower, "gnu general public license")) return true;
    if (contains(lower, "gnu lesser general public license")) return true;
    if (contains(lower, "gnu affero general public license")) return true;
    if (contains(lower, "spdx-license-identifier: gpl")) return true;
    if (contains(lower, "spdx-license-identifier: lgpl")) return true;
    if (contains(lower, "spdx-license-identifier: agpl")) return true;
    if (contains(lower, "gpl-2.0") || contains(lower, "gpl-3.0")) return true;
    if (contains(lower, "gplv2") || contains(lower, "gplv3")) return true;
    if (contains(lower, "copyleft")) return true;
    return false;
}

struct LicenseMarkers {
    bool any = false;
    bool owner = false;
    bool permissive = false;
    bool copyleft = false;
};

/* Bounded read of every top-level LICENSE* regular file. */
LicenseMarkers read_license_markers(const fs::path& repo_root) {
    LicenseMarkers m;
    std::error_code ec;
    const fs::file_status st = fs::status(repo_root, ec);
    if (ec || !fs::is_directory(st)) return m;

    uint64_t remaining = kMaxLicenseTotal;
    fs::directory_iterator it(repo_root, ec);
    if (ec) return m;
    for (; it != fs::directory_iterator(); it.increment(ec)) {
        if (ec) break;
        std::string name = it->path().filename().string();
        for (char& c : name) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        if (name.rfind("LICENSE", 0) != 0) continue;

        std::error_code sec;
        const fs::file_status sst = it->symlink_status(sec);
        if (sec || !fs::is_regular_file(sst)) continue;

        struct stat sb {};
        uint64_t fsize = 0;
        if (::stat(it->path().c_str(), &sb) == 0 && sb.st_size > 0) {
            fsize = static_cast<uint64_t>(sb.st_size);
        }
        const uint64_t want = std::min({fsize, kMaxLicenseFile, remaining});
        if (fsize > 0 && want == 0) break;

        std::string text;
        if (!read_bytes(it->path(), want, text)) continue;
        remaining -= want;
        m.any = true;
        std::string lower = text;
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (contains_owner_phrase(lower)) m.owner = true;
        if (contains_permissive_grant(lower)) m.permissive = true;
        if (contains_copyleft_marker(lower)) m.copyleft = true;
    }
    return m;
}

/* Dependency / VCS subtrees are never the operator's own work.  Component
 * wise (never a substring), so "vendorlib" is not "vendor". */
bool is_third_party_component(std::string_view name) {
    std::string lower(name);
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return lower == "node_modules" || lower == "vendor" || lower == "third_party" ||
           lower == "third-party" || lower == ".nuget" || lower == ".git";
}

bool has_third_party_component(const fs::path& rel) {
    for (const auto& part : rel) {
        if (is_third_party_component(part.string())) return true;
    }
    return false;
}

} // namespace

RightsClass classify_rights(const fs::path& repo_root) {
    const LicenseMarkers m = read_license_markers(repo_root);
    if (m.owner) return RightsClass::OwnerAuthorized;
    if (m.permissive) return RightsClass::Permissive;
    return RightsClass::UnknownQuarantine;
}

const char* repo_rights_name(RepoRightsClass cls) noexcept {
    switch (cls) {
        case RepoRightsClass::OperatorOwned: return "OperatorOwned";
        case RepoRightsClass::PermissiveOss: return "PermissiveOss";
        case RepoRightsClass::CopyleftGpl:   return "CopyleftGpl";
        case RepoRightsClass::Quarantine:    return "Quarantine";
    }
    return "Quarantine";
}

bool parse_repo_rights(std::string_view name, RepoRightsClass& out) noexcept {
    if (name == "OperatorOwned" || name == "operator-owned" || name == "operator_owned") {
        out = RepoRightsClass::OperatorOwned;
        return true;
    }
    if (name == "PermissiveOss" || name == "permissive-oss" || name == "permissive_oss" ||
        name == "Permissive") {
        out = RepoRightsClass::PermissiveOss;
        return true;
    }
    if (name == "CopyleftGpl" || name == "copyleft-gpl" || name == "copyleft_gpl" ||
        name == "Copyleft") {
        out = RepoRightsClass::CopyleftGpl;
        return true;
    }
    if (name == "Quarantine" || name == "quarantine" ||
        name == "UnknownQuarantine" || name == "unknown-quarantine") {
        out = RepoRightsClass::Quarantine;
        return true;
    }
    out = RepoRightsClass::Quarantine;
    return false;
}

fs::path operator_workspace_root() {
    if (const char* env = std::getenv("CYBER_WORKSPACE_ROOT"); env != nullptr && env[0] != '\0') {
        return fs::path(env);
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
        return fs::path(home) / "Documents" / "Github";
    }
    return {};
}

RepoRightsClass classify_repo_rights(const fs::path& repo_root, const fs::path& workspace_root) {
    std::error_code ec;
    const fs::path canon = fs::weakly_canonical(repo_root, ec);
    if (ec) return RepoRightsClass::Quarantine;
    if (!fs::is_directory(canon, ec) || ec) return RepoRightsClass::Quarantine;

    /* The measured licence obligation is independent of ownership and is
     * never dropped: copyleft outranks a permissive marker, both outrank the
     * bare ownership default. */
    const LicenseMarkers markers = read_license_markers(canon);
    if (markers.copyleft) return RepoRightsClass::CopyleftGpl;
    if (markers.permissive) return RepoRightsClass::PermissiveOss;

    if (workspace_root.empty()) return RepoRightsClass::Quarantine;
    std::error_code wec;
    const fs::path ws = fs::weakly_canonical(workspace_root, wec);
    if (wec) return RepoRightsClass::Quarantine;
    if (!path_is_under(canon.generic_string(), ws)) return RepoRightsClass::Quarantine;
    if (has_third_party_component(canon.lexically_relative(ws))) {
        return RepoRightsClass::Quarantine;
    }
    return RepoRightsClass::OperatorOwned;
}

RepoRightsClass classify_repo_rights(const fs::path& repo_root) {
    return classify_repo_rights(repo_root, operator_workspace_root());
}

bool is_operator_workspace_path(const fs::path& p) {
    const fs::path ws = operator_workspace_root();
    if (ws.empty()) return false;
    std::error_code ec;
    const fs::path canon = fs::weakly_canonical(p, ec);
    if (ec) return false;
    std::error_code wec;
    const fs::path wscan = fs::weakly_canonical(ws, wec);
    if (wec) return false;
    if (!path_is_under(canon.generic_string(), wscan)) return false;
    return !has_third_party_component(canon.lexically_relative(wscan));
}

const char* use_purpose_name(UsePurpose purpose) noexcept {
    switch (purpose) {
        case UsePurpose::LocalIndex: return "LocalIndex";
        case UsePurpose::LocalAnalysis: return "LocalAnalysis";
        case UsePurpose::BuildAndTest: return "BuildAndTest";
        case UsePurpose::InternalStudy: return "InternalStudy";
        case UsePurpose::Transfer: return "Transfer";
        case UsePurpose::Export: return "Export";
        case UsePurpose::Publish: return "Publish";
        case UsePurpose::Train: return "Train";
        case UsePurpose::Pack: return "Pack";
    }
    return "Unknown";
}

const char* rights_decision_name(RightsDecision decision) noexcept {
    switch (decision) {
        case RightsDecision::Allow: return "Allow";
        case RightsDecision::RequireAuthorization: return "RequireAuthorization";
        case RightsDecision::Deny: return "Deny";
        case RightsDecision::NoData: return "NoData";
    }
    return "NoData";
}

const char* rights_class_name(RightsClass cls) noexcept { return rights_name(cls); }

namespace {

bool is_local_purpose(UsePurpose purpose) noexcept {
    switch (purpose) {
        case UsePurpose::LocalIndex:
        case UsePurpose::LocalAnalysis:
        case UsePurpose::BuildAndTest:
        case UsePurpose::InternalStudy:
        case UsePurpose::Transfer:
        case UsePurpose::Train:
        case UsePurpose::Pack:
            return true;
        case UsePurpose::Export:
        case UsePurpose::Publish:
            return false;
    }
    return false;
}

/* The workspace licence policy for a *measured* basis.
 *
 * This is the branch the single rights authority (kg::decide_provenance_use)
 * falls back to for a basis that is neither locally owned nor unknown-rights:
 * local use of a copy in the operator's workspace is not redistribution, so
 * the licence class is recorded but never blocks; boundary use (Export /
 * Publish) stays governed by the licence.  The authority owns the
 * locally-owned Allow and the unknown-rights Deny; this function must not
 * re-enter it. */
RightsDecision decide_license_use(const RightsBasis& basis, UsePurpose purpose) noexcept {
    if (is_local_purpose(purpose)) {
        if (basis.operator_owned) return RightsDecision::Allow;
        return RightsDecision::NoData;
    }
    if (basis.third_party_license) return RightsDecision::RequireAuthorization;
    if (basis.owner_authorized) return RightsDecision::RequireAuthorization;
    return RightsDecision::Deny;
}

} // namespace

RightsDecision decide_use(const RightsBasis& basis, UsePurpose purpose) noexcept {
    /* Delegate to the single rights authority.  For a locally-owned basis it
     * answers Allow for every purpose; for unknown rights that are not local
     * it answers Deny for every purpose.  For a measured licence it falls back
     * to this function, so that branch is resolved by decide_license_use
     * rather than by re-entering the authority (which would recurse). */
    if (basis.operator_owned || basis.cls == RightsClass::UnknownQuarantine) {
        return cyber::kg::decide_provenance_use(basis, purpose);
    }
    return decide_license_use(basis, purpose);
}

RightsBasis basis_for(const RepoEntry& entry) {
    RightsBasis basis;
    basis.cls = entry.rights;
    /* Presence in the registry means the repository was measured on this
     * machine: that is the operator-owned fact the rights authority keys on.
     * The licence class is provenance and is recorded alongside it. */
    basis.operator_owned = entry.present;
    basis.owner_authorized = entry.rights == RightsClass::OwnerAuthorized;
    basis.third_party_license = entry.rights == RightsClass::Permissive;
    switch (entry.rights) {
        case RightsClass::OwnerAuthorized:
            basis.reason = "rights=OwnerAuthorized";
            break;
        case RightsClass::Permissive:
            basis.reason = "rights=Permissive:third-party-terms-apply-to-boundary-use";
            break;
        case RightsClass::UnknownQuarantine:
            basis.reason = "rights=UnknownQuarantine:local-owned-usable-nonlocal-denied";
            break;
    }
    if (!entry.present) basis.reason += ":not-present-local";
    return basis;
}

RightsDecision decide_repo_use(const RepoEntry& entry, UsePurpose purpose) {
    /* Absence is typed absence, not a rights refusal: there is no material to
     * use, export or publish.  The rights authority decides only material that
     * is present on this machine. */
    if (!entry.present) return RightsDecision::NoData;
    return decide_use(basis_for(entry), purpose);
}

ScanResult WorkspaceRegistry::scan(const fs::path& root_in, const ScanLimits& limits) {
    ScanResult result;
    pending_scan_root_.clear();

    std::error_code ec;
    /* weakly_canonical: symlinks are resolved for the part that exists, and a
     * missing suffix does not silently change the identity of the rest. */
    const fs::path root = fs::weakly_canonical(root_in, ec);
    if (ec || !fs::is_directory(root, ec)) {
        result.warnings.push_back("NODATA:root-unreadable:" + root_in.string());
        return result;
    }
    pending_scan_root_ = root;

    struct FileRec {
        fs::path abs;
        std::string rel;
        uint64_t size = 0;
        uint64_t blocks = 0;
        uint64_t mtime_ns = 0;
        bool hashed = false;
        bool incomplete = false;
        std::string digest;
    };
    struct DirRec {
        fs::path abs;
        std::string rel;
        uint32_t depth = 0;
        bool has_git = false;
        bool has_cyber = false;
        bool has_top_manifest = false;
    };

    std::vector<FileRec> files;
    std::vector<DirRec> dirs;
    std::vector<std::string> depth_cut_dirs;

    struct Item {
        fs::path p;
        uint32_t depth;
    };
    std::vector<Item> stack;
    stack.push_back({root, 0});

    uint64_t entries_seen = 0;
    uint64_t remaining_bytes = limits.max_bytes_read;
    bool entries_truncated = false;
    bool budget_truncated = false;
    bool hash_budget_spent = false;

    while (!stack.empty()) {
        const Item item = stack.back();
        stack.pop_back();

        DirRec dr;
        dr.abs = item.p;
        dr.rel = rel_generic(root, item.p);
        dr.depth = item.depth;
        dr.has_git = fs::exists(item.p / ".git", ec);
        ec.clear();
        dr.has_cyber = fs::exists(item.p / ".cyber", ec);
        ec.clear();

        std::vector<fs::directory_entry> ents;
        fs::directory_iterator it(item.p, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            result.warnings.push_back("NODATA:unreadable-dir:" + dr.rel);
            ec.clear();
            dirs.push_back(std::move(dr));
            continue;
        }
        bool iter_error = false;
        for (; it != fs::directory_iterator(); it.increment(ec)) {
            if (ec) {
                iter_error = true;
                break;
            }
            ents.push_back(*it);
        }
        if (iter_error) result.warnings.push_back("NODATA:dir-iteration:" + dr.rel);
        ec.clear();
        std::sort(ents.begin(), ents.end(), [](const fs::directory_entry& a, const fs::directory_entry& b) {
            return a.path().filename().string() < b.path().filename().string();
        });

        bool stop = false;
        for (const auto& ent : ents) {
            if (entries_seen >= limits.max_entries) {
                entries_truncated = true;
                stop = true;
                break;
            }
            ++entries_seen;

            const std::string name = ent.path().filename().string();
            std::error_code sec;
            const fs::file_status sst = ent.symlink_status(sec);
            if (sec) {
                result.warnings.push_back("NODATA:stat:" + rel_generic(root, ent.path()));
                continue;
            }
            if (fs::is_symlink(sst)) {
                result.warnings.push_back("alias:not-followed:" + rel_generic(root, ent.path()));
                ++result.skipped;
                continue;
            }
            if (fs::is_directory(sst)) {
                if (is_ignored_dir(name)) {
                    ++result.skipped;
                    continue;
                }
                if (item.depth < limits.max_depth) {
                    stack.push_back({ent.path(), item.depth + 1});
                } else {
                    depth_cut_dirs.push_back(rel_generic(root, ent.path()));
                }
                continue;
            }
            if (!fs::is_regular_file(sst)) {
                ++result.skipped;
                continue;
            }

            struct stat sb {};
            if (::stat(ent.path().c_str(), &sb) != 0) {
                result.warnings.push_back("NODATA:stat:" + rel_generic(root, ent.path()));
                continue;
            }

            FileRec fr;
            fr.abs = ent.path();
            fr.rel = rel_generic(root, ent.path());
            fr.size = sb.st_size > 0 ? static_cast<uint64_t>(sb.st_size) : 0;
            fr.blocks = sb.st_blocks > 0 ? static_cast<uint64_t>(sb.st_blocks) : 0;
            fr.mtime_ns = stat_mtime_ns(sb);
            const uint64_t alloc = fr.blocks * 512ull;
            const bool sparse =
                fr.size >= kMiB && alloc < fr.size && (alloc * 8ull) < fr.size;
            const bool manifest = is_manifest_rel(fr.rel);
            if (is_manifest_name(name)) dr.has_top_manifest = true;

            if (sparse && !manifest) {
                fr.digest = metadata_digest('M', fr.size, fr.mtime_ns, fr.blocks);
                result.warnings.push_back("NODATA:sparse-full-hash:" + fr.rel);
            } else if (fr.size > kMaxHashFile && !manifest) {
                fr.digest = metadata_digest('M', fr.size, fr.mtime_ns, fr.blocks);
                result.warnings.push_back("NODATA:oversize-metadata-only:" + fr.rel);
            } else if (hash_budget_spent) {
                fr.incomplete = true;
                fr.digest = metadata_digest('B', fr.size, fr.mtime_ns, fr.blocks);
            } else {
                uint64_t want = fr.size;
                if (manifest && want > kMaxHashFile) want = kMaxHashFile;
                if (want <= remaining_bytes) {
                    std::string hex;
                    if (hash_file_bounded(fr.abs, want, remaining_bytes, hex)) {
                        fr.hashed = true;
                        fr.digest = "C:" + hex;
                    } else {
                        fr.incomplete = true;
                        fr.digest = metadata_digest('B', fr.size, fr.mtime_ns, fr.blocks);
                        result.warnings.push_back("NODATA:hash-read-failed:" + fr.rel);
                    }
                } else {
                    fr.incomplete = true;
                    fr.digest = metadata_digest('B', fr.size, fr.mtime_ns, fr.blocks);
                    budget_truncated = true;
                    hash_budget_spent = true;
                }
            }
            files.push_back(std::move(fr));
        }
        dirs.push_back(std::move(dr));
        if (stop) break;
    }

    if (entries_truncated || budget_truncated || !depth_cut_dirs.empty()) result.truncated = true;
    if (entries_truncated) result.warnings.push_back("NODATA:scan-truncated:max-entries");
    if (budget_truncated) result.warnings.push_back("NODATA:scan-truncated:max-bytes-read");
    if (!depth_cut_dirs.empty()) {
        result.warnings.push_back("NODATA:scan-truncated:max-depth:" + depth_cut_dirs.front());
    }

    /* Repository roots: .git/.cyber always; a manifest only if no repo ancestor. */
    std::sort(dirs.begin(), dirs.end(), [](const DirRec& a, const DirRec& b) {
        if (a.depth != b.depth) return a.depth < b.depth;
        return a.rel < b.rel;
    });
    std::vector<DirRec> repo_dirs;
    std::set<std::string> repo_rel_set;
    auto has_repo_ancestor = [&](const std::string& rel) -> bool {
        if (repo_rel_set.count(std::string())) return true;
        if (rel.empty()) return false;
        fs::path p(rel);
        for (fs::path parent = p.parent_path(); !parent.empty(); parent = parent.parent_path()) {
            if (repo_rel_set.count(parent.generic_string())) return true;
        }
        return false;
    };
    for (const auto& d : dirs) {
        const bool candidate =
            d.has_git || d.has_cyber || (d.has_top_manifest && !has_repo_ancestor(d.rel));
        if (candidate) {
            repo_dirs.push_back(d);
            repo_rel_set.insert(d.rel);
        }
    }

    /* Assign every file to the deepest enclosing repository root. */
    std::vector<size_t> deepest_order(repo_dirs.size());
    for (size_t i = 0; i < deepest_order.size(); ++i) deepest_order[i] = i;
    std::sort(deepest_order.begin(), deepest_order.end(), [&](size_t a, size_t b) {
        if (repo_dirs[a].rel.size() != repo_dirs[b].rel.size())
            return repo_dirs[a].rel.size() > repo_dirs[b].rel.size();
        return repo_dirs[a].rel < repo_dirs[b].rel;
    });
    auto owner_of = [&](const std::string& file_rel) -> size_t {
        for (const size_t idx : deepest_order) {
            const std::string& rr = repo_dirs[idx].rel;
            if (rr.empty()) return idx;
            if (file_rel.size() > rr.size() && file_rel.compare(0, rr.size(), rr) == 0 &&
                file_rel[rr.size()] == '/') {
                return idx;
            }
            if (file_rel == rr) return idx;
        }
        return repo_dirs.size();
    };

    std::vector<std::vector<const FileRec*>> owned(repo_dirs.size());
    for (const auto& f : files) {
        const size_t idx = owner_of(f.rel);
        if (idx < repo_dirs.size()) owned[idx].push_back(&f);
    }

    auto rel_is_within = [](const std::string& child, const std::string& parent) -> bool {
        if (parent.empty()) return true;
        if (child == parent) return true;
        if (child.size() <= parent.size()) return false;
        return child.compare(0, parent.size(), parent) == 0 && child[parent.size()] == '/';
    };

    std::vector<Observation> observations;
    observations.reserve(repo_dirs.size());
    for (size_t i = 0; i < repo_dirs.size(); ++i) {
        Observation o;
        std::error_code cec;
        o.abs = fs::weakly_canonical(repo_dirs[i].abs, cec);
        if (cec) o.abs = repo_dirs[i].abs;
        o.rel = repo_dirs[i].rel;

        struct stat sb {};
        if (::stat(o.abs.c_str(), &sb) == 0) {
            o.dev = static_cast<uint64_t>(sb.st_dev);
            o.ino = static_cast<uint64_t>(sb.st_ino);
        }

        auto& list = owned[i];
        o.file_count = list.size();
        std::sort(list.begin(), list.end(), [](const FileRec* a, const FileRec* b) {
            return a->rel < b->rel;
        });

        std::string tree_buf;
        bool tree_incomplete = entries_truncated;
        for (const auto& cut : depth_cut_dirs) {
            if (rel_is_within(cut, o.rel)) {
                tree_incomplete = true;
                break;
            }
        }
        for (const FileRec* f : list) {
            const std::string rr = sub_rel(o.rel, f->rel);
            o.manifests.push_back(rr);
            tree_buf += rr;
            tree_buf.push_back('\0');
            tree_buf += f->digest;
            tree_buf.push_back('\n');
            if (f->incomplete) tree_incomplete = true;
            if (f->mtime_ns > o.last_seen_ns) o.last_seen_ns = f->mtime_ns;
        }
        /* Keep only actual manifest paths in the manifest set. */
        std::vector<std::string> manifests;
        for (const std::string& m : o.manifests) {
            if (is_manifest_rel(m)) manifests.push_back(m);
        }
        o.manifests = std::move(manifests);
        std::sort(o.manifests.begin(), o.manifests.end());
        o.manifests.erase(std::unique(o.manifests.begin(), o.manifests.end()), o.manifests.end());
        o.manifest_key = manifest_key_of(o.manifests);

        if (tree_incomplete) {
            o.tree_hash.clear();
            result.warnings.push_back("NODATA:tree-hash-truncated:" + o.rel);
        } else {
            o.tree_hash = cyber::core::sha256_hex(std::string_view(tree_buf));
        }

        o.git_root_commit = resolve_git_root_commit(o.abs, o.rel, result.warnings);
        o.rights = classify_rights(o.abs);
        o.repo_rights = classify_repo_rights(o.abs);
        o.privacy = PrivacyClass::LocalOnly;

        observations.push_back(std::move(o));
    }

    /* Index the registry in deterministic (repo_uid) order. */
    std::vector<const RepoEntry*> sorted_entries;
    sorted_entries.reserve(entries_.size());
    for (const auto& e : entries_) sorted_entries.push_back(&e);
    std::sort(sorted_entries.begin(), sorted_entries.end(), [](const RepoEntry* a, const RepoEntry* b) {
        if (a->repo_uid != b->repo_uid) return a->repo_uid < b->repo_uid;
        return a->root_path < b->root_path;
    });
    struct IdRecord {
        std::string uid;
        std::string tree_hash;
    };
    std::map<std::string, IdRecord> by_inode;
    std::map<std::string, IdRecord> by_root_commit;
    std::map<std::string, IdRecord> by_tree;
    std::map<std::string, IdRecord> by_manifest;
    std::map<std::string, IdRecord> by_path;
    for (const RepoEntry* e : sorted_entries) {
        const IdRecord rec{e->repo_uid, e->tree_hash};
        if (e->dev != 0 || e->ino != 0) by_inode.emplace(inode_key(e->dev, e->ino), rec);
        if (!e->git_root_commit.empty()) by_root_commit.emplace(e->git_root_commit, rec);
        if (!e->tree_hash.empty()) by_tree.emplace(e->tree_hash, rec);
        const std::string mk = manifest_key_of(e->manifests);
        if (!mk.empty()) by_manifest.emplace(mk, rec);
        if (!e->root_path.empty()) by_path.emplace(e->root_path, rec);
    }

    /* Known locators first so a duplicate never steals the canonical path. */
    std::sort(observations.begin(), observations.end(), [&](const Observation& a, const Observation& b) {
        const bool ka = by_path.count(a.abs.string()) != 0;
        const bool kb = by_path.count(b.abs.string()) != 0;
        if (ka != kb) return ka;
        return a.abs.string() < b.abs.string();
    });

    auto tree_conflict = [](const std::string& a, const std::string& b) {
        return !a.empty() && !b.empty() && a != b;
    };

    std::map<std::string, std::string> uid_to_path;
    std::map<std::string, std::string> uid_to_tree;
    for (const auto& o : observations) {
        std::string uid;
        bool stop = false;

        if (o.dev != 0 || o.ino != 0) {
            const auto hit = by_inode.find(inode_key(o.dev, o.ino));
            if (hit != by_inode.end()) {
                uid = hit->second.uid;
                stop = true;
            }
        }
        if (!stop && !o.git_root_commit.empty()) {
            const auto hit = by_root_commit.find(o.git_root_commit);
            if (hit != by_root_commit.end()) {
                if (tree_conflict(o.tree_hash, hit->second.tree_hash)) {
                    result.warnings.push_back("fork:root-commit-different-tree:" + o.rel);
                } else {
                    uid = hit->second.uid;
                }
                stop = true;
            }
        }
        if (!stop && !o.tree_hash.empty()) {
            const auto hit = by_tree.find(o.tree_hash);
            if (hit != by_tree.end()) {
                uid = hit->second.uid;
                stop = true;
            }
        }
        if (!stop && !o.manifest_key.empty()) {
            const auto hit = by_manifest.find(o.manifest_key);
            if (hit != by_manifest.end()) {
                if (tree_conflict(o.tree_hash, hit->second.tree_hash)) {
                    result.warnings.push_back("manifest-collision:new-identity:" + o.rel);
                } else {
                    uid = hit->second.uid;
                }
                stop = true;
            }
        }
        if (!stop) {
            const auto hit = by_path.find(o.abs.string());
            if (hit != by_path.end()) {
                uid = hit->second.uid;
                result.warnings.push_back("identity:path-only:" + o.rel);
            }
        }
        if (uid.empty()) uid = mint_repo_uid(o);

        if (uid_to_path.count(uid) != 0) {
            /* A byte-identical repo is a link to the canonical identity, not
             * a second repository: index once, never double-count.  When the
             * content no longer matches the canonical entry seen in this scan
             * (a fork of a stale snapshot) the link would be a lie, so it is
             * reported as stale content instead. */
            const auto current = uid_to_tree.find(uid);
            const bool content_matches =
                o.tree_hash.empty() || current == uid_to_tree.end() ||
                current->second.empty() || current->second == o.tree_hash;
            if (content_matches) {
                result.duplicates.push_back(DuplicateLink{uid, o.abs.string(), o.tree_hash});
                result.warnings.push_back("duplicate:" + o.rel + ":same_as:" + uid);
            } else {
                result.warnings.push_back("duplicate-stale-content:" + o.rel + ":" + uid);
            }
            ++result.skipped;
            continue;
        }
        uid_to_path.emplace(uid, o.abs.string());
        uid_to_tree.emplace(uid, o.tree_hash);

        const IdRecord rec{uid, o.tree_hash};
        if (o.dev != 0 || o.ino != 0) by_inode.emplace(inode_key(o.dev, o.ino), rec);
        if (!o.git_root_commit.empty()) by_root_commit.emplace(o.git_root_commit, rec);
        if (!o.tree_hash.empty()) by_tree.emplace(o.tree_hash, rec);
        if (!o.manifest_key.empty()) by_manifest.emplace(o.manifest_key, rec);
        by_path.emplace(o.abs.string(), rec);

        RepoEntry e;
        e.repo_uid = uid;
        e.root_path = o.abs.string();
        e.dev = o.dev;
        e.ino = o.ino;
        e.git_root_commit = o.git_root_commit;
        e.tree_hash = o.tree_hash;
        e.manifests = o.manifests;
        e.rights = o.rights;
        e.privacy = o.privacy;
        e.last_seen_ns = o.last_seen_ns;
        e.present = true;
        e.repo_rights = o.repo_rights;
        result.repos.push_back(std::move(e));
    }

    std::sort(result.repos.begin(), result.repos.end(),
              [](const RepoEntry& a, const RepoEntry& b) { return a.repo_uid < b.repo_uid; });
    std::sort(result.duplicates.begin(), result.duplicates.end(),
              [](const DuplicateLink& a, const DuplicateLink& b) {
                  if (a.duplicate_of != b.duplicate_of) return a.duplicate_of < b.duplicate_of;
                  return a.root_path < b.root_path;
              });
    result.duplicates.erase(
        std::unique(result.duplicates.begin(), result.duplicates.end(),
                    [](const DuplicateLink& a, const DuplicateLink& b) {
                        return a.duplicate_of == b.duplicate_of && a.root_path == b.root_path;
                    }),
        result.duplicates.end());
    return result;
}

void WorkspaceRegistry::merge(const ScanResult& result) {
    std::set<std::string> incoming;
    for (const auto& e : result.repos) incoming.insert(e.repo_uid);

    for (const auto& e : result.repos) {
        auto it = std::find_if(entries_.begin(), entries_.end(),
                               [&](const RepoEntry& x) { return x.repo_uid == e.repo_uid; });
        if (it != entries_.end()) {
            *it = e;
        } else {
            entries_.push_back(e);
        }
    }

    for (const auto& d : result.duplicates) {
        auto it = std::find_if(duplicates_.begin(), duplicates_.end(),
                               [&](const DuplicateLink& x) {
                                   return x.duplicate_of == d.duplicate_of &&
                                          x.root_path == d.root_path;
                               });
        if (it != duplicates_.end()) {
            *it = d;
        } else {
            duplicates_.push_back(d);
        }
    }

    if (!result.truncated && !pending_scan_root_.empty()) {
        for (auto& e : entries_) {
            if (incoming.count(e.repo_uid) != 0) continue;
            if (path_is_under(e.root_path, pending_scan_root_)) e.present = false;
        }
    }

    /* Keep links coherent: a duplicate locator that has become a canonical
     * entry (a fork), or a link whose canonical identity is gone, is stale. */
    std::map<std::string, std::string> uid_tree;
    std::set<std::string> root_set;
    for (const auto& e : entries_) {
        uid_tree[e.repo_uid] = e.tree_hash;
        root_set.insert(e.root_path);
    }
    duplicates_.erase(
        std::remove_if(duplicates_.begin(), duplicates_.end(),
                       [&](const DuplicateLink& d) {
                           const auto it = uid_tree.find(d.duplicate_of);
                           if (it == uid_tree.end()) return true;
                           if (root_set.count(d.root_path) != 0) return true;
                           /* The canonical content changed: the old link no
                            * longer proves byte-identical material. */
                           if (!d.content_hash.empty() && !it->second.empty() &&
                               d.content_hash != it->second) {
                               return true;
                           }
                           return false;
                       }),
        duplicates_.end());

    ++generation_;
}

RegistryStatus WorkspaceRegistry::merge_checked(const ScanResult& result) {
    std::map<std::string, std::string> root_to_uid;
    std::map<std::string, std::string> uid_to_root;
    for (const auto& e : result.repos) {
        if (e.repo_uid.empty()) {
            return {RegistryStatus::Code::InvalidField, "NODATA:registry-invalid:empty-repo-uid"};
        }
        if (e.root_path.empty()) {
            return {RegistryStatus::Code::InvalidField, "NODATA:registry-invalid:empty-root-path"};
        }
        const auto [rit, rok] = root_to_uid.emplace(e.root_path, e.repo_uid);
        if (!rok && rit->second != e.repo_uid) {
            return {RegistryStatus::Code::DuplicateRoot,
                    "REFUSED:registry-duplicate-root:" + e.root_path};
        }
        const auto [uit, uok] = uid_to_root.emplace(e.repo_uid, e.root_path);
        if (!uok && uit->second != e.root_path) {
            return {RegistryStatus::Code::DuplicateRepoUid,
                    "REFUSED:registry-duplicate-repo-uid:" + e.repo_uid};
        }
    }
    for (const auto& e : result.repos) {
        for (const auto& x : entries_) {
            if (x.repo_uid == e.repo_uid) continue; /* same identity: locator update */
            if (x.root_path == e.root_path) {
                return {RegistryStatus::Code::DuplicateRoot,
                        "REFUSED:registry-duplicate-root:" + e.root_path};
            }
        }
    }
    merge(result);
    return {};
}

namespace {

using StatusCode = RegistryStatus::Code;

RegistryStatus validate_registry(const std::vector<RepoEntry>& entries,
                                 const std::vector<DuplicateLink>& duplicates) {
    std::map<std::string, std::string> root_to_uid;
    std::map<std::string, std::string> uid_to_root;
    for (const auto& e : entries) {
        if (e.repo_uid.empty()) {
            return {StatusCode::InvalidField, "NODATA:registry-invalid:empty-repo-uid"};
        }
        if (e.root_path.empty()) {
            return {StatusCode::InvalidField, "NODATA:registry-invalid:empty-root-path"};
        }
        const auto [rit, rok] = root_to_uid.emplace(e.root_path, e.repo_uid);
        if (!rok && rit->second != e.repo_uid) {
            return {StatusCode::DuplicateRoot, "REFUSED:registry-duplicate-root:" + e.root_path};
        }
        const auto [uit, uok] = uid_to_root.emplace(e.repo_uid, e.root_path);
        if (!uok && uit->second != e.root_path) {
            return {StatusCode::DuplicateRepoUid,
                    "REFUSED:registry-duplicate-repo-uid:" + e.repo_uid};
        }
    }
    for (const auto& d : duplicates) {
        if (uid_to_root.count(d.duplicate_of) == 0) {
            return {StatusCode::InvalidField,
                    "NODATA:registry-corrupt:duplicates:unknown-uid:" + d.duplicate_of};
        }
        if (root_to_uid.count(d.root_path) != 0) {
            return {StatusCode::DuplicateRoot,
                    "REFUSED:registry-duplicate-root:" + d.root_path};
        }
    }
    return {};
}

} // namespace

bool WorkspaceRegistry::save(const fs::path& path) const {
    const std::string data = to_canonical_json();
    fs::path dir = path.parent_path();
    if (dir.empty()) dir = ".";
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) return false;

    const std::string base = path.filename().string();
    for (int attempt = 0; attempt < 100; ++attempt) {
        const fs::path tmp = dir / (base + ".tmp." + std::to_string(::getpid()) + "." +
                                    std::to_string(attempt));
        const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) {
            if (errno == EEXIST) continue;
            return false;
        }
        bool ok = true;
        size_t off = 0;
        while (off < data.size()) {
            const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            off += static_cast<size_t>(n);
        }
        if (ok && ::fsync(fd) != 0) ok = false;
        if (::close(fd) != 0) ok = false;
        if (!ok) {
            ::unlink(tmp.c_str());
            return false;
        }
        if (::rename(tmp.c_str(), path.c_str()) != 0) {
            ::unlink(tmp.c_str());
            return false;
        }
        const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            ::fsync(dfd);
            ::close(dfd);
        }
        return true;
    }
    return false;
}

RegistryStatus WorkspaceRegistry::save_checked(const fs::path& path) const {
    const RegistryStatus valid = validate_registry(entries_, duplicates_);
    if (!valid.ok()) return valid;
    if (!save(path)) {
        return {StatusCode::Io, "NODATA:registry-io:" + path.string()};
    }
    return {};
}

bool WorkspaceRegistry::load(const fs::path& path) { return load_checked(path).ok(); }

RegistryStatus WorkspaceRegistry::load_checked(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {StatusCode::Io, "NODATA:registry-io:" + path.string()};
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (in.bad()) return {StatusCode::Io, "NODATA:registry-io:" + path.string()};
    if (text.size() > (64ull * kMiB)) {
        return {StatusCode::InvalidField, "NODATA:registry-corrupt:oversize"};
    }

    JsonValue root;
    JsonParser parser(text);
    if (!parser.parse(root) || root.kind != JsonValue::Kind::Object) {
        return {StatusCode::CorruptJson, "NODATA:registry-corrupt:json"};
    }

    const JsonValue* sv = root.find("schema_version");
    if (sv == nullptr || sv->kind != JsonValue::Kind::Number) {
        return {StatusCode::UnsupportedSchema, "NODATA:registry-corrupt:schema"};
    }
    if (sv->number != 1) {
        return {StatusCode::UnsupportedSchema,
                "NODATA:registry-corrupt:schema:" + std::to_string(sv->number)};
    }
    const JsonValue* gv = root.find("generation");
    if (gv == nullptr || gv->kind != JsonValue::Kind::Number) {
        return {StatusCode::InvalidField, "NODATA:registry-corrupt:field:generation"};
    }
    const JsonValue* rv = root.find("repos");
    if (rv == nullptr || rv->kind != JsonValue::Kind::Array) {
        return {StatusCode::InvalidField, "NODATA:registry-corrupt:field:repos"};
    }

    const auto fail_field = [](const std::string& key) {
        return RegistryStatus{StatusCode::InvalidField,
                              "NODATA:registry-corrupt:field:" + key};
    };
    auto get_string = [](const JsonValue& obj, const char* key, std::string& dst) -> bool {
        const JsonValue* v = obj.find(key);
        if (v == nullptr || v->kind != JsonValue::Kind::String) return false;
        dst = v->str;
        return true;
    };
    auto get_number = [](const JsonValue& obj, const char* key, uint64_t& dst) -> bool {
        const JsonValue* v = obj.find(key);
        if (v == nullptr || v->kind != JsonValue::Kind::Number) return false;
        dst = v->number;
        return true;
    };
    auto get_bool = [](const JsonValue& obj, const char* key, bool& dst) -> bool {
        const JsonValue* v = obj.find(key);
        if (v == nullptr || v->kind != JsonValue::Kind::Bool) return false;
        dst = v->boolean;
        return true;
    };

    std::vector<RepoEntry> loaded;
    loaded.reserve(rv->arr.size());
    for (const auto& item : rv->arr) {
        if (item.kind != JsonValue::Kind::Object) return fail_field("repos");
        RepoEntry e;
        if (!get_string(item, "repo_uid", e.repo_uid)) return fail_field("repo_uid");
        if (!get_string(item, "root_path", e.root_path)) return fail_field("root_path");
        if (!get_number(item, "dev", e.dev)) return fail_field("dev");
        if (!get_number(item, "ino", e.ino)) return fail_field("ino");
        if (!get_string(item, "git_root_commit", e.git_root_commit)) {
            return fail_field("git_root_commit");
        }
        if (!get_string(item, "tree_hash", e.tree_hash)) return fail_field("tree_hash");

        const JsonValue* mv = item.find("manifests");
        if (mv == nullptr || mv->kind != JsonValue::Kind::Array) return fail_field("manifests");
        for (const auto& m : mv->arr) {
            if (m.kind != JsonValue::Kind::String) return fail_field("manifests");
            e.manifests.push_back(m.str);
        }

        std::string rights;
        std::string privacy;
        if (!get_string(item, "rights", rights) || !parse_rights(rights, e.rights)) {
            return fail_field("rights");
        }
        if (!get_string(item, "privacy", privacy) || !parse_privacy(privacy, e.privacy)) {
            return fail_field("privacy");
        }
        if (!get_number(item, "last_seen_ns", e.last_seen_ns)) return fail_field("last_seen_ns");
        if (!get_bool(item, "present", e.present)) return fail_field("present");

        /* Additive fields: an older registry (schema 1) omits them and keeps
         * the historical defaults; a present-but-invalid value is refused. */
        if (const JsonValue* pr = item.find("repo_rights"); pr != nullptr) {
            if (pr->kind != JsonValue::Kind::String ||
                !parse_repo_rights(pr->str, e.repo_rights)) {
                return fail_field("repo_rights");
            }
        }
        loaded.push_back(std::move(e));
    }

    std::vector<DuplicateLink> loaded_duplicates;
    if (const JsonValue* dv = root.find("duplicates"); dv != nullptr) {
        if (dv->kind != JsonValue::Kind::Array) return fail_field("duplicates");
        for (const auto& item : dv->arr) {
            if (item.kind != JsonValue::Kind::Object) return fail_field("duplicates");
            DuplicateLink d;
            if (!get_string(item, "duplicate_of", d.duplicate_of)) {
                return fail_field("duplicates");
            }
            if (!get_string(item, "root_path", d.root_path)) return fail_field("duplicates");
            if (!get_string(item, "content_hash", d.content_hash)) {
                return fail_field("duplicates");
            }
            loaded_duplicates.push_back(std::move(d));
        }
    }

    /* A registry is never accepted half-valid: duplicate root bindings or a
     * dangling duplicate link are refused before anything is replaced. */
    const RegistryStatus valid = validate_registry(loaded, loaded_duplicates);
    if (!valid.ok()) return valid;

    entries_ = std::move(loaded);
    duplicates_ = std::move(loaded_duplicates);
    generation_ = gv->number;
    return {};
}

std::string WorkspaceRegistry::to_canonical_json() const {
    std::vector<const RepoEntry*> sorted;
    sorted.reserve(entries_.size());
    for (const auto& e : entries_) sorted.push_back(&e);
    std::sort(sorted.begin(), sorted.end(), [](const RepoEntry* a, const RepoEntry* b) {
        if (a->repo_uid != b->repo_uid) return a->repo_uid < b->repo_uid;
        return a->root_path < b->root_path;
    });

    std::string out;
    out += "{\"schema_version\":1,\"generation\":";
    out += std::to_string(generation_);
    out += ",\"repos\":[";
    for (size_t i = 0; i < sorted.size(); ++i) {
        if (i != 0) out.push_back(',');
        const RepoEntry& e = *sorted[i];
        out += "{\"repo_uid\":\"";
        json_escape_into(e.repo_uid, out);
        out += "\",\"root_path\":\"";
        json_escape_into(e.root_path, out);
        out += "\",\"dev\":";
        out += std::to_string(e.dev);
        out += ",\"ino\":";
        out += std::to_string(e.ino);
        out += ",\"git_root_commit\":\"";
        json_escape_into(e.git_root_commit, out);
        out += "\",\"tree_hash\":\"";
        json_escape_into(e.tree_hash, out);
        out += "\",\"manifests\":[";
        std::vector<std::string> manifests = e.manifests;
        std::sort(manifests.begin(), manifests.end());
        manifests.erase(std::unique(manifests.begin(), manifests.end()), manifests.end());
        for (size_t m = 0; m < manifests.size(); ++m) {
            if (m != 0) out.push_back(',');
            out.push_back('"');
            json_escape_into(manifests[m], out);
            out.push_back('"');
        }
        out += "],\"rights\":\"";
        out += rights_name(e.rights);
        out += "\",\"privacy\":\"";
        out += privacy_name(e.privacy);
        out += "\",\"last_seen_ns\":";
        out += std::to_string(e.last_seen_ns);
        out += ",\"present\":";
        out += e.present ? "true" : "false";
        out += ",\"repo_rights\":\"";
        out += repo_rights_name(e.repo_rights);
        out += "\"}";
    }
    out += "],\"duplicates\":[";
    std::vector<const DuplicateLink*> sorted_dups;
    sorted_dups.reserve(duplicates_.size());
    for (const auto& d : duplicates_) sorted_dups.push_back(&d);
    std::sort(sorted_dups.begin(), sorted_dups.end(), [](const DuplicateLink* a,
                                                        const DuplicateLink* b) {
        if (a->duplicate_of != b->duplicate_of) return a->duplicate_of < b->duplicate_of;
        return a->root_path < b->root_path;
    });
    for (size_t i = 0; i < sorted_dups.size(); ++i) {
        if (i != 0) out.push_back(',');
        const DuplicateLink& d = *sorted_dups[i];
        out += "{\"duplicate_of\":\"";
        json_escape_into(d.duplicate_of, out);
        out += "\",\"root_path\":\"";
        json_escape_into(d.root_path, out);
        out += "\",\"content_hash\":\"";
        json_escape_into(d.content_hash, out);
        out += "\"}";
    }
    out += "]}";
    return out;
}

} // namespace cyber::workspace
