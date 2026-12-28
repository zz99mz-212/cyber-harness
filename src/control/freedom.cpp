#include "cyber/freedom.hpp"

#include "cyber/child_env.hpp"
#include "cyber/patch_engine.hpp"
#include "cyber/safe_fs.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/tool_permissions.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <poll.h>
#include <spawn.h>
#include <sstream>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace cyber::free {
namespace {

namespace fs = std::filesystem;

uint64_t steady_ms() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

std::string basename_of(const std::string& token) {
    const auto slash = token.find_last_of('/');
    return slash == std::string::npos ? token : token.substr(slash + 1);
}

bool vector_contains(const std::vector<std::string>& haystack, const std::string& needle) {
    return std::find(haystack.begin(), haystack.end(), needle) != haystack.end();
}

/* Returns the configured root that contains `path`, or nullptr. */
const std::string* matching_root(const std::vector<std::string>& roots, const std::string& path) {
    for (const auto& root : roots) {
        if (cyber::safefs::path_within(root, path)) {
            return &root;
        }
    }
    return nullptr;
}

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static const char* hex = "0123456789abcdef";
                    out += "\\u00";
                    out += hex[(static_cast<unsigned char>(c) >> 4) & 0xF];
                    out += hex[static_cast<unsigned char>(c) & 0xF];
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string append_truncation_marker(std::string out, uint64_t cap) {
    out += "\n[truncated: output exceeded ";
    out += std::to_string(cap);
    out += " bytes]\n";
    return out;
}

ActionResult make(ActionResult::Status status, std::string reason) {
    ActionResult r;
    r.status = status;
    r.reason = std::move(reason);
    return r;
}

/* Child -> parent report of what containment was actually applied. The parent
 * turns this into the ActionResult.sandbox field and the audit line; the child
 * never claims a jail it did not enter. */
constexpr int32_t kSandboxUnavailable = 0;
constexpr int32_t kSandboxApplied     = 1;
constexpr int32_t kSandboxDisabled    = 2;
constexpr int32_t kSandboxFailed      = 3;

struct SandboxReport {
    int32_t mode = kSandboxUnavailable;
    int32_t err  = 0;
};

/* The minimum read-only surface a shell child needs to exec and load libs. */
void append_exec_read_paths(cyber::sandbox::LandlockPolicy& lp) {
    static const char* const kReadOnly[] = {
        "/bin", "/usr/bin", "/usr/lib", "/usr/lib64",
        "/lib", "/lib64", "/usr/local/bin",
        "/etc/ld.so.cache", "/etc/ld.so.conf",
    };
    std::error_code ec;
    for (const char* path : kReadOnly) {
        if (fs::exists(path, ec)) {
            lp.read_only_paths.emplace_back(path);
        }
        ec.clear();
    }
    if (fs::exists("/bin/sh", ec)) {
        lp.read_only_paths.emplace_back("/bin/sh");
    }
}

/* Minimal character-device surface for ordinary shell commands. Only the named
 * character devices are granted - never /dev broadly, never block/disk nodes
 * (S_ISCHR is checked explicitly). /dev/null is read+write; the entropy/zero
 * sources are read-only. */
void append_device_paths(cyber::sandbox::LandlockPolicy& lp) {
    struct DeviceSpec {
        const char* path;
        bool        write;
    };
    static const DeviceSpec kDevices[] = {
        {"/dev/null", true},
        {"/dev/zero", false},
        {"/dev/urandom", false},
        {"/dev/random", false},
        {"/dev/full", false},
    };
    for (const auto& dev : kDevices) {
        struct stat st{};
        if (::stat(dev.path, &st) != 0 || !S_ISCHR(st.st_mode)) {
            continue; /* absent, or a block/disk device: never grant it */
        }
        if (dev.write) {
            lp.read_write_paths.emplace_back(dev.path);
        } else {
            lp.read_only_paths.emplace_back(dev.path);
        }
    }
}

/* Character devices a shell command may legitimately write to. Everything
 * else under /dev (block devices, memory, ports) is refused by name. */
bool safe_device_write(const std::string& path) {
    static const char* const kAllowed[] = {
        "/dev/null", "/dev/zero", "/dev/full", "/dev/random",
        "/dev/urandom", "/dev/stdout", "/dev/stderr", "/dev/tty",
    };
    for (const char* allowed : kAllowed) {
        if (path == allowed) return true;
    }
    return path.rfind("/dev/fd/", 0) == 0;
}


/* Read on readable_roots + exec dirs, read+write on writable_roots. Nonexistent
 * roots are skipped so a stale policy path cannot turn the jail into a no-op:
 * the remaining rules still apply and the missing path simply grants nothing. */
cyber::sandbox::LandlockPolicy shell_landlock_policy(const Policy& policy) {
    cyber::sandbox::LandlockPolicy lp;
    lp.block_network = false;
    lp.enforce_abi6_scope = false;
    lp.allow_ro_fallback_on_enosys = false;
    std::error_code ec;
    for (const auto& root : policy.readable_roots) {
        if (fs::exists(root, ec)) {
            lp.read_only_paths.push_back(root);
        }
        ec.clear();
    }
    for (const auto& root : policy.writable_roots) {
        if (fs::exists(root, ec)) {
            lp.read_write_paths.push_back(root);
        }
        ec.clear();
    }
    append_exec_read_paths(lp);
    append_device_paths(lp);
    return lp;
}

/* =========================================================================
 * The shell authority (Plan 31 §1.2 Wave 8.0)
 *
 * The envelope EXECUTES argv, never a shell. `ActionRequest::target` for a
 * command kind is either:
 *   - a plain command line, split on whitespace with quote/backslash support.
 *     Shell operators (`;`, `|`, `&`, `>`, `<`, `$`, backtick, ...) are
 *     ordinary characters and are never interpreted; or
 *   - a JSON array of strings (`["echo","hi; rm -rf x"]`), taken verbatim as
 *     argv (the unambiguous form).
 * The executable is resolved against a fixed child PATH, never the process
 * environment, and is spawned directly with posix_spawn(2). The policy
 * decision is still delegated to cyber::control::ToolPolicy /
 * shell_command_allowed, fed a shell-quoted rendering of the exact argv that
 * will run, so the analyzer sees the real tokens rather than a lossy string.
 * ========================================================================= */

constexpr const char* kChildPath = "/usr/local/bin:/usr/bin:/bin";

/* Strict JSON string-array reader for the explicit argv form. Kept local so
 * this TU has no dependency on the json_lite ABI. */
bool parse_json_string_array(std::string_view s, std::vector<std::string>* out,
                             std::string* err) {
    std::size_t i = 0;
    const auto fail = [err](const char* why) {
        if (err != nullptr) *err = std::string("invalid JSON argv: ") + why;
        return false;
    };
    const auto skip_ws = [&]() {
        while (i < s.size() &&
               std::isspace(static_cast<unsigned char>(s[i])) != 0) {
            ++i;
        }
    };
    const auto hex4 = [&](unsigned* value) {
        if (i + 4 > s.size()) return false;
        unsigned v = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = s[i++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned>(c - 'A' + 10);
            else return false;
        }
        *value = v;
        return true;
    };
    const auto append_utf8 = [](std::string* dst, unsigned cp) {
        if (cp < 0x80) {
            dst->push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            dst->push_back(static_cast<char>(0xC0 | (cp >> 6)));
            dst->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            dst->push_back(static_cast<char>(0xE0 | (cp >> 12)));
            dst->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            dst->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            dst->push_back(static_cast<char>(0xF0 | (cp >> 18)));
            dst->push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            dst->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            dst->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    };
    const auto parse_string = [&](std::string* dst) {
        if (i >= s.size() || s[i] != '"') return false;
        ++i;
        while (i < s.size()) {
            const char c = s[i++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) return false;
            if (c != '\\') {
                dst->push_back(c);
                continue;
            }
            if (i >= s.size()) return false;
            const char e = s[i++];
            switch (e) {
                case '"':  dst->push_back('"'); break;
                case '\\': dst->push_back('\\'); break;
                case '/':  dst->push_back('/'); break;
                case 'b':  dst->push_back('\b'); break;
                case 'f':  dst->push_back('\f'); break;
                case 'n':  dst->push_back('\n'); break;
                case 'r':  dst->push_back('\r'); break;
                case 't':  dst->push_back('\t'); break;
                case 'u': {
                    unsigned cp = 0;
                    if (!hex4(&cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= s.size() &&
                        s[i] == '\\' && s[i + 1] == 'u') {
                        i += 2;
                        unsigned low = 0;
                        if (!hex4(&low) || low < 0xDC00 || low > 0xDFFF) return false;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    }
                    append_utf8(dst, cp);
                    break;
                }
                default: return false;
            }
        }
        return false;
    };

    skip_ws();
    if (i >= s.size() || s[i] != '[') return fail("expected '['");
    ++i;
    skip_ws();
    if (i < s.size() && s[i] == ']') {
        ++i;
        skip_ws();
        if (i != s.size()) return fail("trailing data");
        if (err != nullptr) *err = "empty argv";
        return false;
    }
    for (;;) {
        skip_ws();
        std::string item;
        if (!parse_string(&item)) return fail("expected a string item");
        if (item.find('\0') != std::string::npos) return fail("argv item contains NUL");
        out->push_back(std::move(item));
        skip_ws();
        if (i >= s.size()) return fail("unterminated array");
        if (s[i] == ',') {
            ++i;
            continue;
        }
        if (s[i] == ']') {
            ++i;
            break;
        }
        return fail("expected ',' or ']'");
    }
    skip_ws();
    if (i != s.size()) return fail("trailing data");
    return true;
}

/* Splits `command` into argv without invoking a shell. Returns false with a
 * typed reason for an unterminated quote, a trailing escape, an empty argv or
 * a malformed JSON-array form. */
bool parse_command_argv(std::string_view command, std::vector<std::string>* out,
                        std::string* err) {
    out->clear();
    std::size_t first = 0;
    while (first < command.size() &&
           std::isspace(static_cast<unsigned char>(command[first])) != 0) {
        ++first;
    }
    if (first < command.size() && command[first] == '[') {
        if (!parse_json_string_array(command, out, err)) return false;
        if (out->empty()) {
            if (err != nullptr) *err = "empty argv";
            return false;
        }
        return true;
    }

    std::string cur;
    bool        have = false;
    char        quote = 0; /* ' or " while inside a quoted run */
    for (std::size_t i = 0; i < command.size(); ++i) {
        const char c = command[i];
        if (quote == '\'') {
            if (c == '\'') {
                quote = 0;
            } else {
                cur.push_back(c);
            }
            continue;
        }
        if (quote == '"') {
            if (c == '"') {
                quote = 0;
            } else if (c == '\\' && i + 1 < command.size() &&
                       (command[i + 1] == '"' || command[i + 1] == '\\')) {
                cur.push_back(command[++i]);
            } else {
                cur.push_back(c);
            }
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(c)) != 0) {
            if (have) {
                out->push_back(std::move(cur));
                cur.clear();
                have = false;
            }
            continue;
        }
        have = true;
        if (c == '\'' || c == '"') {
            quote = c;
        } else if (c == '\\') {
            if (i + 1 >= command.size()) {
                if (err != nullptr) *err = "trailing escape";
                return false;
            }
            cur.push_back(command[++i]);
        } else {
            cur.push_back(c);
        }
    }
    if (quote != 0) {
        if (err != nullptr) *err = "unterminated quote";
        return false;
    }
    if (have) out->push_back(std::move(cur));
    if (out->empty()) {
        if (err != nullptr) *err = "empty argv";
        return false;
    }
    return true;
}

/* Minimal single-quoted rendering: the analyzer then sees each token as one
 * word and can never mistake an argv character for a shell operator. */
std::string shell_quote_join(const std::vector<std::string>& argv) {
    std::string out;
    for (const std::string& token : argv) {
        if (!out.empty()) out.push_back(' ');
        bool plain = !token.empty();
        for (const char c : token) {
            const bool safe = std::isalnum(static_cast<unsigned char>(c)) != 0 ||
                              std::strchr("_./:=+-@%", c) != nullptr;
            if (!safe) {
                plain = false;
                break;
            }
        }
        if (plain) {
            out += token;
            continue;
        }
        out.push_back('\'');
        for (const char c : token) {
            if (c == '\'') {
                out += "'\\''";
            } else {
                out.push_back(c);
            }
        }
        out.push_back('\'');
    }
    return out;
}

/* Resolves argv[0] against the fixed child PATH. The process environment is
 * deliberately never consulted, so a PATH trick cannot select the binary. */
std::string resolve_executable(const std::string& name) {
    if (name.empty()) return {};
    if (name.find('/') != std::string::npos) return name;
    std::string_view path = kChildPath;
    while (!path.empty()) {
        const std::size_t colon = path.find(':');
        const std::string dir(path.substr(0, colon));
        path = colon == std::string_view::npos ? std::string_view()
                                              : path.substr(colon + 1);
        const fs::path candidate = fs::path(dir.empty() ? "." : dir) / name;
        std::error_code ec;
        if (fs::is_regular_file(candidate, ec) &&
            ::access(candidate.c_str(), X_OK) == 0) {
            return candidate.string();
        }
        if (colon == std::string_view::npos) break;
    }
    return {};
}

bool path_token_boundary(char c) {
    return std::isspace(static_cast<unsigned char>(c)) != 0 ||
           std::strchr(";|&<>()'\"`\\", c) != nullptr;
}

std::string replace_path_token(const std::string& in, const std::string& needle,
                               const std::string& replacement) {
    if (needle.empty()) return in;
    std::string out;
    out.reserve(in.size());
    std::size_t i = 0;
    while (i < in.size()) {
        if (in.compare(i, needle.size(), needle) == 0 &&
            (i == 0 || path_token_boundary(in[i - 1])) &&
            (i + needle.size() == in.size() ||
             path_token_boundary(in[i + needle.size()]))) {
            out += replacement;
            i += needle.size();
        } else {
            out.push_back(in[i++]);
        }
    }
    return out;
}

/* A destructive-family rule id may be cleared by the approval hook; a
 * confinement rule id never is. */
bool approval_overridable(const std::string& reason) {
    static const char* const kFamilies[] = {
        "RED:shell-rm-recursive",
        "RED:shell-find-delete",
        "RED:shell-find-exec-",
        "RED:shell-truncate-zero",
        "RED:shell-git-reset-hard",
        "RED:shell-git-clean-force",
        "RED:shell-git-branch-force-delete",
        "RED:shell-destructive-program:",
    };
    for (const char* family : kFamilies) {
        if (reason.rfind(family, 0) == 0) return true;
    }
    return false;
}

struct ShellVerdict {
    bool        ok = true;
    bool        destructive = false;
    std::string reason; /* typed authority rule id when !ok */
};

ShellVerdict evaluate_shell(const std::vector<std::string>& argv,
                            const std::vector<std::string>& roots,
                            const std::string& project) {
    ShellVerdict verdict;
    std::string class_why;
    verdict.destructive =
        cyber::safefs::classify_command(argv, &class_why) ==
        cyber::safefs::CommandClass::Destructive;

    /* The analyzer sees the exact argv, quoted so no token is read as an
     * operator. */
    const std::string command = shell_quote_join(argv);

    /* The single authority. ToolPolicy owns the shell decision; its analyzer
     * takes path roots from the best matching rule. Rules are signed authority
     * changes, so an in-process unsigned rule cannot carry the worktree root -
     * the same authority function is therefore invoked below with the
     * envelope's roots, and decide() supplies the canonical decision. */
    cyber::control::ToolPolicy authority;
    cyber::control::PermissionRequest req;
    req.tool        = "shell";
    req.action      = "invoke";
    req.target      = command;
    req.project     = project;
    req.destructive = verdict.destructive;
    const cyber::control::PermissionDecision decision = authority.decide(req);

    std::string why;
    bool allowed = cyber::control::shell_command_allowed(command, roots, &why);

    /* Safe character devices are an explicit, pre-vetted allowance the
     * envelope has always made (everything else under /dev stays refused by
     * name). Re-evaluate only that target as an already-open descriptor. */
    if (!allowed) {
        const std::string dev_prefix = "RED:shell-dev-write:";
        if (why.rfind(dev_prefix, 0) == 0) {
            const std::string device = why.substr(dev_prefix.size());
            if (safe_device_write(device)) {
                allowed = cyber::control::shell_command_allowed(
                    replace_path_token(command, device, "/proc/self/fd/1"), roots, &why);
            }
        }
    }

    if (!allowed) {
        verdict.ok     = false;
        verdict.reason = why;
        /* Prefer the rule layer's reason, except where its empty rule set
         * resolved a write against the wrong base: the rooted analyzer named
         * the real path. */
        if (decision.decision == cyber::control::Permission::Deny &&
            !decision.reason.empty() &&
            why.rfind("RED:shell-out-of-worktree", 0) != 0 &&
            why.rfind("RED:shell-dev-write:", 0) != 0) {
            verdict.reason = decision.reason;
        }
    }
    return verdict;
}

/* The audit chain: every receipt carries the sha256 of the previous receipt
 * (`prev`) and its own `chain` = sha256(prev + "|" + payload), where payload is
 * the receipt line up to the chain field. Tampering with any field, reordering
 * or dropping a line breaks the chain at the next link. */
std::string chain_of(const std::string& line) {
    const std::string key = ",\"chain\":\"";
    const std::size_t at = line.rfind(key);
    if (at == std::string::npos || at + key.size() + 64 > line.size()) {
        return std::string(64, '0');
    }
    return line.substr(at + key.size(), 64);
}

} // namespace

/* Chain verifier for the append-only audit ledger. Declared in the test TU
 * rather than freedom.hpp because this lane may only touch freedom.cpp and
 * test_freedom.cpp; a follow-up lane lifts it into the header. Returns false
 * with a typed RED:audit-* reason at the first broken link. */
bool verify_audit_chain(std::string_view ledger, std::string* err) {
    std::string prev(64, '0');
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos < ledger.size()) {
        const std::size_t nl = ledger.find('\n', pos);
        const std::string line(
            ledger.substr(pos, nl == std::string_view::npos ? std::string_view::npos
                                                            : nl - pos));
        pos = nl == std::string_view::npos ? ledger.size() : nl + 1;
        if (line.empty()) continue;
        ++line_no;
        const std::string key = ",\"chain\":\"";
        const std::size_t at = line.rfind(key);
        if (at == std::string::npos || line.back() != '}' ||
            at + key.size() + 64 >= line.size() ||
            line[at + key.size() + 64] != '"') {
            if (err != nullptr) {
                *err = "RED:audit-chain-malformed:line " + std::to_string(line_no);
            }
            return false;
        }
        const std::string chain = line.substr(at + key.size(), 64);
        const std::string payload = line.substr(0, at);
        const std::string prev_key = "\"prev\":\"";
        const std::size_t pat = payload.find(prev_key);
        if (pat == std::string::npos ||
            payload.substr(pat + prev_key.size(), 64) != prev) {
            if (err != nullptr) {
                *err = "RED:audit-chain-prev-mismatch:line " +
                       std::to_string(line_no);
            }
            return false;
        }
        const std::string expected =
            cyber::safefs::sha256_hex(prev + "|" + payload);
        if (chain != expected) {
            if (err != nullptr) {
                *err = "RED:audit-chain-mismatch:line " + std::to_string(line_no);
            }
            return false;
        }
        prev = chain;
    }
    if (line_no == 0) {
        if (err != nullptr) *err = "RED:audit-chain-empty";
        return false;
    }
    return true;
}

const char* action_kind_name(ActionRequest::Kind kind) noexcept {
    switch (kind) {
        case ActionRequest::Kind::Shell:     return "shell";
        case ActionRequest::Kind::ReadFile:  return "read_file";
        case ActionRequest::Kind::WriteFile: return "write_file";
        case ActionRequest::Kind::EditFile:  return "edit_file";
        case ActionRequest::Kind::Build:     return "build";
        case ActionRequest::Kind::Test:      return "test";
        case ActionRequest::Kind::Launch:    return "launch";
        case ActionRequest::Kind::Count:     break;
    }
    return "unknown";
}

bool action_kind_from_string(std::string_view name, ActionRequest::Kind* out) noexcept {
    if (out == nullptr) return false;
    struct Entry { const char* name; ActionRequest::Kind kind; };
    static constexpr Entry kEntries[] = {
        {"shell", ActionRequest::Kind::Shell},
        {"read", ActionRequest::Kind::ReadFile},
        {"read_file", ActionRequest::Kind::ReadFile},
        {"write", ActionRequest::Kind::WriteFile},
        {"write_file", ActionRequest::Kind::WriteFile},
        {"edit", ActionRequest::Kind::EditFile},
        {"edit_file", ActionRequest::Kind::EditFile},
        {"build", ActionRequest::Kind::Build},
        {"test", ActionRequest::Kind::Test},
        {"launch", ActionRequest::Kind::Launch},
    };
    for (const Entry& e : kEntries) {
        if (name == e.name) {
            *out = e.kind;
            return true;
        }
    }
    return false;
}

const char* action_status_name(ActionResult::Status status) noexcept {
    switch (status) {
        case ActionResult::Status::Ok:               return "ok";
        case ActionResult::Status::Denied:           return "denied";
        case ActionResult::Status::ApprovalRequired: return "approval_required";
        case ActionResult::Status::Failed:           return "failed";
        case ActionResult::Status::NoData:           return "nodata";
        case ActionResult::Status::Count:            break;
    }
    return "unknown";
}

std::string redact_secrets(std::string_view text) {
    static const std::vector<std::string> kSecretNames = {
        "SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY",
        "PRIVATE_KEY", "ACCESS_KEY", "AUTH", "CREDENTIAL",
    };
    std::string out(text);
    std::size_t pos = 0;
    while (pos < out.size() && (pos = out.find('=', pos)) != std::string::npos) {
        std::size_t name_start = pos;
        while (name_start > 0 &&
               (std::isalnum(static_cast<unsigned char>(out[name_start - 1])) != 0 ||
                out[name_start - 1] == '_' || out[name_start - 1] == '-')) {
            --name_start;
        }
        std::string name = out.substr(name_start, pos - name_start);
        for (char& c : name) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        bool secret = false;
        for (const auto& key : kSecretNames) {
            if (name.find(key) != std::string::npos) {
                secret = true;
                break;
            }
        }
        if (!secret) {
            ++pos;
            continue;
        }
        std::size_t value_start = pos + 1;
        std::size_t value_end = value_start;
        while (value_end < out.size() &&
               std::isspace(static_cast<unsigned char>(out[value_end])) == 0 &&
               out[value_end] != '"' && out[value_end] != '\'' &&
               out[value_end] != ',' && out[value_end] != '}' && out[value_end] != ']') {
            ++value_end;
        }
        if (value_end > value_start) {
            out.replace(value_start, value_end - value_start, "***");
            pos = value_start + 3;
        } else {
            pos = value_start;
        }
    }
    return out;
}

Policy default_policy(const std::string& workspace_root, const std::string& work_root) {
    Policy policy;
    if (!workspace_root.empty()) {
        policy.readable_roots.push_back(workspace_root);
    }
    if (!work_root.empty()) {
        policy.writable_roots.push_back(work_root);
    }
    /* No allowlist restriction by default; the deny list names programs that
     * irreversibly destroy data and is checked for every token. */
    policy.executable_allow = {};
    policy.executable_deny = {
        "dd", "mkfs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", "mkfs.xfs",
        "shred", "wipefs", "fdisk", "parted", "sgdisk", "sfdisk", "truncate",
    };
    policy.allow_shell = true;
    policy.require_approval_for_destructive = true;
    policy.max_command_ms = 60000;
    policy.max_output_bytes = 1u << 20;
    policy.env_allowlist = {{"LANG", "C"}, {"LC_ALL", "C"}};
    return policy;
}

FreedomEnvelope::FreedomEnvelope(Policy policy) : policy_(std::move(policy)) {}

void FreedomEnvelope::set_approval_hook(std::function<bool(const ActionRequest&)> hook) {
    std::lock_guard lk(mutex_);
    approval_hook_ = std::move(hook);
}

std::string FreedomEnvelope::audit_ledger() const {
    std::lock_guard lk(mutex_);
    std::string out;
    for (const auto& line : ledger_) {
        out += line;
        out += '\n';
    }
    return out;
}

ActionResult FreedomEnvelope::act(const ActionRequest& request) {
    ActionResult result;
    try {
        result = act_impl(request);
    } catch (const std::exception& e) {
        result = make(ActionResult::Status::Failed, std::string("exception: ") + e.what());
    } catch (...) {
        result = make(ActionResult::Status::Failed, "exception: unknown");
    }

    /* The receipt's argv is the argv that was actually considered (empty for
     * file kinds and for an unparsable command line). */
    std::vector<std::string> argv;
    if (request.kind == ActionRequest::Kind::Shell ||
        request.kind == ActionRequest::Kind::Build ||
        request.kind == ActionRequest::Kind::Test ||
        request.kind == ActionRequest::Kind::Launch) {
        std::string ignored;
        if (!parse_command_argv(request.target, &argv, &ignored)) {
            argv.clear();
        }
    }
    std::string cwd = request.cwd;
    if (cwd.empty()) {
        std::error_code ec;
        cwd = fs::current_path(ec).string();
        if (ec) cwd = ".";
    }
    const bool executed = result.status == ActionResult::Status::Ok ||
                          result.status == ActionResult::Status::Failed ||
                          result.status == ActionResult::Status::NoData;
    const bool refusal = result.status == ActionResult::Status::Denied ||
                         result.status == ActionResult::Status::ApprovalRequired;

    std::lock_guard lk(mutex_);
    const std::string prev =
        ledger_.empty() ? std::string(64, '0') : chain_of(ledger_.back());
    std::ostringstream line;
    line << "{\"seq\":" << ledger_.size()
         << ",\"prev\":\"" << prev << "\""
         << ",\"kind\":\"" << action_kind_name(request.kind)
         << "\",\"action\":\"" << action_kind_name(request.kind)
         << "\",\"target\":\"" << json_escape(redact_secrets(request.target))
         << "\",\"argv\":[";
    for (std::size_t i = 0; i < argv.size(); ++i) {
        if (i != 0) line << ',';
        line << '"' << json_escape(redact_secrets(argv[i])) << '"';
    }
    line << "],\"cwd\":\"" << json_escape(cwd)
         << "\",\"decision\":\"" << action_status_name(result.status)
         << "\",\"rc\":";
    if (executed) {
        line << result.exit_code;
    } else {
        line << "null";
    }
    line << ",\"exit\":" << result.exit_code
         << ",\"elapsed_ms\":" << result.elapsed_ms
         << ",\"duration_ms\":" << result.elapsed_ms
         << ",\"output_sha\":\"" << json_escape(result.sha256)
         << "\",\"truncated\":" << (result.truncated ? "true" : "false")
         << ",\"sandbox\":\"" << json_escape(result.sandbox)
         << "\",\"refusal\":" << (refusal ? "true" : "false")
         << ",\"reason\":\"" << json_escape(redact_secrets(result.reason))
         << "\"";
    const std::string payload = line.str();
    const std::string chain = cyber::safefs::sha256_hex(prev + "|" + payload);
    ledger_.push_back(payload + ",\"chain\":\"" + chain + "\"}");
    return result;
}


ActionResult FreedomEnvelope::act_impl(const ActionRequest& request) {
    /* cwd, when the caller sets it (the conductor's shadow worktree root), is
     * an additional containment root for file kinds: a step can never touch a
     * path outside the worktree it was launched in. */
    if (!request.cwd.empty() && !request.target.empty() &&
        (request.kind == ActionRequest::Kind::ReadFile ||
         request.kind == ActionRequest::Kind::WriteFile ||
         request.kind == ActionRequest::Kind::EditFile) &&
        !cyber::safefs::path_within(request.cwd, request.target)) {
        return make(ActionResult::Status::Denied, "RED:out-of-worktree");
    }
    switch (request.kind) {
        case ActionRequest::Kind::ReadFile:  return read_file(request);
        case ActionRequest::Kind::WriteFile: return write_file(request);
        case ActionRequest::Kind::EditFile:  return edit_file(request);
        case ActionRequest::Kind::Shell:
        case ActionRequest::Kind::Build:
        case ActionRequest::Kind::Test:
        case ActionRequest::Kind::Launch:    return run_command(request);
        case ActionRequest::Kind::Count:     break;
    }
    return make(ActionResult::Status::Denied, "unknown action kind");
}

ActionResult FreedomEnvelope::read_file(const ActionRequest& request) {
    if (request.target.empty()) {
        return make(ActionResult::Status::Denied, "empty path");
    }
    if (policy_.readable_roots.empty() ||
        matching_root(policy_.readable_roots, request.target) == nullptr) {
        return make(ActionResult::Status::Denied, "path outside readable roots");
    }
    std::error_code ec;
    if (!fs::exists(request.target, ec) || ec) {
        return make(ActionResult::Status::NoData, "NODATA:not-found");
    }
    std::ifstream in(request.target, std::ios::binary);
    if (!in) {
        return make(ActionResult::Status::Failed, "cannot open for reading");
    }
    const uint64_t cap = policy_.max_output_bytes;
    std::string out;
    char buf[4096];
    bool truncated = false;
    while (in) {
        in.read(buf, sizeof(buf));
        const std::streamsize got = in.gcount();
        if (got <= 0) {
            break;
        }
        const std::size_t room = out.size() < cap ? static_cast<std::size_t>(cap - out.size()) : 0;
        const std::size_t take = std::min<std::size_t>(static_cast<std::size_t>(got), room);
        out.append(buf, take);
        if (take < static_cast<std::size_t>(got)) {
            truncated = true;
            break;
        }
    }
    ActionResult r;
    r.status = ActionResult::Status::Ok;
    r.sha256 = cyber::safefs::sha256_hex(out);
    r.truncated = truncated;
    if (truncated) {
        out = append_truncation_marker(out, cap);
    }
    r.output = std::move(out);
    return r;
}

ActionResult FreedomEnvelope::write_file(const ActionRequest& request) {
    if (request.target.empty()) {
        return make(ActionResult::Status::Denied, "empty path");
    }
    const std::string* root = matching_root(policy_.writable_roots, request.target);
    if (root == nullptr) {
        return make(ActionResult::Status::Denied, "path outside writable roots");
    }
    const fs::path target(request.target);
    std::error_code ec;
    if (!target.parent_path().empty()) {
        fs::create_directories(target.parent_path(), ec);
        if (ec) {
            return make(ActionResult::Status::Failed, "cannot create parent directory: " + ec.message());
        }
    }
    cyber::patch::WriteOptions options;
    options.allowed_root = *root;
    const auto wr = cyber::patch::atomic_write(request.target, request.payload, options);
    if (!wr.ok) {
        return make(ActionResult::Status::Failed, "write refused: " + wr.err);
    }
    ActionResult r;
    r.status = ActionResult::Status::Ok;
    r.sha256 = wr.sha256_after;
    r.output = "wrote " + std::to_string(request.payload.size()) + " bytes";
    return r;
}

ActionResult FreedomEnvelope::edit_file(const ActionRequest& request) {
    if (request.target.empty()) {
        return make(ActionResult::Status::Denied, "empty path");
    }
    const std::string* root = matching_root(policy_.writable_roots, request.target);
    if (root == nullptr) {
        return make(ActionResult::Status::Denied, "path outside writable roots");
    }
    cyber::patch::PatchOptions options;
    options.allowed_root = *root;
    const auto pr = cyber::patch::apply_unified_diff(request.target, request.payload, options);
    if (!pr.ok) {
        return make(ActionResult::Status::Failed,
                    std::string("edit refused: ") + cyber::patch::patch_status_name(pr.status) +
                        (pr.err.empty() ? "" : ": " + pr.err));
    }
    ActionResult r;
    r.status = ActionResult::Status::Ok;
    r.sha256 = pr.sha256_after;
    r.output = "patched " + request.target;
    return r;
}

ActionResult FreedomEnvelope::run_command(const ActionRequest& request) {
    if (!policy_.allow_shell) {
        return make(ActionResult::Status::Denied, "shell execution disabled by policy");
    }
    if (request.target.empty()) {
        return make(ActionResult::Status::Denied, "empty command");
    }

    std::vector<std::string> argv_tokens;
    std::string parse_error;
    if (!parse_command_argv(request.target, &argv_tokens, &parse_error)) {
        /* A command line we cannot turn into argv is refused, never guessed. */
        return make(ActionResult::Status::Denied, "RED:argv-parse:" + parse_error);
    }

    /* Deny-listed executables always win, for every token. */
    for (const auto& token : argv_tokens) {
        if (token.empty() || token[0] == '-') {
            continue;
        }
        const std::string base = basename_of(token);
        if (vector_contains(policy_.executable_deny, base)) {
            return make(ActionResult::Status::Denied, "executable '" + base + "' is deny-listed");
        }
    }

    /* argv[0] is the executable; there are no assignment prefixes or operator
     * tokens to skip because no shell is involved. */
    const std::string executable = basename_of(argv_tokens.front());
    if (!policy_.executable_allow.empty() &&
        !vector_contains(policy_.executable_allow, executable)) {
        return make(ActionResult::Status::Denied,
                    "executable '" + executable + "' is not on the allowlist");
    }

    /* Worktree roots the shell may write to: the caller's cwd (the conductor's
     * shadow worktree root) is the tightest bound; otherwise the writable
     * roots. The authority below performs the actual containment. */
    std::vector<std::string> roots;
    if (!request.cwd.empty()) {
        roots.push_back(request.cwd);
    } else {
        roots = policy_.writable_roots;
    }
    const std::string project = roots.empty() ? std::string() : roots.front();

    const ShellVerdict verdict = evaluate_shell(argv_tokens, roots, project);
    const bool         destructive = verdict.destructive;
    if (!verdict.ok) {
        if (!(destructive && approval_overridable(verdict.reason))) {
            /* Out-of-worktree / device / unresolvable writes are hard refusals:
             * no approval hook can turn them back on. */
            return make(ActionResult::Status::Denied, verdict.reason);
        }
        if (!policy_.require_approval_for_destructive) {
            return make(ActionResult::Status::Denied,
                        "destructive command refused (approval not available): " + verdict.reason);
        }
        if (!approval_hook_) {
            return make(ActionResult::Status::ApprovalRequired,
                        "destructive command requires approval: " + verdict.reason);
        }
        if (!approval_hook_(request)) {
            return make(ActionResult::Status::Denied,
                        "destructive command approval refused: " + verdict.reason);
        }
    } else if (destructive) {
        /* The authority let it through, but the shipped classifier still calls
         * it destructive (e.g. a plain rm inside the worktree): keep the
         * envelope's approval gate. */
        if (!policy_.require_approval_for_destructive) {
            return make(ActionResult::Status::Denied,
                        "destructive command refused (approval not available)");
        }
        if (!approval_hook_) {
            return make(ActionResult::Status::ApprovalRequired,
                        "destructive command requires approval");
        }
        if (!approval_hook_(request)) {
            return make(ActionResult::Status::Denied,
                        "destructive command approval refused");
        }
    }

    if (!request.cwd.empty() &&
        (policy_.readable_roots.empty() ||
         matching_root(policy_.readable_roots, request.cwd) == nullptr)) {
        return make(ActionResult::Status::Denied, "cwd outside readable roots");
    }

    /* Child environment: minimal PATH plus the allowlisted names only. PATH is
     * fixed after the loop so an allowlisted/requested PATH can never override
     * it - the executable resolver and the child both use this one value. */
    std::map<std::string, std::string> child_env;
    for (const auto& entry : policy_.env_allowlist) {
        if (entry.first == "PATH") continue;
        /* Zero-trust: even an allowlisted SKIP_* name is not inherited. A
         * caller that truly needs one must pass it as an explicit argument. */
        if (cyber::childenv::is_stripped(entry.first + "=")) continue;
        const auto req_it = request.env.find(entry.first);
        if (req_it != request.env.end()) {
            child_env[entry.first] = req_it->second;
        } else if (!entry.second.empty()) {
            child_env[entry.first] = entry.second;
        } else if (const char* inherited = ::getenv(entry.first.c_str())) {
            child_env[entry.first] = inherited;
        }
    }
    child_env["PATH"] = kChildPath;

    std::vector<std::string> env_storage;
    env_storage.reserve(child_env.size());
    for (const auto& entry : child_env) {
        env_storage.push_back(entry.first + "=" + entry.second);
    }
    std::vector<char*> envp;
    envp.reserve(env_storage.size() + 1);
    for (auto& s : env_storage) {
        envp.push_back(s.data());
    }
    envp.push_back(nullptr);

    /* Resolve argv[0] against the fixed child PATH (never the process
     * environment) and exec it directly. There is no shell in this path. */
    const std::string resolved = resolve_executable(argv_tokens.front());
    if (resolved.empty()) {
        return make(ActionResult::Status::NoData,
                    "NODATA:executable-not-found:" + argv_tokens.front());
    }
    std::vector<std::string> arg_storage = argv_tokens;
    std::vector<char*>       argv;
    argv.reserve(arg_storage.size() + 1);
    for (auto& s : arg_storage) {
        argv.push_back(s.data());
    }
    argv.push_back(nullptr);

    int fds[2];
    if (::pipe(fds) != 0) {
        return make(ActionResult::Status::Failed, "pipe failed");
    }
    int status_fds[2];
    if (::pipe(status_fds) != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return make(ActionResult::Status::Failed, "status pipe failed");
    }

    const uint64_t started = steady_ms();

    /* Landlock domains are per-thread and inherited across exec, so the jail
     * is applied on a short-lived spawner thread and the command is launched
     * with posix_spawn from it. The report records what was enforced before
     * the child started, exactly as the old child-side setup did. */
    pid_t pid = -1;
    int   spawn_failure_status = 0;
    {
        std::thread spawner([&] {
            SandboxReport srep{};
            if (!policy_.confine_shell) {
                srep.mode = kSandboxDisabled;
            } else {
                const int abi = cyber::sandbox::query_landlock_abi_version();
                if (abi < 1) {
                    srep.mode = kSandboxUnavailable;
                    srep.err = -abi;
                } else {
                    std::string lerr;
                    const int rc = cyber::sandbox::apply_landlock_self(
                        shell_landlock_policy(policy_), &lerr);
                    if (rc == 0) {
                        srep.mode = kSandboxApplied;
                    } else {
                        srep.mode = kSandboxFailed;
                        srep.err = -rc;
                    }
                }
            }
            const ssize_t wrote = ::write(status_fds[1], &srep, sizeof(srep));
            (void)wrote;
            ::close(status_fds[1]);

            /* Fail closed: a kernel that supports Landlock but refused the
             * ruleset must not silently run the command unconfined. */
            if (srep.mode == kSandboxFailed) {
                spawn_failure_status = 126 << 8;
                return;
            }

            posix_spawn_file_actions_t actions;
            if (posix_spawn_file_actions_init(&actions) != 0) {
                spawn_failure_status = 127 << 8;
                return;
            }
            (void)posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
            (void)posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
            (void)posix_spawn_file_actions_addclose(&actions, fds[0]);
            (void)posix_spawn_file_actions_addclose(&actions, fds[1]);
            if (!request.cwd.empty()) {
                (void)posix_spawn_file_actions_addchdir_np(&actions, request.cwd.c_str());
            }

            posix_spawnattr_t attr;
            int spawn_rc = posix_spawnattr_init(&attr);
            if (spawn_rc == 0) {
                (void)posix_spawnattr_setpgroup(&attr, 0);
                (void)posix_spawnattr_setflags(&attr,
                                              static_cast<short>(POSIX_SPAWN_SETPGROUP));
                spawn_rc = posix_spawn(&pid, resolved.c_str(), &actions, &attr,
                                       argv.data(), envp.data());
                posix_spawnattr_destroy(&attr);
            }
            posix_spawn_file_actions_destroy(&actions);
            if (spawn_rc != 0) {
                pid = -1;
                spawn_failure_status = 127 << 8;
            }
        });
        spawner.join();
    }

    ::close(fds[1]);
    const int flags = ::fcntl(fds[0], F_GETFL, 0);
    (void)::fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);

    const uint64_t cap = policy_.max_output_bytes;
    const uint64_t deadline = policy_.max_command_ms > 0 ? started + policy_.max_command_ms : 0;

    std::string out;
    bool truncated = false;
    bool exited = false;
    bool timed_out = false;
    bool eof = false;
    int status = spawn_failure_status;
    char buf[4096];

    while (!(exited && eof)) {
        for (;;) {
            const ssize_t got = ::read(fds[0], buf, sizeof(buf));
            if (got > 0) {
                const std::size_t room =
                    out.size() < cap ? static_cast<std::size_t>(cap - out.size()) : 0;
                const std::size_t take =
                    std::min<std::size_t>(static_cast<std::size_t>(got), room);
                out.append(buf, take);
                if (take < static_cast<std::size_t>(got)) {
                    truncated = true;
                }
            } else if (got == 0) {
                eof = true;
                break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                eof = true;
                break;
            }
        }

        if (!exited && pid > 0) {
            const pid_t r = ::waitpid(pid, &status, WNOHANG);
            if (r == pid || r < 0) {
                exited = true;
            }
        } else if (pid <= 0) {
            exited = true;
        }

        if (exited && eof) {
            break;
        }

        if (!timed_out && deadline != 0 && steady_ms() >= deadline) {
            /* Preemptive, real kill of the whole process group. */
            if (pid > 0) {
                (void)::kill(-pid, SIGKILL);
                (void)::kill(pid, SIGKILL);
                while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
                }
            }
            exited = true;
            timed_out = true;
            continue;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ::close(fds[0]);

    SandboxReport srep{};
    ssize_t sgot = 0;
    while (sgot < static_cast<ssize_t>(sizeof(srep))) {
        const ssize_t n = ::read(status_fds[0],
                                 reinterpret_cast<char*>(&srep) + sgot,
                                 sizeof(srep) - static_cast<size_t>(sgot));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        sgot += n;
    }
    ::close(status_fds[0]);
    if (sgot != static_cast<ssize_t>(sizeof(srep))) {
        /* No report from the child: containment is unknown, not "allowed". */
        srep.mode = kSandboxUnavailable;
        srep.err = EIO;
    }

    const uint64_t elapsed = steady_ms() - started;

    ActionResult r;
    r.elapsed_ms = elapsed;
    r.truncated = truncated;
    r.sha256 = cyber::safefs::sha256_hex(out);
    if (truncated) {
        out = append_truncation_marker(out, cap);
    }
    r.output = std::move(out);

    switch (srep.mode) {
        case kSandboxApplied:  r.sandbox = "landlock"; break;
        case kSandboxDisabled: r.sandbox = "none:disabled"; break;
        case kSandboxFailed:
            r.sandbox = "none:landlock-apply-failed:" + std::string(std::strerror(srep.err));
            break;
        default:
            r.sandbox = "none:landlock-unavailable";
            break;
    }

    if (timed_out) {
        r.status = ActionResult::Status::NoData;
        r.exit_code = 128 + SIGKILL;
        r.reason = "NODATA:timeout";
        return r;
    }

    if (WIFEXITED(status)) {
        r.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        r.exit_code = 128 + WTERMSIG(status);
    } else {
        r.exit_code = -1;
    }
    r.status = r.exit_code == 0 ? ActionResult::Status::Ok : ActionResult::Status::Failed;
    if (r.status == ActionResult::Status::Failed) {
        r.reason = "command exited with " + std::to_string(r.exit_code);
    }
    /* Never let an unenforced jail look like an ordinary success/failure: the
     * typed NODATA reason rides along unless a more specific reason already
     * exists (timeout, destructive refusal, ...), and the ledger always carries
     * the sandbox mode. */
    if (srep.mode == kSandboxFailed) {
        r.reason = "NODATA:landlock-apply-failed";
    } else if (srep.mode == kSandboxUnavailable && r.reason.empty()) {
        r.reason = "NODATA:landlock-unavailable";
    }
    return r;
}

/* =========================================================================
 * Structured multi-file changeset (Plan 30, L3.1)
 *
 * A ChangesetPlan is the Act payload of a conductor node: an ordered list of
 * governed steps that all execute through one FreedomEnvelope, confined to
 * one caller-provided shadow-worktree root. Each Act step is recorded by the
 * envelope's audit ledger; the plan aggregates the per-step outcomes into a
 * receipt.
 *
 * The declarations belong in include/cyber/freedom.hpp - that header is
 * outside this lane's ownership, so the types are defined here and the
 * follow-up lane lifts them. ConductorNodeSpec/ConductorNodeKind (Act,
 * Planning) already live in include/cyber/meta_orchestrator.hpp.
 * ========================================================================= */

namespace {

std::string shell_quote(std::string_view s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out.push_back(c);
        }
    }
    out += '\'';
    return out;
}

ActionResult trash_step(FreedomEnvelope& env, ActionRequest req, const std::string& root,
                        const std::string& subdir) {
    if (req.target.empty()) return make(ActionResult::Status::Denied, "empty trash target");
    if (!cyber::safefs::path_within(root, req.target)) {
        return make(ActionResult::Status::Denied, "RED:changeset-out-of-worktree");
    }
    std::error_code ec;
    if (!fs::exists(req.target, ec) || ec) {
        return make(ActionResult::Status::NoData, "NODATA:trash-target-absent");
    }
    const fs::path trash_dir =
        fs::path(root) / subdir / (std::to_string(steady_ms()) + "_" + std::to_string(::getpid()));
    fs::create_directories(trash_dir, ec);
    if (ec) {
        return make(ActionResult::Status::Failed, "cannot create trash dir: " + ec.message());
    }
    const fs::path dest = trash_dir / fs::path(req.target).filename();
    ActionRequest mv;
    mv.kind   = ActionRequest::Kind::Shell;
    mv.cwd    = root;
    mv.target = "mv -f -- " + shell_quote(req.target) + " " + shell_quote(dest.string());
    return env.act(mv);
}

} // namespace

enum class ChangesetNodeKind : uint8_t { Planning = 0, Act };

const char* changeset_node_kind_name(ChangesetNodeKind kind) noexcept {
    switch (kind) {
        case ChangesetNodeKind::Planning: return "planning";
        case ChangesetNodeKind::Act:      return "act";
    }
    return "unknown";
}

struct ChangesetStep {
    ChangesetNodeKind kind = ChangesetNodeKind::Act;
    ActionRequest     request;
    /* Act only: move request.target into <worktree_root>/<trash_subdir>
     * instead of acting on it. Deletions are never raw unlinks. */
    bool        safe_trash = false;
    std::string trash_subdir = ".cyber/trash";
};

struct ChangesetPlan {
    /* Caller-provided shadow worktree. Every step is confined to it. */
    std::string                worktree_root;
    bool                       continue_on_error = false;
    std::vector<ChangesetStep> steps;
};

struct ChangesetOutcome {
    bool                     ok = false;
    std::string              nodata;
    std::size_t              acted = 0;
    std::size_t              denied = 0;
    std::vector<ActionResult> results;
    std::string              receipt_sha256;
    std::string              to_json() const;
};

std::string ChangesetOutcome::to_json() const {
    std::string out = "{\"ok\":";
    out += ok ? "true" : "false";
    out += ",\"nodata\":\"" + json_escape(nodata) + "\"";
    out += ",\"acted\":" + std::to_string(acted);
    out += ",\"denied\":" + std::to_string(denied);
    out += ",\"receipt_sha256\":\"" + json_escape(receipt_sha256) + "\"";
    out += ",\"steps\":[";
    for (std::size_t i = 0; i < results.size(); ++i) {
        if (i != 0) out += ',';
        const ActionResult& r = results[i];
        out += "{\"status\":\"";
        out += action_status_name(r.status);
        out += "\",\"exit\":" + std::to_string(r.exit_code);
        out += ",\"sha256\":\"" + json_escape(r.sha256) + "\"";
        out += ",\"reason\":\"" + json_escape(redact_secrets(r.reason)) + "\"";
        out += ",\"output_sha\":\"" + json_escape(cyber::safefs::sha256_hex(r.output)) + "\"}";
    }
    out += "]}";
    return out;
}

ChangesetOutcome execute_changeset(FreedomEnvelope& env, const ChangesetPlan& plan) {
    ChangesetOutcome out;
    if (plan.worktree_root.empty()) {
        out.nodata = "NODATA:no-worktree-root";
        return out;
    }
    std::error_code ec;
    fs::path root = fs::weakly_canonical(fs::path(plan.worktree_root), ec);
    if (ec) {
        ec.clear();
        root = fs::path(plan.worktree_root).lexically_normal();
    }
    const std::string root_str = root.string();
    if (!fs::is_directory(root_str, ec) || ec) {
        out.nodata = "NODATA:worktree-root-absent:" + root_str;
        return out;
    }

    for (const ChangesetStep& step : plan.steps) {
        ActionRequest req = step.request;
        if (req.cwd.empty()) req.cwd = root_str;
        if (req.target.empty()) req.target = root_str;
        const bool file_kind = req.kind == ActionRequest::Kind::ReadFile ||
                               req.kind == ActionRequest::Kind::WriteFile ||
                               req.kind == ActionRequest::Kind::EditFile;
        if ((file_kind || step.safe_trash) && !fs::path(req.target).is_absolute()) {
            req.target = (fs::path(root_str) / req.target).lexically_normal().string();
        }

        ActionResult r;
        if (step.kind == ChangesetNodeKind::Planning) {
            /* Planning never touches the world: it validates the step. */
            const bool inside = !file_kind || cyber::safefs::path_within(root_str, req.target);
            r.status = inside ? ActionResult::Status::Ok : ActionResult::Status::Denied;
            r.reason = inside ? std::string() : std::string("RED:changeset-out-of-worktree");
            r.output = std::string("planning:no-side-effect ") + action_kind_name(req.kind) + " " +
                       req.target;
        } else if (step.safe_trash) {
            r = trash_step(env, req, root_str, step.trash_subdir);
        } else {
            r = env.act(req);
        }

        out.results.push_back(r);
        /* Planning is validation only: it never counts as an executed step. */
        if (step.kind == ChangesetNodeKind::Act) {
            if (r.status == ActionResult::Status::Ok) {
                ++out.acted;
            } else if (r.status == ActionResult::Status::Denied ||
                       r.status == ActionResult::Status::ApprovalRequired) {
                ++out.denied;
            }
        }
        if (r.status != ActionResult::Status::Ok) {
            if (out.nodata.empty()) {
                out.nodata = r.reason.empty() ? std::string("RED:changeset-step-failed")
                                              : r.reason;
            }
            if (!plan.continue_on_error) break;
        }
    }

    std::string canonical;
    for (const ActionResult& r : out.results) {
        canonical += action_status_name(r.status);
        canonical += '|';
        canonical += r.sha256;
        canonical += '|';
        canonical += std::to_string(r.exit_code);
        canonical += '\n';
    }
    out.receipt_sha256 = cyber::safefs::sha256_hex(canonical);
    out.ok = out.nodata.empty();
    return out;
}

} // namespace cyber::free
