#include "cyber/workflow.hpp"

#include "cyber/child_env.hpp"
#include "cyber/core.hpp"
#include "cyber/safe_fs.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <optional>
#include <set>
#include <spawn.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <unistd.h>
#include <utility>

extern char** environ;

namespace cyber::wf {

namespace {

using cyber::sandbox::LandlockPolicy;

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

uint64_t steady_ns() noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
}

uint64_t steady_ms() noexcept { return steady_ns() / 1000000ull; }

void sleep_for_ms(uint64_t ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

void sleep_cancellable(uint64_t ms, const CancelToken* cancel,
                       const std::atomic<bool>& spec_cancel) {
    const uint64_t step = 2;
    for (uint64_t slept = 0; slept < ms;) {
        if ((cancel != nullptr && cancel->cancelled()) || spec_cancel.load()) {
            return;
        }
        const uint64_t d = std::min(step, ms - slept);
        sleep_for_ms(d);
        slept += d;
    }
}

void append_len(std::string& out, std::string_view s) {
    out += std::to_string(s.size());
    out += ':';
    out.append(s.data(), s.size());
}

template <typename Vec>
void sort_unique(Vec& v) {
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
}

/* Sentinel stored in NodeSpec::tool_args_json for Shell nodes that opt out of
 * trash-based removal. See allow_trash_removal() below. */
constexpr std::string_view kTrashRemovalDisabled = "allow_trash_removal=false";

bool is_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool under_path(std::string_view path, std::string_view base) {
    if (base.empty()) return false;
    if (path == base) return true;
    if (path.size() <= base.size()) return false;
    if (path.compare(0, base.size(), base) != 0) return false;
    return path[base.size()] == '/';
}

bool under_any(std::string_view path, const std::vector<std::string>& bases) {
    for (const auto& b : bases) {
        if (under_path(path, b)) return true;
    }
    return false;
}

const std::vector<std::string>& system_read_paths() {
    static const std::vector<std::string> kPaths{
        "/usr", "/bin", "/lib", "/lib64", "/etc", "/proc", "/dev", "/sys", "/opt"};
    return kPaths;
}

std::string temp_dir() {
    const char* t = std::getenv("TMPDIR");
    if (t != nullptr && *t != '\0' && ::access(t, W_OK) == 0) return t;
    if (::access("/tmp/opencode", W_OK) == 0) return "/tmp/opencode";
    return "/tmp";
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

/* One ledger field: newlines would break the line-oriented ledger, so they
 * become spaces; an empty field is rendered as '-' to keep the format stable. */
std::string ledger_field(std::string_view s) {
    if (s.empty()) return "-";
    std::string out;
    out.reserve(s.size());
    for (const char c : s) out.push_back((c == '\n' || c == '\r') ? ' ' : c);
    return out;
}

/* ------------------------------------------------------------------------- */
/* Dependency-free JSON scanner (hand-written, no regex, no library)          */
/* ------------------------------------------------------------------------- */

struct JVal {
    enum class T { Null, Bool, Int, Str, Array, Object } t = T::Null;
    bool        b   = false;
    int64_t     i   = 0;
    std::string s;
    std::vector<JVal>                       arr;
    std::vector<std::pair<std::string, JVal>> obj;
};

struct JParser {
    std::string_view src;
    size_t           pos = 0;
    std::string      err;
    static constexpr int kMaxDepth = 64;

    void ws() {
        while (pos < src.size()) {
            const char c = src[pos];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
            ++pos;
        }
    }

    bool fail(const std::string& e) {
        if (err.empty()) err = e;
        return false;
    }

    static int hex_value(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    static void append_utf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool parse_u4(uint32_t& out) {
        if (pos + 4 > src.size()) return false;
        uint32_t v = 0;
        for (int k = 0; k < 4; ++k) {
            const int h = hex_value(src[pos + static_cast<size_t>(k)]);
            if (h < 0) return false;
            v = (v << 4) | static_cast<uint32_t>(h);
        }
        pos += 4;
        out = v;
        return true;
    }

    bool parse_string(std::string& out) {
        if (pos >= src.size() || src[pos] != '"') return fail("expected-string");
        ++pos;
        out.clear();
        while (pos < src.size()) {
            const unsigned char c = static_cast<unsigned char>(src[pos]);
            if (c == '"') {
                ++pos;
                return true;
            }
            if (c < 0x20) return fail("raw-control-character");
            if (c == '\\') {
                ++pos;
                if (pos >= src.size()) return fail("truncated-escape");
                const char e = src[pos++];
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
                        if (!parse_u4(cp)) return fail("bad-unicode-escape");
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (pos + 1 >= src.size() || src[pos] != '\\' || src[pos + 1] != 'u') {
                                return fail("lone-high-surrogate");
                            }
                            pos += 2;
                            uint32_t lo = 0;
                            if (!parse_u4(lo)) return fail("bad-low-surrogate");
                            if (lo < 0xDC00 || lo > 0xDFFF) return fail("bad-low-surrogate");
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            return fail("lone-low-surrogate");
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: return fail("bad-escape");
                }
            } else {
                out.push_back(static_cast<char>(c));
                ++pos;
            }
        }
        return fail("unterminated-string");
    }

    bool parse_array(JVal& v, int depth) {
        if (depth > kMaxDepth) return fail("max-depth");
        ++pos; /* '[' */
        v.t = JVal::T::Array;
        ws();
        if (pos < src.size() && src[pos] == ']') {
            ++pos;
            return true;
        }
        for (;;) {
            JVal item;
            if (!parse_value(item, depth + 1)) return false;
            v.arr.push_back(std::move(item));
            ws();
            if (pos >= src.size()) return fail("unterminated-array");
            if (src[pos] == ',') {
                ++pos;
                ws();
                continue;
            }
            if (src[pos] == ']') {
                ++pos;
                return true;
            }
            return fail("expected-comma-or-array-end");
        }
    }

    bool parse_object(JVal& v, int depth) {
        if (depth > kMaxDepth) return fail("max-depth");
        ++pos; /* '{' */
        v.t = JVal::T::Object;
        ws();
        if (pos < src.size() && src[pos] == '}') {
            ++pos;
            return true;
        }
        for (;;) {
            ws();
            std::string key;
            if (!parse_string(key)) return false;
            for (const auto& kv : v.obj) {
                if (kv.first == key) return fail("duplicate-key:" + key);
            }
            ws();
            if (pos >= src.size() || src[pos] != ':') return fail("expected-colon");
            ++pos;
            ws();
            JVal item;
            if (!parse_value(item, depth + 1)) return false;
            v.obj.emplace_back(std::move(key), std::move(item));
            ws();
            if (pos >= src.size()) return fail("unterminated-object");
            if (src[pos] == ',') {
                ++pos;
                continue;
            }
            if (src[pos] == '}') {
                ++pos;
                return true;
            }
            return fail("expected-comma-or-object-end");
        }
    }

    bool parse_value(JVal& v, int depth) {
        if (depth > kMaxDepth) return fail("max-depth");
        ws();
        if (pos >= src.size()) return fail("unexpected-end");
        const char c = src[pos];
        if (c == '{') return parse_object(v, depth);
        if (c == '[') return parse_array(v, depth);
        if (c == '"') {
            v.t = JVal::T::Str;
            return parse_string(v.s);
        }
        if (c == 't' && src.substr(pos, 4) == "true") {
            pos += 4;
            v.t = JVal::T::Bool;
            v.b = true;
            return true;
        }
        if (c == 'f' && src.substr(pos, 5) == "false") {
            pos += 5;
            v.t = JVal::T::Bool;
            v.b = false;
            return true;
        }
        if (c == 'n' && src.substr(pos, 4) == "null") {
            pos += 4;
            v.t = JVal::T::Null;
            return true;
        }
        const bool neg  = c == '-';
        const size_t st = pos;
        if (neg) ++pos;
        if (pos >= src.size() || src[pos] < '0' || src[pos] > '9') return fail("bad-number");
        uint64_t mag = 0;
        while (pos < src.size() && src[pos] >= '0' && src[pos] <= '9') {
            const uint64_t d = static_cast<uint64_t>(src[pos] - '0');
            if (mag > (UINT64_MAX - d) / 10) return fail("number-overflow");
            mag = mag * 10 + d;
            ++pos;
        }
        if (pos < src.size() && (src[pos] == '.' || src[pos] == 'e' || src[pos] == 'E')) {
            return fail("non-integer-number");
        }
        if (neg) {
            if (mag > static_cast<uint64_t>(INT64_MAX) + 1) return fail("number-overflow");
            v.i = (mag == static_cast<uint64_t>(INT64_MAX) + 1)
                      ? INT64_MIN
                      : -static_cast<int64_t>(mag);
        } else {
            if (mag > static_cast<uint64_t>(INT64_MAX)) return fail("number-overflow");
            v.i = static_cast<int64_t>(mag);
        }
        (void)st;
        v.t = JVal::T::Int;
        return true;
    }

    bool parse_document(JVal& v) {
        ws();
        if (!parse_value(v, 0)) return false;
        ws();
        if (pos != src.size()) return fail("trailing-data");
        return true;
    }
};

const JVal* jfield(const JVal& o, std::string_view key) {
    if (o.t != JVal::T::Object) return nullptr;
    for (const auto& kv : o.obj) {
        if (kv.first == key) return &kv.second;
    }
    return nullptr;
}

bool jerr(std::string* err, const std::string& msg) {
    if (err != nullptr) *err = msg;
    return false;
}

bool reject_unknown(const JVal& o, const std::vector<std::string_view>& allowed,
                    const std::string& where, std::string* err) {
    for (const auto& kv : o.obj) {
        bool ok = false;
        for (const auto a : allowed) {
            if (kv.first == a) {
                ok = true;
                break;
            }
        }
        if (!ok) return jerr(err, "RED:unknown-field:" + where + "." + kv.first);
    }
    return true;
}

bool jstring(const JVal& o, std::string_view key, std::string& out, bool required,
             const std::string& where, std::string* err) {
    const JVal* v = jfield(o, key);
    if (v == nullptr) {
        if (required) return jerr(err, "RED:missing-field:" + where + "." + std::string(key));
        return true;
    }
    if (v->t != JVal::T::Str) return jerr(err, "RED:field-type:" + where + "." + std::string(key));
    out = v->s;
    return true;
}

bool juint(const JVal& o, std::string_view key, uint64_t& out, bool required,
           const std::string& where, std::string* err) {
    const JVal* v = jfield(o, key);
    if (v == nullptr) {
        if (required) return jerr(err, "RED:missing-field:" + where + "." + std::string(key));
        return true;
    }
    if (v->t != JVal::T::Int || v->i < 0) {
        return jerr(err, "RED:field-type:" + where + "." + std::string(key));
    }
    out = static_cast<uint64_t>(v->i);
    return true;
}

bool juint32(const JVal& o, std::string_view key, uint32_t& out, bool required,
             const std::string& where, std::string* err) {
    uint64_t v = out;
    if (!juint(o, key, v, required, where, err)) return false;
    if (v > UINT32_MAX) return jerr(err, "RED:field-range:" + where + "." + std::string(key));
    out = static_cast<uint32_t>(v);
    return true;
}

bool jint_field(const JVal& o, std::string_view key, int& out, bool required,
                  const std::string& where, std::string* err) {
    const JVal* v = jfield(o, key);
    if (v == nullptr) {
        if (required) return jerr(err, "RED:missing-field:" + where + "." + std::string(key));
        return true;
    }
    if (v->t != JVal::T::Int) {
        return jerr(err, "RED:field-type:" + where + "." + std::string(key));
    }
    if (v->i < INT32_MIN || v->i > INT32_MAX) {
        return jerr(err, "RED:field-range:" + where + "." + std::string(key));
    }
    out = static_cast<int>(v->i);
    return true;
}

bool jbool(const JVal& o, std::string_view key, bool& out, bool required,
           const std::string& where, std::string* err) {
    const JVal* v = jfield(o, key);
    if (v == nullptr) {
        if (required) return jerr(err, "RED:missing-field:" + where + "." + std::string(key));
        return true;
    }
    if (v->t != JVal::T::Bool) return jerr(err, "RED:field-type:" + where + "." + std::string(key));
    out = v->b;
    return true;
}

bool jstring_array(const JVal& o, std::string_view key, std::vector<std::string>& out,
                   bool required, const std::string& where, std::string* err) {
    const JVal* v = jfield(o, key);
    if (v == nullptr) {
        if (required) return jerr(err, "RED:missing-field:" + where + "." + std::string(key));
        return true;
    }
    if (v->t != JVal::T::Array) {
        return jerr(err, "RED:field-type:" + where + "." + std::string(key));
    }
    out.clear();
    for (const auto& item : v->arr) {
        if (item.t != JVal::T::Str) {
            return jerr(err, "RED:field-type:" + where + "." + std::string(key) + "[]");
        }
        out.push_back(item.s);
    }
    return true;
}

bool parse_capability(const JVal& j, CapabilityManifest& c, const std::string& where,
                      std::string* err) {
    if (j.t != JVal::T::Object) return jerr(err, "RED:field-type:" + where);
    if (!reject_unknown(j, {"fs_read", "fs_write", "network", "allowed_mcp_tools",
                            "max_memory_bytes", "max_seconds",
                            "allow_shell_metacharacters"},
                        where, err)) {
        return false;
    }
    if (!jstring_array(j, "fs_read", c.fs_read, false, where, err) ||
        !jstring_array(j, "fs_write", c.fs_write, false, where, err) ||
        !jbool(j, "network", c.network, false, where, err) ||
        !jstring_array(j, "allowed_mcp_tools", c.allowed_mcp_tools, false, where, err) ||
        !juint(j, "max_memory_bytes", c.max_memory_bytes, false, where, err) ||
        !juint(j, "max_seconds", c.max_seconds, false, where, err)) {
        return false;
    }
    /* `allow_shell_metacharacters` is accepted for schema compatibility but
     * cannot grant a shell: the harness is argv-only, so a token carrying a
     * metacharacter is refused by safefs::classify_command no matter what the
     * manifest declares. It is intentionally not stored (it has no effect). */
    bool allow_shell_metacharacters = false;
    if (!jbool(j, "allow_shell_metacharacters", allow_shell_metacharacters, false, where,
               err)) {
        return false;
    }
    (void)allow_shell_metacharacters;
    return true;
}

bool parse_budget(const JVal& j, Budget& b, const std::string& where, std::string* err) {
    if (j.t != JVal::T::Object) return jerr(err, "RED:field-type:" + where);
    if (!reject_unknown(j, {"wall_ms", "model_tokens", "cost_microunits"}, where, err)) {
        return false;
    }
    return juint(j, "wall_ms", b.wall_ms, false, where, err) &&
           juint(j, "model_tokens", b.model_tokens, false, where, err) &&
           juint(j, "cost_microunits", b.cost_microunits, false, where, err);
}

bool parse_node(const JVal& j, NodeSpec& n, std::string* err) {
    if (j.t != JVal::T::Object) return jerr(err, "RED:node-not-object");
    std::string kind_name;
    if (!jstring(j, "kind", kind_name, true, "node", err)) return false;
    if (!parse_node_kind(kind_name, n.kind)) {
        return jerr(err, "RED:unknown-node-kind:" + kind_name);
    }
    std::string id;
    if (!jstring(j, "id", id, true, "node", err)) return false;
    n.id = id;
    const std::string where = "node[" + id + "]";

    std::vector<std::string_view> allowed{"id", "kind", "depends_on", "retries",
                                         "timeout_ms", "sandbox", "capability", "budget"};
    switch (n.kind) {
        case NodeKind::Shell: allowed.insert(allowed.end(), {"argv", "allow_trash_removal"}); break;
        case NodeKind::McpTool: allowed.insert(allowed.end(), {"tool", "args_json"}); break;
        case NodeKind::Model: allowed.insert(allowed.end(), {"model", "prompt_ref"}); break;
        case NodeKind::SubWorkflow: allowed.push_back("workflow_id"); break;
        case NodeKind::HumanApproval: allowed.push_back("prompt"); break;
        case NodeKind::NoOp: break;
    }
    if (!reject_unknown(j, allowed, where, err)) return false;

    if (!jstring_array(j, "depends_on", n.depends_on, false, where, err)) return false;
    if (!juint32(j, "retries", n.retries, false, where, err)) return false;
    if (!juint(j, "timeout_ms", n.timeout_ms, false, where, err)) return false;
    if (!jbool(j, "sandbox", n.sandbox, false, where, err)) return false;
    if (const JVal* cap = jfield(j, "capability"); cap != nullptr) {
        if (!parse_capability(*cap, n.capability, where + ".capability", err)) return false;
    }
    if (const JVal* bud = jfield(j, "budget"); bud != nullptr) {
        if (!parse_budget(*bud, n.budget, where + ".budget", err)) return false;
    }
    switch (n.kind) {
        case NodeKind::Shell:
            if (!jstring_array(j, "argv", n.argv, true, where, err)) return false;
            {
                bool allow_trash = true;
                if (!jbool(j, "allow_trash_removal", allow_trash, false, where, err)) {
                    return false;
                }
                if (!allow_trash) n.tool_args_json = std::string(kTrashRemovalDisabled);
            }
            break;
        case NodeKind::McpTool:
            if (!jstring(j, "tool", n.tool_name, true, where, err)) return false;
            if (!jstring(j, "args_json", n.tool_args_json, false, where, err)) return false;
            break;
        case NodeKind::Model:
            if (!jstring(j, "model", n.model, true, where, err)) return false;
            if (!jstring(j, "prompt_ref", n.prompt_ref, true, where, err)) return false;
            break;
        case NodeKind::SubWorkflow:
            if (!jstring(j, "workflow_id", n.subworkflow_id, true, where, err)) return false;
            break;
        case NodeKind::HumanApproval:
            if (!jstring(j, "prompt", n.approval_prompt, true, where, err)) return false;
            break;
        case NodeKind::NoOp: break;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Canonical serialization                                                   */
/* ------------------------------------------------------------------------- */

void append_string_list(std::string& out, const char* tag, std::vector<std::string> v) {
    sort_unique(v);
    out += tag;
    out += std::to_string(v.size());
    out += '[';
    for (const auto& s : v) append_len(out, s);
    out += ']';
}

std::string canonical_receipt(const NodeReceipt& r) {
    std::string c = "rcpt|";
    append_len(c, r.node_id);
    c += node_kind_name(r.kind);
    c += '|';
    c += std::to_string(r.rc);
    c += '|';
    append_len(c, r.verdict);
    append_len(c, r.output_sha256);
    c += std::to_string(r.attempts);
    c += '|';
    append_len(c, r.provider);
    append_len(c, r.model);
    return c;
}

void seal_receipt(NodeReceipt& r) {
    r.receipt_sha256 = cyber::core::sha256_hex(canonical_receipt(r));
}

/* ------------------------------------------------------------------------- */
/* Shell execution (argv only, optional Landlock, timeout, cancellation)     */
/* ------------------------------------------------------------------------- */

enum class LimitSrc { None, Node, Capability, Budget };

struct TimeLimit {
    uint64_t ms  = 0;
    LimitSrc src = LimitSrc::None;
};

/* `allow_trash_removal` is a per-Shell-node flag (default true). NodeSpec is
 * declared in include/cyber/workflow.hpp, which is outside this translation
 * unit's ownership, so the flag is carried in the otherwise-unused
 * NodeSpec::tool_args_json slot for Shell nodes. It participates in the
 * definition hash like every other node field. */
bool allow_trash_removal(const NodeSpec& n) {
    return !(n.kind == NodeKind::Shell && n.tool_args_json == kTrashRemovalDisabled);
}

std::string_view command_basename(std::string_view argv0) {
    const auto pos = argv0.find_last_of('/');
    return pos == std::string_view::npos ? argv0 : argv0.substr(pos + 1);
}

/* Exactly `rm <one path>`: no flags, no second operand, no shell. Anything
 * else that is destructive (rm -rf, rm -f, find -delete, ...) is never
 * rewritten and stays refused. */
bool is_plain_single_rm(const std::vector<std::string>& argv) {
    if (argv.size() != 2) return false;
    if (command_basename(argv[0]) != "rm") return false;
    const std::string& path = argv[1];
    return !path.empty() && path[0] != '-';
}

NodeOutcome run_shell(const NodeSpec& n, const LandlockPolicy* policy,
                      const CancelToken* cancel, const std::atomic<bool>& spec_cancel,
                      const TimeLimit& lim) {
    /* Deletion never reaches a child process. A bare `rm <path>` is rewritten
     * to a system-trash move when the node allows it; every other destructive
     * or unknown argv is refused with a typed NODATA and NO child spawned. */
    if (is_plain_single_rm(n.argv) && allow_trash_removal(n)) {
        const std::string& path = n.argv[1];
        const cyber::safefs::TrashResult tr = cyber::safefs::safe_remove(path);
        NodeOutcome o;
        if (tr.ok) {
            o.rc     = 0;
            o.output = "action=trashed path=" + path;
        } else {
            o.rc      = -1;
            o.verdict = "NODATA:trash-refused:" +
                        (tr.reason.empty() ? std::string("unknown") : tr.reason);
        }
        return o;
    }

    std::string refusal;
    if (!cyber::safefs::command_allowed(n.argv, &refusal)) {
        NodeOutcome o;
        o.rc      = -1;
        o.verdict = "NODATA:destructive-command-refused:" + refusal;
        return o;
    }

    std::string tmpl = temp_dir() + "/wf_out_XXXXXX";
    std::vector<char> pathbuf(tmpl.begin(), tmpl.end());
    pathbuf.push_back('\0');
    const int fd = ::mkstemp(pathbuf.data());
    if (fd < 0) {
        NodeOutcome o;
        o.rc      = -1;
        o.verdict = "NODATA:tempfile";
        return o;
    }
    const std::string out_path(pathbuf.data());

    std::vector<char*> cargv;
    cargv.reserve(n.argv.size() + 1);
    for (const auto& a : n.argv) cargv.push_back(const_cast<char*>(a.c_str()));
    cargv.push_back(nullptr);

    /* Landlock domains are per-thread and inherited across exec, and rlimits
     * are process-wide with no posix_spawn attribute: run the spawn on a
     * short-lived thread, apply both there, spawn, then restore the rlimit.
     * The caller's threads stay unrestricted once the spawner exits. */
    pid_t pid = -1;
    int   spawn_failure_status = 0;
    {
        std::thread spawner([&] {
            if (policy != nullptr) {
                int lrc = cyber::sandbox::apply_landlock_self(*policy, nullptr);
                if (lrc == -ENOSYS && policy->allow_ro_fallback_on_enosys) {
                    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0) lrc = 0;
                }
                if (lrc < 0) {
                    spawn_failure_status = 126 << 8;
                    return;
                }
            }

            struct rlimit previous {};
            bool have_previous = false;
            if (n.capability.max_memory_bytes > 0) {
                have_previous = ::getrlimit(RLIMIT_AS, &previous) == 0;
                struct rlimit rl {};
                rl.rlim_cur = static_cast<rlim_t>(n.capability.max_memory_bytes);
                rl.rlim_max = static_cast<rlim_t>(n.capability.max_memory_bytes);
                (void)::setrlimit(RLIMIT_AS, &rl);
            }

            posix_spawn_file_actions_t actions;
            if (posix_spawn_file_actions_init(&actions) != 0) {
                if (have_previous) (void)::setrlimit(RLIMIT_AS, &previous);
                spawn_failure_status = 127 << 8;
                return;
            }
            (void)posix_spawn_file_actions_adddup2(&actions, fd, STDOUT_FILENO);
            (void)posix_spawn_file_actions_adddup2(&actions, fd, STDERR_FILENO);
            (void)posix_spawn_file_actions_addclose(&actions, fd);

            /* Zero-trust child environment: no inherited SKIP_* hatch. */
            const cyber::childenv::ChildEnv child_env(environ);
            const int src = posix_spawnp(&pid, cargv[0], &actions, nullptr,
                                        cargv.data(), child_env.data());
            posix_spawn_file_actions_destroy(&actions);
            if (have_previous) (void)::setrlimit(RLIMIT_AS, &previous);
            if (src != 0) {
                pid = -1;
                spawn_failure_status = 127 << 8;
            }
        });
        spawner.join();
    }

    int  status   = spawn_failure_status;
    bool killed   = false;
    bool canceled = false;
    const uint64_t deadline = lim.ms > 0 ? steady_ms() + lim.ms : 0;
    for (;;) {
        if (pid <= 0) break;
        if (spec_cancel.load() || (cancel != nullptr && cancel->cancelled())) {
            ::kill(pid, SIGKILL);
            (void)::waitpid(pid, &status, 0);
            canceled = true;
            break;
        }
        const pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if (r < 0) break;
        if (deadline != 0 && steady_ms() >= deadline) {
            ::kill(pid, SIGKILL);
            (void)::waitpid(pid, &status, 0);
            killed = true;
            break;
        }
        sleep_for_ms(2);
    }

    std::string out;
    if (::lseek(fd, 0, SEEK_SET) == 0) {
        char buf[4096];
        for (;;) {
            const ssize_t got = ::read(fd, buf, sizeof(buf));
            if (got <= 0) break;
            out.append(buf, static_cast<size_t>(got));
        }
    }
    ::close(fd);
    ::unlink(out_path.c_str());

    int rc = -1;
    if (WIFEXITED(status)) {
        rc = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        rc = 128 + WTERMSIG(status);
    }

    NodeOutcome o;
    o.output = out;
    o.rc     = rc;
    if (canceled) {
        o.rc      = -1;
        o.verdict = "NODATA:cancelled";
    } else if (killed) {
        o.rc = -1;
        switch (lim.src) {
            case LimitSrc::Capability:
                o.verdict = "NODATA:capability-denied:" + n.id + ":max-seconds";
                break;
            case LimitSrc::Budget:
                o.verdict = "NODATA:budget-exhausted:wall";
                break;
            case LimitSrc::Node:
            case LimitSrc::None:
            default:
                o.verdict = "NODATA:timeout";
                break;
        }
    } else if (rc == 126 && policy != nullptr) {
        o.verdict = "NODATA:capability-denied:" + n.id + ":sandbox-setup";
    } else if (WIFSIGNALED(status) && n.capability.max_memory_bytes > 0) {
        o.verdict = "NODATA:capability-denied:" + n.id + ":memory";
    } else if (rc != 0) {
        o.verdict = "RED:" + std::to_string(rc);
    }
    return o;
}

/* Static pre-flight capability checks that do not require the sandbox. */
std::optional<std::string> capability_precheck(const NodeSpec& n) {
    const CapabilityManifest& c = n.capability;
    if (n.kind == NodeKind::McpTool && !c.empty()) {
        bool allowed = false;
        for (const auto& t : c.allowed_mcp_tools) {
            if (t == n.tool_name) {
                allowed = true;
                break;
            }
        }
        if (!allowed) return "capability-denied:" + n.id + ":mcp-tool:" + n.tool_name;
    }
    if (n.kind == NodeKind::Shell &&
        (!c.fs_read.empty() || !c.fs_write.empty())) {
        for (size_t i = 0; i < n.argv.size(); ++i) {
            const std::string& a = n.argv[i];
            if (a.empty() || a[0] != '/') continue;
            if (i == 0) {
                if (!under_any(a, system_read_paths()) && !under_any(a, c.fs_read) &&
                    !under_any(a, c.fs_write)) {
                    return "capability-denied:" + n.id + ":exec-path:" + a;
                }
                continue;
            }
            if (under_any(a, system_read_paths())) continue;
            if (under_any(a, c.fs_read) || under_any(a, c.fs_write)) continue;
            return "capability-denied:" + n.id + ":fs-path:" + a;
        }
    }
    return std::nullopt;
}

/* ------------------------------------------------------------------------- */
/* Checkpoint JSONL                                                          */
/* ------------------------------------------------------------------------- */

std::string checkpoint_header(const std::string& workflow_id, const std::string& hash) {
    return "{\"type\":\"header\",\"workflow_id\":\"" + json_escape(workflow_id) +
           "\",\"definition_hash\":\"" + hash + "\"}";
}

std::string checkpoint_receipt(const NodeReceipt& r) {
    std::string s = "{\"type\":\"receipt\",\"node_id\":\"";
    s += json_escape(r.node_id);
    s += "\",\"kind\":\"";
    s += node_kind_name(r.kind);
    s += "\",\"rc\":";
    s += std::to_string(r.rc);
    s += ",\"verdict\":\"";
    s += json_escape(r.verdict);
    s += "\",\"output_sha256\":\"";
    s += json_escape(r.output_sha256);
    s += "\",\"attempts\":";
    s += std::to_string(r.attempts);
    s += ",\"tokens_used\":";
    s += std::to_string(r.tokens_used);
    s += ",\"cost_microunits\":";
    s += std::to_string(r.cost_microunits);
    s += ",\"wall_ms\":";
    s += std::to_string(r.wall_ms);
    s += "}";
    return s;
}

bool load_checkpoint(const std::string& path, const std::string& expected_hash,
                     std::map<std::string, NodeReceipt>& out, std::string* err) {
    std::ifstream f(path);
    if (!f) return true; /* absent checkpoint = fresh run */
    bool        header_seen = false;
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        JVal    v;
        JParser p{line, 0, {}};
        if (!p.parse_document(v) || v.t != JVal::T::Object) {
            return jerr(err, "RED:checkpoint-malformed");
        }
        std::string type;
        if (!jstring(v, "type", type, true, "checkpoint", err)) return false;
        if (type == "header") {
            std::string hash;
            if (!jstring(v, "definition_hash", hash, true, "checkpoint.header", err)) {
                return false;
            }
            if (hash != expected_hash) return jerr(err, "RED:definition-hash-mismatch");
            header_seen = true;
        } else if (type == "receipt") {
            if (!header_seen) return jerr(err, "RED:checkpoint-malformed");
            NodeReceipt r;
            std::string kind_name;
            uint64_t    attempts_u = 0;
            if (!jstring(v, "node_id", r.node_id, true, "checkpoint.receipt", err) ||
                !jstring(v, "kind", kind_name, true, "checkpoint.receipt", err) ||
                !jint_field(v, "rc", r.rc, true, "checkpoint.receipt", err) ||
                !jstring(v, "verdict", r.verdict, true, "checkpoint.receipt", err) ||
                !jstring(v, "output_sha256", r.output_sha256, true, "checkpoint.receipt", err) ||
                !juint(v, "attempts", attempts_u, true, "checkpoint.receipt", err)) {
                return false;
            }
            NodeKind kind = NodeKind::NoOp;
            if (!parse_node_kind(kind_name, kind)) {
                return jerr(err, "RED:checkpoint-malformed");
            }
            r.kind     = kind;
            r.attempts = static_cast<uint32_t>(attempts_u);
            (void)juint(v, "tokens_used", r.tokens_used, false, "checkpoint.receipt", err);
            (void)juint(v, "cost_microunits", r.cost_microunits, false,
                        "checkpoint.receipt", err);
            (void)juint(v, "wall_ms", r.wall_ms, false, "checkpoint.receipt", err);
            seal_receipt(r);
            out[r.node_id] = r; /* last line wins */
        } else {
            return jerr(err, "RED:checkpoint-malformed");
        }
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Manifest / budget helpers                                                 */
/* ------------------------------------------------------------------------- */

CapabilityManifest union_manifest(const CapabilityManifest& a, const CapabilityManifest& b) {
    CapabilityManifest m;
    m.fs_read = a.fs_read;
    m.fs_read.insert(m.fs_read.end(), b.fs_read.begin(), b.fs_read.end());
    m.fs_write = a.fs_write;
    m.fs_write.insert(m.fs_write.end(), b.fs_write.begin(), b.fs_write.end());
    m.allowed_mcp_tools = a.allowed_mcp_tools;
    m.allowed_mcp_tools.insert(m.allowed_mcp_tools.end(), b.allowed_mcp_tools.begin(),
                              b.allowed_mcp_tools.end());
    sort_unique(m.fs_read);
    sort_unique(m.fs_write);
    sort_unique(m.allowed_mcp_tools);
    m.network          = a.network || b.network;
    m.max_memory_bytes = std::max(a.max_memory_bytes, b.max_memory_bytes);
    m.max_seconds      = std::max(a.max_seconds, b.max_seconds);
    return m;
}

} // namespace

/* ------------------------------------------------------------------------- */
/* Public: names                                                             */
/* ------------------------------------------------------------------------- */

const char* node_kind_name(NodeKind kind) noexcept {
    switch (kind) {
        case NodeKind::Shell: return "shell";
        case NodeKind::McpTool: return "mcp_tool";
        case NodeKind::Model: return "model";
        case NodeKind::SubWorkflow: return "sub_workflow";
        case NodeKind::HumanApproval: return "human_approval";
        case NodeKind::NoOp: return "noop";
    }
    return "noop";
}

const char* steering_kind_name(SteeringKind kind) noexcept {
    switch (kind) {
        case SteeringKind::Pause: return "pause";
        case SteeringKind::Resume: return "resume";
        case SteeringKind::Cancel: return "cancel";
        case SteeringKind::Reprioritize: return "reprioritize";
        case SteeringKind::Reassign: return "reassign";
        case SteeringKind::AppendInstruction: return "append_instruction";
        case SteeringKind::IncreaseBudget: return "increase_budget";
        case SteeringKind::Count: break;
    }
    return "count";
}

bool parse_node_kind(std::string_view name, NodeKind& out) noexcept {
    if (name == "shell") {
        out = NodeKind::Shell;
    } else if (name == "mcp_tool") {
        out = NodeKind::McpTool;
    } else if (name == "model") {
        out = NodeKind::Model;
    } else if (name == "sub_workflow") {
        out = NodeKind::SubWorkflow;
    } else if (name == "human_approval") {
        out = NodeKind::HumanApproval;
    } else if (name == "noop") {
        out = NodeKind::NoOp;
    } else {
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Public: workflow lifecycle FSM                                           */
/* ------------------------------------------------------------------------- */

namespace {

/* The target of (from, event), or false when no edge exists. Re-entry edges
 * (target == from) are legal; the caller turns them into logged no-ops. */
bool transition_target(WorkflowState from, WorkflowEvent event, WorkflowState& to) {
    switch (event) {
        case WorkflowEvent::Heartbeat:
            to = from;
            return true;
        case WorkflowEvent::Start:
            if (from == WorkflowState::Pending || from == WorkflowState::Running) {
                to = WorkflowState::Running;
                return true;
            }
            return false;
        case WorkflowEvent::Pause:
            if (from == WorkflowState::Running || from == WorkflowState::Paused) {
                to = WorkflowState::Paused;
                return true;
            }
            return false;
        case WorkflowEvent::Resume:
            if (from == WorkflowState::Paused || from == WorkflowState::Running) {
                to = WorkflowState::Running;
                return true;
            }
            return false;
        case WorkflowEvent::Complete:
            if (from == WorkflowState::Running || from == WorkflowState::Succeeded) {
                to = WorkflowState::Succeeded;
                return true;
            }
            return false;
        case WorkflowEvent::Fail:
            if (from == WorkflowState::Running || from == WorkflowState::Failed) {
                to = WorkflowState::Failed;
                return true;
            }
            return false;
        case WorkflowEvent::Cancel:
            if (from == WorkflowState::Cancelled) {
                to = from;
                return true;
            }
            if (workflow_state_terminal(from)) return false;
            to = WorkflowState::Cancelled;
            return true;
        case WorkflowEvent::Count:
            break;
    }
    return false;
}

} // namespace

const char* workflow_state_name(WorkflowState state) noexcept {
    switch (state) {
        case WorkflowState::Pending: return "pending";
        case WorkflowState::Running: return "running";
        case WorkflowState::Paused: return "paused";
        case WorkflowState::Succeeded: return "succeeded";
        case WorkflowState::Failed: return "failed";
        case WorkflowState::Cancelled: return "cancelled";
        case WorkflowState::Count: break;
    }
    return "count";
}

const char* workflow_event_name(WorkflowEvent event) noexcept {
    switch (event) {
        case WorkflowEvent::Start: return "start";
        case WorkflowEvent::Pause: return "pause";
        case WorkflowEvent::Resume: return "resume";
        case WorkflowEvent::Complete: return "complete";
        case WorkflowEvent::Fail: return "fail";
        case WorkflowEvent::Cancel: return "cancel";
        case WorkflowEvent::Heartbeat: return "heartbeat";
        case WorkflowEvent::Count: break;
    }
    return "count";
}

bool workflow_state_terminal(WorkflowState state) noexcept {
    return state == WorkflowState::Succeeded || state == WorkflowState::Failed ||
           state == WorkflowState::Cancelled;
}

const char* transition_status_name(TransitionStatus status) noexcept {
    switch (status) {
        case TransitionStatus::Applied: return "applied";
        case TransitionStatus::ReentryNoop: return "reentry-noop";
        case TransitionStatus::Refused: return "refused";
    }
    return "refused";
}

TransitionResult WorkflowFsm::apply(WorkflowEvent event) {
    const WorkflowState before = state_;
    WorkflowState       target = state_;
    const bool          edge   = transition_target(before, event, target);

    TransitionResult result;
    if (edge && target == before) {
        result.ok     = true;
        result.status = TransitionStatus::ReentryNoop;
        result.reason = std::string("noop:already-") + workflow_state_name(before);
    } else if (edge) {
        result.ok     = true;
        result.status = TransitionStatus::Applied;
        state_        = target;
    } else if (workflow_state_terminal(before)) {
        result.ok     = false;
        result.status = TransitionStatus::Refused;
        result.reason = std::string("RED:terminal-state:") + workflow_state_name(before) +
                        ":" + workflow_event_name(event);
    } else {
        result.ok     = false;
        result.status = TransitionStatus::Refused;
        result.reason = std::string("RED:illegal-transition:") +
                        workflow_state_name(before) + ":" + workflow_event_name(event);
    }
    result.state = state_;

    TransitionRecord rec;
    rec.seq    = ++seq_;
    rec.from   = before;
    rec.event  = event;
    rec.to     = state_;
    rec.status = result.status;
    rec.reason = result.reason;
    trace_.push_back(std::move(rec));
    return result;
}

std::string WorkflowFsm::trace_canonical() const {
    std::string out;
    for (const auto& r : trace_) {
        out += std::to_string(r.seq);
        out += '|';
        out += workflow_state_name(r.from);
        out += '>';
        out += workflow_event_name(r.event);
        out += '>';
        out += workflow_state_name(r.to);
        out += '|';
        out += transition_status_name(r.status);
        out += '|';
        out += r.reason;
        out += '\n';
    }
    return out;
}

/* ------------------------------------------------------------------------- */
/* Public: capabilities / budgets                                            */
/* ------------------------------------------------------------------------- */

bool CapabilityManifest::empty() const {
    return fs_read.empty() && fs_write.empty() && !network && allowed_mcp_tools.empty() &&
           max_memory_bytes == 0 && max_seconds == 0;
}

std::string CapabilityManifest::canonical() const {
    std::string out = "cap|net=";
    out += network ? '1' : '0';
    out += "|mem=";
    out += std::to_string(max_memory_bytes);
    out += "|sec=";
    out += std::to_string(max_seconds);
    out += '|';
    append_string_list(out, "r", fs_read);
    append_string_list(out, "w", fs_write);
    append_string_list(out, "t", allowed_mcp_tools);
    return out;
}

std::string Budget::canonical() const {
    return "budget|wall=" + std::to_string(wall_ms) +
           "|tok=" + std::to_string(model_tokens) +
           "|cost=" + std::to_string(cost_microunits);
}

/* ------------------------------------------------------------------------- */
/* Public: WorkflowDef                                                       */
/* ------------------------------------------------------------------------- */

std::string WorkflowDef::definition_hash() const {
    std::string c = "wf|";
    append_len(c, id);
    append_len(c, version);
    c += std::to_string(max_workers);
    c += '|';
    c += std::to_string(max_nodes);
    c += '|';
    c += budget.canonical();
    c += '\n';

    std::vector<const NodeSpec*> sorted;
    sorted.reserve(nodes.size());
    for (const auto& n : nodes) sorted.push_back(&n);
    std::sort(sorted.begin(), sorted.end(),
              [](const NodeSpec* a, const NodeSpec* b) { return a->id < b->id; });
    for (const NodeSpec* n : sorted) {
        c += "node|";
        append_len(c, n->id);
        c += node_kind_name(n->kind);
        c += "|ret=";
        c += std::to_string(n->retries);
        c += "|to=";
        c += std::to_string(n->timeout_ms);
        c += "|sb=";
        c += n->sandbox ? '1' : '0';
        c += '|';
        append_string_list(c, "deps", n->depends_on);
        c += n->capability.canonical();
        c += n->budget.canonical();
        append_string_list(c, "argv", n->argv);
        append_len(c, n->tool_name);
        append_len(c, n->tool_args_json);
        append_len(c, n->model);
        append_len(c, n->prompt_ref);
        append_len(c, n->subworkflow_id);
        append_len(c, n->approval_prompt);
        c += '\n';
    }
    return cyber::core::sha256_hex(c);
}

CapabilityManifest WorkflowDef::workflow_manifest() const {
    CapabilityManifest m;
    for (const auto& n : nodes) m = union_manifest(m, n.capability);
    return m;
}

std::string WorkflowDef::manifest_sha256() const {
    return cyber::core::sha256_hex(workflow_manifest().canonical());
}

bool WorkflowDef::validate(std::string* err) const {
    if (id.empty()) return jerr(err, "RED:empty-workflow-id");
    if (nodes.empty()) return jerr(err, "NODATA:empty-workflow");
    if (nodes.size() > max_nodes) return jerr(err, "NODATA:max-nodes");

    std::unordered_map<std::string, size_t> index;
    for (size_t i = 0; i < nodes.size(); ++i) {
        const NodeSpec& n = nodes[i];
        if (n.id.empty()) return jerr(err, "RED:empty-node-id");
        if (!index.emplace(n.id, i).second) {
            return jerr(err, "RED:duplicate-node:" + n.id);
        }
        switch (n.kind) {
            case NodeKind::Shell:
                if (n.argv.empty()) return jerr(err, "RED:empty-argv:" + n.id);
                break;
            case NodeKind::McpTool:
                if (n.tool_name.empty()) return jerr(err, "RED:empty-tool:" + n.id);
                break;
            case NodeKind::Model:
                if (n.model.empty() || n.prompt_ref.empty()) {
                    return jerr(err, "RED:empty-model-payload:" + n.id);
                }
                break;
            case NodeKind::SubWorkflow:
                if (n.subworkflow_id.empty()) {
                    return jerr(err, "RED:empty-subworkflow-id:" + n.id);
                }
                break;
            case NodeKind::HumanApproval:
                if (n.approval_prompt.empty()) {
                    return jerr(err, "RED:empty-approval-prompt:" + n.id);
                }
                break;
            case NodeKind::NoOp: break;
        }
        for (const auto& p : n.capability.fs_read) {
            if (p.empty()) return jerr(err, "RED:empty-capability-path:" + n.id);
        }
        for (const auto& p : n.capability.fs_write) {
            if (p.empty()) return jerr(err, "RED:empty-capability-path:" + n.id);
        }
    }

    for (const auto& n : nodes) {
        for (const auto& d : n.depends_on) {
            if (index.find(d) == index.end()) {
                return jerr(err, "RED:missing-dependency:" + n.id + "->" + d);
            }
            if (d == n.id) return jerr(err, "NODATA:cycle-detected:" + n.id);
        }
    }

    /* Cycle detection over the whole graph. */
    std::vector<uint8_t> color(nodes.size(), 0); /* 0 unvisited, 1 on stack, 2 done */
    const auto visit = [&](auto&& self, size_t i) -> bool {
        color[i] = 1;
        for (const auto& d : nodes[i].depends_on) {
            const size_t j = index.at(d);
            if (color[j] == 1) return true;
            if (color[j] == 0 && self(self, j)) return true;
        }
        color[i] = 2;
        return false;
    };
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (color[i] == 0 && visit(visit, i)) {
            return jerr(err, "NODATA:cycle-detected");
        }
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Public: JSON loader                                                      */
/* ------------------------------------------------------------------------- */

bool load_workflow_json(std::string_view json, WorkflowDef& out, std::string* err) {
    JVal    v;
    JParser p{json, 0, {}};
    if (!p.parse_document(v)) {
        return jerr(err, "RED:json:" + (p.err.empty() ? std::string("parse-error") : p.err));
    }
    if (v.t != JVal::T::Object) return jerr(err, "RED:workflow-not-object");
    if (!reject_unknown(v, {"id", "version", "max_workers", "max_nodes", "budget", "nodes"},
                        "workflow", err)) {
        return false;
    }
    WorkflowDef d;
    if (!jstring(v, "id", d.id, true, "workflow", err)) return false;
    if (!jstring(v, "version", d.version, false, "workflow", err)) return false;
    if (!juint32(v, "max_workers", d.max_workers, false, "workflow", err)) return false;
    if (!juint32(v, "max_nodes", d.max_nodes, false, "workflow", err)) return false;
    if (const JVal* b = jfield(v, "budget"); b != nullptr) {
        if (!parse_budget(*b, d.budget, "workflow.budget", err)) return false;
    }
    const JVal* ns = jfield(v, "nodes");
    if (ns == nullptr) return jerr(err, "RED:missing-field:workflow.nodes");
    if (ns->t != JVal::T::Array) return jerr(err, "RED:field-type:workflow.nodes");
    for (const auto& item : ns->arr) {
        NodeSpec n;
        if (!parse_node(item, n, err)) return false;
        d.nodes.push_back(std::move(n));
    }
    if (!d.validate(err)) return false;
    out = std::move(d);
    return true;
}

bool load_workflow_file(const std::string& path, WorkflowDef& out, std::string* err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return jerr(err, "RED:file-open:" + path);
    std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return load_workflow_json(data, out, err);
}

/* ------------------------------------------------------------------------- */
/* Public: builder                                                          */
/* ------------------------------------------------------------------------- */

WorkflowBuilder::WorkflowBuilder(std::string id, std::string version) {
    def_.id      = std::move(id);
    def_.version = std::move(version);
}

WorkflowBuilder& WorkflowBuilder::limits(uint32_t max_workers, uint32_t max_nodes) {
    def_.max_workers = max_workers;
    def_.max_nodes   = max_nodes;
    return *this;
}

WorkflowBuilder& WorkflowBuilder::budget(Budget b) {
    def_.budget = b;
    return *this;
}

WorkflowBuilder& WorkflowBuilder::add(NodeSpec node) {
    def_.nodes.push_back(std::move(node));
    return *this;
}

WorkflowBuilder& WorkflowBuilder::shell(std::string id, std::vector<std::string> argv,
                                        std::vector<std::string> deps, bool sandbox) {
    NodeSpec n;
    n.id         = std::move(id);
    n.kind       = NodeKind::Shell;
    n.argv       = std::move(argv);
    n.depends_on = std::move(deps);
    n.sandbox    = sandbox;
    return add(std::move(n));
}

WorkflowBuilder& WorkflowBuilder::noop(std::string id, std::vector<std::string> deps) {
    NodeSpec n;
    n.id         = std::move(id);
    n.kind       = NodeKind::NoOp;
    n.depends_on = std::move(deps);
    return add(std::move(n));
}

WorkflowBuilder& WorkflowBuilder::approval(std::string id, std::string prompt,
                                           std::vector<std::string> deps) {
    NodeSpec n;
    n.id              = std::move(id);
    n.kind            = NodeKind::HumanApproval;
    n.approval_prompt = std::move(prompt);
    n.depends_on      = std::move(deps);
    return add(std::move(n));
}

WorkflowBuilder& WorkflowBuilder::mcp_tool(std::string id, std::string tool,
                                           std::string args_json,
                                           std::vector<std::string> deps) {
    NodeSpec n;
    n.id             = std::move(id);
    n.kind           = NodeKind::McpTool;
    n.tool_name      = std::move(tool);
    n.tool_args_json = std::move(args_json);
    n.depends_on     = std::move(deps);
    return add(std::move(n));
}

WorkflowBuilder& WorkflowBuilder::model(std::string id, std::string model_name,
                                        std::string prompt_ref,
                                        std::vector<std::string> deps) {
    NodeSpec n;
    n.id         = std::move(id);
    n.kind       = NodeKind::Model;
    n.model      = std::move(model_name);
    n.prompt_ref = std::move(prompt_ref);
    n.depends_on = std::move(deps);
    return add(std::move(n));
}

WorkflowBuilder& WorkflowBuilder::sub_workflow(std::string id, std::string workflow_id,
                                               std::vector<std::string> deps) {
    NodeSpec n;
    n.id            = std::move(id);
    n.kind          = NodeKind::SubWorkflow;
    n.subworkflow_id = std::move(workflow_id);
    n.depends_on    = std::move(deps);
    return add(std::move(n));
}

WorkflowDef WorkflowBuilder::build(std::string* err) const {
    (void)def_.validate(err);
    return def_;
}

/* ------------------------------------------------------------------------- */
/* Public: approval                                                         */
/* ------------------------------------------------------------------------- */

std::string operator_key_from_env() {
    const char* k = std::getenv(kOperatorKeyEnv);
    return k != nullptr ? std::string(k) : std::string();
}

std::string approval_payload_sha(const NodeSpec& node) {
    return cyber::core::sha256_hex(node.approval_prompt);
}

namespace {

std::string node_tag(const std::string& id) {
    return cyber::core::sha256_hex(id).substr(0, 16);
}

std::string approval_hmac(std::string_view key, std::string_view def_sha,
                         std::string_view node_id, std::string_view payload_sha) {
    std::string msg;
    msg += def_sha;
    msg += '|';
    msg += node_id;
    msg += '|';
    msg += payload_sha;
    return cyber::core::hmac_sha256_hex(key, msg);
}

} // namespace

std::string make_approval_token(std::string_view operator_key,
                                std::string_view definition_sha, const NodeSpec& node) {
    const std::string psha = approval_payload_sha(node);
    return "v1:" + node_tag(node.id) + ":" + psha.substr(0, 16) + ":" +
           approval_hmac(operator_key, definition_sha, node.id, psha);
}

ApprovalCheck verify_approval_token(std::string_view token,
                                    std::string_view operator_key,
                                    std::string_view definition_sha,
                                    const NodeSpec& node) {
    if (operator_key.empty()) return {false, "key-missing"};
    if (token.empty()) return {false, "token-missing"};
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        const size_t at = token.find(':', start);
        if (at == std::string_view::npos) {
            parts.emplace_back(token.substr(start));
            break;
        }
        parts.emplace_back(token.substr(start, at - start));
        start = at + 1;
    }
    if (parts.size() != 4 || parts[0] != "v1") return {false, "malformed-token"};
    if (parts[1] != node_tag(node.id)) return {false, "wrong-node"};
    const std::string psha = approval_payload_sha(node);
    if (parts[2] != psha.substr(0, 16)) return {false, "wrong-payload"};
    const std::string expect = approval_hmac(operator_key, definition_sha, node.id, psha);
    if (parts[3] != expect) return {false, "bad-hmac"};
    return {true, "ok"};
}

std::string make_manifest_token(std::string_view operator_key,
                               std::string_view definition_sha,
                               std::string_view manifest_sha) {
    std::string msg;
    msg += definition_sha;
    msg += '|';
    msg += kWorkflowManifestNodeId;
    msg += '|';
    msg += manifest_sha;
    return cyber::core::hmac_sha256_hex(operator_key, msg);
}

/* ------------------------------------------------------------------------- */
/* Public: steering                                                         */
/* ------------------------------------------------------------------------- */

std::string steering_signing_message(const SteeringCommand& cmd) {
    std::string m = "steer|v1|";
    append_len(m, steering_kind_name(cmd.kind));
    append_len(m, cmd.target_id);
    m += std::to_string(cmd.priority);
    m += '|';
    append_len(m, cmd.payload);
    m += std::to_string(cmd.budget_delta);
    m += '|';
    append_len(m, cmd.signer);
    m += std::to_string(cmd.seq);
    return m;
}

std::string make_steering_signature(std::string_view operator_key,
                                    const SteeringCommand& cmd) {
    return cyber::core::hmac_sha256_hex(operator_key, steering_signing_message(cmd));
}

bool WorkflowRunner::steer(SteeringCommand cmd, std::string* err) {
    const auto fail = [&](const std::string& reason) {
        if (err != nullptr) *err = reason;
        return false;
    };
    if (cmd.kind == SteeringKind::Count) return fail("RED:steer-invalid-kind");
    if (cmd.signer.empty()) return fail("RED:steer-signer-missing");

    bool is_workflow = cmd.target_id.empty() || cmd.target_id == def_.id;
    bool is_node     = false;
    for (const auto& n : def_.nodes) {
        if (n.id == cmd.target_id) {
            is_node = true;
            break;
        }
    }
    if (!is_workflow && !is_node) {
        return fail("RED:unknown-target:" + cmd.target_id);
    }
    switch (cmd.kind) {
        case SteeringKind::Reprioritize:
        case SteeringKind::Reassign:
        case SteeringKind::AppendInstruction:
            if (!is_node) return fail("RED:steer-target-not-node:" + cmd.target_id);
            break;
        case SteeringKind::IncreaseBudget:
            if (!is_workflow) return fail("RED:steer-target-not-workflow:" + cmd.target_id);
            break;
        default:
            break;
    }

    if (cmd.signature.empty()) return fail("RED:steer-signature-missing");
    std::lock_guard<std::mutex> lk(mu_);
    const std::string key =
        operator_key_.empty() ? operator_key_from_env() : operator_key_;
    if (key.empty()) return fail("RED:steer-key-missing");
    if (cmd.signature != make_steering_signature(key, cmd)) {
        return fail("RED:steer-bad-signature");
    }
    steer_queue_.push_back(std::move(cmd));
    cv_.notify_all();
    if (err != nullptr) err->clear();
    return true;
}

std::vector<std::string> WorkflowRunner::active() const {
    std::lock_guard<std::mutex> lk(mu_);
    return std::vector<std::string>(active_ids_.begin(), active_ids_.end());
}

std::string WorkflowRunner::steering_ledger() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string out;
    for (const auto& line : ledger_) {
        out += line;
        out += '\n';
    }
    return out;
}

/* ------------------------------------------------------------------------- */
/* Public: ApprovalGate                                                     */
/* ------------------------------------------------------------------------- */

void ApprovalGate::approve(std::string node_id, std::string token) {
    std::lock_guard<std::mutex> lk(mu_);
    Decision& d  = decisions_[node_id];
    d.decided    = true;
    d.approved   = true;
    d.token      = std::move(token);
    cv_.notify_all();
}

void ApprovalGate::reject(std::string node_id, std::string reason) {
    std::lock_guard<std::mutex> lk(mu_);
    Decision& d = decisions_[node_id];
    d.decided   = true;
    d.approved  = false;
    d.token     = std::move(reason);
    cv_.notify_all();
}

bool ApprovalGate::wait(std::string_view node_id, uint64_t timeout_ms, CancelToken* cancel,
                        bool& approved, std::string& token) {
    std::unique_lock<std::mutex> lk(mu_);
    const std::string           key(node_id);
    const uint64_t              deadline = timeout_ms > 0 ? steady_ms() + timeout_ms : 0;
    for (;;) {
        const auto it = decisions_.find(key);
        if (it != decisions_.end() && it->second.decided) {
            approved = it->second.approved;
            token    = it->second.token;
            return true;
        }
        if (cancel != nullptr && cancel->cancelled()) return false;
        if (deadline != 0 && steady_ms() >= deadline) return false;
        cv_.wait_for(lk, std::chrono::milliseconds(10));
    }
}

/* ------------------------------------------------------------------------- */
/* WorkflowRunner                                                           */
/* ------------------------------------------------------------------------- */

WorkflowRunner::WorkflowRunner(WorkflowDef def) : def_(std::move(def)) {}

std::vector<NodeReceipt> WorkflowRunner::replay() const {
    std::vector<NodeReceipt> out = receipts_;
    std::sort(out.begin(), out.end(), [](const NodeReceipt& a, const NodeReceipt& b) {
        return a.node_id < b.node_id;
    });
    uint64_t tw = 0;
    uint64_t tt = 0;
    uint64_t tc = 0;
    for (auto& r : out) {
        r.started_ns  = 0;
        r.finished_ns = 0;
        r.wall_ms     = 0; /* wall time is not replayable */
        tw += r.wall_ms;
        tt += r.tokens_used;
        tc += r.cost_microunits;
        r.total_wall_ms         = tw;
        r.total_tokens          = tt;
        r.total_cost_microunits = tc;
    }
    return out;
}

bool WorkflowRunner::run(const RunOptions& opts, std::string* err) {
    receipts_.clear();
    last_error_.clear();
    const auto fail = [&](const std::string& reason) {
        last_error_ = reason;
        if (err != nullptr) *err = reason;
        return false;
    };

    std::string verr;
    if (!def_.validate(&verr)) return fail(verr);

    const std::string def_hash = def_.definition_hash();
    const std::string key = opts.operator_key.empty() ? operator_key_from_env()
                                                      : opts.operator_key;

    /* Reset the applied steering state for this run. Queued commands survive
     * (they are applied at the first boundary) and the ledger is append-only
     * across runs. */
    {
        std::lock_guard<std::mutex> g(mu_);
        operator_key_      = key;
        paused_            = false;
        cancel_requested_  = false;
        paused_targets_.clear();
        cancelled_targets_.clear();
        priorities_.clear();
        reassign_.clear();
        instructions_.clear();
        active_ids_.clear();
    }
    Budget effective_budget = def_.budget;

    /* Whole-workflow manifest approval. An empty union manifest needs none. */
    const CapabilityManifest wm = def_.workflow_manifest();
    if (!wm.empty()) {
        if (key.empty()) return fail("NODATA:approval-key-missing");
        const std::string expect = make_manifest_token(key, def_hash, def_.manifest_sha256());
        if (opts.manifest_approval_token != expect) {
            return fail("RED:workflow-manifest-not-approved");
        }
    }

    if (!opts.resume_from.empty() && opts.checkpoint_path.empty()) {
        return fail("RED:resume-from-requires-checkpoint");
    }

    /* Checkpoint setup. */
    std::map<std::string, NodeReceipt> resumed;
    std::ofstream                     ck;
    if (!opts.checkpoint_path.empty()) {
        const bool resuming = opts.resume || !opts.resume_from.empty();
        if (resuming) {
            if (!opts.resume_from.empty()) {
                std::ifstream probe(opts.checkpoint_path);
                if (!probe) return fail("NODATA:checkpoint-missing");
            }
            std::string cp_err;
            if (!load_checkpoint(opts.checkpoint_path, def_hash, resumed, &cp_err)) {
                return fail(cp_err);
            }
            ck.open(opts.checkpoint_path, std::ios::app);
        } else {
            ck.open(opts.checkpoint_path, std::ios::trunc);
            if (ck) ck << checkpoint_header(def_.id, def_hash) << '\n';
        }
        if (!ck) return fail("NODATA:checkpoint-unwritable");
        ck.flush();
    }

    /* Partial re-run set: resume_from and all descendants. */
    std::unordered_set<std::string> rerun;
    if (!opts.resume_from.empty()) {
        bool found = false;
        for (const auto& n : def_.nodes) {
            if (n.id == opts.resume_from) found = true;
        }
        if (!found) return fail("RED:unknown-node:" + opts.resume_from);
        std::vector<std::string> stack{opts.resume_from};
        while (!stack.empty()) {
            const std::string cur = stack.back();
            stack.pop_back();
            if (!rerun.insert(cur).second) continue;
            for (const auto& n : def_.nodes) {
                for (const auto& d : n.depends_on) {
                    if (d == cur) stack.push_back(n.id);
                }
            }
        }
    }

    struct Slot {
        NodeSpec node;
        enum class State : uint8_t { Pending, Running, Provisional, Done } state =
            State::Pending;
        bool                    leased      = false;
        bool                    speculative = false;
        std::vector<size_t>     spec_upstreams;
        NodeReceipt             receipt;
    };
    std::vector<Slot> slots;
    slots.reserve(def_.nodes.size());
    for (const auto& n : def_.nodes) {
        Slot s;
        s.node = n;
        slots.push_back(std::move(s));
    }

    std::unordered_map<std::string, size_t> index;
    for (size_t i = 0; i < slots.size(); ++i) index[slots[i].node.id] = i;

    std::vector<std::vector<size_t>> deps(slots.size());
    for (size_t i = 0; i < slots.size(); ++i) {
        for (const auto& d : slots[i].node.depends_on) deps[i].push_back(index.at(d));
    }

    std::vector<std::atomic<bool>> spec_cancel(slots.size());
    for (auto& a : spec_cancel) a.store(false);

    bool                    done       = false;
    bool                    deadlocked = false;
    bool                    cancelled  = false;
    uint32_t                running    = 0;
    uint32_t                spec_running = 0;
    const uint32_t          max_workers =
        std::max(1u, opts.max_workers != 0 ? opts.max_workers : def_.max_workers);
    const uint32_t max_spec = std::max(1u, opts.speculation.max_speculative);
    std::vector<NodeReceipt> completed;
    struct Totals {
        uint64_t wall = 0;
        uint64_t tokens = 0;
        uint64_t cost = 0;
    } totals;

    /* Seed from reused checkpoint receipts. */
    for (size_t i = 0; i < slots.size(); ++i) {
        const auto it = resumed.find(slots[i].node.id);
        if (it == resumed.end()) continue;
        const bool reusable = it->second.rc == 0 && rerun.count(slots[i].node.id) == 0;
        if (!reusable) continue;
        slots[i].state   = Slot::State::Done;
        slots[i].receipt = it->second;
        completed.push_back(it->second);
        totals.wall += it->second.wall_ms;
        totals.tokens += it->second.tokens_used;
        totals.cost += it->second.cost_microunits;
    }

    const auto persist = [&](const NodeReceipt& r) {
        if (ck.is_open()) {
            ck << checkpoint_receipt(r) << '\n';
            ck.flush();
        }
    };

    const auto finish_slot = [&](Slot& s, const NodeReceipt& r, bool persist_it) {
        s.receipt = r;
        seal_receipt(s.receipt);
        s.state = Slot::State::Done;
        s.leased = false;
        active_ids_.erase(s.node.id);
        completed.push_back(s.receipt);
        if (persist_it) persist(s.receipt);
    };

    const auto make_terminal = [&](Slot& s, const std::string& verdict, int rc) {
        NodeReceipt r;
        const uint64_t ts = steady_ns();
        r.node_id         = s.node.id;
        r.kind            = s.node.kind;
        r.started_ns      = ts;
        r.finished_ns     = ts;
        r.rc              = rc;
        r.verdict         = verdict;
        r.output_sha256   = cyber::core::sha256_hex("");
        r.attempts        = 0;
        r.total_wall_ms   = totals.wall;
        r.total_tokens    = totals.tokens;
        r.total_cost_microunits = totals.cost;
        return r;
    };

    const auto finalize_pending = [&](const std::string& verdict) {
        for (auto& s : slots) {
            if (s.state == Slot::State::Pending) {
                finish_slot(s, make_terminal(s, verdict, -1), true);
            }
        }
    };

    const auto resolve_provisional = [&]() {
        bool changed = true;
        while (changed) {
            changed = false;
            for (size_t i = 0; i < slots.size(); ++i) {
                Slot& s = slots[i];
                if (s.state != Slot::State::Provisional) continue;
                bool all_done = true;
                bool failed   = false;
                for (const size_t d : deps[i]) {
                    if (slots[d].state != Slot::State::Done) {
                        all_done = false;
                        break;
                    }
                    if (slots[d].receipt.rc != 0) failed = true;
                }
                if (failed) {
                    NodeReceipt r = s.receipt;
                    r.rc           = -1;
                    r.verdict      = "NODATA:upstream-failed";
                    finish_slot(s, r, true);
                    changed = true;
                } else if (all_done) {
                    s.state  = Slot::State::Done;
                    s.leased = false;
                    completed.push_back(s.receipt);
                    persist(s.receipt);
                    changed = true;
                }
            }
        }
    };

    const auto propagate_failed = [&]() {
        bool changed = true;
        while (changed) {
            changed = false;
            for (auto& s : slots) {
                if (s.state != Slot::State::Pending) continue;
                bool failed = false;
                for (const size_t d : deps[&s - slots.data()]) {
                    if (slots[d].state == Slot::State::Done && slots[d].receipt.rc != 0) {
                        failed = true;
                        break;
                    }
                }
                if (failed) {
                    finish_slot(s, make_terminal(s, "NODATA:upstream-failed", -1), true);
                    changed = true;
                }
            }
        }
    };

    const auto is_paused_id = [&](const std::string& id) {
        return paused_ || paused_targets_.count(id) != 0;
    };
    const auto priority_of = [&](const std::string& id) {
        const auto it = priorities_.find(id);
        return it == priorities_.end() ? 0 : it->second;
    };

    const auto pick = [&]() -> std::optional<size_t> {
        /* Highest priority first; ties keep definition order, so the choice
         * is deterministic for any fixed set of steering commands. */
        std::optional<size_t> best;
        int                   best_pri = 0;
        for (size_t i = 0; i < slots.size(); ++i) {
            Slot& s = slots[i];
            if (s.state != Slot::State::Pending || s.leased) continue;
            if (is_paused_id(s.node.id)) continue;
            bool ready = true;
            for (const size_t d : deps[i]) {
                if (slots[d].state != Slot::State::Done || slots[d].receipt.rc != 0) {
                    ready = false;
                    break;
                }
            }
            if (!ready) continue;
            const int p = priority_of(s.node.id);
            if (!best.has_value() || p > best_pri) {
                best     = i;
                best_pri = p;
            }
        }
        if (best.has_value()) {
            Slot& s = slots[*best];
            s.leased  = true;
            s.state   = Slot::State::Running;
            s.speculative = false;
            s.spec_upstreams.clear();
            active_ids_.insert(s.node.id);
            ++running;
            return best;
        }
        if (!opts.speculation.enabled || running >= max_workers || spec_running >= max_spec) {
            return std::nullopt;
        }
        for (size_t i = 0; i < slots.size(); ++i) {
            Slot& s = slots[i];
            if (s.state != Slot::State::Pending || s.leased) continue;
            if (is_paused_id(s.node.id)) continue;
            bool any_running = false;
            bool eligible    = true;
            for (const size_t d : deps[i]) {
                if (slots[d].state == Slot::State::Running) {
                    any_running = true;
                } else if (slots[d].state == Slot::State::Done) {
                    if (slots[d].receipt.rc != 0) {
                        eligible = false;
                        break;
                    }
                } else {
                    eligible = false;
                    break;
                }
            }
            if (!eligible || !any_running) continue;
            s.leased      = true;
            s.state       = Slot::State::Running;
            s.speculative = true;
            s.spec_upstreams.clear();
            for (const size_t d : deps[i]) {
                if (slots[d].state == Slot::State::Running) s.spec_upstreams.push_back(d);
            }
            active_ids_.insert(s.node.id);
            ++running;
            ++spec_running;
            return i;
        }
        return std::nullopt;
    };

    /* Executes one node with retries; runs without the lock. */
    const auto execute = [&](const NodeSpec& node, const TimeLimit& lim,
                             std::atomic<bool>& sc,
                             const CancelToken* cancel) -> std::pair<NodeOutcome, uint32_t> {
        NodeOutcome out;
        uint32_t    attempts = 0;
        for (;;) {
            ++attempts;
            if (node.kind == NodeKind::HumanApproval) {
                std::string token;
                const auto  it = opts.approval_tokens.find(node.id);
                if (it != opts.approval_tokens.end()) {
                    token = it->second;
                } else if (opts.approvals != nullptr) {
                    bool        approved = false;
                    std::string t;
                    if (!opts.approvals->wait(node.id, node.timeout_ms, opts.cancel, approved, t)) {
                        out.rc = -1;
                        out.verdict = (opts.cancel != nullptr && opts.cancel->cancelled())
                                          ? "NODATA:cancelled"
                                          : "NODATA:approval-timeout";
                    } else if (!approved) {
                        out.rc      = -1;
                        out.verdict = "RED:approval-rejected:operator";
                    } else {
                        token = t;
                    }
                } else {
                    out.rc      = -1;
                    out.verdict = "NODATA:approval-required";
                }
                if (out.verdict.empty()) {
                    const ApprovalCheck chk =
                        verify_approval_token(token, key, def_hash, node);
                    if (!chk.ok) {
                        out.rc      = -1;
                        out.verdict = "RED:approval-rejected:" + chk.reason;
                    } else {
                        out.rc     = 0;
                        out.output = token;
                    }
                }
            } else if (opts.override_executor) {
                out = opts.override_executor(node);
            } else {
                switch (node.kind) {
                    case NodeKind::Shell: {
                        LandlockPolicy pol;
                        bool           use_policy = false;
                        if (opts.sandbox_policy_set) {
                            pol        = opts.sandbox_policy;
                            use_policy = true;
                        } else {
                            pol.read_only_paths            = system_read_paths();
                            pol.block_network              = true;
                            pol.enforce_abi6_scope         = true;
                            pol.allow_ro_fallback_on_enosys = true;
                            use_policy = node.sandbox || !node.capability.empty();
                        }
                        if (!node.capability.fs_read.empty() ||
                            !node.capability.fs_write.empty() || !node.capability.empty()) {
                            pol.read_only_paths.insert(pol.read_only_paths.end(),
                                                       node.capability.fs_read.begin(),
                                                       node.capability.fs_read.end());
                            pol.read_write_paths.insert(pol.read_write_paths.end(),
                                                        node.capability.fs_write.begin(),
                                                        node.capability.fs_write.end());
                            pol.block_network = !node.capability.network;
                            use_policy        = true;
                        }
                        out = run_shell(node, use_policy ? &pol : nullptr, cancel, sc, lim);
                        break;
                    }
                    case NodeKind::NoOp:
                        out.rc = 0;
                        break;
                    case NodeKind::McpTool:
                        if (opts.mcp_tool_executor) {
                            out = opts.mcp_tool_executor(node);
                        } else {
                            out.rc      = -1;
                            out.verdict = "NODATA:mcp-executor-unavailable";
                        }
                        break;
                    case NodeKind::Model:
                        if (opts.model_executor) {
                            out = opts.model_executor(node);
                        } else {
                            out.rc      = -1;
                            out.verdict = "NODATA:model-executor-unavailable";
                        }
                        break;
                    case NodeKind::SubWorkflow:
                        if (opts.sub_workflow_executor) {
                            out = opts.sub_workflow_executor(node);
                        } else {
                            out.rc      = -1;
                            out.verdict = "NODATA:subworkflow-executor-unavailable";
                        }
                        break;
                    case NodeKind::HumanApproval: break; /* handled above */
                }
            }

            const bool retryable =
                out.rc != 0 && (out.verdict.empty() || out.verdict.rfind("RED:", 0) == 0);
            if (!retryable || attempts > node.retries) break;
            if ((cancel != nullptr && cancel->cancelled()) || sc.load()) break;
            const uint64_t backoff =
                static_cast<uint64_t>(opts.retry_backoff_ms) * attempts;
            sleep_cancellable(backoff, cancel, sc);
        }
        return {out, attempts};
    };

    /* Applies queued steering commands at a safe boundary (between steps).
     * Called with mu_ held. Every applied command is appended to the ledger
     * exactly once, in application order. */
    const auto apply_steering = [&]() {
        while (!steer_queue_.empty()) {
            SteeringCommand c = std::move(steer_queue_.front());
            steer_queue_.pop_front();

            std::string line = "seq=" + std::to_string(next_ledger_seq_++);
            line += " kind=";
            line += steering_kind_name(c.kind);
            line += " target=" + ledger_field(c.target_id);
            line += " signer=" + ledger_field(c.signer);
            line += " cmd_seq=" + std::to_string(c.seq);
            line += " priority=" + std::to_string(c.priority);
            line += " budget_delta=" + std::to_string(c.budget_delta);
            line += " payload=" + ledger_field(c.payload);
            ledger_.push_back(std::move(line));

            switch (c.kind) {
                case SteeringKind::Pause:
                    if (c.target_id.empty() || c.target_id == def_.id) {
                        paused_ = true;
                    } else {
                        paused_targets_.insert(c.target_id);
                    }
                    break;
                case SteeringKind::Resume:
                    if (c.target_id.empty() || c.target_id == def_.id) {
                        paused_ = false;
                    } else {
                        paused_targets_.erase(c.target_id);
                    }
                    break;
                case SteeringKind::Cancel:
                    if (c.target_id.empty() || c.target_id == def_.id) {
                        cancel_requested_ = true;
                    } else {
                        cancelled_targets_.insert(c.target_id);
                        for (auto& s : slots) {
                            if (s.state == Slot::State::Pending &&
                                s.node.id == c.target_id) {
                                finish_slot(
                                    s, make_terminal(s, "NODATA:cancelled", -1), true);
                            }
                        }
                    }
                    break;
                case SteeringKind::Reprioritize:
                    priorities_[c.target_id] = c.priority;
                    break;
                case SteeringKind::Reassign:
                    reassign_[c.target_id] = c.payload;
                    break;
                case SteeringKind::AppendInstruction:
                    instructions_[c.target_id].push_back(c.payload);
                    break;
                case SteeringKind::IncreaseBudget: {
                    const std::string res = c.payload.empty() ? "tokens" : c.payload;
                    if (res == "tokens") {
                        if (effective_budget.model_tokens != 0) {
                            effective_budget.model_tokens += c.budget_delta;
                        }
                    } else if (res == "cost") {
                        if (effective_budget.cost_microunits != 0) {
                            effective_budget.cost_microunits += c.budget_delta;
                        }
                    } else if (res == "wall") {
                        if (effective_budget.wall_ms != 0) {
                            effective_budget.wall_ms += c.budget_delta;
                        }
                    }
                    break;
                }
                case SteeringKind::Count:
                    break;
            }
        }
    };

    const auto worker = [&]() {
        std::unique_lock<std::mutex> lk(mu_);
        for (;;) {
            if (done) return;
            apply_steering();
            resolve_provisional();
            propagate_failed();
            if (opts.cancel != nullptr && opts.cancel->cancelled()) {
                cancelled = true;
                finalize_pending("NODATA:cancelled");
            }
            if (cancel_requested_) {
                cancelled = true;
                finalize_pending("NODATA:cancelled");
            }

            const std::optional<size_t> picked = pick();
            if (picked.has_value()) {
                const size_t i = *picked;
                Slot&        s = slots[i];

                /* Steering overlays for this step: accumulated instructions
                 * and the assigned executor, if any. */
                if (const auto ins = instructions_.find(s.node.id);
                    ins != instructions_.end()) {
                    s.node.appended_instructions = ins->second;
                }
                if (const auto ra = reassign_.find(s.node.id); ra != reassign_.end()) {
                    s.node.assigned_executor = ra->second;
                }

                /* Budget pre-check. */
                std::string budget_reason;
                if (effective_budget.model_tokens != 0 &&
                    totals.tokens >= effective_budget.model_tokens) {
                    budget_reason = "model-tokens";
                } else if (effective_budget.cost_microunits != 0 &&
                           totals.cost >= effective_budget.cost_microunits) {
                    budget_reason = "cost";
                } else if (effective_budget.wall_ms != 0 && totals.wall >= effective_budget.wall_ms) {
                    budget_reason = "wall";
                }
                if (!budget_reason.empty()) {
                    --running;
                    if (s.speculative) --spec_running;
                    finish_slot(s, make_terminal(s, "NODATA:budget-exhausted:" + budget_reason,
                                                -1),
                                true);
                    cv_.notify_all();
                    continue;
                }

                /* Capability pre-flight. */
                if (const auto denied = capability_precheck(s.node); denied.has_value()) {
                    --running;
                    if (s.speculative) --spec_running;
                    finish_slot(s, make_terminal(s, "NODATA:" + *denied, -1), true);
                    cv_.notify_all();
                    continue;
                }

                TimeLimit lim;
                lim.ms  = s.node.timeout_ms;
                lim.src = lim.ms > 0 ? LimitSrc::Node : LimitSrc::None;
                if (s.node.capability.max_seconds != 0) {
                    const uint64_t cap_ms = s.node.capability.max_seconds * 1000ull;
                    if (lim.ms == 0 || cap_ms < lim.ms) {
                        lim.ms  = cap_ms;
                        lim.src = LimitSrc::Capability;
                    }
                }
                if (effective_budget.wall_ms != 0) {
                    const uint64_t rem = effective_budget.wall_ms > totals.wall
                                             ? effective_budget.wall_ms - totals.wall
                                             : 0;
                    if (lim.ms == 0 || rem < lim.ms) {
                        lim.ms  = rem;
                        lim.src = LimitSrc::Budget;
                    }
                }

                const NodeSpec     node = s.node;
                const bool         spec = s.speculative;
                std::atomic<bool>& sc   = spec_cancel[i];
                const uint64_t            started = steady_ns();

                lk.unlock();
                const auto result = execute(node, lim, sc, opts.cancel);
                lk.lock();

                const NodeOutcome& out      = result.first;
                const uint32_t     attempts = result.second;
                const uint64_t     finished = steady_ns();
                const uint64_t     elapsed_ms = (finished - started) / 1000000ull;

                totals.wall += elapsed_ms;
                totals.tokens += out.tokens_used;
                totals.cost += out.cost_microunits;

                NodeReceipt r;
                r.node_id         = node.id;
                r.kind            = node.kind;
                r.started_ns      = started;
                r.finished_ns     = finished;
                r.rc              = out.rc;
                r.verdict         = out.verdict.empty()
                                        ? (out.rc == 0 ? "OK" : "RED:" + std::to_string(out.rc))
                                        : out.verdict;
                r.attempts        = attempts;
                r.output_sha256   = cyber::core::sha256_hex(out.output);
                r.wall_ms         = elapsed_ms;
                r.tokens_used     = out.tokens_used;
                r.cost_microunits = out.cost_microunits;
                r.total_wall_ms   = totals.wall;
                r.total_tokens    = totals.tokens;
                r.total_cost_microunits = totals.cost;
                r.provider        = out.provider;
                r.model           = out.model.empty() ? node.model : out.model;
                r.speculative     = spec;

                const auto override_if_ok = [&r](const std::string& verdict) {
                    if (r.verdict == "OK") {
                        r.verdict = verdict;
                        r.rc      = -1;
                    }
                };

                if (node.capability.max_seconds != 0 &&
                    elapsed_ms > node.capability.max_seconds * 1000ull) {
                    override_if_ok("NODATA:capability-denied:" + node.id + ":max-seconds");
                }
                if (node.budget.wall_ms != 0 && elapsed_ms > node.budget.wall_ms) {
                    override_if_ok("NODATA:budget-exhausted:wall");
                }
                if (node.budget.model_tokens != 0 &&
                    out.tokens_used > node.budget.model_tokens) {
                    override_if_ok("NODATA:budget-exhausted:model-tokens");
                }
                if (node.budget.cost_microunits != 0 &&
                    out.cost_microunits > node.budget.cost_microunits) {
                    override_if_ok("NODATA:budget-exhausted:cost");
                }
                if (effective_budget.wall_ms != 0 && totals.wall > effective_budget.wall_ms) {
                    override_if_ok("NODATA:budget-exhausted:wall");
                }
                if (effective_budget.model_tokens != 0 && totals.tokens > effective_budget.model_tokens) {
                    override_if_ok("NODATA:budget-exhausted:model-tokens");
                }
                if (effective_budget.cost_microunits != 0 &&
                    totals.cost > effective_budget.cost_microunits) {
                    override_if_ok("NODATA:budget-exhausted:cost");
                }
                if (node.kind == NodeKind::Model && r.provider.empty()) {
                    override_if_ok("NODATA:model-provider-unknown");
                }

                s.receipt = r;
                seal_receipt(s.receipt);
                if (spec) {
                    s.state = Slot::State::Provisional;
                    active_ids_.erase(s.node.id);
                    --spec_running;
                } else {
                    s.state  = Slot::State::Done;
                    s.leased = false;
                    active_ids_.erase(s.node.id);
                    completed.push_back(s.receipt);
                    persist(s.receipt);
                }
                --running;

                if (s.receipt.rc != 0) {
                    for (size_t j = 0; j < slots.size(); ++j) {
                        if (slots[j].state != Slot::State::Running || !slots[j].speculative) {
                            continue;
                        }
                        for (const size_t u : slots[j].spec_upstreams) {
                            if (u == i) {
                                spec_cancel[j].store(true);
                                break;
                            }
                        }
                    }
                }
                cv_.notify_all();
                continue;
            }

            if (running == 0) {
                resolve_provisional();
                bool pending    = false;
                bool pause_wait = paused_;
                for (size_t i = 0; i < slots.size(); ++i) {
                    const Slot& s = slots[i];
                    if (s.state != Slot::State::Pending) continue;
                    pending = true;
                    if (is_paused_id(s.node.id)) {
                        /* Only wait on pause if this node would otherwise be
                         * runnable; an unready node is a real deadlock. */
                        bool ready = true;
                        for (const size_t d : deps[i]) {
                            if (slots[d].state != Slot::State::Done ||
                                slots[d].receipt.rc != 0) {
                                ready = false;
                                break;
                            }
                        }
                        if (ready) pause_wait = true;
                    }
                }
                if (pending) {
                    if (cancelled) {
                        finalize_pending("NODATA:cancelled");
                    } else if (pause_wait) {
                        cv_.wait(lk);
                        continue;
                    } else {
                        deadlocked = true;
                        finalize_pending("NODATA:deadlock");
                    }
                }
                done = true;
                cv_.notify_all();
                return;
            }
            cv_.wait(lk);
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(max_workers);
    for (uint32_t w = 0; w < max_workers; ++w) workers.emplace_back(worker);
    for (auto& t : workers) t.join();

    std::sort(completed.begin(), completed.end(),
              [](const NodeReceipt& a, const NodeReceipt& b) {
                  return a.node_id < b.node_id;
              });
    receipts_ = std::move(completed);

    if (deadlocked) return fail("NODATA:deadlock");
    if (cancelled) return fail("NODATA:cancelled");
    if (err != nullptr) err->clear();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Public: replay verification                                              */
/* ------------------------------------------------------------------------- */

ReplayVerification verify_receipts(const WorkflowDef& def,
                                   const std::vector<NodeReceipt>& receipts) {
    ReplayVerification v;
    const auto bad = [&](size_t i, const std::string& reason) {
        v.ok              = false;
        v.first_bad_index = i;
        v.reason          = reason;
        return v;
    };

    if (receipts.size() != def.nodes.size()) {
        return bad(std::min(receipts.size(), def.nodes.size()), "receipt-count");
    }

    std::unordered_map<std::string, const NodeSpec*> defs;
    for (const auto& n : def.nodes) defs[n.id] = &n;

    std::unordered_map<std::string, size_t> pos;
    for (size_t i = 0; i < receipts.size(); ++i) {
        const NodeReceipt& r = receipts[i];
        const auto         it = defs.find(r.node_id);
        if (it == defs.end()) return bad(i, "unknown-node");
        if (!pos.emplace(r.node_id, i).second) return bad(i, "duplicate-node");
        if (!is_hex64(r.output_sha256)) return bad(i, "output-sha256-format");
        if (r.receipt_sha256 != cyber::core::sha256_hex(canonical_receipt(r))) {
            return bad(i, "receipt-hash-mismatch");
        }
        if ((r.rc == 0) != (r.verdict == "OK")) return bad(i, "rc-verdict-inconsistent");
        if (r.attempts == 0 && r.verdict.rfind("NODATA:", 0) != 0) {
            return bad(i, "attempts-zero");
        }
        for (const auto& d : it->second->depends_on) {
            const auto dp = pos.find(d);
            if (dp == pos.end() || dp->second > i) return bad(i, "topological-order");
        }
    }
    if (pos.size() != defs.size()) return bad(receipts.size(), "missing-node");
    v.ok     = true;
    v.reason = "verified";
    return v;
}

} // namespace cyber::wf
