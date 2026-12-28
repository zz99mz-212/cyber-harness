#include "cyber/agent_history.hpp"

#include "cyber/core.hpp"
#include "cyber/project_context.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <utility>

namespace fs = std::filesystem;

namespace cyber::history {

namespace {

using SqliteApi = cyber::sqlite::Api;

constexpr int64_t kMsToNs = 1000000;

/* ------------------------------------------------------------------ sqlite */

struct DbHandle {
    sqlite3* h = nullptr;
    DbHandle() = default;
    explicit DbHandle(sqlite3* p) : h(p) {}
    ~DbHandle() {
        if (h != nullptr) SqliteApi::get().close_v2(h);
    }
    DbHandle(const DbHandle&)            = delete;
    DbHandle& operator=(const DbHandle&) = delete;
    DbHandle(DbHandle&& o) noexcept : h(o.h) { o.h = nullptr; }
    DbHandle& operator=(DbHandle&& o) noexcept {
        if (this != &o) {
            if (h != nullptr) SqliteApi::get().close_v2(h);
            h   = o.h;
            o.h = nullptr;
        }
        return *this;
    }
    sqlite3* get() const noexcept { return h; }
    explicit operator bool() const noexcept { return h != nullptr; }
};

struct StmtHandle {
    sqlite3_stmt* s = nullptr;
    StmtHandle() = default;
    explicit StmtHandle(sqlite3_stmt* p) : s(p) {}
    ~StmtHandle() {
        if (s != nullptr) SqliteApi::get().finalize(s);
    }
    StmtHandle(const StmtHandle&)            = delete;
    StmtHandle& operator=(const StmtHandle&) = delete;
    StmtHandle(StmtHandle&& o) noexcept : s(o.s) { o.s = nullptr; }
    StmtHandle& operator=(StmtHandle&& o) noexcept {
        if (this != &o) {
            if (s != nullptr) SqliteApi::get().finalize(s);
            s   = o.s;
            o.s = nullptr;
        }
        return *this;
    }
    sqlite3_stmt* get() const noexcept { return s; }
};

std::string sqlite_msg(sqlite3* db) {
    const char* m = SqliteApi::get().errmsg(db);
    return m == nullptr ? std::string("sqlite error") : std::string(m);
}

DbHandle open_readonly(const fs::path& p) {
    sqlite3* h   = nullptr;
    const int rc = SqliteApi::get().open_v2(p.string().c_str(), &h, SQLITE_OPEN_READONLY,
                                           nullptr);
    if (rc != SQLITE_OK) {
        if (h != nullptr) SqliteApi::get().close_v2(h);
        return DbHandle();
    }
    SqliteApi::get().busy_timeout(h, 2000);
    return DbHandle(h);
}

DbHandle open_readwrite(const fs::path& p) {
    sqlite3* h   = nullptr;
    const int rc = SqliteApi::get().open_v2(
        p.string().c_str(), &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        if (h != nullptr) SqliteApi::get().close_v2(h);
        throw std::runtime_error("agent_history: cannot open store " + p.string());
    }
    SqliteApi::get().busy_timeout(h, 5000);
    return DbHandle(h);
}

void exec_sql(sqlite3* db, const char* sql) {
    char* err = nullptr;
    if (SqliteApi::get().exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err != nullptr ? std::string(err) : sqlite_msg(db);
        if (err != nullptr) SqliteApi::get().free(err);
        throw std::runtime_error("agent_history: " + msg);
    }
}

StmtHandle prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* st = nullptr;
    if (SqliteApi::get().prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) {
        throw std::runtime_error("agent_history: prepare failed: " + sqlite_msg(db));
    }
    return StmtHandle(st);
}

bool step_row(sqlite3_stmt* st) {
    const int rc = SqliteApi::get().step(st);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    throw std::runtime_error("agent_history: step failed");
}

std::string col_text(sqlite3_stmt* st, int col) {
    const unsigned char* t = SqliteApi::get().column_text(st, col);
    if (t == nullptr) return {};
    const int n = SqliteApi::get().column_bytes(st, col);
    return std::string(reinterpret_cast<const char*>(t), static_cast<size_t>(n));
}

int64_t col_i64(sqlite3_stmt* st, int col) {
    return SqliteApi::get().column_int64(st, col);
}

bool col_is_null(sqlite3_stmt* st, int col) {
    return SqliteApi::get().column_type(st, col) == SQLITE_NULL;
}

void bind_text(sqlite3_stmt* st, int i, std::string_view v) {
    SqliteApi::get().bind_text(st, i, v.data(), static_cast<int>(v.size()),
                               CYBER_SQLITE_TRANSIENT);
}

void bind_i64(sqlite3_stmt* st, int i, int64_t v) {
    SqliteApi::get().bind_int64(st, i, v);
}

bool table_exists(sqlite3* db, std::string_view name) {
    StmtHandle st = prepare(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1");
    bind_text(st.get(), 1, name);
    return step_row(st.get());
}

std::set<std::string> table_columns(sqlite3* db, std::string_view table) {
    std::set<std::string> cols;
    const std::string sql = "PRAGMA table_info(\"" + std::string(table) + "\")";
    StmtHandle st = prepare(db, sql.c_str());
    while (step_row(st.get())) cols.insert(col_text(st.get(), 1));
    return cols;
}

// Forward migration for an existing ledger: add a column only when absent.
void ensure_column(sqlite3* db, std::string_view table, std::string_view column,
                   std::string_view decl) {
    const auto cols = table_columns(db, table);
    if (cols.count(std::string(column)) != 0) return;
    const std::string sql = "ALTER TABLE \"" + std::string(table) + "\" ADD COLUMN \"" +
                            std::string(column) + "\" " + std::string(decl);
    exec_sql(db, sql.c_str());
}

/* --------------------------------------------------------------- json bits */

int hex_digit(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void append_utf8(std::string& out, uint32_t cp) {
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

std::optional<std::string> json_string_field(std::string_view json, std::string_view key) {
    const std::string pat = "\"" + std::string(key) + "\"";
    size_t pos            = 0;
    while ((pos = json.find(pat, pos)) != std::string_view::npos) {
        size_t i = pos + pat.size();
        while (i < json.size() && std::isspace(static_cast<unsigned char>(json[i]))) ++i;
        if (i >= json.size() || json[i] != ':') {
            pos = i;
            continue;
        }
        ++i;
        while (i < json.size() && std::isspace(static_cast<unsigned char>(json[i]))) ++i;
        if (i >= json.size() || json[i] != '"') {
            pos = i;
            continue;
        }
        ++i;
        std::string out;
        while (i < json.size()) {
            const char c = json[i++];
            if (c == '"') return out;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (i >= json.size()) break;
            const char e = json[i++];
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
                    int n = 0;
                    while (n < 4 && i < json.size()) {
                        const int h = hex_digit(json[i]);
                        if (h < 0) break;
                        cp = (cp << 4) | static_cast<uint32_t>(h);
                        ++i;
                        ++n;
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: out.push_back(e); break;
            }
        }
        return out;
    }
    return std::nullopt;
}

std::string first_text_field(std::string_view json,
                             const std::vector<std::string_view>& keys) {
    for (const auto k : keys) {
        const auto v = json_string_field(json, k);
        if (v && !v->empty()) return *v;
    }
    return {};
}

/* --------------------------------------------------------------- redaction */

bool is_token_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.' ||
           c == '=' || c == '+' || c == '/';
}

std::string to_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

/* Redacts `<prefix><tail>` when the tail is at least `min_tail` token chars.
 * One pass, no regex, never returns the tail. */
std::string redact_prefixed(std::string_view in, std::string_view prefix, size_t min_tail) {
    std::string out;
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        if (in.compare(i, prefix.size(), prefix) == 0) {
            size_t j = i + prefix.size();
            while (j < in.size() && (std::isalnum(static_cast<unsigned char>(in[j])) ||
                                     in[j] == '_' || in[j] == '-')) {
                ++j;
            }
            if (j - (i + prefix.size()) >= min_tail) {
                out += "<REDACTED>";
                i = j;
                continue;
            }
        }
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

std::string redact_sk(std::string_view in) { return redact_prefixed(in, "sk-", 8); }

std::string redact_subq(std::string_view in) { return redact_prefixed(in, "subq_", 8); }

/* Removes a whole PEM block (BEGIN ... END) including its body. A block with a
 * missing END marker redacts to end-of-input rather than leaking the body. */
std::string redact_pem(std::string_view in) {
    static constexpr std::string_view kBegin  = "-----BEGIN ";
    static constexpr std::string_view kDashes = "-----";
    std::string out;
    size_t i = 0;
    while (i < in.size()) {
        const size_t b = in.find(kBegin, i);
        if (b == std::string_view::npos) {
            out.append(in.substr(i));
            break;
        }
        const size_t label_end = in.find(kDashes, b + kBegin.size());
        if (label_end == std::string_view::npos) {
            out.append(in.substr(i));
            break;
        }
        const std::string label(in.substr(b + kBegin.size(),
                                          label_end - (b + kBegin.size())));
        const std::string end_marker = "-----END " + label + "-----";
        out.append(in.substr(i, b - i));
        out += "<REDACTED>";
        const size_t e = in.find(end_marker, label_end + kDashes.size());
        i = (e == std::string_view::npos) ? in.size() : e + end_marker.size();
    }
    return out;
}

std::string redact_assignments(std::string_view in) {
    static const char* const kKeys[] = {"api_key", "apikey", "api-key", "secret",
                                       "password", "passwd", "access_token",
                                       "refresh_token", "token"};
    std::string out(in);
    const std::string lower = to_lower(in);
    size_t search           = 0;
    for (;;) {
        size_t hit = std::string::npos;
        std::string used;
        for (const char* key : kKeys) {
            const size_t p = lower.find(key, search);
            if (p != std::string::npos && (hit == std::string::npos || p < hit)) {
                hit  = p;
                used = key;
            }
        }
        if (hit == std::string::npos) break;
        size_t i = hit + used.size();
        /* optional quote/space then '=' or ':' */
        while (i < out.size() && (out[i] == '"' || out[i] == '\'' ||
                                 std::isspace(static_cast<unsigned char>(out[i])))) {
            ++i;
        }
        if (i >= out.size() || (out[i] != '=' && out[i] != ':')) {
            search = hit + used.size();
            continue;
        }
        ++i;
        while (i < out.size() && (out[i] == '"' || out[i] == '\'' ||
                                 std::isspace(static_cast<unsigned char>(out[i])))) {
            ++i;
        }
        const size_t value_begin = i;
        while (i < out.size() && is_token_char(out[i])) ++i;
        if (i > value_begin) {
            out.replace(value_begin, i - value_begin, "<REDACTED>");
        }
        search = value_begin + 10;
    }
    return out;
}

std::string redact_bearer(std::string_view in) {
    std::string out(in);
    const std::string lower = to_lower(in);
    size_t search           = 0;
    for (;;) {
        const size_t p = lower.find("bearer", search);
        if (p == std::string::npos) break;
        size_t i = p + 6;
        while (i < out.size() && std::isspace(static_cast<unsigned char>(out[i]))) ++i;
        const size_t begin = i;
        while (i < out.size() && is_token_char(out[i])) ++i;
        if (i > begin) {
            out.replace(begin, i - begin, "<REDACTED>");
            search = begin + 10;
        } else {
            search = p + 6;
        }
    }
    return out;
}

bool has_key_context(std::string_view before) {
    const std::string low = to_lower(before);
    for (const char* w : {"key", "token", "secret", "auth", "password", "sig", "credential"}) {
        if (low.find(w) != std::string::npos) return true;
    }
    return false;
}

std::string redact_hex(std::string_view in) {
    std::string out;
    size_t i = 0;
    while (i < in.size()) {
        if (std::isxdigit(static_cast<unsigned char>(in[i]))) {
            size_t j = i;
            while (j < in.size() && std::isxdigit(static_cast<unsigned char>(in[j]))) ++j;
            const size_t len     = j - i;
            const size_t back    = i > 40 ? i - 40 : 0;
            const std::string_view before = in.substr(back, i - back);
            if (len >= 40 && has_key_context(before)) {
                out += "<REDACTED>";
            } else {
                out.append(in.substr(i, len));
            }
            i = j;
            continue;
        }
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

/* ----------------------------------------------------------------- records */

std::string project_id_for(std::string_view path) {
    if (path.empty()) return "NODATA:no-project";
    return "proj_" + cyber::core::sha256_hex(path).substr(0, 16);
}

std::string strip_trailing_sep(std::string s) {
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}

bool in_scope(std::string_view path, const std::vector<std::string>& roots) {
    if (roots.empty()) return true;
    for (const auto& r : roots) {
        if (cyber::project::detail::path_under_root(path, r)) return true;
    }
    return false;
}

std::string like_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        if (c == '%' || c == '_' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

InteractionRecord make_text_record(std::string_view user_id, std::string_view project_id,
                                   std::string_view source_project,
                                   std::string_view project_path, std::string_view session_id,
                                   std::string_view parent_id, int64_t seq, int64_t ts_ns,
                                   std::string_view kind, std::string_view raw) {
    InteractionRecord r;
    r.user_id           = std::string(user_id);
    r.project_id        = std::string(project_id);
    r.source_project    = std::string(source_project);
    r.project_path      = std::string(project_path);
    r.session_id        = std::string(session_id);
    r.parent_session_id = std::string(parent_id);
    r.seq               = seq;
    r.ts_ns             = ts_ns;
    r.kind              = std::string(kind);
    r.text              = redact_secrets(raw);
    r.chars             = static_cast<uint64_t>(r.text.size());
    r.text_sha256       = cyber::core::sha256_hex(r.text);
    r.has_text          = !r.text.empty();
    return r;
}

InteractionRecord make_tool_record(std::string_view user_id, std::string_view project_id,
                                   std::string_view source_project,
                                   std::string_view project_path, std::string_view session_id,
                                   std::string_view parent_id, int64_t seq, int64_t ts_ns,
                                   std::string_view tool_name) {
    InteractionRecord r;
    r.user_id           = std::string(user_id);
    r.project_id        = std::string(project_id);
    r.source_project    = std::string(source_project);
    r.project_path      = std::string(project_path);
    r.session_id        = std::string(session_id);
    r.parent_session_id = std::string(parent_id);
    r.seq               = seq;
    r.ts_ns             = ts_ns;
    r.kind              = "tool_call";
    r.chars             = 0;
    r.text_sha256       = cyber::core::sha256_hex("tool:" + std::string(tool_name));
    r.has_text          = false;
    return r;
}

std::string digest_records(const std::vector<InteractionRecord>& records) {
    std::vector<std::string> keys;
    keys.reserve(records.size());
    for (const auto& r : records) {
        keys.push_back(r.user_id + "|" + r.session_id + "|" + std::to_string(r.seq) + "|" +
                       r.text_sha256);
    }
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    std::string blob;
    for (const auto& k : keys) {
        blob += k;
        blob.push_back('\n');
    }
    return cyber::core::sha256_hex(blob);
}

std::string json_array(const std::vector<std::string>& values) {
    std::string out = "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out.push_back(',');
        out.push_back('"');
        for (char c : values[i]) {
            if (c == '"' || c == '\\') {
                out.push_back('\\');
                out.push_back(c);
            } else if (c == '\n') {
                out += "\\n";
            } else {
                out.push_back(c);
            }
        }
        out.push_back('"');
    }
    out.push_back(']');
    return out;
}

bool read_file(const fs::path& p, std::string& out, uint64_t max_bytes) {
    std::error_code ec;
    const auto size = fs::file_size(p, ec);
    if (ec || size > max_bytes) return false;
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

template <typename Fn>
void for_each_line(const fs::path& p, Fn&& fn) {
    std::ifstream in(p);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) fn(line);
    }
}

bool starts_with(std::string_view s, std::string_view prefix) noexcept {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

/* Automated headless dispatch / cron monitor classifier. Only the record
 * kind is tagged; a prompt is never dropped or rewritten because of it. */
enum class PromptClass : uint8_t { Message, AutoDispatch, CronMonitor };

PromptClass classify_prompt(std::string_view text) noexcept {
    static constexpr std::string_view kDispatchPrefixes[] = {
        "Execute the attached task brief", "Read the attached architectural brief",
        "You are a cloud engineering lane", "Execute bounded slice",
        "You are executing Lane", "You are lane ", "You are a subagent spawned by"};
    for (const auto prefix : kDispatchPrefixes) {
        if (starts_with(text, prefix)) return PromptClass::AutoDispatch;
    }
    if (text.find("CHECK 1/") != std::string_view::npos ||
        text.find("scheduled monitor") != std::string_view::npos ||
        starts_with(text, "[CRON")) {
        return PromptClass::CronMonitor;
    }
    return PromptClass::Message;
}

} // namespace

/* ============================================================================
 * Public helpers
 * ============================================================================ */

const char* store_kind_name(StoreKind kind) noexcept {
    switch (kind) {
        case StoreKind::Opencode: return "opencode";
        case StoreKind::Codex: return "codex";
        case StoreKind::Antigravity: return "antigravity";
    }
    return "unknown";
}

std::optional<StoreKind> parse_store_kind(std::string_view name) noexcept {
    if (name == "opencode") return StoreKind::Opencode;
    if (name == "codex") return StoreKind::Codex;
    if (name == "antigravity") return StoreKind::Antigravity;
    return std::nullopt;
}

bool record_allows_text(const InteractionRecord& record) noexcept {
    return record.kind == "user_prompt" || record.kind == "assistant_final" ||
           record.kind == "message" || record.kind == "final_answer";
}

std::string redact_secrets(std::string_view text) {
    std::string out = redact_pem(text);
    out             = redact_sk(out);
    out             = redact_subq(out);
    out             = redact_assignments(out);
    out             = redact_bearer(out);
    out             = redact_hex(out);
    return out;
}

/* ------------------------------------------------- normalization & roles */

const char* record_role_name(RecordRole role) noexcept {
    switch (role) {
        case RecordRole::User: return "user";
        case RecordRole::Assistant: return "assistant";
        case RecordRole::Reasoning: return "reasoning";
        case RecordRole::System: return "system";
        case RecordRole::Goal: return "goal";
    }
    return "unknown";
}

const char* record_kind_name(RecordKind kind) noexcept {
    switch (kind) {
        case RecordKind::Message: return "message";
        case RecordKind::FinalAnswer: return "final_answer";
        case RecordKind::Commentary: return "commentary";
        case RecordKind::AutoDispatch: return "auto_dispatch";
        case RecordKind::CronMonitor: return "cron_monitor";
        case RecordKind::SubagentDispatch: return "subagent_dispatch";
        case RecordKind::GoalCharter: return "goal_charter";
        case RecordKind::Summary: return "summary";
    }
    return "unknown";
}

std::optional<RecordRole> parse_record_role(std::string_view name) noexcept {
    for (uint8_t i = 0; i <= static_cast<uint8_t>(RecordRole::Goal); ++i) {
        const auto r = static_cast<RecordRole>(i);
        if (name == record_role_name(r)) return r;
    }
    return std::nullopt;
}

std::optional<RecordKind> parse_record_kind(std::string_view name) noexcept {
    for (uint8_t i = 0; i <= static_cast<uint8_t>(RecordKind::Summary); ++i) {
        const auto k = static_cast<RecordKind>(i);
        if (name == record_kind_name(k)) return k;
    }
    return std::nullopt;
}

int64_t normalize_ts_ms(int64_t raw) noexcept {
    if (raw <= 0) return 0;
    if (raw >= 100000000000000000LL) return raw / 1000000LL; /* ns -> ms */
    if (raw >= 100000000000000LL) return raw / 1000LL;       /* us -> ms */
    if (raw >= 1000000000000LL) return raw;                  /* already ms */
    return raw * 1000LL;                                     /* s -> ms */
}

RecordClass classify_record(std::string_view source_type, std::string_view part_type,
                            std::string_view text) {
    RecordClass c;
    if (part_type == "reasoning" || source_type == "reasoning") {
        c.role = RecordRole::Reasoning;
        c.kind = RecordKind::Commentary;
        return c;
    }
    if (source_type == "assistant") {
        c.role = RecordRole::Assistant;
        c.kind = RecordKind::FinalAnswer;
        return c;
    }
    if (source_type == "system") {
        c.role = RecordRole::System;
        c.kind = RecordKind::Message;
        return c;
    }
    c.role = RecordRole::User;
    switch (classify_prompt(text)) {
        case PromptClass::AutoDispatch: c.kind = RecordKind::AutoDispatch; break;
        case PromptClass::CronMonitor: c.kind = RecordKind::CronMonitor; break;
        case PromptClass::Message: c.kind = RecordKind::Message; break;
    }
    return c;
}

uint64_t peak_rss_mib() {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line)) {
        if (!starts_with(line, "VmHWM:")) continue;
        std::istringstream ss(line.substr(std::string_view("VmHWM:").size()));
        uint64_t kb = 0;
        if (ss >> kb) return kb / 1024;
    }
    return 0;
}

/* ============================================================================
 * Project aliases
 * ============================================================================ */

std::string attribute_project(const AliasMap& aliases, std::string_view path,
                              std::string_view source_project) {
    const std::string canonical(source_project);
    if (path.empty()) return canonical;
    const ProjectAlias* best = nullptr;
    size_t best_len          = 0;
    for (const auto& alias : aliases) {
        for (const auto& root : alias.roots) {
            if (!cyber::project::detail::path_under_root(path, root)) continue;
            const size_t len = strip_trailing_sep(root).size();
            if (best == nullptr || len > best_len ||
                (len == best_len && alias.canonical_id < best->canonical_id)) {
                best     = &alias;
                best_len = len;
            }
        }
    }
    return best == nullptr ? canonical : best->canonical_id;
}

AliasMap load_alias_map(const std::filesystem::path& projects_dir) {
    AliasMap out;
    std::error_code ec;
    if (!fs::is_directory(projects_dir, ec) || ec) return out;

    std::vector<fs::path> descriptors;
    for (fs::directory_iterator it(projects_dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_directory()) continue;
        const fs::path toml = it->path() / "project.toml";
        if (fs::exists(toml, ec) && !ec) descriptors.push_back(toml);
    }
    std::sort(descriptors.begin(), descriptors.end());

    for (const auto& toml : descriptors) {
        cyber::project::ProjectContext ctx;
        // The directory name is the canonical id; the loader validates that a
        // declared `id` agrees with it.
        ctx.id = toml.parent_path().filename().string();
        std::string err;
        if (!cyber::project::load_project_config(toml.string(), "", &ctx, nullptr, &err)) {
            continue;
        }
        ProjectAlias alias;
        alias.canonical_id = ctx.id;
        alias.roots        = ctx.roots;
        if (alias.roots.empty() && !ctx.root.empty()) alias.roots.push_back(ctx.root);
        bool any = false;
        for (auto& r : alias.roots) {
            if (r.empty()) continue;
            if (fs::path(r).is_relative()) {
                r = (toml.parent_path() / r).lexically_normal().string();
            }
            any = true;
        }
        if (any) out.push_back(std::move(alias));
    }
    return out;
}

AliasMap load_alias_tsv(const std::filesystem::path& tsv) {
    AliasMap out;
    std::ifstream in(tsv);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line.front() == '#') continue;
        const size_t tab = line.find('\t');
        if (tab == std::string::npos) continue;
        std::string canonical = line.substr(0, tab);
        std::string root      = line.substr(tab + 1);
        while (!canonical.empty() && (canonical.back() == ' ' || canonical.back() == '\t')) {
            canonical.pop_back();
        }
        while (!root.empty() && (root.front() == ' ' || root.front() == '\t')) root.erase(0, 1);
        while (!root.empty() && (root.back() == ' ' || root.back() == '\t')) root.pop_back();
        if (canonical.empty() || root.empty()) continue;
        auto it = std::find_if(out.begin(), out.end(), [&](const ProjectAlias& a) {
            return a.canonical_id == canonical;
        });
        if (it == out.end()) {
            out.push_back(ProjectAlias{canonical, {root}});
        } else if (std::find(it->roots.begin(), it->roots.end(), root) == it->roots.end()) {
            it->roots.push_back(root);
        }
    }
    return out;
}

/* ============================================================================
 * Discovery
 * ============================================================================ */

std::vector<SourcePresence> discover_sources(const std::vector<UserSource>& users) {
    std::vector<SourcePresence> out;
    for (const auto& u : users) {
        std::error_code ec;
        const fs::path oc = u.root / ".local/share/opencode/opencode.db";
        SourcePresence a;
        a.user_id = u.user_id;
        a.kind    = StoreKind::Opencode;
        a.path    = oc;
        a.found   = fs::exists(oc, ec);
        if (!a.found) a.nodata = "no-opencode-db";
        out.push_back(a);

        const fs::path cx = u.root / ".codex";
        SourcePresence b;
        b.user_id = u.user_id;
        b.kind    = StoreKind::Codex;
        b.path    = cx;
        b.found   = fs::exists(cx, ec);
        if (!b.found) b.nodata = "no-codex-dir";
        out.push_back(b);

        const fs::path ag = u.root / ".antigravity";
        SourcePresence c;
        c.user_id = u.user_id;
        c.kind    = StoreKind::Antigravity;
        c.path    = ag;
        c.found   = fs::exists(ag, ec);
        if (!c.found) c.nodata = "no-antigravity-dir";
        out.push_back(c);
    }
    return out;
}

/* ============================================================================
 * opencode importer
 * ============================================================================ */

SourceStats import_opencode(const UserSource& user, std::vector<InteractionRecord>& out,
                            const AliasMap& aliases) {
    SourceStats st;
    st.kind    = StoreKind::Opencode;
    st.user_id = user.user_id;
    st.path    = user.root / ".local/share/opencode/opencode.db";

    std::error_code ec;
    if (!fs::exists(st.path, ec)) {
        st.nodata.push_back("NODATA:no-opencode-db");
        return st;
    }
    DbHandle db = open_readonly(st.path);
    if (!db) {
        st.nodata.push_back("NODATA:opencode-open-failed");
        return st;
    }
    st.found = true;
    if (!table_exists(db.get(), "session_message") || !table_exists(db.get(), "session_v2") ||
        !table_exists(db.get(), "session_part") || !table_exists(db.get(), "project")) {
        st.nodata.push_back("NODATA:opencode-schema-mismatch");
        return st;
    }

    const uint64_t before = out.size();
    std::string sql =
        "SELECT m.session_id, m.id, m.seq, m.type, m.data, m.time_created, "
        "       s.parent_id, s.project_id, s.directory, p.worktree, "
        "       sp.ordinal, sp.type, sp.data "
        "FROM session_message m "
        "JOIN session_v2 s ON s.id = m.session_id "
        "LEFT JOIN project p ON p.id = s.project_id "
        "LEFT JOIN session_part sp ON sp.message_id = m.id ";
    if (!user.only_under.empty()) {
        sql += "WHERE (";
        for (size_t i = 0; i < user.only_under.size(); ++i) {
            if (i != 0) sql += " OR ";
            const std::string n1 = "?" + std::to_string(i * 2 + 1);
            const std::string n2 = "?" + std::to_string(i * 2 + 2);
            sql += "COALESCE(NULLIF(p.worktree,''), s.directory) = " + n1 +
                   " OR COALESCE(NULLIF(p.worktree,''), s.directory) LIKE " + n2 +
                   " ESCAPE '\\'";
        }
        sql += ") ";
    }
    sql += "ORDER BY m.session_id, m.seq, sp.ordinal";

    struct Part {
        int64_t     ordinal = 0;
        std::string type;
        std::string data;
    };
    struct Group {
        std::string      session_id;
        std::string      message_id;
        std::string      type;
        std::string      data;
        std::string      parent_id;
        std::string      project_id;
        std::string      directory;
        std::string      worktree;
        int64_t          seq   = 0;
        int64_t          ts_ms = 0;
        std::vector<Part> parts;
        bool             open = false;
    };

    auto flush = [&](Group& g) {
        if (!g.open) return;
        /* opencode project ids are only unique inside one user's database, so
         * they are namespaced by user before entering the shared ledger. */
        const std::string source_pid =
            g.project_id.empty() ? std::string("NODATA:no-project")
                                 : (user.user_id + ":" + g.project_id);
        std::string ppath = g.worktree;
        if (ppath.empty()) ppath = g.directory;
        if (ppath.empty()) ppath = "NODATA:no-project";
        const std::string pid = attribute_project(aliases, ppath, source_pid);
        const std::string src = (pid == source_pid) ? std::string() : source_pid;
        const int64_t ts_ns = g.ts_ms * kMsToNs;
        if (g.type == "user") {
            std::string raw = first_text_field(g.data, {"text", "displayText", "content"});
            if (raw.empty()) {
                for (const auto& p : g.parts) {
                    if (p.type == "text") {
                        raw = first_text_field(p.data, {"text"});
                        if (!raw.empty()) break;
                    }
                }
            }
            if (!raw.empty()) {
                out.push_back(make_text_record(user.user_id, pid, src, ppath, g.session_id,
                                               g.parent_id, g.seq * 1000, ts_ns, "user_prompt",
                                               raw));
            }
        } else if (g.type == "assistant") {
            const Part* last_text = nullptr;
            for (const auto& p : g.parts) {
                if (p.type == "text") last_text = &p;
            }
            if (last_text != nullptr) {
                const std::string raw = first_text_field(last_text->data, {"text"});
                if (!raw.empty()) {
                    out.push_back(make_text_record(user.user_id, pid, src, ppath, g.session_id,
                                                   g.parent_id, g.seq * 1000 + last_text->ordinal,
                                                   ts_ns, "assistant_final", raw));
                }
            }
        }
        for (const auto& p : g.parts) {
            if (p.type != "tool") continue;
            const std::string name = first_text_field(p.data, {"name", "tool"});
            out.push_back(make_tool_record(user.user_id, pid, src, ppath, g.session_id,
                                           g.parent_id, g.seq * 1000 + p.ordinal, ts_ns,
                                           name.empty() ? "unknown" : name));
        }
        g = Group();
    };

    Group g;
    StmtHandle stmt = prepare(db.get(), sql.c_str());
    for (size_t i = 0; i < user.only_under.size(); ++i) {
        const std::string root = strip_trailing_sep(user.only_under[i]);
        bind_text(stmt.get(), static_cast<int>(i * 2 + 1), root);
        bind_text(stmt.get(), static_cast<int>(i * 2 + 2), like_escape(root) + "/%");
    }
    while (step_row(stmt.get())) {
        const std::string sid   = col_text(stmt.get(), 0);
        const std::string mid   = col_text(stmt.get(), 1);
        const int64_t seq       = col_i64(stmt.get(), 2);
        const std::string mtype = col_text(stmt.get(), 3);
        const std::string mdata = col_text(stmt.get(), 4);
        const int64_t ts        = col_i64(stmt.get(), 5);
        if (!g.open || g.session_id != sid || g.message_id != mid) {
            flush(g);
            g.open        = true;
            g.session_id  = sid;
            g.message_id  = mid;
            g.type        = mtype;
            g.data        = mdata;
            g.seq         = seq;
            g.ts_ms       = ts;
            g.parent_id   = col_text(stmt.get(), 6);
            g.project_id  = col_text(stmt.get(), 7);
            g.directory   = col_text(stmt.get(), 8);
            g.worktree    = col_text(stmt.get(), 9);
        }
        if (!col_is_null(stmt.get(), 10)) {
            Part p;
            p.ordinal = col_i64(stmt.get(), 10);
            p.type    = col_text(stmt.get(), 11);
            p.data    = col_text(stmt.get(), 12);
            g.parts.push_back(std::move(p));
        }
    }
    flush(g);

    st.rows = out.size() - before;
    if (st.rows == 0) st.nodata.push_back("NODATA:opencode-no-records");
    return st;
}

/* ============================================================================
 * codex importer
 * ============================================================================ */

SourceStats import_codex(const UserSource& user, std::vector<InteractionRecord>& out,
                         const AliasMap& aliases) {
    SourceStats st;
    st.kind    = StoreKind::Codex;
    st.user_id = user.user_id;
    st.path    = user.root / ".codex";

    std::error_code ec;
    if (!fs::exists(st.path, ec)) {
        st.nodata.push_back("NODATA:no-codex-dir");
        return st;
    }
    st.found              = true;
    const uint64_t before = out.size();

    std::vector<fs::path> sqlite_files;
    for (fs::directory_iterator it(st.path, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->is_regular_file() && it->path().extension() == ".sqlite") {
            sqlite_files.push_back(it->path());
        }
    }
    std::sort(sqlite_files.begin(), sqlite_files.end());

    std::map<std::string, std::string> thread_cwd;
    for (const auto& f : sqlite_files) {
        DbHandle db = open_readonly(f);
        if (!db) continue;
        if (!table_exists(db.get(), "threads")) continue;
        const auto cols = table_columns(db.get(), "threads");
        if (cols.count("id") == 0 || cols.count("cwd") == 0) continue;
        StmtHandle q = prepare(db.get(), "SELECT id, cwd FROM threads");
        while (step_row(q.get())) {
            const std::string id  = col_text(q.get(), 0);
            const std::string cwd = col_text(q.get(), 1);
            if (!id.empty() && !cwd.empty()) thread_cwd[id] = cwd;
        }
    }

    struct Attribution {
        std::string project_id;
        std::string project_path;
        std::string source_project;
        bool        in_scope = true;
    };
    auto project_for = [&](const std::string& session) {
        Attribution a;
        const auto it = thread_cwd.find(session);
        if (it == thread_cwd.end() || it->second.empty()) {
            a.project_id     = "NODATA:no-project";
            a.project_path   = "NODATA:no-project";
            a.source_project = "NODATA:no-project";
            /* An unknown cwd can never be proven inside a requested scope. */
            a.in_scope = user.only_under.empty();
            return a;
        }
        a.project_path      = it->second;
        a.source_project    = project_id_for(it->second);
        a.project_id        = attribute_project(aliases, it->second, a.source_project);
        if (a.project_id == a.source_project) a.source_project.clear();
        a.in_scope = in_scope(it->second, user.only_under);
        return a;
    };

    const fs::path history = st.path / "history.jsonl";
    if (fs::exists(history, ec)) {
        std::map<std::string, int64_t> counters;
        for_each_line(history, [&](const std::string& line) {
            const auto sid  = json_string_field(line, "session_id");
            const auto text = json_string_field(line, "text");
            if (!sid || !text || text->empty()) return;
            int64_t ts_ns = 0;
            if (const auto ts = json_string_field(line, "ts")) {
                try {
                    ts_ns = std::stoll(*ts) * 1000000000LL;
                } catch (...) {
                    ts_ns = 0;
                }
            }
            const Attribution a = project_for(*sid);
            if (!a.in_scope) return;
            const int64_t seq = counters[*sid]++;
            out.push_back(make_text_record(user.user_id, a.project_id, a.source_project,
                                           a.project_path, *sid, "", seq * 1000, ts_ns,
                                           "user_prompt", *text));
        });
    }

    for (const auto& f : sqlite_files) {
        DbHandle db = open_readonly(f);
        if (!db) continue;
        if (!table_exists(db.get(), "thread_items")) continue;
        const auto cols = table_columns(db.get(), "thread_items");
        if (cols.count("thread_id") == 0 || cols.count("item_type") == 0 ||
            cols.count("item_json") == 0 || cols.count("rollout_ordinal") == 0 ||
            cols.count("created_at_ms") == 0) {
            continue;
        }
        StmtHandle q = prepare(db.get(),
                               "SELECT thread_id, item_type, item_json, rollout_ordinal, "
                               "created_at_ms FROM thread_items ORDER BY thread_id, "
                               "rollout_ordinal");
        while (step_row(q.get())) {
            const std::string tid  = col_text(q.get(), 0);
            const std::string type = col_text(q.get(), 1);
            if (type != "userMessage") continue;
            const std::string json = col_text(q.get(), 2);
            const int64_t ord      = col_i64(q.get(), 3);
            const int64_t ts_ms    = col_i64(q.get(), 4);
            const std::string raw =
                first_text_field(json, {"text", "message", "content", "input"});
            if (raw.empty()) continue;
            const Attribution a = project_for(tid);
            if (!a.in_scope) continue;
            out.push_back(make_text_record(user.user_id, a.project_id, a.source_project,
                                           a.project_path, tid, "", ord * 1000,
                                           ts_ms * kMsToNs, "user_prompt", raw));
        }
    }

    st.rows = out.size() - before;
    if (st.rows == 0) st.nodata.push_back("NODATA:codex-no-records");
    return st;
}

/* ============================================================================
 * antigravity importer
 * ============================================================================ */

SourceStats import_antigravity(const UserSource& user, std::vector<InteractionRecord>& out,
                              const AliasMap& aliases) {
    SourceStats st;
    st.kind    = StoreKind::Antigravity;
    st.user_id = user.user_id;
    st.path    = user.root / ".antigravity";

    std::error_code ec;
    if (!fs::exists(st.path, ec)) {
        st.nodata.push_back("NODATA:no-antigravity-dir");
        return st;
    }
    st.found = true;
    (void)aliases; /* artifacts carry no project path to alias */
    /* ~/.antigravity holds editor config and extensions only: there is no
     * conversation store to import. This is stated, never assumed empty. */
    st.nodata.push_back("NODATA:no-conversation-store");

    const uint64_t before = out.size();
    int files_seen        = 0;
    for (fs::recursive_directory_iterator it(st.path, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (files_seen >= 128) break;
        if (it->is_directory()) {
            const std::string name = it->path().filename().string();
            if (name == "extensions" || name == "node_modules" || name == "cache") {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (!it->is_regular_file()) continue;
        const fs::path p = it->path();
        const std::string ext = p.extension().string();
        if (ext != ".json" && ext != ".jsonl") continue;
        const std::string fname = p.filename().string();
        if (fname == "argv.json" || fname == "extensions.json") continue;
        std::string content;
        if (!read_file(p, content, 1ull << 20)) continue;
        ++files_seen;
        std::string rel;
        try {
            rel = fs::relative(p, st.path, ec).generic_string();
        } catch (...) {
            rel = fname;
        }
        if (rel.empty()) rel = fname;

        std::vector<std::string> entries;
        if (ext == ".jsonl") {
            std::size_t start = 0;
            while (start < content.size()) {
                std::size_t nl = content.find('\n', start);
                if (nl == std::string::npos) nl = content.size();
                if (nl > start) entries.push_back(content.substr(start, nl - start));
                start = nl + 1;
            }
        } else {
            entries.push_back(content);
        }
        int64_t seq = 0;
        for (const auto& e : entries) {
            const std::string raw = first_text_field(e, {"text", "prompt", "message"});
            if (raw.empty()) continue;
            out.push_back(make_text_record(user.user_id, "antigravity-artifact", "",
                                           "antigravity-artifact", "antigravity:" + rel, "",
                                           seq * 1000, 0, "user_prompt", raw));
            ++seq;
        }
    }
    st.rows = out.size() - before;
    if (st.rows == 0) st.nodata.push_back("NODATA:no-artifact-records");
    return st;
}

/* ============================================================================
 * Store
 * ============================================================================ */

struct HistoryStore::Impl {
    DbHandle db;
};

const char* HistoryStore::schema_sql() noexcept {
    return "CREATE TABLE IF NOT EXISTS users(user_id TEXT PRIMARY KEY);"
           "CREATE TABLE IF NOT EXISTS projects(project_id TEXT PRIMARY KEY, "
           "  user_id TEXT NOT NULL, project_path TEXT NOT NULL);"
           "CREATE TABLE IF NOT EXISTS sessions(session_id TEXT NOT NULL, "
           "  user_id TEXT NOT NULL, project_id TEXT NOT NULL, "
           "  parent_session_id TEXT NOT NULL, PRIMARY KEY(user_id, session_id));"
           "CREATE TABLE IF NOT EXISTS interactions("
           "  user_id TEXT NOT NULL, session_id TEXT NOT NULL, seq INTEGER NOT NULL, "
           "  text_sha256 TEXT NOT NULL, project_id TEXT NOT NULL, "
           "  source_project TEXT NOT NULL DEFAULT '', "
           "  project_path TEXT NOT NULL, parent_session_id TEXT NOT NULL, "
           "  ts_ns INTEGER NOT NULL, kind TEXT NOT NULL, "
           "  role TEXT NOT NULL DEFAULT '', chars INTEGER NOT NULL, "
           "  has_text INTEGER NOT NULL, text TEXT NOT NULL, "
           "  PRIMARY KEY(user_id, session_id, seq, text_sha256));"
           "CREATE TABLE IF NOT EXISTS ingest_watermarks("
           "  source_kind TEXT NOT NULL, source_path TEXT NOT NULL, "
           "  table_name TEXT NOT NULL, file_inode INTEGER NOT NULL DEFAULT 0, "
           "  file_size INTEGER NOT NULL DEFAULT 0, "
           "  file_mtime_ns INTEGER NOT NULL DEFAULT 0, "
           "  last_rowid INTEGER NOT NULL DEFAULT 0, "
           "  last_ts_ms INTEGER NOT NULL DEFAULT 0, "
           "  last_ordinal INTEGER NOT NULL DEFAULT 0, "
           "  last_byte_off INTEGER NOT NULL DEFAULT 0, "
           "  rows_ingested INTEGER NOT NULL DEFAULT 0, "
           "  updated_ts_ns INTEGER NOT NULL DEFAULT 0, "
           "  PRIMARY KEY(source_kind, source_path, table_name));"
           "CREATE TABLE IF NOT EXISTS ingest_runs(id INTEGER PRIMARY KEY AUTOINCREMENT, "
           "  source TEXT NOT NULL, \"rows\" INTEGER NOT NULL, "
           "  nodata_json TEXT NOT NULL, ts INTEGER NOT NULL);";
}

HistoryStore::HistoryStore(const std::filesystem::path& db_path) : path_(db_path) {
    impl_ = new Impl();
    try {
        impl_->db = open_readwrite(db_path);
        exec_sql(impl_->db.get(), "PRAGMA journal_mode=WAL");
        exec_sql(impl_->db.get(), schema_sql());
        ensure_column(impl_->db.get(), "interactions", "source_project",
                      "TEXT NOT NULL DEFAULT ''");
        ensure_column(impl_->db.get(), "interactions", "role", "TEXT NOT NULL DEFAULT ''");
    } catch (...) {
        delete impl_;
        impl_ = nullptr;
        throw;
    }
}

HistoryStore::~HistoryStore() { delete impl_; }

IngestResult HistoryStore::ingest(StoreKind source,
                                  const std::vector<InteractionRecord>& records,
                                  const std::vector<std::string>& nodata,
                                  const IngestOptions& options) {
    IngestResult res;
    res.digest = digest_records(records);
    sqlite3* db = impl_->db.get();

    exec_sql(db, "BEGIN IMMEDIATE");
    try {
        StmtHandle user_ins =
            prepare(db, "INSERT OR IGNORE INTO users(user_id) VALUES(?1)");
        StmtHandle proj_ins = prepare(db,
                                     "INSERT OR IGNORE INTO projects(project_id, user_id, "
                                     "project_path) VALUES(?1, ?2, ?3)");
        StmtHandle sess_ins = prepare(db,
                                     "INSERT OR IGNORE INTO sessions(session_id, user_id, "
                                     "project_id, parent_session_id) VALUES(?1, ?2, ?3, ?4)");
        StmtHandle int_ins = prepare(
            db,
            "INSERT OR IGNORE INTO interactions(user_id, session_id, seq, text_sha256, "
            "project_id, source_project, project_path, parent_session_id, ts_ns, kind, "
            "role, chars, has_text, text) "
            "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)");
        StmtHandle run_ins = prepare(
            db, "INSERT INTO ingest_runs(source, \"rows\", nodata_json, ts) "
                "VALUES(?1, ?2, ?3, ?4)");

        for (const auto& r : records) {
            bind_text(user_ins.get(), 1, r.user_id);
            step_row(user_ins.get());
            SqliteApi::get().reset(user_ins.get());

            bind_text(proj_ins.get(), 1, r.project_id);
            bind_text(proj_ins.get(), 2, r.user_id);
            bind_text(proj_ins.get(), 3, r.project_path);
            step_row(proj_ins.get());
            SqliteApi::get().reset(proj_ins.get());

            bind_text(sess_ins.get(), 1, r.session_id);
            bind_text(sess_ins.get(), 2, r.user_id);
            bind_text(sess_ins.get(), 3, r.project_id);
            bind_text(sess_ins.get(), 4, r.parent_session_id);
            step_row(sess_ins.get());
            SqliteApi::get().reset(sess_ins.get());

            const bool keep_text =
                options.store_text && record_allows_text(r) && !r.text.empty();
            const std::string stored_text = keep_text ? r.text : std::string();

            bind_text(int_ins.get(), 1, r.user_id);
            bind_text(int_ins.get(), 2, r.session_id);
            bind_i64(int_ins.get(), 3, r.seq);
            bind_text(int_ins.get(), 4, r.text_sha256);
            bind_text(int_ins.get(), 5, r.project_id);
            bind_text(int_ins.get(), 6, r.source_project);
            bind_text(int_ins.get(), 7, r.project_path);
            bind_text(int_ins.get(), 8, r.parent_session_id);
            bind_i64(int_ins.get(), 9, r.ts_ns);
            bind_text(int_ins.get(), 10, r.kind);
            bind_text(int_ins.get(), 11, r.role);
            bind_i64(int_ins.get(), 12, static_cast<int64_t>(r.chars));
            SqliteApi::get().bind_int(int_ins.get(), 13, keep_text ? 1 : 0);
            bind_text(int_ins.get(), 14, stored_text);
            step_row(int_ins.get());
            const int changed = SqliteApi::get().changes(db);
            if (changed > 0) {
                ++res.inserted;
            } else {
                ++res.deduped;
            }
            SqliteApi::get().reset(int_ins.get());
        }

        bind_text(run_ins.get(), 1, store_kind_name(source));
        bind_i64(run_ins.get(), 2, static_cast<int64_t>(records.size()));
        bind_text(run_ins.get(), 3, json_array(nodata));
        bind_i64(run_ins.get(), 4, cyber::core::now_ns());
        step_row(run_ins.get());

        exec_sql(db, "COMMIT");
    } catch (...) {
        exec_sql(db, "ROLLBACK");
        throw;
    }
    return res;
}

HistoryStats HistoryStore::stats() const {
    HistoryStats s;
    sqlite3* db = impl_->db.get();
    auto count  = [&](const char* sql) -> uint64_t {
        StmtHandle st = prepare(db, sql);
        return step_row(st.get()) ? static_cast<uint64_t>(col_i64(st.get(), 0)) : 0;
    };
    s.users        = count("SELECT COUNT(*) FROM users");
    s.projects     = count("SELECT COUNT(*) FROM projects");
    s.sessions     = count("SELECT COUNT(*) FROM sessions");
    s.interactions = count("SELECT COUNT(*) FROM interactions");
    s.with_text    = count("SELECT COUNT(*) FROM interactions WHERE has_text=1");
    s.ingest_runs  = count("SELECT COUNT(*) FROM ingest_runs");

    StmtHandle st = prepare(db,
                            "SELECT user_id, session_id, seq, text_sha256 FROM interactions "
                            "ORDER BY user_id, session_id, seq, text_sha256");
    std::string blob;
    while (step_row(st.get())) {
        blob += col_text(st.get(), 0) + "|" + col_text(st.get(), 1) + "|" +
                std::to_string(col_i64(st.get(), 2)) + "|" + col_text(st.get(), 3) + "\n";
    }
    s.digest = cyber::core::sha256_hex(blob);
    return s;
}

std::vector<InteractionRecord> HistoryStore::query(const QueryFilter& filter) const {
    std::vector<InteractionRecord> out;
    sqlite3* db = impl_->db.get();
    std::string sql =
        "SELECT user_id, project_id, source_project, project_path, session_id, "
        "parent_session_id, seq, ts_ns, kind, chars, text_sha256, text, has_text, role "
        "FROM interactions WHERE 1=1";
    if (!filter.project.empty()) sql += " AND (project_id=?1 OR project_path LIKE ?1)";
    if (!filter.kind.empty()) sql += " AND kind=?2";
    sql += " ORDER BY ts_ns, user_id, session_id, seq LIMIT ?3";
    StmtHandle st = prepare(db, sql.c_str());
    if (!filter.project.empty()) bind_text(st.get(), 1, filter.project);
    if (!filter.kind.empty()) bind_text(st.get(), 2, filter.kind);
    bind_i64(st.get(), 3, static_cast<int64_t>(filter.limit));
    while (step_row(st.get())) {
        InteractionRecord r;
        r.user_id           = col_text(st.get(), 0);
        r.project_id        = col_text(st.get(), 1);
        r.source_project    = col_text(st.get(), 2);
        r.project_path      = col_text(st.get(), 3);
        r.session_id        = col_text(st.get(), 4);
        r.parent_session_id = col_text(st.get(), 5);
        r.seq               = col_i64(st.get(), 6);
        r.ts_ns             = col_i64(st.get(), 7);
        r.kind              = col_text(st.get(), 8);
        r.chars             = static_cast<uint64_t>(col_i64(st.get(), 9));
        r.text_sha256       = col_text(st.get(), 10);
        r.text              = col_text(st.get(), 11);
        r.has_text          = col_i64(st.get(), 12) != 0;
        r.role              = col_text(st.get(), 13);
        out.push_back(std::move(r));
    }
    return out;
}

StreamWatermark HistoryStore::watermark(std::string_view source_kind,
                                        std::string_view source_path,
                                        std::string_view table_name) const {
    StreamWatermark wm;
    sqlite3* db = impl_->db.get();
    StmtHandle st = prepare(
        db,
        "SELECT file_inode, file_size, file_mtime_ns, last_rowid, last_ts_ms, "
        "last_ordinal, rows_ingested FROM ingest_watermarks "
        "WHERE source_kind=?1 AND source_path=?2 AND table_name=?3");
    bind_text(st.get(), 1, source_kind);
    bind_text(st.get(), 2, source_path);
    bind_text(st.get(), 3, table_name);
    if (step_row(st.get())) {
        wm.file_inode    = col_i64(st.get(), 0);
        wm.file_size     = col_i64(st.get(), 1);
        wm.file_mtime_ns = col_i64(st.get(), 2);
        wm.last_rowid    = col_i64(st.get(), 3);
        wm.last_ts_ms    = col_i64(st.get(), 4);
        wm.last_ordinal  = col_i64(st.get(), 5);
        wm.rows_ingested = static_cast<uint64_t>(col_i64(st.get(), 6));
    }
    return wm;
}

void HistoryStore::save_watermark(std::string_view source_kind,
                                  std::string_view source_path,
                                  std::string_view table_name,
                                  const StreamWatermark& wm) {
    sqlite3* db = impl_->db.get();
    StmtHandle st = prepare(
        db,
        "INSERT INTO ingest_watermarks(source_kind,source_path,table_name,file_inode,"
        "file_size,file_mtime_ns,last_rowid,last_ts_ms,last_ordinal,last_byte_off,"
        "rows_ingested,updated_ts_ns) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10,?11) "
        "ON CONFLICT(source_kind,source_path,table_name) DO UPDATE SET "
        "file_inode=excluded.file_inode, file_size=excluded.file_size, "
        "file_mtime_ns=excluded.file_mtime_ns, last_rowid=excluded.last_rowid, "
        "last_ts_ms=excluded.last_ts_ms, last_ordinal=excluded.last_ordinal, "
        "rows_ingested=excluded.rows_ingested, updated_ts_ns=excluded.updated_ts_ns");
    bind_text(st.get(), 1, source_kind);
    bind_text(st.get(), 2, source_path);
    bind_text(st.get(), 3, table_name);
    bind_i64(st.get(), 4, wm.file_inode);
    bind_i64(st.get(), 5, wm.file_size);
    bind_i64(st.get(), 6, wm.file_mtime_ns);
    bind_i64(st.get(), 7, wm.last_rowid);
    bind_i64(st.get(), 8, wm.last_ts_ms);
    bind_i64(st.get(), 9, wm.last_ordinal);
    bind_i64(st.get(), 10, static_cast<int64_t>(wm.rows_ingested));
    bind_i64(st.get(), 11, cyber::core::now_ns());
    step_row(st.get());
}

/* ============================================================================
 * Pipeline
 * ============================================================================ */

IngestReport run_ingest(const std::filesystem::path& store_db,
                        const std::vector<UserSource>& users,
                        const IngestOptions& options, const AliasMap& aliases) {
    IngestReport report;
    HistoryStore store(store_db);
    std::string combo;

    for (const auto& u : users) {
        struct Job {
            StoreKind kind;
            SourceStats (*fn)(const UserSource&, std::vector<InteractionRecord>&,
                              const AliasMap&);
        };
        const Job jobs[] = {{StoreKind::Opencode, &import_opencode},
                            {StoreKind::Codex, &import_codex},
                            {StoreKind::Antigravity, &import_antigravity}};
        for (const auto& job : jobs) {
            std::vector<InteractionRecord> records;
            SourceStats st = job.fn(u, records, aliases);
            const IngestResult r = store.ingest(job.kind, records, st.nodata, options);
            report.records += records.size();
            report.inserted += r.inserted;
            report.deduped += r.deduped;
            combo += r.digest;
            report.sources.push_back(std::move(st));
        }
    }
    report.digest = cyber::core::sha256_hex(combo);
    return report;
}

/* ============================================================================
 * Rowid streaming importer
 * ============================================================================ */

StreamStats stream_opencode(HistoryStore& store, const UserSource& user,
                            const StreamOptions& options, const AliasMap& aliases) {
    StreamStats stats;
    const std::size_t batch_rows = std::max<std::size_t>(1, options.batch_rows);
    const fs::path source = user.root / ".local/share/opencode/opencode.db";
    const std::string source_key = source.string();
    std::error_code ec;
    if (!fs::exists(source, ec)) {
        stats.nodata.push_back("NODATA:no-opencode-db");
        stats.peak_rss_mib = peak_rss_mib();
        return stats;
    }
    DbHandle db = open_readonly(source);
    if (!db) {
        stats.nodata.push_back("NODATA:opencode-open-failed");
        stats.peak_rss_mib = peak_rss_mib();
        return stats;
    }
    if (!table_exists(db.get(), "session_message") ||
        !table_exists(db.get(), "session_v2") ||
        !table_exists(db.get(), "session_part")) {
        stats.nodata.push_back("NODATA:opencode-schema-mismatch");
        stats.peak_rss_mib = peak_rss_mib();
        return stats;
    }
    const bool has_project = table_exists(db.get(), "project");

    StreamWatermark msg_wm =
        store.watermark("opencode_v2", source_key, "session_message");
    StreamWatermark part_wm =
        store.watermark("opencode_v2", source_key, "session_part");

    struct stat sb {};
    if (::stat(source.c_str(), &sb) == 0) {
        const int64_t ino = static_cast<int64_t>(sb.st_ino);
        const int64_t sz  = static_cast<int64_t>(sb.st_size);
        const int64_t mt  = static_cast<int64_t>(sb.st_mtim.tv_sec) * 1000000000LL +
                           static_cast<int64_t>(sb.st_mtim.tv_nsec);
        msg_wm.file_inode = part_wm.file_inode = ino;
        msg_wm.file_size = part_wm.file_size = sz;
        msg_wm.file_mtime_ns = part_wm.file_mtime_ns = mt;
    }

    std::vector<InteractionRecord> batch;
    IngestOptions iopts;
    iopts.store_text = options.store_text;

    auto flush = [&](StreamWatermark& wm, const char* table) {
        if (!batch.empty()) {
            const IngestResult r = store.ingest(StoreKind::Opencode, batch, {}, iopts);
            stats.inserted += r.inserted;
            stats.deduped += r.deduped;
            stats.records += static_cast<uint64_t>(batch.size());
            batch.clear();
        }
        store.save_watermark("opencode_v2", source_key, table, wm);
    };

    /* ---- whole messages (user prompts, assistant text, system rows) ---- */
    std::string msg_sql =
        "SELECT m.rowid, m.session_id, COALESCE(m.type,''), COALESCE(m.data,''), "
        "       COALESCE(m.time_created,0), COALESCE(s.parent_id,''), "
        "       COALESCE(s.project_id,''), COALESCE(s.directory,''), ";
    msg_sql += has_project ? "COALESCE(p.worktree,'') " : "'' ";
    msg_sql +=
        "FROM session_message m JOIN session_v2 s ON s.id = m.session_id ";
    if (has_project) msg_sql += "LEFT JOIN project p ON p.id = s.project_id ";
    msg_sql += "WHERE m.rowid > ?1 ORDER BY m.rowid ASC LIMIT ?2";

    for (;;) {
        StmtHandle stmt = prepare(db.get(), msg_sql.c_str());
        bind_i64(stmt.get(), 1, msg_wm.last_rowid);
        bind_i64(stmt.get(), 2, static_cast<int64_t>(batch_rows));
        std::size_t got = 0;
        while (step_row(stmt.get())) {
            ++got;
            const int64_t rowid = col_i64(stmt.get(), 0);
            const std::string sid       = col_text(stmt.get(), 1);
            const std::string mtype     = col_text(stmt.get(), 2);
            const std::string data      = col_text(stmt.get(), 3);
            const int64_t ts_raw        = col_i64(stmt.get(), 4);
            const std::string parent    = col_text(stmt.get(), 5);
            const std::string pid_raw   = col_text(stmt.get(), 6);
            const std::string directory = col_text(stmt.get(), 7);
            const std::string worktree  = col_text(stmt.get(), 8);
            ++stats.rows_read;
            msg_wm.last_rowid = rowid;
            msg_wm.last_ts_ms = std::max(msg_wm.last_ts_ms, normalize_ts_ms(ts_raw));
            ++msg_wm.rows_ingested;

            const std::string raw =
                first_text_field(data, {"displayText", "text", "content"});
            if (!raw.empty()) {
                const std::string source_pid =
                    pid_raw.empty() ? std::string("NODATA:no-project")
                                    : (user.user_id + ":" + pid_raw);
                std::string ppath = worktree;
                if (ppath.empty()) ppath = directory;
                if (ppath.empty()) ppath = "NODATA:no-project";
                const std::string pid = attribute_project(aliases, ppath, source_pid);
                const RecordClass cls = classify_record(mtype, "", raw);
                const int64_t ts_ms = normalize_ts_ms(ts_raw);
                InteractionRecord r =
                    make_text_record(user.user_id, pid, std::string(), ppath, sid, parent,
                                     rowid * 10 + 1, ts_ms * kMsToNs,
                                     record_kind_name(cls.kind), raw);
                r.role = record_role_name(cls.role);
                if (cls.kind == RecordKind::AutoDispatch) ++stats.auto_dispatches;
                batch.push_back(std::move(r));
            }
            if (batch.size() >= batch_rows) flush(msg_wm, "session_message");
        }
        flush(msg_wm, "session_message");
        if (got < batch_rows) break;
    }

    /* ---- assistant text / reasoning parts ---- */
    std::string part_sql =
        "SELECT sp.rowid, m.session_id, COALESCE(m.time_created,0), "
        "       COALESCE(sp.type,''), COALESCE(sp.data,''), COALESCE(s.parent_id,''), "
        "       COALESCE(s.project_id,''), COALESCE(s.directory,''), ";
    part_sql += has_project ? "COALESCE(p.worktree,'') " : "'' ";
    part_sql +=
        "FROM session_part sp JOIN session_message m ON m.id = sp.message_id "
        "JOIN session_v2 s ON s.id = m.session_id ";
    if (has_project) part_sql += "LEFT JOIN project p ON p.id = s.project_id ";
    part_sql +=
        "WHERE sp.rowid > ?1 AND m.type = 'assistant' "
        "  AND sp.type IN ('text','reasoning') ORDER BY sp.rowid ASC LIMIT ?2";

    for (;;) {
        StmtHandle stmt = prepare(db.get(), part_sql.c_str());
        bind_i64(stmt.get(), 1, part_wm.last_rowid);
        bind_i64(stmt.get(), 2, static_cast<int64_t>(batch_rows));
        std::size_t got = 0;
        while (step_row(stmt.get())) {
            ++got;
            const int64_t rowid = col_i64(stmt.get(), 0);
            const std::string sid       = col_text(stmt.get(), 1);
            const int64_t ts_raw        = col_i64(stmt.get(), 2);
            const std::string ptype     = col_text(stmt.get(), 3);
            const std::string data      = col_text(stmt.get(), 4);
            const std::string parent    = col_text(stmt.get(), 5);
            const std::string pid_raw   = col_text(stmt.get(), 6);
            const std::string directory = col_text(stmt.get(), 7);
            const std::string worktree  = col_text(stmt.get(), 8);
            ++stats.rows_read;
            part_wm.last_rowid = rowid;
            part_wm.last_ts_ms = std::max(part_wm.last_ts_ms, normalize_ts_ms(ts_raw));
            ++part_wm.rows_ingested;

            const std::string raw = first_text_field(data, {"text"});
            if (!raw.empty()) {
                const std::string source_pid =
                    pid_raw.empty() ? std::string("NODATA:no-project")
                                    : (user.user_id + ":" + pid_raw);
                std::string ppath = worktree;
                if (ppath.empty()) ppath = directory;
                if (ppath.empty()) ppath = "NODATA:no-project";
                const std::string pid = attribute_project(aliases, ppath, source_pid);
                const RecordClass cls = classify_record("assistant", ptype, raw);
                const int64_t ts_ms = normalize_ts_ms(ts_raw);
                InteractionRecord r =
                    make_text_record(user.user_id, pid, std::string(), ppath, sid, parent,
                                     rowid * 10 + 2, ts_ms * kMsToNs,
                                     record_kind_name(cls.kind), raw);
                r.role = record_role_name(cls.role);
                batch.push_back(std::move(r));
            }
            if (batch.size() >= batch_rows) flush(part_wm, "session_part");
        }
        flush(part_wm, "session_part");
        if (got < batch_rows) break;
    }

    stats.watermark         = msg_wm;
    stats.watermark.rows_ingested = msg_wm.rows_ingested + part_wm.rows_ingested;
    stats.peak_rss_mib      = peak_rss_mib();
    return stats;
}

} // namespace cyber::history
