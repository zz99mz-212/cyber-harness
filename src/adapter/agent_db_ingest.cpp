#include "cyber/agent_db_ingest.hpp"
#include "cyber/agent_db_adapter.hpp"

#include "cyber/bounded_containers.hpp"
#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/protobuf_lite.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace cyber::ingest {

/* Process-wide control token.  Defined outside the anonymous namespace so the
 * exported accessors below can return it. */
namespace {
IngestControl g_ingest_control;
} // namespace

IngestControl& ingest_control() { return g_ingest_control; }

void request_ingest_cancel() {
    g_ingest_control.cancel.store(true, std::memory_order_relaxed);
}

namespace {

using SqliteApi = cyber::sqlite::Api;

#if defined(CYBER_INGEST_TEST_HOOKS)
/* Test-only observability: rows actually fetched from a key/value table.
 * Lets a test prove that denied `state.vscdb` keys are never read (the SQL
 * WHERE filters them) instead of only observing their absence downstream. */
std::atomic<uint64_t> g_kv_rows_fetched{0};
#endif

/* -------------------------------------------------------- signal bridge */
/* Ingest is long-running and must cooperate with SIGTERM.  cyberd already
 * owns a SIGTERM handler (it sets its own stop flag), and a library must not
 * replace it.  While ingest runs we install a thin bridge that (a) sets the
 * ingest cancel token and (b) chains to the previous handler, then restores
 * the previous disposition.  When the previous disposition was SIG_DFL the
 * signal's default action is re-raised after the graceful stop, so a
 * standalone `cyber` invocation still terminates as before - only after the
 * partial run is committed and receipted. */
struct sigaction g_prev_int {};
struct sigaction g_prev_term {};
std::atomic<int> g_signal_pending{0};

void ingest_signal_bridge(int sig) {
    g_ingest_control.cancel.store(true, std::memory_order_relaxed);
    g_signal_pending.store(sig, std::memory_order_relaxed);
    const struct sigaction& prev = sig == SIGINT ? g_prev_int : g_prev_term;
    if (prev.sa_handler != SIG_DFL && prev.sa_handler != SIG_IGN &&
        prev.sa_handler != nullptr) {
        prev.sa_handler(sig); /* chain: cyberd's own stop flag still gets set */
    }
}

class IngestSignalBridge {
public:
    explicit IngestSignalBridge(bool enable) {
        if (!enable) return;
        struct sigaction sa {};
        sa.sa_handler = &ingest_signal_bridge;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags    = 0;
        int_installed_ = ::sigaction(SIGINT, &sa, &g_prev_int) == 0;
        term_installed_ = ::sigaction(SIGTERM, &sa, &g_prev_term) == 0;
    }
    ~IngestSignalBridge() {
        if (int_installed_) ::sigaction(SIGINT, &g_prev_int, nullptr);
        if (term_installed_) ::sigaction(SIGTERM, &g_prev_term, nullptr);
        replay_default_action();
    }
    /* Preserve the default action of a signal the bridge intercepted. */
    void replay_default_action() {
        const int sig = g_signal_pending.exchange(0);
        if (sig == 0) return;
        const struct sigaction& prev = sig == SIGINT ? g_prev_int : g_prev_term;
        if (prev.sa_handler == SIG_DFL) {
            ::signal(sig, SIG_DFL);
            ::raise(sig);
        }
    }

private:
    bool int_installed_  = false;
    bool term_installed_ = false;
};

/* ------------------------------------------------------------------ handles */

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

std::string uri_encode(std::string_view path) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(path.size() + 16);
    for (const char raw : path) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (std::isalnum(c) != 0 || c == '/' || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

/* Read-only source handle: sqlite URI with mode=ro. */
DbHandle open_readonly(const std::string& path) {
    sqlite3* h    = nullptr;
    const std::string uri = "file:" + uri_encode(path) + "?mode=ro";
    const int rc = SqliteApi::get().open_v2(uri.c_str(), &h,
                                           SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nullptr);
    if (rc != SQLITE_OK) {
        if (h != nullptr) SqliteApi::get().close_v2(h);
        return DbHandle();
    }
    SqliteApi::get().busy_timeout(h, 2000);
    return DbHandle(h);
}

DbHandle open_readwrite(const std::string& path) {
    sqlite3* h   = nullptr;
    const int rc = SqliteApi::get().open_v2(path.c_str(), &h,
                                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        if (h != nullptr) SqliteApi::get().close_v2(h);
        return DbHandle();
    }
    SqliteApi::get().busy_timeout(h, 5000);
    return DbHandle(h);
}

void exec_sql(sqlite3* db, const char* sql) {
    char* err = nullptr;
    if (SqliteApi::get().exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err != nullptr ? std::string(err) : sqlite_msg(db);
        if (err != nullptr) SqliteApi::get().free(err);
        throw std::runtime_error(msg);
    }
}

StmtHandle prepare(sqlite3* db, const std::string& sql) {
    sqlite3_stmt* st = nullptr;
    if (SqliteApi::get().prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        throw std::runtime_error("prepare failed: " + sqlite_msg(db));
    }
    return StmtHandle(st);
}

bool step_row(sqlite3_stmt* st) {
    const int rc = SqliteApi::get().step(st);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    throw std::runtime_error("step failed");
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

double col_number(sqlite3_stmt* st, int col) {
    switch (SqliteApi::get().column_type(st, col)) {
        case SQLITE_INTEGER: return static_cast<double>(col_i64(st, col));
        case SQLITE_FLOAT: return SqliteApi::get().column_double(st, col);
        case SQLITE_TEXT: {
            const std::string t = col_text(st, col);
            try {
                return std::stod(t);
            } catch (...) {
                return 0.0;
            }
        }
        default: return 0.0;
    }
}

void bind_text(sqlite3_stmt* st, int i, std::string_view v) {
    SqliteApi::get().bind_text(st, i, v.data(), static_cast<int>(v.size()),
                               CYBER_SQLITE_TRANSIENT);
}

void bind_i64(sqlite3_stmt* st, int i, int64_t v) {
    SqliteApi::get().bind_int64(st, i, v);
}

std::string quote_ident(const std::string& name) {
    std::string out = "\"";
    for (const char c : name) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out.push_back('"');
    return out;
}

/* --------------------------------------------------------------- text utils */

std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool is_space(char c) {
    return std::isspace(static_cast<unsigned char>(c)) != 0;
}

/* FNV-1a 64-bit.  Only used for the bounded in-run de-dupe filter below; the
 * persisted identity of a record is its sha256. */
uint64_t fnv1a64(std::string_view s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (const char c : s) {
        h ^= static_cast<uint64_t>(static_cast<unsigned char>(c));
        h *= 0x100000001b3ULL;
    }
    return h;
}


/* Case-insensitive ASCII compare of a[ai..] against a lowercase literal. */
bool icase_literal_at(std::string_view a, size_t ai, std::string_view lower) {
    if (ai + lower.size() > a.size()) return false;
    for (size_t k = 0; k < lower.size(); ++k) {
        const char c = a[ai + k];
        const char l = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (l != lower[k]) return false;
    }
    return true;
}

std::string trim(std::string_view s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && is_space(s[b])) ++b;
    while (e > b && is_space(s[e - 1])) --e;
    return std::string(s.substr(b, e - b));
}

/* Escapes a value for embedding in a single-line JSON string literal
 * (metadata_json).  Control bytes become \u00XX; UTF-8 passes through. */
std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char raw : s) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(raw);
                }
        }
    }
    return out;
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

/* Automated headless dispatch / cron monitor classifier for agent prompts.
 * It only tags the record kind (auto_dispatch / cron_monitor / message); a
 * prompt is never dropped or rewritten because of it.  Distinguishing the
 * 12,699 LH2 dispatches from 2,207 human prompts is what makes project memory
 * readable. */
std::string classify_agent_prompt(std::string_view text) {
    static constexpr std::string_view kDispatchPrefixes[] = {
        "Execute the attached task brief", "Read the attached architectural brief",
        "You are a cloud engineering lane", "Execute bounded slice",
        "You are executing Lane"};
    for (const auto prefix : kDispatchPrefixes) {
        if (starts_with(text, prefix)) return "auto_dispatch";
    }
    if (text.find("CHECK 1/") != std::string_view::npos ||
        text.find("scheduled monitor") != std::string_view::npos ||
        starts_with(text, "[CRON")) {
        return "cron_monitor";
    }
    return "message";
}

/* ------------------------------------------------------------------ schema  */

std::vector<std::string> tables_of(sqlite3* db) {
    std::vector<std::string> out;
    StmtHandle st = prepare(
        db, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name");
    while (step_row(st.get())) out.push_back(col_text(st.get(), 0));
    return out;
}

std::vector<std::string> columns_of(sqlite3* db, const std::string& table) {
    std::vector<std::string> out;
    StmtHandle st = prepare(db, "PRAGMA table_info(" + quote_ident(table) + ")");
    while (step_row(st.get())) out.push_back(col_text(st.get(), 1));
    return out;
}

int index_of(const std::vector<std::string>& cols, const std::vector<std::string>& names) {
    for (const auto& want : names) {
        for (size_t i = 0; i < cols.size(); ++i) {
            if (lower_ascii(cols[i]) == want) return static_cast<int>(i);
        }
    }
    return -1;
}

int pick_text_col(const std::vector<std::string>& cols) {
    static const std::vector<std::string> kNames = {
        "text",   "content", "body",     "message", "prompt", "data",
        "payload_json", "item_json", "input", "output", "transcript"};
    return index_of(cols, kNames);
}

int pick_role_col(const std::vector<std::string>& cols) {
    static const std::vector<std::string> kNames = {"role", "type", "author", "sender",
                                                    "message_role", "speaker"};
    return index_of(cols, kNames);
}

int pick_session_col(const std::vector<std::string>& cols) {
    static const std::vector<std::string> kNames = {
        "session_id", "session", "thread_id", "conversation_id", "chat_id", "dialog_id",
        "conversation", "thread"};
    return index_of(cols, kNames);
}

int pick_ts_col(const std::vector<std::string>& cols) {
    static const std::vector<std::string> kNames = {
        "ts",           "timestamp",    "time_created", "created_at", "created_at_ms",
        "created",      "time",         "updated_at",   "source_created_at",
        "source_updated_at", "mtime"};
    return index_of(cols, kNames);
}

int pick_path_col(const std::vector<std::string>& cols) {
    static const std::vector<std::string> kNames = {
        "cwd", "directory", "worktree", "project_path", "path",
        "root", "project_root", "repo_path", "workspace"};
    return index_of(cols, kNames);
}

int pick_id_col(const std::vector<std::string>& cols) {
    static const std::vector<std::string> kNames = {
        "session_id", "thread_id", "id", "conversation_id", "chat_id", "project_id"};
    return index_of(cols, kNames);
}

bool has_name_hint(const std::string& table) {
    const std::string t = lower_ascii(table);
    for (const char* w : {"message", "part", "item", "history", "timeline", "ledger",
                          "conversation", "chat", "event"}) {
        if (t.find(w) != std::string::npos) return true;
    }
    return false;
}

bool is_json_col(const std::string& name) {
    const std::string n = lower_ascii(name);
    return n == "data" || n == "payload_json" || n == "item_json" || n == "json" ||
           n == "payload";
}

/* --------------------------------------------------------------- json field */

int hex_digit(char c) {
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

/* Parses a JSON string that starts at `json[i] == '"'`.  Returns the index just
 * past the closing quote, or npos when the string is unterminated. */
size_t parse_json_string(std::string_view json, size_t i, std::string* out) {
    if (i >= json.size() || json[i] != '"') return std::string_view::npos;
    ++i;
    std::string v;
    while (i < json.size()) {
        const char c = json[i++];
        if (c == '"') {
            *out = std::move(v);
            return i;
        }
        if (c != '\\') {
            v.push_back(c);
            continue;
        }
        if (i >= json.size()) break;
        const char e = json[i++];
        switch (e) {
            case '"': v.push_back('"'); break;
            case '\\': v.push_back('\\'); break;
            case '/': v.push_back('/'); break;
            case 'b': v.push_back('\b'); break;
            case 'f': v.push_back('\f'); break;
            case 'n': v.push_back('\n'); break;
            case 'r': v.push_back('\r'); break;
            case 't': v.push_back('\t'); break;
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
                append_utf8(v, cp);
                break;
            }
            default: v.push_back(e); break;
        }
    }
    return std::string_view::npos;
}

bool json_string_field(std::string_view json, std::string_view key, std::string* out) {
    const std::string pat = "\"" + std::string(key) + "\"";
    size_t pos            = 0;
    while ((pos = json.find(pat, pos)) != std::string_view::npos) {
        size_t i = pos + pat.size();
        while (i < json.size() && is_space(json[i])) ++i;
        if (i >= json.size() || json[i] != ':') {
            pos = i;
            continue;
        }
        ++i;
        while (i < json.size() && is_space(json[i])) ++i;
        const size_t end = parse_json_string(json, i, out);
        if (end != std::string_view::npos) return true;
        pos = i;
    }
    return false;
}

/* Same as json_string_field but ONLY a key at the top level of a JSON object.
 * Nested tool-call payloads repeat keys like "type"/"content"/"text"; deep
 * matching pulled that tool output into conversation records. */
bool json_top_level_string_field(std::string_view json, std::string_view key,
                                 std::string* out) {
    const std::string pat = "\"" + std::string(key) + "\"";
    int depth             = 0;
    bool in_str           = false;
    bool esc              = false;
    size_t i              = 0;
    while (i < json.size()) {
        const char c = json[i];
        if (in_str) {
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                in_str = false;
            }
            ++i;
            continue;
        }
        if (c == '"') {
            if (depth == 1 && json.compare(i, pat.size(), pat) == 0) {
                size_t j = i + pat.size();
                while (j < json.size() && is_space(json[j])) ++j;
                if (j < json.size() && json[j] == ':') {
                    ++j;
                    while (j < json.size() && is_space(json[j])) ++j;
                    const size_t end = parse_json_string(json, j, out);
                    if (end != std::string_view::npos) return true;
                }
            }
            in_str = true;
            ++i;
            continue;
        }
        if (c == '{' || c == '[') {
            ++depth;
        } else if (c == '}' || c == ']') {
            --depth;
        }
        ++i;
    }
    return false;
}

/* Every string value for `key`, in document order.  Used for JSONL records
 * whose payload nests content parts (e.g. `[{"type":"text","text":"..."}]`). */
std::vector<std::string> json_string_values(std::string_view json, std::string_view key) {
    std::vector<std::string> out;
    const std::string pat = "\"" + std::string(key) + "\"";
    size_t pos            = 0;
    while ((pos = json.find(pat, pos)) != std::string_view::npos) {
        size_t i = pos + pat.size();
        while (i < json.size() && is_space(json[i])) ++i;
        if (i >= json.size() || json[i] != ':') {
            pos = i;
            continue;
        }
        ++i;
        while (i < json.size() && is_space(json[i])) ++i;
        std::string v;
        const size_t end = parse_json_string(json, i, &v);
        if (end != std::string_view::npos) {
            out.push_back(std::move(v));
            pos = end;
        } else {
            pos = i;
        }
    }
    return out;
}

std::string first_text_field(std::string_view json,
                             const std::vector<std::string_view>& keys) {
    for (const auto k : keys) {
        std::string v;
        if (json_string_field(json, k, &v) && !v.empty()) return v;
    }
    return {};
}

/* --------------------------------------------------------------- redaction */

bool is_token_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '-' ||
           c == '.' || c == '=' || c == '+' || c == '/' || c == '~';
}

std::string redact_private_keys(std::string_view in) {
    static const std::string kMarker = "[REDACTED:private_key]";
    std::string s(in);
    size_t pos = 0;
    for (;;) {
        const size_t b = s.find("-----BEGIN", pos);
        if (b == std::string::npos) break;
        const size_t pk = s.find("PRIVATE KEY", b);
        if (pk == std::string::npos) break;
        const size_t e = s.find("-----END", pk);
        size_t endpos = s.size();
        if (e != std::string::npos) {
            const size_t dash = s.find("-----", e + 8);
            endpos = dash == std::string::npos ? s.size() : dash + 5;
        }
        s.replace(b, endpos - b, kMarker);
        pos = b + kMarker.size();
    }
    return s;
}

/* Prefix-scanned credential redaction, single pass O(n).  Each prefix is
 * matched at the current byte and its token run consumed once; a failed
 * minimum-length check falls through to copying the byte, so there is no
 * rescan.  Covers AWS, SubQ, OpenAI-style `sk-`, GitHub (`ghp_`/`gho_`/
 * `github_pat_`), Google (`AIza`) and Slack (`xox[baprs]-`) tokens. */
std::string redact_prefixed_keys(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    size_t i = 0;
    auto token_end = [&](size_t from) {
        size_t j = from;
        while (j < in.size() && (std::isalnum(static_cast<unsigned char>(in[j])) != 0 ||
                                 in[j] == '_' || in[j] == '-')) {
            ++j;
        }
        return j;
    };
    auto redact_prefix = [&](std::string_view prefix, size_t min_tail,
                            std::string_view marker) -> bool {
        if (in.compare(i, prefix.size(), prefix) != 0) return false;
        const size_t j = token_end(i + prefix.size());
        if (j - (i + prefix.size()) < min_tail) return false;
        out.append(marker);
        i = j;
        return true;
    };
    while (i < in.size()) {
        if (redact_prefix("AKIA", 12, "[REDACTED:aws_key]")) continue;
        if (redact_prefix("subq_", 6, "[REDACTED:subq_key]")) continue;
        if (redact_prefix("ghp_", 8, "[REDACTED:github_token]")) continue;
        if (redact_prefix("gho_", 8, "[REDACTED:github_token]")) continue;
        if (redact_prefix("github_pat_", 8, "[REDACTED:github_token]")) continue;
        if (redact_prefix("AIza", 8, "[REDACTED:google_key]")) continue;
        if (redact_prefix("xoxb-", 8, "[REDACTED:slack_token]")) continue;
        if (redact_prefix("xoxp-", 8, "[REDACTED:slack_token]")) continue;
        if (redact_prefix("xoxa-", 8, "[REDACTED:slack_token]")) continue;
        if (redact_prefix("xoxr-", 8, "[REDACTED:slack_token]")) continue;
        if (redact_prefix("xoxs-", 8, "[REDACTED:slack_token]")) continue;
        if (redact_prefix("sk-", 8, "[REDACTED:api_key]")) continue;
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

/* Inline conversational credentials: `sudo is <tok>`, `sudo password is
 * <tok>` and `sudo: <tok>` (caught in the Codex forensic audit).  Single pass,
 * case-insensitive, O(n). */
std::string redact_inline_credentials(std::string_view in) {
    static constexpr std::string_view kMarker = "[REDACTED:credential]";
    std::string out;
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        size_t pfx = 0;
        if (icase_literal_at(in, i, "sudo password is ")) {
            pfx = 17;
        } else if (icase_literal_at(in, i, "sudo is ")) {
            pfx = 8;
        } else if (icase_literal_at(in, i, "sudo:")) {
            pfx = 5;
        }
        if (pfx != 0) {
            out.append(in.data() + i, pfx);
            size_t j = i + pfx;
            while (j < in.size() && (in[j] == ' ' || in[j] == '\t' || in[j] == ':' ||
                                     in[j] == '=')) {
                ++j;
            }
            const size_t b = j;
            while (j < in.size() && is_token_char(in[j])) ++j;
            if (j > b) {
                out += kMarker;
                i = j;
                continue;
            }
        }
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

/* Single pass, O(n).  The previous version re-lowercased the whole string on
 * every match, which is O(k*n) for k bearer tokens. */
std::string redact_bearer(std::string_view in) {
    static constexpr std::string_view kBearer = "bearer";
    static constexpr std::string_view kMarker = "[REDACTED:bearer]";
    std::string out;
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size()) {
        if (icase_literal_at(in, i, kBearer)) {
            size_t j = i + kBearer.size();
            while (j < in.size() && (in[j] == ' ' || in[j] == '\t')) ++j;
            const size_t b = j;
            while (j < in.size() && is_token_char(in[j])) ++j;
            if (j - b >= 8) {
                out += kMarker;
                i = j;
                continue;
            }
        }
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

bool valid_env_key(const std::string& key) {
    if (key.empty()) return false;
    const unsigned char first = static_cast<unsigned char>(key[0]);
    if (std::isalpha(first) == 0 && key[0] != '_') return false;
    for (const char c : key) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) == 0 && c != '_' && c != '.' && c != '-') return false;
    }
    return true;
}

std::string redact_env_line(std::string_view line) {
    const size_t eq = line.find('=');
    if (eq == std::string_view::npos) return std::string(line);
    const std::string key = trim(line.substr(0, eq));
    if (!valid_env_key(key)) return std::string(line);
    std::string up = key;
    for (char& c : up) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    bool sensitive = false;
    for (const char* w : {"KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL",
                         "PRIVATE", "AUTH"}) {
        if (up.find(w) != std::string::npos) {
            sensitive = true;
            break;
        }
    }
    if (!sensitive) return std::string(line);

    size_t v = eq + 1;
    while (v < line.size() && (line[v] == ' ' || line[v] == '\t' || line[v] == '"' ||
                              line[v] == '\'')) {
        ++v;
    }
    size_t ve = v;
    while (ve < line.size() && line[ve] != ' ' && line[ve] != '\t' && line[ve] != '"' &&
           line[ve] != '\'' && line[ve] != '#') {
        ++ve;
    }
    if (ve == v) return std::string(line);
    if (line.substr(v, ve - v).rfind("[REDACTED:", 0) == 0) return std::string(line);

    std::string out(line.substr(0, v));
    out += "[REDACTED:env]";
    out += line.substr(ve);
    return out;
}

std::string redact_env(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    size_t start = 0;
    for (;;) {
        const size_t nl = in.find('\n', start);
        const std::string_view line =
            nl == std::string_view::npos ? in.substr(start) : in.substr(start, nl - start);
        out += redact_env_line(line);
        if (nl == std::string_view::npos) break;
        out.push_back('\n');
        start = nl + 1;
    }
    return out;
}

/* Antigravity/VS Code `state.vscdb` UI-sync keys: large protobuf UI state
 * blobs, not conversation (Plan 30 item 23).  They are reported as typed
 * NODATA and never scraped.  Every other non-JSON value in the same store is
 * agent state and still takes the base64/protobuf decode path. */
bool is_vscdb_ui_sync_key(std::string_view key) {
    static constexpr std::string_view kUiSyncKeys[] = {
        "agentManagerInitState", "artifactReview", "trajectorySummaries"};
    for (const auto needle : kUiSyncKeys) {
        if (key.find(needle) != std::string_view::npos) return true;
    }
    return false;
}

/* Antigravity/VS Code `state.vscdb` ItemTable keys that hold credentials.
 * Matching is a case-insensitive substring, so `antigravityAuth`,
 * `github.oauth`, `sessionToken` and friends are all denied before their
 * value is ever read. */
bool is_denied_vscdb_key(std::string_view key) {
    static constexpr std::string_view kDenied[] = {"auth",  "token",      "oauth", "secret",
                                                   "cookie", "password",  "credential"};
    for (const auto needle : kDenied) {
        for (size_t i = 0; i + needle.size() <= key.size(); ++i) {
            if (icase_literal_at(key, i, needle)) return true;
        }
    }
    return false;
}

/* Antigravity wraps human prompts in <USER_REQUEST>...</USER_REQUEST> and
 * appends an <ADDITIONAL_METADATA> block.  Unwrapping removes 48.1% of the
 * stored bytes and lets hashing/dedupe see the operator's own words. */
std::string unwrap_antigravity_user_request(std::string_view raw) {
    std::string_view work = raw;
    const size_t meta     = work.find("<ADDITIONAL_METADATA>");
    if (meta != std::string_view::npos) work = work.substr(0, meta);
    static constexpr std::string_view kOpen  = "<USER_REQUEST>";
    static constexpr std::string_view kClose = "</USER_REQUEST>";
    const size_t a = work.find(kOpen);
    if (a != std::string_view::npos) {
        const size_t b = work.find(kClose, a + kOpen.size());
        work = b == std::string_view::npos ? work.substr(a + kOpen.size())
                                          : work.substr(a + kOpen.size(), b - (a + kOpen.size()));
    }
    return trim(work);
}

/* Codex prepends an open-tabs/IDE block to 49.5% of userMessages:
 *   # Context from my IDE setup:
 *   ...
 *   ## My request for Codex:
 *   <the real prompt>
 * The header is returned separately so the caller can preserve it without
 * mixing it into project memory. */
struct SplitCodexPrompt {
    std::string clean_request;
    std::string stripped_ide_header;
};

SplitCodexPrompt split_codex_ide_header(std::string_view raw) {
    static constexpr std::string_view kIdeStart = "# Context from my IDE setup:";
    static constexpr std::string_view kReqMark  = "## My request for Codex:";
    if (raw.substr(0, kIdeStart.size()) == kIdeStart) {
        const size_t pos = raw.find(kReqMark);
        if (pos != std::string_view::npos) {
            return {trim(raw.substr(pos + kReqMark.size())), std::string(raw.substr(0, pos))};
        }
    }
    return {std::string(raw), {}};
}

/* -------------------------------------------------------------- extraction */

std::string normalize_role(const std::string& raw) {
    const std::string r = lower_ascii(trim(raw));
    if (r.empty()) return "unknown";
    if (r.find("user") != std::string::npos || r.find("human") != std::string::npos) return "user";
    if (r.find("assistant") != std::string::npos || r.find("model") != std::string::npos ||
        r == "ai") {
        return "assistant";
    }
    if (r.find("system") != std::string::npos) return "system";
    if (r.find("developer") != std::string::npos) return "system"; /* Codex */
    if (r.find("tool") != std::string::npos) return "tool";
    return r;
}

/* A short standalone marker ("user", "assistant", ...) sets the role context
 * for the strings that follow it inside a flattened protobuf walk. */
std::string marker_role(const std::string& raw) {
    if (raw.size() > 24) return {};
    const std::string r = normalize_role(raw);
    if (r == "user" || r == "assistant" || r == "system" || r == "tool") return r;
    return {};
}

/* Strong prose classification for a string decoded out of a protobuf blob.
 * Deliberately stricter than "has a space":
 *   - at least 40 bytes and 4 whitespace-separated word tokens;
 *   - mostly letters (letters >= 50%), few digits (<= 20%), no giant id/blob
 *     token (no token >= 48 bytes);
 *   - not path/URL/JSON/code shaped (leading / { [ < ( -, "://", backticks);
 *   - sentence structure: a terminator (. ? ! : newline) or >= 8 tokens;
 *   - rejects path-heavy strings with fewer than 8 tokens.
 * This is a classifier, not a validator; transcript matches are the stronger
 * evidence and are always kept. */
bool strong_prose(const std::string& s) {
    if (s.size() < 40 || s.size() > 64u * 1024) return false;
    const char f = s.front();
    if (f == '/' || f == '{' || f == '[' || f == '<' || f == '(' || f == '-' || f == '"') {
        return false;
    }
    if (s.find("://") != std::string::npos) return false;
    if (s.find("```") != std::string::npos) return false;

    size_t tokens = 0, spaces = 0, letters = 0, digits = 0, longest = 0, cur = 0;
    bool in_token = false;
    for (const char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isspace(u) != 0) {
            ++spaces;
            if (in_token) {
                ++tokens;
                longest = std::max(longest, cur);
                cur = 0;
                in_token = false;
            }
            continue;
        }
        in_token = true;
        ++cur;
        if (std::isalpha(u) != 0) ++letters;
        else if (std::isdigit(u) != 0) ++digits;
    }
    if (in_token) {
        ++tokens;
        longest = std::max(longest, cur);
    }
    if (tokens < 4 || spaces < 3) return false;
    if (letters * 2 < s.size()) return false;
    if (digits * 5 > s.size()) return false;
    if (longest >= 48) return false;
    const bool terminator = s.find('.') != std::string::npos ||
                            s.find('?') != std::string::npos ||
                            s.find('!') != std::string::npos ||
                            s.find(':') != std::string::npos ||
                            s.find('\n') != std::string::npos;
    if (!terminator && tokens < 8) return false;
    if (std::count(s.begin(), s.end(), '/') >= 3 && tokens < 8) return false;
    return true;
}

/* Unit normalization for a raw epoch value.  The 19-digit nanosecond stamps
 * (Antigravity's conversations_fts.last_modified_time) used to be treated as
 * milliseconds and rendered as year 58,000.  Magnitude wins over the column
 * name: a column labelled `_ms` can still hold nanoseconds. */
int64_t normalize_ts_ms(int64_t raw) noexcept {
    if (raw <= 0) return 0;
    if (raw >= 100000000000000000LL) return raw / 1000000LL; /* nanoseconds -> ms */
    if (raw >= 100000000000000LL) return raw / 1000LL;       /* microseconds -> ms */
    if (raw >= 1000000000000LL) return raw;                  /* milliseconds */
    return raw * 1000LL;                                     /* seconds -> ms */
}

int64_t normalize_ts(double v, const std::string& col) {
    if (!(v > 0.0)) return 0;
    const int64_t raw = static_cast<int64_t>(v);
    /* Sub-second / sub-epoch values: a `_ms`-named column keeps its unit. */
    if (raw < 1000000000000LL) {
        const std::string c = lower_ascii(col);
        if (c.find("_ms") != std::string::npos || c.find("millis") != std::string::npos) {
            return raw;
        }
    }
    return normalize_ts_ms(raw);
}

std::string normalize_root(std::string p) {
    p = trim(p);
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}

/* A JSON blob is never returned verbatim: tool payloads, metadata envelopes
 * and base64-ish state would otherwise be folded into project memory as if
 * they were prose (and held in RAM).  When no text field can be extracted the
 * result is empty, which callers record as a typed skip - not a raw dump. */
std::string extract_text(sqlite3_stmt* st, int col, const std::string& col_name) {
    const std::string raw = col_text(st, col);
    const std::string t   = trim(raw);
    const bool json_shaped = !t.empty() && (t.front() == '{' || t.front() == '[');
    if (!is_json_col(col_name) && !json_shaped) return raw;
    if (!json_shaped) return {};
    return first_text_field(raw, {"text", "content", "body", "message", "prompt",
                                  "input", "output"});
}

constexpr size_t kMaxTextBytes = 1u << 20;

std::string cap_text(std::string text) {
    if (text.size() <= kMaxTextBytes) return text;
    text.resize(kMaxTextBytes);
    text += "\n[TRUNCATED]";
    return text;
}

std::string canonical(const std::string& p) {
    std::error_code ec;
    const fs::path c = fs::weakly_canonical(fs::path(p), ec);
    if (ec || c.empty()) return p;
    return c.string();
}

/* True when `child` is `root` or lives below it.  Both must already be
 * canonical.  The separator check keeps "/a/bc" from counting as "/a/b". */
bool path_within(const std::string& child, const std::string& root) {
    if (root.empty() || child.empty()) return false;
    if (child == root) return true;
    if (child.size() <= root.size()) return false;
    if (child.compare(0, root.size(), root) != 0) return false;
    return root.back() == '/' || child[root.size()] == '/';
}

/* ------------------------------------------------------------ ingest bounds */
/* Unbounded external input is a systems defect: one operator store can be
 * many GB and hold millions of rows, and a research cycle must never stall on
 * it.  Every source is read under an explicit budget, enforced WHILE streaming
 * (never after the fact):
 *
 *   CYBER_AGENT_DB_MAX_ROWS            default 1,000,000 handled rows/source
 *   CYBER_AGENT_DB_MAX_BYTES           default 1 GiB of selected payload/source
 *   CYBER_AGENT_DB_MAX_DISCOVER_BYTES  default 16 GiB: discovery refuses to even
 *                                     open a larger file (size probe)
 *   CYBER_INGEST_MAX_DB_BYTES          default 2 GiB: hard cap on ONE source
 *                                     file's size.  Checked by discovery AND
 *                                     by ingest (an explicitly named source
 *                                     cannot bypass it), before the file is
 *                                     opened.  A refusal is the typed
 *                                     `NODATA:source-too-large:<path>:<bytes>>=<cap>`
 *                                     and writes zero rows.
 *
 * An unset or invalid value uses the default; an explicit 0 disables that one
 * limit.  A refusal is always typed NODATA (`NODATA:agent-db:row-bound:<n>` /
 * `NODATA:agent-db:byte-bound:<n>`), recorded on the source, never a silent
 * truncation.  The watermark only advances over rows that were handled, so the
 * next run resumes exactly after the last handled row. */
struct IngestLimits {
    int64_t max_rows            = 1000000;
    int64_t max_bytes           = 1LL << 30;
    int64_t max_discover_bytes  = 16LL << 30;
    int64_t max_source_bytes    = 2LL << 30;
};

int64_t env_limit(const char* name, int64_t fallback) {
    const char* raw = std::getenv(name);
    if (raw == nullptr || raw[0] == '\0') return fallback;
    char* end = nullptr;
    const long long v = std::strtoll(raw, &end, 10);
    if (end == raw || v < 0) return fallback;
    return static_cast<int64_t>(v);
}

IngestLimits ingest_limits() {
    IngestLimits l;
    l.max_rows           = env_limit("CYBER_AGENT_DB_MAX_ROWS", l.max_rows);
    l.max_bytes          = env_limit("CYBER_AGENT_DB_MAX_BYTES", l.max_bytes);
    l.max_discover_bytes = env_limit("CYBER_AGENT_DB_MAX_DISCOVER_BYTES",
                                     l.max_discover_bytes);
    l.max_source_bytes   = env_limit("CYBER_INGEST_MAX_DB_BYTES", l.max_source_bytes);
    return l;
}

/* The one spelling of the over-cap refusal, shared by discovery and ingest. */
std::string source_too_large(const std::string& path, int64_t bytes, int64_t cap) {
    return "NODATA:source-too-large:" + path + ":" + std::to_string(bytes) + ">=" +
           std::to_string(cap);
}

/* One source's streaming budget.  `admit` is called BEFORE a row is handled
 * and before its watermark is advanced; on refusal the row is left for the
 * next run.  At least one row is always admitted so a single oversized row
 * cannot wedge a source forever. */
struct SourceBudget {
    IngestLimits lim;
    int64_t      rows    = 0;
    int64_t      bytes   = 0;
    std::string  refusal;

    explicit SourceBudget(IngestLimits l = ingest_limits()) : lim(l) {}

    bool admit(size_t row_bytes) {
        if (!refusal.empty()) return false;
        if (rows > 0) {
            if (lim.max_rows > 0 && rows >= lim.max_rows) {
                refusal = "NODATA:agent-db:row-bound:" + std::to_string(lim.max_rows);
                return false;
            }
            if (lim.max_bytes > 0 &&
                bytes + static_cast<int64_t>(row_bytes) > lim.max_bytes) {
                refusal = "NODATA:agent-db:byte-bound:" + std::to_string(lim.max_bytes);
                return false;
            }
        }
        ++rows;
        bytes += static_cast<int64_t>(row_bytes);
        return true;
    }
    bool refused() const { return !refusal.empty(); }
};

std::string iso_utc(int64_t ts_ms) {
    if (ts_ms <= 0) return "unknown-time";
    const std::time_t secs = static_cast<std::time_t>(ts_ms / 1000);
    std::tm tm{};
    if (gmtime_r(&secs, &tm) == nullptr) return "unknown-time";
    char buf[32];
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) return "unknown-time";
    return std::string(buf);
}

/* ISO-8601 (or SQLite `YYYY-MM-DD HH:MM:SS`) to epoch milliseconds.  Returns 0
 * when the value is not a recognizable timestamp. */
int64_t parse_timestamp_ms(std::string_view raw) {
    const std::string s = trim(raw);
    if (s.empty()) return 0;
    bool numeric = true;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (!(std::isdigit(static_cast<unsigned char>(c)) != 0 || c == '.' || c == '-' ||
              (i == 0 && (c == '+')))) {
            numeric = false;
            break;
        }
    }
    if (numeric) {
        try {
            const double v = std::stod(s);
            if (!(v > 0.0)) return 0;
            return normalize_ts_ms(static_cast<int64_t>(v));
        } catch (...) {
            return 0;
        }
    }
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
    if (std::sscanf(s.c_str(), "%4d-%2d-%2d%*c%2d:%2d:%2d", &y, &mo, &d, &h, &mi, &se) != 6) {
        return 0;
    }
    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon  = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min  = mi;
    tm.tm_sec  = se;
    const std::time_t t = timegm(&tm);
    if (t <= 0) return 0;
    return static_cast<int64_t>(t) * 1000;
}

bool looks_absolute_path(const std::string& p) {
    return !p.empty() && p.front() == '/';
}

std::string url_decode(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size()) {
            const int hi = hex_digit(in[i + 1]);
            const int lo = hex_digit(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

/* Extracts the first workspace path from a VS Code `workspace_uris` JSON array
 * (e.g. `["file:///home/u/repo"]`).  Returns "" when nothing path-shaped. */
std::string project_from_workspace_uris(std::string_view json) {
    std::string first;
    if (!json_string_field(json, "folderUri", &first) && json.find('[') != std::string_view::npos) {
        const size_t q = json.find('"');
        if (q != std::string_view::npos) {
            const size_t e = json.find('"', q + 1);
            if (e != std::string_view::npos) first = std::string(json.substr(q + 1, e - q - 1));
        }
    }
    if (first.rfind("file://", 0) == 0) first.erase(0, 7);
    first = url_decode(first);
    if (!looks_absolute_path(first)) return {};
    return normalize_root(first);
}

/* Visits every balanced `{...}` object in a JSON blob without a full parser.
 * String state and escapes are respected, so braces inside text never split an
 * object.  Nested objects are visited too; callers filter on field presence. */
template <typename F>
void for_each_json_object(std::string_view json, F&& fn) {
    std::vector<size_t> stack;
    bool in_str = false;
    bool esc    = false;
    for (size_t i = 0; i < json.size(); ++i) {
        const char c = json[i];
        if (in_str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') {
            in_str = true;
        } else if (c == '{') {
            stack.push_back(i);
        } else if (c == '}' && !stack.empty()) {
            const size_t start = stack.back();
            stack.pop_back();
            fn(json.substr(start, i - start + 1));
        }
    }
}

/* Conversation UUID from a `brain/<uuid>/.system_generated/logs/...` path. */
std::string conversation_id_from_path(const std::string& path) {
    const std::string marker = "/brain/";
    const size_t p          = path.find(marker);
    if (p == std::string::npos) return {};
    const size_t b = p + marker.size();
    const size_t e = path.find('/', b);
    if (e == std::string::npos) return {};
    return path.substr(b, e - b);
}

/* Codex rollout files are named `rollout-<timestamp>-<uuid>.jsonl[.zst]`; the
 * trailing UUID is the session id when no `session_meta` record is present. */
std::string session_id_from_path(const std::string& path) {
    std::string name = fs::path(path).filename().string();
    for (const char* suffix : {".jsonl", ".zst"}) {
        if (ends_with(name, suffix)) {
            name.resize(name.size() - std::string(suffix).size());
            break;
        }
    }
    if (name.size() < 36) return {};
    const std::string tail = name.substr(name.size() - 36);
    for (size_t i = 0; i < tail.size(); ++i) {
        const char c = tail[i];
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash) {
            if (c != '-') return {};
        } else if (std::isxdigit(static_cast<unsigned char>(c)) == 0) {
            return {};
        }
    }
    return tail;
}

/* Antigravity keeps `conversations/<id>.db` next to
 * `brain/<id>/.system_generated/logs/transcript_full.jsonl` (preferred) or the
 * bounded `transcript.jsonl`.  Returns "" when the layout does not match
 * (never guesses). */
std::string transcript_for_conversation_db(const std::string& db_path) {
    const fs::path db(db_path);
    const fs::path dir = db.parent_path();
    if (dir.filename() != "conversations") return {};
    const std::string cid = db.stem().string();
    if (cid.empty()) return {};
    const fs::path logs =
        dir.parent_path() / "brain" / cid / ".system_generated" / "logs";
    std::error_code ec;
    const fs::path full = logs / "transcript_full.jsonl";
    if (fs::is_regular_file(full, ec) && !ec) return full.string();
    return (logs / "transcript.jsonl").string();
}

/* Codex fork rollouts are named `<parent_uuid>_<fork_uuid>.jsonl[.zst]`.
 * Returns the parent uuid embedded before the underscore ("" when the name
 * does not follow that shape). */
std::string fork_parent_from_filename(const std::string& path) {
    std::string name = fs::path(path).filename().string();
    for (const char* suffix : {".jsonl", ".zst"}) {
        if (ends_with(name, suffix)) {
            name.resize(name.size() - std::string(suffix).size());
            break;
        }
    }
    const size_t us = name.rfind('_');
    if (us == std::string::npos || us < 36) return {};
    const std::string parent = name.substr(us - 36, 36);
    for (size_t i = 0; i < parent.size(); ++i) {
        const char c    = parent[i];
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash) {
            if (c != '-') return {};
        } else if (std::isxdigit(static_cast<unsigned char>(c)) == 0) {
            return {};
        }
    }
    return parent;
}

/* Bounded transcript read.  The transcript is only a cross-check for decoded
 * strings, so a multi-GB file must not be materialized in RAM: at most
 * kMaxTranscriptBytes is kept, and `*truncated` tells the caller to record the
 * cut as typed NODATA (the kept prefix is still usable for matching). */
constexpr size_t kMaxTranscriptBytes = 64u << 20;

bool read_text_file(const std::string& path, std::string* out, bool* truncated) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out->clear();
    *truncated = false;
    char buf[1 << 16];
    while (in && out->size() < kMaxTranscriptBytes) {
        const size_t want = std::min(sizeof(buf), kMaxTranscriptBytes - out->size());
        in.read(buf, static_cast<std::streamsize>(want));
        const size_t got = static_cast<size_t>(in.gcount());
        if (got == 0) break;
        out->append(buf, got);
    }
    if (in && out->size() >= kMaxTranscriptBytes) {
        *truncated = in.peek() != std::char_traits<char>::eof();
    }
    return true;
}

/* Bounded line reader for JSONL sources: keeps at most `max` bytes of one line
 * and drains the rest so the stream stays line-aligned.  A single multi-GB
 * line cannot grow RSS; `*truncated` lets the caller type the drop. */
bool read_line_bounded(std::istream& in, std::string* out, size_t max, bool* truncated) {
    out->clear();
    *truncated = false;
    if (!in) return false;
    char buf[1 << 16];
    bool any = false;
    for (;;) {
        in.getline(buf, sizeof(buf));
        size_t     got       = static_cast<size_t>(in.gcount());
        const bool delimiter = !in.fail(); /* getline succeeded: delimiter found */
        if (delimiter && got > 0) --got;   /* gcount includes the delimiter */
        if (got > 0) {
            any               = true;
            const size_t room = max > out->size() ? max - out->size() : 0;
            if (got <= room) {
                out->append(buf, got);
            } else {
                out->append(buf, room);
                *truncated = true;
            }
        }
        if (in.eof()) return any || delimiter;
        if (in.fail()) {
            /* Buffer filled without a delimiter: the same logical line continues. */
            in.clear(in.rdstate() & ~std::ios::failbit);
            continue;
        }
        return true; /* delimiter consumed */
    }
}

bool is_fts_shadow(const std::string& table) {
    const std::string t = lower_ascii(table);
    for (const char* suffix : {"_data", "_idx", "_content", "_docsize", "_config"}) {
        if (ends_with(t, suffix)) return true;
    }
    return false;
}

bool has_table(const std::vector<std::string>& tables, const char* name) {
    return std::find(tables.begin(), tables.end(), name) != tables.end();
}

/* OpenCode v2 conversation schema, detected structurally (never by file
 * name): session_v2 holds attribution, session_message/session_part hold the
 * payloads; `project` carries the worktree when present.  session_message +
 * session_v2 are the irreducible core - a database missing project or
 * session_part still takes the dedicated adapter (with LEFT JOINs) instead of
 * falling into the generic column scanner, whose first-text-field probe pulls
 * tool/metadata JSON envelopes into memory. */
bool is_opencode_v2_schema(const std::vector<std::string>& tables) {
    return has_table(tables, "session_message") && has_table(tables, "session_v2");
}

} // namespace

/* ================================================================ discovery */

namespace {

std::vector<DbSource> discover_impl(const std::vector<std::string>& extra_paths,
                                    bool include_default_roots, std::string* err) {
    std::vector<DbSource> out;
    std::set<std::string> seen;
    std::ostringstream reasons;
    size_t compressed_rollouts = 0;
    const IngestLimits limits  = ingest_limits();

    auto is_sidecar = [](const fs::path& p) {
        const std::string name = p.filename().string();
        return ends_with(name, "-wal") || ends_with(name, "-shm") ||
               p.extension() == ".wal" || p.extension() == ".shm";
    };

    /* `allowed_root` is the directory being walked (empty for a path the
     * operator named explicitly).  A file symlink must resolve inside it, and
     * no file larger than the discovery limit is ever opened. */
    auto add_file = [&](const std::string& name, const fs::path& p,
                        const fs::path& allowed_root) {
        std::error_code ec;
        if (!fs::is_regular_file(p, ec) || ec) return;
        if (is_sidecar(p)) return;
        const std::string ext   = p.extension().string();
        const std::string fname = p.filename().string();
        const std::string full  = p.string();
        /* Codex: logs/memories/queue stores and evidence blobs are telemetry,
         * not conversation.  They are never opened. */
        if (name == "codex" || full.find("/.codex/") != std::string::npos) {
            if (starts_with(fname, "logs_2") || starts_with(fname, "memories_1") ||
                starts_with(fname, "queue_1")) {
                return;
            }
            if (full.find("/evidence/") != std::string::npos) return;
        }
        /* Antigravity paths (also when an explicit path is ingested directly,
         * where `name` is just the file stem): these rules are filename-shape
         * based so discovery is independent of the label. */
        if (fname == "declarative_performance_observer.db") return;
        /* Workspace state is Chromium UI sync state, not conversation, and it
         * carries credentials. */
        if (fname == "state.vscdb" && full.find("/workspaceStorage/") != std::string::npos) {
            return;
        }
        /* transcript_full.jsonl is the primary; the bounded transcript is only
         * a fallback when the full one is absent. */
        if (fname == "transcript.jsonl") {
            const fs::path fullpath = p.parent_path() / "transcript_full.jsonl";
            if (fs::is_regular_file(fullpath, ec) && !ec) return;
        }
        /* conversations/<id>.db is protobuf step payloads; the full JSONL
         * transcript for the same conversation is strictly better.  The
         * bounded transcript alone is not a reason to drop the DB: it is a
         * truncated fallback (Plan 30 item 16). */
        if ((ext == ".db" || ext == ".sqlite") &&
            p.parent_path().filename() == "conversations") {
            const fs::path logs = p.parent_path().parent_path() / "brain" /
                                  p.stem() / ".system_generated" / "logs";
            if (fs::is_regular_file(logs / "transcript_full.jsonl", ec) && !ec) {
                return;
            }
        }
        DbSource::Kind kind = DbSource::Kind::sqlite_db;
        if (ext == ".zst") {
            /* Codex rollout transcripts are zstd-compressed.  The decoded
             * projection lives in thread_history_*.sqlite, so the compressed
             * originals are reported, not silently dropped. */
            ++compressed_rollouts;
            return;
        }
        if (ext == ".jsonl") {
            /* Conversation transcripts only: Antigravity's brain logs (both
             * the bounded transcript and the full one), Codex prompt history
             * and Codex rollout files.  Other JSONL files under these roots
             * are telemetry, not conversation. */
            const std::string file = p.filename().string();
            if (file != "transcript.jsonl" && file != "transcript_full.jsonl" &&
                file != "history.jsonl" && !starts_with(file, "rollout-")) {
                return;
            }
            kind = DbSource::Kind::jsonl_log;
        } else if (ext != ".db" && ext != ".sqlite" && ext != ".sqlite3" && ext != ".vscdb") {
            return;
        }
        if (::access(p.c_str(), R_OK) != 0) {
            reasons << "NODATA:" << name << ":unreadable:" << p.string() << "\n";
            return;
        }
        /* Symlink containment: a link discovered under a root may only point
         * inside that root.  Checked on the resolved path, before any open. */
        if (!allowed_root.empty() && fs::is_symlink(p, ec)) {
            const std::string target = canonical(p.string());
            const std::string root   = canonical(allowed_root.string());
            if (!path_within(target, root)) {
                reasons << "NODATA:" << name << ":symlink-outside-root:" << p.string()
                        << "\n";
                return;
            }
        }
        /* Size probe: an absurdly large store is refused with a typed reason
         * before it is opened (or its schema read). */
        const uintmax_t file_bytes = fs::file_size(p, ec);
        if (!ec && limits.max_discover_bytes > 0 &&
            file_bytes > static_cast<uintmax_t>(limits.max_discover_bytes)) {
            reasons << "NODATA:" << name << ":size-bound:" << file_bytes << ":"
                    << p.string() << "\n";
            return;
        }
        /* Hard per-source cap (CYBER_INGEST_MAX_DB_BYTES, default 2 GiB).  This
         * is the operator-facing hazard bound: one multi-GB external store is
         * never ingested just because it exists. */
        if (!ec && limits.max_source_bytes > 0 &&
            file_bytes > static_cast<uintmax_t>(limits.max_source_bytes)) {
            reasons << source_too_large(full, static_cast<int64_t>(file_bytes),
                                        limits.max_source_bytes)
                    << "\n";
            return;
        }
        const std::string canon = canonical(p.string());
        if (!seen.insert(canon).second) return;
        out.push_back(DbSource{name, canon, kind});
    };

    auto add_dir = [&](const std::string& name, const fs::path& dir, bool recursive) {
        std::error_code ec;
        if (!fs::is_directory(dir, ec) || ec) return;
        if (recursive) {
            fs::recursive_directory_iterator it(dir, ec), end;
            for (; !ec && it != end; it.increment(ec)) {
                if (it->is_directory(ec)) continue;
                add_file(name, it->path(), dir);
            }
        } else {
            fs::directory_iterator it(dir, ec), end;
            for (; !ec && it != end; it.increment(ec)) {
                if (it->is_directory(ec)) continue;
                add_file(name, it->path(), dir);
            }
        }
    };

    const char* home = std::getenv("HOME");
    if (include_default_roots && home != nullptr && home[0] != '\0') {
        const fs::path h(home);
        add_dir("opencode", h / ".config/ai.opencode.desktop.dev/opencode", false);
        add_dir("opencode", h / ".local/share/opencode", false);
        add_dir("codex", h / ".codex/sqlite", false);
        add_dir("codex", h / ".codex", false);
        add_dir("codex", h / ".codex/sessions", true);
        add_dir("codex", h / ".codex/archived_sessions", true);
        add_dir("antigravity", h / ".config/Antigravity", false);
        add_dir("antigravity", h / ".config/Antigravity/Partitions", true);
        add_dir("antigravity", h / ".config/Antigravity/User/globalStorage", false);
        add_dir("antigravity", h / ".config/Antigravity/User/workspaceStorage", true);
        /* The desktop app keeps the actual conversations here (SQLite per
         * conversation plus the summary/FTS index) and the clean JSONL
         * transcripts under brain/<conversation>/.system_generated/logs/. */
        add_dir("antigravity", h / ".gemini/antigravity", false);
        add_dir("antigravity", h / ".gemini/antigravity/conversations", false);
        add_dir("antigravity", h / ".gemini/antigravity/brain", true);
        add_dir("antigravity", h / ".antigravity", true);
        add_dir("antigravity", h / ".cache/Antigravity", true);
    }

    for (const auto& extra : extra_paths) {
        std::error_code ec;
        const fs::path p(extra);
        if (fs::is_directory(p, ec) && !ec) {
            fs::recursive_directory_iterator it(p, ec), end;
            for (; !ec && it != end; it.increment(ec)) {
                if (it->is_directory(ec)) continue;
                add_file(it->path().stem().string(), it->path(), p);
            }
        } else {
            /* Explicitly named file: operator intent, no root to contain it. */
            add_file(p.stem().string(), p, fs::path{});
        }
    }

    std::sort(out.begin(), out.end(), [](const DbSource& a, const DbSource& b) {
        if (a.name != b.name) return a.name < b.name;
        return a.path < b.path;
    });

    if (compressed_rollouts > 0) {
        reasons << "NODATA:codex:rollout-zst-compressed:" << compressed_rollouts << "\n";
    }
    if (err != nullptr) *err = reasons.str();
    return out;
}

} // namespace

std::vector<DbSource> discover_agent_dbs(const std::vector<std::string>& extra_paths,
                                         std::string* err) {
    return discover_impl(extra_paths, true, err);
}

std::vector<DbSource> discover_agent_dbs_at(const std::vector<std::string>& paths,
                                            std::string* err) {
    return discover_impl(paths, false, err);
}

std::vector<std::string> tables(const std::string& path) {
    DbHandle db = open_readonly(path);
    if (!db) return {};
    try {
        return tables_of(db.get());
    } catch (...) {
        return {};
    }
}

std::vector<std::string> columns(const std::string& path, const std::string& table) {
    DbHandle db = open_readonly(path);
    if (!db) return {};
    try {
        return columns_of(db.get(), table);
    } catch (...) {
        return {};
    }
}

/* ================================================================ redaction */

std::string redact_secrets(std::string_view text) {
    std::string s = redact_private_keys(text);
    s = redact_prefixed_keys(s);
    s = redact_bearer(s);
    s = redact_inline_credentials(s);
    s = redact_env(s);
    return s;
}

/* ==================================================================== ingest */

IngestStats ingest(const std::vector<DbSource>& sources, const std::string& out_db,
                   std::string* err) {
    return ingest(sources, out_db, err, nullptr);
}

IngestStats ingest(const std::vector<DbSource>& sources, const std::string& out_db,
                   std::string* err, IngestControl* control_in) {
    IngestStats st;
    st.dbs = sources.size();

    /* Default runs use the process-wide token and the SIGTERM bridge; a caller
     * that passes its own control owns its shutdown integration. */
    IngestControl* control = control_in != nullptr ? control_in : &g_ingest_control;
    IngestSignalBridge signal_bridge(control_in == nullptr);
    const IngestLimits run_limits = ingest_limits();

    const std::string out_canon = canonical(out_db);
    for (const auto& src : sources) {
        if (canonical(src.path) == out_canon) {
            if (err != nullptr) *err = "NODATA:out-db-is-source";
            return st;
        }
    }

    DbHandle db = open_readwrite(out_db);
    if (!db) {
        if (err != nullptr) *err = "NODATA:store-unwritable:" + out_db;
        return st;
    }

    std::set<std::string> nodata;
    std::set<std::string> sessions_seen;
    /* Bounded in-run pre-filters (fixed 16 MiB each).  They used to be
     * unbounded std::set<std::string> holding every full message body - the
     * dominant RSS term on multi-GB agent databases.  They are pre-filters,
     * never the authority: records.sha256 (UNIQUE) decides what persists. */
    constexpr size_t kDedupeBytes = 16u << 20;
    using DedupeMap = cyber::mem::BoundedMap<uint64_t, uint8_t>;
    DedupeMap emitted_keys(DedupeMap::entries_for_bytes(kDedupeBytes));
    DedupeMap decoded_seen(DedupeMap::entries_for_bytes(kDedupeBytes));
    uint64_t  dedupe_tick = 0;
    /* Bounded per-run event log: the last 128 source outcomes / typed reasons.
     * A 7 GB multi-source run must not accumulate one string per event in RSS. */
    struct IngestEvent {
        char      source[48]{};
        char      outcome[64]{};
        long long bytes   = 0;
        size_t    records = 0;
        bool      ok      = true;
    };
    cyber::mem::RingLog<IngestEvent, 4, 32> recent_events;
    auto log_event = [&](const std::string& source, const std::string& outcome, long long bytes,
                         size_t records, bool ok) {
        IngestEvent ev;
        std::snprintf(ev.source, sizeof(ev.source), "%s", source.c_str());
        std::snprintf(ev.outcome, sizeof(ev.outcome), "%s", outcome.c_str());
        ev.bytes   = bytes;
        ev.records = records;
        ev.ok      = ok;
        recent_events.push(std::move(ev));
    };
    /* Bulk-ingest transaction policy: WAL + NORMAL keeps write throughput high
     * without fsync-per-commit, and work is committed every kCommitEvery rows
     * and once per source so a 7 GB source never grows one giant transaction
     * (or one giant rollback journal). */
    constexpr size_t kCommitEvery      = 5000;
    /* Sources at least this large are short-circuited by the ingest watermark.
     * Small stores are always rescanned: that is cheap, and it keeps per-run
     * duplicate accounting exact for callers that re-ingest tiny fixtures. */
    constexpr int64_t kWatermarkMinBytes = 1 << 20;

    bool in_txn            = false;
    size_t rows_since_commit = 0;
    auto begin_txn = [&]() {
        if (!in_txn) {
            exec_sql(db.get(), "BEGIN IMMEDIATE;");
            in_txn = true;
        }
    };
    auto commit_txn = [&]() {
        if (in_txn) {
            exec_sql(db.get(), "COMMIT;");
            in_txn = false;
        }
        /* Reset even when no transaction was open: rows inserted in autocommit
         * mode are already durable, and leaving the counter set made the first
         * explicit batch 5,001 rows instead of 5,000. */
        rows_since_commit = 0;
    };
    auto rollback_txn = [&]() {
        if (in_txn) {
            try {
                exec_sql(db.get(), "ROLLBACK;");
            } catch (...) {
            }
            in_txn = false;
        }
    };

    try {
        /* Durability/throughput policy for a bulk writer: WAL survives a crash
         * without a per-row fsync, NORMAL fsyncs only at checkpoint, and the
         * temp b-tree + 32 MiB page cache stay off disk. */
        exec_sql(db.get(), "PRAGMA journal_mode=WAL;");
        exec_sql(db.get(), "PRAGMA synchronous=NORMAL;");
        exec_sql(db.get(), "PRAGMA temp_store=MEMORY;");
        exec_sql(db.get(), "PRAGMA cache_size=-32768;");
        exec_sql(db.get(),
                 "CREATE TABLE IF NOT EXISTS records("
                 "project_root TEXT NOT NULL, source TEXT NOT NULL, session_id TEXT NOT NULL, "
                 "role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'message', ts_ms INTEGER NOT NULL, "
                 "text TEXT NOT NULL, sha256 TEXT PRIMARY KEY, "
                 "metadata_json TEXT NOT NULL DEFAULT '{}');");
        /* Migrations for stores written before `kind` / `metadata_json`
         * existed.  Existing rows get the column defaults, so the
         * role/kind contract is unchanged. */
        {
            bool has_kind     = false;
            bool has_metadata = false;
            StmtHandle info = prepare(db.get(), "PRAGMA table_info(records)");
            while (step_row(info.get())) {
                const std::string cname = col_text(info.get(), 1);
                if (cname == "kind") has_kind = true;
                if (cname == "metadata_json") has_metadata = true;
            }
            if (!has_kind) {
                exec_sql(db.get(), "ALTER TABLE records ADD COLUMN kind TEXT NOT NULL DEFAULT 'message';");
            }
            if (!has_metadata) {
                exec_sql(db.get(),
                         "ALTER TABLE records ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}';");
            }
        }
        exec_sql(db.get(),
                 "CREATE TABLE IF NOT EXISTS projects("
                 "project_root TEXT PRIMARY KEY, records INTEGER NOT NULL, "
                 "first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL);");
        /* Decoded strings that lack evidence stay here: nothing is discarded,
         * but they are not folded into project memory. */
        exec_sql(db.get(),
                 "CREATE TABLE IF NOT EXISTS quarantine_records("
                 "project_root TEXT NOT NULL, source TEXT NOT NULL, session_id TEXT NOT NULL, "
                 "role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'decoded', ts_ms INTEGER NOT NULL, "
                 "text TEXT NOT NULL, sha256 TEXT PRIMARY KEY, reason TEXT NOT NULL);");
        /* Query indexes: project-scoped chronological reads (fold/query/stats)
         * and the content-addressed dedupe key.  IF NOT EXISTS keeps an older
         * store compatible. */
        exec_sql(db.get(),
                 "CREATE INDEX IF NOT EXISTS idx_records_project_ts "
                 "ON records(project_root, ts_ms);");
        exec_sql(db.get(),
                 "CREATE INDEX IF NOT EXISTS idx_records_sha ON records(sha256);");
        exec_sql(db.get(),
                 "CREATE INDEX IF NOT EXISTS idx_quarantine_project_reason "
                 "ON quarantine_records(project_root, reason);");
        /* Session-scoped chronological reads (per-session replay/query). */
        exec_sql(db.get(),
                 "CREATE INDEX IF NOT EXISTS idx_records_session_ts "
                 "ON records(session_id, ts_ms);");
        /* Incremental-ingest watermark: one row per source file identity. */
        exec_sql(db.get(),
                 "CREATE TABLE IF NOT EXISTS ingest_sources("
                 "path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, "
                 "ino INTEGER NOT NULL, last_ts_ms INTEGER NOT NULL);");
        /* Per-table streaming watermark.  It is written in the SAME transaction
         * as the rows it describes, so a crash can never claim rows that were
         * not durably committed: on restart the adapter resumes at the last
         * committed rowid and INSERT OR IGNORE absorbs the re-read rows. */
        exec_sql(db.get(),
                 "CREATE TABLE IF NOT EXISTS ingest_watermarks("
                 "source_kind TEXT NOT NULL, source_path TEXT NOT NULL, table_name TEXT NOT NULL, "
                 "file_inode INTEGER NOT NULL, file_size INTEGER NOT NULL, "
                 "file_mtime_ns INTEGER NOT NULL, last_rowid INTEGER NOT NULL DEFAULT 0, "
                 "last_ts_ms INTEGER NOT NULL DEFAULT 0, last_ordinal INTEGER NOT NULL DEFAULT 0, "
                 "last_byte_off INTEGER NOT NULL DEFAULT 0, rows_ingested INTEGER NOT NULL DEFAULT 0, "
                 "updated_ts_ns INTEGER NOT NULL, "
                 "PRIMARY KEY (source_kind, source_path, table_name));");
        /* Per-source outcome receipt, committed with the rows it describes.
         * `status` is one of complete | partial | cancelled | too-large |
         * unreadable | failed.  A run that was bounded, cancelled or refused is
         * never recorded as complete, and rows_ingested is what THIS run
         * committed (the watermark holds the resume point). */
        exec_sql(db.get(),
                 "CREATE TABLE IF NOT EXISTS ingest_receipts("
                 "source_path TEXT PRIMARY KEY, source_name TEXT NOT NULL, "
                 "status TEXT NOT NULL, rows_ingested INTEGER NOT NULL, "
                 "reason TEXT NOT NULL DEFAULT '', updated_ts_ns INTEGER NOT NULL);");
        /* Full-text index over records.text, kept in sync by triggers.  FTS5 is
         * optional at runtime: a libsqlite3 built without it is a typed NODATA,
         * not a failed ingest.  An older index (no porter stemmer) is migrated
         * in place: drop the triggers + index, recreate, rebuild from records. */
        try {
            bool fts_existed = false;
            std::string fts_sql;
            {
                StmtHandle fts_check = prepare(
                    db.get(), "SELECT COALESCE(sql,'') FROM sqlite_master WHERE name='records_fts'");
                if (step_row(fts_check.get())) {
                    fts_existed = true;
                    fts_sql     = lower_ascii(col_text(fts_check.get(), 0));
                }
            }
            if (fts_existed && fts_sql.find("porter") == std::string::npos) {
                exec_sql(db.get(), "DROP TRIGGER IF EXISTS records_fts_ai;");
                exec_sql(db.get(), "DROP TRIGGER IF EXISTS records_fts_ad;");
                exec_sql(db.get(), "DROP TABLE IF EXISTS records_fts;");
                fts_existed = false;
            }
            exec_sql(db.get(),
                     "CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5("
                     "text, content='records', content_rowid='rowid', "
                     "tokenize='porter unicode61');");
            exec_sql(db.get(),
                     "CREATE TRIGGER IF NOT EXISTS records_fts_ai AFTER INSERT ON records BEGIN "
                     "INSERT INTO records_fts(rowid, text) VALUES (new.rowid, new.text); END;");
            exec_sql(db.get(),
                     "CREATE TRIGGER IF NOT EXISTS records_fts_ad AFTER DELETE ON records BEGIN "
                     "INSERT INTO records_fts(records_fts, rowid, text) "
                     "VALUES('delete', old.rowid, old.text); END;");
            if (!fts_existed) {
                exec_sql(db.get(), "INSERT INTO records_fts(records_fts) VALUES('rebuild');");
            }
        } catch (const std::exception&) {
            nodata.insert("NODATA:store:fts5-unavailable");
        }

        StmtHandle ins = prepare(
            db.get(),
            "INSERT OR IGNORE INTO records(project_root,source,session_id,role,kind,ts_ms,text,"
            "sha256,metadata_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)");
        StmtHandle qins = prepare(
            db.get(),
            "INSERT OR IGNORE INTO quarantine_records"
            "(project_root,source,session_id,role,kind,ts_ms,text,sha256,reason) "
            "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)");
        StmtHandle wsel = prepare(
            db.get(),
            "SELECT size, mtime_ns, ino, last_ts_ms FROM ingest_sources WHERE path=?1");
        StmtHandle wup = prepare(
            db.get(),
            "INSERT INTO ingest_sources(path,size,mtime_ns,ino,last_ts_ms) "
            "VALUES(?1,?2,?3,?4,?5) ON CONFLICT(path) DO UPDATE SET "
            "size=excluded.size, mtime_ns=excluded.mtime_ns, ino=excluded.ino, "
            "last_ts_ms=excluded.last_ts_ms");
        StmtHandle wm_sel = prepare(
            db.get(),
            "SELECT file_inode, file_size, file_mtime_ns, last_rowid, last_ordinal, rows_ingested "
            "FROM ingest_watermarks WHERE source_kind=?1 AND source_path=?2 AND table_name=?3");
        StmtHandle wm_up = prepare(
            db.get(),
            "INSERT INTO ingest_watermarks(source_kind,source_path,table_name,file_inode,"
            "file_size,file_mtime_ns,last_rowid,last_ts_ms,last_ordinal,last_byte_off,"
            "rows_ingested,updated_ts_ns) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10,?11) "
            "ON CONFLICT(source_kind,source_path,table_name) DO UPDATE SET "
            "file_inode=excluded.file_inode, file_size=excluded.file_size, "
            "file_mtime_ns=excluded.file_mtime_ns, last_rowid=excluded.last_rowid, "
            "last_ts_ms=excluded.last_ts_ms, last_ordinal=excluded.last_ordinal, "
            "rows_ingested=excluded.rows_ingested, updated_ts_ns=excluded.updated_ts_ns");
        StmtHandle rins = prepare(
            db.get(),
            "INSERT INTO ingest_receipts(source_path,source_name,status,rows_ingested,"
            "reason,updated_ts_ns) VALUES(?1,?2,?3,?4,?5,?6) "
            "ON CONFLICT(source_path) DO UPDATE SET source_name=excluded.source_name, "
            "status=excluded.status, rows_ingested=excluded.rows_ingested, "
            "reason=excluded.reason, updated_ts_ns=excluded.updated_ts_ns");

        auto now_ns = []() -> int64_t {
            return std::chrono::duration_cast<std::chrono::nanoseconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        };
        /* Writes (or updates) the outcome receipt for one source.  Callers hold
         * the open transaction so the receipt commits exactly with the rows it
         * describes. */
        auto record_receipt = [&](const DbSource& src, const char* status, size_t rows,
                                  const std::string& reason) {
            bind_text(rins.get(), 1, src.path);
            bind_text(rins.get(), 2, src.name);
            bind_text(rins.get(), 3, status);
            bind_i64(rins.get(), 4, static_cast<int64_t>(rows));
            bind_text(rins.get(), 5, reason);
            bind_i64(rins.get(), 6, now_ns());
            if (SqliteApi::get().step(rins.get()) != SQLITE_DONE) {
                nodata.insert("NODATA:" + src.name + ":receipt-write-failed");
            }
            SqliteApi::get().reset(rins.get());
            SqliteApi::get().clear_bindings(rins.get());
        };
        /* Resume rowid for (source_kind, path, table) when the file is the same
         * inode and has not shrunk.  A live agent store is append-only: it grows
         * (and its mtime moves) while the agent runs, but every rowid at or
         * below the watermark is still the row that was handled.  Requiring a
         * byte-for-byte identical file used to restart the scan at 0 on every
         * run of a live store, so a bounded run re-read the same prefix, found
         * only duplicates and committed zero records while still burning its
         * whole byte budget.  A different inode or a smaller file is a
         * replaced/vacuumed store: restart at 0 and let the unique key absorb
         * the overlap.  Returns 0 when there is no safe resume point. */
        auto watermark_resume = [&](const char* source_kind, const std::string& path,
                                    const char* table, int64_t ino, int64_t size, int64_t mtime,
                                    int64_t* last_rowid, int64_t* last_ordinal) {
            (void)mtime;
            *last_rowid   = 0;
            *last_ordinal = 0;
            if (ino == 0 || size == 0) return;
            bind_text(wm_sel.get(), 1, source_kind);
            bind_text(wm_sel.get(), 2, path);
            bind_text(wm_sel.get(), 3, table);
            if (step_row(wm_sel.get()) && col_i64(wm_sel.get(), 0) == ino &&
                size >= col_i64(wm_sel.get(), 1)) {
                *last_rowid   = col_i64(wm_sel.get(), 3);
                *last_ordinal = col_i64(wm_sel.get(), 4);
            }
            SqliteApi::get().reset(wm_sel.get());
            SqliteApi::get().clear_bindings(wm_sel.get());
        };
        auto watermark_store = [&](const char* source_kind, const std::string& path,
                                   const char* table, int64_t ino, int64_t size, int64_t mtime,
                                   int64_t last_rowid, int64_t last_ts, int64_t last_ordinal,
                                   int64_t rows) {
            bind_text(wm_up.get(), 1, source_kind);
            bind_text(wm_up.get(), 2, path);
            bind_text(wm_up.get(), 3, table);
            bind_i64(wm_up.get(), 4, ino);
            bind_i64(wm_up.get(), 5, size);
            bind_i64(wm_up.get(), 6, mtime);
            bind_i64(wm_up.get(), 7, last_rowid);
            bind_i64(wm_up.get(), 8, last_ts);
            bind_i64(wm_up.get(), 9, last_ordinal);
            bind_i64(wm_up.get(), 10, rows);
            bind_i64(wm_up.get(), 11, now_ns());
            if (SqliteApi::get().step(wm_up.get()) != SQLITE_DONE) {
                nodata.insert(std::string("NODATA:") + source_kind + ":watermark-write-failed");
            }
            SqliteApi::get().reset(wm_up.get());
            SqliteApi::get().clear_bindings(wm_up.get());
        };

        /* Authority check for the bounded pre-filter: on a pre-filter hit the
         * unique key is confirmed in SQL, so a hash collision (or an eviction
         * that kept a stale key) can never drop a unique row. */
        StmtHandle exists = prepare(
            db.get(),
            "SELECT 1 FROM records WHERE sha256=?1 "
            "UNION ALL SELECT 1 FROM quarantine_records WHERE sha256=?1 LIMIT 1");
        auto sha_known = [&](const std::string& sha) -> bool {
            bind_text(exists.get(), 1, sha);
            const bool found = step_row(exists.get());
            SqliteApi::get().reset(exists.get());
            SqliteApi::get().clear_bindings(exists.get());
            return found;
        };

        /* session/thread/conversation id -> project root, collected across ALL
         * source databases.  Codex keeps the thread catalog (`threads.cwd`) in
         * state_*.sqlite while the messages live in thread_history_*.sqlite, so
         * the mapping must be global, not per-database.  Two shapes:
         *   - `conversation_id` + `workspace_uris` (VS Code / Antigravity)
         *   - any catalog-like table with a session id and a cwd/path column
         * JSONL transcript lines carry no workspace field, so they borrow this
         * mapping too. */
        std::map<std::string, std::string> global_session_project;
        /* Bounded attribution catalog: a multi-GB store must not grow this map
         * without limit.  On saturation, later sessions simply stay UNSCOPED
         * (never guessed) and the refusal is typed below. */
        constexpr size_t kMaxAttributionEntries = 200000;
        bool attribution_capped = false;
        auto remember_attribution = [&](const std::string& id, const std::string& proj) {
            if (id.empty() || proj.empty()) return;
            if (auto it = global_session_project.find(id);
                it != global_session_project.end()) {
                it->second = proj;
                return;
            }
            if (global_session_project.size() >= kMaxAttributionEntries) {
                attribution_capped = true;
                return;
            }
            global_session_project.emplace(id, proj);
        };
        for (const auto& src : sources) {
            if (src.kind != DbSource::Kind::sqlite_db) continue;
            /* The source-size cap is enforced before the pre-pass opens a
             * store too: an over-cap source is never read. */
            {
                std::error_code sec;
                const uintmax_t fb = fs::file_size(src.path, sec);
                if (!sec && run_limits.max_source_bytes > 0 &&
                    fb > static_cast<uintmax_t>(run_limits.max_source_bytes)) {
                    continue;
                }
            }
            DbHandle sdb = open_readonly(src.path);
            if (!sdb) continue;
            std::vector<std::string> tbls;
            try {
                tbls = tables_of(sdb.get());
            } catch (...) {
                continue;
            }
            /* OpenCode v2 carries its own project attribution in the dedicated
             * adapter; do not materialize its session catalog here. */
            if (is_opencode_v2_schema(tbls)) continue;
            for (const auto& t : tbls) {
                if (control->stop_requested()) break;
                /* FTS virtual tables and their shadow tables hold tokenized
                 * copies of conversation chunks, never catalog attribution. */
                const std::string tl = lower_ascii(t);
                if (is_fts_shadow(t) || ends_with(tl, "_fts")) continue;
                std::vector<std::string> cols;
                try {
                    cols = columns_of(sdb.get(), t);
                } catch (...) {
                    continue;
                }
                const int idc = index_of(cols, {"conversation_id"});
                const int wc  = index_of(cols, {"workspace_uris"});
                if (idc >= 0 && wc >= 0) {
                    try {
                        StmtHandle q = prepare(sdb.get(), "SELECT " + quote_ident(cols[static_cast<size_t>(idc)]) +
                                                               ", " + quote_ident(cols[static_cast<size_t>(wc)]) +
                                                               " FROM " + quote_ident(t));
                        while (step_row(q.get())) {
                            if (control->stop_requested()) break;
                            const std::string id   = col_text(q.get(), 0);
                            const std::string proj = project_from_workspace_uris(col_text(q.get(), 1));
                            remember_attribution(id, proj);
                        }
                    } catch (...) {
                    }
                }

                int sidc = pick_session_col(cols);
                if (sidc < 0) sidc = pick_id_col(cols);
                const int pcc = pick_path_col(cols);
                if (sidc < 0 || pcc < 0) continue;
                try {
                    StmtHandle q = prepare(sdb.get(), "SELECT " + quote_ident(cols[static_cast<size_t>(sidc)]) +
                                                           ", " + quote_ident(cols[static_cast<size_t>(pcc)]) +
                                                           " FROM " + quote_ident(t));
                    while (step_row(q.get())) {
                        if (control->stop_requested()) break;
                        const std::string id = col_text(q.get(), 0);
                        const std::string pp = normalize_root(col_text(q.get(), 1));
                        if (looks_absolute_path(pp)) remember_attribution(id, pp);
                    }
                } catch (...) {
                }
            }
        }

        if (attribution_capped) {
            nodata.insert("NODATA:ingest:session-attribution-bounded:" +
                          std::to_string(kMaxAttributionEntries));
        }

        for (const auto& src : sources) {
            st.per_source[src.name] += 0;
            size_t source_records = 0;
            /* Per-source streaming budget: rows and payload bytes are charged
             * as they are handled, never after the scan.  `source_bounded`
             * keeps the refusal (and the fact that the file-level watermark
             * must NOT be marked complete) visible for this source. */
            SourceBudget budget(run_limits);
            bool         source_bounded = false;
            /* Cooperative cancellation: a SIGTERM/deadline (or an explicit
             * token) stops between rows.  The source is then PARTIAL: the
             * watermark stays at the last handled row and the receipt says
             * cancelled - never complete. */
            bool         source_cancelled = false;
            std::string  cancel_reason;
            auto cancel_now = [&]() -> bool {
                if (source_cancelled) return true;
                if (!control->stop_requested()) return false;
                source_cancelled = true;
                cancel_reason =
                    control->cancel.load(std::memory_order_relaxed) ? "cancelled" : "deadline";
                nodata.insert("NODATA:" + src.name + ":" + cancel_reason);
                std::fprintf(stderr,
                             "ingest: %s %s rows=%zu records=%zu - "
                             "watermark kept at the last handled row\n",
                             src.name.c_str(), cancel_reason.c_str(), source_records,
                             st.records);
                return true;
            };
            auto note_bound = [&]() {
                if (!budget.refused() || source_bounded) return;
                source_bounded = true;
                nodata.insert(budget.refusal);
                std::fprintf(stderr,
                             "ingest: %s bounded %s (rows=%lld bytes=%lld) - "
                             "watermark kept at the last handled row\n",
                             src.name.c_str(), budget.refusal.c_str(),
                             static_cast<long long>(budget.rows),
                             static_cast<long long>(budget.bytes));
            };

            /* Antigravity's conversation_summaries.db is a metadata catalog
             * (conversation -> workspace_uris/parent/title) consumed by the
             * global attribution pass above; its rows are not conversation
             * and conversations_fts holds multi-turn chunks.  Catalog only. */
            if (src.name == "antigravity" &&
                fs::path(src.path).filename() == "conversation_summaries.db") {
                continue;
            }

            /* ---- incremental watermark -------------------------------- */
            struct stat sb{};
            const bool stat_ok    = ::stat(src.path.c_str(), &sb) == 0;
            const int64_t src_size = stat_ok ? static_cast<int64_t>(sb.st_size) : 0;
            const int64_t src_mtime_ns =
                stat_ok ? static_cast<int64_t>(sb.st_mtim.tv_sec) * 1000000000LL +
                              static_cast<int64_t>(sb.st_mtim.tv_nsec)
                        : 0;
            const int64_t src_ino = stat_ok ? static_cast<int64_t>(sb.st_ino) : 0;
            /* Hard per-source cap, enforced here as well as in discovery: an
             * explicitly named source cannot bypass it.  Zero rows are read
             * and zero rows are written. */
            if (stat_ok && run_limits.max_source_bytes > 0 &&
                src_size > run_limits.max_source_bytes) {
                ++st.too_large_sources;
                const std::string reason =
                    source_too_large(src.path, src_size, run_limits.max_source_bytes);
                nodata.insert(reason);
                log_event(src.name, "too-large", 0, 0, false);
                begin_txn();
                record_receipt(src, "too-large", 0, reason);
                commit_txn();
                std::fprintf(stderr, "ingest: %s refused %s\n", src.name.c_str(),
                             reason.c_str());
                continue;
            }
            /* Already stopped (a previous source consumed the budget or the
             * signal arrived): do not start another source. */
            if (cancel_now()) {
                begin_txn();
                record_receipt(src, "cancelled", 0, cancel_reason);
                commit_txn();
                ++st.cancelled_sources;
                continue;
            }
            int64_t prior_last_ts = 0;
            int64_t source_max_ts = 0;
            bool source_ok        = true;
            /* Streaming watermark state for the OpenCode v2 adapter: highest
             * rowid processed per table so far.  It is written in the same
             * transaction as the rows it covers (every kCommitEvery rows and
             * at source end), never ahead of them. */
            bool    opencode_source = false;
            int64_t wm_user_rowid   = 0;
            int64_t wm_part_rowid   = 0;
            auto store_stream_watermarks = [&]() {
                if (!opencode_source || !stat_ok) return;
                watermark_store("opencode_v2", src.path, "session_message", src_ino, src_size,
                                src_mtime_ns, wm_user_rowid, source_max_ts, 0, source_records);
                watermark_store("opencode_v2", src.path, "session_part", src_ino, src_size,
                                src_mtime_ns, wm_part_rowid, source_max_ts, wm_part_rowid,
                                source_records);
            };
            if (stat_ok && src_size >= kWatermarkMinBytes) {
                bind_text(wsel.get(), 1, src.path);
                bool wrow = false;
                bool unchanged = false;
                if (step_row(wsel.get())) {
                    wrow          = true;
                    unchanged     = col_i64(wsel.get(), 0) == src_size &&
                                    col_i64(wsel.get(), 1) == src_mtime_ns &&
                                    col_i64(wsel.get(), 2) == src_ino;
                    prior_last_ts = col_i64(wsel.get(), 3);
                }
                SqliteApi::get().reset(wsel.get());
                SqliteApi::get().clear_bindings(wsel.get());
                if (wrow && unchanged) {
                    std::fprintf(stderr,
                                 "ingest: %s unchanged (size=%lld mtime_ns=%lld ino=%lld) - "
                                 "skipped (watermark)\n",
                                 src.name.c_str(), static_cast<long long>(src_size),
                                 static_cast<long long>(src_mtime_ns),
                                 static_cast<long long>(src_ino));
                    continue;
                }
            }
            std::fprintf(stderr, "ingest: source=%s kind=%s bytes=%lld path=%s\n",
                         src.name.c_str(),
                         src.kind == DbSource::Kind::jsonl_log ? "jsonl" : "sqlite",
                         static_cast<long long>(src_size), src.path.c_str());
            /* One explicit transaction per source so even the FIRST batch is a
             * 5,000-row commit (autocommit rows would otherwise be durable
             * one at a time before the first boundary). */
            begin_txn();

            /* Commit the watermark with the source's rows.  The fine-grained
             * OpenCode stream watermark is always stored (it never points past
             * a handled row); the whole-file watermark is only stored when the
             * source finished completely, otherwise the next run would skip
             * the unread tail.  Always closes the open transaction. */
            auto finish_source = [&](bool record_watermark) {
                if (stat_ok) {
                    begin_txn();
                    store_stream_watermarks();
                    if (record_watermark && source_ok && !source_bounded &&
                        !source_cancelled) {
                        bind_text(wup.get(), 1, src.path);
                        bind_i64(wup.get(), 2, src_size);
                        bind_i64(wup.get(), 3, src_mtime_ns);
                        bind_i64(wup.get(), 4, src_ino);
                        bind_i64(wup.get(), 5, std::max(prior_last_ts, source_max_ts));
                        if (SqliteApi::get().step(wup.get()) != SQLITE_DONE) {
                            nodata.insert("NODATA:" + src.name + ":watermark-write-failed");
                        }
                        SqliteApi::get().reset(wup.get());
                        SqliteApi::get().clear_bindings(wup.get());
                    }
                }
                /* Outcome receipt, in the same transaction as the watermark.
                 * complete is the ONLY status that claims the source was
                 * fully read; cancelled/partial always keep their reason. */
                const char* status = source_cancelled ? "cancelled"
                                     : source_bounded ? "partial"
                                     : !source_ok     ? "failed"
                                     : (record_watermark ? "complete" : "incomplete");
                if (source_cancelled) ++st.cancelled_sources;
                begin_txn();
                record_receipt(src, status, source_records,
                               source_cancelled
                                   ? cancel_reason
                                   : (source_bounded ? budget.refusal : std::string()));
                commit_txn();
                const bool complete =
                    record_watermark && source_ok && !source_bounded && !source_cancelled;
                /* `ok` is "this run committed its work", not "the source is
                 * exhausted".  A bounded run that persisted records is a
                 * success whose unread remainder is the typed NODATA refusal;
                 * the watermark advanced, so the next run continues from it.
                 * `bytes` is the payload the budget actually charged (read
                 * once), never the whole file size - a bounded run must not
                 * report bytes it never read. */
                const bool ok =
                    source_ok && (complete || ((source_bounded || source_cancelled) &&
                                               source_records > 0));
                log_event(src.name,
                          source_cancelled ? "cancelled"
                                           : (source_bounded ? "partial"
                                                             : (complete ? "done" : "incomplete")),
                          static_cast<long long>(budget.bytes), source_records, ok);
                std::fprintf(stderr, "ingest: %s %s rows=%zu records=%zu\n", src.name.c_str(),
                             source_cancelled ? "cancelled(partial)"
                                              : (source_bounded ? "partial(bounded)" : "done"),
                             source_records, st.records);
            };

            /* Single quarantine write path.  `text` was already redacted by the
             * caller (never redact twice) and is stored verbatim, so a
             * U08-framed block keeps its <UNTRUSTED_DATA origin=...> envelope
             * and a decoded string keeps its bytes.  `reason` is the typed
             * refusal code, persisted in the dedicated quarantine column. */
            auto persist_quarantined = [&](const std::string& project,
                                           const std::string& session,
                                           const std::string& role,
                                           const std::string& kind, int64_t ts_ms,
                                           const std::string& text,
                                           const std::string& reason,
                                           const std::string& table) {
                const std::string dedupe_key =
                    src.name + "\x1f" + session + "\x1f" + role + "\x1f" + text;
                const std::string sha = cyber::core::sha256_hex(dedupe_key);
                if (!emitted_keys.put(fnv1a64(dedupe_key), 1, ++dedupe_tick) &&
                    sha_known(sha)) {
                    ++st.duplicates;
                    return;
                }

                bind_text(qins.get(), 1, project);
                bind_text(qins.get(), 2, src.name);
                bind_text(qins.get(), 3, session);
                bind_text(qins.get(), 4, role);
                bind_text(qins.get(), 5, kind);
                bind_i64(qins.get(), 6, ts_ms);
                bind_text(qins.get(), 7, text);
                bind_text(qins.get(), 8, sha);
                bind_text(qins.get(), 9, reason);

                const int rc_step = SqliteApi::get().step(qins.get());
                if (rc_step == SQLITE_DONE) {
                    if (SqliteApi::get().changes(db.get()) > 0) {
                        ++st.quarantined;
                        ++st.per_kind["quarantined"];
                        ++st.per_role[role];
                    } else {
                        ++st.duplicates;
                    }
                } else {
                    nodata.insert("NODATA:" + src.name + ":" + table +
                                  ":quarantine-insert-failed");
                }
                SqliteApi::get().reset(qins.get());
                SqliteApi::get().clear_bindings(qins.get());
            };

            auto emit = [&](const std::string& session_in, const std::string& role_in,
                            const std::string& text_in, int64_t ts_ms, std::string project,
                            const std::string& table, const std::string& kind_in = "message",
                            const std::string& metadata_in = {}) -> bool {
                std::string text = trim(text_in);
                if (text.empty()) {
                    ++st.skipped;
                    return false;
                }
                text = cap_text(std::move(text));

                std::string session = session_in.empty() ? "(no-session)" : session_in;
                const std::string role = normalize_role(role_in);
                const std::string kind = kind_in.empty() ? "message" : kind_in;
                /* Structured side data (goal lifecycle state, ...) lives in
                 * metadata_json, never in the conversation text. */
                const std::string metadata = metadata_in.empty() ? "{}" : metadata_in;

                source_max_ts = std::max(source_max_ts, ts_ms);
                if (project.empty()) {
                    const auto it = global_session_project.find(session);
                    if (it != global_session_project.end()) project = it->second;
                }
                if (project.empty()) project = "UNSCOPED";

                sessions_seen.insert(src.name + "\x1f" + session);

                std::string redacted = redact_secrets(text);
                if (redacted != text) ++st.redacted;

                /* U08 airlock: an ingested agent history is untrusted data and
                 * must never be replayed as instructions.  Screen it exactly
                 * once, after redaction, before it can reach `records` (the
                 * replay source).  A benign row keeps `redacted` byte-for-byte;
                 * a quarantined row is stored framed with its typed reason and
                 * is not emitted as a record. */
                const cyber::fortress::AirlockVerdict u08 =
                    cyber::fortress::screen_external_text(
                        cyber::fortress::TrustOrigin::IngestedAgentHistory, redacted);
                if (u08.quarantined) {
                    persist_quarantined(project, session, role, kind, ts_ms,
                                        u08.framed_data_block, u08.reason, table);
                    return false;
                }

                const std::string dedupe_key =
                    src.name + "\x1f" + session + "\x1f" + role + "\x1f" + redacted;
                const std::string sha = cyber::core::sha256_hex(dedupe_key);
                if (!emitted_keys.put(fnv1a64(dedupe_key), 1, ++dedupe_tick) && sha_known(sha)) {
                    ++st.duplicates;
                    return false;
                }

                bind_text(ins.get(), 1, project);
                bind_text(ins.get(), 2, src.name);
                bind_text(ins.get(), 3, session);
                bind_text(ins.get(), 4, role);
                bind_text(ins.get(), 5, kind);
                bind_i64(ins.get(), 6, ts_ms);
                bind_text(ins.get(), 7, redacted);
                bind_text(ins.get(), 8, sha);
                bind_text(ins.get(), 9, metadata);

                bool inserted = false;
                const int rc_step = SqliteApi::get().step(ins.get());
                if (rc_step == SQLITE_DONE) {
                    if (SqliteApi::get().changes(db.get()) > 0) {
                        inserted = true;
                        ++st.records;
                        ++source_records;
                        ++st.per_project[project];
                        ++st.per_source[src.name];
                        ++st.per_db[src.path];
                        ++st.per_kind[kind];
                        ++st.per_role[role];
                        if (kind == "decoded") ++st.decoded_records;
                    } else {
                        ++st.duplicates;
                    }
                } else {
                    nodata.insert("NODATA:" + src.name + ":" + table + ":insert-failed");
                }
                SqliteApi::get().reset(ins.get());
                SqliteApi::get().clear_bindings(ins.get());
                if (inserted) {
                    ++rows_since_commit;
                    if (rows_since_commit >= kCommitEvery) {
                        store_stream_watermarks();
                        commit_txn();
                        begin_txn();
                    }
                }
                return inserted;
            };

            /* Same redaction/dedupe/limits as emit, but the row lands in
             * quarantine_records with a typed reason instead of project
             * memory.  Nothing decoded is discarded. */
            auto quarantine = [&](const std::string& session_in, const std::string& role_in,
                                  const std::string& text_in, int64_t ts_ms, std::string project,
                                  const std::string& table, const std::string& reason) {
                std::string text = trim(text_in);
                if (text.empty()) {
                    ++st.skipped;
                    return;
                }
                text = cap_text(std::move(text));

                std::string session = session_in.empty() ? "(no-session)" : session_in;
                const std::string role = normalize_role(role_in);
                const std::string kind = "decoded";

                if (project.empty()) {
                    const auto it = global_session_project.find(session);
                    if (it != global_session_project.end()) project = it->second;
                }
                if (project.empty()) project = "UNSCOPED";

                std::string redacted = redact_secrets(text);
                if (redacted != text) ++st.redacted;

                persist_quarantined(project, session, role, kind, ts_ms, redacted,
                                    reason, table);
            };

            /* ------------------------- OpenCode v2 (dedicated adapter) --------
             * The generic scanner reads every `data` JSON envelope of
             * session_message/session_part (tool payloads included), which is
             * what pushed RSS into the multi-GB range.  This adapter reads only
             * conversational rows and lets SQLite do the extraction:
             *   - session_message: type = 'user' -> metadata.displayText, else
             *                      $.text; tagged auto_dispatch / cron_monitor.
             *   - session_part   : type IN ('text','reasoning') -> $.text.
             * Attribution is the project worktree, falling back to the session
             * directory (never guessed).  Rows whose `data` is not valid JSON
             * yield empty text and are skipped - the raw envelope is NEVER
             * emitted as a record. */
            auto ingest_opencode_v2 = [&](sqlite3* sdb, const std::string& label,
                                          const std::vector<std::string>& tables) {
                opencode_source = true;
                auto has_col = [&](const char* table, const char* column) -> bool {
                    if (!has_table(tables, table)) return false;
                    try {
                        const auto cols = columns_of(sdb, table);
                        return std::find(cols.begin(), cols.end(), column) != cols.end();
                    } catch (...) {
                        return false;
                    }
                };
                const bool has_project = has_table(tables, "project") &&
                                         has_col("project", "id") && has_col("project", "worktree");
                const bool has_parts  = has_table(tables, "session_part");
                const bool has_dir    = has_col("session_v2", "directory");
                const bool msg_ts     = has_col("session_message", "time_created");
                const bool part_ts    = has_col("session_part", "time_created");

                const std::string dir_expr = has_dir ? "s.directory" : "''";
                const std::string project_expr =
                    has_project
                        ? "COALESCE(NULLIF(p.worktree,''), NULLIF(" + dir_expr + ",''), 'UNSCOPED')"
                        : "COALESCE(NULLIF(" + dir_expr + ",''), 'UNSCOPED')";
                const std::string project_join =
                    has_project ? "LEFT JOIN project p ON p.id = s.project_id " : "";

                /* Resume from the last committed rowid only when the file is
                 * identical to the one the watermark was written against. */
                int64_t user_resume = 0;
                int64_t part_resume = 0;
                int64_t unused      = 0;
                watermark_resume("opencode_v2", src.path, "session_message", src_ino, src_size,
                                 src_mtime_ns, &user_resume, &unused);
                watermark_resume("opencode_v2", src.path, "session_part", src_ino, src_size,
                                 src_mtime_ns, &unused, &part_resume);
                wm_user_rowid = user_resume;
                wm_part_rowid = part_resume;

                auto run = [&](const char* table, const std::string& sql, bool is_user) {
                    try {
                        StmtHandle q = prepare(sdb, sql);
                        bind_i64(q.get(), 1, is_user ? wm_user_rowid : wm_part_rowid);
                        while (step_row(q.get())) {
                            if (cancel_now()) break;
                            const int64_t rowid       = col_i64(q.get(), 0);
                            const std::string session = col_text(q.get(), 1);
                            const std::string project = normalize_root(col_text(q.get(), 2));
                            const std::string role    = col_text(q.get(), 3);
                            const int64_t ts          = col_i64(q.get(), 4);
                            const std::string text    = col_text(q.get(), 5);
                            /* Charge the row BEFORE advancing the watermark:
                             * a refused row is left for the next run. */
                            if (!budget.admit(text.size() + session.size() +
                                              project.size() + role.size() + 16)) {
                                break;
                            }
                            if (is_user) wm_user_rowid = rowid;
                            else wm_part_rowid = rowid;
                            const std::string kind =
                                is_user ? classify_agent_prompt(text) : "final_answer";
                            emit(session, role, text, ts, project, label + ":" + table, kind);
                        }
                    } catch (const std::exception&) {
                        source_ok = false;
                        nodata.insert("NODATA:" + label + ":" + table + ":query-failed");
                    }
                    note_bound();
                };

                std::string user_sql =
                    "SELECT m.rowid, m.session_id, " + project_expr + ", 'user', ";
                user_sql += msg_ts ? "m.time_created" : "0";
                user_sql +=
                    ", CASE WHEN json_valid(m.data) THEN "
                    "COALESCE(NULLIF(json_extract(m.data,'$.metadata.displayText'),''), "
                    "json_extract(m.data,'$.text'), '') ELSE '' END "
                    "FROM session_message m JOIN session_v2 s ON s.id = m.session_id ";
                user_sql += project_join;
                user_sql += "WHERE m.type='user' AND m.rowid > ?1 ORDER BY m.rowid ASC";
                run("session_message", user_sql, true);

                if (has_parts && !budget.refused()) {
                    std::string part_sql =
                        "SELECT sp.rowid, sp.session_id, " + project_expr +
                        ", CASE sp.type WHEN 'reasoning' THEN 'reasoning' ELSE 'assistant' END, ";
                    part_sql += part_ts ? "sp.time_created" : "0";
                    part_sql +=
                        ", CASE WHEN json_valid(sp.data) THEN "
                        "COALESCE(json_extract(sp.data,'$.text'),'') ELSE '' END "
                        "FROM session_part sp JOIN session_v2 s ON s.id = sp.session_id ";
                    part_sql += project_join;
                    part_sql +=
                        "WHERE sp.type IN ('text','reasoning') AND sp.rowid > ?1 "
                        "ORDER BY sp.rowid ASC";
                    run("session_part", part_sql, false);
                }
            };

            /* ------------------------------------------------ JSONL transcript */
            if (src.kind == DbSource::Kind::jsonl_log) {
                std::ifstream in(src.path);
                if (!in) {
                    nodata.insert("NODATA:" + src.name + ":unreadable");
                    ++st.skipped;
                    finish_source(false);
                    continue;
                }
                std::string file_session = conversation_id_from_path(src.path);
                if (file_session.empty()) file_session = session_id_from_path(src.path);
                const bool antigravity =
                    src.name == "antigravity" ||
                    ends_with(src.path, "/transcript_full.jsonl") ||
                    ends_with(src.path, "/transcript.jsonl");
                std::string project;
                /* Codex fork rollouts are `<parent>_<fork>.jsonl[.zst]`: the fork
                 * inherits the parent thread's project instead of UNSCOPED. */
                if (const std::string parent = fork_parent_from_filename(src.path);
                    !parent.empty()) {
                    const auto it = global_session_project.find(parent);
                    if (it != global_session_project.end()) {
                        project = it->second;
                        if (!file_session.empty()) {
                            global_session_project.emplace(file_session, project);
                        }
                    }
                }
                size_t malformed = 0;
                size_t oversized_lines = 0;
                std::string line;
                auto join_parts = [](const std::vector<std::string>& parts) {
                    std::string out;
                    for (const auto& s : parts) {
                        if (s.empty()) continue;
                        if (!out.empty()) out.push_back('\n');
                        out += s;
                    }
                    return out;
                };
                bool line_truncated = false;
                while (read_line_bounded(in, &line, kMaxTextBytes, &line_truncated)) {
                    if (line_truncated) {
                        ++oversized_lines;
                        continue;
                    }
                    if (cancel_now()) break;
                    if (!budget.admit(line.size() + 8)) break;
                    const std::string t = trim(line);
                    if (t.empty()) continue;
                    if (t.front() != '{' || t.back() != '}') {
                        ++malformed;
                        continue;
                    }

                    /* Path and session context can precede the messages. */
                    std::string cwd;
                    if (json_string_field(t, "cwd", &cwd)) {
                        cwd = normalize_root(cwd);
                        if (looks_absolute_path(cwd)) project = cwd;
                    }
                    std::string sid;
                    if (json_string_field(t, "session_id", &sid) && !sid.empty()) file_session = sid;

                    /* Antigravity: ONLY the top-level type/content fields.  A
                     * nested tool-call object repeats "type":"text" and would
                     * otherwise be ingested as conversation. */
                    std::vector<std::string> types;
                    if (antigravity) {
                        std::string ty;
                        if (json_top_level_string_field(t, "type", &ty)) types.push_back(std::move(ty));
                    } else {
                        types = json_string_values(t, "type");
                    }
                    std::string role;
                    for (const auto& ty : types) {
                        if (ty == "user" || ty == "USER_INPUT" || ty == "user_message" ||
                            ty == "input_text") {
                            role = "user";
                        } else if (ty == "assistant" || ty == "PLANNER_RESPONSE" ||
                                   ty == "agent_message" || ty == "output_text") {
                            role = "assistant";
                        }
                    }
                    std::string explicit_role;
                    const bool have_explicit_role =
                        antigravity ? json_top_level_string_field(t, "role", &explicit_role)
                                    : json_string_field(t, "role", &explicit_role);
                    if (have_explicit_role) {
                        /* normalize_role maps developer/system to "system":
                         * system-level instructions are never the user
                         * fallback (Plan 30 §1.10 item 11).  The record kind
                         * is untouched by this mapping. */
                        const std::string norm = normalize_role(explicit_role);
                        if (norm == "user" || norm == "assistant" || norm == "system") {
                            role = norm;
                        }
                    }
                    if (role.empty() && t.find("\"session_id\"") != std::string::npos &&
                        t.find("\"text\"") != std::string::npos) {
                        role = "user"; /* Codex prompt history */
                    }
                    if (role.empty()) {
                        ++st.skipped;
                        continue;
                    }

                    std::vector<std::string> parts;
                    std::string content;
                    const bool have_content =
                        antigravity ? json_top_level_string_field(t, "content", &content)
                                    : json_string_field(t, "content", &content);
                    if (have_content) {
                        parts.push_back(std::move(content));
                    } else if (!antigravity) {
                        parts = json_string_values(t, "message");
                        if (parts.empty()) parts = json_string_values(t, "text");
                    }
                    std::string text = join_parts(parts);
                    /* Antigravity wrapper bloat: <USER_REQUEST> open/close plus
                     * <ADDITIONAL_METADATA>.  Unwrap before hashing/storing. */
                    if (antigravity) text = unwrap_antigravity_user_request(text);
                    if (text.empty()) {
                        ++st.skipped;
                        continue;
                    }

                    std::string created_at;
                    if (antigravity) {
                        json_top_level_string_field(t, "timestamp", &created_at);
                        if (created_at.empty()) {
                            json_top_level_string_field(t, "created_at", &created_at);
                        }
                    } else {
                        json_string_field(t, "created_at", &created_at);
                        if (created_at.empty()) json_string_field(t, "timestamp", &created_at);
                    }
                    if (created_at.empty()) {
                        /* Numeric epoch fields (`"ts":1785100870`,
                         * `"timestamp_ms":1794700975122`) are not strings, so
                         * the string extractor cannot see them. */
                        for (const char* key :
                             {"timestamp_ms", "created_at_ms", "timestamp", "ts"}) {
                            const std::string pat = "\"" + std::string(key) + "\":";
                            const size_t tp      = t.find(pat);
                            if (tp == std::string::npos) continue;
                            size_t i = tp + pat.size();
                            while (i < t.size() && is_space(t[i])) ++i;
                            const size_t b = i;
                            while (i < t.size() &&
                                   (std::isdigit(static_cast<unsigned char>(t[i])) != 0 ||
                                    t[i] == '.' || t[i] == '-')) {
                                ++i;
                            }
                            if (i > b) {
                                created_at = t.substr(b, i - b);
                                break;
                            }
                        }
                    }
                    const int64_t ts_ms = parse_timestamp_ms(created_at);

                    /* Codex IDE-setup header is boilerplate, not the request. */
                    if (!antigravity && role == "user") {
                        SplitCodexPrompt split = split_codex_ide_header(text);
                        if (!split.stripped_ide_header.empty()) {
                            text = std::move(split.clean_request);
                            quarantine(file_session, "system", split.stripped_ide_header,
                                       ts_ms, project, "jsonl", "codex-ide-context");
                        }
                    }
                    emit(file_session, role, text, ts_ms, project, "jsonl");
                }
                if (malformed > 0) {
                    nodata.insert("NODATA:" + src.name + ":jsonl:malformed-json");
                    st.skipped += malformed;
                }
                if (oversized_lines > 0) {
                    nodata.insert("NODATA:" + src.name + ":jsonl:line-too-large:" +
                                  std::to_string(oversized_lines));
                    st.skipped += oversized_lines;
                }
                if (source_records == 0 && !source_bounded && !source_cancelled) {
                    nodata.insert("NODATA:" + src.name + ":no-prompt-records:" +
                                  fs::path(src.path).filename().string());
                }
                finish_source(!source_bounded);
                continue;
            }

            /* ------------------------------------------------------ SQLite DB */
            DbHandle sdb = open_readonly(src.path);
            if (!sdb) {
                nodata.insert("NODATA:" + src.name + ":unreadable");
                ++st.skipped;
                finish_source(false);
                continue;
            }

            std::vector<std::string> tbls;
            try {
                tbls = tables_of(sdb.get());
            } catch (...) {
                nodata.insert("NODATA:" + src.name + ":introspection-failed");
                ++st.skipped;
                finish_source(false);
                continue;
            }
            st.tables += tbls.size();
            if (tbls.empty()) {
                nodata.insert("NODATA:" + src.name + ":table-missing");
                finish_source(true);
                continue;
            }

            /* Dedicated OpenCode v2 path: never fall through to the generic
             * column scanner (it would read tool/metadata JSON envelopes). */
            if (is_opencode_v2_schema(tbls)) {
                std::fprintf(stderr, "ingest: %s -> opencode-v2 adapter\n", src.name.c_str());
                ingest_opencode_v2(sdb.get(), src.name, tbls);
                if (source_records == 0 && !source_bounded && !source_cancelled) {
                    nodata.insert("NODATA:" + src.name + ":no-records");
                }
                finish_source(!source_bounded);
                continue;
            }

            /* session id -> project root, from any table exposing both a
             * session-like id and a path-like column (catalog/thread tables).
             * Bounded like the global attribution catalog: on saturation a
             * session stays UNSCOPED (never guessed) and the cut is typed. */
            std::map<std::string, std::string> session_path;
            bool session_path_capped = false;
            for (const auto& t : tbls) {
                if (cancel_now()) break;
                std::vector<std::string> cols;
                try {
                    cols = columns_of(sdb.get(), t);
                } catch (...) {
                    continue;
                }
                const int idc = pick_id_col(cols);
                const int pc  = pick_path_col(cols);
                if (idc < 0 || pc < 0) continue;
                try {
                    StmtHandle q = prepare(sdb.get(), "SELECT " + quote_ident(cols[idc]) + ", " +
                                                           quote_ident(cols[pc]) + " FROM " +
                                                           quote_ident(t));
                    while (step_row(q.get())) {
                        if (cancel_now()) break;
                        const std::string id = col_text(q.get(), 0);
                        const std::string pp = normalize_root(col_text(q.get(), 1));
                        if (!id.empty() && !pp.empty()) {
                            if (session_path.find(id) != session_path.end()) {
                                session_path[id] = pp;
                            } else if (session_path.size() < kMaxAttributionEntries) {
                                session_path.emplace(id, pp);
                            } else {
                                session_path_capped = true;
                            }
                        }
                    }
                } catch (...) {
                    continue;
                }
            }
            if (session_path_capped) {
                nodata.insert("NODATA:" + src.name + ":session-map-bounded:" +
                              std::to_string(kMaxAttributionEntries));
            }

            bool any_adapter      = false;
            bool any_message_table = false;
            for (const auto& t : tbls) {
                if (budget.refused()) break;
                if (cancel_now()) break;
                /* FTS virtual tables (and their shadow tables) duplicate the
                 * source rows tokenized; conversations_fts especially holds
                 * multi-turn chunks, never conversation text.  A plain table
                 * that merely ends in `_fts` has no FTS shadow tables and is
                 * conversation data, so it is read normally. */
                if (is_fts_shadow(t)) continue;
                if (ends_with(lower_ascii(t), "_fts")) {
                    bool fts_index = false;
                    for (const char* shadow : {"_data", "_idx", "_docsize", "_config"}) {
                        if (has_table(tbls, (t + shadow).c_str())) {
                            fts_index = true;
                            break;
                        }
                    }
                    if (fts_index) continue;
                }
                std::vector<std::string> cols;
                try {
                    cols = columns_of(sdb.get(), t);
                } catch (...) {
                    source_ok = false;
                    nodata.insert("NODATA:" + src.name + ":" + t + ":introspection-failed");
                    continue;
                }

                /* Codex goals catalog: `thread_goals(thread_id, objective,
                 * status, created_at_ms)` in goals_1.sqlite.  The generic
                 * scanner has no text-column heuristic for `objective`, so
                 * without this branch the goal charters are silently lost. */
                const int objc = index_of(cols, {"objective", "goal", "charter"});
                const int gthc = index_of(cols, {"thread_id", "session_id", "conversation_id"});
                if (objc >= 0 && gthc >= 0) {
                    any_adapter         = true;
                    const int gtsc      = index_of(cols, {"created_at_ms", "created_at", "timestamp", "ts"});
                    const int gstatc    = index_of(cols, {"status", "state"});
                    std::string gsql    = "SELECT " + quote_ident(cols[static_cast<size_t>(gthc)]) +
                                          ", " + quote_ident(cols[static_cast<size_t>(objc)]);
                    gsql += gstatc >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(gstatc)]) : ", NULL";
                    gsql += gtsc >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(gtsc)]) : ", NULL";
                    gsql += " FROM " + quote_ident(t);
                    if (gtsc >= 0) {
                        gsql += " WHERE " + quote_ident(cols[static_cast<size_t>(gtsc)]) + " > ?1";
                        gsql += " ORDER BY " + quote_ident(cols[static_cast<size_t>(gtsc)]) + " ASC";
                    }
                    try {
                        StmtHandle gq = prepare(sdb.get(), gsql);
                        if (gtsc >= 0) bind_i64(gq.get(), 1, prior_last_ts);
                        while (step_row(gq.get())) {
                            if (cancel_now()) break;
                            const std::string session     = col_text(gq.get(), 0);
                            const std::string objective   = col_text(gq.get(), 1);
                            const std::string goal_status = col_text(gq.get(), 2);
                            if (trim(objective).empty()) {
                                ++st.skipped;
                                continue;
                            }
                            int64_t gts = 0;
                            if (gtsc >= 0 && !col_is_null(gq.get(), 3)) {
                                gts = normalize_ts(col_number(gq.get(), 3),
                                                   cols[static_cast<size_t>(gtsc)]);
                            }
                            std::string project;
                            const auto gpit = global_session_project.find(session);
                            if (gpit != global_session_project.end()) project = gpit->second;
                            /* Lifecycle state is side data, not prose: persist
                             * it in metadata_json so it never pollutes text. */
                            const std::string metadata =
                                goal_status.empty()
                                    ? std::string()
                                    : "{\"goal_status\":\"" + json_escape(goal_status) + "\"}";
                            emit(session, "goal", objective, gts, project, t, "goal_charter",
                                 metadata);
                        }
                    } catch (...) {
                        source_ok = false;
                        nodata.insert("NODATA:" + src.name + ":" + t + ":query-failed");
                    }
                    continue;
                }

                /* Codex thread-history adapter: `thread_items(thread_id,
                 * item_type, item_json, created_at_ms)`.  The message text is
                 * nested inside item_json (user content is an array of parts),
                 * so SQLite's JSON1 functions extract it per item type.  The
                 * thread -> cwd mapping lives in another database and is
                 * resolved by the global session map. */
                const int ijc = index_of(cols, {"item_json"});
                const int thc = index_of(cols, {"thread_id"});
                const int itc = index_of(cols, {"item_type"});
                if (ijc >= 0 && thc >= 0 && itc >= 0) {
                    any_adapter = true;
                    const std::string ij = quote_ident(cols[static_cast<size_t>(ijc)]);
                    const std::string th = quote_ident(cols[static_cast<size_t>(thc)]);
                    const std::string it = quote_ident(cols[static_cast<size_t>(itc)]);
                    const int tsc = index_of(cols, {"created_at_ms", "created_at", "timestamp", "ts"});
                    /* Inlined into the outer statement: real column references
                     * instead of ?1/?2, so the old per-row prepare/step of a
                     * second statement disappears.  Every JSON function is
                     * guarded by json_valid / json_type so one odd row cannot
                     * abort the whole table. */
                    const std::string text_expr =
                        "CASE WHEN json_valid(" + ij + ")=0 THEN NULL "
                        "WHEN " + it + "='userMessage' AND json_type(" + ij +
                        ",'$.content')='array' THEN (SELECT group_concat(json_extract(e.value,'$.text'), "
                        "char(10)) FROM json_each(" + ij +
                        ",'$.content') e WHERE e.type='object' AND json_extract(e.value,'$.text') IS NOT NULL) "
                        "WHEN " + it + "='agentMessage' THEN json_extract(" + ij + ",'$.text') "
                        "WHEN " + it + "='reasoning' AND json_type(" + ij +
                        ",'$.summary')='array' THEN (SELECT group_concat(e.value, char(10)) FROM "
                        "json_each(" + ij + ",'$.summary') e WHERE e.type='text') "
                        "WHEN " + it + "='hookPrompt' AND json_type(" + ij +
                        ",'$.fragments')='array' THEN (SELECT group_concat("
                        "json_extract(e.value,'$.text'), char(10)) FROM json_each(" + ij +
                        ",'$.fragments') e WHERE e.type='object' AND json_extract(e.value,'$.text') IS NOT NULL) "
                        "WHEN " + it + "='webSearch' THEN json_extract(" + ij + ",'$.query') "
                        "WHEN " + it + "='fileChange' AND json_type(" + ij +
                        ",'$.changes')='array' THEN (SELECT group_concat(coalesce(json_extract("
                        "e.value,'$.path'), json_extract(e.value,'$.file')), char(10)) FROM json_each(" +
                        ij + ",'$.changes') e WHERE e.type='object') ELSE NULL END";
                    /* SQL pushdown: only conversational item types, only rows
                     * newer than the committed watermark, and no empty
                     * reasoning shells.  The old statement read every tool
                     * stdout/blob row (860 MB, 82.5%) and discarded it in C++. */
                    const std::string ts_col =
                        tsc >= 0 ? quote_ident(cols[static_cast<size_t>(tsc)]) : std::string();
                    std::string where = " WHERE ";
                    if (tsc >= 0) where += ts_col + " > ?1 AND ";
                    where += it +
                             " IN ('userMessage','agentMessage','reasoning','hookPrompt',"
                             "'webSearch','fileChange')";
                    where += " AND (" + it +
                             " != 'reasoning' OR CASE WHEN json_valid(" + ij +
                             ") THEN (json_array_length(" + ij +
                             ",'$.summary') > 0 OR json_array_length(" + ij +
                             ",'$.content') > 0) ELSE 1 END)";
                    const std::string phase_expr =
                        "CASE WHEN json_valid(" + ij + ")=0 THEN NULL ELSE json_extract(" + ij +
                        ",'$.phase') END";
                    const std::string outer_sql =
                        "SELECT " + th + ", " + it + ", " +
                        (tsc >= 0 ? ts_col : std::string("NULL")) + ", json_valid(" + ij + "), " +
                        text_expr + ", " + phase_expr + " FROM " + quote_ident(t) + where +
                        (tsc >= 0 ? " ORDER BY " + ts_col + " ASC" : "");
                    size_t malformed = 0;
                    try {
                        StmtHandle outer = prepare(sdb.get(), outer_sql);
                        if (tsc >= 0) bind_i64(outer.get(), 1, prior_last_ts);
                        while (step_row(outer.get())) {
                            if (cancel_now()) break;
                            if (col_i64(outer.get(), 3) == 0) {
                                ++malformed;
                                continue;
                            }
                            const std::string session = col_text(outer.get(), 0);
                            const std::string item    = col_text(outer.get(), 1);
                            int64_t ts_ms             = 0;
                            if (tsc >= 0 && !col_is_null(outer.get(), 2)) {
                                ts_ms = normalize_ts(col_number(outer.get(), 2),
                                                     cols[static_cast<size_t>(tsc)]);
                            }
                            std::string text = col_text(outer.get(), 4);
                            const std::string phase =
                                col_is_null(outer.get(), 5) ? std::string()
                                                           : col_text(outer.get(), 5);

                            if (trim(text).empty()) {
                                ++st.skipped;
                                continue;
                            }
                            std::string role;
                            std::string kind = "message";
                            if (item == "userMessage") {
                                role = "user";
                                /* IDE-setup header is boilerplate, not the
                                 * operator's request: keep the request clean and
                                 * preserve the header outside project memory. */
                                SplitCodexPrompt split = split_codex_ide_header(text);
                                if (!split.stripped_ide_header.empty()) {
                                    text = std::move(split.clean_request);
                                    quarantine(session, "system", split.stripped_ide_header,
                                               ts_ms, {}, t, "codex-ide-context");
                                }
                            } else if (item == "agentMessage") {
                                role = "assistant";
                                /* Preserve agentMessage.phase in the kind. */
                                if (phase == "commentary") kind = "commentary";
                                else if (phase == "final_answer") kind = "final_answer";
                            } else if (item == "reasoning") {
                                role = "reasoning";
                            } else if (item == "hookPrompt") {
                                role = "system";
                                kind = "hook_prompt";
                            } else if (item.find("developer") != std::string::npos) {
                                role = "system";
                            } else {
                                role = "tool";
                            }
                            emit(session, role, text, ts_ms, {}, t, kind);
                        }
                    } catch (...) {
                        source_ok = false;
                        nodata.insert("NODATA:" + src.name + ":" + t + ":query-failed:" +
                                      sqlite_msg(sdb.get()));
                    }
                    if (malformed > 0) {
                        nodata.insert("NODATA:" + src.name + ":" + t + ":malformed-json");
                        st.skipped += malformed;
                    }
                    continue;
                }

                /* Antigravity step-payload adapter: `steps.step_payload` is a
                 * raw protobuf blob holding the real conversation text.  Each
                 * blob is walked for UTF-8 printable strings.  A string that
                 * also appears in the conversation's JSONL transcript is
                 * validated; strong prose is accepted; everything else is
                 * quarantined (never discarded) under the conversation id. */
                const int spc = index_of(cols, {"step_payload"});
                if (spc >= 0) {
                    any_adapter            = true;
                    const std::string cid  = fs::path(src.path).stem().string();
                    std::string transcript;
                    const std::string tpath = transcript_for_conversation_db(src.path);
                    if (!tpath.empty()) {
                        bool transcript_truncated = false;
                        read_text_file(tpath, &transcript, &transcript_truncated);
                        if (transcript_truncated) {
                            nodata.insert("NODATA:" + src.name + ":transcript-bounded:" +
                                          std::to_string(kMaxTranscriptBytes));
                        }
                    }
                    pb::WalkLimits limits;
                    limits.min_length  = 8;
                    limits.max_strings = 1024;
                    size_t payloads    = 0;
                    size_t oversized_payloads = 0;
                    /* Cross-check each unique string once: transcript.find is
                     * linear in the transcript, so repeats are cached.  The
                     * cache is hash-keyed and bounded by the same per-blob
                     * max_strings cap as the walk (never a full-string map);
                     * a positive hit is still re-verified against the
                     * transcript, so a hash collision can only lose a match
                     * (conservative), never invent one. */
                    cyber::mem::BoundedMap<uint64_t, uint8_t> match_cache(
                        static_cast<size_t>(limits.max_strings));
                    uint64_t match_tick = 0;
                    try {
                        StmtHandle q = prepare(sdb.get(),
                                               "SELECT " + quote_ident(cols[static_cast<size_t>(spc)]) +
                                                   " FROM " + quote_ident(t) + " WHERE " +
                                                   quote_ident(cols[static_cast<size_t>(spc)]) +
                                                   " IS NOT NULL");
                        while (step_row(q.get())) {
                            if (cancel_now()) break;
                            if (col_is_null(q.get(), 0)) continue;
                            const std::string blob = col_text(q.get(), 0);
                            if (blob.empty()) continue;
                            /* One blob is one row: bound it like every other
                             * text value instead of copying a multi-GB
                             * payload into RAM. */
                            if (blob.size() > kMaxTextBytes) {
                                ++oversized_payloads;
                                continue;
                            }
                            ++payloads;
                            const auto walk = pb::extract_strings(blob, limits);
                            for (const auto& n : walk.nodata) nodata.insert(n);
                            std::string ctx_role;
                            for (const auto& s : walk.strings) {
                                const std::string marker = marker_role(s);
                                if (!marker.empty()) {
                                    ctx_role = marker;
                                    continue;
                                }
                                bool matched  = false;
                                bool decided  = false;
                                const uint64_t match_key = fnv1a64(s);
                                if (const auto cached =
                                        match_cache.get(match_key, ++match_tick);
                                    cached.has_value()) {
                                    matched = *cached != 0;
                                    decided = true;
                                    if (matched) {
                                        /* Hash hit is not identity: never let a
                                         * collision promote an unvalidated
                                         * string to a transcript match. */
                                        matched = !transcript.empty() &&
                                                  transcript.find(s) != std::string::npos;
                                        if (!matched) {
                                            match_cache.put(match_key, 0, match_tick);
                                        }
                                    }
                                }
                                if (!decided) {
                                    ++st.decoded_strings; /* unique strings decided */
                                    if (s.size() >= 16 && !transcript.empty()) {
                                        ++st.decoded_candidates;
                                        matched = transcript.find(s) != std::string::npos;
                                        if (matched) ++st.decoded_matched;
                                    }
                                    match_cache.put(match_key, matched ? 1 : 0, match_tick);
                                }
                                const std::string role =
                                    ctx_role.empty() ? "unknown" : ctx_role;
                                if (matched || strong_prose(s)) {
                                    const bool kept = emit(cid, role, s, 0, {}, t,
                                                           matched ? "message" : "decoded");
                                    if (kept) ++st.validated;
                                } else {
                                    quarantine(cid, role, s, 0, {}, t,
                                               "NODATA:unvalidated-protobuf-string");
                                }
                            }
                        }
                    } catch (...) {
                        source_ok = false;
                        nodata.insert("NODATA:" + src.name + ":" + t + ":query-failed");
                    }
                    if (payloads == 0) {
                        nodata.insert("NODATA:" + src.name + ":" + t + ":no-payloads");
                    }
                    if (oversized_payloads > 0) {
                        nodata.insert("NODATA:" + src.name + ":" + t +
                                      ":payload-too-large:" +
                                      std::to_string(oversized_payloads));
                        st.skipped += oversized_payloads;
                    }
                    continue;
                }

                /* Transcript / FTS adapter: user_body + agent_body are the
                 * user and model halves of the conversation. */
                const int ub = index_of(cols, {"user_body"});
                const int ab = index_of(cols, {"agent_body"});
                if (ub >= 0 && ab >= 0) {
                    any_adapter          = true;
                    const int sc         = pick_session_col(cols);
                    const int tsc        = index_of(cols, {"last_modified_time",
                                                          "last_step_created_at"});
                    const int wcol       = index_of(cols, {"workspace"});
                    const int pcol       = index_of(cols, {"project"});
                    std::string sql      = "SELECT " + quote_ident(cols[static_cast<size_t>(ub)]) +
                                           ", " + quote_ident(cols[static_cast<size_t>(ab)]);
                    sql += sc >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(sc)]) : ", NULL";
                    sql += tsc >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(tsc)]) : ", NULL";
                    sql += wcol >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(wcol)]) : ", NULL";
                    sql += pcol >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(pcol)]) : ", NULL";
                    sql += " FROM " + quote_ident(t);
                    try {
                        StmtHandle q = prepare(sdb.get(), sql);
                        while (step_row(q.get())) {
                            if (cancel_now()) break;
                            const std::string session = col_text(q.get(), 2);
                            int64_t ts_ms = 0;
                            if (!col_is_null(q.get(), 3)) {
                                ts_ms = parse_timestamp_ms(col_text(q.get(), 3));
                            }
                            std::string project;
                            for (int pc = 4; pc <= 5 && project.empty(); ++pc) {
                                if (col_is_null(q.get(), pc)) continue;
                                const std::string raw = normalize_root(col_text(q.get(), pc));
                                if (looks_absolute_path(raw)) project = raw;
                            }
                            if (project.empty()) {
                                const auto it = global_session_project.find(session);
                                if (it != global_session_project.end()) project = it->second;
                            }
                            emit(session, "user", col_text(q.get(), 0), ts_ms, project, t);
                            emit(session, "assistant", col_text(q.get(), 1), ts_ms, project, t);
                        }
                    } catch (...) {
                        source_ok = false;
                        nodata.insert("NODATA:" + src.name + ":" + t + ":query-failed");
                    }
                    continue;
                }

                /* Key/value adapter: VS Code `ItemTable(key, value)` and other
                 * two-column stores whose JSON value embeds conversation
                 * entries.  Non-JSON values are base64 protobuf agent state:
                 * they are decoded, and only undecodable ones are typed NODATA
                 * (never silently dropped). */
                const int kc = index_of(cols, {"key", "name", "k"});
                const int vc = index_of(cols, {"value", "v", "data"});
                if (cols.size() == 2 && kc >= 0 && vc >= 0) {
                    any_adapter    = true;
                    size_t entries = 0;
                    size_t nonjson = 0;
                    size_t oversize = 0;
                    /* VS Code `state.vscdb` ItemTable: credential-bearing keys
                     * are filtered IN SQL so their values are never read, and
                     * UI-sync protobuf values are reported, not scraped. */
                    const bool is_vscdb = ends_with(src.path, ".vscdb");
                    const std::string kexpr = quote_ident(cols[static_cast<size_t>(kc)]);
                    const std::string vexpr = quote_ident(cols[static_cast<size_t>(vc)]);
                    std::string kv_sql = "SELECT " + kexpr + ", " + vexpr + " FROM " +
                                         quote_ident(t);
                    if (is_vscdb) {
                        kv_sql += " WHERE ";
                        const char* denied[] = {"auth", "token", "oauth", "secret",
                                                "cookie", "password", "credential"};
                        bool first = true;
                        for (const char* needle : denied) {
                            if (!first) kv_sql += " AND ";
                            first = false;
                            kv_sql += "instr(lower(" + kexpr + "),'" + needle + "') = 0";
                        }
                    }
                    try {
                        StmtHandle q = prepare(sdb.get(), kv_sql);
                        while (step_row(q.get())) {
                            if (cancel_now()) break;
#if defined(CYBER_INGEST_TEST_HOOKS)
                            ++g_kv_rows_fetched;
#endif
                            const std::string key = col_text(q.get(), 0);
                            /* Defense in depth: the SQL WHERE already filters
                             * these, so this never fires for state.vscdb. */
                            if (is_vscdb && is_denied_vscdb_key(key)) continue;
                            const std::string val = trim(col_text(q.get(), 1));
                            if (val.empty()) continue;
                            if (val.front() != '{' && val.front() != '[') {
                                /* VS Code UI-sync state is protobuf UI state,
                                 * not conversation: do not scrape it.  The
                                 * rest of a .vscdb is agent state and is
                                 * decoded below like any other store. */
                                if (is_vscdb && is_vscdb_ui_sync_key(key)) {
                                    ++nonjson;
                                    continue;
                                }
                                /* Not JSON: agent state is often a base64
                                 * protobuf blob.  Decode it; prose strings
                                 * stay, everything else is quarantined with a
                                 * typed reason.  Only a failed decode is
                                 * NODATA. */
                                if (val.size() > kMaxTextBytes) {
                                    ++oversize;
                                    continue;
                                }
                                std::string raw;
                                std::string perr;
                                if (!pb::base64_decode(val, &raw, &perr)) {
                                    ++nonjson;
                                    nodata.insert(perr);
                                    continue;
                                }
                                const auto walk = pb::extract_strings(raw);
                                for (const auto& n : walk.nodata) nodata.insert(n);
                                if (walk.strings.empty()) {
                                    ++nonjson;
                                    continue;
                                }
                                std::string ctx_role;
                                for (const auto& s : walk.strings) {
                                    const std::string marker = marker_role(s);
                                    if (!marker.empty()) {
                                        ctx_role = marker;
                                        continue;
                                    }
                                    if (decoded_seen.put(fnv1a64(key + "\x1f" + s), 1,
                                                         ++dedupe_tick)) {
                                        ++st.decoded_strings;
                                    }
                                    const std::string role =
                                        ctx_role.empty() ? "unknown" : ctx_role;
                                    if (strong_prose(s)) {
                                        if (emit(key, role, s, 0, {}, t, "decoded")) ++st.validated;
                                    } else {
                                        quarantine(key, role, s, 0, {}, t,
                                                   "NODATA:unvalidated-protobuf-string");
                                    }
                                }
                                continue;
                            }
                            if (val.size() > kMaxTextBytes) {
                                ++oversize;
                                continue;
                            }
                            for_each_json_object(val, [&](std::string_view obj) {
                                std::string text = first_text_field(
                                    obj, {"content", "text", "message", "prompt", "body"});
                                if (text.empty()) return;
                                std::string role = first_text_field(obj, {"role", "author", "sender"});
                                if (role.empty()) role = first_text_field(obj, {"type"});
                                std::string sess = first_text_field(
                                    obj, {"session_id", "conversation_id", "thread_id", "chat_id"});
                                if (sess.empty()) sess = key;
                                const std::string tsraw = first_text_field(
                                    obj, {"timestamp", "created_at", "ts", "time", "updated_at"});
                                std::string project = first_text_field(
                                    obj, {"cwd", "project_path", "workspace", "path", "root",
                                          "directory"});
                                project = normalize_root(project);
                                if (!looks_absolute_path(project)) project.clear();
                                emit(sess, role, text, parse_timestamp_ms(tsraw), project, t);
                                ++entries;
                            });
                        }
                    } catch (...) {
                        source_ok = false;
                        nodata.insert("NODATA:" + src.name + ":" + t + ":query-failed");
                    }
                    if (nonjson > 0) {
                        nodata.insert("NODATA:" + src.name + ":" + t + ":value-not-json");
                    }
                    if (oversize > 0) {
                        nodata.insert("NODATA:" + src.name + ":" + t + ":value-too-large");
                    }
                    if (entries == 0 && nonjson == 0 && oversize == 0) {
                        nodata.insert("NODATA:" + src.name + ":" + t + ":no-prompt-fields");
                    }
                    continue;
                }

                const int tc  = pick_text_col(cols);
                const int sc  = pick_session_col(cols);
                const int rc  = pick_role_col(cols);
                const int tsc = pick_ts_col(cols);
                const int pc  = pick_path_col(cols);
                if (tc < 0 || sc < 0) continue;
                if (rc < 0 && tsc < 0 && !has_name_hint(t)) continue;
                any_message_table = true;

                std::string sql = "SELECT " + quote_ident(cols[static_cast<size_t>(tc)]) + ", " +
                                  quote_ident(cols[static_cast<size_t>(sc)]);
                sql += rc >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(rc)]) : ", NULL";
                sql += tsc >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(tsc)]) : ", NULL";
                sql += pc >= 0 ? ", " + quote_ident(cols[static_cast<size_t>(pc)]) : ", NULL";
                sql += " FROM " + quote_ident(t);

                StmtHandle q;
                try {
                    q = prepare(sdb.get(), sql);
                } catch (...) {
                    source_ok = false;
                    nodata.insert("NODATA:" + src.name + ":" + t + ":query-failed");
                    continue;
                }

                while (step_row(q.get())) {
                    if (cancel_now()) break;
                    std::string text = extract_text(q.get(), 0, cols[static_cast<size_t>(tc)]);
                    std::string session = col_text(q.get(), 1);
                    const std::string role = normalize_role(col_text(q.get(), 2));
                    if (!budget.admit(text.size() + session.size() + role.size() + 24)) {
                        break;
                    }
                    if (trim(text).empty()) {
                        ++st.skipped;
                        continue;
                    }

                    int64_t ts_ms = 0;
                    if (!col_is_null(q.get(), 3)) {
                        ts_ms = normalize_ts(col_number(q.get(), 3),
                                             tsc >= 0 ? cols[static_cast<size_t>(tsc)] : "");
                    }

                    std::string project;
                    if (!col_is_null(q.get(), 4)) project = normalize_root(col_text(q.get(), 4));
                    if (project.empty()) {
                        const auto it = session_path.find(session);
                        if (it != session_path.end()) project = it->second;
                    }
                    emit(session, role, text, ts_ms, project, t);
                }
            }

            if (!any_adapter && !any_message_table) {
                nodata.insert("NODATA:" + src.name + ":no-message-table");
            } else if (source_records == 0 && !source_bounded && !source_cancelled) {
                nodata.insert("NODATA:" + src.name + ":no-records");
            }
            finish_source(!source_bounded);
        }

        /* Bounded tail of this run: the RingLog keeps the last 128 source
         * outcomes no matter how many sources (or how many GB) were walked. */
        if (!recent_events.empty()) {
            std::fprintf(stderr, "ingest: tail (%zu/%zu)\n", recent_events.size(),
                         recent_events.capacity());
            recent_events.for_each([](const IngestEvent& e) {
                std::fprintf(stderr, "ingest: tail %s %s bytes=%lld records=%zu ok=%d\n",
                             e.source, e.outcome, e.bytes, e.records, e.ok ? 1 : 0);
            });
        }

        begin_txn();
        exec_sql(db.get(), "DELETE FROM projects;");
        exec_sql(db.get(),
                 "INSERT INTO projects(project_root,records,first_ts,last_ts) "
                 "SELECT project_root, COUNT(*), MIN(ts_ms), MAX(ts_ms) FROM records "
                 "GROUP BY project_root;");
        commit_txn();
    } catch (const std::exception& e) {
        rollback_txn();
        if (err != nullptr) *err = std::string("NODATA:ingest-failed:") + e.what();
        return st;
    }

    st.sessions = sessions_seen.size();
    st.cancelled = st.cancelled_sources > 0;
    st.nodata.assign(nodata.begin(), nodata.end());
    if (err != nullptr) err->clear();
    return st;
}

/* ==================================================================== export */

bool FoldFilter::keeps(std::string_view role, std::string_view kind) const {
    if (role == "tool" && !include_tool) return false;
    if (role == "reasoning" && !include_reasoning) return false;
    if (kind == "decoded" && !include_decoded) return false;
    return true;
}

namespace {

/* `filter == nullptr` exports every record (the explicit single-project
 * export); a fold passes a filter so project memory stays conversation. */
bool export_project_markdown_impl(const std::string& out_db, const std::string& project_root,
                                  const std::string& out_md, std::string* err,
                                  const FoldFilter* filter) {
    DbHandle db = open_readonly(out_db);
    if (!db) {
        if (err != nullptr) *err = "NODATA:store-unreadable:" + out_db;
        return false;
    }

    StmtHandle q;
    try {
        q = prepare(db.get(),
                    "SELECT role,source,session_id,ts_ms,text,kind FROM records "
                    "WHERE project_root=?1 ORDER BY ts_ms, source, session_id, sha256");
    } catch (...) {
        if (err != nullptr) *err = "NODATA:store-schema-mismatch";
        return false;
    }
    bind_text(q.get(), 1, project_root);

    /* Streamed straight to the file: a project's memory can be hundreds of
     * MB and the old ostringstream held the whole transcript in RAM. */
    std::ofstream file(out_md);
    if (!file) {
        if (err != nullptr) *err = "NODATA:export-unwritable:" + out_md;
        return false;
    }

    file << "# Project: " << project_root << "\n\n";
    size_t rows = 0;
    while (step_row(q.get())) {
        const std::string role    = col_text(q.get(), 0);
        const std::string source  = col_text(q.get(), 1);
        const std::string session = col_text(q.get(), 2);
        const int64_t ts_ms       = col_i64(q.get(), 3);
        /* Records are redacted before they are persisted (see the header
         * contract); re-redacting here would be a second full pass over
         * hundreds of MB of text for nothing. */
        const std::string text    = col_text(q.get(), 4);
        const std::string kind    = col_text(q.get(), 5);
        if (filter != nullptr && !filter->keeps(role, kind)) continue;
        file << "## " << iso_utc(ts_ms) << " [" << role << "] " << source << "/" << session;
        if (kind != "message") file << " kind=" << kind;
        file << "\n\n" << text << "\n\n";
        ++rows;
    }

    /* Annotate the validated/quarantined split without folding quarantine
     * text into project memory. */
    std::map<std::string, int64_t> quarantined;
    try {
        StmtHandle qq = prepare(db.get(),
                                "SELECT reason, COUNT(*) FROM quarantine_records "
                                "WHERE project_root=?1 GROUP BY reason ORDER BY reason");
        bind_text(qq.get(), 1, project_root);
        while (step_row(qq.get())) quarantined[col_text(qq.get(), 0)] = col_i64(qq.get(), 1);
    } catch (...) {
        /* Older stores have no quarantine_records table. */
    }

    if (rows == 0) {
        file.close();
        std::error_code ec;
        fs::remove(out_md, ec);
        if (err != nullptr) *err = "NODATA:no-records:" + project_root;
        return false;
    }

    if (!quarantined.empty()) {
        file << "## Quarantined (not folded into project memory)\n\n";
        for (const auto& [reason, count] : quarantined) {
            file << "- " << count << " record(s): " << reason << "\n";
        }
        file << "\n";
    }

    file.flush();
    if (!file) {
        if (err != nullptr) *err = "NODATA:export-write-failed:" + out_md;
        return false;
    }
    if (err != nullptr) err->clear();
    return true;
}

} // namespace

bool export_project_markdown(const std::string& out_db, const std::string& project_root,
                             const std::string& out_md, std::string* err) {
    return export_project_markdown_impl(out_db, project_root, out_md, err, nullptr);
}

bool fold_into_project_memory(const std::string& out_db, const std::string& out_dir,
                              size_t* projects_written, std::string* err,
                              const FoldFilter& filter) {
    if (projects_written != nullptr) *projects_written = 0;
    DbHandle db = open_readonly(out_db);
    if (!db) {
        if (err != nullptr) *err = "NODATA:store-unreadable:" + out_db;
        return false;
    }

    std::vector<std::string> projects;
    try {
        StmtHandle q = prepare(db.get(), "SELECT DISTINCT project_root FROM records ORDER BY project_root");
        while (step_row(q.get())) projects.push_back(col_text(q.get(), 0));
    } catch (...) {
        if (err != nullptr) *err = "NODATA:store-schema-mismatch";
        return false;
    }
    if (projects.empty()) {
        if (err != nullptr) *err = "NODATA:no-records";
        return false;
    }

    std::error_code ec;
    fs::create_directories(out_dir, ec);
    if (ec) {
        if (err != nullptr) *err = "NODATA:export-unwritable:" + out_dir;
        return false;
    }

    size_t written = 0;
    for (const auto& project : projects) {
        std::string safe = project;
        for (char& c : safe) {
            if (c == '/' || c == '\\' || c == ':' || c == '\0') c = '_';
        }
        while (!safe.empty() && safe.front() == '_') safe.erase(safe.begin());
        if (safe.empty()) safe = "UNSCOPED";
        const std::string md = (fs::path(out_dir) / (safe + ".md")).string();
        std::string e;
        if (export_project_markdown_impl(out_db, project, md, &e, &filter)) ++written;
    }

    if (projects_written != nullptr) *projects_written = written;
    if (written == 0) {
        if (err != nullptr) *err = "NODATA:no-records";
        return false;
    }
    if (err != nullptr) err->clear();
    return true;
}

/* ===================================================================== query */

bool query_records(const std::string& out_db, const MemoryQuery& query,
                   std::vector<MemoryRecord>* rows, std::string* err) {
    if (rows != nullptr) rows->clear();
    DbHandle db = open_readonly(out_db);
    if (!db) {
        if (err != nullptr) *err = "NODATA:store-unreadable:" + out_db;
        return false;
    }

    std::string sql =
        "SELECT project_root,source,session_id,role,kind,ts_ms,text,sha256 FROM records";
    std::vector<std::string> clauses;
    if (!query.project.empty()) clauses.push_back("project_root=?");
    if (!query.kind.empty()) clauses.push_back("kind=?");
    if (!query.role.empty()) clauses.push_back("role=?");
    for (size_t i = 0; i < clauses.size(); ++i) {
        sql += i == 0 ? " WHERE " : " AND ";
        sql += clauses[i];
    }
    sql += " ORDER BY ts_ms, source, session_id, sha256 LIMIT ?";

    try {
        StmtHandle q = prepare(db.get(), sql);
        int idx = 1;
        if (!query.project.empty()) bind_text(q.get(), idx++, query.project);
        if (!query.kind.empty()) bind_text(q.get(), idx++, query.kind);
        if (!query.role.empty()) bind_text(q.get(), idx++, query.role);
        bind_i64(q.get(), idx, static_cast<int64_t>(query.limit == 0 ? 100 : query.limit));
        while (step_row(q.get())) {
            MemoryRecord r;
            r.project_root = col_text(q.get(), 0);
            r.source       = col_text(q.get(), 1);
            r.session_id   = col_text(q.get(), 2);
            r.role         = col_text(q.get(), 3);
            r.kind         = col_text(q.get(), 4);
            r.ts_ms        = col_i64(q.get(), 5);
            r.text         = col_text(q.get(), 6);
            r.sha256       = col_text(q.get(), 7);
            if (rows != nullptr) rows->push_back(std::move(r));
        }
    } catch (...) {
        if (err != nullptr) *err = "NODATA:store-schema-mismatch";
        return false;
    }
    if (err != nullptr) err->clear();
    return true;
}

bool memory_stats(const std::string& out_db, MemoryStats* stats, std::string* err) {
    MemoryStats st;
    DbHandle db = open_readonly(out_db);
    if (!db) {
        if (err != nullptr) *err = "NODATA:store-unreadable:" + out_db;
        return false;
    }
    auto count_by = [&](const char* column, std::map<std::string, size_t>& into) -> bool {
        try {
            StmtHandle q = prepare(db.get(), std::string("SELECT ") + column +
                                               ", COUNT(*) FROM records GROUP BY " + column +
                                               " ORDER BY " + column);
            while (step_row(q.get())) {
                into[col_text(q.get(), 0)] = static_cast<size_t>(col_i64(q.get(), 1));
            }
        } catch (...) {
            return false;
        }
        return true;
    };
    try {
        {
            StmtHandle q = prepare(db.get(),
                                   "SELECT COUNT(*), COUNT(DISTINCT project_root), "
                                   "COUNT(DISTINCT source), COUNT(DISTINCT session_id), "
                                   "COALESCE(MIN(ts_ms),0), COALESCE(MAX(ts_ms),0) FROM records");
            if (step_row(q.get())) {
                st.records  = static_cast<size_t>(col_i64(q.get(), 0));
                st.projects = static_cast<size_t>(col_i64(q.get(), 1));
                st.sources  = static_cast<size_t>(col_i64(q.get(), 2));
                st.sessions = static_cast<size_t>(col_i64(q.get(), 3));
                st.first_ts = col_i64(q.get(), 4);
                st.last_ts  = col_i64(q.get(), 5);
            }
        }
        if (!count_by("project_root", st.per_project) ||
            !count_by("kind", st.per_kind) || !count_by("role", st.per_role) ||
            !count_by("source", st.per_source)) {
            if (err != nullptr) *err = "NODATA:store-schema-mismatch";
            return false;
        }
        try {
            StmtHandle q = prepare(db.get(), "SELECT COUNT(*) FROM quarantine_records");
            if (step_row(q.get())) st.quarantined = static_cast<size_t>(col_i64(q.get(), 0));
        } catch (...) {
            st.quarantined = 0; /* older store: no quarantine table */
        }
    } catch (...) {
        if (err != nullptr) *err = "NODATA:store-schema-mismatch";
        return false;
    }
    if (stats != nullptr) *stats = std::move(st);
    if (err != nullptr) err->clear();
    return true;
}

/* ================================================= pluggable agent adapters */
/* Plan 30 §9.2.1 `IAgentDbAdapter` ABI.  These adapters are a pure streaming
 * surface: they never materialize a database, never write to the source and
 * never hand a raw JSON envelope to a consumer.  `ingest()` keeps its own
 * internal paths; this is the reusable ABI layer on top of the same rules. */

namespace {

/* Peak resident set (MiB) from the kernel's high-water mark.  Returns 0 when
 * /proc is unavailable; the field is a measurement, not a claim. */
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

/* Prompt classifier -> ABI record kind.  Only the kind is tagged; the text is
 * never rewritten or dropped. */
RecordKind kind_for_prompt(std::string_view text) {
    const std::string cls = classify_agent_prompt(text);
    if (cls == "auto_dispatch") return RecordKind::AutoDispatch;
    if (cls == "cron_monitor") return RecordKind::CronMonitor;
    return RecordKind::Message;
}

/* Metadata is structured side data, never conversation text. */
std::string record_metadata_json(const char* table, const std::string& row_type) {
    return std::string("{\"adapter\":\"opencode_v2\",\"table\":\"") + table +
           "\",\"row_type\":\"" + json_escape(row_type) + "\"}";
}

/* A file the OpenCode adapter may open: a SQLite store, never a WAL/SHM
 * sidecar and never a locked telemetry database. */
bool is_opencode_store_candidate(const fs::path& p) {
    const std::string name = p.filename().string();
    const std::string ext  = p.extension().string();
    if (ends_with(name, "-wal") || ends_with(name, "-shm")) return false;
    if (ext != ".db" && ext != ".sqlite" && ext != ".sqlite3" && ext != ".vscdb") return false;
    if (name == "declarative_performance_observer.db") return false;
    return true;
}

/* OpenCode v2 conversational store adapter.
 *
 * Read only:
 *   - session_message: type = 'user' -> $.metadata.displayText, else $.text,
 *     tagged Message / AutoDispatch / CronMonitor.
 *   - session_part   : type IN ('text','reasoning') -> $.text; tool, patch,
 *     snapshot and any other part type is never selected, so a raw tool blob
 *     cannot reach a consumer.
 * Attribution is the project worktree, falling back to the session directory,
 * then `UNSCOPED` (never guessed).
 *
 * Watermarks: `last_rowid` is the session_message stream position and
 * `last_ordinal` the session_part position (both are SQLite rowids, so each
 * table resumes independently); `last_ts_ms` is the highest normalized stamp
 * seen.  They advance per handled row, so a batch cut at kMaxBatchRows can
 * never skip a row: the next call resumes strictly after it. */
class OpenCodeV2Adapter final : public IAgentDbAdapter {
public:
    std::string_view adapter_name() const noexcept override { return "opencode_v2"; }

    std::vector<fs::path> discover(const fs::path& user_home) const override {
        std::vector<fs::path> out;
        std::set<std::string> seen;
        const fs::path roots[] = {
            user_home / ".local/share/opencode",
            user_home / ".config/ai.opencode.desktop.dev/opencode",
        };
        for (const fs::path& root : roots) {
            std::error_code ec;
            if (!fs::is_directory(root, ec) || ec) continue;
            fs::directory_iterator it(root, ec), end;
            for (; !ec && it != end; it.increment(ec)) {
                if (it->is_directory(ec)) continue;
                const fs::path p = it->path();
                if (!is_opencode_store_candidate(p)) continue;
                if (::access(p.c_str(), R_OK) != 0) continue;
                const std::string canon = canonical(p.string());
                if (!seen.insert(canon).second) continue;
                out.emplace_back(canon);
            }
        }
        std::sort(out.begin(), out.end());
        return out;
    }

    IngestBatchStats stream_delta(
        const fs::path& source_path, const WatermarkState& wm, WatermarkState* out_new_wm,
        const std::function<void(NormalizedRecord&&)>& on_record,
        const std::function<void(std::string_view, std::string_view)>& on_quarantine)
        const override {
        const auto      started = std::chrono::steady_clock::now();
        IngestBatchStats stats;
        /* records_deduped stays 0: de-duplication is the consumer's persisted
         * identity (UNIQUE sha256(source_kind||session||role||text) in the
         * store), not an in-batch filter that could hide a real repeat. */
        WatermarkState   next  = wm;
        const std::string path = source_path.string();

        auto finish = [&](std::string notes) {
            if (!notes.empty()) {
                if (!stats.nodata_notes.empty()) stats.nodata_notes.push_back('\n');
                stats.nodata_notes += std::move(notes);
            }
            stats.peak_rss_mib = peak_rss_mib();
            stats.elapsed_ms   = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - started)
                    .count());
            if (out_new_wm != nullptr) *out_new_wm = next;
            return stats;
        };

        if (!on_record) return finish("NODATA:opencode_v2:no-record-sink");

        struct stat sb{};
        if (::stat(path.c_str(), &sb) != 0) {
            return finish("NODATA:opencode_v2:unreadable:" + path);
        }
        const int64_t file_ino      = static_cast<int64_t>(sb.st_ino);
        const int64_t file_size     = static_cast<int64_t>(sb.st_size);
        const int64_t file_mtime_ns = static_cast<int64_t>(sb.st_mtim.tv_sec) * 1000000000LL +
                                     static_cast<int64_t>(sb.st_mtim.tv_nsec);
        next.file_inode    = file_ino;
        next.file_size     = file_size;
        next.file_mtime_ns = file_mtime_ns;

        DbHandle db = open_readonly(path);
        if (!db) return finish("NODATA:opencode_v2:unreadable:" + path);

        std::vector<std::string> tbls;
        try {
            tbls = tables_of(db.get());
        } catch (const std::exception&) {
            return finish("NODATA:opencode_v2:introspection-failed:" + path);
        }
        if (!is_opencode_v2_schema(tbls)) {
            return finish("NODATA:opencode_v2:schema-mismatch:" +
                          source_path.filename().string());
        }

        /* Resume when this is the same file and it has not shrunk.  Agent
         * stores are append-only: growth (and the mtime change that comes with
         * it) leaves every rowid <= the watermark intact, so a live store must
         * continue instead of restarting at 0.  A different inode or a smaller
         * file is a replaced/vacuumed store; then the scan restarts and the
         * consumer's unique key absorbs the overlap. */
        const bool identity_matches =
            wm.file_inode != 0 && wm.file_inode == file_ino && file_size >= wm.file_size;
        const int64_t msg_resume =
            identity_matches ? std::max<int64_t>(wm.last_rowid, 0) : 0;
        const int64_t part_resume =
            identity_matches ? std::max<int64_t>(wm.last_ordinal, 0) : 0;

        auto has_col = [&](const char* table, const char* column) -> bool {
            if (!has_table(tbls, table)) return false;
            try {
                const auto cols = columns_of(db.get(), table);
                return std::find(cols.begin(), cols.end(), column) != cols.end();
            } catch (...) {
                return false;
            }
        };
        const bool has_project = has_table(tbls, "project") &&
                                 has_col("project", "id") && has_col("project", "worktree");
        const bool has_parts = has_table(tbls, "session_part");
        const bool has_dir   = has_col("session_v2", "directory");
        const bool msg_ts    = has_col("session_message", "time_created");
        const bool part_ts   = has_col("session_part", "time_created");

        const std::string dir_expr = has_dir ? "s.directory" : "''";
        const std::string project_expr =
            has_project
                ? "COALESCE(NULLIF(p.worktree,''), NULLIF(" + dir_expr + ",''), 'UNSCOPED')"
                : "COALESCE(NULLIF(" + dir_expr + ",''), 'UNSCOPED')";
        const std::string project_join =
            has_project ? "LEFT JOIN project p ON p.id = s.project_id " : "";

        uint64_t rows_handled = 0;
        bool     batch_full   = false;
        SourceBudget budget(ingest_limits());

        auto handle_row = [&](int64_t rowid, const std::string& session,
                              const std::string& project_raw, const std::string& row_type,
                              int64_t ts_raw, const std::string& raw_text, const char* table) {
            /* Charge the row before the watermark moves: a refused row is
             * resumed by the next call, never skipped. */
            if (!budget.admit(raw_text.size() + session.size() + project_raw.size() +
                              row_type.size() + 16)) {
                batch_full = true;
                return;
            }
            const bool is_user = std::string_view(table) == "session_message";
            if (is_user) {
                if (rowid > next.last_rowid) next.last_rowid = rowid;
            } else if (rowid > next.last_ordinal) {
                next.last_ordinal = rowid;
            }
            const int64_t ts_ms = normalize_ts_ms(ts_raw);
            if (ts_ms > next.last_ts_ms) next.last_ts_ms = ts_ms;

            std::string text = cap_text(trim(raw_text));
            if (text.empty()) return; /* never a raw envelope */
            text = redact_secrets(text);

            const cyber::fortress::AirlockVerdict airlock =
                cyber::fortress::screen_external_text(
                    cyber::fortress::TrustOrigin::IngestedAgentHistory, text);
            if (airlock.quarantined) {
                ++stats.records_quarantined;
                if (on_quarantine) {
                    on_quarantine(airlock.reason,
                                  std::string_view(text).substr(0, 256));
                }
                if (++rows_handled >= kMaxBatchRows) batch_full = true;
                return;
            }

            NormalizedRecord rec;
            rec.source_kind  = "opencode_v2";
            rec.source_path  = path;
            rec.project_root = normalize_root(project_raw);
            /* `target_project` is cross-directory attribution: this store does
             * not carry a secondary repo, so it stays empty (typed absence)
             * instead of guessing one from prose. */
            rec.session_id = session;
            /* parent_session_id stays empty: session_v2's parent link is not
             * needed for content-addressed records (typed absence, not ""). */
            rec.role       = is_user ? RecordRole::User
                                    : (row_type == "reasoning" ? RecordRole::Reasoning
                                                              : RecordRole::Assistant);
            if (is_user) {
                rec.kind = kind_for_prompt(text);
                if (rec.kind == RecordKind::AutoDispatch) ++stats.auto_dispatches_tagged;
            } else {
                rec.kind = row_type == "reasoning" ? RecordKind::Message
                                                  : RecordKind::Commentary;
            }
            rec.ts_ms           = ts_ms;
            rec.clean_text      = std::move(text);
            rec.metadata_json   = record_metadata_json(table, row_type);
            rec.source_rowid    = static_cast<uint64_t>(rowid);
            rec.source_ordinal  = static_cast<uint64_t>(rowid);
            rec.source_byte_off = 0; /* SQLite rows have no stable byte offset */
            on_record(std::move(rec));
            ++stats.records_emitted;
            if (++rows_handled >= kMaxBatchRows) batch_full = true;
        };

        auto run = [&](const char* table, const std::string& sql, bool is_user) {
            StmtHandle q = prepare(db.get(), sql);
            bind_i64(q.get(), 1, is_user ? msg_resume : part_resume);
            while (step_row(q.get())) {
                const int64_t rowid      = col_i64(q.get(), 0);
                const std::string sess   = col_text(q.get(), 1);
                const std::string proj   = col_text(q.get(), 2);
                if (is_user) {
                    handle_row(rowid, sess, proj, "user", col_i64(q.get(), 3),
                               col_text(q.get(), 4), table);
                } else {
                    handle_row(rowid, sess, proj, col_text(q.get(), 3), col_i64(q.get(), 4),
                               col_text(q.get(), 5), table);
                }
                if (batch_full) break;
            }
        };

        std::string user_sql =
            "SELECT m.rowid, m.session_id, " + project_expr + ", ";
        user_sql += msg_ts ? "m.time_created" : "0";
        user_sql +=
            ", CASE WHEN json_valid(m.data) THEN "
            "COALESCE(NULLIF(json_extract(m.data,'$.metadata.displayText'),''), "
            "json_extract(m.data,'$.text'), '') ELSE '' END "
            "FROM session_message m JOIN session_v2 s ON s.id = m.session_id ";
        user_sql += project_join;
        user_sql += "WHERE m.type='user' AND m.rowid > ?1 ORDER BY m.rowid ASC";

        try {
            run("session_message", user_sql, true);
        } catch (const std::exception&) {
            return finish("NODATA:opencode_v2:session_message:query-failed:" + path);
        }

        if (!batch_full && has_parts) {
            std::string part_sql =
                "SELECT sp.rowid, sp.session_id, " + project_expr + ", sp.type, ";
            part_sql += part_ts ? "sp.time_created" : "0";
            part_sql +=
                ", CASE WHEN json_valid(sp.data) THEN "
                "COALESCE(json_extract(sp.data,'$.text'),'') ELSE '' END "
                "FROM session_part sp JOIN session_v2 s ON s.id = sp.session_id ";
            part_sql += project_join;
            part_sql +=
                "WHERE sp.type IN ('text','reasoning') AND sp.rowid > ?1 "
                "ORDER BY sp.rowid ASC";
            try {
                run("session_part", part_sql, false);
            } catch (const std::exception&) {
                return finish("NODATA:opencode_v2:session_part:query-failed:" + path);
            }
        }
        return finish(budget.refused() ? budget.refusal : std::string{});
    }
};

/* ---------------------------------------------- multi-DB adapter family --- */
/* Plan 30 §9.2's 4-DB engine: OpenCode v2, Codex, Antigravity and the
 * harness's own `agent_memory` store behind one streaming ABI.  Every adapter
 * below obeys the same three rules:
 *   1. schema detection is structural and an unknown schema is refused with a
 *      typed `NODATA:<adapter>:schema-mismatch` - never a generic scan;
 *   2. only known conversational columns are selected, so a tool/patch/
 *      snapshot blob can never reach a consumer as "text" (no raw fallback);
 *   3. the source is opened read-only, the kMaxBatchRows boundary is honoured
 *      and every record passes the U08 airlock. */

/* Private per-batch bookkeeping shared by the adapters. */
struct BatchState {
    std::chrono::steady_clock::time_point started{std::chrono::steady_clock::now()};
    IngestBatchStats stats;
    WatermarkState   next;
    std::vector<std::string> notes;

    explicit BatchState(const WatermarkState& wm) : next(wm) {}

    void note(std::string n) {
        if (!n.empty()) notes.push_back(std::move(n));
    }

    IngestBatchStats finish(WatermarkState* out_new_wm) {
        for (const auto& n : notes) {
            if (!stats.nodata_notes.empty()) stats.nodata_notes.push_back('\n');
            stats.nodata_notes += n;
        }
        stats.peak_rss_mib = peak_rss_mib();
        stats.elapsed_ms   = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started)
                .count());
        if (out_new_wm != nullptr) *out_new_wm = next;
        return stats;
    }
};

bool file_identity(const std::string& path, int64_t* ino, int64_t* size, int64_t* mtime_ns) {
    struct stat sb{};
    if (::stat(path.c_str(), &sb) != 0) return false;
    *ino      = static_cast<int64_t>(sb.st_ino);
    *size     = static_cast<int64_t>(sb.st_size);
    *mtime_ns = static_cast<int64_t>(sb.st_mtim.tv_sec) * 1000000000LL +
                static_cast<int64_t>(sb.st_mtim.tv_nsec);
    return true;
}

/* Appends `"key":"value"` to an object that already contains at least one
 * field.  Empty values are typed absence and are omitted, never written as "". */
void append_meta_field(std::string& obj, const char* key, const std::string& value) {
    if (value.empty()) return;
    if (obj.size() > 1) obj.push_back(',');
    obj.push_back('"');
    obj += key;
    obj += "\":\"";
    obj += json_escape(value);
    obj.push_back('"');
}

RecordRole abi_role(const std::string& raw) {
    const std::string r = normalize_role(raw);
    if (r == "user") return RecordRole::User;
    if (r == "assistant") return RecordRole::Assistant;
    if (r == "reasoning") return RecordRole::Reasoning;
    if (r == "system") return RecordRole::System;
    if (r == "goal") return RecordRole::Goal;
    return RecordRole::System; /* tool / unknown never masquerades as the operator */
}

RecordKind abi_kind(const std::string& raw) {
    if (raw == "final_answer") return RecordKind::FinalAnswer;
    if (raw == "commentary") return RecordKind::Commentary;
    if (raw == "auto_dispatch") return RecordKind::AutoDispatch;
    if (raw == "cron_monitor") return RecordKind::CronMonitor;
    if (raw == "subagent_dispatch") return RecordKind::SubagentDispatch;
    if (raw == "goal_charter") return RecordKind::GoalCharter;
    if (raw == "summary") return RecordKind::Summary;
    return RecordKind::Message;
}

/* Raw span of a TOP-LEVEL key's value (string quotes included).  Used for the
 * numeric timestamp fields the string-only helper cannot read. */
bool json_top_level_raw(std::string_view json, std::string_view key, std::string_view* out) {
    int    depth = 0;
    size_t i     = 0;
    while (i < json.size()) {
        const char c = json[i];
        if (c == '"') {
            std::string  s;
            const size_t after = parse_json_string(json, i, &s);
            if (after == 0) return false;
            if (depth == 1 && s == key) {
                size_t j = after;
                while (j < json.size() && is_space(json[j])) ++j;
                if (j < json.size() && json[j] == ':') {
                    ++j;
                    while (j < json.size() && is_space(json[j])) ++j;
                    const size_t start = j;
                    if (j < json.size() && json[j] == '"') {
                        std::string v;
                        const size_t e = parse_json_string(json, j, &v);
                        if (e == 0) return false;
                        *out = json.substr(start, e - start);
                        return true;
                    }
                    int d = 0;
                    while (j < json.size()) {
                        const char cc = json[j];
                        if (cc == '"') {
                            std::string dummy;
                            const size_t e = parse_json_string(json, j, &dummy);
                            if (e == 0) return false;
                            j = e;
                            continue;
                        }
                        if (cc == '{' || cc == '[') {
                            ++d;
                        } else if (cc == '}' || cc == ']') {
                            if (d == 0) break;
                            --d;
                        } else if (cc == ',' && d == 0) {
                            break;
                        }
                        ++j;
                    }
                    *out = json.substr(start, j - start);
                    return true;
                }
            }
            i = after;
            continue;
        }
        if (c == '{' || c == '[') ++depth;
        else if (c == '}' || c == ']') --depth;
        ++i;
    }
    return false;
}

bool json_top_level_int64(std::string_view json, std::string_view key, int64_t* out) {
    std::string_view raw;
    if (!json_top_level_raw(json, key, &raw)) return false;
    const std::string s = trim(raw);
    if (s.empty() || s.front() == '"') return false;
    try {
        *out = std::stoll(s);
    } catch (...) {
        return false;
    }
    return true;
}

/* ------------------------------------------------------------ Codex adapter */
class CodexAdapter final : public IAgentDbAdapter {
public:
    std::string_view adapter_name() const noexcept override { return "codex"; }

    std::vector<fs::path> discover(const fs::path& user_home) const override {
        std::vector<fs::path> out;
        std::set<std::string> seen;
        const fs::path        root = user_home / ".codex";
        std::error_code       ec;
        if (!fs::is_directory(root, ec) || ec) return out;
        fs::directory_iterator it(root, ec), end;
        for (; !ec && it != end; it.increment(ec)) {
            if (it->is_directory(ec)) continue;
            const fs::path      p    = it->path();
            const std::string   name = p.filename().string();
            const std::string   ext  = p.extension().string();
            if (ends_with(name, "-wal") || ends_with(name, "-shm")) continue;
            if (ext != ".db" && ext != ".sqlite" && ext != ".sqlite3") continue;
            /* Telemetry, not conversation (Plan 30 §9.2 Stage 1). */
            if (starts_with(name, "logs_2") || starts_with(name, "memories_1") ||
                starts_with(name, "queue_1")) {
                continue;
            }
            if (::access(p.c_str(), R_OK) != 0) continue;
            const std::string canon = canonical(p.string());
            if (!seen.insert(canon).second) continue;
            out.emplace_back(canon);
        }
        std::sort(out.begin(), out.end());
        return out;
    }

    IngestBatchStats stream_delta(
        const fs::path& source_path, const WatermarkState& wm, WatermarkState* out_new_wm,
        const std::function<void(NormalizedRecord&&)>& on_record,
        const std::function<void(std::string_view, std::string_view)>& on_quarantine)
        const override {
        BatchState        b(wm);
        const std::string path = source_path.string();

        if (!on_record) {
            b.note("NODATA:codex:no-record-sink");
            return b.finish(out_new_wm);
        }
        int64_t ino = 0, size = 0, mtime = 0;
        if (!file_identity(path, &ino, &size, &mtime)) {
            b.note("NODATA:codex:unreadable:" + path);
            return b.finish(out_new_wm);
        }
        b.next.file_inode    = ino;
        b.next.file_size     = size;
        b.next.file_mtime_ns = mtime;

        DbHandle db = open_readonly(path);
        if (!db) {
            b.note("NODATA:codex:unreadable:" + path);
            return b.finish(out_new_wm);
        }
        std::vector<std::string> tbls;
        try {
            tbls = tables_of(db.get());
        } catch (const std::exception&) {
            b.note("NODATA:codex:introspection-failed:" + path);
            return b.finish(out_new_wm);
        }

        auto cols_ok = [&](const char* table, const std::vector<std::string>& want) {
            if (!has_table(tbls, table)) return false;
            std::vector<std::string> cols;
            try {
                cols = columns_of(db.get(), table);
            } catch (const std::exception&) {
                return false;
            }
            for (const auto& w : want) {
                if (std::find(cols.begin(), cols.end(), w) == cols.end()) return false;
            }
            return true;
        };
        const bool items_ok =
            cols_ok("thread_items", {"thread_id", "item_type", "item_json", "created_at_ms"});
        const bool goals_ok = cols_ok("thread_goals", {"thread_id", "objective"});
        if (!items_ok && !goals_ok) {
            b.note("NODATA:codex:schema-mismatch:" + source_path.filename().string());
            return b.finish(out_new_wm);
        }

        /* Thread -> project root catalog (this store, when it carries one).
         * A thread with no catalog entry stays UNSCOPED: never guessed. */
        std::map<std::string, std::string> thread_cwd;
        if (has_table(tbls, "threads")) {
            try {
                const auto cols  = columns_of(db.get(), "threads");
                const int  id_i  = index_of(cols, {"id", "thread_id"});
                const int  cwd_i = index_of(cols, {"cwd", "directory", "project_root"});
                if (id_i >= 0 && cwd_i >= 0) {
                    StmtHandle q = prepare(db.get(), "SELECT " + quote_ident(cols[id_i]) +
                                                        ", COALESCE(" + quote_ident(cols[cwd_i]) +
                                                        ",'') FROM threads");
                    while (step_row(q.get())) {
                        const std::string cwd = normalize_root(col_text(q.get(), 1));
                        if (cwd.empty() || cwd == "UNSCOPED") continue;
                        thread_cwd[col_text(q.get(), 0)] = cwd;
                    }
                }
            } catch (const std::exception&) {
                /* catalog is optional attribution; typed absence below */
            }
        }

        uint64_t rows_handled = 0;
        bool     batch_full   = false;
        SourceBudget budget(ingest_limits());

        if (items_ok) {
            const std::string sql =
                "SELECT rowid, thread_id, item_type, created_at_ms, "
                "  CASE item_type "
                "    WHEN 'userMessage' THEN (SELECT group_concat(json_extract(e.value,'$.text'), "
                "char(10)) FROM json_each(item_json,'$.content') e) "
                "    WHEN 'agentMessage' THEN json_extract(item_json,'$.text') "
                "    WHEN 'reasoning' THEN COALESCE((SELECT group_concat(e.value, char(10)) "
                "FROM json_each(item_json,'$.summary') e), "
                "        (SELECT group_concat(e.value, char(10)) FROM json_each(item_json,'$.content') e)) "
                "    WHEN 'hookPrompt' THEN (SELECT group_concat(json_extract(e.value,'$.text'), "
                "char(10)) FROM json_each(item_json,'$.fragments') e) "
                "    WHEN 'webSearch' THEN json_extract(item_json,'$.query') "
                "    ELSE NULL END, "
                "  COALESCE(json_extract(item_json,'$.phase'),''), "
                "  COALESCE(json_extract(item_json,'$.prompt_id'),''), "
                "  COALESCE(json_extract(item_json,'$.receipt_id'),'') "
                "FROM thread_items "
                "WHERE rowid > ?1 AND item_type IN "
                "('userMessage','agentMessage','reasoning','hookPrompt','webSearch') "
                "AND (item_type != 'reasoning' OR json_array_length(item_json,'$.summary') > 0 "
                "     OR json_array_length(item_json,'$.content') > 0) "
                "ORDER BY rowid ASC";
            try {
                StmtHandle q = prepare(db.get(), sql);
                bind_i64(q.get(), 1, std::max<int64_t>(wm.last_rowid, 0));
                while (step_row(q.get())) {
                    const int64_t rowid = col_i64(q.get(), 0);
                    const std::string itype = col_text(q.get(), 2);
                    std::string text = cap_text(trim(col_text(q.get(), 4)));
                    if (!budget.admit(text.size() + itype.size() + 32)) {
                        batch_full = true;
                        break;
                    }
                    if (rowid > b.next.last_rowid) b.next.last_rowid = rowid;
                    if (++rows_handled >= kMaxBatchRows) batch_full = true;

                    const int64_t     ts    = normalize_ts_ms(col_i64(q.get(), 3));
                    if (ts > b.next.last_ts_ms) b.next.last_ts_ms = ts;

                    std::string ide_header;
                    if (!text.empty() && itype == "userMessage") {
                        SplitCodexPrompt sp = split_codex_ide_header(text);
                        text               = std::move(sp.clean_request);
                        ide_header         = std::move(sp.stripped_ide_header);
                    }
                    if (text.empty()) continue; /* never a raw envelope */
                    text = redact_secrets(text);

                    const cyber::fortress::AirlockVerdict airlock =
                        cyber::fortress::screen_external_text(
                            cyber::fortress::TrustOrigin::IngestedAgentHistory, text);
                    if (airlock.quarantined) {
                        ++b.stats.records_quarantined;
                        if (on_quarantine) {
                            on_quarantine(airlock.reason,
                                          std::string_view(text).substr(0, 256));
                        }
                        continue;
                    }

                    const std::string sess = col_text(q.get(), 1);
                    NormalizedRecord  rec;
                    rec.source_kind  = "codex";
                    rec.source_path  = path;
                    rec.project_root = thread_cwd.count(sess) ? thread_cwd.at(sess) : "UNSCOPED";
                    rec.session_id   = sess;
                    rec.ts_ms        = ts;
                    if (itype == "userMessage") {
                        rec.role = RecordRole::User;
                        rec.kind = kind_for_prompt(text);
                        if (rec.kind == RecordKind::AutoDispatch) {
                            ++b.stats.auto_dispatches_tagged;
                        }
                    } else if (itype == "agentMessage") {
                        rec.role = RecordRole::Assistant;
                        rec.kind = col_text(q.get(), 5) == "commentary" ? RecordKind::Commentary
                                                                       : RecordKind::FinalAnswer;
                    } else if (itype == "reasoning") {
                        rec.role = RecordRole::Reasoning;
                        rec.kind = RecordKind::Message;
                    } else {
                        rec.role = RecordRole::System;
                        rec.kind = RecordKind::Message;
                    }
                    std::string meta = "{\"adapter\":\"codex\"";
                    append_meta_field(meta, "item_type", itype);
                    append_meta_field(meta, "phase", col_text(q.get(), 5));
                    append_meta_field(meta, "prompt_id", col_text(q.get(), 6));
                    append_meta_field(meta, "receipt_id", col_text(q.get(), 7));
                    append_meta_field(meta, "ide_header", redact_secrets(ide_header));
                    meta.push_back('}');
                    rec.metadata_json   = std::move(meta);
                    rec.source_rowid    = static_cast<uint64_t>(rowid);
                    rec.source_ordinal  = static_cast<uint64_t>(rowid);
                    rec.clean_text      = std::move(text);
                    on_record(std::move(rec));
                    ++b.stats.records_emitted;
                }
            } catch (const std::exception&) {
                b.note("NODATA:codex:thread_items:query-failed:" + path);
                return b.finish(out_new_wm);
            }
        }

        if (!batch_full && goals_ok) {
            std::vector<std::string> gcols;
            try {
                gcols = columns_of(db.get(), "thread_goals");
            } catch (const std::exception&) {
                gcols.clear();
            }
            const int ts_i      = index_of(gcols, {"created_at_ms", "created_at", "ts_ms"});
            const int status_i  = index_of(gcols, {"status"});
            const int prompt_i  = index_of(gcols, {"prompt_id"});
            const int receipt_i = index_of(gcols, {"receipt_id"});
            std::string sql = "SELECT rowid, thread_id, objective, ";
            sql += ts_i >= 0 ? quote_ident(gcols[ts_i]) : "0";
            sql += ", ";
            sql += status_i >= 0 ? quote_ident(gcols[status_i]) : "''";
            sql += ", ";
            sql += prompt_i >= 0 ? quote_ident(gcols[prompt_i]) : "''";
            sql += ", ";
            sql += receipt_i >= 0 ? quote_ident(gcols[receipt_i]) : "''";
            sql += " FROM thread_goals WHERE rowid > ?1 ORDER BY rowid ASC";
            try {
                StmtHandle q = prepare(db.get(), sql);
                bind_i64(q.get(), 1, std::max<int64_t>(wm.last_ordinal, 0));
                while (step_row(q.get())) {
                    const int64_t rowid = col_i64(q.get(), 0);
                    std::string text = cap_text(trim(col_text(q.get(), 2)));
                    if (!budget.admit(text.size() + 32)) {
                        batch_full = true;
                        break;
                    }
                    if (rowid > b.next.last_ordinal) b.next.last_ordinal = rowid;
                    if (++rows_handled >= kMaxBatchRows) batch_full = true;

                    if (text.empty()) continue;
                    text = redact_secrets(text);
                    const cyber::fortress::AirlockVerdict airlock =
                        cyber::fortress::screen_external_text(
                            cyber::fortress::TrustOrigin::IngestedAgentHistory, text);
                    if (airlock.quarantined) {
                        ++b.stats.records_quarantined;
                        if (on_quarantine) {
                            on_quarantine(airlock.reason,
                                          std::string_view(text).substr(0, 256));
                        }
                        continue;
                    }
                    const std::string sess = col_text(q.get(), 1);
                    NormalizedRecord  rec;
                    rec.source_kind  = "codex";
                    rec.source_path  = path;
                    rec.project_root = thread_cwd.count(sess) ? thread_cwd.at(sess) : "UNSCOPED";
                    rec.session_id   = sess;
                    rec.role         = RecordRole::Goal;
                    rec.kind         = RecordKind::GoalCharter;
                    rec.ts_ms        = normalize_ts_ms(col_i64(q.get(), 3));
                    if (rec.ts_ms > b.next.last_ts_ms) b.next.last_ts_ms = rec.ts_ms;
                    std::string meta = "{\"adapter\":\"codex\",\"table\":\"thread_goals\"";
                    append_meta_field(meta, "goal_status", col_text(q.get(), 4));
                    append_meta_field(meta, "prompt_id", col_text(q.get(), 5));
                    append_meta_field(meta, "receipt_id", col_text(q.get(), 6));
                    meta.push_back('}');
                    rec.metadata_json  = std::move(meta);
                    rec.source_rowid   = static_cast<uint64_t>(rowid);
                    rec.source_ordinal = static_cast<uint64_t>(rowid);
                    rec.clean_text     = std::move(text);
                    on_record(std::move(rec));
                    ++b.stats.records_emitted;
                }
            } catch (const std::exception&) {
                b.note("NODATA:codex:thread_goals:query-failed:" + path);
            }
        }
        if (budget.refused()) b.note(budget.refusal);
        return b.finish(out_new_wm);
    }
};

/* ----------------------------------------------------- Antigravity adapter */
/* `conversation_summaries.db` is a catalog: workspace_uris + parent link.  It
 * is consulted for attribution only, never for conversation text. */
void resolve_conversation_catalog(const fs::path& source_path, const std::string& conv_id,
                                  std::string* project_root, std::string* parent_id) {
    fs::path dir = source_path.parent_path();
    for (int up = 0; up < 10 && !dir.empty(); ++up) {
        std::error_code ec;
        const fs::path  catalog = dir / "conversation_summaries.db";
        if (fs::is_regular_file(catalog, ec) && !ec) {
            DbHandle cdb = open_readonly(catalog.string());
            if (!cdb) return;
            try {
                StmtHandle q = prepare(cdb.get(),
                                       "SELECT COALESCE(workspace_uris,''), "
                                       "COALESCE(parent_conversation_id,'') "
                                       "FROM conversation_summaries WHERE conversation_id=?1");
                bind_text(q.get(), 1, conv_id);
                if (step_row(q.get())) {
                    *project_root = project_from_workspace_uris(col_text(q.get(), 0));
                    *parent_id    = col_text(q.get(), 1);
                    if (project_root->empty()) *project_root = "UNSCOPED";
                }
            } catch (const std::exception&) {
                /* Optional catalog with an unknown schema: typed absence. */
            }
            return;
        }
        dir = dir.parent_path();
    }
}

class AntigravityAdapter final : public IAgentDbAdapter {
public:
    std::string_view adapter_name() const noexcept override { return "antigravity"; }

    std::vector<fs::path> discover(const fs::path& user_home) const override {
        std::vector<fs::path> out;
        const fs::path        brain = user_home / ".gemini/antigravity/brain";
        std::error_code       ec;
        if (!fs::is_directory(brain, ec) || ec) return out;
        fs::directory_iterator it(brain, ec), end;
        for (; !ec && it != end; it.increment(ec)) {
            if (!it->is_directory(ec)) continue;
            const fs::path logs    = it->path() / ".system_generated" / "logs";
            const fs::path full    = logs / "transcript_full.jsonl";
            const fs::path compact = logs / "transcript.jsonl";
            if (fs::is_regular_file(full, ec) && !ec) {
                out.push_back(full);
            } else if (fs::is_regular_file(compact, ec) && !ec) {
                out.push_back(compact);
            }
        }
        std::sort(out.begin(), out.end());
        return out;
    }

    IngestBatchStats stream_delta(
        const fs::path& source_path, const WatermarkState& wm, WatermarkState* out_new_wm,
        const std::function<void(NormalizedRecord&&)>& on_record,
        const std::function<void(std::string_view, std::string_view)>& on_quarantine)
        const override {
        BatchState        b(wm);
        const std::string path = source_path.string();
        if (!on_record) {
            b.note("NODATA:antigravity:no-record-sink");
            return b.finish(out_new_wm);
        }
        int64_t ino = 0, size = 0, mtime = 0;
        if (!file_identity(path, &ino, &size, &mtime)) {
            b.note("NODATA:antigravity:unreadable:" + path);
            return b.finish(out_new_wm);
        }
        const bool identity_matches = wm.file_inode == ino && wm.file_size == size &&
                                      wm.file_mtime_ns == mtime;
        b.next.file_inode    = ino;
        b.next.file_size     = size;
        b.next.file_mtime_ns = mtime;

        std::ifstream in(path, std::ios::binary);
        if (!in) {
            b.note("NODATA:antigravity:unreadable:" + path);
            return b.finish(out_new_wm);
        }
        if (identity_matches && wm.last_byte_off > 0) {
            in.seekg(static_cast<std::streamoff>(wm.last_byte_off));
        }

        std::string conv_id = conversation_id_from_path(path);
        if (conv_id.empty()) conv_id = source_path.stem().string();
        std::string project_root = "UNSCOPED";
        std::string parent_id;
        resolve_conversation_catalog(source_path, conv_id, &project_root, &parent_id);

        uint64_t recognized    = 0;
        uint64_t unknown_lines = 0;
        uint64_t rows_handled  = 0;
        uint64_t ordinal       = 0;
        bool     batch_full    = false;
        SourceBudget budget(ingest_limits());
        std::string line;
        while (!batch_full && std::getline(in, line)) {
            if (!budget.admit(line.size() + 8)) {
                batch_full = true;
                break;
            }
            const std::streamoff pos = in.tellg();
            if (pos >= 0) b.next.last_byte_off = static_cast<int64_t>(pos);
            const std::string t = trim(line);
            if (t.empty()) continue;
            if (t.front() != '{') {
                ++unknown_lines;
                continue;
            }
            std::string schema;
            if (json_top_level_string_field(t, "schema", &schema) &&
                schema != "antigravity.transcript.v1") {
                b.note("NODATA:antigravity:schema-mismatch:" +
                       source_path.filename().string());
                return b.finish(out_new_wm);
            }
            std::string type;
            if (!json_top_level_string_field(t, "type", &type) || type.empty()) {
                ++unknown_lines;
                continue;
            }
            if (type == "GENERIC" || type == "CHECKPOINT" || type == "ERROR_MESSAGE") {
                /* Tool stdout / checkpoints: never conversational text. */
                continue;
            }
            if (type != "USER_INPUT" && type != "PLANNER_RESPONSE") {
                ++unknown_lines;
                continue;
            }
            ++recognized;

            std::string content;
            json_top_level_string_field(t, "content", &content);
            if (type == "USER_INPUT") content = unwrap_antigravity_user_request(content);
            std::string text = cap_text(trim(content));

            int64_t ts_raw = 0;
            if (!json_top_level_int64(t, "timestamp_ms", &ts_raw)) {
                std::string ts_str;
                if (json_top_level_string_field(t, "timestamp_ms", &ts_str)) {
                    try {
                        ts_raw = std::stoll(ts_str);
                    } catch (...) {
                        ts_raw = 0;
                    }
                }
            }
            const int64_t ts = normalize_ts_ms(ts_raw);
            if (ts > b.next.last_ts_ms) b.next.last_ts_ms = ts;
            if (text.empty()) {
                if (++rows_handled >= kMaxBatchRows) batch_full = true;
                continue;
            }
            text = redact_secrets(text);
            const cyber::fortress::AirlockVerdict airlock =
                cyber::fortress::screen_external_text(
                    cyber::fortress::TrustOrigin::IngestedAgentHistory, text);
            if (airlock.quarantined) {
                ++b.stats.records_quarantined;
                if (on_quarantine) {
                    on_quarantine(airlock.reason, std::string_view(text).substr(0, 256));
                }
                if (++rows_handled >= kMaxBatchRows) batch_full = true;
                continue;
            }

            NormalizedRecord rec;
            rec.source_kind       = "antigravity";
            rec.source_path       = path;
            rec.project_root      = project_root;
            rec.session_id        = conv_id;
            rec.parent_session_id = parent_id;
            rec.role = type == "USER_INPUT" ? RecordRole::User : RecordRole::Assistant;
            rec.kind = type == "USER_INPUT" ? kind_for_prompt(text) : RecordKind::FinalAnswer;
            if (rec.kind == RecordKind::AutoDispatch) ++b.stats.auto_dispatches_tagged;
            rec.ts_ms           = ts;
            rec.clean_text      = std::move(text);
            rec.source_ordinal  = ++ordinal;
            std::string meta    = "{\"adapter\":\"antigravity\"";
            append_meta_field(meta, "step_type", type);
            std::string prompt_id, receipt_id;
            json_top_level_string_field(t, "prompt_id", &prompt_id);
            json_top_level_string_field(t, "receipt_id", &receipt_id);
            append_meta_field(meta, "prompt_id", prompt_id);
            append_meta_field(meta, "receipt_id", receipt_id);
            meta.push_back('}');
            rec.metadata_json = std::move(meta);
            on_record(std::move(rec));
            ++b.stats.records_emitted;
            if (++rows_handled >= kMaxBatchRows) batch_full = true;
        }
        if (recognized == 0 && unknown_lines > 0) {
            b.note("NODATA:antigravity:schema-mismatch:" + source_path.filename().string());
        }
        if (budget.refused()) b.note(budget.refusal);
        return b.finish(out_new_wm);
    }
};

/* ------------------------------------------------------- agent_memory store */
/* The harness's own project-memory store (`records` + `projects`), the 4th DB
 * of Plan 30 §9.2.  It is the one source whose rows already went through the
 * pipeline, so it is re-screened rather than trusted: a stored JSON envelope
 * is unwrapped to its text field or refused, never re-emitted raw. */
class AgentMemoryAdapter final : public IAgentDbAdapter {
public:
    std::string_view adapter_name() const noexcept override { return "agent_memory"; }

    std::vector<fs::path> discover(const fs::path& user_home) const override {
        std::vector<fs::path> out;
        std::set<std::string> seen;
        const fs::path        roots[] = {
            user_home / ".cyber/memory/agent_memory.db",
            user_home / ".local/share/cyber-harness/agent_memory.db",
            user_home / ".cyber/project_memory.db",
        };
        for (const fs::path& p : roots) {
            std::error_code ec;
            if (!fs::is_regular_file(p, ec) || ec) continue;
            if (::access(p.c_str(), R_OK) != 0) continue;
            const std::string canon = canonical(p.string());
            if (!seen.insert(canon).second) continue;
            out.emplace_back(canon);
        }
        std::sort(out.begin(), out.end());
        return out;
    }

    IngestBatchStats stream_delta(
        const fs::path& source_path, const WatermarkState& wm, WatermarkState* out_new_wm,
        const std::function<void(NormalizedRecord&&)>& on_record,
        const std::function<void(std::string_view, std::string_view)>& on_quarantine)
        const override {
        BatchState        b(wm);
        const std::string path = source_path.string();
        if (!on_record) {
            b.note("NODATA:agent_memory:no-record-sink");
            return b.finish(out_new_wm);
        }
        int64_t ino = 0, size = 0, mtime = 0;
        if (!file_identity(path, &ino, &size, &mtime)) {
            b.note("NODATA:agent_memory:unreadable:" + path);
            return b.finish(out_new_wm);
        }
        b.next.file_inode    = ino;
        b.next.file_size     = size;
        b.next.file_mtime_ns = mtime;

        DbHandle db = open_readonly(path);
        if (!db) {
            b.note("NODATA:agent_memory:unreadable:" + path);
            return b.finish(out_new_wm);
        }
        std::vector<std::string> tbls;
        std::vector<std::string> cols;
        try {
            tbls = tables_of(db.get());
            if (has_table(tbls, "records")) cols = columns_of(db.get(), "records");
        } catch (const std::exception&) {
            b.note("NODATA:agent_memory:introspection-failed:" + path);
            return b.finish(out_new_wm);
        }
        const int proj_i = index_of(cols, {"project_root", "project"});
        const int sess_i = index_of(cols, {"session_id", "session"});
        const int role_i = index_of(cols, {"role"});
        const int ts_i   = index_of(cols, {"ts_ms", "timestamp"});
        const int text_i = index_of(cols, {"text", "content"});
        if (!has_table(tbls, "records") || proj_i < 0 || sess_i < 0 || role_i < 0 ||
            ts_i < 0 || text_i < 0) {
            b.note("NODATA:agent_memory:schema-mismatch:" + source_path.filename().string());
            return b.finish(out_new_wm);
        }
        const int kind_i = index_of(cols, {"kind"});
        const int meta_i = index_of(cols, {"metadata_json", "metadata"});
        const int src_i  = index_of(cols, {"source"});

        std::string sql = "SELECT rowid, " + quote_ident(cols[proj_i]) + ", " +
                          quote_ident(cols[sess_i]) + ", " + quote_ident(cols[role_i]) + ", ";
        sql += kind_i >= 0 ? quote_ident(cols[kind_i]) : "'message'";
        sql += ", " + quote_ident(cols[ts_i]) + ", " + quote_ident(cols[text_i]) + ", ";
        sql += meta_i >= 0 ? quote_ident(cols[meta_i]) : "'{}'";
        sql += ", ";
        sql += src_i >= 0 ? quote_ident(cols[src_i]) : "''";
        sql += " FROM records WHERE rowid > ?1 ORDER BY rowid ASC";

        uint64_t rows_handled = 0;
        bool     batch_full   = false;
        SourceBudget budget(ingest_limits());
        try {
            StmtHandle q = prepare(db.get(), sql);
            bind_i64(q.get(), 1, std::max<int64_t>(wm.last_rowid, 0));
            while (!batch_full && step_row(q.get())) {
                const int64_t rowid = col_i64(q.get(), 0);
                const std::string raw_text = col_text(q.get(), 6);
                if (!budget.admit(raw_text.size() + 64)) {
                    batch_full = true;
                    break;
                }
                if (rowid > b.next.last_rowid) b.next.last_rowid = rowid;
                if (++rows_handled >= kMaxBatchRows) batch_full = true;

                const int64_t ts = normalize_ts_ms(col_i64(q.get(), 5));
                if (ts > b.next.last_ts_ms) b.next.last_ts_ms = ts;

                std::string text = cap_text(trim(raw_text));
                if (!text.empty() && (text.front() == '{' || text.front() == '[')) {
                    const std::string extracted = first_text_field(
                        text, {"text", "content", "body", "message", "prompt"});
                    if (extracted.empty()) {
                        ++b.stats.records_quarantined;
                        if (on_quarantine) {
                            on_quarantine("NODATA:agent_memory:raw-envelope-refused",
                                          std::string_view(text).substr(0, 256));
                        }
                        continue;
                    }
                    text = cap_text(trim(extracted));
                }
                if (text.empty()) continue;
                text = redact_secrets(text);

                const cyber::fortress::AirlockVerdict airlock =
                    cyber::fortress::screen_external_text(
                        cyber::fortress::TrustOrigin::IngestedAgentHistory, text);
                if (airlock.quarantined) {
                    ++b.stats.records_quarantined;
                    if (on_quarantine) {
                        on_quarantine(airlock.reason,
                                      std::string_view(text).substr(0, 256));
                    }
                    continue;
                }

                std::string stored_meta = trim(col_text(q.get(), 7));
                if (stored_meta.empty() || stored_meta.front() != '{') stored_meta = "{}";
                stored_meta = cap_text(redact_secrets(stored_meta));

                NormalizedRecord rec;
                rec.source_kind  = "agent_memory";
                rec.source_path  = path;
                rec.project_root = normalize_root(col_text(q.get(), 1));
                if (rec.project_root.empty()) rec.project_root = "UNSCOPED";
                rec.session_id = col_text(q.get(), 2);
                if (rec.session_id.empty()) rec.session_id = "unknown";
                rec.role       = abi_role(col_text(q.get(), 3));
                rec.kind       = abi_kind(col_text(q.get(), 4));
                rec.ts_ms      = ts;
                rec.clean_text = std::move(text);
                rec.source_rowid   = static_cast<uint64_t>(rowid);
                rec.source_ordinal = static_cast<uint64_t>(rowid);
                std::string meta   = "{\"adapter\":\"agent_memory\"";
                append_meta_field(meta, "origin_source", col_text(q.get(), 8));
                if (stored_meta.size() > 2) {
                    meta.push_back(',');
                    meta += stored_meta.substr(1); /* merge the stored object's fields */
                } else {
                    meta.push_back('}');
                }
                rec.metadata_json = std::move(meta);
                on_record(std::move(rec));
                ++b.stats.records_emitted;
            }
        } catch (const std::exception&) {
            b.note("NODATA:agent_memory:records:query-failed:" + path);
        }
        if (budget.refused()) b.note(budget.refusal);
        return b.finish(out_new_wm);
    }
};

} // namespace

std::vector<const IAgentDbAdapter*> builtin_agent_db_adapters() {
    static const OpenCodeV2Adapter opencode_v2;
    static const CodexAdapter      codex;
    static const AntigravityAdapter antigravity;
    static const AgentMemoryAdapter agent_memory;
    return {&opencode_v2, &codex, &antigravity, &agent_memory};
}

const IAgentDbAdapter* find_agent_db_adapter(std::string_view name) {
    for (const IAgentDbAdapter* adapter : builtin_agent_db_adapters()) {
        if (adapter->adapter_name() == name) return adapter;
    }
    return nullptr;
}

/* ============================================ prompt -> receipt traceability */
/* REQ-30-49: every ingest leaves one ledger row (source path hash, adapter id,
 * rows ingested, rows refused with their typed reasons) and every prompt the
 * source links to a receipt is persisted as prompt_receipt.  The ledger is a
 * separate SQLite store: it never mutates the source or the records output.
 *
 * Typed absence is part of the contract, not an error string bolted on:
 *   NODATA:adapter-unknown:<id>
 *   NODATA:trace-ledger-unreadable:<path>
 *   NODATA:trace-ledger-schema:<detail>
 *   NODATA:trace-ledger-write-failed
 *   NODATA:no-trace-for-prompt:<id>
 *   NODATA:no-receipt:<id>
 *   NODATA:ambiguous-receipt:<id>   (one prompt mapped to >1 receipt) */

std::string canonical_trace_receipt_payload(std::string_view prompt_id,
                                           std::string_view receipt_id,
                                           std::string_view receipt_status) {
    std::string out = "cyber.trace.receipt.v1\n";
    const auto  field = [&out](std::string_view name, std::string_view value) {
        out += name;
        out.push_back('=');
        out += std::to_string(value.size());
        out.push_back(':');
        out.append(value.data(), value.size());
        out.push_back('\n');
    };
    field("prompt_id", prompt_id);
    field("receipt_id", receipt_id);
    field("receipt_status", receipt_status);
    return out;
}

namespace {

/* Signature material a source record may carry beside its receipt link.  It is
 * persisted verbatim in the trace ledger so a later read-only traceability pass
 * can verify it; this module never verifies or promotes a status itself. */
struct TraceReceiptSig {
    std::string receipt_status;
    std::string hmac;
    std::string key_id;
    std::string hw_fingerprint;
    std::string payload;
    int64_t     lamport_seq = 0;
    /* SQL NULL is "no Lamport metadata"; 0 is a real sequence.  A source that
     * does not carry the field leaves this false so the writer binds NULL. */
    bool        has_lamport_seq = false;
    /* Chain material, read verbatim from the source receipt metadata.  The
     * writer never recomputes or invents a digest: an absent value stays
     * absent (SQL NULL) and the reader reports NODATA:chain-absent. */
    std::string receipt_sha256;
    std::string receipt_chain_parent;
    std::string receipt_producer;
};

std::string json_string_array(const std::vector<std::string>& values) {
    std::string out = "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out.push_back(',');
        out.push_back('"');
        out += json_escape(values[i]);
        out.push_back('"');
    }
    out.push_back(']');
    return out;
}

std::string json_int_array(const std::vector<int64_t>& values) {
    std::string out = "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += std::to_string(values[i]);
    }
    out.push_back(']');
    return out;
}

int64_t now_epoch_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

} // namespace

bool trace_ingest(const std::string& source_path, std::string_view adapter_id,
                  const std::string& ledger_db, std::string* json_out, std::string* err) {
    auto fail = [&](std::string reason) {
        if (err != nullptr) *err = std::move(reason);
        if (json_out != nullptr) json_out->clear();
        return false;
    };
    const IAgentDbAdapter* adapter = find_agent_db_adapter(adapter_id);
    if (adapter == nullptr) {
        return fail("NODATA:adapter-unknown:" + std::string(adapter_id));
    }

    uint64_t                 rows_ingested = 0;
    uint64_t                 rows_refused  = 0;
    std::vector<std::string> reasons;
    std::set<std::string>    prompts;
    std::map<std::string, std::set<std::string>> receipts; /* prompt -> receipt ids */
    std::map<std::pair<std::string, std::string>, TraceReceiptSig> receipt_sigs;

    WatermarkState   out_wm;
    IngestBatchStats stats;
    try {
        stats = adapter->stream_delta(
            fs::path(source_path), WatermarkState{}, &out_wm,
            [&](NormalizedRecord&& rec) {
                ++rows_ingested;
                std::string prompt_id, receipt_id;
                json_string_field(rec.metadata_json, "prompt_id", &prompt_id);
                json_string_field(rec.metadata_json, "receipt_id", &receipt_id);
                if (prompt_id.empty()) return;
                prompts.insert(prompt_id);
                if (receipt_id.empty()) return;
                receipts[prompt_id].insert(receipt_id);
                TraceReceiptSig sig;
                json_string_field(rec.metadata_json, "receipt_status", &sig.receipt_status);
                if (sig.receipt_status.empty()) {
                    json_string_field(rec.metadata_json, "status", &sig.receipt_status);
                }
                json_string_field(rec.metadata_json, "receipt_hmac", &sig.hmac);
                if (sig.hmac.empty()) {
                    json_string_field(rec.metadata_json, "receipt_signature", &sig.hmac);
                }
                json_string_field(rec.metadata_json, "receipt_key_id", &sig.key_id);
                json_string_field(rec.metadata_json, "receipt_hw_fingerprint",
                                  &sig.hw_fingerprint);
                json_string_field(rec.metadata_json, "receipt_payload", &sig.payload);
                /* Chain material: only the canonical-envelope digest is
                 * accepted under its documented aliases.  A bare payload hash
                 * is never reinterpreted as a chain digest. */
                json_string_field(rec.metadata_json, "receipt_sha256",
                                  &sig.receipt_sha256);
                if (sig.receipt_sha256.empty()) {
                    json_string_field(rec.metadata_json, "receipt_envelope_sha256",
                                      &sig.receipt_sha256);
                }
                json_string_field(rec.metadata_json, "receipt_chain_parent",
                                  &sig.receipt_chain_parent);
                if (sig.receipt_chain_parent.empty()) {
                    json_string_field(rec.metadata_json, "chain_parent",
                                      &sig.receipt_chain_parent);
                }
                json_string_field(rec.metadata_json, "receipt_producer",
                                  &sig.receipt_producer);
                std::string lamport;
                if (json_string_field(rec.metadata_json, "receipt_lamport_seq", &lamport)) {
                    char*           end = nullptr;
                    const long long v   = std::strtoll(lamport.c_str(), &end, 10);
                    /* Only a fully parsed, non-negative sequence is metadata.
                     * A malformed token stays absent rather than becoming 0. */
                    if (end != lamport.c_str() && *end == '\0' && v >= 0) {
                        sig.lamport_seq     = v;
                        sig.has_lamport_seq = true;
                    }
                } else {
                    const std::string pat = "\"receipt_lamport_seq\":";
                    const size_t      at  = rec.metadata_json.find(pat);
                    if (at != std::string::npos) {
                        size_t i = at + pat.size();
                        while (i < rec.metadata_json.size() &&
                               is_space(rec.metadata_json[i])) {
                            ++i;
                        }
                        const size_t b = i;
                        while (i < rec.metadata_json.size() &&
                               std::isdigit(static_cast<unsigned char>(
                                   rec.metadata_json[i])) != 0) {
                            ++i;
                        }
                        if (i > b) {
                            sig.lamport_seq = std::strtoll(
                                rec.metadata_json.substr(b, i - b).c_str(), nullptr, 10);
                            sig.has_lamport_seq = true;
                        }
                    }
                }
                receipt_sigs[{prompt_id, receipt_id}] = std::move(sig);
            },
            [&](std::string_view reason, std::string_view) {
                ++rows_refused;
                reasons.emplace_back(reason);
            });
    } catch (const std::exception& e) {
        return fail("NODATA:trace-stream-failed:" + std::string(e.what()));
    }

    /* Adapter-level refusals (schema mismatch, query failure) are notes, not
     * silently swallowed: each line becomes a refusal reason. */
    {
        std::string note;
        std::istringstream lines(stats.nodata_notes);
        while (std::getline(lines, note)) {
            if (!note.empty()) reasons.push_back(note);
        }
    }

    size_t no_receipt = 0;
    size_t ambiguous  = 0;
    for (const auto& p : prompts) {
        const auto it = receipts.find(p);
        const size_t n = it == receipts.end() ? 0 : it->second.size();
        if (n == 0) ++no_receipt;
        else if (n > 1) ++ambiguous;
    }
    std::string status;
    bool        schema_refused = false;
    bool        bound_refused  = false;
    for (const auto& r : reasons) {
        if (r.find("schema-mismatch") != std::string::npos) schema_refused = true;
        if (r.find("NODATA:agent-db:row-bound") != std::string::npos ||
            r.find("NODATA:agent-db:byte-bound") != std::string::npos) {
            bound_refused = true;
        }
    }
    if (schema_refused) {
        status = "NODATA";
    } else if (bound_refused) {
        /* A source budget stopped the stream: the entry stays PARTIAL with its
         * typed reason even when every prompt seen so far has a receipt. */
        status = "PARTIAL";
    } else if (prompts.empty()) {
        status = "NODATA:no-prompt-links";
    } else if (ambiguous > 0) {
        status = "REFUTED";
    } else if (no_receipt > 0) {
        status = "PARTIAL";
    } else {
        status = "DONE";
    }

    std::set<std::string> all_receipts;
    for (const auto& [p, rs] : receipts) {
        (void)p;
        all_receipts.insert(rs.begin(), rs.end());
    }
    std::vector<std::string> nodata_lines;
    for (const auto& r : reasons) {
        if (starts_with(r, "NODATA:") && nodata_lines.size() < 8) nodata_lines.push_back(r);
    }
    std::string nodata_joined;
    for (const auto& n : nodata_lines) {
        if (!nodata_joined.empty()) nodata_joined.push_back('\n');
        nodata_joined += n;
    }

    /* Bounded report: 64 reasons, 512 bytes each. */
    std::vector<std::string> report_reasons;
    for (const auto& r : reasons) {
        if (report_reasons.size() >= 64) break;
        report_reasons.push_back(r.size() > 512 ? r.substr(0, 512) : r);
    }

    const std::string path_hash = cyber::core::sha256_hex(source_path);
    int64_t           trace_id = 0;
    try {
        DbHandle ledger = open_readwrite(ledger_db);
        if (!ledger) return fail("NODATA:trace-ledger-unreadable:" + ledger_db);
        exec_sql(ledger.get(), "PRAGMA journal_mode=WAL;");
        exec_sql(ledger.get(), "PRAGMA synchronous=NORMAL;");
        exec_sql(ledger.get(),
                 "CREATE TABLE IF NOT EXISTS ingest_trace("
                 "trace_id INTEGER PRIMARY KEY AUTOINCREMENT,"
                 "source_path TEXT NOT NULL, source_path_sha256 TEXT NOT NULL,"
                 "adapter_id TEXT NOT NULL, rows_ingested INTEGER NOT NULL,"
                 "rows_refused INTEGER NOT NULL, refusal_reasons TEXT NOT NULL DEFAULT '[]',"
                 "prompt_links INTEGER NOT NULL DEFAULT 0,"
                 "receipt_links INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,"
                 "nodata TEXT NOT NULL DEFAULT '', created_ts_ms INTEGER NOT NULL);");
        exec_sql(ledger.get(),
                 "CREATE INDEX IF NOT EXISTS idx_ingest_trace_source "
                 "ON ingest_trace(source_path_sha256);");
        exec_sql(ledger.get(),
                 "CREATE TABLE IF NOT EXISTS prompt_receipt("
                 "trace_id INTEGER NOT NULL, prompt_id TEXT NOT NULL,"
                 "receipt_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,"
                 "receipt_status TEXT NOT NULL DEFAULT '',"
                 "receipt_hmac TEXT NOT NULL DEFAULT '',"
                 "receipt_key_id TEXT NOT NULL DEFAULT '',"
                 "receipt_hw_fingerprint TEXT NOT NULL DEFAULT '',"
                 /* Nullable on purpose: SQL NULL is "no Lamport metadata" and
                  * 0 is a real sequence, so the two are never conflated. */
                 "receipt_lamport_seq INTEGER,"
                 "receipt_payload TEXT NOT NULL DEFAULT '',"
                 "receipt_sha256 TEXT,"
                 "receipt_chain_parent TEXT,"
                 "receipt_producer TEXT,"
                 "PRIMARY KEY (trace_id, prompt_id, receipt_id));");
        /* Older ledgers predate the signature columns.  Add them in place so a
         * reader can always bind the same statement; existing rows keep their
         * empty defaults, which the traceability pass reports as UNVERIFIED.
         *
         * `receipt_lamport_seq` is special: a ledger written by an older
         * binary declares it INTEGER NOT NULL DEFAULT 0, which cannot tell
         * "absent" from a real sequence 0.  SQLite cannot drop NOT NULL in
         * place, so that shape is rebuilt (same rows, same primary key) with 0
         * migrated to NULL.  A legacy 0 is therefore classified as ABSENT: the
         * old schema could not prove it was a real sequence, and an absent
         * value must never be reported as a real zero.  A genuine 0 survives
         * only when a source re-ingests it and binds it explicitly. */
        bool rebuild_prompt_receipt = false;
        {
            std::set<std::string> have;
            bool                  lamport_notnull = false;
            {
                StmtHandle info = prepare(ledger.get(), "PRAGMA table_info(prompt_receipt)");
                while (step_row(info.get())) {
                    const std::string name = col_text(info.get(), 1);
                    have.insert(name);
                    if (name == "receipt_lamport_seq") {
                        lamport_notnull = col_i64(info.get(), 3) != 0;
                    }
                }
            }
            const std::pair<const char*, const char*> add[] = {
                {"receipt_status", "TEXT NOT NULL DEFAULT ''"},
                {"receipt_hmac", "TEXT NOT NULL DEFAULT ''"},
                {"receipt_key_id", "TEXT NOT NULL DEFAULT ''"},
                {"receipt_hw_fingerprint", "TEXT NOT NULL DEFAULT ''"},
                {"receipt_lamport_seq", "INTEGER"},
                {"receipt_payload", "TEXT NOT NULL DEFAULT ''"},
                /* Chain material is nullable on purpose: an older row (or a
                 * source that carries none) must read as absent, never as an
                 * empty-string digest that could be mistaken for genesis. */
                {"receipt_sha256", "TEXT"},
                {"receipt_chain_parent", "TEXT"},
                {"receipt_producer", "TEXT"},
            };
            for (const auto& [name, decl] : add) {
                if (have.count(name) == 0) {
                    const std::string alter = "ALTER TABLE prompt_receipt ADD COLUMN " +
                                              std::string(name) + " " + decl + ";";
                    exec_sql(ledger.get(), alter.c_str());
                }
            }
            rebuild_prompt_receipt = lamport_notnull;
        }
        if (rebuild_prompt_receipt) {
            exec_sql(ledger.get(), "BEGIN IMMEDIATE;");
            try {
                exec_sql(ledger.get(), "DROP TABLE IF EXISTS prompt_receipt_migrated;");
                exec_sql(ledger.get(),
                         "CREATE TABLE prompt_receipt_migrated("
                         "trace_id INTEGER NOT NULL, prompt_id TEXT NOT NULL,"
                         "receipt_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,"
                         "receipt_status TEXT NOT NULL DEFAULT '',"
                         "receipt_hmac TEXT NOT NULL DEFAULT '',"
                         "receipt_key_id TEXT NOT NULL DEFAULT '',"
                         "receipt_hw_fingerprint TEXT NOT NULL DEFAULT '',"
                         "receipt_lamport_seq INTEGER,"
                         "receipt_payload TEXT NOT NULL DEFAULT '',"
                         "receipt_sha256 TEXT,"
                         "receipt_chain_parent TEXT,"
                         "receipt_producer TEXT,"
                         "PRIMARY KEY (trace_id, prompt_id, receipt_id));");
                exec_sql(ledger.get(),
                         "INSERT INTO prompt_receipt_migrated"
                         "(trace_id,prompt_id,receipt_id,status,receipt_status,receipt_hmac,"
                         "receipt_key_id,receipt_hw_fingerprint,receipt_lamport_seq,"
                         "receipt_payload,receipt_sha256,receipt_chain_parent,receipt_producer) "
                         "SELECT trace_id,prompt_id,receipt_id,status,receipt_status,"
                         "receipt_hmac,receipt_key_id,receipt_hw_fingerprint,"
                         "CASE WHEN receipt_lamport_seq=0 THEN NULL ELSE receipt_lamport_seq END,"
                         "receipt_payload,receipt_sha256,receipt_chain_parent,receipt_producer "
                         "FROM prompt_receipt;");
                exec_sql(ledger.get(), "DROP TABLE prompt_receipt;");
                exec_sql(ledger.get(),
                         "ALTER TABLE prompt_receipt_migrated RENAME TO prompt_receipt;");
                exec_sql(ledger.get(), "COMMIT;");
            } catch (...) {
                try {
                    exec_sql(ledger.get(), "ROLLBACK;");
                } catch (...) {
                }
                throw;
            }
        }
        exec_sql(ledger.get(),
                 "CREATE INDEX IF NOT EXISTS idx_prompt_receipt_prompt "
                 "ON prompt_receipt(prompt_id);");

        {
            StmtHandle ins = prepare(
                ledger.get(),
                "INSERT INTO ingest_trace(source_path,source_path_sha256,adapter_id,"
                "rows_ingested,rows_refused,refusal_reasons,prompt_links,receipt_links,"
                "status,nodata,created_ts_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)");
            bind_text(ins.get(), 1, source_path);
            bind_text(ins.get(), 2, path_hash);
            bind_text(ins.get(), 3, adapter_id);
            bind_i64(ins.get(), 4, static_cast<int64_t>(rows_ingested));
            bind_i64(ins.get(), 5, static_cast<int64_t>(rows_refused));
            bind_text(ins.get(), 6, json_string_array(report_reasons));
            bind_i64(ins.get(), 7, static_cast<int64_t>(prompts.size()));
            bind_i64(ins.get(), 8, static_cast<int64_t>(all_receipts.size()));
            bind_text(ins.get(), 9, status);
            bind_text(ins.get(), 10, nodata_joined);
            bind_i64(ins.get(), 11, now_epoch_ms());
            if (SqliteApi::get().step(ins.get()) != SQLITE_DONE) {
                return fail("NODATA:trace-ledger-write-failed");
            }
        }
        {
            StmtHandle q = prepare(ledger.get(), "SELECT last_insert_rowid()");
            if (step_row(q.get())) trace_id = col_i64(q.get(), 0);
        }
        {
            StmtHandle ins = prepare(
                ledger.get(),
                "INSERT OR IGNORE INTO prompt_receipt"
                "(trace_id,prompt_id,receipt_id,status,receipt_status,receipt_hmac,"
                "receipt_key_id,receipt_hw_fingerprint,receipt_lamport_seq,receipt_payload,"
                "receipt_sha256,receipt_chain_parent,receipt_producer) "
                "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)");
            const auto bind_chain = [&](const std::string& sha, const std::string& parent,
                                        const std::string& producer) {
                if (sha.empty()) SqliteApi::get().bind_null(ins.get(), 11);
                else bind_text(ins.get(), 11, sha);
                if (parent.empty()) SqliteApi::get().bind_null(ins.get(), 12);
                else bind_text(ins.get(), 12, parent);
                if (producer.empty()) SqliteApi::get().bind_null(ins.get(), 13);
                else bind_text(ins.get(), 13, producer);
            };
            const auto bind_sig = [&](const std::string& p, const std::string& r) {
                const auto sit = receipt_sigs.find({p, r});
                if (sit == receipt_sigs.end()) {
                    bind_text(ins.get(), 5, "");
                    bind_text(ins.get(), 6, "");
                    bind_text(ins.get(), 7, "");
                    bind_text(ins.get(), 8, "");
                    SqliteApi::get().bind_null(ins.get(), 9);
                    bind_text(ins.get(), 10, "");
                    bind_chain("", "", "");
                    return;
                }
                const TraceReceiptSig& s = sit->second;
                bind_text(ins.get(), 5, s.receipt_status);
                bind_text(ins.get(), 6, s.hmac);
                bind_text(ins.get(), 7, s.key_id);
                bind_text(ins.get(), 8, s.hw_fingerprint);
                if (s.has_lamport_seq) bind_i64(ins.get(), 9, s.lamport_seq);
                else SqliteApi::get().bind_null(ins.get(), 9);
                bind_text(ins.get(), 10, s.payload);
                bind_chain(s.receipt_sha256, s.receipt_chain_parent, s.receipt_producer);
            };
            for (const auto& p : prompts) {
                const auto it = receipts.find(p);
                if (it == receipts.end() || it->second.empty()) {
                    bind_i64(ins.get(), 1, trace_id);
                    bind_text(ins.get(), 2, p);
                    bind_text(ins.get(), 3, "");
                    bind_text(ins.get(), 4, "NODATA:no-receipt");
                    bind_sig(p, "");
                    SqliteApi::get().step(ins.get());
                    SqliteApi::get().reset(ins.get());
                    SqliteApi::get().clear_bindings(ins.get());
                    continue;
                }
                for (const auto& r : it->second) {
                    bind_i64(ins.get(), 1, trace_id);
                    bind_text(ins.get(), 2, p);
                    bind_text(ins.get(), 3, r);
                    bind_text(ins.get(), 4, it->second.size() == 1 ? "DONE" : "REFUTED");
                    bind_sig(p, r);
                    SqliteApi::get().step(ins.get());
                    SqliteApi::get().reset(ins.get());
                    SqliteApi::get().clear_bindings(ins.get());
                }
            }
        }
    } catch (const std::exception& e) {
        return fail("NODATA:trace-ledger-schema:" + std::string(e.what()));
    }

    std::ostringstream js;
    js << "{\"trace_id\":" << trace_id << ",\"source_path\":\"" << json_escape(source_path)
       << "\",\"source_path_sha256\":\"" << path_hash << "\",\"adapter_id\":\""
       << json_escape(std::string(adapter_id)) << "\",\"rows_ingested\":" << rows_ingested
       << ",\"rows_refused\":" << rows_refused
       << ",\"refusal_reasons\":" << json_string_array(report_reasons)
       << ",\"prompt_links\":" << prompts.size() << ",\"receipt_links\":"
       << all_receipts.size() << ",\"status\":\"" << json_escape(status)
       << "\",\"nodata\":\"" << json_escape(nodata_joined) << "\",\"prompts\":[";
    bool first = true;
    for (const auto& p : prompts) {
        const auto   it = receipts.find(p);
        const size_t n  = it == receipts.end() ? 0 : it->second.size();
        const std::string pst =
            n == 0 ? "NODATA:no-receipt" : (n == 1 ? "DONE" : "REFUTED");
        if (n == 0) {
            if (!first) js << ',';
            first = false;
            js << "{\"prompt_id\":\"" << json_escape(p) << "\",\"status\":\""
               << pst << "\"}";
            continue;
        }
        for (const auto& r : it->second) {
            if (!first) js << ',';
            first = false;
            js << "{\"prompt_id\":\"" << json_escape(p) << "\",\"receipt_id\":\""
               << json_escape(r) << "\",\"status\":\"" << pst << "\"}";
        }
    }
    js << "]}";
    if (json_out != nullptr) *json_out = js.str();
    if (err != nullptr) err->clear();
    return true;
}

bool traceability_lookup(const std::string& ledger_db, const std::string& prompt_id,
                         std::string* json_out, std::string* err) {
    auto fail = [&](std::string reason) {
        if (err != nullptr) *err = std::move(reason);
        return false;
    };
    DbHandle ledger = open_readonly(ledger_db);
    if (!ledger) return fail("NODATA:trace-ledger-unreadable:" + ledger_db);

    std::set<std::string>    distinct_receipts;
    std::set<int64_t>        trace_ids;
    try {
        StmtHandle q = prepare(ledger.get(),
                               "SELECT trace_id, receipt_id FROM prompt_receipt "
                               "WHERE prompt_id=?1 ORDER BY trace_id ASC");
        bind_text(q.get(), 1, prompt_id);
        while (step_row(q.get())) {
            trace_ids.insert(col_i64(q.get(), 0));
            const std::string rid = col_text(q.get(), 1);
            if (!rid.empty()) distinct_receipts.insert(rid);
        }
    } catch (const std::exception&) {
        return fail("NODATA:trace-ledger-unreadable:" + ledger_db);
    }

    std::vector<int64_t> ids(trace_ids.begin(), trace_ids.end());
    std::ostringstream   js;
    js << "{\"prompt_id\":\"" << json_escape(prompt_id) << "\",\"trace_ids\":"
       << json_int_array(ids);
    if (trace_ids.empty()) {
        js << ",\"receipt_id\":\"\",\"status\":\"NODATA:no-trace-for-prompt\"}";
        if (json_out != nullptr) *json_out = js.str();
        return fail("NODATA:no-trace-for-prompt:" + prompt_id);
    }
    if (distinct_receipts.empty()) {
        js << ",\"receipt_id\":\"\",\"status\":\"NODATA:no-receipt\"}";
        if (json_out != nullptr) *json_out = js.str();
        return fail("NODATA:no-receipt:" + prompt_id);
    }
    if (distinct_receipts.size() > 1) {
        js << ",\"receipt_id\":\"\",\"status\":\"NODATA:ambiguous-receipt\"}";
        if (json_out != nullptr) *json_out = js.str();
        return fail("NODATA:ambiguous-receipt:" + prompt_id);
    }
    const std::string receipt = *distinct_receipts.begin();
    js << ",\"receipt_id\":\"" << json_escape(receipt) << "\",\"status\":\"DONE\"}";
    if (json_out != nullptr) *json_out = js.str();
    if (err != nullptr) err->clear();
    return true;
}

} // namespace cyber::ingest
