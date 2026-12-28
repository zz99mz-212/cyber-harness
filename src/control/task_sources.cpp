#include "cyber/task_sources.hpp"

#include "cyber/core.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <tuple>
#include <utility>
#include <vector>

namespace cyber::tasks {

namespace {

using cyber::sqlite::Api;

/* Bounded reads. A cap that is hit is reported, never silently applied. */
constexpr std::size_t kMaxRows = 20000;
constexpr std::size_t kMaxFileBytes = 32u * 1024u * 1024u;

const char* const kContentDomain = "task-source-v1\n";

/* ---------------------------------------------------------------------------
 * Text helpers
 * ------------------------------------------------------------------------- */

bool is_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

std::string_view trim_view(std::string_view s) noexcept {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && is_space(s[b])) ++b;
    while (e > b && is_space(s[e - 1])) --e;
    return s.substr(b, e - b);
}

/* Trim and collapse every internal whitespace run to one space. Case is
 * preserved: two tasks differing only in case are different tasks. */
std::string normalize_text(std::string_view s) {
    std::string out;
    bool pending_space = false;
    for (const char c : s) {
        if (is_space(c)) {
            pending_space = !out.empty();
            continue;
        }
        if (pending_space) {
            out.push_back(' ');
            pending_space = false;
        }
        out.push_back(c);
    }
    return out;
}

std::vector<std::string_view> split_lines(std::string_view text) {
    std::vector<std::string_view> lines;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t nl = text.find('\n', start);
        std::string_view line =
            text.substr(start, nl == std::string_view::npos ? std::string_view::npos : nl - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        lines.push_back(line);
        if (nl == std::string_view::npos) break;
        start = nl + 1;
    }
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    return lines;
}

std::vector<std::string_view> split_tabs(std::string_view line) {
    std::vector<std::string_view> cols;
    std::size_t start = 0;
    while (start <= line.size()) {
        const std::size_t tab = line.find('\t', start);
        cols.push_back(line.substr(start, tab == std::string_view::npos
                                             ? std::string_view::npos
                                             : tab - start));
        if (tab == std::string_view::npos) break;
        start = tab + 1;
    }
    return cols;
}

/* ---------------------------------------------------------------------------
 * Provenance and content identity
 * ------------------------------------------------------------------------- */

void add_nodata(std::vector<std::string>& nodata, const TaskSource& source,
                const std::string& reason) {
    nodata.push_back("NODATA:" + source.name + ":" + reason);
}

void append_task(const TaskSource& source, std::string native_id, std::string_view text,
                 std::string_view project, uint64_t observed_ns, uint64_t since_ns,
                 std::vector<SourcedTask>& out) {
    if (observed_ns < since_ns) return;
    const std::string normalized = normalize_text(text);
    if (normalized.empty()) return;
    if (native_id.empty()) native_id = normalized;
    SourcedTask task;
    task.id = std::string(to_string(source.kind)) + ":" + source.name + ":" + native_id;
    task.text = normalized;
    task.project = std::string(project);
    task.origin = source.name;
    task.kind = source.kind;
    task.sha256 = cyber::core::sha256_hex(std::string(kContentDomain) + normalized);
    out.push_back(std::move(task));
}

/* ---------------------------------------------------------------------------
 * Bounded file reads
 * ------------------------------------------------------------------------- */

struct FileSnap {
    std::string bytes;
    uint64_t mtime_ns = 0;
    bool truncated = false;
};

uint64_t stat_mtime_ns(const struct stat& st) {
    return static_cast<uint64_t>(st.st_mtim.tv_sec) * 1000000000ull +
           static_cast<uint64_t>(st.st_mtim.tv_nsec);
}

bool stat_regular(const std::string& path, struct stat* st, std::string& reason) {
    if (::stat(path.c_str(), st) != 0) {
        reason = errno == ENOENT ? "missing" : "unreadable";
        return false;
    }
    if (!S_ISREG(st->st_mode)) {
        reason = "not-a-file";
        return false;
    }
    return true;
}

bool read_file(const std::string& path, FileSnap* out, std::string& reason) {
    struct stat st {};
    if (!stat_regular(path, &st, reason)) return false;
    out->mtime_ns = stat_mtime_ns(st);
    out->truncated = false;
    out->bytes.clear();

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        reason = "unreadable";
        return false;
    }
    const uint64_t size = static_cast<uint64_t>(st.st_size);
    const uint64_t cap = static_cast<uint64_t>(kMaxFileBytes);
    const std::size_t want = static_cast<std::size_t>(std::min<uint64_t>(size, cap));
    out->bytes.resize(want);
    if (want != 0) {
        in.read(out->bytes.data(), static_cast<std::streamsize>(want));
        if (static_cast<std::size_t>(in.gcount()) != want) {
            reason = "unreadable";
            return false;
        }
    }
    if (size > cap) {
        out->truncated = true;
    } else {
        char extra = 0;
        if (in.get(extra)) out->truncated = true; /* the file grew after stat */
    }
    return true;
}

/* ---------------------------------------------------------------------------
 * SQLite helpers (dynamic loader, read-only handles)
 * ------------------------------------------------------------------------- */

struct Stmt {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() { if (s) Api::get().finalize(s); }

    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) Api::get().finalize(s);
            s = other.s;
            other.s = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const noexcept { return s; }
};

struct Db {
    sqlite3* raw = nullptr;

    Db() = default;
    ~Db() { if (raw) Api::get().close_v2(raw); }
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
};

bool open_ro(const std::string& path, Db& out, std::string& reason) {
    struct stat st {};
    if (!stat_regular(path, &st, reason)) return false;
    sqlite3* raw = nullptr;
    if (Api::get().open_v2(path.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (raw) Api::get().close_v2(raw);
        reason = "unreadable";
        return false;
    }
    out.raw = raw;
    return true;
}

bool prepare(sqlite3* db, const char* sql, Stmt& out, std::string& reason) {
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        if (raw) api.finalize(raw);
        reason = "schema-error";
        return false;
    }
    out = Stmt(raw);
    return true;
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto& api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

template <typename Fn>
bool for_rows(sqlite3* db, const std::string& sql, std::size_t cap, Fn&& fn,
              bool& truncated, std::string& reason) {
    Stmt stmt;
    if (!prepare(db, sql.c_str(), stmt, reason)) return false;
    std::size_t fetched = 0;
    int rc = SQLITE_ROW;
    while ((rc = Api::get().step(stmt.get())) == SQLITE_ROW) {
        if (fetched >= cap) {
            truncated = true;
            break;
        }
        fn(stmt.get());
        ++fetched;
    }
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        reason = "read-error";
        return false;
    }
    return true;
}

std::string limit_sql(std::size_t cap) {
    return " LIMIT " + std::to_string(cap + 1);
}

/* ---------------------------------------------------------------------------
 * Claim store helpers
 * ------------------------------------------------------------------------- */

constexpr const char* kClaimSchema =
    "CREATE TABLE IF NOT EXISTS task_claims("
    " id TEXT PRIMARY KEY,"
    " claimed_ns INTEGER NOT NULL);";

bool exec_sql(sqlite3* db, const char* sql, std::string& reason) {
    const auto& api = Api::get();
    char*       msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        reason = msg ? std::string(msg)
                     : (db ? std::string(api.errmsg(db)) : std::string("sqlite exec failed"));
        if (msg) api.free(msg);
        return false;
    }
    if (msg) api.free(msg);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    Api::get().bind_text(stmt, index, value.data(), static_cast<int>(value.size()),
                         CYBER_SQLITE_TRANSIENT);
}

/* ---------------------------------------------------------------------------
 * Goals TSV
 * ------------------------------------------------------------------------- */

void read_goals_tsv(const TaskSource& source, uint64_t since_ns,
                    std::vector<SourcedTask>& out, std::vector<std::string>& nodata) {
    FileSnap snap;
    std::string reason;
    if (!read_file(source.location, &snap, reason)) {
        add_nodata(nodata, source, reason);
        return;
    }
    if (snap.truncated) add_nodata(nodata, source, "truncated");

    std::size_t malformed = 0;
    std::size_t rows = 0;
    for (const std::string_view line : split_lines(snap.bytes)) {
        if (trim_view(line).empty()) continue;
        if (rows >= kMaxRows) {
            add_nodata(nodata, source, "truncated");
            break;
        }
        const std::vector<std::string_view> cols = split_tabs(line);
        /* goal_id, master_plane, owning_plan, target_file, target_symbol,
         * statement, compile_cmd, test_cmd, bench_cmd */
        if (cols.size() < 6 || trim_view(cols[5]).empty()) {
            ++malformed;
            continue;
        }
        append_task(source, std::string(cols[0]), cols[5], {}, snap.mtime_ns, since_ns, out);
        ++rows;
    }
    if (malformed != 0) {
        add_nodata(nodata, source, "malformed-lines:" + std::to_string(malformed));
    }
}

/* ---------------------------------------------------------------------------
 * Goals SQLite
 * ------------------------------------------------------------------------- */

void read_goals_db(const TaskSource& source, uint64_t since_ns,
                   std::vector<SourcedTask>& out, std::vector<std::string>& nodata) {
    Db db;
    std::string reason;
    if (!open_ro(source.location, db, reason)) {
        add_nodata(nodata, source, reason);
        return;
    }
    const std::string sql =
        "SELECT id, statement, owning_plan, created_ns, updated_ns FROM goals"
        " ORDER BY id" + limit_sql(kMaxRows);
    bool truncated = false;
    const bool ok = for_rows(db.raw, sql, kMaxRows, [&](sqlite3_stmt* stmt) {
        const std::string id = column_text(stmt, 0);
        const std::string statement = column_text(stmt, 1);
        const std::string owning_plan = column_text(stmt, 2);
        const uint64_t created = static_cast<uint64_t>(Api::get().column_int64(stmt, 3));
        const uint64_t updated = static_cast<uint64_t>(Api::get().column_int64(stmt, 4));
        const uint64_t observed = updated != 0 ? updated : created;
        append_task(source, id, statement, owning_plan, observed, since_ns, out);
    }, truncated, reason);
    if (!ok) {
        add_nodata(nodata, source, reason);
        return;
    }
    if (truncated) add_nodata(nodata, source, "truncated");
}

/* ---------------------------------------------------------------------------
 * Session bus
 * ------------------------------------------------------------------------- */

void read_session_bus(const TaskSource& source, uint64_t since_ns,
                      std::vector<SourcedTask>& out, std::vector<std::string>& nodata) {
    Db db;
    std::string reason;
    if (!open_ro(source.location, db, reason)) {
        add_nodata(nodata, source, reason);
        return;
    }
    const std::string sql =
        "SELECT id, project, text, created_ns FROM bus_findings"
        " ORDER BY created_ns DESC, id ASC" + limit_sql(kMaxRows);
    bool truncated = false;
    const bool ok = for_rows(db.raw, sql, kMaxRows, [&](sqlite3_stmt* stmt) {
        const std::string id = column_text(stmt, 0);
        const std::string project = column_text(stmt, 1);
        const std::string text = column_text(stmt, 2);
        const uint64_t created = static_cast<uint64_t>(Api::get().column_int64(stmt, 3));
        append_task(source, id, text, project, created, since_ns, out);
    }, truncated, reason);
    if (!ok) {
        add_nodata(nodata, source, reason);
        return;
    }
    if (truncated) add_nodata(nodata, source, "truncated");
}

/* ---------------------------------------------------------------------------
 * Universal Memory
 * ------------------------------------------------------------------------- */

void read_universal_memory(const TaskSource& source, uint64_t since_ns,
                           std::vector<SourcedTask>& out, std::vector<std::string>& nodata) {
    Db db;
    std::string reason;
    if (!open_ro(source.location, db, reason)) {
        add_nodata(nodata, source, reason);
        return;
    }
    /* state 0 = Candidate, 1 = Verified. Superseded/quarantined units are not
     * work; quarantined material is rights-default-deny. */
    const std::string sql =
        "SELECT id, project, problem, created_ns FROM solved_units"
        " WHERE state IN (0, 1) ORDER BY created_ns DESC, id ASC" + limit_sql(kMaxRows);
    bool truncated = false;
    const bool ok = for_rows(db.raw, sql, kMaxRows, [&](sqlite3_stmt* stmt) {
        const std::string id = column_text(stmt, 0);
        const std::string project = column_text(stmt, 1);
        const std::string problem = column_text(stmt, 2);
        const uint64_t created = static_cast<uint64_t>(Api::get().column_int64(stmt, 3));
        append_task(source, id, problem, project, created, since_ns, out);
    }, truncated, reason);
    if (!ok) {
        add_nodata(nodata, source, reason);
        return;
    }
    if (truncated) add_nodata(nodata, source, "truncated");
}

/* ---------------------------------------------------------------------------
 * Operator inbox
 * ------------------------------------------------------------------------- */

void read_inbox(const TaskSource& source, uint64_t since_ns,
                std::vector<SourcedTask>& out, std::vector<std::string>& nodata) {
    Db db;
    std::string reason;
    if (!open_ro(source.location, db, reason)) {
        add_nodata(nodata, source, reason);
        return;
    }
    const std::string sql =
        "SELECT id, text, project, asked_ns FROM questions WHERE state = 'open'"
        " ORDER BY priority DESC, asked_ns ASC, seq ASC" + limit_sql(kMaxRows);
    bool truncated = false;
    const bool ok = for_rows(db.raw, sql, kMaxRows, [&](sqlite3_stmt* stmt) {
        const std::string id = column_text(stmt, 0);
        const std::string text = column_text(stmt, 1);
        const std::string project = column_text(stmt, 2);
        const uint64_t asked = static_cast<uint64_t>(Api::get().column_int64(stmt, 3));
        append_task(source, id, text, project, asked, since_ns, out);
    }, truncated, reason);
    if (!ok) {
        add_nodata(nodata, source, reason);
        return;
    }
    if (truncated) add_nodata(nodata, source, "truncated");
}

/* ---------------------------------------------------------------------------
 * MAG (Macro-Architecture Graph JSON)
 * ------------------------------------------------------------------------- */

void read_mag(const TaskSource& source, uint64_t since_ns,
              std::vector<SourcedTask>& out, std::vector<std::string>& nodata) {
    FileSnap snap;
    std::string reason;
    if (!read_file(source.location, &snap, reason)) {
        add_nodata(nodata, source, reason);
        return;
    }
    if (snap.truncated) add_nodata(nodata, source, "truncated");

    std::string mag_err;
    const cyber::arch::MacroArchGraph graph =
        cyber::arch::MacroArchGraph::from_json(snap.bytes, &mag_err);
    if (!mag_err.empty()) {
        add_nodata(nodata, source, "invalid-mag");
        return;
    }
    /* Work enters from Goal/WorkItem nodes and from every node that is
     * explicitly NoData (an architecture gap with a typed reason). */
    for (const cyber::arch::Node* node : graph.nodes()) {
        const bool is_work = node->kind == cyber::arch::NodeKind::Goal ||
                             node->kind == cyber::arch::NodeKind::WorkItem;
        const bool is_gap = node->evidence == cyber::arch::EvidenceState::NoData;
        if (!is_work && !is_gap) continue;
        std::string text = node->name.empty() ? node->id : node->name;
        if (is_gap && !node->evidence_reason.empty()) {
            text += " (";
            text += node->evidence_reason;
            text += ")";
        }
        append_task(source, node->id, text, node->master_plane, snap.mtime_ns, since_ns, out);
    }
}

/* ---------------------------------------------------------------------------
 * Operator prompt file
 * ------------------------------------------------------------------------- */

void read_operator_prompt(const TaskSource& source, uint64_t since_ns,
                          std::vector<SourcedTask>& out, std::vector<std::string>& nodata) {
    FileSnap snap;
    std::string reason;
    if (!read_file(source.location, &snap, reason)) {
        add_nodata(nodata, source, reason);
        return;
    }
    if (snap.truncated) add_nodata(nodata, source, "truncated");
    if (trim_view(snap.bytes).empty()) return; /* an empty prompt is not work */
    append_task(source, "prompt", snap.bytes, {}, snap.mtime_ns, since_ns, out);
}

/* ---------------------------------------------------------------------------
 * Minimal JSON object reader for the gap ledger
 * ------------------------------------------------------------------------- */

struct JsonCursor {
    std::string_view s;
    std::size_t i = 0;

    void ws() {
        while (i < s.size() &&
               (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) {
            ++i;
        }
    }

    bool eat(char c) {
        ws();
        if (i < s.size() && s[i] == c) {
            ++i;
            return true;
        }
        return false;
    }

    bool hex4(unsigned* out) {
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
        *out = v;
        return true;
    }

    bool parse_string(std::string* out) {
        ws();
        if (i >= s.size() || s[i] != '"') return false;
        ++i;
        std::string r;
        while (i < s.size()) {
            const char c = s[i++];
            if (c == '"') {
                *out = std::move(r);
                return true;
            }
            if (c != '\\') {
                r.push_back(c);
                continue;
            }
            if (i >= s.size()) return false;
            const char esc = s[i++];
            switch (esc) {
                case '"': r.push_back('"'); break;
                case '\\': r.push_back('\\'); break;
                case '/': r.push_back('/'); break;
                case 'b': r.push_back('\b'); break;
                case 'f': r.push_back('\f'); break;
                case 'n': r.push_back('\n'); break;
                case 'r': r.push_back('\r'); break;
                case 't': r.push_back('\t'); break;
                case 'u': {
                    unsigned cp = 0;
                    if (!hex4(&cp)) return false;
                    if (cp < 0x80) {
                        r.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        r.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        r.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        r.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        r.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        r.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool skip_value() {
        ws();
        if (i >= s.size()) return false;
        const char c = s[i];
        if (c == '"') {
            std::string ignored;
            return parse_string(&ignored);
        }
        if (c == '{' || c == '[') {
            const char close = c == '{' ? '}' : ']';
            const bool object = c == '{';
            ++i;
            ws();
            if (i < s.size() && s[i] == close) {
                ++i;
                return true;
            }
            while (i < s.size()) {
                if (object) {
                    std::string key;
                    if (!parse_string(&key)) return false;
                    if (!eat(':')) return false;
                }
                if (!skip_value()) return false;
                ws();
                if (i < s.size() && s[i] == ',') {
                    ++i;
                    continue;
                }
                if (i < s.size() && s[i] == close) {
                    ++i;
                    return true;
                }
                return false;
            }
            return false;
        }
        const std::size_t start = i;
        while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
               s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r') {
            ++i;
        }
        return i > start;
    }
};

bool parse_json_object(std::string_view line, std::map<std::string, std::string>* fields) {
    JsonCursor cur{line};
    if (!cur.eat('{')) return false;
    cur.ws();
    if (cur.eat('}')) {
        cur.ws();
        return cur.i == line.size();
    }
    while (cur.i < line.size()) {
        std::string key;
        if (!cur.parse_string(&key)) return false;
        if (!cur.eat(':')) return false;
        cur.ws();
        if (cur.i < line.size() && line[cur.i] == '"') {
            std::string value;
            if (!cur.parse_string(&value)) return false;
            (*fields)[key] = std::move(value);
        } else if (!cur.skip_value()) {
            return false;
        }
        cur.ws();
        if (cur.eat(',')) continue;
        if (cur.eat('}')) {
            cur.ws();
            return cur.i == line.size();
        }
        return false;
    }
    return false;
}

/* ---------------------------------------------------------------------------
 * Gap ledger JSONL
 * ------------------------------------------------------------------------- */

void read_gap_ledger(const TaskSource& source, uint64_t since_ns,
                     std::vector<SourcedTask>& out, std::vector<std::string>& nodata) {
    FileSnap snap;
    std::string reason;
    if (!read_file(source.location, &snap, reason)) {
        add_nodata(nodata, source, reason);
        return;
    }
    if (snap.truncated) add_nodata(nodata, source, "truncated");

    std::size_t malformed = 0;
    std::size_t rows = 0;
    std::size_t line_no = 0;
    for (const std::string_view line : split_lines(snap.bytes)) {
        ++line_no;
        if (trim_view(line).empty()) continue;
        if (rows >= kMaxRows) {
            add_nodata(nodata, source, "truncated");
            break;
        }
        std::map<std::string, std::string> fields;
        if (!parse_json_object(line, &fields)) {
            ++malformed;
            continue;
        }
        const std::string id = fields["id"];
        const std::string capability = fields["capability"];
        if (id.empty() && capability.empty()) {
            ++malformed;
            continue;
        }
        std::string text = capability;
        const std::string evidence = fields["evidence"];
        if (!evidence.empty()) {
            if (!text.empty()) text += ": ";
            text += evidence;
        }
        if (text.empty()) text = id;
        const std::string native_id = id.empty() ? "line:" + std::to_string(line_no) : id;
        append_task(source, native_id, text, fields["project"], snap.mtime_ns, since_ns, out);
        ++rows;
    }
    if (malformed != 0) {
        add_nodata(nodata, source, "malformed-lines:" + std::to_string(malformed));
    }
}

} // namespace

/* ---------------------------------------------------------------------------
 * Public surface
 * ------------------------------------------------------------------------- */

const char* to_string(SourceKind kind) noexcept {
    switch (kind) {
        case SourceKind::GoalsTsv: return "goals-tsv";
        case SourceKind::GoalsDb: return "goals-db";
        case SourceKind::SessionBus: return "session-bus";
        case SourceKind::UniversalMemory: return "universal-memory";
        case SourceKind::Inbox: return "inbox";
        case SourceKind::Mag: return "mag";
        case SourceKind::OperatorPrompt: return "operator-prompt";
        case SourceKind::GapLedger: return "gap-ledger";
        case SourceKind::Count: return "count";
    }
    return "unknown";
}

bool TaskSourceRegistry::add(TaskSource source, std::string* err) {
    const auto fail = [err](std::string message) {
        if (err) *err = std::move(message);
        return false;
    };
    if (source.name.empty()) return fail("source name is empty");
    if (source.location.empty()) return fail("source location is empty");
    if (source.kind == SourceKind::Count) return fail("source kind is Count");
    for (const TaskSource& existing : sources_) {
        if (existing.name == source.name) return fail("duplicate source name: " + source.name);
    }
    sources_.push_back(std::move(source));
    if (err) err->clear();
    return true;
}

std::vector<TaskSource> TaskSourceRegistry::sources() const { return sources_; }

std::vector<SourcedTask> TaskSourceRegistry::pull(uint64_t since_ns,
                                                  std::vector<std::string>* nodata,
                                                  std::string* err) const {
    if (err) err->clear();
    std::vector<std::string> local_nodata;
    std::vector<std::string>& sink = nodata != nullptr ? *nodata : local_nodata;

    /* Deterministic read order: provenance never depends on registration
     * order once the set of sources is fixed. */
    std::vector<TaskSource> ordered = sources_;
    std::sort(ordered.begin(), ordered.end(), [](const TaskSource& a, const TaskSource& b) {
        return std::tie(a.kind, a.name, a.location) < std::tie(b.kind, b.name, b.location);
    });

    std::vector<SourcedTask> raw;
    for (const TaskSource& source : ordered) {
        if (!source.enabled) continue;
        switch (source.kind) {
            case SourceKind::GoalsTsv: read_goals_tsv(source, since_ns, raw, sink); break;
            case SourceKind::GoalsDb: read_goals_db(source, since_ns, raw, sink); break;
            case SourceKind::SessionBus: read_session_bus(source, since_ns, raw, sink); break;
            case SourceKind::UniversalMemory:
                read_universal_memory(source, since_ns, raw, sink);
                break;
            case SourceKind::Inbox: read_inbox(source, since_ns, raw, sink); break;
            case SourceKind::Mag: read_mag(source, since_ns, raw, sink); break;
            case SourceKind::OperatorPrompt:
                read_operator_prompt(source, since_ns, raw, sink);
                break;
            case SourceKind::GapLedger: read_gap_ledger(source, since_ns, raw, sink); break;
            case SourceKind::Count:
                add_nodata(sink, source, "invalid-kind");
                break;
        }
    }

    /* Dedupe by content SHA; the first occurrence in deterministic read order
     * wins, so the surviving provenance is reproducible. */
    std::map<std::string, SourcedTask> by_sha;
    for (SourcedTask& task : raw) by_sha.emplace(task.sha256, std::move(task));

    std::vector<SourcedTask> out;
    out.reserve(by_sha.size());
    for (auto& [sha, task] : by_sha) {
        (void)sha;
        out.push_back(std::move(task));
    }
    std::sort(out.begin(), out.end(), [](const SourcedTask& a, const SourcedTask& b) {
        return std::tie(a.kind, a.id, a.sha256) < std::tie(b.kind, b.id, b.sha256);
    });
    return out;
}

/* ---------------------------------------------------------------------------
 * Durable exactly-once claim
 * ------------------------------------------------------------------------- */

TaskClaimLedger::~TaskClaimLedger() { close(); }

void TaskClaimLedger::close() noexcept {
    if (db_ != nullptr) {
        Api::get().close_v2(db_);
        db_ = nullptr;
    }
}

bool TaskClaimLedger::open(const std::string& path, std::string& err) {
    close();
    sqlite3* db = nullptr;
    if (Api::get().open_v2(path.c_str(), &db,
                          SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                          nullptr) != SQLITE_OK) {
        err = "open-failed:" + path + ":" +
              (db ? std::string(Api::get().errmsg(db)) : std::string("sqlite"));
        if (db) Api::get().close_v2(db);
        return false;
    }
    Api::get().busy_timeout(db, 5000);
    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) || !exec_sql(db, kClaimSchema, err)) {
        Api::get().close_v2(db);
        return false;
    }
    db_ = db;
    err.clear();
    return true;
}

bool TaskClaimLedger::claim(std::string_view id, std::string& err) {
    if (db_ == nullptr) {
        err = "claims-not-open";
        return false;
    }
    if (id.empty()) {
        err = "empty-id";
        return false;
    }
    Stmt st;
    if (!prepare(db_, "INSERT OR IGNORE INTO task_claims(id,claimed_ns) VALUES(?1,?2);", st,
                 err)) {
        return false;
    }
    bind_text(st.get(), 1, id);
    Api::get().bind_int64(st.get(), 2, static_cast<int64_t>(cyber::core::now_ns()));
    if (Api::get().step(st.get()) != SQLITE_DONE) {
        err = std::string("claim-failed:") + Api::get().errmsg(db_);
        return false;
    }
    err.clear();
    return Api::get().changes(db_) > 0;
}

std::vector<SourcedTask> TaskClaimLedger::claim(const std::vector<SourcedTask>& tasks,
                                                std::vector<std::string>* skipped,
                                                std::string* err) {
    std::vector<SourcedTask> claimed;
    std::string              local;
    std::string&             sink = err != nullptr ? *err : local;
    sink.clear();
    for (const SourcedTask& task : tasks) {
        std::string row_err;
        if (claim(task.id, row_err)) {
            claimed.push_back(task);
            continue;
        }
        if (!row_err.empty()) {
            sink = row_err;
            break;
        }
        if (skipped != nullptr) skipped->push_back("claimed:" + task.id);
    }
    return claimed;
}

bool TaskClaimLedger::is_claimed(std::string_view id) const {
    if (db_ == nullptr || id.empty()) return false;
    Stmt        st;
    std::string err;
    if (!prepare(db_, "SELECT 1 FROM task_claims WHERE id=?1 LIMIT 1;", st, err)) return false;
    bind_text(st.get(), 1, id);
    return Api::get().step(st.get()) == SQLITE_ROW;
}

std::size_t TaskClaimLedger::size() const {
    if (db_ == nullptr) return 0;
    Stmt        st;
    std::string err;
    if (!prepare(db_, "SELECT COUNT(*) FROM task_claims;", st, err)) return 0;
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(Api::get().column_int64(st.get(), 0));
}

} // namespace cyber::tasks
