#include "cyber/memory_query.hpp"

#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::memory {

namespace {

using SqliteApi = cyber::sqlite::Api;

constexpr size_t kMaxResultText = 200;
constexpr size_t kMaxGroupRows  = 1000;
constexpr size_t kMaxProjects   = 10000;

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

/* Read-only handle: sqlite URI with mode=ro.  Never creates the file. */
DbHandle open_readonly(const std::string& path) {
    sqlite3* h            = nullptr;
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

void bind_text(sqlite3_stmt* st, int i, std::string_view v) {
    SqliteApi::get().bind_text(st, i, v.data(), static_cast<int>(v.size()),
                               CYBER_SQLITE_TRANSIENT);
}

void bind_i64(sqlite3_stmt* st, int i, int64_t v) {
    SqliteApi::get().bind_int64(st, i, v);
}

/* --------------------------------------------------------------- text utils */

std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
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

/* Escapes LIKE metacharacters so user text is a literal substring. */
std::string like_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        if (c == '%' || c == '_' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

/* FTS5 MATCH expression from free text.  Only the alphanumeric runs of the
 * input are ever emitted, so punctuation can never become FTS5 syntax (no
 * bare '-' / ':' / '^' / NEAR injection) and every token is quoted literal.
 * Two constructs are honoured because they are the ones users type:
 *   - a balanced double-quoted span becomes a phrase ("a b" = adjacent);
 *   - a '*' directly after a token/phrase keeps its prefix meaning ("pref*").
 * Everything else is joined by AND.  Empty when the query has no token -
 * callers fall back to LIKE. */
std::string fts_match_expr(std::string_view query) {
    auto token_char = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) != 0;
    };
    /* Appends the space-joined alnum runs of [b,e).  False when there is none. */
    auto collect = [&](size_t b, size_t e, std::string& out) {
        bool any = false;
        size_t i = b;
        while (i < e) {
            while (i < e && !token_char(query[i])) ++i;
            const size_t s = i;
            while (i < e && token_char(query[i])) ++i;
            if (i == s) break;
            if (any) out += ' ';
            out.append(query.substr(s, i - s));
            any = true;
        }
        return any;
    };
    std::string out;
    size_t i = 0;
    while (i < query.size()) {
        if (query[i] == '"') {
            const size_t close = query.find('"', i + 1);
            const size_t end   = close == std::string_view::npos ? query.size() : close;
            std::string phrase;
            if (collect(i + 1, end, phrase)) {
                if (!out.empty()) out += " AND ";
                out += '"';
                out += phrase;
                out += '"';
                if (close != std::string_view::npos && close + 1 < query.size() &&
                    query[close + 1] == '*') {
                    out += '*';
                    i = close + 2;
                    continue;
                }
            }
            i = close == std::string_view::npos ? query.size() : close + 1;
            continue;
        }
        if (!token_char(query[i])) {
            ++i;
            continue;
        }
        const size_t b = i;
        while (i < query.size() && token_char(query[i])) ++i;
        if (!out.empty()) out += " AND ";
        out += '"';
        out.append(query.substr(b, i - b));
        out += '"';
        if (i < query.size() && query[i] == '*') {
            out += '*';
            ++i;
        }
    }
    return out;
}

/* Collapses whitespace and caps a snippet.  Used by fts_search so a match can
 * never dump an unbounded record. */
std::string snippet(std::string s) {
    std::string flat;
    flat.reserve(std::min(s.size(), kMaxResultText + 8));
    bool prev_space = false;
    for (const char c : s) {
        const bool space = std::isspace(static_cast<unsigned char>(c)) != 0;
        if (space) {
            if (!prev_space) flat.push_back(' ');
            prev_space = true;
        } else {
            flat.push_back(c);
            prev_space = false;
        }
    }
    if (flat.size() > kMaxResultText) {
        flat.resize(kMaxResultText);
        flat += "...";
    }
    return flat;
}

void set_err(std::string* err, const std::string& msg) {
    if (err != nullptr) *err = msg;
}

void clear_err(std::string* err) {
    if (err != nullptr) err->clear();
}

/* ------------------------------------------------------------------ schema */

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

std::string table_sql(sqlite3* db, const std::string& table) {
    StmtHandle st = prepare(
        db, "SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name=?");
    bind_text(st.get(), 1, table);
    return step_row(st.get()) ? col_text(st.get(), 0) : std::string();
}

/* Value of an FTS5 option (`content='records'`, `content_rowid=rowid`, ...) in a
 * lowercased CREATE VIRTUAL TABLE statement, or "" when the option is absent.
 * Only a `name=` occurrence that starts a token is considered, so a column
 * literally called `content` is not mistaken for the option. */
std::string fts_option(const std::string& sql_lower, const std::string& name) {
    const std::string key = name + "=";
    size_t p              = 0;
    while ((p = sql_lower.find(key, p)) != std::string::npos) {
        const bool token_start =
            p == 0 || !(std::isalnum(static_cast<unsigned char>(sql_lower[p - 1])) != 0 ||
                        sql_lower[p - 1] == '_');
        if (!token_start) {
            p += key.size();
            continue;
        }
        size_t i = p + key.size();
        while (i < sql_lower.size() && std::isspace(static_cast<unsigned char>(sql_lower[i])) != 0)
            ++i;
        if (i < sql_lower.size() && (sql_lower[i] == '\'' || sql_lower[i] == '"')) {
            const char q = sql_lower[i++];
            const size_t e = sql_lower.find(q, i);
            return sql_lower.substr(i, e == std::string::npos ? std::string::npos : e - i);
        }
        size_t e = i;
        while (e < sql_lower.size() && std::isspace(static_cast<unsigned char>(sql_lower[e])) == 0 &&
               sql_lower[e] != ',' && sql_lower[e] != ')')
            ++e;
        return sql_lower.substr(i, e - i);
    }
    return {};
}

int index_of(const std::vector<std::string>& cols, const std::vector<std::string>& names) {
    for (const auto& want : names) {
        for (size_t i = 0; i < cols.size(); ++i) {
            if (lower_ascii(cols[i]) == want) return static_cast<int>(i);
        }
    }
    return -1;
}

int find_col(const std::vector<std::string>& cols, std::initializer_list<const char*> names) {
    std::vector<std::string> wanted;
    wanted.reserve(names.size());
    for (const char* n : names) wanted.emplace_back(n);
    return index_of(cols, wanted);
}

} // namespace

/* ==================================================================== impl */

struct MemoryQuery::Impl {
    DbHandle db;
    std::string path;

    bool has_records    = false;
    bool has_projects   = false;
    bool has_quarantine = false;

    bool has_kind = false;
    std::vector<std::string> record_cols;

    std::string projects_root_col;
    std::string quarantine_project_col;

    std::string fts_table;
    std::string fts_text_col;
    /* True only when the FTS5 index is an external-content index over
     * records.text with rowid alignment, so `f.rowid = records.rowid` is a
     * sound join and MATCH results can be filtered/read through records. */
    bool fts_joined = false;
};

MemoryQuery::MemoryQuery() = default;
MemoryQuery::~MemoryQuery() = default;
MemoryQuery::MemoryQuery(MemoryQuery&&) noexcept = default;
MemoryQuery& MemoryQuery::operator=(MemoryQuery&&) noexcept = default;

bool MemoryQuery::is_open() const noexcept {
    return impl_ != nullptr && impl_->db.get() != nullptr;
}

/* ==================================================================== open */

bool MemoryQuery::open(const std::string& path, std::string* err) {
    if (path.empty()) {
        set_err(err, "NODATA:empty-path");
        return false;
    }
    {
        /* Typed absence, not a generic open failure: there is nothing to read.
         * std::filesystem::exists is side-effect free, so a missing store is
         * never created by a mere open. */
        std::error_code ec;
        const bool present = std::filesystem::exists(path, ec);
        if (ec || !present) {
            set_err(err, "NODATA:db-absent");
            return false;
        }
    }
    DbHandle db = open_readonly(path);
    if (!db) {
        set_err(err, "NODATA:open-failed:" + path);
        return false;
    }

    auto impl = std::make_unique<Impl>();
    try {
        const std::vector<std::string> tables = tables_of(db.get());
        for (const auto& t : tables) {
            if (t == "records") impl->has_records = true;
            else if (t == "projects") impl->has_projects = true;
            else if (t == "quarantine_records") impl->has_quarantine = true;
        }

        if (impl->has_records) {
            impl->record_cols = columns_of(db.get(), "records");
            impl->has_kind =
                find_col(impl->record_cols, {"kind"}) >= 0;
        }

        if (impl->has_projects) {
            const std::vector<std::string> pcols = columns_of(db.get(), "projects");
            const int idx = find_col(pcols, {"project_root", "project", "root"});
            if (idx >= 0) impl->projects_root_col = pcols[static_cast<size_t>(idx)];
            else impl->has_projects = false; /* documented fallback to records */
        }

        if (impl->has_quarantine) {
            const std::vector<std::string> qcols =
                columns_of(db.get(), "quarantine_records");
            const int qidx = find_col(qcols, {"project_root", "project", "root"});
            if (qidx >= 0) {
                impl->quarantine_project_col = qcols[static_cast<size_t>(qidx)];
            }
        }

        /* An FTS5 index is used when the store already has one.  We never
         * create one: the store is read-only.  The ingest store's own
         * records_fts index is preferred over any other FTS5 table. */
        auto fts_candidate = [&](const std::string& t) -> bool {
            const std::string sql = lower_ascii(table_sql(db.get(), t));
            if (sql.find("using fts5") == std::string::npos) return false;
            const std::vector<std::string> fcols = columns_of(db.get(), t);
            const int ti = find_col(fcols, {"text", "content", "body", "message"});
            if (ti < 0) return false;
            impl->fts_table    = t;
            impl->fts_text_col = fcols[static_cast<size_t>(ti)];
            return true;
        };
        if (std::find(tables.begin(), tables.end(), "records_fts") != tables.end()) {
            fts_candidate("records_fts");
        }
        if (impl->fts_table.empty()) {
            for (const auto& t : tables) {
                if (fts_candidate(t)) break;
            }
        }

        /* The join back to records is only sound for an external-content index
         * over records that shares its rowids.  Anything else (contentless FTS,
         * a different content table, content_rowid='id') keeps the index usable
         * for fts_search but forces query() to stay on the records table. */
        if (!impl->fts_table.empty() && impl->has_records &&
            find_col(impl->record_cols, {"text", "content", "body"}) >= 0) {
            const std::string fsql = lower_ascii(table_sql(db.get(), impl->fts_table));
            const std::string content = fts_option(fsql, "content");
            const std::string crid    = fts_option(fsql, "content_rowid");
            impl->fts_joined = impl->fts_table == "records_fts" && content == "records" &&
                               (crid.empty() || crid == "rowid");
        }
    } catch (const std::exception& e) {
        set_err(err, "NODATA:introspection-failed:" + std::string(e.what()));
        return false;
    }

    impl->db   = std::move(db);
    impl->path = path;
    impl_      = std::move(impl);
    clear_err(err);
    return true;
}

/* =================================================================== query */

std::vector<MemoryRecord> MemoryQuery::query(const MemoryFilter& filter,
                                             std::string* err) const {
    std::vector<MemoryRecord> out;
    if (!is_open()) {
        set_err(err, "NODATA:not-open");
        return out;
    }
    const Impl& im = *impl_;
    if (!im.has_records) {
        set_err(err, "NODATA:records-table-missing");
        return out;
    }

    const int project_idx = find_col(im.record_cols, {"project_root", "project", "root"});
    const int source_idx  = find_col(im.record_cols, {"source"});
    const int session_idx = find_col(im.record_cols, {"session_id", "session"});
    const int role_idx    = find_col(im.record_cols, {"role"});
    const int kind_idx    = find_col(im.record_cols, {"kind"});
    const int ts_idx      = find_col(im.record_cols, {"ts_ms", "timestamp", "ts"});
    const int text_idx    = find_col(im.record_cols, {"text", "content", "body"});

    if (!filter.text_contains.empty() && text_idx < 0) {
        set_err(err, "NODATA:text-column-missing");
        return out;
    }

    /* A text filter is a MATCH against records_fts (ranked by bm25) whenever
     * that index is a rowid-aligned external-content index over records; the
     * other filters still apply because the MATCH hits are joined back on
     * rowid.  A query with no indexable token (pure punctuation) keeps LIKE:
     * MATCH cannot express it. */
    const std::string match =
        !filter.text_contains.empty() && im.fts_joined
            ? fts_match_expr(filter.text_contains)
            : std::string();
    const bool fts_path = !match.empty();
    const std::string pfx = fts_path ? "r." : "";

    auto col = [&](int idx) -> std::string {
        return idx >= 0 ? pfx + quote_ident(im.record_cols[static_cast<size_t>(idx)])
                        : std::string("NULL");
    };

    const std::string text_expr =
        text_idx >= 0
            ? "substr(" + col(text_idx) + ",1," + std::to_string(kMaxRowText + 1) + ")"
            : "NULL";
    const std::string text_len_expr =
        text_idx >= 0 ? "length(" + col(text_idx) + ")" : "0";

    std::string sql = "SELECT " + col(project_idx) + "," + col(source_idx) + "," +
                      col(session_idx) + "," + col(role_idx) + "," + col(kind_idx) + "," +
                      (ts_idx >= 0 ? col(ts_idx) : std::string("0")) + "," + text_expr + "," +
                      text_len_expr + " FROM ";
    sql += fts_path ? "records_fts JOIN records r ON r.rowid = records_fts.rowid" : "records";

    struct Bind {
        bool        is_int = false;
        int64_t     i      = 0;
        std::string s;
    };
    std::vector<Bind> binds;
    if (fts_path) binds.push_back(Bind{false, 0, match}); /* ?1 is the MATCH text */

    std::string where;
    auto append = [&](const std::string& clause) {
        where += where.empty() ? " WHERE " : " AND ";
        where += clause;
    };
    auto bind_text_v = [&](const std::string& v) { binds.push_back(Bind{false, 0, v}); };
    auto bind_int_v  = [&](int64_t v) { binds.push_back(Bind{true, v, {}}); };

    if (fts_path) append("records_fts MATCH ?"); /* ?1, bound before the filters */

    if (!filter.project.empty()) {
        if (project_idx >= 0) {
            append(col(project_idx) + " = ?");
            bind_text_v(filter.project);
        } else {
            append("? = ''"); /* no project column: nothing can match */
            bind_text_v(filter.project);
        }
    }
    if (!filter.source.empty()) {
        if (source_idx >= 0) {
            append(col(source_idx) + " = ?");
            bind_text_v(filter.source);
        } else {
            append("? = ''");
            bind_text_v(filter.source);
        }
    }
    if (!filter.role.empty()) {
        if (role_idx >= 0) {
            append(col(role_idx) + " = ?");
            bind_text_v(filter.role);
        } else {
            append("? = ''");
            bind_text_v(filter.role);
        }
    }
    if (!filter.kind.empty()) {
        if (kind_idx >= 0) {
            append(col(kind_idx) + " = ?");
            bind_text_v(filter.kind);
        } else {
            /* Legacy rows predate `kind`; they are all messages. */
            append("? = 'message'");
            bind_text_v(filter.kind);
        }
    }
    if (!filter.text_contains.empty() && !fts_path) {
        append(col(text_idx) + " LIKE ? ESCAPE '\\'");
        bind_text_v("%" + like_escape(filter.text_contains) + "%");
    }
    if (filter.since_ms > 0) {
        if (ts_idx >= 0) {
            append(col(ts_idx) + " >= ?");
        } else {
            append("0 >= ?"); /* rows without a ts column are ts=0 */
        }
        bind_int_v(filter.since_ms);
    }
    if (filter.until_ms > 0) {
        if (ts_idx >= 0) {
            append(col(ts_idx) + " <= ?");
        } else {
            append("0 <= ?");
        }
        bind_int_v(filter.until_ms);
    }

    const bool scoped = !filter.project.empty() || !filter.source.empty() ||
                        !filter.role.empty() || !filter.kind.empty() ||
                        filter.since_ms > 0 || filter.until_ms > 0;
    sql += where;
    if (fts_path) {
        /* Ranked search: bm25 first (lower is better), then the historical
         * newest-first order as a deterministic tie-break. */
        sql += " ORDER BY bm25(records_fts)";
        sql += ts_idx >= 0 ? ", " + col(ts_idx) + " DESC" : ", r.rowid DESC";
    } else if (scoped && ts_idx >= 0) {
        /* A scoped query may sort by time; an unscoped one walks rowid so
         * SQLite stops as soon as LIMIT rows are produced instead of scanning
         * the store. */
        sql += " ORDER BY " + col(ts_idx) + " DESC, rowid DESC";
    } else {
        sql += " ORDER BY rowid DESC";
    }
    sql += " LIMIT ?";
    const size_t limit = filter.limit == 0 ? 100 : std::min(filter.limit, kMaxLimit);
    bind_int_v(static_cast<int64_t>(limit));

    try {
        StmtHandle st = prepare(im.db.get(), sql);
        for (size_t i = 0; i < binds.size(); ++i) {
            const int pos = static_cast<int>(i) + 1;
            if (binds[i].is_int) bind_i64(st.get(), pos, binds[i].i);
            else bind_text(st.get(), pos, binds[i].s);
        }

        int rc = SQLITE_ROW;
        while ((rc = SqliteApi::get().step(st.get())) == SQLITE_ROW) {
            MemoryRecord r;
            r.project_root = col_text(st.get(), 0);
            r.source       = col_text(st.get(), 1);
            r.session_id   = col_text(st.get(), 2);
            r.role         = col_text(st.get(), 3);
            r.kind         = col_text(st.get(), 4);
            if (r.kind.empty()) r.kind = "message";
            r.ts_ms = col_i64(st.get(), 5);
            r.text  = col_text(st.get(), 6);
            const int64_t full_len = col_i64(st.get(), 7);
            if (full_len > static_cast<int64_t>(kMaxRowText) &&
                r.text.size() > kMaxRowText) {
                r.text.resize(kMaxRowText);
                r.text += "\n[TRUNCATED]";
            }
            out.push_back(std::move(r));
        }
        if (rc != SQLITE_DONE) {
            set_err(err, "NODATA:query-failed:" + sqlite_msg(im.db.get()));
        } else {
            clear_err(err);
        }
    } catch (const std::exception& e) {
        set_err(err, "NODATA:query-failed:" + std::string(e.what()));
    }
    return out;
}

/* ================================================================ projects */

std::vector<std::string> MemoryQuery::projects(std::string* err) const {
    std::vector<std::string> out;
    if (!is_open()) {
        set_err(err, "NODATA:not-open");
        return out;
    }
    const Impl& im = *impl_;
    try {
        if (im.has_projects) {
            StmtHandle st = prepare(im.db.get(), "SELECT " + quote_ident(im.projects_root_col) +
                                                     " FROM projects ORDER BY 1 LIMIT ?");
            bind_i64(st.get(), 1, static_cast<int64_t>(kMaxProjects));
            while (step_row(st.get())) {
                std::string v = col_text(st.get(), 0);
                if (!v.empty()) out.push_back(std::move(v));
            }
        } else if (im.has_records) {
            const int p = find_col(im.record_cols, {"project_root", "project", "root"});
            if (p < 0) {
                set_err(err, "NODATA:project-column-missing");
                return out;
            }
            /* Documented fallback: derive the project list from records. */
            StmtHandle st =
                prepare(im.db.get(), "SELECT DISTINCT " + quote_ident(im.record_cols[static_cast<size_t>(p)]) +
                                         " FROM records WHERE " + quote_ident(im.record_cols[static_cast<size_t>(p)]) +
                                         " <> '' ORDER BY 1 LIMIT ?");
            bind_i64(st.get(), 1, static_cast<int64_t>(kMaxProjects));
            while (step_row(st.get())) out.push_back(col_text(st.get(), 0));
        } else {
            set_err(err, "NODATA:projects-table-missing");
            return out;
        }
    } catch (const std::exception& e) {
        set_err(err, "NODATA:projects-failed:" + std::string(e.what()));
        return out;
    }
    clear_err(err);
    return out;
}

/* =============================================================== per_source */

std::map<std::string, size_t> MemoryQuery::per_source(std::string* err) const {
    std::map<std::string, size_t> out;
    if (!is_open()) {
        set_err(err, "NODATA:not-open");
        return out;
    }
    const Impl& im = *impl_;
    if (!im.has_records) {
        set_err(err, "NODATA:records-table-missing");
        return out;
    }
    const int s = find_col(im.record_cols, {"source"});
    if (s < 0) {
        set_err(err, "NODATA:source-column-missing");
        return out;
    }
    try {
        StmtHandle st = prepare(im.db.get(), "SELECT " + quote_ident(im.record_cols[static_cast<size_t>(s)]) +
                                                 ", COUNT(*) FROM records GROUP BY 1 ORDER BY 1 LIMIT ?");
        bind_i64(st.get(), 1, static_cast<int64_t>(kMaxGroupRows));
        while (step_row(st.get())) {
            out[col_text(st.get(), 0)] = static_cast<size_t>(col_i64(st.get(), 1));
        }
    } catch (const std::exception& e) {
        set_err(err, "NODATA:per-source-failed:" + std::string(e.what()));
        return out;
    }
    clear_err(err);
    return out;
}

/* ============================================================== fts_search */

std::string MemoryQuery::fts_search(const std::string& query, size_t limit,
                                    std::string* err) const {
    /* A query with no alphanumeric token (empty, whitespace, punctuation only)
     * can never be a full-text query: it is a typed absence, never an
     * accidental match-everything or a full-table LIKE scan. */
    const std::string match = fts_match_expr(query);
    if (match.empty()) {
        set_err(err, "NODATA:empty-query");
        return {};
    }
    if (!is_open()) {
        set_err(err, "NODATA:not-open");
        return {};
    }
    const Impl& im   = *impl_;
    const size_t lim = limit == 0 ? 100 : std::min(limit, kMaxLimit);
    if (im.fts_table.empty()) {
        /* No FTS5 index: typed absence, never a silent LIKE rescan that would
         * look like "no matches" or return differently-ranked rows. */
        set_err(err, "NODATA:fts-unavailable");
        return {};
    }

    try {
        /* Preferred path: the store already has an FTS5 index.  A MATCH query
         * returns only indexed hits (no full-table LIKE scan) and bm25()
         * orders them by relevance.  When records_fts is present we join back
         * to records so the line carries the same metadata as the LIKE path. */
        if (!im.fts_table.empty()) {
            if (!match.empty()) {
                try {
                    const bool joined = im.fts_joined;
                    std::string sql;
                    if (joined) {
                        const int text_idx =
                            find_col(im.record_cols, {"text", "content", "body"});
                        const int project_idx =
                            find_col(im.record_cols, {"project_root", "project", "root"});
                        const int source_idx = find_col(im.record_cols, {"source"});
                        const int role_idx   = find_col(im.record_cols, {"role"});
                        const int ts_idx =
                            find_col(im.record_cols, {"ts_ms", "timestamp", "ts"});
                        auto col = [&](int idx, const char* dflt) -> std::string {
                            return idx >= 0
                                       ? quote_ident(im.record_cols[static_cast<size_t>(idx)])
                                       : std::string(dflt);
                        };
                        sql = "SELECT " + col(ts_idx, "r.rowid") + "," + col(project_idx, "''") +
                              "," + col(source_idx, "''") + "," + col(role_idx, "''") +
                              ",substr(" + col(text_idx, "''") + ",1," +
                              std::to_string(kMaxResultText + 1) +
                              ") FROM (SELECT rowid, bm25(records_fts) AS score FROM records_fts "
                              "WHERE records_fts MATCH ?1 "
                              "ORDER BY bm25(records_fts), rowid DESC LIMIT ?2) f "
                              "JOIN records r ON r.rowid = f.rowid "
                              "ORDER BY f.score, f.rowid DESC";
                    } else {
                        sql = "SELECT 0,'','','',substr(" + quote_ident(im.fts_text_col) + ",1," +
                              std::to_string(kMaxResultText + 1) + ") FROM " +
                              quote_ident(im.fts_table) + " WHERE " + quote_ident(im.fts_table) +
                              " MATCH ?1 ORDER BY rank, rowid DESC LIMIT ?2";
                    }
                    StmtHandle st = prepare(im.db.get(), sql);
                    bind_text(st.get(), 1, match);
                    bind_i64(st.get(), 2, static_cast<int64_t>(lim));
                    std::string out;
                    while (step_row(st.get())) {
                        if (joined) {
                            out += std::to_string(col_i64(st.get(), 0)) + "\t" +
                                   col_text(st.get(), 1) + "\t" + col_text(st.get(), 2) + "\t" +
                                   col_text(st.get(), 3) + "\t" + snippet(col_text(st.get(), 4)) +
                                   "\n";
                        } else {
                            out += snippet(col_text(st.get(), 4)) + "\n";
                        }
                    }
                    /* MATCH is authoritative when an FTS index exists: an empty
                     * hit set is a real answer, never a reason to rescan with
                     * LIKE (which would return rows the index did not match). */
                    clear_err(err);
                    return out;
                } catch (const std::exception&) {
                    /* Escaped MATCH text should never be a syntax error; a
                     * failure here is structural (corrupt/unavailable index).
                     * Typed NODATA beats a silent, differently-ranked LIKE. */
                    set_err(err, "NODATA:fts-query-failed");
                    return {};
                }
            }
        }
    } catch (const std::exception& e) {
        set_err(err, "NODATA:fts-search-failed:" + std::string(e.what()));
        return {};
    }
    return {};
}

/* ========================================================== project_summary */

bool MemoryQuery::project_summary(const std::string& project, std::string* out,
                                  std::string* err) const {
    if (out == nullptr) {
        set_err(err, "NODATA:null-output");
        return false;
    }
    out->clear();
    if (!is_open()) {
        set_err(err, "NODATA:not-open");
        return false;
    }
    if (project.empty()) {
        set_err(err, "NODATA:empty-project");
        return false;
    }
    const Impl& im = *impl_;
    if (!im.has_records) {
        set_err(err, "NODATA:records-table-missing");
        return false;
    }
    const int project_idx = find_col(im.record_cols, {"project_root", "project", "root"});
    if (project_idx < 0) {
        set_err(err, "NODATA:project-column-missing");
        return false;
    }
    const int source_idx = find_col(im.record_cols, {"source"});
    const int role_idx   = find_col(im.record_cols, {"role"});
    const int kind_idx   = find_col(im.record_cols, {"kind"});
    const int ts_idx     = find_col(im.record_cols, {"ts_ms", "timestamp", "ts"});

    const std::string pcol = quote_ident(im.record_cols[static_cast<size_t>(project_idx)]);
    const std::string ts_expr = ts_idx >= 0
                                   ? quote_ident(im.record_cols[static_cast<size_t>(ts_idx)])
                                   : std::string("0");

    try {
        int64_t count = 0;
        int64_t first = 0;
        int64_t last  = 0;
        {
            StmtHandle st = prepare(im.db.get(), "SELECT COUNT(*), COALESCE(MIN(" + ts_expr +
                                                     "),0), COALESCE(MAX(" + ts_expr +
                                                     "),0) FROM records WHERE " + pcol + " = ?");
            bind_text(st.get(), 1, project);
            if (step_row(st.get())) {
                count = col_i64(st.get(), 0);
                first = col_i64(st.get(), 1);
                last  = col_i64(st.get(), 2);
            }
        }
        if (count == 0) {
            set_err(err, "NODATA:no-records:" + project);
            return false;
        }

        std::ostringstream ss;
        ss << "project: " << project << "\n";
        ss << "records: " << count << "\n";
        ss << "first_ts_ms: " << first << "\n";
        ss << "last_ts_ms: " << last << "\n";

        auto append_groups = [&](const char* label, const std::string& expr,
                                bool column_present, const char* fallback) {
            if (!column_present) {
                ss << label << ": " << fallback << "\n";
                return;
            }
            StmtHandle st = prepare(im.db.get(), "SELECT " + expr +
                                                     ", COUNT(*) FROM records WHERE " + pcol +
                                                     " = ? GROUP BY 1 ORDER BY 1 LIMIT ?");
            bind_text(st.get(), 1, project);
            bind_i64(st.get(), 2, static_cast<int64_t>(kMaxGroupRows));
            while (step_row(st.get())) {
                ss << label << ": " << col_text(st.get(), 0) << "=" << col_i64(st.get(), 1)
                   << "\n";
            }
        };

        append_groups("source",
                      source_idx >= 0
                          ? quote_ident(im.record_cols[static_cast<size_t>(source_idx)])
                          : std::string("''"),
                      source_idx >= 0, "NODATA:column-missing");
        append_groups("role",
                      role_idx >= 0
                          ? quote_ident(im.record_cols[static_cast<size_t>(role_idx)])
                          : std::string("''"),
                      role_idx >= 0, "NODATA:column-missing");
        append_groups("kind",
                      kind_idx >= 0
                          ? quote_ident(im.record_cols[static_cast<size_t>(kind_idx)])
                          : std::string("'message'"),
                      true, "");
        if (kind_idx < 0) {
            ss << "note: kind column absent; legacy rows are all message\n";
        }

        /* Quarantined rows are counted, never read. */
        if (im.has_quarantine && !im.quarantine_project_col.empty()) {
            StmtHandle st = prepare(im.db.get(), "SELECT COUNT(*) FROM quarantine_records WHERE " +
                                                     quote_ident(im.quarantine_project_col) + " = ?");
            bind_text(st.get(), 1, project);
            const int64_t q = step_row(st.get()) ? col_i64(st.get(), 0) : 0;
            ss << "quarantine: " << q << "\n";
        }

        *out = ss.str();
    } catch (const std::exception& e) {
        set_err(err, "NODATA:summary-failed:" + std::string(e.what()));
        return false;
    }
    clear_err(err);
    return true;
}

} // namespace cyber::memory
