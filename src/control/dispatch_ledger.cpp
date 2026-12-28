#include "cyber/dispatch_ledger.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * SQLite helpers (same shape as the other control-plane stores)
 * ------------------------------------------------------------------------- */

struct Stmt final {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() { if (s) Api::get().finalize(s); }

    Stmt(const Stmt&)            = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) Api::get().finalize(s);
            s       = other.s;
            other.s = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const noexcept { return s; }
};

bool exec_sql(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = Api::get();
    char*       msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        err = msg ? std::string(msg)
                  : (db ? std::string(api.errmsg(db)) : std::string("sqlite exec failed"));
        if (msg) api.free(msg);
        return false;
    }
    if (msg) api.free(msg);
    return true;
}

bool prepare(sqlite3* db, const char* sql, Stmt& out, std::string& err) {
    const auto&   api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        err = db ? std::string(api.errmsg(db)) : std::string("sqlite prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    out = Stmt(raw);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    Api::get().bind_text(stmt, index, value.data(), static_cast<int>(value.size()),
                         CYBER_SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto&          api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

void rollback_quiet(sqlite3* db) {
    const auto& api = Api::get();
    char*       msg = nullptr;
    api.exec(db, "ROLLBACK;", nullptr, nullptr, &msg);
    if (msg) api.free(msg);
}

/* ---------------------------------------------------------------------------
 * Schema and row codec
 * ------------------------------------------------------------------------- */

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS dispatch_ledger("
    " id TEXT PRIMARY KEY,"
    " provider TEXT NOT NULL,"
    " model TEXT NOT NULL,"
    " task_class TEXT NOT NULL,"
    " goal_id TEXT NOT NULL,"
    " prompt_tokens INTEGER NOT NULL,"
    " cached_tokens INTEGER NOT NULL DEFAULT 0,"
    " completion_tokens INTEGER NOT NULL,"
    " reasoning_tokens INTEGER NOT NULL,"
    " cost_estimate REAL NOT NULL,"
    " elapsed_ms INTEGER NOT NULL,"
    " exit_code INTEGER NOT NULL,"
    " sha256 TEXT NOT NULL,"
    " seq INTEGER NOT NULL,"
    " created_ns INTEGER NOT NULL);"
    "CREATE UNIQUE INDEX IF NOT EXISTS dispatch_ledger_sha ON dispatch_ledger(sha256);"
    "CREATE INDEX IF NOT EXISTS dispatch_ledger_provider ON dispatch_ledger(provider);"
    "CREATE INDEX IF NOT EXISTS dispatch_ledger_task ON dispatch_ledger(task_class);";

constexpr const char* kPublicColumns =
    "id,provider,model,task_class,goal_id,prompt_tokens,cached_tokens,"
    "completion_tokens,reasoning_tokens,cost_estimate,elapsed_ms,exit_code,sha256";

constexpr const char* kInsertSql =
    "INSERT INTO dispatch_ledger("
    "id,provider,model,task_class,goal_id,prompt_tokens,cached_tokens,"
    "completion_tokens,reasoning_tokens,cost_estimate,elapsed_ms,exit_code,sha256,seq,created_ns)"
    " VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15);";

/* Aggregate columns shared by totals() and totals_per_provider(). */
constexpr const char* kTotalsColumns =
    "COUNT(*),"
    "COALESCE(SUM(CASE WHEN exit_code=0 THEN 1 ELSE 0 END),0),"
    "COALESCE(SUM(CASE WHEN exit_code<>0 THEN 1 ELSE 0 END),0),"
    "COALESCE(SUM(prompt_tokens),0),"
    "COALESCE(SUM(cached_tokens),0),"
    "COALESCE(SUM(completion_tokens),0),"
    "COALESCE(SUM(reasoning_tokens),0),"
    "COALESCE(SUM(cost_estimate),0)";

struct Row {
    DispatchRecord rec;
    int64_t        seq        = 0;
    int64_t        created_ns = 0;
};

DispatchRecord read_public_row(sqlite3_stmt* st) {
    DispatchRecord r;
    r.id                = column_text(st, 0);
    r.provider          = column_text(st, 1);
    r.model             = column_text(st, 2);
    r.task_class        = column_text(st, 3);
    r.goal_id           = column_text(st, 4);
    r.prompt_tokens     = static_cast<uint64_t>(Api::get().column_int64(st, 5));
    r.cached_tokens     = static_cast<uint64_t>(Api::get().column_int64(st, 6));
    r.completion_tokens = static_cast<uint64_t>(Api::get().column_int64(st, 7));
    r.reasoning_tokens  = static_cast<uint64_t>(Api::get().column_int64(st, 8));
    r.cost_estimate     = Api::get().column_double(st, 9);
    r.elapsed_ms        = static_cast<uint64_t>(Api::get().column_int64(st, 10));
    r.exit_code         = Api::get().column_int(st, 11);
    r.sha256            = column_text(st, 12);
    return r;
}

DispatchTotals read_totals(sqlite3_stmt* st, int base) {
    const auto&    api = Api::get();
    DispatchTotals t;
    t.calls             = static_cast<uint64_t>(api.column_int64(st, base + 0));
    t.succeeded         = static_cast<uint64_t>(api.column_int64(st, base + 1));
    t.failed            = static_cast<uint64_t>(api.column_int64(st, base + 2));
    t.prompt_tokens     = static_cast<uint64_t>(api.column_int64(st, base + 3));
    t.cached_tokens     = static_cast<uint64_t>(api.column_int64(st, base + 4));
    t.completion_tokens = static_cast<uint64_t>(api.column_int64(st, base + 5));
    t.reasoning_tokens  = static_cast<uint64_t>(api.column_int64(st, base + 6));
    t.cost              = api.column_double(st, base + 7);
    return t;
}

void bind_row(sqlite3_stmt* st, const Row& row) {
    const auto& api = Api::get();
    const DispatchRecord& r = row.rec;
    bind_text(st, 1, r.id);
    bind_text(st, 2, r.provider);
    bind_text(st, 3, r.model);
    bind_text(st, 4, r.task_class);
    bind_text(st, 5, r.goal_id);
    api.bind_int64(st, 6, static_cast<int64_t>(r.prompt_tokens));
    api.bind_int64(st, 7, static_cast<int64_t>(r.cached_tokens));
    api.bind_int64(st, 8, static_cast<int64_t>(r.completion_tokens));
    api.bind_int64(st, 9, static_cast<int64_t>(r.reasoning_tokens));
    api.bind_double(st, 10, r.cost_estimate);
    api.bind_int64(st, 11, static_cast<int64_t>(r.elapsed_ms));
    api.bind_int(st, 12, r.exit_code);
    bind_text(st, 13, r.sha256);
    api.bind_int64(st, 14, row.seq);
    api.bind_int64(st, 15, row.created_ns);
}

/* Canonical preimage for content addressing when the caller leaves sha empty.
 * `id` is deliberately excluded so identical dispatches dedupe. */
std::string dispatch_sha256(const DispatchRecord& r) {
    std::string s;
    auto field = [&s](std::string_view key, std::string_view value) {
        s += key;
        s += '=';
        s += std::to_string(value.size());
        s += ':';
        s.append(value.data(), value.size());
        s += '\n';
    };
    char cost[64];
    std::snprintf(cost, sizeof(cost), "%.17g", r.cost_estimate);
    field("provider", r.provider);
    field("model", r.model);
    field("task_class", r.task_class);
    field("goal_id", r.goal_id);
    field("prompt_tokens", std::to_string(r.prompt_tokens));
    field("cached_tokens", std::to_string(r.cached_tokens));
    field("completion_tokens", std::to_string(r.completion_tokens));
    field("reasoning_tokens", std::to_string(r.reasoning_tokens));
    field("cost_estimate", cost);
    field("elapsed_ms", std::to_string(r.elapsed_ms));
    field("exit_code", std::to_string(r.exit_code));
    return cyber::core::sha256_hex(s);
}

bool open_db(const std::string& path, int flags, sqlite3*& out, std::string& err) {
    const auto& api = Api::get();
    sqlite3*    db  = nullptr;
    const int   rc  = api.open_v2(path.c_str(), &db, flags, nullptr);
    if (rc != SQLITE_OK) {
        err = "open-failed:" + path + ":" +
              (db ? std::string(api.errmsg(db)) : std::string("sqlite"));
        if (db) api.close_v2(db);
        return false;
    }
    out = db;
    return true;
}

bool has_table(sqlite3* db, std::string& err) {
    Stmt st;
    if (!prepare(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dispatch_ledger' LIMIT 1;",
                 st, err)) {
        return false;
    }
    return Api::get().step(st.get()) == SQLITE_ROW;
}

/* True when `table` already has `column`. Used to migrate a ledger written
 * before cached_tokens existed instead of failing every insert on it. */
bool has_column(sqlite3* db, const char* table, const char* column, std::string& err) {
    const std::string sql = "PRAGMA table_info(" + std::string(table) + ");";
    Stmt              st;
    if (!prepare(db, sql.c_str(), st, err)) return false;
    const auto& api = Api::get();
    int         rc  = api.step(st.get());
    while (rc == SQLITE_ROW) {
        if (column_text(st.get(), 1) == column) return true;
        rc = api.step(st.get());
    }
    if (rc != SQLITE_DONE) {
        err = "table-info-failed";
        return false;
    }
    return false;
}

/* Creates the schema and adds columns that older ledgers lack. */
bool ensure_schema(sqlite3* db, std::string& err) {
    if (!exec_sql(db, kSchema, err)) return false;
    err.clear();
    if (!has_column(db, "dispatch_ledger", "cached_tokens", err)) {
        if (!err.empty()) return false;
        if (!exec_sql(db,
                      "ALTER TABLE dispatch_ledger ADD COLUMN cached_tokens INTEGER NOT NULL"
                      " DEFAULT 0;",
                      err)) {
            return false;
        }
    }
    return true;
}

} // namespace

/* ------------------------------------------------------------------------- */
/* Lifecycle                                                                 */
/* ------------------------------------------------------------------------- */

DispatchLedger::~DispatchLedger() { close(); }

void DispatchLedger::close() noexcept {
    if (db_ != nullptr) {
        Api::get().close_v2(db_);
        db_ = nullptr;
    }
    readonly_ = false;
}

bool DispatchLedger::open(const std::string& path, std::string& err) {
    close();
    sqlite3* db = nullptr;
    if (!open_db(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, db,
                 err)) {
        return false;
    }
    Api::get().busy_timeout(db, 5000);
    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) || !ensure_schema(db, err)) {
        Api::get().close_v2(db);
        return false;
    }
    db_       = db;
    readonly_ = false;
    err.clear();
    return true;
}

bool DispatchLedger::open_readonly(const std::string& path, std::string& err) {
    close();
    sqlite3* db = nullptr;
    if (!open_db(path, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, db, err)) {
        return false;
    }
    if (!has_table(db, err)) {
        if (err.empty()) err = "schema-missing:" + path;
        Api::get().close_v2(db);
        return false;
    }
    err.clear();
    if (!has_column(db, "dispatch_ledger", "cached_tokens", err)) {
        if (err.empty()) err = "schema-outdated:cached_tokens:" + path;
        Api::get().close_v2(db);
        return false;
    }
    db_       = db;
    readonly_ = true;
    err.clear();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Append                                                                    */
/* ------------------------------------------------------------------------- */

std::string DispatchLedger::record(const DispatchRecord& rec, std::string& err) {
    if (db_ == nullptr) {
        err = "ledger-not-open";
        return {};
    }
    if (readonly_) {
        err = "ledger-read-only";
        return {};
    }

    DispatchRecord r = rec;
    if (r.sha256.empty()) r.sha256 = dispatch_sha256(r);
    if (r.id.empty()) {
        r.id = "dsp_" + r.sha256.substr(0, std::min<std::size_t>(16, r.sha256.size()));
    }

    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return {};

    Stmt existing;
    if (!prepare(db_, "SELECT id FROM dispatch_ledger WHERE sha256=?1 LIMIT 1;", existing, err)) {
        rollback_quiet(db_);
        return {};
    }
    bind_text(existing.get(), 1, r.sha256);
    const int rc = Api::get().step(existing.get());
    if (rc == SQLITE_ROW) {
        const std::string id = column_text(existing.get(), 0);
        if (!exec_sql(db_, "COMMIT;", err)) return {};
        err.clear();
        return id;
    }
    if (rc != SQLITE_DONE) {
        err = std::string("dedupe-select-failed:") + Api::get().errmsg(db_);
        rollback_quiet(db_);
        return {};
    }

    Stmt seqq;
    if (!prepare(db_, "SELECT COALESCE(MAX(seq),0)+1 FROM dispatch_ledger;", seqq, err)) {
        rollback_quiet(db_);
        return {};
    }
    if (Api::get().step(seqq.get()) != SQLITE_ROW) {
        err = "seq-select-failed";
        rollback_quiet(db_);
        return {};
    }
    const int64_t seq = Api::get().column_int64(seqq.get(), 0);

    Row row;
    row.rec        = std::move(r);
    row.seq        = seq;
    row.created_ns = static_cast<int64_t>(cyber::core::now_ns());

    Stmt ins;
    if (!prepare(db_, kInsertSql, ins, err)) {
        rollback_quiet(db_);
        return {};
    }
    bind_row(ins.get(), row);
    if (Api::get().step(ins.get()) != SQLITE_DONE) {
        err = std::string("insert-failed:") + Api::get().errmsg(db_);
        rollback_quiet(db_);
        return {};
    }
    if (!exec_sql(db_, "COMMIT;", err)) return {};

    err.clear();
    return row.rec.id;
}

/* ------------------------------------------------------------------------- */
/* Aggregation                                                               */
/* ------------------------------------------------------------------------- */

std::map<std::string, double> DispatchLedger::cost_per_provider() const {
    std::map<std::string, double> out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    if (!prepare(db_,
                 "SELECT provider, COALESCE(SUM(cost_estimate),0) FROM dispatch_ledger"
                 " GROUP BY provider ORDER BY provider;",
                 st, err)) {
        return out;
    }
    const auto& api = Api::get();
    while (api.step(st.get()) == SQLITE_ROW) {
        out[column_text(st.get(), 0)] = api.column_double(st.get(), 1);
    }
    return out;
}

std::map<std::string, uint64_t> DispatchLedger::tokens_per_task_class() const {
    std::map<std::string, uint64_t> out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    if (!prepare(db_,
                 "SELECT task_class, COALESCE(SUM(prompt_tokens+completion_tokens+"
                 "reasoning_tokens),0) FROM dispatch_ledger GROUP BY task_class"
                 " ORDER BY task_class;",
                 st, err)) {
        return out;
    }
    const auto& api = Api::get();
    while (api.step(st.get()) == SQLITE_ROW) {
        out[column_text(st.get(), 0)] =
            static_cast<uint64_t>(api.column_int64(st.get(), 1));
    }
    return out;
}

DispatchTotals DispatchLedger::totals() const {
    DispatchTotals out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    const std::string sql = std::string("SELECT ") + kTotalsColumns + " FROM dispatch_ledger;";
    if (!prepare(db_, sql.c_str(), st, err)) return out;
    if (Api::get().step(st.get()) != SQLITE_ROW) return out;
    return read_totals(st.get(), 0);
}

std::map<std::string, DispatchTotals> DispatchLedger::totals_per_provider() const {
    std::map<std::string, DispatchTotals> out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    const std::string sql = std::string("SELECT provider,") + kTotalsColumns +
                            " FROM dispatch_ledger GROUP BY provider ORDER BY provider;";
    if (!prepare(db_, sql.c_str(), st, err)) return out;
    const auto& api = Api::get();
    while (api.step(st.get()) == SQLITE_ROW) {
        out[column_text(st.get(), 0)] = read_totals(st.get(), 1);
    }
    return out;
}

double estimate_cost(const DispatchRecord& rec, const PriceSheet& prices) noexcept {
    const double cached   = static_cast<double>(std::min(rec.cached_tokens, rec.prompt_tokens));
    const double uncached = static_cast<double>(rec.prompt_tokens) - cached;
    return uncached * prices.prompt_per_token +
           cached * prices.cached_prompt_per_token +
           static_cast<double>(rec.completion_tokens) * prices.completion_per_token +
           static_cast<double>(rec.reasoning_tokens) * prices.reasoning_per_token;
}

std::vector<DispatchRecord> DispatchLedger::recent(std::size_t n) const {
    std::vector<DispatchRecord> out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    const std::string sql = std::string("SELECT ") + kPublicColumns +
                            " FROM dispatch_ledger ORDER BY seq DESC LIMIT ?1;";
    if (!prepare(db_, sql.c_str(), st, err)) return out;
    const auto cap = static_cast<int64_t>(std::min<std::size_t>(
        n, static_cast<std::size_t>(std::numeric_limits<int64_t>::max())));
    Api::get().bind_int64(st.get(), 1, cap);
    while (Api::get().step(st.get()) == SQLITE_ROW) out.push_back(read_public_row(st.get()));
    return out;
}

std::size_t DispatchLedger::size() const {
    if (db_ == nullptr) return 0;
    std::string err;
    Stmt        st;
    if (!prepare(db_, "SELECT COUNT(*) FROM dispatch_ledger;", st, err)) return 0;
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(Api::get().column_int64(st.get(), 0));
}

/* ------------------------------------------------------------------------- */
/* Snapshot / restore                                                        */
/* ------------------------------------------------------------------------- */

bool DispatchLedger::save(const std::string& path) const {
    std::string err;
    return save(path, err);
}

bool DispatchLedger::save(const std::string& path, std::string& err) const {
    if (db_ == nullptr) {
        err = "ledger-not-open";
        return false;
    }
    sqlite3* out = nullptr;
    if (!open_db(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, out,
                 err)) {
        return false;
    }
    if (!ensure_schema(out, err)) {
        Api::get().close_v2(out);
        return false;
    }
    if (!exec_sql(out, "BEGIN IMMEDIATE;", err)) {
        Api::get().close_v2(out);
        return false;
    }

    const std::string select_sql =
        std::string("SELECT ") + kPublicColumns + ",seq,created_ns FROM dispatch_ledger"
        " ORDER BY seq ASC;";
    std::string ignore_sql = kInsertSql;
    ignore_sql.replace(0, 6, "INSERT OR IGNORE");
    Stmt src;
    Stmt dst;
    if (!prepare(db_, select_sql.c_str(), src, err) ||
        !prepare(out, ignore_sql.c_str(), dst, err)) {
        rollback_quiet(out);
        Api::get().close_v2(out);
        return false;
    }

    const auto& api = Api::get();
    int         rc  = api.step(src.get());
    while (rc == SQLITE_ROW) {
        Row row;
        row.rec        = read_public_row(src.get());
        row.seq        = api.column_int64(src.get(), 13);
        row.created_ns = api.column_int64(src.get(), 14);
        bind_row(dst.get(), row);
        if (api.step(dst.get()) != SQLITE_DONE) {
            err = std::string("save-insert-failed:") + api.errmsg(out);
            rollback_quiet(out);
            Api::get().close_v2(out);
            return false;
        }
        api.reset(dst.get());
        api.clear_bindings(dst.get());
        rc = api.step(src.get());
    }
    if (rc != SQLITE_DONE) {
        err = std::string("save-select-failed:") + api.errmsg(db_);
        rollback_quiet(out);
        Api::get().close_v2(out);
        return false;
    }

    if (!exec_sql(out, "COMMIT;", err)) {
        Api::get().close_v2(out);
        return false;
    }
    Api::get().close_v2(out);
    err.clear();
    return true;
}

bool DispatchLedger::load(const std::string& path) {
    std::string err;
    return load(path, err);
}

bool DispatchLedger::load(const std::string& path, std::string& err) {
    if (db_ == nullptr) {
        err = "ledger-not-open";
        return false;
    }
    if (readonly_) {
        err = "ledger-read-only";
        return false;
    }
    sqlite3* src = nullptr;
    if (!open_db(path, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, src, err)) return false;
    if (!has_table(src, err)) {
        if (err.empty()) err = "schema-missing:" + path;
        Api::get().close_v2(src);
        return false;
    }
    err.clear();
    if (!has_column(src, "dispatch_ledger", "cached_tokens", err)) {
        if (err.empty()) err = "schema-outdated:cached_tokens:" + path;
        Api::get().close_v2(src);
        return false;
    }

    const std::string select_sql =
        std::string("SELECT ") + kPublicColumns + " FROM dispatch_ledger ORDER BY seq ASC;";
    Stmt st;
    if (!prepare(src, select_sql.c_str(), st, err)) {
        Api::get().close_v2(src);
        return false;
    }
    const auto& api = Api::get();
    int         rc  = api.step(st.get());
    while (rc == SQLITE_ROW) {
        const DispatchRecord rec = read_public_row(st.get());
        std::string          row_err;
        if (record(rec, row_err).empty()) {
            err = row_err;
            Api::get().close_v2(src);
            return false;
        }
        rc = api.step(st.get());
    }
    if (rc != SQLITE_DONE) {
        err = std::string("load-select-failed:") + api.errmsg(src);
        Api::get().close_v2(src);
        return false;
    }
    Api::get().close_v2(src);
    err.clear();
    return true;
}

} // namespace cyber::control
