#include "cyber/approval.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cstdlib>
#include <functional>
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
    const char* data = value.empty() ? "" : value.data();
    Api::get().bind_text(stmt, index, data, static_cast<int>(value.size()),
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
 * Canonical messages
 * ------------------------------------------------------------------------- */

void append_len(std::string& out, std::string_view value) {
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += '|';
}

bool constant_time_eq(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

std::string receipt_sha(const ApprovalReceipt& r) {
    std::string m = "approval|v1|receipt|";
    append_len(m, r.approval_id);
    append_len(m, r.decision);
    append_len(m, r.signer);
    append_len(m, r.consumed_by);
    m += std::to_string(r.at_ns);
    return cyber::core::sha256_hex(m);
}

/* ---------------------------------------------------------------------------
 * Schema and row codec
 * ------------------------------------------------------------------------- */

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS approvals("
    " id TEXT PRIMARY KEY,"
    " action TEXT NOT NULL,"
    " target TEXT NOT NULL,"
    " requester TEXT NOT NULL,"
    " reason TEXT NOT NULL,"
    " payload_sha TEXT NOT NULL,"
    " risk INTEGER NOT NULL,"
    " created_ns INTEGER NOT NULL,"
    " ttl_ns INTEGER NOT NULL,"
    " state TEXT NOT NULL,"
    " signer TEXT NOT NULL DEFAULT '',"
    " signature TEXT NOT NULL DEFAULT '',"
    " denial_reason TEXT NOT NULL DEFAULT '',"
    " consumed_by TEXT NOT NULL DEFAULT '',"
    " decided_ns INTEGER NOT NULL DEFAULT 0,"
    " consumed_ns INTEGER NOT NULL DEFAULT 0);"
    "CREATE INDEX IF NOT EXISTS approvals_payload ON approvals(payload_sha,state);"
    "CREATE INDEX IF NOT EXISTS approvals_state ON approvals(state);"
    "CREATE TABLE IF NOT EXISTS approval_ledger("
    " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " approval_id TEXT NOT NULL,"
    " from_state TEXT NOT NULL,"
    " to_state TEXT NOT NULL,"
    " actor TEXT NOT NULL,"
    " detail TEXT NOT NULL,"
    " at_ns INTEGER NOT NULL,"
    " sha256 TEXT NOT NULL);"
    "CREATE INDEX IF NOT EXISTS approval_ledger_id ON approval_ledger(approval_id,seq);";

/* Durable exactly-once effect claims (TOL-07) and the steer/queue session
 * inbox (CTL-08). Kept as a separate DDL string so the same schema can be
 * ensured on any SQLite handle - the approval store, or the single WAL writer
 * (cyberd's control ledger) - without duplicating the text. */
constexpr const char* kDurableSchema =
    "CREATE TABLE IF NOT EXISTS exactly_once_claims("
    " session_id TEXT NOT NULL,"
    " tool_use_id TEXT NOT NULL,"
    " effect_slot TEXT NOT NULL,"
    " status TEXT NOT NULL CHECK(status IN ('CLAIMED','COMMITTED','ROLLED_BACK')),"
    " outcome_sha256 TEXT NOT NULL DEFAULT '',"
    " claimed_ts_ns INTEGER NOT NULL,"
    " completed_ts_ns INTEGER NOT NULL DEFAULT 0,"
    " PRIMARY KEY(session_id,tool_use_id,effect_slot));"
    "CREATE INDEX IF NOT EXISTS exactly_once_status ON exactly_once_claims(status);"
    "CREATE TABLE IF NOT EXISTS session_inbox("
    " msg_id TEXT PRIMARY KEY,"
    " session_id TEXT NOT NULL,"
    " delivery_mode TEXT NOT NULL CHECK(delivery_mode IN ('steer','queue')),"
    " content_sha256 TEXT NOT NULL UNIQUE,"
    " payload_json TEXT NOT NULL,"
    " state TEXT NOT NULL DEFAULT 'pending'"
    "   CHECK(state IN ('pending','consumed','expired')),"
    " created_ts_ns INTEGER NOT NULL,"
    " consumed_ts_ns INTEGER NOT NULL DEFAULT 0);"
    "CREATE INDEX IF NOT EXISTS session_inbox_pending"
    " ON session_inbox(session_id,state,created_ts_ns);";

constexpr const char* kRowColumns =
    "id,action,target,requester,reason,payload_sha,risk,created_ns,ttl_ns,"
    "state,signer,consumed_by,decided_ns,consumed_ns,denial_reason";

struct Row {
    ApprovalRequest req;
    std::string     state;
    std::string     signer;
    std::string     consumed_by;
    std::string     denial_reason;
    int64_t         decided_ns  = 0;
    int64_t         consumed_ns = 0;
};

Row read_row(sqlite3_stmt* st) {
    const auto& api = Api::get();
    Row         r;
    r.req.id          = column_text(st, 0);
    r.req.action      = column_text(st, 1);
    r.req.target      = column_text(st, 2);
    r.req.requester   = column_text(st, 3);
    r.req.reason      = column_text(st, 4);
    r.req.payload_sha = column_text(st, 5);
    r.req.risk        = api.column_int(st, 6);
    r.req.created_ns  = static_cast<uint64_t>(api.column_int64(st, 7));
    r.req.ttl_ns      = static_cast<uint64_t>(api.column_int64(st, 8));
    r.state           = column_text(st, 9);
    r.signer          = column_text(st, 10);
    r.consumed_by     = column_text(st, 11);
    r.decided_ns      = api.column_int64(st, 12);
    r.consumed_ns     = api.column_int64(st, 13);
    r.denial_reason   = column_text(st, 14);
    return r;
}

bool fetch_row(sqlite3* db, const std::string& id, Row& out, bool& found,
               std::string& err) {
    found = false;
    Stmt st;
    const std::string sql =
        std::string("SELECT ") + kRowColumns + " FROM approvals WHERE id=?1 LIMIT 1;";
    if (!prepare(db, sql.c_str(), st, err)) return false;
    bind_text(st.get(), 1, id);
    const int rc = Api::get().step(st.get());
    if (rc == SQLITE_ROW) {
        out   = read_row(st.get());
        found = true;
        return true;
    }
    if (rc != SQLITE_DONE) {
        err = std::string("select-failed:") + Api::get().errmsg(db);
        return false;
    }
    return true;
}

bool append_ledger(sqlite3* db, const std::string& id, std::string_view from,
                   std::string_view to, std::string_view actor,
                   std::string_view detail, uint64_t at_ns, std::string& err) {
    std::string preimage = "approval|v1|ledger|";
    append_len(preimage, id);
    append_len(preimage, from);
    append_len(preimage, to);
    append_len(preimage, actor);
    append_len(preimage, detail);
    preimage += std::to_string(at_ns);
    const std::string sha = cyber::core::sha256_hex(preimage);

    Stmt st;
    if (!prepare(db,
                 "INSERT INTO approval_ledger("
                 "approval_id,from_state,to_state,actor,detail,at_ns,sha256)"
                 " VALUES(?1,?2,?3,?4,?5,?6,?7);",
                 st, err)) {
        return false;
    }
    bind_text(st.get(), 1, id);
    bind_text(st.get(), 2, from);
    bind_text(st.get(), 3, to);
    bind_text(st.get(), 4, actor);
    bind_text(st.get(), 5, detail);
    Api::get().bind_int64(st.get(), 6, static_cast<int64_t>(at_ns));
    bind_text(st.get(), 7, sha);
    if (Api::get().step(st.get()) != SQLITE_DONE) {
        err = std::string("ledger-insert-failed:") + Api::get().errmsg(db);
        return false;
    }
    return true;
}

} // namespace

/* ------------------------------------------------------------------------- */
/* State names                                                               */
/* ------------------------------------------------------------------------- */

const char* approval_state_name(ApprovalState state) noexcept {
    switch (state) {
        case ApprovalState::Pending:  return "pending";
        case ApprovalState::Granted:  return "granted";
        case ApprovalState::Denied:   return "denied";
        case ApprovalState::Expired:  return "expired";
        case ApprovalState::Consumed: return "consumed";
        case ApprovalState::Count:    break;
    }
    return "count";
}

bool parse_approval_state(std::string_view name, ApprovalState* out) noexcept {
    if (out == nullptr) return false;
    if (name == "pending")  { *out = ApprovalState::Pending;  return true; }
    if (name == "granted")  { *out = ApprovalState::Granted;  return true; }
    if (name == "denied")   { *out = ApprovalState::Denied;   return true; }
    if (name == "expired")  { *out = ApprovalState::Expired;  return true; }
    if (name == "consumed") { *out = ApprovalState::Consumed; return true; }
    return false;
}

/* ------------------------------------------------------------------------- */
/* Canonical messages                                                        */
/* ------------------------------------------------------------------------- */

std::string approval_payload_sha(const ApprovalRequest& req) {
    std::string m = "approval|v1|payload|";
    append_len(m, req.action);
    append_len(m, req.target);
    append_len(m, req.requester);
    append_len(m, req.reason);
    m += std::to_string(req.risk);
    return cyber::core::sha256_hex(m);
}

std::string approval_grant_message(std::string_view id, std::string_view signer) {
    std::string m = "approval|v1|grant|";
    append_len(m, id);
    append_len(m, signer);
    return m;
}

std::string approval_deny_message(std::string_view id, std::string_view signer,
                                  std::string_view reason) {
    std::string m = "approval|v1|deny|";
    append_len(m, id);
    append_len(m, signer);
    append_len(m, reason);
    return m;
}

std::string make_approval_signature(std::string_view key, std::string_view message) {
    return cyber::core::hmac_sha256_hex(key, message);
}

/* ------------------------------------------------------------------------- */
/* Lifecycle                                                                 */
/* ------------------------------------------------------------------------- */

ApprovalStore::~ApprovalStore() { close(); }

void ApprovalStore::close() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_ != nullptr) {
        Api::get().close_v2(db_);
        db_ = nullptr;
    }
}

bool ApprovalStore::open(const std::string& path, std::string& err) {
    close();
    const auto& api = Api::get();
    sqlite3*    db  = nullptr;
    const int   rc  = api.open_v2(path.c_str(), &db,
                                 SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                                     SQLITE_OPEN_FULLMUTEX,
                                 nullptr);
    if (rc != SQLITE_OK) {
        err = "open-failed:" + path + ":" +
              (db ? std::string(api.errmsg(db)) : std::string("sqlite"));
        if (db) api.close_v2(db);
        return false;
    }
    api.busy_timeout(db, 5000);
    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(db, kSchema, err) || !exec_sql(db, kDurableSchema, err)) {
        api.close_v2(db);
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    db_ = db;
    err.clear();
    return true;
}

void ApprovalStore::set_signing_key(std::string key) {
    std::lock_guard<std::mutex> lock(mu_);
    signing_key_ = std::move(key);
}

std::string ApprovalStore::effective_key() const {
    if (!signing_key_.empty()) return signing_key_;
    const char* k = std::getenv(kSigningKeyEnv);
    return k != nullptr ? std::string(k) : std::string();
}

std::string ApprovalStore::request(const ApprovalRequest& req, std::string& err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_ == nullptr) {
        err = "NODATA:approval-store-not-open";
        return {};
    }
    if (req.action.empty()) {
        err = "RED:approval-action-missing";
        return {};
    }

    ApprovalRequest r = req;
    if (r.payload_sha.empty()) r.payload_sha = approval_payload_sha(r);
    if (r.created_ns == 0) r.created_ns = cyber::core::now_ns();
    if (r.id.empty()) r.id = "apr_" + cyber::core::generate_ulid();

    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return {};

    Stmt dup;
    if (!prepare(db_,
                 "SELECT id FROM approvals WHERE payload_sha=?1 AND state='pending'"
                 " ORDER BY created_ns ASC LIMIT 1;",
                 dup, err)) {
        rollback_quiet(db_);
        return {};
    }
    bind_text(dup.get(), 1, r.payload_sha);
    const int rc = Api::get().step(dup.get());
    if (rc == SQLITE_ROW) {
        const std::string existing = column_text(dup.get(), 0);
        if (!exec_sql(db_, "COMMIT;", err)) return {};
        err.clear();
        return existing;
    }
    if (rc != SQLITE_DONE) {
        err = std::string("dedupe-select-failed:") + Api::get().errmsg(db_);
        rollback_quiet(db_);
        return {};
    }

    Stmt ins;
    if (!prepare(db_,
                 "INSERT INTO approvals("
                 "id,action,target,requester,reason,payload_sha,risk,created_ns,ttl_ns,state)"
                 " VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'pending');",
                 ins, err)) {
        rollback_quiet(db_);
        return {};
    }
    const auto& api = Api::get();
    bind_text(ins.get(), 1, r.id);
    bind_text(ins.get(), 2, r.action);
    bind_text(ins.get(), 3, r.target);
    bind_text(ins.get(), 4, r.requester);
    bind_text(ins.get(), 5, r.reason);
    bind_text(ins.get(), 6, r.payload_sha);
    api.bind_int(ins.get(), 7, r.risk);
    api.bind_int64(ins.get(), 8, static_cast<int64_t>(r.created_ns));
    api.bind_int64(ins.get(), 9, static_cast<int64_t>(r.ttl_ns));
    if (api.step(ins.get()) != SQLITE_DONE) {
        err = std::string("insert-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return {};
    }

    if (!append_ledger(db_, r.id, "", "pending", r.requester, r.action,
                       r.created_ns, err)) {
        rollback_quiet(db_);
        return {};
    }
    if (!exec_sql(db_, "COMMIT;", err)) return {};
    err.clear();
    return r.id;
}

bool ApprovalStore::grant(const std::string& id, const std::string& signer,
                          const std::string& signature, std::string& err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_ == nullptr) {
        err = "NODATA:approval-store-not-open";
        return false;
    }
    if (signer.empty()) {
        err = "RED:approval-signer-missing";
        return false;
    }
    if (signature.empty()) {
        err = "RED:approval-signature-missing";
        return false;
    }
    const std::string key = effective_key();
    if (key.empty()) {
        err = "RED:approval-key-missing";
        return false;
    }
    const std::string expected =
        make_approval_signature(key, approval_grant_message(id, signer));
    if (!constant_time_eq(expected, signature)) {
        err = "RED:approval-bad-signature";
        return false;
    }

    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return false;
    Row  row;
    bool found = false;
    if (!fetch_row(db_, id, row, found, err)) {
        rollback_quiet(db_);
        return false;
    }
    if (!found) {
        rollback_quiet(db_);
        err = "NODATA:not-found:" + id;
        return false;
    }
    if (row.state != "pending") {
        rollback_quiet(db_);
        err = "NODATA:not-pending:" + row.state;
        return false;
    }

    const uint64_t now = cyber::core::now_ns();
    Stmt           upd;
    if (!prepare(db_,
                 "UPDATE approvals SET state='granted', signer=?1, signature=?2,"
                 " decided_ns=?3 WHERE id=?4 AND state='pending';",
                 upd, err)) {
        rollback_quiet(db_);
        return false;
    }
    const auto& api = Api::get();
    bind_text(upd.get(), 1, signer);
    bind_text(upd.get(), 2, signature);
    api.bind_int64(upd.get(), 3, static_cast<int64_t>(now));
    bind_text(upd.get(), 4, id);
    if (api.step(upd.get()) != SQLITE_DONE) {
        err = std::string("grant-update-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return false;
    }
    if (api.changes(db_) != 1) {
        rollback_quiet(db_);
        err = "NODATA:not-pending:granted";
        return false;
    }
    if (!append_ledger(db_, id, "pending", "granted", signer, signature, now, err)) {
        rollback_quiet(db_);
        return false;
    }
    if (!exec_sql(db_, "COMMIT;", err)) return false;
    err.clear();
    return true;
}

bool ApprovalStore::deny(const std::string& id, const std::string& signer,
                         const std::string& signature, const std::string& reason,
                         ApprovalReceipt* out, std::string& err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_ == nullptr) {
        err = "NODATA:approval-store-not-open";
        return false;
    }
    if (signer.empty()) {
        err = "RED:approval-signer-missing";
        return false;
    }
    if (signature.empty()) {
        err = "RED:approval-signature-missing";
        return false;
    }
    const std::string key = effective_key();
    if (key.empty()) {
        err = "RED:approval-key-missing";
        return false;
    }
    const std::string expected =
        make_approval_signature(key, approval_deny_message(id, signer, reason));
    if (!constant_time_eq(expected, signature)) {
        err = "RED:approval-bad-signature";
        return false;
    }

    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return false;
    Row  row;
    bool found = false;
    if (!fetch_row(db_, id, row, found, err)) {
        rollback_quiet(db_);
        return false;
    }
    if (!found) {
        rollback_quiet(db_);
        err = "NODATA:not-found:" + id;
        return false;
    }
    if (row.state != "pending") {
        rollback_quiet(db_);
        err = "NODATA:not-pending:" + row.state;
        return false;
    }

    const uint64_t now = cyber::core::now_ns();
    Stmt           upd;
    if (!prepare(db_,
                 "UPDATE approvals SET state='denied', signer=?1, signature=?2,"
                 " denial_reason=?3, decided_ns=?4 WHERE id=?5 AND state='pending';",
                 upd, err)) {
        rollback_quiet(db_);
        return false;
    }
    const auto& api = Api::get();
    bind_text(upd.get(), 1, signer);
    bind_text(upd.get(), 2, signature);
    bind_text(upd.get(), 3, reason);
    api.bind_int64(upd.get(), 4, static_cast<int64_t>(now));
    bind_text(upd.get(), 5, id);
    if (api.step(upd.get()) != SQLITE_DONE) {
        err = std::string("deny-update-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return false;
    }
    if (api.changes(db_) != 1) {
        rollback_quiet(db_);
        err = "NODATA:not-pending:denied";
        return false;
    }
    if (!append_ledger(db_, id, "pending", "denied", signer, reason, now, err)) {
        rollback_quiet(db_);
        return false;
    }
    if (!exec_sql(db_, "COMMIT;", err)) return false;

    if (out != nullptr) {
        ApprovalReceipt r;
        r.approval_id = id;
        r.decision    = "denied";
        r.signer      = signer;
        r.at_ns       = now;
        r.sha256      = receipt_sha(r);
        *out          = std::move(r);
    }
    err.clear();
    return true;
}

bool ApprovalStore::consume(const std::string& id, const std::string& consumer,
                            ApprovalReceipt* out, std::string& err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_ == nullptr) {
        err = "NODATA:approval-store-not-open";
        return false;
    }
    if (consumer.empty()) {
        err = "RED:approval-consumer-missing";
        return false;
    }

    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return false;
    const uint64_t now = cyber::core::now_ns();

    Stmt upd;
    if (!prepare(db_,
                 "UPDATE approvals SET state='consumed', consumed_by=?1,"
                 " consumed_ns=?2 WHERE id=?3 AND state='granted';",
                 upd, err)) {
        rollback_quiet(db_);
        return false;
    }
    const auto& api = Api::get();
    bind_text(upd.get(), 1, consumer);
    api.bind_int64(upd.get(), 2, static_cast<int64_t>(now));
    bind_text(upd.get(), 3, id);
    if (api.step(upd.get()) != SQLITE_DONE) {
        err = std::string("consume-update-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return false;
    }
    if (api.changes(db_) != 1) {
        Row  row;
        bool found = false;
        if (!fetch_row(db_, id, row, found, err)) {
            rollback_quiet(db_);
            return false;
        }
        rollback_quiet(db_);
        if (!found) {
            err = "NODATA:not-found:" + id;
        } else if (row.state == "consumed") {
            err = "NODATA:already-consumed:" + row.consumed_by;
        } else {
            err = "NODATA:not-granted:" + row.state;
        }
        return false;
    }

    Row  row;
    bool found = false;
    if (!fetch_row(db_, id, row, found, err) || !found) {
        if (err.empty()) err = "NODATA:not-found:" + id;
        rollback_quiet(db_);
        return false;
    }
    if (!append_ledger(db_, id, "granted", "consumed", consumer, "", now, err)) {
        rollback_quiet(db_);
        return false;
    }
    if (!exec_sql(db_, "COMMIT;", err)) return false;

    if (out != nullptr) {
        ApprovalReceipt r;
        r.approval_id = id;
        r.decision    = "consumed";
        r.signer      = row.signer;
        r.consumed_by = consumer;
        r.at_ns       = now;
        r.sha256      = receipt_sha(r);
        *out          = std::move(r);
    }
    err.clear();
    return true;
}

bool ApprovalStore::expire_locked(const std::string& id, uint64_t now_ns,
                                  std::string& err) {
    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return false;

    Stmt upd;
    if (!prepare(db_,
                 "UPDATE approvals SET state='expired', decided_ns=?1"
                 " WHERE id=?2 AND state='pending';",
                 upd, err)) {
        rollback_quiet(db_);
        return false;
    }
    const auto& api = Api::get();
    api.bind_int64(upd.get(), 1, static_cast<int64_t>(now_ns));
    bind_text(upd.get(), 2, id);
    if (api.step(upd.get()) != SQLITE_DONE) {
        err = std::string("expire-update-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return false;
    }
    if (api.changes(db_) != 1) {
        Row  row;
        bool found = false;
        if (!fetch_row(db_, id, row, found, err)) {
            rollback_quiet(db_);
            return false;
        }
        rollback_quiet(db_);
        err = found ? "NODATA:not-pending:" + row.state : "NODATA:not-found:" + id;
        return false;
    }
    if (!append_ledger(db_, id, "pending", "expired", "ttl", "expire_due", now_ns,
                       err)) {
        rollback_quiet(db_);
        return false;
    }
    if (!exec_sql(db_, "COMMIT;", err)) return false;
    err.clear();
    return true;
}

bool ApprovalStore::expire(const std::string& id, std::string& err) {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_ == nullptr) {
        err = "NODATA:approval-store-not-open";
        return false;
    }
    return expire_locked(id, cyber::core::now_ns(), err);
}

std::size_t ApprovalStore::expire_due(uint64_t now_ns) {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_ == nullptr) return 0;

    std::vector<std::string> ids;
    {
        std::string err;
        Stmt        st;
        if (!prepare(db_,
                     "SELECT id FROM approvals WHERE state='pending' AND ttl_ns>0"
                     " AND created_ns + ttl_ns <= ?1 ORDER BY created_ns ASC;",
                     st, err)) {
            return 0;
        }
        Api::get().bind_int64(st.get(), 1, static_cast<int64_t>(now_ns));
        while (Api::get().step(st.get()) == SQLITE_ROW) {
            ids.push_back(column_text(st.get(), 0));
        }
    }

    std::size_t expired = 0;
    for (const auto& id : ids) {
        std::string err;
        if (expire_locked(id, now_ns, err)) ++expired;
    }
    return expired;
}

std::vector<ApprovalRequest> ApprovalStore::pending() const {
    std::lock_guard<std::mutex>  lock(mu_);
    std::vector<ApprovalRequest> out;
    if (db_ == nullptr) return out;

    std::string err;
    Stmt        st;
    const std::string sql = std::string("SELECT ") + kRowColumns +
                            " FROM approvals WHERE state='pending'"
                            " ORDER BY created_ns ASC, id ASC;";
    if (!prepare(db_, sql.c_str(), st, err)) return out;
    while (Api::get().step(st.get()) == SQLITE_ROW) {
        out.push_back(read_row(st.get()).req);
    }
    return out;
}

ApprovalReceipt ApprovalStore::receipt(const std::string& id) const {
    std::lock_guard<std::mutex> lock(mu_);
    ApprovalReceipt            out;
    if (db_ == nullptr) return out;

    std::string err;
    Row         row;
    bool        found = false;
    if (!fetch_row(db_, id, row, found, err) || !found) return out;

    out.approval_id = row.req.id;
    out.signer      = row.signer;
    out.consumed_by = row.consumed_by;
    if (row.state == "consumed") {
        out.decision = "consumed";
        out.at_ns    = static_cast<uint64_t>(row.consumed_ns);
    } else if (row.state == "denied") {
        out.decision = "denied";
        out.at_ns    = static_cast<uint64_t>(row.decided_ns);
    } else if (row.state == "granted") {
        out.decision = "granted";
        out.at_ns    = static_cast<uint64_t>(row.decided_ns);
    } else if (row.state == "expired") {
        out.decision = "expired";
        out.at_ns    = static_cast<uint64_t>(row.decided_ns);
    } else {
        out.decision = "pending";
        out.at_ns    = row.req.created_ns;
    }
    out.sha256 = receipt_sha(out);
    return out;
}

std::size_t ApprovalStore::ledger_entries() const {
    std::lock_guard<std::mutex> lock(mu_);
    if (db_ == nullptr) return 0;

    std::string err;
    Stmt        st;
    if (!prepare(db_, "SELECT COUNT(*) FROM approval_ledger;", st, err)) return 0;
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(Api::get().column_int64(st.get(), 0));
}

std::vector<std::string> ApprovalStore::ledger_for(const std::string& id) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string>    out;
    if (db_ == nullptr) return out;

    std::string err;
    Stmt        st;
    if (!prepare(db_,
                 "SELECT from_state,to_state FROM approval_ledger"
                 " WHERE approval_id=?1 ORDER BY seq ASC;",
                 st, err)) {
        return out;
    }
    bind_text(st.get(), 1, id);
    while (Api::get().step(st.get()) == SQLITE_ROW) {
        out.push_back(column_text(st.get(), 0) + "->" + column_text(st.get(), 1));
    }
    return out;
}

/* ===========================================================================
 * Durable exactly-once effect claims (TOL-07)
 *
 * A retried tool call must execute its side effect exactly once. The claim is
 * keyed by (session_id, tool_use_id, effect_slot) and persisted in SQLite:
 *
 *   (absent)   --claim--> CLAIMED --commit--> COMMITTED
 *                            \--rollback--> ROLLED_BACK --claim--> CLAIMED
 *
 * A second claim on a COMMITTED key reports already_committed and the caller
 * must NOT run the effect again. A claim on a CLAIMED key reports in_progress
 * (another attempt owns it). Every statement is individually atomic, so the
 * functions compose with a caller transaction (the single WAL writer) or run
 * in autocommit.
 * ========================================================================= */

enum class ClaimStatus : std::uint8_t {
    Acquired = 0,
    AlreadyCommitted,
    InProgress,
    RolledBack,
    Error
};

struct ExactlyOnceKey {
    std::string session_id;
    std::string tool_use_id;
    std::string effect_slot;
};

struct ExactlyOnceClaim {
    ClaimStatus status = ClaimStatus::Error;
    bool        acquired = false;
    bool        already_committed = false;
    bool        in_progress = false;
    std::string outcome_sha256;
};

enum class InboxDelivery : std::uint8_t { Steer = 0, Queue = 1 };

struct InboxMessage {
    std::string   msg_id;
    std::string   session_id;
    InboxDelivery delivery = InboxDelivery::Queue;
    std::string   payload_json;
    uint64_t      created_ns = 0;
};

const char* claim_status_name(ClaimStatus status) noexcept {
    switch (status) {
        case ClaimStatus::Acquired:         return "Acquired";
        case ClaimStatus::AlreadyCommitted: return "AlreadyCommitted";
        case ClaimStatus::InProgress:       return "InProgress";
        case ClaimStatus::RolledBack:       return "RolledBack";
        case ClaimStatus::Error:            return "Error";
    }
    return "Error";
}

const char* inbox_delivery_name(InboxDelivery delivery) noexcept {
    switch (delivery) {
        case InboxDelivery::Steer: return "steer";
        case InboxDelivery::Queue: return "queue";
    }
    return "queue";
}

bool durable_store_ensure(sqlite3* db, std::string& err) {
    if (db == nullptr) {
        err = "NODATA:durable-store:null-db";
        return false;
    }
    return exec_sql(db, kDurableSchema, err);
}

namespace {

bool claim_select(sqlite3* db, const ExactlyOnceKey& key, std::string& status,
                  std::string& outcome, bool& found, std::string& err) {
    found = false;
    Stmt st;
    if (!prepare(db,
                 "SELECT status,outcome_sha256 FROM exactly_once_claims"
                 " WHERE session_id=?1 AND tool_use_id=?2 AND effect_slot=?3 LIMIT 1;",
                 st, err)) {
        return false;
    }
    bind_text(st.get(), 1, key.session_id);
    bind_text(st.get(), 2, key.tool_use_id);
    bind_text(st.get(), 3, key.effect_slot);
    const int rc = Api::get().step(st.get());
    if (rc == SQLITE_ROW) {
        status  = column_text(st.get(), 0);
        outcome = column_text(st.get(), 1);
        found   = true;
        return true;
    }
    if (rc != SQLITE_DONE) {
        err = std::string("claim-select-failed:") + Api::get().errmsg(db);
        return false;
    }
    return true;
}

} // namespace

bool exactly_once_claim(sqlite3* db, const ExactlyOnceKey& key,
                        uint64_t now_ns, ExactlyOnceClaim& out, std::string& err) {
    out = ExactlyOnceClaim{};
    if (key.session_id.empty() || key.tool_use_id.empty() || key.effect_slot.empty()) {
        err = "RED:claim-key-incomplete";
        out.status = ClaimStatus::Error;
        return false;
    }
    if (!durable_store_ensure(db, err)) {
        out.status = ClaimStatus::Error;
        return false;
    }

    for (int attempt = 0; attempt < 3; ++attempt) {
        /* First claim of an unseen key. */
        {
            Stmt st;
            if (!prepare(db,
                         "INSERT INTO exactly_once_claims("
                         "session_id,tool_use_id,effect_slot,status,outcome_sha256,"
                         "claimed_ts_ns,completed_ts_ns)"
                         " VALUES(?1,?2,?3,'CLAIMED','',?4,0)"
                         " ON CONFLICT(session_id,tool_use_id,effect_slot) DO NOTHING;",
                         st, err)) {
                out.status = ClaimStatus::Error;
                return false;
            }
            bind_text(st.get(), 1, key.session_id);
            bind_text(st.get(), 2, key.tool_use_id);
            bind_text(st.get(), 3, key.effect_slot);
            Api::get().bind_int64(st.get(), 4, static_cast<int64_t>(now_ns));
            if (Api::get().step(st.get()) != SQLITE_DONE) {
                err = std::string("claim-insert-failed:") + Api::get().errmsg(db);
                out.status = ClaimStatus::Error;
                return false;
            }
            if (Api::get().changes(db) == 1) {
                out.acquired = true;
                out.status   = ClaimStatus::Acquired;
                err.clear();
                return true;
            }
        }
        /* Re-claim a key whose previous attempt rolled back. */
        {
            Stmt st;
            if (!prepare(db,
                         "UPDATE exactly_once_claims SET status='CLAIMED',"
                         " outcome_sha256='', claimed_ts_ns=?4, completed_ts_ns=0"
                         " WHERE session_id=?1 AND tool_use_id=?2 AND effect_slot=?3"
                         " AND status='ROLLED_BACK';",
                         st, err)) {
                out.status = ClaimStatus::Error;
                return false;
            }
            bind_text(st.get(), 1, key.session_id);
            bind_text(st.get(), 2, key.tool_use_id);
            bind_text(st.get(), 3, key.effect_slot);
            Api::get().bind_int64(st.get(), 4, static_cast<int64_t>(now_ns));
            if (Api::get().step(st.get()) != SQLITE_DONE) {
                err = std::string("claim-reclaim-failed:") + Api::get().errmsg(db);
                out.status = ClaimStatus::Error;
                return false;
            }
            if (Api::get().changes(db) == 1) {
                out.acquired = true;
                out.status   = ClaimStatus::Acquired;
                err.clear();
                return true;
            }
        }

        std::string status;
        std::string outcome;
        bool        found = false;
        if (!claim_select(db, key, status, outcome, found, err)) {
            out.status = ClaimStatus::Error;
            return false;
        }
        if (!found) continue; /* raced with a delete; try again */
        out.outcome_sha256 = outcome;
        if (status == "COMMITTED") {
            out.already_committed = true;
            out.status            = ClaimStatus::AlreadyCommitted;
            err.clear();
            return true;
        }
        if (status == "CLAIMED") {
            out.in_progress = true;
            out.status      = ClaimStatus::InProgress;
            err.clear();
            return true;
        }
        /* ROLLED_BACK: loop once more to re-claim it. */
    }
    err        = "NODATA:claim-unstable";
    out.status = ClaimStatus::Error;
    return false;
}

bool exactly_once_commit(sqlite3* db, const ExactlyOnceKey& key,
                         const std::string& outcome_sha256, uint64_t now_ns,
                         std::string& err) {
    if (outcome_sha256.empty()) {
        err = "RED:claim-outcome-sha-missing";
        return false;
    }
    if (!durable_store_ensure(db, err)) return false;

    {
        Stmt st;
        if (!prepare(db,
                     "UPDATE exactly_once_claims SET status='COMMITTED',"
                     " outcome_sha256=?4, completed_ts_ns=?5"
                     " WHERE session_id=?1 AND tool_use_id=?2 AND effect_slot=?3"
                     " AND status='CLAIMED';",
                     st, err)) {
            return false;
        }
        bind_text(st.get(), 1, key.session_id);
        bind_text(st.get(), 2, key.tool_use_id);
        bind_text(st.get(), 3, key.effect_slot);
        bind_text(st.get(), 4, outcome_sha256);
        Api::get().bind_int64(st.get(), 5, static_cast<int64_t>(now_ns));
        if (Api::get().step(st.get()) != SQLITE_DONE) {
            err = std::string("claim-commit-failed:") + Api::get().errmsg(db);
            return false;
        }
        if (Api::get().changes(db) == 1) {
            err.clear();
            return true;
        }
    }

    std::string status;
    std::string outcome;
    bool        found = false;
    if (!claim_select(db, key, status, outcome, found, err)) return false;
    if (!found) {
        err = "NODATA:claim-not-found:" + key.tool_use_id + ":" + key.effect_slot;
        return false;
    }
    if (status == "COMMITTED") {
        if (outcome != outcome_sha256) {
            err = "RED:claim-outcome-mismatch:" + outcome + "!=" + outcome_sha256;
            return false;
        }
        err.clear(); /* idempotent re-commit of the same effect */
        return true;
    }
    err = "NODATA:claim-not-held:" + status;
    return false;
}

bool exactly_once_rollback(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                           std::string& err) {
    if (!durable_store_ensure(db, err)) return false;
    {
        Stmt st;
        if (!prepare(db,
                     "UPDATE exactly_once_claims SET status='ROLLED_BACK',"
                     " completed_ts_ns=?4"
                     " WHERE session_id=?1 AND tool_use_id=?2 AND effect_slot=?3"
                     " AND status='CLAIMED';",
                     st, err)) {
            return false;
        }
        bind_text(st.get(), 1, key.session_id);
        bind_text(st.get(), 2, key.tool_use_id);
        bind_text(st.get(), 3, key.effect_slot);
        Api::get().bind_int64(st.get(), 4, static_cast<int64_t>(now_ns));
        if (Api::get().step(st.get()) != SQLITE_DONE) {
            err = std::string("claim-rollback-failed:") + Api::get().errmsg(db);
            return false;
        }
        if (Api::get().changes(db) == 1) {
            err.clear();
            return true;
        }
    }
    std::string status;
    std::string outcome;
    bool        found = false;
    if (!claim_select(db, key, status, outcome, found, err)) return false;
    if (found && status == "ROLLED_BACK") {
        err.clear(); /* idempotent */
        return true;
    }
    err = found ? "NODATA:claim-not-held:" + status : "NODATA:claim-not-found";
    return false;
}

/* Startup recovery for a claim left CLAIMED by a crash. A claim whose lease
 * deadline has passed belongs to an attempt that is no longer alive, so it is
 * rolled back and the retry may claim it again. The transition is one atomic
 * UPDATE with a status CAS, so a concurrent recovery (or a still-live commit)
 * cannot both win.
 *
 * Safety boundary: this recovers the CLAIMED -> ROLLED_BACK window only. An
 * effect that ran but whose COMMIT was lost is indistinguishable from one that
 * never ran, so effects must either be recorded in the same durable store as
 * the claim (then the crash rolls both back) or be idempotent by key. Recovery
 * never re-runs an effect itself; it only releases the claim for the caller. */
bool exactly_once_recover_stale(sqlite3* db, uint64_t stale_before_ns,
                                uint64_t now_ns, std::size_t& recovered,
                                std::string& err) {
    recovered = 0;
    if (!durable_store_ensure(db, err)) return false;

    Stmt st;
    if (!prepare(db,
                 "UPDATE exactly_once_claims SET status='ROLLED_BACK',"
                 " completed_ts_ns=?2"
                 " WHERE status='CLAIMED' AND claimed_ts_ns <= ?1;",
                 st, err)) {
        return false;
    }
    Api::get().bind_int64(st.get(), 1, static_cast<int64_t>(stale_before_ns));
    Api::get().bind_int64(st.get(), 2, static_cast<int64_t>(now_ns));
    if (Api::get().step(st.get()) != SQLITE_DONE) {
        err = std::string("claim-recover-failed:") + Api::get().errmsg(db);
        return false;
    }
    recovered = static_cast<std::size_t>(Api::get().changes(db));
    err.clear();
    return true;
}

std::string exactly_once_outcome(sqlite3* db, const ExactlyOnceKey& key) {
    std::string err;
    std::string status;
    std::string outcome;
    bool        found = false;
    if (!claim_select(db, key, status, outcome, found, err) || !found) return {};
    return outcome;
}

/* Drives one tool effect through the durable claim lifecycle:
 *
 *   Acquired         -> run effect -> COMMITTED   (or ROLLED_BACK on failure)
 *   AlreadyCommitted -> skip: the effect already ran, outcome is returned
 *   InProgress       -> skip: another attempt owns the effect right now
 *
 * `effect` returns the outcome SHA-256 of the completed side effect. It is
 * invoked at most once per key for the lifetime of the durable store. If the
 * effect itself fails (no side effect happened) the claim is rolled back so a
 * retry may run it; if the commit fails the claim is deliberately left
 * CLAIMED - the effect already ran, and a retry must observe InProgress
 * rather than re-run it.
 *
 * `db` must be a direct connection. Do NOT call this inside an
 * AsyncWalWriter::run_sync() WriteFn: the writer re-executes a failed op in
 * its per-op fallback, which would run the effect twice. Through the WAL,
 * do exactly_once_claim -> run the effect -> exactly_once_commit (each step is
 * individually idempotent) so only the durable transitions travel the writer. */
bool exactly_once_run(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                      const std::function<bool(std::string& outcome_sha256,
                                               std::string& err)>& effect,
                      ExactlyOnceClaim& out, std::string& err) {
    out = ExactlyOnceClaim{};
    if (!exactly_once_claim(db, key, now_ns, out, err)) return false;
    if (out.status == ClaimStatus::AlreadyCommitted ||
        out.status == ClaimStatus::InProgress) {
        err.clear(); /* the side effect must not run again */
        return true;
    }
    if (out.status != ClaimStatus::Acquired) return false;

    std::string outcome;
    std::string effect_err;
    if (!effect(outcome, effect_err)) {
        std::string rollback_err;
        exactly_once_rollback(db, key, now_ns, rollback_err);
        err = effect_err.empty() ? std::string("RED:effect-failed") : effect_err;
        return false;
    }
    if (!exactly_once_commit(db, key, outcome, now_ns, err)) {
        /* Leave CLAIMED: the effect ran, so a retry must see InProgress and
         * never execute it a second time. */
        return false;
    }
    out.outcome_sha256 = outcome;
    err.clear();
    return true;
}

/* ===========================================================================
 * Durable session inbox (CTL-08)
 *
 * Delivery semantics:
 *   steer - boundary-promoted: delivered at the next safe boundary even while
 *           the session is busy (it interrupts between steps, never mid-step);
 *   queue - idle-only: delivered only when the session is idle.
 *
 * Dedupe is by content SHA over (session_id, payload_json), so re-sending the
 * same steer twice stores one row. The column keeps the plan's global UNIQUE
 * constraint while hashing the session id into the digest, so two sessions can
 * legitimately carry identical text.
 * ========================================================================= */

bool session_inbox_enqueue(sqlite3* db, const std::string& session_id,
                           InboxDelivery delivery, const std::string& payload_json,
                           uint64_t now_ns, InboxMessage& out, bool& deduped,
                           std::string& err) {
    out     = InboxMessage{};
    deduped = false;
    if (session_id.empty() || payload_json.empty()) {
        err = "RED:inbox-message-empty";
        return false;
    }
    if (!durable_store_ensure(db, err)) return false;

    const std::string content_sha =
        cyber::core::sha256_hex(session_id + "\n" + payload_json);
    const std::string msg_id =
        "inb_" + content_sha.substr(0, std::min<std::size_t>(16, content_sha.size()));

    {
        Stmt st;
        if (!prepare(db,
                     "INSERT INTO session_inbox("
                     "msg_id,session_id,delivery_mode,content_sha256,payload_json,"
                     "state,created_ts_ns,consumed_ts_ns)"
                     " VALUES(?1,?2,?3,?4,?5,'pending',?6,0)"
                     " ON CONFLICT(content_sha256) DO NOTHING;",
                     st, err)) {
            return false;
        }
        bind_text(st.get(), 1, msg_id);
        bind_text(st.get(), 2, session_id);
        bind_text(st.get(), 3, inbox_delivery_name(delivery));
        bind_text(st.get(), 4, content_sha);
        bind_text(st.get(), 5, payload_json);
        Api::get().bind_int64(st.get(), 6, static_cast<int64_t>(now_ns));
        if (Api::get().step(st.get()) != SQLITE_DONE) {
            err = std::string("inbox-insert-failed:") + Api::get().errmsg(db);
            return false;
        }
        if (Api::get().changes(db) == 1) {
            out.msg_id        = msg_id;
            out.session_id    = session_id;
            out.delivery      = delivery;
            out.payload_json  = payload_json;
            out.created_ns    = now_ns;
            err.clear();
            return true;
        }
    }

    /* Duplicate content: report the stored row, write nothing. */
    Stmt st;
    if (!prepare(db,
                 "SELECT msg_id,session_id,delivery_mode,payload_json,created_ts_ns"
                 " FROM session_inbox WHERE content_sha256=?1 LIMIT 1;",
                 st, err)) {
        return false;
    }
    bind_text(st.get(), 1, content_sha);
    if (Api::get().step(st.get()) != SQLITE_ROW) {
        err = "NODATA:inbox-dedupe-row-vanished";
        return false;
    }
    out.msg_id       = column_text(st.get(), 0);
    out.session_id   = column_text(st.get(), 1);
    out.delivery     = column_text(st.get(), 2) == "steer" ? InboxDelivery::Steer
                                                           : InboxDelivery::Queue;
    out.payload_json = column_text(st.get(), 3);
    out.created_ns   = static_cast<uint64_t>(Api::get().column_int64(st.get(), 4));
    deduped          = true;
    err.clear();
    return true;
}

bool session_inbox_next(sqlite3* db, const std::string& session_id, bool at_boundary,
                        bool idle, InboxMessage& out, std::string& err) {
    out = InboxMessage{};
    if (session_id.empty()) {
        err = "RED:inbox-session-missing";
        return false;
    }
    if (!durable_store_ensure(db, err)) return false;

    Stmt st;
    if (!prepare(db,
                 "SELECT msg_id,session_id,delivery_mode,payload_json,created_ts_ns"
                 " FROM session_inbox"
                 " WHERE session_id=?1 AND state='pending'"
                 "   AND ((delivery_mode='steer' AND ?2=1)"
                 "        OR (delivery_mode='queue' AND ?3=1))"
                 " ORDER BY CASE delivery_mode WHEN 'steer' THEN 0 ELSE 1 END,"
                 "          created_ts_ns ASC, rowid ASC LIMIT 1;",
                 st, err)) {
        return false;
    }
    bind_text(st.get(), 1, session_id);
    Api::get().bind_int(st.get(), 2, at_boundary ? 1 : 0);
    Api::get().bind_int(st.get(), 3, idle ? 1 : 0);
    const int rc = Api::get().step(st.get());
    if (rc == SQLITE_DONE) {
        err.clear(); /* nothing deliverable right now */
        return true;
    }
    if (rc != SQLITE_ROW) {
        err = std::string("inbox-select-failed:") + Api::get().errmsg(db);
        return false;
    }
    out.msg_id       = column_text(st.get(), 0);
    out.session_id   = column_text(st.get(), 1);
    out.delivery     = column_text(st.get(), 2) == "steer" ? InboxDelivery::Steer
                                                           : InboxDelivery::Queue;
    out.payload_json = column_text(st.get(), 3);
    out.created_ns   = static_cast<uint64_t>(Api::get().column_int64(st.get(), 4));
    err.clear();
    return true;
}

bool session_inbox_consume(sqlite3* db, const std::string& msg_id, uint64_t now_ns,
                           std::string& err) {
    if (msg_id.empty()) {
        err = "RED:inbox-msg-id-missing";
        return false;
    }
    if (!durable_store_ensure(db, err)) return false;
    {
        Stmt st;
        if (!prepare(db,
                     "UPDATE session_inbox SET state='consumed', consumed_ts_ns=?2"
                     " WHERE msg_id=?1 AND state='pending';",
                     st, err)) {
            return false;
        }
        bind_text(st.get(), 1, msg_id);
        Api::get().bind_int64(st.get(), 2, static_cast<int64_t>(now_ns));
        if (Api::get().step(st.get()) != SQLITE_DONE) {
            err = std::string("inbox-consume-failed:") + Api::get().errmsg(db);
            return false;
        }
        if (Api::get().changes(db) == 1) {
            err.clear();
            return true;
        }
    }
    Stmt st;
    if (!prepare(db, "SELECT state FROM session_inbox WHERE msg_id=?1 LIMIT 1;", st, err)) {
        return false;
    }
    bind_text(st.get(), 1, msg_id);
    if (Api::get().step(st.get()) != SQLITE_ROW) {
        err = "NODATA:inbox-unknown-msg:" + msg_id;
        return false;
    }
    const std::string state = column_text(st.get(), 0);
    if (state == "consumed") {
        err.clear(); /* idempotent */
        return true;
    }
    err = "NODATA:inbox-not-pending:" + state;
    return false;
}

std::size_t session_inbox_pending(sqlite3* db, const std::string& session_id) {
    std::string err;
    if (!durable_store_ensure(db, err)) return 0;
    Stmt st;
    if (!prepare(db,
                 "SELECT COUNT(*) FROM session_inbox WHERE session_id=?1"
                 " AND state='pending';",
                 st, err)) {
        return 0;
    }
    bind_text(st.get(), 1, session_id);
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(Api::get().column_int64(st.get(), 0));
}

} // namespace cyber::control
