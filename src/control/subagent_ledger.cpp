#include "cyber/subagent_ledger.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <string_view>
#include <utility>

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
    "CREATE TABLE IF NOT EXISTS subagent_ledger("
    " id TEXT PRIMARY KEY,"
    " parent_session TEXT NOT NULL,"
    " description TEXT NOT NULL,"
    " brief_sha TEXT NOT NULL,"
    " state TEXT NOT NULL,"
    " result_summary TEXT NOT NULL,"
    " decision_reason TEXT NOT NULL,"
    " spawned_ns INTEGER NOT NULL,"
    " ended_ns INTEGER NOT NULL,"
    " seq INTEGER NOT NULL);"
    "CREATE UNIQUE INDEX IF NOT EXISTS subagent_brief ON subagent_ledger(parent_session, brief_sha);"
    "CREATE INDEX IF NOT EXISTS subagent_state ON subagent_ledger(state);";

constexpr const char* kPublicColumns =
    "id,parent_session,description,brief_sha,state,result_summary,spawned_ns,ended_ns";

constexpr const char* kInsertSql =
    "INSERT INTO subagent_ledger("
    "id,parent_session,description,brief_sha,state,result_summary,decision_reason,"
    "spawned_ns,ended_ns,seq) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);";

SubagentRecord read_row(sqlite3_stmt* st) {
    SubagentRecord r;
    r.id             = column_text(st, 0);
    r.parent_session = column_text(st, 1);
    r.description    = column_text(st, 2);
    r.brief_sha      = column_text(st, 3);
    r.state          = column_text(st, 4);
    r.result_summary = column_text(st, 5);
    r.spawned_ns     = static_cast<uint64_t>(Api::get().column_int64(st, 6));
    r.ended_ns       = static_cast<uint64_t>(Api::get().column_int64(st, 7));
    return r;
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
    if (!prepare(db,
                 "SELECT 1 FROM sqlite_master WHERE type='table' AND name='subagent_ledger'"
                 " LIMIT 1;",
                 st, err)) {
        return false;
    }
    return Api::get().step(st.get()) == SQLITE_ROW;
}

/* Fetches the current state of a row. Empty when the row does not exist. */
std::string select_state(sqlite3* db, const std::string& id, bool& found) {
    found = false;
    std::string err;
    Stmt        st;
    if (!prepare(db, "SELECT state FROM subagent_ledger WHERE id=?1 LIMIT 1;", st, err)) {
        return {};
    }
    bind_text(st.get(), 1, id);
    if (Api::get().step(st.get()) != SQLITE_ROW) return {};
    found = true;
    return column_text(st.get(), 0);
}

const char* decision_for(const std::string& state) {
    if (state == "consumed") return "consume";
    if (state == "rejected") return "reject";
    if (state == "failed") return "fail";
    return "pending";
}

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 2);
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static const char* hex = "0123456789abcdef";
                    const auto         u   = static_cast<unsigned char>(c);
                    out += "\\u00";
                    out += hex[(u >> 4) & 0xF];
                    out += hex[u & 0xF];
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string json_str(std::string_view v) { return "\"" + json_escape(v) + "\""; }

/* Canonical receipt: sorted keys, no insignificant whitespace, numbers bare. */
std::string canonical_receipt(const SubagentReceipt& r) {
    std::string s = "{";
    auto        field = [&s](bool first, std::string_view key, const std::string& value) {
        if (!first) s += ',';
        s += json_str(key);
        s += ':';
        s += value;
    };
    field(true, "brief_sha", json_str(r.brief_sha));
    field(false, "decision", json_str(r.decision));
    field(false, "description", json_str(r.description));
    field(false, "ended_ns", std::to_string(r.ended_ns));
    field(false, "id", json_str(r.id));
    field(false, "parent_session", json_str(r.parent_session));
    field(false, "reason", json_str(r.reason));
    field(false, "result_summary", json_str(r.result_summary));
    field(false, "spawned_ns", std::to_string(r.spawned_ns));
    field(false, "state", json_str(r.state));
    s += '}';
    return s;
}

} // namespace

bool valid_subagent_state(const std::string& state) noexcept {
    return state == "spawned" || state == "reported" || state == "consumed" ||
           state == "failed" || state == "rejected";
}

/* ------------------------------------------------------------------------- */
/* Lifecycle                                                                 */
/* ------------------------------------------------------------------------- */

SubagentLedger::~SubagentLedger() { close(); }

void SubagentLedger::close() noexcept {
    if (db_ != nullptr) {
        Api::get().close_v2(db_);
        db_ = nullptr;
    }
    readonly_ = false;
}

bool SubagentLedger::open(const std::string& path, std::string& err) {
    close();
    sqlite3* db = nullptr;
    if (!open_db(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, db,
                 err)) {
        return false;
    }
    Api::get().busy_timeout(db, 5000);
    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) || !exec_sql(db, kSchema, err)) {
        Api::get().close_v2(db);
        return false;
    }
    db_       = db;
    readonly_ = false;
    err.clear();
    return true;
}

bool SubagentLedger::open_readonly(const std::string& path, std::string& err) {
    close();
    sqlite3* db = nullptr;
    if (!open_db(path, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, db, err)) return false;
    if (!has_table(db, err)) {
        if (err.empty()) err = "schema-missing:" + path;
        Api::get().close_v2(db);
        return false;
    }
    db_       = db;
    readonly_ = true;
    err.clear();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Spawn                                                                     */
/* ------------------------------------------------------------------------- */

std::string SubagentLedger::spawn(SubagentRecord rec, std::string& err) {
    if (db_ == nullptr) {
        err = "ledger-not-open";
        return {};
    }
    if (readonly_) {
        err = "ledger-read-only";
        return {};
    }
    if (rec.parent_session.empty()) {
        err = "parent-session-required";
        return {};
    }
    if (!rec.state.empty() && rec.state != "spawned") {
        err = "spawn-state-invalid:" + rec.state;
        return {};
    }
    if (rec.brief_sha.empty()) {
        rec.brief_sha =
            cyber::core::sha256_hex(rec.parent_session + "\n" + rec.description);
    }
    if (rec.id.empty()) {
        rec.id = "sa_" + cyber::core::sha256_hex(rec.parent_session + "\n" + rec.brief_sha)
                             .substr(0, std::min<std::size_t>(16, 64));
    }
    if (rec.spawned_ns == 0) rec.spawned_ns = cyber::core::now_ns();
    rec.state = "spawned";

    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return {};

    Stmt existing;
    if (!prepare(db_,
                 "SELECT id FROM subagent_ledger WHERE parent_session=?1 AND brief_sha=?2"
                 " LIMIT 1;",
                 existing, err)) {
        rollback_quiet(db_);
        return {};
    }
    bind_text(existing.get(), 1, rec.parent_session);
    bind_text(existing.get(), 2, rec.brief_sha);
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
    if (!prepare(db_, "SELECT COALESCE(MAX(seq),0)+1 FROM subagent_ledger;", seqq, err)) {
        rollback_quiet(db_);
        return {};
    }
    if (Api::get().step(seqq.get()) != SQLITE_ROW) {
        err = "seq-select-failed";
        rollback_quiet(db_);
        return {};
    }
    const int64_t seq = Api::get().column_int64(seqq.get(), 0);

    Stmt ins;
    if (!prepare(db_, kInsertSql, ins, err)) {
        rollback_quiet(db_);
        return {};
    }
    const auto& api = Api::get();
    bind_text(ins.get(), 1, rec.id);
    bind_text(ins.get(), 2, rec.parent_session);
    bind_text(ins.get(), 3, rec.description);
    bind_text(ins.get(), 4, rec.brief_sha);
    bind_text(ins.get(), 5, rec.state);
    bind_text(ins.get(), 6, rec.result_summary);
    bind_text(ins.get(), 7, std::string_view("", 0));
    api.bind_int64(ins.get(), 8, static_cast<int64_t>(rec.spawned_ns));
    api.bind_int64(ins.get(), 9, static_cast<int64_t>(rec.ended_ns));
    api.bind_int64(ins.get(), 10, seq);
    if (api.step(ins.get()) != SQLITE_DONE) {
        err = std::string("insert-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return {};
    }
    if (!exec_sql(db_, "COMMIT;", err)) return {};

    err.clear();
    return rec.id;
}

/* ------------------------------------------------------------------------- */
/* Report / fail                                                             */
/* ------------------------------------------------------------------------- */

bool SubagentLedger::report(const std::string& id, const std::string& summary,
                            uint64_t ended_ns, std::string& err) {
    if (db_ == nullptr) {
        err = "ledger-not-open";
        return false;
    }
    if (readonly_) {
        err = "ledger-read-only";
        return false;
    }
    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return false;
    bool              found = false;
    const std::string state = select_state(db_, id, found);
    if (!found) {
        err = "unknown-id:" + id;
        rollback_quiet(db_);
        return false;
    }
    if (state != "spawned") {
        err = "bad-state:" + state;
        rollback_quiet(db_);
        return false;
    }
    Stmt up;
    if (!prepare(db_,
                 "UPDATE subagent_ledger SET state='reported', result_summary=?2, ended_ns=?3"
                 " WHERE id=?1;",
                 up, err)) {
        rollback_quiet(db_);
        return false;
    }
    const uint64_t when = ended_ns != 0 ? ended_ns : cyber::core::now_ns();
    const auto&    api  = Api::get();
    bind_text(up.get(), 1, id);
    bind_text(up.get(), 2, summary);
    api.bind_int64(up.get(), 3, static_cast<int64_t>(when));
    if (api.step(up.get()) != SQLITE_DONE) {
        err = std::string("update-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return false;
    }
    if (!exec_sql(db_, "COMMIT;", err)) return false;
    err.clear();
    return true;
}

bool SubagentLedger::fail(const std::string& id, const std::string& reason,
                          uint64_t ended_ns, std::string& err) {
    if (db_ == nullptr) {
        err = "ledger-not-open";
        return false;
    }
    if (readonly_) {
        err = "ledger-read-only";
        return false;
    }
    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return false;
    bool              found = false;
    const std::string state = select_state(db_, id, found);
    if (!found) {
        err = "unknown-id:" + id;
        rollback_quiet(db_);
        return false;
    }
    if (state != "spawned") {
        err = "bad-state:" + state;
        rollback_quiet(db_);
        return false;
    }
    Stmt up;
    if (!prepare(db_,
                 "UPDATE subagent_ledger SET state='failed', decision_reason=?2, ended_ns=?3"
                 " WHERE id=?1;",
                 up, err)) {
        rollback_quiet(db_);
        return false;
    }
    const uint64_t when = ended_ns != 0 ? ended_ns : cyber::core::now_ns();
    const auto&    api  = Api::get();
    bind_text(up.get(), 1, id);
    bind_text(up.get(), 2, reason);
    api.bind_int64(up.get(), 3, static_cast<int64_t>(when));
    if (api.step(up.get()) != SQLITE_DONE) {
        err = std::string("update-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return false;
    }
    if (!exec_sql(db_, "COMMIT;", err)) return false;
    err.clear();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Parent decision                                                           */
/* ------------------------------------------------------------------------- */

bool SubagentLedger::parent_decision(const std::string& id, bool consume,
                                     const std::string& reason, std::string& err) {
    if (db_ == nullptr) {
        err = "ledger-not-open";
        return false;
    }
    if (readonly_) {
        err = "ledger-read-only";
        return false;
    }
    if (!consume && reason.empty()) {
        err = "reason-required";
        return false;
    }
    if (!exec_sql(db_, "BEGIN IMMEDIATE;", err)) return false;
    bool              found = false;
    const std::string state = select_state(db_, id, found);
    if (!found) {
        err = "unknown-id:" + id;
        rollback_quiet(db_);
        return false;
    }
    if (state == "consumed" || state == "rejected") {
        err = "already-decided:" + state;
        rollback_quiet(db_);
        return false;
    }
    if (state != "reported") {
        err = "bad-state:" + state;
        rollback_quiet(db_);
        return false;
    }
    Stmt up;
    if (!prepare(db_,
                 "UPDATE subagent_ledger SET state=?2, decision_reason=?3 WHERE id=?1;", up,
                 err)) {
        rollback_quiet(db_);
        return false;
    }
    const auto& api = Api::get();
    bind_text(up.get(), 1, id);
    bind_text(up.get(), 2, consume ? "consumed" : "rejected");
    bind_text(up.get(), 3, consume ? std::string_view("", 0) : std::string_view(reason));
    if (api.step(up.get()) != SQLITE_DONE) {
        err = std::string("update-failed:") + api.errmsg(db_);
        rollback_quiet(db_);
        return false;
    }
    if (!exec_sql(db_, "COMMIT;", err)) return false;
    err.clear();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Reads                                                                     */
/* ------------------------------------------------------------------------- */

bool SubagentLedger::get(const std::string& id, SubagentRecord& out) const {
    if (db_ == nullptr) return false;
    std::string err;
    Stmt        st;
    const std::string sql =
        std::string("SELECT ") + kPublicColumns + " FROM subagent_ledger WHERE id=?1 LIMIT 1;";
    if (!prepare(db_, sql.c_str(), st, err)) return false;
    bind_text(st.get(), 1, id);
    if (Api::get().step(st.get()) != SQLITE_ROW) return false;
    out = read_row(st.get());
    return true;
}

std::vector<SubagentRecord> SubagentLedger::orphaned() const {
    std::vector<SubagentRecord> out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    const std::string sql = std::string("SELECT ") + kPublicColumns +
                            " FROM subagent_ledger WHERE state='reported' ORDER BY seq ASC;";
    if (!prepare(db_, sql.c_str(), st, err)) return out;
    while (Api::get().step(st.get()) == SQLITE_ROW) out.push_back(read_row(st.get()));
    return out;
}

std::vector<SubagentRecord> SubagentLedger::all() const {
    std::vector<SubagentRecord> out;
    if (db_ == nullptr) return out;
    std::string err;
    Stmt        st;
    const std::string sql =
        std::string("SELECT ") + kPublicColumns + " FROM subagent_ledger ORDER BY seq ASC;";
    if (!prepare(db_, sql.c_str(), st, err)) return out;
    while (Api::get().step(st.get()) == SQLITE_ROW) out.push_back(read_row(st.get()));
    return out;
}

SubagentReceipt SubagentLedger::receipt(const std::string& id, std::string& err) const {
    SubagentReceipt out;
    if (db_ == nullptr) {
        err = "ledger-not-open";
        return out;
    }
    std::string err2;
    Stmt        st;
    if (!prepare(db_,
                 "SELECT id,parent_session,description,brief_sha,state,result_summary,"
                 "spawned_ns,ended_ns,decision_reason FROM subagent_ledger WHERE id=?1"
                 " LIMIT 1;",
                 st, err2)) {
        err = err2;
        return out;
    }
    bind_text(st.get(), 1, id);
    if (Api::get().step(st.get()) != SQLITE_ROW) {
        err = "unknown-id:" + id;
        return out;
    }
    out.id             = column_text(st.get(), 0);
    out.parent_session = column_text(st.get(), 1);
    out.description    = column_text(st.get(), 2);
    out.brief_sha      = column_text(st.get(), 3);
    out.state          = column_text(st.get(), 4);
    out.result_summary = column_text(st.get(), 5);
    out.spawned_ns     = static_cast<uint64_t>(Api::get().column_int64(st.get(), 6));
    out.ended_ns       = static_cast<uint64_t>(Api::get().column_int64(st.get(), 7));
    out.reason         = column_text(st.get(), 8);
    out.decision       = decision_for(out.state);
    out.sha256         = cyber::core::sha256_hex(canonical_receipt(out));
    err.clear();
    return out;
}

std::size_t SubagentLedger::size() const {
    if (db_ == nullptr) return 0;
    std::string err;
    Stmt        st;
    if (!prepare(db_, "SELECT COUNT(*) FROM subagent_ledger;", st, err)) return 0;
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(Api::get().column_int64(st.get(), 0));
}

/* ------------------------------------------------------------------------- */
/* Exhaustive 6-gate delegation ledger                                       */
/*                                                                           */
/* A delegation receipt is a fixed std::array<DelegationGate, 6>: the shape */
/* makes it structurally impossible to omit a gate. Each gate is one of      */
/* Enforced | Unavailable | Refused. A gate that was never evaluated is      */
/* Unavailable with a literal NODATA reason - never a silent pass. A receipt */
/* is valid only when all six gates are Enforced.                             */
/* ------------------------------------------------------------------------- */

const char* gate_verdict_name(GateVerdict verdict) noexcept {
    switch (verdict) {
        case GateVerdict::Enforced:    return "Enforced";
        case GateVerdict::Unavailable: return "Unavailable";
        case GateVerdict::Refused:     return "Refused";
    }
    return "Unavailable";
}

namespace {

constexpr const char* kGateNames[kDelegationGateCount] = {
    "depth", "ceiling", "owned_paths", "budget", "lease", "cell_fence"};

void append_field(std::string& out, std::string_view value) {
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += '|';
}

/* True when `child` is `parent` itself or lives below it. Trailing slashes are
 * ignored so "/a/b/" and "/a/b" describe the same scope. */
bool path_is_within(std::string_view child, std::string_view parent) {
    auto strip = [](std::string_view p) {
        while (!p.empty() && p.back() == '/') p.remove_suffix(1);
        return p;
    };
    child  = strip(child);
    parent = strip(parent);
    if (parent.empty()) return false;
    if (child == parent) return true;
    return child.size() > parent.size() && child.substr(0, parent.size()) == parent &&
           child[parent.size()] == '/';
}

bool split_cell_fence(std::string_view fence, std::string& tile, std::string& cell,
                      std::string& writer) {
    const std::size_t a = fence.find(':');
    if (a == std::string_view::npos) return false;
    const std::size_t b = fence.find(':', a + 1);
    if (b == std::string_view::npos || fence.find(':', b + 1) != std::string_view::npos) {
        return false;
    }
    tile   = std::string(fence.substr(0, a));
    cell   = std::string(fence.substr(a + 1, b - a - 1));
    writer = std::string(fence.substr(b + 1));
    return !tile.empty() && !cell.empty() && !writer.empty();
}

void set_enforced(DelegationGate& gate, std::string reason) {
    gate.state  = GateVerdict::Enforced;
    gate.reason = std::move(reason);
}

void set_refused(DelegationGate& gate, std::string reason) {
    gate.state  = GateVerdict::Refused;
    gate.reason = std::move(reason);
}

void set_unavailable(DelegationGate& gate, std::string reason) {
    gate.state  = GateVerdict::Unavailable;
    gate.reason = std::move(reason);
}

} // namespace

const char* delegation_gate_name(std::size_t index) noexcept {
    return index < kDelegationGateCount ? kGateNames[index] : "";
}

std::array<DelegationGate, kDelegationGateCount> unevaluated_delegation_gates() {
    std::array<DelegationGate, kDelegationGateCount> gates{};
    for (std::size_t i = 0; i < kDelegationGateCount; ++i) {
        gates[i].gate_name = kGateNames[i];
        gates[i].state     = GateVerdict::Unavailable;
        gates[i].reason    = "NODATA:gate-not-evaluated:" + std::string(kGateNames[i]);
    }
    return gates;
}

bool delegation_gate_passed(const DelegationGate& gate) noexcept {
    return gate.state == GateVerdict::Enforced;
}

std::string delegation_receipt_sha256(const SubagentDelegationReceipt& receipt) {
    std::string m = "delegation|v1|";
    append_field(m, receipt.parent_session_id);
    append_field(m, receipt.child_session_id);
    m += std::to_string(static_cast<unsigned>(receipt.nesting_depth));
    m += '|';
    for (const DelegationGate& gate : receipt.gates) {
        append_field(m, gate.gate_name);
        append_field(m, gate_verdict_name(gate.state));
        append_field(m, gate.reason);
    }
    return cyber::core::sha256_hex(m);
}

SubagentDelegationReceipt evaluate_subagent_delegation(
    const SubagentDelegationRequest& request) {
    SubagentDelegationReceipt receipt;
    receipt.parent_session_id = request.parent_session_id;
    receipt.child_session_id  = request.child_session_id;
    receipt.nesting_depth     = request.nesting_depth;
    receipt.gates             = unevaluated_delegation_gates();

    /* 0. depth: 1..NEST_MAX_DEPTH_HARD_CAP. */
    {
        DelegationGate& gate = receipt.gates[0];
        if (request.nesting_depth == 0) {
            set_refused(gate, "RED:depth-zero");
        } else if (request.nesting_depth > NEST_MAX_DEPTH_HARD_CAP) {
            set_refused(gate, "RED:depth-exceeds-hard-cap:" +
                                  std::to_string(static_cast<unsigned>(request.nesting_depth)) +
                                  ">" +
                                  std::to_string(static_cast<unsigned>(NEST_MAX_DEPTH_HARD_CAP)));
        } else {
            set_enforced(gate, "OK:depth=" +
                                   std::to_string(static_cast<unsigned>(request.nesting_depth)) +
                                   "<=" +
                                   std::to_string(static_cast<unsigned>(NEST_MAX_DEPTH_HARD_CAP)));
        }
    }

    /* 1. ceiling: concurrent children against the pool's admission ceiling. */
    {
        DelegationGate& gate = receipt.gates[1];
        if (request.max_children == 0) {
            set_unavailable(gate, "NODATA:ceiling:no-pool-state");
        } else if (request.active_children >= request.max_children) {
            set_refused(gate, "RED:ceiling-full:" +
                                  std::to_string(request.active_children) + "/" +
                                  std::to_string(request.max_children));
        } else {
            set_enforced(gate, "OK:ceiling=" + std::to_string(request.active_children) + "/" +
                                   std::to_string(request.max_children));
        }
    }

    /* 2. owned_paths: every child path must be a subset of a parent path. */
    {
        DelegationGate& gate = receipt.gates[2];
        if (request.parent_owned_paths.empty()) {
            set_unavailable(gate, "NODATA:owned-paths:no-parent-scope");
        } else {
            std::string escape;
            for (const std::string& child : request.child_owned_paths) {
                const bool contained =
                    std::any_of(request.parent_owned_paths.begin(),
                                request.parent_owned_paths.end(),
                                [&child](const std::string& parent) {
                                    return path_is_within(child, parent);
                                });
                if (!contained) {
                    escape = child;
                    break;
                }
            }
            if (!escape.empty()) {
                set_refused(gate, "RED:owned-path-escape:" + escape);
            } else {
                set_enforced(gate, "OK:owned-paths=" +
                                       std::to_string(request.child_owned_paths.size()));
            }
        }
    }

    /* 3. budget: monotonic parent-to-child slicing. */
    {
        DelegationGate& gate = receipt.gates[3];
        if (request.parent_budget == 0) {
            set_unavailable(gate, "NODATA:budget:no-parent-budget");
        } else if (request.child_budget > request.parent_budget) {
            set_refused(gate, "RED:budget-exceeds-parent:" +
                                  std::to_string(request.child_budget) + ">" +
                                  std::to_string(request.parent_budget));
        } else {
            set_enforced(gate, "OK:budget=" + std::to_string(request.child_budget) + "<=" +
                                   std::to_string(request.parent_budget));
        }
    }

    /* 4. lease: chained expiry, child never outlives the parent lease. */
    {
        DelegationGate& gate = receipt.gates[4];
        if (request.parent_lease_expiry_ns == 0) {
            set_unavailable(gate, "NODATA:lease:no-parent-lease");
        } else if (request.child_lease_expiry_ns > request.parent_lease_expiry_ns) {
            set_refused(gate, "RED:lease-exceeds-parent:" +
                                  std::to_string(request.child_lease_expiry_ns) + ">" +
                                  std::to_string(request.parent_lease_expiry_ns));
        } else {
            set_enforced(gate, "OK:lease=" + std::to_string(request.child_lease_expiry_ns) +
                                   "<=" + std::to_string(request.parent_lease_expiry_ns));
        }
    }

    /* 5. cell_fence: single-writer <tile>:<cell>:<writer>. A handoff keeps the
     * tile and cell and must change the writer; anything else is refused. */
    {
        DelegationGate& gate = receipt.gates[5];
        std::string    pt, pc, pw, ct, cc, cw;
        if (request.parent_cell_fence.empty() || request.child_cell_fence.empty()) {
            set_unavailable(gate, "NODATA:cell-fence:no-fence");
        } else if (!split_cell_fence(request.parent_cell_fence, pt, pc, pw) ||
                   !split_cell_fence(request.child_cell_fence, ct, cc, cw)) {
            set_refused(gate, "RED:cell-fence-malformed");
        } else if (pt != ct || pc != cc) {
            set_refused(gate, "RED:cell-fence-cross-cell:" + request.child_cell_fence);
        } else if (pw == cw) {
            set_refused(gate, "RED:cell-fence-two-writers:" + request.child_cell_fence);
        } else {
            set_enforced(gate, "OK:cell-fence-handoff:" + request.parent_cell_fence + "->" +
                                   request.child_cell_fence);
        }
    }

    receipt.receipt_sha256 = delegation_receipt_sha256(receipt);
    return receipt;
}

bool valid_delegation_receipt(const SubagentDelegationReceipt& receipt, std::string* why) {
    const auto refuse = [why](const std::string& reason) {
        if (why != nullptr) *why = reason;
        return false;
    };
    if (receipt.nesting_depth == 0 ||
        receipt.nesting_depth > NEST_MAX_DEPTH_HARD_CAP) {
        return refuse("RED:depth-exceeds-hard-cap");
    }
    for (const DelegationGate& gate : receipt.gates) {
        if (gate.state == GateVerdict::Enforced) continue;
        return refuse(gate.gate_name + ":" + gate_verdict_name(gate.state) + ":" +
                      gate.reason);
    }
    if (receipt.receipt_sha256 != delegation_receipt_sha256(receipt)) {
        return refuse("RED:receipt-sha-mismatch");
    }
    if (why != nullptr) why->clear();
    return true;
}

std::string delegation_gate_summary(const SubagentDelegationReceipt& receipt) {
    std::string out;
    for (std::size_t i = 0; i < receipt.gates.size(); ++i) {
        const DelegationGate& gate = receipt.gates[i];
        if (i) out.push_back(';');
        out += (gate.gate_name.empty() ? std::string(delegation_gate_name(i))
                                      : gate.gate_name);
        out.push_back('=');
        out += gate_verdict_name(gate.state);
    }
    return out;
}

} // namespace cyber::control
