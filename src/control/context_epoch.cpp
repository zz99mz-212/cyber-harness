#include "cyber/context_epoch.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::epoch {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * SQLite helpers
 * ------------------------------------------------------------------------- */

struct Stmt final {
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

bool exec_sql(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = Api::get();
    char* msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        err = msg ? std::string(msg)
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

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto& api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

bool prepare(sqlite3* db, const char* sql, Stmt& out, std::string& err) {
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        err = db ? std::string(api.errmsg(db)) : std::string("sqlite prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    out = Stmt(raw);
    return true;
}

/* ---------------------------------------------------------------------------
 * Canonical encodings
 * ------------------------------------------------------------------------- */

const char* const kGenesisChain =
    "0000000000000000000000000000000000000000000000000000000000000000";

std::string encode_messages(const std::vector<std::string>& msgs) {
    std::string out;
    for (const auto& m : msgs) {
        out += std::to_string(m.size());
        out += ':';
        out += m;
    }
    return out;
}

bool decode_messages(std::string_view in, std::vector<std::string>& out) {
    std::size_t i = 0;
    while (i < in.size()) {
        const std::size_t colon = in.find(':', i);
        if (colon == std::string_view::npos) return false;
        std::size_t len = 0;
        for (std::size_t k = i; k < colon; ++k) {
            const char c = in[k];
            if (c < '0' || c > '9') return false;
            len = len * 10 + static_cast<std::size_t>(c - '0');
        }
        const std::size_t start = colon + 1;
        if (start + len > in.size()) return false;
        out.emplace_back(in.substr(start, len));
        i = start + len;
    }
    return true;
}

std::string field(std::string_view tag, std::string_view value) {
    std::string out(tag);
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += '\n';
    return out;
}

/* The chain preimage binds every immutable epoch field (pinned is mutable
 * metadata and is deliberately excluded). */
std::string chain_preimage(const std::string& parent_chain, const EpochRecord& r) {
    std::string out(parent_chain);
    out += '\n';
    out += field("epoch", std::to_string(r.epoch));
    out += field("parent", std::to_string(r.parent));
    out += field("baseline", r.baseline_sha256);
    out += field("snapshot", r.snapshot_sha256);
    out += field("notes", r.notes);
    out += field("created", std::to_string(r.created_ns));
    out += field("msgs", std::to_string(r.system_messages.size()));
    for (const auto& m : r.system_messages) out += field("msg", m);
    return out;
}

std::string compute_chain(const std::string& parent_chain, const EpochRecord& r) {
    return cyber::core::sha256_hex(chain_preimage(parent_chain, r));
}

uint64_t now_ns() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

const char* const kSchema =
    "CREATE TABLE IF NOT EXISTS epochs ("
    " epoch INTEGER PRIMARY KEY,"
    " parent INTEGER NOT NULL,"
    " parent_chain TEXT NOT NULL,"
    " baseline_sha256 TEXT NOT NULL,"
    " snapshot_sha256 TEXT NOT NULL,"
    " system_messages TEXT NOT NULL,"
    " notes TEXT NOT NULL,"
    " created_ns INTEGER NOT NULL,"
    " chain_sha256 TEXT NOT NULL,"
    " pinned INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS meta ("
    " key TEXT PRIMARY KEY,"
    " value TEXT NOT NULL"
    ");"
    /* Monotone crystal epoch: exactly one durable row (singleton_id = 1) plus
     * an append-only rebase audit trail. */
    "CREATE TABLE IF NOT EXISTS crystal_epoch ("
    " singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),"
    " turn INTEGER NOT NULL DEFAULT 0,"
    " cycle INTEGER NOT NULL DEFAULT 0,"
    " rebase_count INTEGER NOT NULL DEFAULT 0,"
    " updated_ns INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS crystal_rebase ("
    " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " local_turn INTEGER NOT NULL,"
    " local_cycle INTEGER NOT NULL,"
    " durable_turn INTEGER NOT NULL,"
    " durable_cycle INTEGER NOT NULL,"
    " at_ns INTEGER NOT NULL,"
    " reason TEXT NOT NULL,"
    " sha256 TEXT NOT NULL"
    ");";

const char* const kSelectColumns =
    "SELECT epoch, parent, parent_chain, baseline_sha256, snapshot_sha256,"
    " system_messages, notes, created_ns, chain_sha256, pinned FROM epochs";

} // namespace

/* ---------------------------------------------------------------------------
 * Impl
 * ------------------------------------------------------------------------- */

struct ContextEpochStore::Impl {
    sqlite3* db = nullptr;
    std::string path;
};

ContextEpochStore::ContextEpochStore() = default;
ContextEpochStore::~ContextEpochStore() { close(); }
ContextEpochStore::ContextEpochStore(ContextEpochStore&&) noexcept = default;
ContextEpochStore& ContextEpochStore::operator=(ContextEpochStore&&) noexcept = default;

void ContextEpochStore::close() {
    if (impl_ && impl_->db) {
        Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
    impl_.reset();
}

bool ContextEpochStore::is_open() const {
    return impl_ && impl_->db != nullptr;
}

bool ContextEpochStore::open(const std::string& path, std::string& err) {
    close();
    err.clear();

    const auto& api = Api::get();
    sqlite3* db = nullptr;
    const int rc = api.open_v2(path.c_str(), &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                              nullptr);
    if (rc != SQLITE_OK || db == nullptr) {
        err = std::string("context_epoch: cannot open ") + path + ": " +
              (db ? std::string(api.errmsg(db)) : std::string("open failed"));
        if (db) api.close_v2(db);
        return false;
    }
    api.busy_timeout(db, 5000);

    auto impl = std::make_unique<Impl>();
    impl->db = db;
    impl->path = path;
    impl_ = std::move(impl);

    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(db, "PRAGMA synchronous=FULL;", err) ||
        !exec_sql(db, kSchema, err)) {
        close();
        return false;
    }
    return true;
}

bool ContextEpochStore::get(uint64_t epoch, EpochRecord& out, std::string& err) const {
    err.clear();
    if (!is_open()) {
        err = "context_epoch: store is not open";
        return false;
    }
    const auto& api = Api::get();
    const std::string sql = std::string(kSelectColumns) + " WHERE epoch = ?1";
    Stmt stmt;
    if (!prepare(impl_->db, sql.c_str(), stmt, err)) return false;
    api.bind_int64(stmt.get(), 1, static_cast<int64_t>(epoch));
    const int rc = api.step(stmt.get());
    if (rc == SQLITE_DONE) {
        err = "context_epoch: epoch " + std::to_string(epoch) + " does not exist";
        return false;
    }
    if (rc != SQLITE_ROW) {
        err = std::string("context_epoch: read failed: ") + api.errmsg(impl_->db);
        return false;
    }

    EpochRecord r;
    r.epoch = static_cast<uint64_t>(api.column_int64(stmt.get(), 0));
    r.parent = static_cast<uint64_t>(api.column_int64(stmt.get(), 1));
    /* column 2 (parent_chain) is internal to verification */
    r.baseline_sha256 = column_text(stmt.get(), 3);
    r.snapshot_sha256 = column_text(stmt.get(), 4);
    if (!decode_messages(column_text(stmt.get(), 5), r.system_messages)) {
        err = "context_epoch: corrupt system_messages encoding at epoch " +
              std::to_string(epoch);
        return false;
    }
    r.notes = column_text(stmt.get(), 6);
    r.created_ns = static_cast<uint64_t>(api.column_int64(stmt.get(), 7));
    r.chain_sha256 = column_text(stmt.get(), 8);
    r.pinned = api.column_int64(stmt.get(), 9) != 0;
    out = std::move(r);
    return true;
}

uint64_t ContextEpochStore::append(uint64_t parent,
                                   const std::string& baseline_sha256,
                                   const std::string& snapshot_sha256,
                                   const std::vector<std::string>& system_messages,
                                   const std::string& notes,
                                   std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "context_epoch: store is not open";
        return 0;
    }
    const auto& api = Api::get();

    std::string parent_chain = kGenesisChain;
    if (parent != 0) {
        Stmt pstmt;
        if (!prepare(impl_->db, "SELECT chain_sha256 FROM epochs WHERE epoch = ?1", pstmt, err)) {
            return 0;
        }
        api.bind_int64(pstmt.get(), 1, static_cast<int64_t>(parent));
        const int prc = api.step(pstmt.get());
        if (prc == SQLITE_DONE) {
            err = "context_epoch: parent epoch " + std::to_string(parent) + " does not exist";
            return 0;
        }
        if (prc != SQLITE_ROW) {
            err = std::string("context_epoch: parent read failed: ") + api.errmsg(impl_->db);
            return 0;
        }
        parent_chain = column_text(pstmt.get(), 0);
    }

    const uint64_t epoch = parent + 1;

    Stmt exists;
    if (!prepare(impl_->db, "SELECT 1 FROM epochs WHERE epoch = ?1", exists, err)) return 0;
    api.bind_int64(exists.get(), 1, static_cast<int64_t>(epoch));
    const int erc = api.step(exists.get());
    if (erc == SQLITE_ROW) {
        err = "context_epoch: epoch " + std::to_string(epoch) +
              " already exists; append requires the current head";
        return 0;
    }
    if (erc != SQLITE_DONE) {
        err = std::string("context_epoch: existence check failed: ") + api.errmsg(impl_->db);
        return 0;
    }

    EpochRecord r;
    r.epoch = epoch;
    r.parent = parent;
    r.baseline_sha256 = baseline_sha256;
    r.snapshot_sha256 = snapshot_sha256;
    r.system_messages = system_messages;
    r.notes = notes;
    r.created_ns = now_ns();
    r.chain_sha256 = compute_chain(parent_chain, r);
    r.pinned = false;

    Stmt ins;
    const char* insert_sql =
        "INSERT INTO epochs (epoch, parent, parent_chain, baseline_sha256, snapshot_sha256,"
        " system_messages, notes, created_ns, chain_sha256, pinned)"
        " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,0)";
    if (!prepare(impl_->db, insert_sql, ins, err)) return 0;
    api.bind_int64(ins.get(), 1, static_cast<int64_t>(r.epoch));
    api.bind_int64(ins.get(), 2, static_cast<int64_t>(r.parent));
    bind_text(ins.get(), 3, parent_chain);
    bind_text(ins.get(), 4, r.baseline_sha256);
    bind_text(ins.get(), 5, r.snapshot_sha256);
    bind_text(ins.get(), 6, encode_messages(r.system_messages));
    bind_text(ins.get(), 7, r.notes);
    api.bind_int64(ins.get(), 8, static_cast<int64_t>(r.created_ns));
    bind_text(ins.get(), 9, r.chain_sha256);
    if (api.step(ins.get()) != SQLITE_DONE) {
        err = std::string("context_epoch: insert failed: ") + api.errmsg(impl_->db);
        return 0;
    }
    return epoch;
}

bool ContextEpochStore::reconstruct(uint64_t epoch, std::vector<std::string>* out,
                                    std::string& err) const {
    if (out == nullptr) {
        err = "context_epoch: reconstruct requires an output vector";
        return false;
    }
    EpochRecord r;
    if (!get(epoch, r, err)) return false;
    out->clear();
    out->reserve(2 + r.system_messages.size());
    out->push_back(r.baseline_sha256);
    out->push_back(r.snapshot_sha256);
    for (const auto& m : r.system_messages) out->push_back(m);
    return true;
}

bool ContextEpochStore::diff(uint64_t a, uint64_t b, std::vector<std::string>* out) const {
    if (out == nullptr) return false;
    std::string err;
    EpochRecord ra;
    EpochRecord rb;
    if (!get(a, ra, err) || !get(b, rb, err)) return false;

    out->clear();
    if (ra.baseline_sha256 != rb.baseline_sha256) {
        out->push_back("baseline " + ra.baseline_sha256 + " -> " + rb.baseline_sha256);
    }
    if (ra.snapshot_sha256 != rb.snapshot_sha256) {
        out->push_back("snapshot " + ra.snapshot_sha256 + " -> " + rb.snapshot_sha256);
    }
    const std::size_t common =
        std::min(ra.system_messages.size(), rb.system_messages.size());
    for (std::size_t i = 0; i < common; ++i) {
        if (ra.system_messages[i] != rb.system_messages[i]) {
            out->push_back("message[" + std::to_string(i) + "] " + ra.system_messages[i] +
                           " -> " + rb.system_messages[i]);
        }
    }
    for (std::size_t i = common; i < ra.system_messages.size(); ++i) {
        out->push_back("message -" + ra.system_messages[i]);
    }
    for (std::size_t i = common; i < rb.system_messages.size(); ++i) {
        out->push_back("message +" + rb.system_messages[i]);
    }
    return true;
}

bool ContextEpochStore::pin(uint64_t epoch) {
    if (!is_open()) return false;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db, "UPDATE epochs SET pinned = 1 WHERE epoch = ?1", stmt, err)) {
        return false;
    }
    api.bind_int64(stmt.get(), 1, static_cast<int64_t>(epoch));
    if (api.step(stmt.get()) != SQLITE_DONE) return false;
    return api.changes(impl_->db) > 0;
}

bool ContextEpochStore::unpin(uint64_t epoch) {
    if (!is_open()) return false;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db, "UPDATE epochs SET pinned = 0 WHERE epoch = ?1", stmt, err)) {
        return false;
    }
    api.bind_int64(stmt.get(), 1, static_cast<int64_t>(epoch));
    if (api.step(stmt.get()) != SQLITE_DONE) return false;
    return api.changes(impl_->db) > 0;
}

std::vector<uint64_t> ContextEpochStore::epoch_numbers() const {
    std::vector<uint64_t> out;
    if (!is_open()) return out;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db, "SELECT epoch FROM epochs ORDER BY epoch ASC", stmt, err)) return out;
    while (api.step(stmt.get()) == SQLITE_ROW) {
        out.push_back(static_cast<uint64_t>(api.column_int64(stmt.get(), 0)));
    }
    return out;
}

uint64_t ContextEpochStore::head() const {
    if (!is_open()) return 0;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db, "SELECT COALESCE(MAX(epoch), 0) FROM epochs", stmt, err)) return 0;
    if (api.step(stmt.get()) != SQLITE_ROW) return 0;
    return static_cast<uint64_t>(api.column_int64(stmt.get(), 0));
}

std::size_t ContextEpochStore::count() const {
    if (!is_open()) return 0;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db, "SELECT COUNT(*) FROM epochs", stmt, err)) return 0;
    if (api.step(stmt.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(api.column_int64(stmt.get(), 0));
}

/* ---------------------------------------------------------------------------
 * Monotone crystal epoch (Plan 30 MEM-03 / REQ-30-45)
 *
 * One durable row is the arbiter across processes and restarts.  The merge is
 * forward-only on the lexicographic pair (turn, cycle); a lower local pair is
 * rebased to the durable maximum and logged, never accepted as a regression.
 * The wall clock is metadata only: it never orders epochs.
 * ------------------------------------------------------------------------- */

namespace {

bool epoch_pair_less(uint64_t at, uint64_t ac, uint64_t bt, uint64_t bc) {
    return at < bt || (at == bt && ac < bc);
}

std::string crystal_rebase_reason(uint64_t local_turn, uint64_t local_cycle,
                                  uint64_t durable_turn, uint64_t durable_cycle) {
    return "CrystalRebase:local-turn=" + std::to_string(local_turn) +
           ":durable-turn=" + std::to_string(durable_turn) +
           ":local-cycle=" + std::to_string(local_cycle) +
           ":durable-cycle=" + std::to_string(durable_cycle);
}

std::string crystal_rebase_sha(uint64_t local_turn, uint64_t local_cycle,
                               uint64_t durable_turn, uint64_t durable_cycle,
                               uint64_t at_ns) {
    std::string m = "crystal-rebase|v1|";
    for (const uint64_t v : {local_turn, local_cycle, durable_turn, durable_cycle, at_ns}) {
        m += std::to_string(v);
        m += '|';
    }
    return cyber::core::sha256_hex(m);
}

} // namespace

bool ContextEpochStore::advance_epoch(uint64_t local_turn, uint64_t local_cycle,
                                      uint64_t now_ns, CrystalEpoch& out,
                                      std::string& err) {
    err.clear();
    out = CrystalEpoch{};
    if (!is_open()) {
        err = "context_epoch: store is not open";
        return false;
    }
    const auto& api = Api::get();

    /* The read-merge-upsert-log sequence is one atomic write transaction, so a
     * crash between BEGIN and COMMIT can never expose a half-applied merge. */
    if (!exec_sql(impl_->db, "BEGIN IMMEDIATE;", err)) return false;

    uint64_t stored_turn = 0;
    uint64_t stored_cycle = 0;
    uint64_t stored_rebases = 0;
    bool have_row = false;
    {
        Stmt st;
        if (!prepare(impl_->db,
                     "SELECT turn, cycle, rebase_count FROM crystal_epoch"
                     " WHERE singleton_id = 1",
                     st, err)) {
            std::string ignored;
            exec_sql(impl_->db, "ROLLBACK;", ignored);
            return false;
        }
        const int rc = api.step(st.get());
        if (rc == SQLITE_ROW) {
            stored_turn = static_cast<uint64_t>(api.column_int64(st.get(), 0));
            stored_cycle = static_cast<uint64_t>(api.column_int64(st.get(), 1));
            stored_rebases = static_cast<uint64_t>(api.column_int64(st.get(), 2));
            have_row = true;
        } else if (rc != SQLITE_DONE) {
            err = std::string("context_epoch: crystal read failed: ") + api.errmsg(impl_->db);
            std::string ignored;
            exec_sql(impl_->db, "ROLLBACK;", ignored);
            return false;
        }
    }

    uint64_t merged_turn = local_turn;
    uint64_t merged_cycle = local_cycle;
    uint64_t merged_rebases = stored_rebases;
    bool rebased = false;
    std::string reason;
    if (have_row) {
        if (epoch_pair_less(local_turn, local_cycle, stored_turn, stored_cycle)) {
            /* Clock rewind / stale process: the durable floor wins unchanged. */
            rebased = true;
            merged_turn = stored_turn;
            merged_cycle = stored_cycle;
            merged_rebases = stored_rebases + 1;
            reason = crystal_rebase_reason(local_turn, local_cycle, stored_turn, stored_cycle);
        } else if (epoch_pair_less(stored_turn, stored_cycle, local_turn, local_cycle)) {
            merged_turn = local_turn;
            merged_cycle = local_cycle;
        } else {
            merged_turn = stored_turn;
            merged_cycle = stored_cycle;
        }
    }

    {
        Stmt st;
        if (!prepare(impl_->db,
                     "INSERT INTO crystal_epoch(singleton_id, turn, cycle, rebase_count,"
                     " updated_ns) VALUES(1, ?1, ?2, ?3, ?4)"
                     " ON CONFLICT(singleton_id) DO UPDATE SET"
                     " turn = excluded.turn,"
                     " cycle = excluded.cycle,"
                     " rebase_count = excluded.rebase_count,"
                     " updated_ns = excluded.updated_ns",
                     st, err)) {
            std::string ignored;
            exec_sql(impl_->db, "ROLLBACK;", ignored);
            return false;
        }
        api.bind_int64(st.get(), 1, static_cast<int64_t>(merged_turn));
        api.bind_int64(st.get(), 2, static_cast<int64_t>(merged_cycle));
        api.bind_int64(st.get(), 3, static_cast<int64_t>(merged_rebases));
        api.bind_int64(st.get(), 4, static_cast<int64_t>(now_ns));
        if (api.step(st.get()) != SQLITE_DONE) {
            err = std::string("context_epoch: crystal upsert failed: ") + api.errmsg(impl_->db);
            std::string ignored;
            exec_sql(impl_->db, "ROLLBACK;", ignored);
            return false;
        }
    }

    if (rebased) {
        Stmt st;
        if (!prepare(impl_->db,
                     "INSERT INTO crystal_rebase(local_turn, local_cycle, durable_turn,"
                     " durable_cycle, at_ns, reason, sha256) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                     st, err)) {
            std::string ignored;
            exec_sql(impl_->db, "ROLLBACK;", ignored);
            return false;
        }
        const std::string sha =
            crystal_rebase_sha(local_turn, local_cycle, merged_turn, merged_cycle, now_ns);
        api.bind_int64(st.get(), 1, static_cast<int64_t>(local_turn));
        api.bind_int64(st.get(), 2, static_cast<int64_t>(local_cycle));
        api.bind_int64(st.get(), 3, static_cast<int64_t>(merged_turn));
        api.bind_int64(st.get(), 4, static_cast<int64_t>(merged_cycle));
        api.bind_int64(st.get(), 5, static_cast<int64_t>(now_ns));
        bind_text(st.get(), 6, reason);
        bind_text(st.get(), 7, sha);
        if (api.step(st.get()) != SQLITE_DONE) {
            err = std::string("context_epoch: crystal rebase log failed: ") + api.errmsg(impl_->db);
            std::string ignored;
            exec_sql(impl_->db, "ROLLBACK;", ignored);
            return false;
        }
    }

    if (!exec_sql(impl_->db, "COMMIT;", err)) {
        std::string ignored;
        exec_sql(impl_->db, "ROLLBACK;", ignored);
        return false;
    }

    out.turn = merged_turn;
    out.cycle = merged_cycle;
    out.rebase_count = merged_rebases;
    out.updated_ns = now_ns;
    out.rebased = rebased;
    out.reason = std::move(reason);
    return true;
}

bool ContextEpochStore::crystal_epoch(CrystalEpoch& out, std::string& err) const {
    err.clear();
    out = CrystalEpoch{};
    if (!is_open()) {
        err = "context_epoch: store is not open";
        return false;
    }
    const auto& api = Api::get();
    Stmt st;
    if (!prepare(impl_->db,
                 "SELECT turn, cycle, rebase_count, updated_ns FROM crystal_epoch"
                 " WHERE singleton_id = 1",
                 st, err)) {
        return false;
    }
    const int rc = api.step(st.get());
    if (rc == SQLITE_DONE) return true; /* never advanced: zeros */
    if (rc != SQLITE_ROW) {
        err = std::string("context_epoch: crystal read failed: ") + api.errmsg(impl_->db);
        return false;
    }
    out.turn = static_cast<uint64_t>(api.column_int64(st.get(), 0));
    out.cycle = static_cast<uint64_t>(api.column_int64(st.get(), 1));
    out.rebase_count = static_cast<uint64_t>(api.column_int64(st.get(), 2));
    out.updated_ns = static_cast<uint64_t>(api.column_int64(st.get(), 3));
    return true;
}

std::size_t ContextEpochStore::rebase_log_count() const {
    if (!is_open()) return 0;
    const auto& api = Api::get();
    std::string err;
    Stmt st;
    if (!prepare(impl_->db, "SELECT COUNT(*) FROM crystal_rebase", st, err)) return 0;
    if (api.step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(api.column_int64(st.get(), 0));
}

bool ContextEpochStore::rebase_log_at(std::size_t index, CrystalRebase& out) const {
    out = CrystalRebase{};
    if (!is_open()) return false;
    const auto& api = Api::get();
    std::string err;
    Stmt st;
    if (!prepare(impl_->db,
                 "SELECT seq, local_turn, local_cycle, durable_turn, durable_cycle,"
                 " at_ns, reason, sha256 FROM crystal_rebase"
                 " ORDER BY seq ASC LIMIT 1 OFFSET ?1",
                 st, err)) {
        return false;
    }
    api.bind_int64(st.get(), 1, static_cast<int64_t>(index));
    if (api.step(st.get()) != SQLITE_ROW) return false;
    out.seq = static_cast<uint64_t>(api.column_int64(st.get(), 0));
    out.local_turn = static_cast<uint64_t>(api.column_int64(st.get(), 1));
    out.local_cycle = static_cast<uint64_t>(api.column_int64(st.get(), 2));
    out.durable_turn = static_cast<uint64_t>(api.column_int64(st.get(), 3));
    out.durable_cycle = static_cast<uint64_t>(api.column_int64(st.get(), 4));
    out.at_ns = static_cast<uint64_t>(api.column_int64(st.get(), 5));
    out.reason = column_text(st.get(), 6);
    out.sha256 = column_text(st.get(), 7);
    return true;
}

std::size_t ContextEpochStore::crystal_row_count() const {
    if (!is_open()) return 0;
    const auto& api = Api::get();
    std::string err;
    Stmt st;
    if (!prepare(impl_->db, "SELECT COUNT(*) FROM crystal_epoch", st, err)) return 0;
    if (api.step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(api.column_int64(st.get(), 0));
}

bool ContextEpochStore::verify(std::string* why) const {
    if (why) why->clear();
    if (!is_open()) {
        if (why) *why = "store is not open";
        return false;
    }
    const auto& api = Api::get();

    uint64_t floor = 0;
    {
        std::string err;
        Stmt mstmt;
        if (!prepare(impl_->db, "SELECT value FROM meta WHERE key = 'compaction_floor'", mstmt, err)) {
            if (why) *why = err;
            return false;
        }
        if (api.step(mstmt.get()) == SQLITE_ROW) {
            const std::string v = column_text(mstmt.get(), 0);
            try {
                floor = static_cast<uint64_t>(std::stoull(v));
            } catch (...) {
                floor = 0;
            }
        }
    }

    struct Row {
        uint64_t epoch;
        uint64_t parent;
        std::string parent_chain;
        std::string chain;
    };
    std::vector<Row> rows;
    {
        std::string err;
        Stmt stmt;
        if (!prepare(impl_->db,
                     "SELECT epoch, parent, parent_chain, chain_sha256 FROM epochs ORDER BY epoch ASC",
                     stmt, err)) {
            if (why) *why = err;
            return false;
        }
        int rc = api.step(stmt.get());
        while (rc == SQLITE_ROW) {
            Row row;
            row.epoch = static_cast<uint64_t>(api.column_int64(stmt.get(), 0));
            row.parent = static_cast<uint64_t>(api.column_int64(stmt.get(), 1));
            row.parent_chain = column_text(stmt.get(), 2);
            row.chain = column_text(stmt.get(), 3);
            rows.push_back(std::move(row));
            rc = api.step(stmt.get());
        }
    }

    std::set<uint64_t> present;
    for (const auto& r : rows) present.insert(r.epoch);

    for (const auto& row : rows) {
        /* Parent continuity. */
        if (row.parent >= row.epoch) {
            if (why) *why = "epoch " + std::to_string(row.epoch) + ": parent " +
                            std::to_string(row.parent) + " is not an ancestor";
            return false;
        }
        if (row.parent == 0) {
            if (row.parent_chain != kGenesisChain) {
                if (why) *why = "epoch " + std::to_string(row.epoch) +
                                ": genesis parent chain mismatch";
                return false;
            }
        } else if (present.count(row.parent) != 0) {
            const Row* parent_row = nullptr;
            for (const auto& cand : rows) {
                if (cand.epoch == row.parent) { parent_row = &cand; break; }
            }
            if (parent_row == nullptr || parent_row->chain != row.parent_chain) {
                if (why) *why = "epoch " + std::to_string(row.epoch) +
                                ": parent chain does not match epoch " +
                                std::to_string(row.parent);
                return false;
            }
        } else if (row.parent > floor) {
            if (why) *why = "epoch " + std::to_string(row.epoch) + ": parent " +
                            std::to_string(row.parent) + " is missing (not compacted)";
            return false;
        }

        /* Chain digest recomputation from the stored record. */
        EpochRecord rec;
        std::string err;
        if (!get(row.epoch, rec, err)) {
            if (why) *why = "epoch " + std::to_string(row.epoch) + ": " + err;
            return false;
        }
        const std::string recomputed = compute_chain(row.parent_chain, rec);
        if (recomputed != row.chain) {
            if (why) *why = "epoch " + std::to_string(row.epoch) +
                            ": chain mismatch (tampered row)";
            return false;
        }
    }
    return true;
}

std::size_t ContextEpochStore::compact(std::size_t keep_last) {
    if (!is_open()) return 0;
    const auto& api = Api::get();
    std::string err;

    std::set<uint64_t> keep;
    {
        Stmt pinned;
        if (!prepare(impl_->db, "SELECT epoch FROM epochs WHERE pinned = 1", pinned, err)) return 0;
        while (api.step(pinned.get()) == SQLITE_ROW) {
            keep.insert(static_cast<uint64_t>(api.column_int64(pinned.get(), 0)));
        }
    }
    if (keep_last > 0) {
        Stmt recent;
        const std::string sql =
            "SELECT epoch FROM epochs ORDER BY epoch DESC LIMIT " + std::to_string(keep_last);
        if (!prepare(impl_->db, sql.c_str(), recent, err)) return 0;
        while (api.step(recent.get()) == SQLITE_ROW) {
            keep.insert(static_cast<uint64_t>(api.column_int64(recent.get(), 0)));
        }
    }

    std::vector<uint64_t> doomed;
    for (uint64_t e : epoch_numbers()) {
        if (keep.count(e) == 0) doomed.push_back(e);
    }
    if (doomed.empty()) return 0;

    if (!exec_sql(impl_->db, "BEGIN IMMEDIATE;", err)) return 0;
    uint64_t new_floor = 0;
    {
        Stmt del;
        if (!prepare(impl_->db, "DELETE FROM epochs WHERE epoch = ?1", del, err)) {
            exec_sql(impl_->db, "ROLLBACK;", err);
            return 0;
        }
        for (uint64_t e : doomed) {
            api.reset(del.get());
            api.clear_bindings(del.get());
            api.bind_int64(del.get(), 1, static_cast<int64_t>(e));
            if (api.step(del.get()) != SQLITE_DONE) {
                exec_sql(impl_->db, "ROLLBACK;", err);
                return 0;
            }
            new_floor = std::max(new_floor, e);
        }
    }
    {
        Stmt meta;
        if (!prepare(impl_->db,
                     "INSERT INTO meta (key, value) VALUES ('compaction_floor', ?1)"
                     " ON CONFLICT(key) DO UPDATE SET value ="
                     " CASE WHEN CAST(excluded.value AS INTEGER) > CAST(value AS INTEGER)"
                     " THEN excluded.value ELSE value END",
                     meta, err)) {
            exec_sql(impl_->db, "ROLLBACK;", err);
            return 0;
        }
        bind_text(meta.get(), 1, std::to_string(new_floor));
        if (api.step(meta.get()) != SQLITE_DONE) {
            exec_sql(impl_->db, "ROLLBACK;", err);
            return 0;
        }
    }
    if (!exec_sql(impl_->db, "COMMIT;", err)) {
        exec_sql(impl_->db, "ROLLBACK;", err);
        return 0;
    }
    return doomed.size();
}

} // namespace cyber::epoch
