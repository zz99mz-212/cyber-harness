#include "cyber/lane_ownership.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <chrono>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::lanes {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * SQLite helpers (same shape as context_epoch / session_dag)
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
    const char* data = value.empty() ? "" : value.data();
    Api::get().bind_text(stmt, index, data, static_cast<int>(value.size()),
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

bool table_has_column(sqlite3* db, const char* table, const char* column) {
    std::string err;
    Stmt stmt;
    const std::string sql = std::string("PRAGMA table_info(") + table + ")";
    if (!prepare(db, sql.c_str(), stmt, err)) return false;
    const auto& api = Api::get();
    while (api.step(stmt.get()) == SQLITE_ROW) {
        if (column_text(stmt.get(), 1) == column) return true;
    }
    return false;
}

/* Older databases predate the 5-mode AST lock: add the column in place. */
bool migrate_lane_schema(sqlite3* db, std::string& err) {
    if (table_has_column(db, "lanes", "lock_mode")) return true;
    return exec_sql(db, "ALTER TABLE lanes ADD COLUMN lock_mode INTEGER NOT NULL DEFAULT 4;",
                    err);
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

std::vector<std::string> normalize_unique(const std::vector<std::string>& paths) {
    std::vector<std::string> out;
    std::set<std::string> seen;
    for (const std::string& raw : paths) {
        const std::string p = normalize_path(raw);
        if (p.empty()) continue;
        if (seen.insert(p).second) out.push_back(p);
    }
    return out;
}

std::string join_paths(const std::vector<std::string>& paths) {
    std::string out;
    for (std::size_t i = 0; i < paths.size(); ++i) {
        if (i) out.push_back(',');
        out += paths[i];
    }
    return out;
}

const char* const kSchema =
    "CREATE TABLE IF NOT EXISTS lanes ("
    " id TEXT PRIMARY KEY,"
    " owner TEXT NOT NULL,"
    " purpose TEXT NOT NULL,"
    " priority INTEGER NOT NULL DEFAULT 0,"
    " claimed_ns INTEGER NOT NULL,"
    " active INTEGER NOT NULL DEFAULT 1,"
    " released_ns INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS lane_paths ("
    " lane_id TEXT NOT NULL,"
    " path TEXT NOT NULL,"
    " ordinal INTEGER NOT NULL,"
    " PRIMARY KEY(lane_id, path)"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_lane_paths_path ON lane_paths(path);"
    "CREATE TABLE IF NOT EXISTS lane_reservations ("
    " lane_id TEXT PRIMARY KEY,"
    " owner TEXT NOT NULL,"
    " mode INTEGER NOT NULL DEFAULT 4,"
    " priority INTEGER NOT NULL DEFAULT 0,"
    " at_ns INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS lane_reservation_paths ("
    " lane_id TEXT NOT NULL,"
    " path TEXT NOT NULL,"
    " ordinal INTEGER NOT NULL,"
    " PRIMARY KEY(lane_id, path)"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_lane_res_path ON lane_reservation_paths(path);"
    "CREATE TABLE IF NOT EXISTS lane_waits ("
    " waiter TEXT PRIMARY KEY,"
    " blocker TEXT NOT NULL,"
    " mode INTEGER NOT NULL DEFAULT 4,"
    " priority INTEGER NOT NULL DEFAULT 0,"
    " at_ns INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_lane_waits_blocker ON lane_waits(blocker);"
    "CREATE TABLE IF NOT EXISTS lane_ledger ("
    " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " lane_id TEXT NOT NULL,"
    " action TEXT NOT NULL,"
    " owner TEXT NOT NULL,"
    " paths TEXT NOT NULL,"
    " at_ns INTEGER NOT NULL,"
    " detail TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE TRIGGER IF NOT EXISTS lane_ledger_no_update"
    " BEFORE UPDATE ON lane_ledger"
    " BEGIN SELECT RAISE(ABORT, 'lane_ledger is append-only'); END;"
    "CREATE TRIGGER IF NOT EXISTS lane_ledger_no_delete"
    " BEFORE DELETE ON lane_ledger"
    " BEGIN SELECT RAISE(ABORT, 'lane_ledger is append-only'); END;";

std::vector<std::string> load_paths(sqlite3* db, std::string_view lane_id) {
    std::vector<std::string> paths;
    std::string err;
    Stmt stmt;
    if (!prepare(db, "SELECT path FROM lane_paths WHERE lane_id=?1 ORDER BY ordinal ASC",
                 stmt, err)) {
        return paths;
    }
    bind_text(stmt.get(), 1, lane_id);
    const auto& api = Api::get();
    while (api.step(stmt.get()) == SQLITE_ROW) paths.push_back(column_text(stmt.get(), 0));
    return paths;
}

std::vector<std::string> load_reservation_paths(sqlite3* db, std::string_view lane_id) {
    std::vector<std::string> paths;
    std::string err;
    Stmt stmt;
    if (!prepare(db,
                 "SELECT path FROM lane_reservation_paths WHERE lane_id=?1"
                 " ORDER BY ordinal ASC",
                 stmt, err)) {
        return paths;
    }
    bind_text(stmt.get(), 1, lane_id);
    const auto& api = Api::get();
    while (api.step(stmt.get()) == SQLITE_ROW) paths.push_back(column_text(stmt.get(), 0));
    return paths;
}

bool row_exists(sqlite3* db, const char* sql, std::string_view key) {
    Stmt stmt;
    std::string err;
    if (!prepare(db, sql, stmt, err)) return false;
    bind_text(stmt.get(), 1, key);
    return Api::get().step(stmt.get()) == SQLITE_ROW;
}

bool lane_is_active(sqlite3* db, std::string_view lane_id) {
    return row_exists(db, "SELECT 1 FROM lanes WHERE id=?1 AND active=1", lane_id);
}

bool reservation_exists(sqlite3* db, std::string_view lane_id) {
    return row_exists(db, "SELECT 1 FROM lane_reservations WHERE lane_id=?1", lane_id);
}

void append_ledger(sqlite3* db, std::string_view lane_id, std::string_view action,
                   std::string_view owner, std::string_view paths, std::string_view detail,
                   uint64_t at_ns) {
    std::string err;
    Stmt stmt;
    if (!prepare(db,
                 "INSERT INTO lane_ledger(lane_id, action, owner, paths, at_ns, detail)"
                 " VALUES(?1,?2,?3,?4,?5,?6)",
                 stmt, err)) {
        throw std::runtime_error("LaneControl ledger prepare failed: " + err);
    }
    bind_text(stmt.get(), 1, lane_id);
    bind_text(stmt.get(), 2, action);
    bind_text(stmt.get(), 3, owner);
    bind_text(stmt.get(), 4, paths);
    Api::get().bind_int64(stmt.get(), 5, static_cast<int64_t>(at_ns));
    bind_text(stmt.get(), 6, detail);
    if (Api::get().step(stmt.get()) != SQLITE_DONE) {
        throw std::runtime_error("LaneControl ledger insert failed");
    }
}

} // namespace

/* ---------------------------------------------------------------------------
 * Path algebra (lexical only; the filesystem is never touched)
 * ------------------------------------------------------------------------- */

std::string normalize_path(std::string_view path) {
    const bool absolute = !path.empty() && path.front() == '/';
    std::vector<std::string> parts;
    std::size_t pos = 0;
    while (pos <= path.size()) {
        const std::size_t slash = path.find('/', pos);
        const std::size_t end = slash == std::string_view::npos ? path.size() : slash;
        const std::string_view comp = path.substr(pos, end - pos);
        if (!comp.empty() && comp != ".") {
            if (comp == "..") {
                if (!parts.empty() && parts.back() != "..") {
                    parts.pop_back();
                } else if (!absolute) {
                    parts.emplace_back("..");
                }
            } else {
                parts.emplace_back(comp);
            }
        }
        if (slash == std::string_view::npos) break;
        pos = slash + 1;
    }

    std::string out;
    if (absolute) out.push_back('/');
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i) out.push_back('/');
        out += parts[i];
    }
    if (out.empty() && absolute) return "/";
    return out;
}

bool paths_overlap(std::string_view a, std::string_view b) {
    if (a.empty() || b.empty()) return false;
    if (a == b) return true;
    auto prefix_of = [](std::string_view longer, std::string_view shorter) {
        return longer.size() > shorter.size() &&
               longer.compare(0, shorter.size(), shorter) == 0 &&
               longer[shorter.size()] == '/';
    };
    return prefix_of(a, b) || prefix_of(b, a);
}

const char* ast_lock_mode_name(AstLockMode mode) noexcept {
    switch (mode) {
        case AstLockMode::IX: return "IX";
        case AstLockMode::S_READ: return "S-READ";
        case AstLockMode::S_SIG: return "S-SIG";
        case AstLockMode::X_BODY: return "X-BODY";
        case AstLockMode::X: return "X";
    }
    return "X";
}

std::optional<AstLockMode> parse_ast_lock_mode(std::string_view name) noexcept {
    std::string norm;
    norm.reserve(name.size());
    for (char c : name) {
        if (c == '_') c = '-';
        if (c == '-') { norm.push_back('-'); continue; }
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        norm.push_back(c);
    }
    if (norm == "IX") return AstLockMode::IX;
    if (norm == "S-READ") return AstLockMode::S_READ;
    if (norm == "S-SIG") return AstLockMode::S_SIG;
    if (norm == "X-BODY") return AstLockMode::X_BODY;
    if (norm == "X") return AstLockMode::X;
    return std::nullopt;
}

/* ---------------------------------------------------------------------------
 * Impl
 * ------------------------------------------------------------------------- */

struct LaneControl::Impl {
    sqlite3* db = nullptr;
    std::string path;
};

LaneControl::LaneControl(const std::string& db_path) {
    const auto& api = Api::get();
    sqlite3* db = nullptr;
    const int rc = api.open_v2(db_path.c_str(), &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                              nullptr);
    if (rc != SQLITE_OK || db == nullptr) {
        const std::string msg = db ? std::string(api.errmsg(db)) : std::string("open failed");
        if (db) api.close_v2(db);
        throw std::runtime_error("LaneControl open failed: " + msg);
    }
    api.busy_timeout(db, 5000);

    auto impl = std::make_unique<Impl>();
    impl->db = db;
    impl->path = db_path;
    impl_ = std::move(impl);

    std::string err;
    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(db, "PRAGMA synchronous=FULL;", err) ||
        !exec_sql(db, "PRAGMA foreign_keys=ON;", err) ||
        !exec_sql(db, kSchema, err) || !migrate_lane_schema(db, err)) {
        impl_->db = nullptr;
        api.close_v2(db);
        impl_.reset();
        throw std::runtime_error("LaneControl schema failed: " + err);
    }
}

LaneControl::~LaneControl() {
    if (impl_ && impl_->db) {
        Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
}

LaneControl::LaneControl(LaneControl&&) noexcept = default;
LaneControl& LaneControl::operator=(LaneControl&&) noexcept = default;

bool LaneControl::is_open() const { return impl_ && impl_->db != nullptr; }

const std::string& LaneControl::path() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->path : empty;
}

const char* LaneControl::schema_sql() noexcept { return kSchema; }

ClaimResult LaneControl::claim(std::string_view lane_id, std::string_view owner,
                               std::string_view purpose,
                               const std::vector<std::string>& paths, int priority,
                               AstLockMode mode) {
    if (!is_open()) throw std::runtime_error("LaneControl: store is not open");

    ClaimResult result;
    result.lane.id = std::string(lane_id);
    result.lane.owner = std::string(owner);
    result.lane.purpose = std::string(purpose);
    result.lane.priority = priority;
    result.lane.lock_mode = mode;

    if (lane_id.empty()) {
        result.reason = "empty-lane-id";
        return result;
    }
    if (owner.empty()) {
        result.reason = "empty-owner";
        return result;
    }

    std::vector<std::string> normalized;
    std::set<std::string> seen;
    for (const std::string& raw : paths) {
        const std::string p = normalize_path(raw);
        if (p.empty()) continue;
        if (seen.insert(p).second) normalized.push_back(p);
    }
    result.lane.paths = normalized;
    if (normalized.empty()) {
        result.reason = "no-paths";
        return result;
    }

    sqlite3* db = impl_->db;
    const auto& api = Api::get();
    const uint64_t now = cyber::core::now_ns();
    result.lane.claimed_ns = now;

    std::string err;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) {
        throw std::runtime_error("LaneControl::claim begin failed: " + err);
    }
    auto rollback = [&]() { std::string ignored; exec_sql(db, "ROLLBACK;", ignored); };

    /* Same id already active? An inactive row is reclaimed, not duplicated. */
    bool reclaim = false;
    {
        Stmt stmt;
        if (!prepare(db, "SELECT active FROM lanes WHERE id=?1", stmt, err)) {
            rollback();
            throw std::runtime_error("LaneControl::claim id check failed: " + err);
        }
        bind_text(stmt.get(), 1, lane_id);
        const int rc = api.step(stmt.get());
        if (rc == SQLITE_ROW) {
            if (api.column_int(stmt.get(), 0) != 0) {
                append_ledger(db, lane_id, "claim-refused", owner, join_paths(normalized),
                              "reason=lane-exists", now);
                std::string commit_err;
                exec_sql(db, "COMMIT;", commit_err);
                result.reason = "lane-exists";
                return result;
            }
            reclaim = true;
        } else if (rc != SQLITE_DONE) {
            rollback();
            throw std::runtime_error("LaneControl::claim id read failed");
        }
    }

    /* Overlap against every active lane path, filtered by AST lock mode:
     * S-SIG + X-BODY share a path; X excludes everything (including itself). */
    {
        Stmt stmt;
        if (!prepare(db,
                     "SELECT l.id, l.owner, p.path, l.lock_mode FROM lanes l"
                     " JOIN lane_paths p ON p.lane_id = l.id"
                     " WHERE l.active=1 ORDER BY l.id ASC, p.ordinal ASC",
                     stmt, err)) {
            rollback();
            throw std::runtime_error("LaneControl::claim overlap query failed: " + err);
        }

        std::set<std::pair<std::string, std::string>> reported;
        int rc = 0;
        while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
            const std::string existing_id = column_text(stmt.get(), 0);
            const std::string existing_owner = column_text(stmt.get(), 1);
            const std::string existing_path = column_text(stmt.get(), 2);
            const auto existing_mode =
                static_cast<AstLockMode>(api.column_int(stmt.get(), 3));
            if (ast_locks_compatible(mode, existing_mode)) continue;
            for (const std::string& want : normalized) {
                if (paths_overlap(want, existing_path) &&
                    reported.insert({existing_path, existing_owner}).second) {
                    result.conflicts.push_back(existing_path);
                    result.conflict_owners.push_back(existing_owner);
                    result.conflict_lanes.push_back(existing_id);
                }
            }
        }
        if (rc != SQLITE_DONE) {
            rollback();
            throw std::runtime_error("LaneControl::claim overlap read failed");
        }
    }

    if (!result.conflicts.empty()) {
        std::string detail = "reason=overlap;mode=" + std::string(ast_lock_mode_name(mode));
        for (std::size_t i = 0; i < result.conflicts.size(); ++i) {
            detail += ";conflict=";
            detail += result.conflict_owners[i];
            detail += ":";
            detail += result.conflicts[i];
        }
        append_ledger(db, lane_id, "claim-refused", owner, join_paths(normalized), detail, now);
        if (!exec_sql(db, "COMMIT;", err)) {
            throw std::runtime_error("LaneControl::claim refusal commit failed: " + err);
        }
        result.reason = "overlap";
        result.lane.claimed_ns = 0;
        return result;
    }

    /* Priority reservation fences: a pending reservation of >= priority with
     * an incompatible mode blocks a newcomer so a shared-reader stream cannot
     * starve an exclusive macro-refactor. A strictly higher priority barges. */
    {
        Stmt stmt;
        if (!prepare(db,
                     "SELECT r.lane_id, r.owner, p.path, r.priority, r.at_ns, r.mode"
                     " FROM lane_reservations r"
                     " JOIN lane_reservation_paths p ON p.lane_id = r.lane_id"
                     " ORDER BY r.priority DESC, r.at_ns ASC, r.lane_id ASC",
                     stmt, err)) {
            rollback();
            throw std::runtime_error("LaneControl::claim fence query failed: " + err);
        }
        std::set<std::pair<std::string, std::string>> reported;
        int rc = 0;
        while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
            const std::string res_id = column_text(stmt.get(), 0);
            if (res_id == lane_id) continue;
            const std::string res_owner = column_text(stmt.get(), 1);
            const std::string res_path = column_text(stmt.get(), 2);
            const int res_priority = api.column_int(stmt.get(), 3);
            const auto res_at = static_cast<uint64_t>(api.column_int64(stmt.get(), 4));
            const auto res_mode = static_cast<AstLockMode>(api.column_int(stmt.get(), 5));
            if (ast_locks_compatible(mode, res_mode)) continue;
            const bool fences = res_priority > priority ||
                                (res_priority == priority && res_at <= now);
            if (!fences) continue;
            for (const std::string& want : normalized) {
                if (paths_overlap(want, res_path) &&
                    reported.insert({res_path, res_owner}).second) {
                    result.conflicts.push_back(res_path);
                    result.conflict_owners.push_back(res_owner);
                    result.conflict_lanes.push_back(res_id);
                }
            }
        }
        if (rc != SQLITE_DONE) {
            rollback();
            throw std::runtime_error("LaneControl::claim fence read failed");
        }
    }

    if (!result.conflicts.empty()) {
        std::string detail = "reason=reservation-fence;mode=" +
                             std::string(ast_lock_mode_name(mode));
        for (std::size_t i = 0; i < result.conflicts.size(); ++i) {
            detail += ";fence=";
            detail += result.conflict_lanes[i];
            detail += ":";
            detail += result.conflict_owners[i];
            detail += ":";
            detail += result.conflicts[i];
        }
        append_ledger(db, lane_id, "claim-refused", owner, join_paths(normalized), detail, now);
        if (!exec_sql(db, "COMMIT;", err)) {
            throw std::runtime_error("LaneControl::claim refusal commit failed: " + err);
        }
        result.reason = "reservation-fence";
        result.lane.claimed_ns = 0;
        return result;
    }

    if (reclaim) {
        {
            Stmt del;
            if (!prepare(db, "DELETE FROM lane_paths WHERE lane_id=?1", del, err)) {
                rollback();
                throw std::runtime_error("LaneControl::reclaim path delete failed: " + err);
            }
            bind_text(del.get(), 1, lane_id);
            if (api.step(del.get()) != SQLITE_DONE) {
                rollback();
                throw std::runtime_error("LaneControl::reclaim path delete failed");
            }
        }
        Stmt stmt;
        if (!prepare(db,
                     "UPDATE lanes SET owner=?1, purpose=?2, priority=?3, claimed_ns=?4,"
                     " active=1, released_ns=0, lock_mode=?6 WHERE id=?5",
                     stmt, err)) {
            rollback();
            throw std::runtime_error("LaneControl::reclaim update prepare failed: " + err);
        }
        bind_text(stmt.get(), 1, owner);
        bind_text(stmt.get(), 2, purpose);
        api.bind_int(stmt.get(), 3, priority);
        api.bind_int64(stmt.get(), 4, static_cast<int64_t>(now));
        bind_text(stmt.get(), 5, lane_id);
        api.bind_int(stmt.get(), 6, static_cast<int>(mode));
        if (api.step(stmt.get()) != SQLITE_DONE) {
            rollback();
            throw std::runtime_error("LaneControl::reclaim update failed");
        }
    } else {
        Stmt stmt;
        if (!prepare(db,
                     "INSERT INTO lanes(id, owner, purpose, priority, claimed_ns, active,"
                     " released_ns, lock_mode) VALUES(?1,?2,?3,?4,?5,1,0,?6)",
                     stmt, err)) {
            rollback();
            throw std::runtime_error("LaneControl::claim insert prepare failed: " + err);
        }
        bind_text(stmt.get(), 1, lane_id);
        bind_text(stmt.get(), 2, owner);
        bind_text(stmt.get(), 3, purpose);
        api.bind_int(stmt.get(), 4, priority);
        api.bind_int64(stmt.get(), 5, static_cast<int64_t>(now));
        api.bind_int(stmt.get(), 6, static_cast<int>(mode));
        if (api.step(stmt.get()) != SQLITE_DONE) {
            const std::string msg = api.errmsg(db);
            rollback();
            throw std::runtime_error("LaneControl::claim insert failed: " + msg);
        }
    }
    for (std::size_t i = 0; i < normalized.size(); ++i) {
        Stmt stmt;
        if (!prepare(db,
                     "INSERT INTO lane_paths(lane_id, path, ordinal) VALUES(?1,?2,?3)",
                     stmt, err)) {
            rollback();
            throw std::runtime_error("LaneControl::claim path prepare failed: " + err);
        }
        bind_text(stmt.get(), 1, lane_id);
        bind_text(stmt.get(), 2, normalized[i]);
        api.bind_int(stmt.get(), 3, static_cast<int>(i));
        if (api.step(stmt.get()) != SQLITE_DONE) {
            rollback();
            throw std::runtime_error("LaneControl::claim path insert failed");
        }
    }
    /* A granted lane consumes its own reservation fence. */
    {
        Stmt del;
        if (!prepare(db, "DELETE FROM lane_reservation_paths WHERE lane_id=?1", del, err)) {
            rollback();
            throw std::runtime_error("LaneControl::claim reservation path delete failed: " + err);
        }
        bind_text(del.get(), 1, lane_id);
        if (api.step(del.get()) != SQLITE_DONE) {
            rollback();
            throw std::runtime_error("LaneControl::claim reservation path delete failed");
        }
        del = Stmt();
        if (!prepare(db, "DELETE FROM lane_reservations WHERE lane_id=?1", del, err)) {
            rollback();
            throw std::runtime_error("LaneControl::claim reservation delete failed: " + err);
        }
        bind_text(del.get(), 1, lane_id);
        if (api.step(del.get()) != SQLITE_DONE) {
            rollback();
            throw std::runtime_error("LaneControl::claim reservation delete failed");
        }
    }
    append_ledger(db, lane_id, reclaim ? "reclaim" : "claim", owner, join_paths(normalized),
                  "priority=" + std::to_string(priority) +
                      ";mode=" + ast_lock_mode_name(mode),
                  now);

    if (!exec_sql(db, "COMMIT;", err)) {
        throw std::runtime_error("LaneControl::claim commit failed: " + err);
    }
    result.granted = true;
    result.reason = "granted";
    return result;
}

bool LaneControl::release(std::string_view lane_id) {
    if (!is_open()) return false;
    sqlite3* db = impl_->db;
    const auto& api = Api::get();
    const uint64_t now = cyber::core::now_ns();

    std::string err;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) return false;

    std::string owner;
    {
        Stmt stmt;
        if (!prepare(db, "SELECT owner FROM lanes WHERE id=?1 AND active=1", stmt, err)) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
        bind_text(stmt.get(), 1, lane_id);
        if (api.step(stmt.get()) != SQLITE_ROW) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
        owner = column_text(stmt.get(), 0);
    }
    const std::vector<std::string> paths = load_paths(db, lane_id);

    {
        Stmt stmt;
        if (!prepare(db,
                     "UPDATE lanes SET active=0, released_ns=?1 WHERE id=?2 AND active=1",
                     stmt, err)) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
        api.bind_int64(stmt.get(), 1, static_cast<int64_t>(now));
        bind_text(stmt.get(), 2, lane_id);
        if (api.step(stmt.get()) != SQLITE_DONE || api.changes(db) != 1) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
    }
    /* A released lane can no longer be a wait-for endpoint. */
    {
        Stmt del;
        if (!prepare(db, "DELETE FROM lane_waits WHERE waiter=?1 OR blocker=?1", del, err)) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
        bind_text(del.get(), 1, lane_id);
        if (api.step(del.get()) != SQLITE_DONE) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
    }
    append_ledger(db, lane_id, "release", owner, join_paths(paths), "", now);
    if (!exec_sql(db, "COMMIT;", err)) return false;
    return true;
}

bool LaneControl::steer(std::string_view lane_id, std::string_view new_owner, int priority) {
    if (!is_open()) return false;
    if (new_owner.empty()) return false;
    sqlite3* db = impl_->db;
    const auto& api = Api::get();
    const uint64_t now = cyber::core::now_ns();

    std::string err;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) return false;

    std::string old_owner;
    int old_priority = 0;
    {
        Stmt stmt;
        if (!prepare(db, "SELECT owner, priority FROM lanes WHERE id=?1 AND active=1",
                     stmt, err)) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
        bind_text(stmt.get(), 1, lane_id);
        if (api.step(stmt.get()) != SQLITE_ROW) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
        old_owner = column_text(stmt.get(), 0);
        old_priority = api.column_int(stmt.get(), 1);
    }
    const std::vector<std::string> paths = load_paths(db, lane_id);

    {
        Stmt stmt;
        if (!prepare(db, "UPDATE lanes SET owner=?1, priority=?2 WHERE id=?3 AND active=1",
                     stmt, err)) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
        bind_text(stmt.get(), 1, new_owner);
        api.bind_int(stmt.get(), 2, priority);
        bind_text(stmt.get(), 3, lane_id);
        if (api.step(stmt.get()) != SQLITE_DONE || api.changes(db) != 1) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            return false;
        }
    }
    const std::string detail = "from=" + old_owner + ";priority=" +
                               std::to_string(old_priority) + "->" + std::to_string(priority);
    append_ledger(db, lane_id, "steer", new_owner, join_paths(paths), detail, now);
    if (!exec_sql(db, "COMMIT;", err)) return false;
    return true;
}

std::optional<Lane> LaneControl::check(std::string_view path) const {
    if (!is_open()) return std::nullopt;
    const std::string want = normalize_path(path);
    if (want.empty()) return std::nullopt;

    for (const Lane& lane : active()) {
        for (const std::string& owned : lane.paths) {
            if (paths_overlap(want, owned)) return lane;
        }
    }
    return std::nullopt;
}

std::optional<Lane> LaneControl::get(std::string_view lane_id) const {
    if (!is_open()) return std::nullopt;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "SELECT id, owner, purpose, claimed_ns, priority, lock_mode FROM lanes"
                 " WHERE id=?1 AND active=1",
                 stmt, err)) {
        return std::nullopt;
    }
    bind_text(stmt.get(), 1, lane_id);
    if (api.step(stmt.get()) != SQLITE_ROW) return std::nullopt;
    Lane lane;
    lane.id = column_text(stmt.get(), 0);
    lane.owner = column_text(stmt.get(), 1);
    lane.purpose = column_text(stmt.get(), 2);
    lane.claimed_ns = static_cast<uint64_t>(api.column_int64(stmt.get(), 3));
    lane.priority = api.column_int(stmt.get(), 4);
    lane.lock_mode = static_cast<AstLockMode>(api.column_int(stmt.get(), 5));
    stmt = Stmt();
    lane.paths = load_paths(impl_->db, lane.id);
    return lane;
}

std::vector<Lane> LaneControl::active() const {
    std::vector<Lane> out;
    if (!is_open()) return out;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "SELECT id, owner, purpose, claimed_ns, priority, lock_mode FROM lanes"
                 " WHERE active=1 ORDER BY priority DESC, claimed_ns ASC, id ASC",
                 stmt, err)) {
        return out;
    }
    std::vector<Lane> rows;
    int rc = 0;
    while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
        Lane lane;
        lane.id = column_text(stmt.get(), 0);
        lane.owner = column_text(stmt.get(), 1);
        lane.purpose = column_text(stmt.get(), 2);
        lane.claimed_ns = static_cast<uint64_t>(api.column_int64(stmt.get(), 3));
        lane.priority = api.column_int(stmt.get(), 4);
        lane.lock_mode = static_cast<AstLockMode>(api.column_int(stmt.get(), 5));
        rows.push_back(std::move(lane));
    }
    for (Lane& lane : rows) {
        lane.paths = load_paths(impl_->db, lane.id);
        out.push_back(std::move(lane));
    }
    return out;
}

std::vector<LedgerEntry> LaneControl::ledger() const {
    std::vector<LedgerEntry> out;
    if (!is_open()) return out;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "SELECT seq, lane_id, action, owner, paths, at_ns, detail"
                 " FROM lane_ledger ORDER BY seq ASC",
                 stmt, err)) {
        return out;
    }
    int rc = 0;
    while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
        LedgerEntry e;
        e.seq = static_cast<uint64_t>(api.column_int64(stmt.get(), 0));
        e.lane_id = column_text(stmt.get(), 1);
        e.action = column_text(stmt.get(), 2);
        e.owner = column_text(stmt.get(), 3);
        e.paths = column_text(stmt.get(), 4);
        e.at_ns = static_cast<uint64_t>(api.column_int64(stmt.get(), 5));
        e.detail = column_text(stmt.get(), 6);
        out.push_back(std::move(e));
    }
    return out;
}

std::string LaneControl::ledger_receipt() const {
    if (!is_open()) return {};
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "SELECT seq, lane_id, action, owner, paths, at_ns, detail"
                 " FROM lane_ledger ORDER BY seq ASC",
                 stmt, err)) {
        return {};
    }
    std::string canonical = "lane-ledger-receipt-v1\n";
    int rc = 0;
    while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
        canonical += field("seq", std::to_string(api.column_int64(stmt.get(), 0)));
        canonical += field("lane_id", column_text(stmt.get(), 1));
        canonical += field("action", column_text(stmt.get(), 2));
        canonical += field("owner", column_text(stmt.get(), 3));
        canonical += field("paths", column_text(stmt.get(), 4));
        canonical += field("at_ns", std::to_string(api.column_int64(stmt.get(), 5)));
        canonical += field("detail", column_text(stmt.get(), 6));
    }
    if (rc != SQLITE_DONE) return {};
    return cyber::core::sha256_hex(canonical);
}

/* ---------------------------------------------------------------------------
 * Priority reservation fences
 * ------------------------------------------------------------------------- */

bool LaneControl::reserve(const AstLockRequest& request) {
    if (!is_open() || request.lane_id.empty() || request.owner.empty()) return false;
    const std::vector<std::string> normalized = normalize_unique(request.paths);
    if (normalized.empty()) return false;

    sqlite3* db = impl_->db;
    const auto& api = Api::get();
    const uint64_t now = cyber::core::now_ns();
    std::string err;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) return false;
    auto fail = [&]() { std::string ignored; exec_sql(db, "ROLLBACK;", ignored); return false; };

    {
        Stmt stmt;
        if (!prepare(db,
                     "INSERT OR REPLACE INTO lane_reservations(lane_id, owner, mode, priority,"
                     " at_ns) VALUES(?1,?2,?3,?4,?5)",
                     stmt, err)) {
            return fail();
        }
        bind_text(stmt.get(), 1, request.lane_id);
        bind_text(stmt.get(), 2, request.owner);
        api.bind_int(stmt.get(), 3, static_cast<int>(request.mode));
        api.bind_int(stmt.get(), 4, request.priority);
        api.bind_int64(stmt.get(), 5, static_cast<int64_t>(now));
        if (api.step(stmt.get()) != SQLITE_DONE) return fail();
    }
    {
        Stmt del;
        if (!prepare(db, "DELETE FROM lane_reservation_paths WHERE lane_id=?1", del, err)) {
            return fail();
        }
        bind_text(del.get(), 1, request.lane_id);
        if (api.step(del.get()) != SQLITE_DONE) return fail();
    }
    for (std::size_t i = 0; i < normalized.size(); ++i) {
        Stmt stmt;
        if (!prepare(db,
                     "INSERT INTO lane_reservation_paths(lane_id, path, ordinal)"
                     " VALUES(?1,?2,?3)",
                     stmt, err)) {
            return fail();
        }
        bind_text(stmt.get(), 1, request.lane_id);
        bind_text(stmt.get(), 2, normalized[i]);
        api.bind_int(stmt.get(), 3, static_cast<int>(i));
        if (api.step(stmt.get()) != SQLITE_DONE) return fail();
    }
    append_ledger(db, request.lane_id, "reserve", request.owner, join_paths(normalized),
                  "priority=" + std::to_string(request.priority) +
                      ";mode=" + ast_lock_mode_name(request.mode),
                  now);
    if (!exec_sql(db, "COMMIT;", err)) return false;
    return true;
}

bool LaneControl::cancel_reservation(std::string_view lane_id) {
    if (!is_open()) return false;
    sqlite3* db = impl_->db;
    const auto& api = Api::get();
    const uint64_t now = cyber::core::now_ns();
    std::string err;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) return false;
    auto fail = [&]() { std::string ignored; exec_sql(db, "ROLLBACK;", ignored); return false; };

    std::string owner;
    {
        Stmt stmt;
        if (!prepare(db, "SELECT owner FROM lane_reservations WHERE lane_id=?1", stmt, err)) {
            return fail();
        }
        bind_text(stmt.get(), 1, lane_id);
        if (api.step(stmt.get()) != SQLITE_ROW) return fail();
        owner = column_text(stmt.get(), 0);
    }
    const std::vector<std::string> paths = load_reservation_paths(db, lane_id);
    {
        Stmt del;
        if (!prepare(db, "DELETE FROM lane_reservation_paths WHERE lane_id=?1", del, err)) {
            return fail();
        }
        bind_text(del.get(), 1, lane_id);
        if (api.step(del.get()) != SQLITE_DONE) return fail();
        del = Stmt();
        if (!prepare(db, "DELETE FROM lane_reservations WHERE lane_id=?1", del, err)) {
            return fail();
        }
        bind_text(del.get(), 1, lane_id);
        if (api.step(del.get()) != SQLITE_DONE) return fail();
    }
    append_ledger(db, lane_id, "reserve-cancel", owner, join_paths(paths), "", now);
    if (!exec_sql(db, "COMMIT;", err)) return false;
    return true;
}

std::optional<Lane> LaneControl::reservation(std::string_view lane_id) const {
    if (!is_open()) return std::nullopt;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "SELECT lane_id, owner, mode, priority, at_ns FROM lane_reservations"
                 " WHERE lane_id=?1",
                 stmt, err)) {
        return std::nullopt;
    }
    bind_text(stmt.get(), 1, lane_id);
    if (api.step(stmt.get()) != SQLITE_ROW) return std::nullopt;
    Lane lane;
    lane.id = column_text(stmt.get(), 0);
    lane.owner = column_text(stmt.get(), 1);
    lane.lock_mode = static_cast<AstLockMode>(api.column_int(stmt.get(), 2));
    lane.priority = api.column_int(stmt.get(), 3);
    lane.claimed_ns = static_cast<uint64_t>(api.column_int64(stmt.get(), 4));
    lane.purpose = "reservation";
    stmt = Stmt();
    lane.paths = load_reservation_paths(impl_->db, lane.id);
    return lane;
}

/* ---------------------------------------------------------------------------
 * Wait-for graph: O(V+E) cycle detection
 * ------------------------------------------------------------------------- */

WaitResult LaneControl::register_wait(std::string_view waiter, std::string_view blocker) {
    WaitResult result;
    if (!is_open()) {
        result.reason = "closed";
        return result;
    }
    if (waiter.empty() || blocker.empty()) {
        result.reason = "empty-node";
        return result;
    }
    sqlite3* db = impl_->db;
    const auto& api = Api::get();
    const uint64_t now = cyber::core::now_ns();
    std::string err;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) {
        result.reason = "busy";
        return result;
    }
    {
        Stmt stmt;
        if (!prepare(db,
                     "INSERT OR REPLACE INTO lane_waits(waiter, blocker, mode, priority, at_ns)"
                     " VALUES(?1,?2,?3,?4,?5)",
                     stmt, err)) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            result.reason = "prepare-failed";
            return result;
        }
        bind_text(stmt.get(), 1, waiter);
        bind_text(stmt.get(), 2, blocker);
        api.bind_int(stmt.get(), 3, static_cast<int>(AstLockMode::X));
        api.bind_int(stmt.get(), 4, 0);
        api.bind_int64(stmt.get(), 5, static_cast<int64_t>(now));
        if (api.step(stmt.get()) != SQLITE_DONE) {
            std::string ignored; exec_sql(db, "ROLLBACK;", ignored);
            result.reason = "insert-failed";
            return result;
        }
    }
    if (!exec_sql(db, "COMMIT;", err)) {
        result.reason = "commit-failed";
        return result;
    }
    result.cycle = wait_cycle();
    result.deadlock = !result.cycle.empty();
    result.reason = result.deadlock ? "deadlock" : "waiting";
    return result;
}

bool LaneControl::clear_wait(std::string_view waiter) {
    if (!is_open() || waiter.empty()) return false;
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db, "DELETE FROM lane_waits WHERE waiter=?1", stmt, err)) return false;
    bind_text(stmt.get(), 1, waiter);
    if (Api::get().step(stmt.get()) != SQLITE_DONE) return false;
    return Api::get().changes(impl_->db) == 1;
}

std::vector<std::string> LaneControl::wait_cycle() const {
    std::vector<std::string> cycle;
    if (!is_open()) return cycle;

    /* Functional wait-for graph (waiter PK -> blocker). V nodes, E <= V edges,
     * stored in SQLite; the DFS below is O(V+E) expected with hash maps. */
    std::unordered_map<std::string, std::string> edges;
    {
        const auto& api = Api::get();
        std::string err;
        Stmt stmt;
        if (!prepare(impl_->db, "SELECT waiter, blocker FROM lane_waits", stmt, err)) {
            return cycle;
        }
        int rc = 0;
        while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
            edges[column_text(stmt.get(), 0)] = column_text(stmt.get(), 1);
        }
        if (rc != SQLITE_DONE) return cycle;
    }

    std::vector<std::string> nodes;
    nodes.reserve(edges.size() * 2);
    for (const auto& [node, blocker] : edges) {
        nodes.push_back(node);
        nodes.push_back(blocker);
    }
    std::unordered_map<std::string, uint8_t> color; /* 0 white, 1 gray, 2 black */
    for (const std::string& node : nodes) color.emplace(node, 0);

    std::vector<std::string> stack;
    for (const std::string& start : nodes) {
        if (color[start] != 0) continue;
        stack.clear();
        stack.push_back(start);
        while (!stack.empty()) {
            const std::string top = stack.back();
            if (color[top] == 0) color[top] = 1;
            const auto it = edges.find(top);
            if (it != edges.end()) {
                const std::string& next = it->second;
                if (color[next] == 0) {
                    stack.push_back(next);
                    continue;
                }
                if (color[next] == 1) {
                    const auto pos = std::find(stack.begin(), stack.end(), next);
                    cycle.assign(pos, stack.end());
                    cycle.push_back(next);
                    return cycle;
                }
            }
            color[top] = 2;
            stack.pop_back();
        }
    }
    return cycle;
}

/* ---------------------------------------------------------------------------
 * Bounded blocking acquire (deadlock-aware, never a hang)
 * ------------------------------------------------------------------------- */

ClaimResult LaneControl::acquire_wait(const AstLockRequest& request, uint64_t timeout_ns) {
    ClaimResult result = claim(request.lane_id, request.owner, request.purpose,
                               request.paths, request.priority, request.mode);
    if (result.granted || timeout_ns == 0) {
        clear_wait(request.lane_id);
        return result;
    }
    if (result.reason != "overlap" && result.reason != "reservation-fence") return result;

    const uint64_t start = cyber::core::now_ns();
    for (;;) {
        const std::string blocker =
            result.conflict_lanes.empty() ? std::string() : result.conflict_lanes.front();
        if (!blocker.empty()) {
            const WaitResult wait = register_wait(request.lane_id, blocker);
            if (wait.deadlock) {
                clear_wait(request.lane_id);
                result.reason = "deadlock";
                result.wait_cycle = wait.cycle;
                return result;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        if (cyber::core::now_ns() - start >= timeout_ns) {
            clear_wait(request.lane_id);
            result.reason = "timeout";
            return result;
        }
        /* Only re-attempt the (ledger-writing) claim once every recorded
         * blocker is gone; otherwise keep polling the wait-for graph. */
        bool blocked = false;
        for (const std::string& id : result.conflict_lanes) {
            if (id.empty()) continue;
            if (lane_is_active(impl_->db, id) || reservation_exists(impl_->db, id)) {
                blocked = true;
                break;
            }
        }
        if (blocked) continue;
        ClaimResult retry = claim(request.lane_id, request.owner, request.purpose,
                                  request.paths, request.priority, request.mode);
        if (retry.granted) {
            clear_wait(request.lane_id);
            return retry;
        }
        if (retry.reason != "overlap" && retry.reason != "reservation-fence") {
            clear_wait(request.lane_id);
            return retry;
        }
        result = std::move(retry);
    }
}

} // namespace cyber::lanes
