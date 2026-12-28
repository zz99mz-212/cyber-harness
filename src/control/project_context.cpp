#include "cyber/project_context.hpp"

/*
 * ProjectRegistry keeps its cycle/SLA state in the header, but the durable
 * W10 portfolio store lives here: .cyber/portfolio.db is a single-writer
 * SQLite database (WAL, synchronous=FULL) whose rows are keyed by project_id,
 * so two projects can never read or overwrite each other's counters.
 *
 * Durability contract: `cycles_used` and `sla_deadline_ns` are written on
 * every mutation and reloaded by ProjectRegistry::open() after an `rc=42`
 * restart.  The table shape is Plan 30 §7.1.4.
 */

#include <sqlite3.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

namespace cyber::project::detail {

namespace {

constexpr const char* kSchema = R"sql(
CREATE TABLE IF NOT EXISTS portfolio_projects (
  project_id       TEXT PRIMARY KEY,
  repo_root        TEXT NOT NULL UNIQUE,
  depends_on_id    TEXT NOT NULL DEFAULT '',
  priority_rank    INTEGER NOT NULL,
  state            TEXT NOT NULL,
  sla_duration_s   INTEGER NOT NULL DEFAULT 0,
  sla_started_ns   INTEGER NOT NULL DEFAULT 0,
  sla_deadline_ns  INTEGER NOT NULL DEFAULT 0,
  cycles_used      INTEGER NOT NULL DEFAULT 0,
  cycles_sealed    INTEGER NOT NULL DEFAULT 0,
  v1_gate_receipt  TEXT NOT NULL DEFAULT '',
  updated_ts_ns    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS portfolio_burn_checkpoints (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id       TEXT NOT NULL REFERENCES portfolio_projects(project_id),
  elapsed_frac     REAL NOT NULL,
  milestones_done  INTEGER NOT NULL,
  milestones_total INTEGER NOT NULL,
  burn_alert       INTEGER NOT NULL DEFAULT 0,
  ts_ns            INTEGER NOT NULL
);
)sql";

bool fail(std::string* err, const std::string& reason) {
    if (err != nullptr) *err = reason;
    return false;
}

bool exec_sql(sqlite3* db, const char* sql, std::string* err) {
    char* msg = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) {
        const std::string reason = "NODATA:portfolio-sql:" +
                                   std::string(msg != nullptr ? msg : sqlite3_errmsg(db));
        sqlite3_free(msg);
        return fail(err, reason);
    }
    sqlite3_free(msg);
    return true;
}

uint64_t wall_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

void bind_text(sqlite3_stmt* stmt, int index, const std::string& value) {
    sqlite3_bind_text(stmt, index, value.c_str(), static_cast<int>(value.size()),
                      SQLITE_TRANSIENT);
}

void bind_u64(sqlite3_stmt* stmt, int index, uint64_t value) {
    sqlite3_bind_int64(stmt, index, static_cast<sqlite3_int64>(value));
}

std::string column_text(sqlite3_stmt* stmt, int index) {
    const unsigned char* text = sqlite3_column_text(stmt, index);
    return text == nullptr ? std::string()
                           : std::string(reinterpret_cast<const char*>(text));
}

// Identity of a project root for the id-binding check: the same directory
// spelled differently ("./x", a symlink, a trailing slash) is the same root.
std::string canonical_root(const std::string& path) {
    std::error_code ec;
    std::filesystem::path canon = std::filesystem::weakly_canonical(path, ec);
    if (ec) canon = std::filesystem::path(path).lexically_normal();
    return canon.string();
}

} // namespace

/*
 * One SQLite handle, owned by every ProjectRegistry view that attached to the
 * same path.  The connection is closed exactly once, when the last view drops
 * its reference.
 */
class PortfolioDb {
public:
    explicit PortfolioDb(sqlite3* db) noexcept : db_(db) {}
    ~PortfolioDb() {
        if (db_ != nullptr) sqlite3_close(db_);
    }
    PortfolioDb(const PortfolioDb&) = delete;
    PortfolioDb& operator=(const PortfolioDb&) = delete;

    sqlite3* raw() const noexcept { return db_; }

private:
    sqlite3* db_ = nullptr;
};

bool portfolio_open(std::shared_ptr<PortfolioDb>* db, const std::string& path,
                    std::string* err) {
    if (err != nullptr) err->clear();
    if (db == nullptr) return fail(err, "NODATA:null-out");
    db->reset();
    if (path.empty()) return fail(err, "NODATA:empty-portfolio-path");

    const std::filesystem::path file(path);
    if (!file.parent_path().empty()) {
        std::error_code ec;
        std::filesystem::create_directories(file.parent_path(), ec);
        if (ec) {
            return fail(err, "NODATA:portfolio-dir-unwritable:" + ec.message());
        }
    }

    sqlite3* raw = nullptr;
    const int rc = sqlite3_open_v2(path.c_str(), &raw,
                                  SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        const std::string reason = "NODATA:portfolio-open:" +
                                   std::string(raw != nullptr ? sqlite3_errmsg(raw)
                                                              : "out of memory");
        if (raw != nullptr) sqlite3_close(raw);
        return fail(err, reason);
    }
    sqlite3_busy_timeout(raw, 5000);
    if (!exec_sql(raw, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(raw, "PRAGMA synchronous=FULL;", err) ||
        !exec_sql(raw, kSchema, err)) {
        sqlite3_close(raw);
        return false;
    }

    *db = std::make_shared<PortfolioDb>(raw);
    return true;
}

bool portfolio_restore(const std::shared_ptr<PortfolioDb>& db, ProjectContext* ctx,
                       std::string* err) {
    if (err != nullptr) err->clear();
    if (db == nullptr || ctx == nullptr) return fail(err, "NODATA:portfolio-not-attached");

    static constexpr const char* kSelect =
        "SELECT repo_root, state, depends_on_id, priority_rank, sla_duration_s,"
        " sla_started_ns, sla_deadline_ns, cycles_used, cycles_sealed, v1_gate_receipt"
        " FROM portfolio_projects WHERE project_id = ?1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db->raw(), kSelect, -1, &stmt, nullptr) != SQLITE_OK) {
        return fail(err, "NODATA:portfolio-prepare:" +
                             std::string(sqlite3_errmsg(db->raw())));
    }
    bind_text(stmt, 1, ctx->id);
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        // Only this project's row is read; the id binding is the isolation.
        // The persisted root is part of the id's identity: an id may never be
        // silently re-pointed at another project's root (state bleed).
        const std::string persisted_root = column_text(stmt, 0);
        if (canonical_root(persisted_root) != canonical_root(ctx->root)) {
            sqlite3_finalize(stmt);
            return fail(err, "NODATA:portfolio-root-mismatch");
        }
        ctx->state = column_text(stmt, 1);
        ctx->depends_on_id = column_text(stmt, 2);
        ctx->priority_rank = sqlite3_column_int(stmt, 3);
        ctx->sla_duration_s = static_cast<uint64_t>(sqlite3_column_int64(stmt, 4));
        ctx->sla_started_ns = static_cast<uint64_t>(sqlite3_column_int64(stmt, 5));
        ctx->sla_deadline_ns = static_cast<uint64_t>(sqlite3_column_int64(stmt, 6));
        ctx->cycles_used = static_cast<uint64_t>(sqlite3_column_int64(stmt, 7));
        ctx->cycles_sealed = static_cast<uint64_t>(sqlite3_column_int64(stmt, 8));
        ctx->v1_gate_receipt = column_text(stmt, 9);
    } else if (rc != SQLITE_DONE) {
        const std::string reason = "NODATA:portfolio-select:" +
                                   std::string(sqlite3_errmsg(db->raw()));
        sqlite3_finalize(stmt);
        return fail(err, reason);
    }
    sqlite3_finalize(stmt);
    return true;
}

bool portfolio_upsert(const std::shared_ptr<PortfolioDb>& db, const ProjectContext& ctx,
                      std::string* err) {
    if (err != nullptr) err->clear();
    if (db == nullptr) return fail(err, "NODATA:portfolio-not-attached");

    static constexpr const char* kUpsert =
        "INSERT INTO portfolio_projects(project_id, repo_root, depends_on_id,"
        " priority_rank, state, sla_duration_s, sla_started_ns, sla_deadline_ns,"
        " cycles_used, cycles_sealed, v1_gate_receipt, updated_ts_ns)"
        " VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"
        " ON CONFLICT(project_id) DO UPDATE SET"
        "  repo_root=excluded.repo_root, depends_on_id=excluded.depends_on_id,"
        "  priority_rank=excluded.priority_rank, state=excluded.state,"
        "  sla_duration_s=excluded.sla_duration_s, sla_started_ns=excluded.sla_started_ns,"
        "  sla_deadline_ns=excluded.sla_deadline_ns, cycles_used=excluded.cycles_used,"
        "  cycles_sealed=excluded.cycles_sealed, v1_gate_receipt=excluded.v1_gate_receipt,"
        "  updated_ts_ns=excluded.updated_ts_ns;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db->raw(), kUpsert, -1, &stmt, nullptr) != SQLITE_OK) {
        return fail(err, "NODATA:portfolio-prepare:" +
                             std::string(sqlite3_errmsg(db->raw())));
    }
    bind_text(stmt, 1, ctx.id);
    bind_text(stmt, 2, ctx.root);
    bind_text(stmt, 3, ctx.depends_on_id);
    sqlite3_bind_int(stmt, 4, ctx.priority_rank);
    bind_text(stmt, 5, ctx.state);
    bind_u64(stmt, 6, ctx.sla_duration_s);
    bind_u64(stmt, 7, ctx.sla_started_ns);
    bind_u64(stmt, 8, ctx.sla_deadline_ns);
    bind_u64(stmt, 9, ctx.cycles_used);
    bind_u64(stmt, 10, ctx.cycles_sealed);
    bind_text(stmt, 11, ctx.v1_gate_receipt);
    bind_u64(stmt, 12, wall_ns());

    const int rc = sqlite3_step(stmt);
    const int saved = rc == SQLITE_DONE ? SQLITE_OK : rc;
    sqlite3_finalize(stmt);
    if (saved != SQLITE_OK) {
        return fail(err, "NODATA:portfolio-write:" +
                             std::string(sqlite3_errmsg(db->raw())));
    }
    return true;
}

bool portfolio_record_burn(const std::shared_ptr<PortfolioDb>& db,
                           const std::string& project_id, const BurnCheckpoint& checkpoint,
                           uint64_t ts_ns, std::string* err) {
    if (err != nullptr) err->clear();
    if (db == nullptr) return fail(err, "NODATA:portfolio-not-attached");

    static constexpr const char* kInsert =
        "INSERT INTO portfolio_burn_checkpoints(project_id, elapsed_frac,"
        " milestones_done, milestones_total, burn_alert, ts_ns)"
        " VALUES(?1,?2,?3,?4,?5,?6);";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db->raw(), kInsert, -1, &stmt, nullptr) != SQLITE_OK) {
        return fail(err, "NODATA:portfolio-prepare:" +
                             std::string(sqlite3_errmsg(db->raw())));
    }
    bind_text(stmt, 1, project_id);
    sqlite3_bind_double(stmt, 2, checkpoint.elapsed_frac);
    bind_u64(stmt, 3, checkpoint.milestones_done);
    bind_u64(stmt, 4, checkpoint.milestones_total);
    sqlite3_bind_int(stmt, 5, checkpoint.alert ? 1 : 0);
    bind_u64(stmt, 6, ts_ns);

    const int rc = sqlite3_step(stmt);
    const int saved = rc == SQLITE_DONE ? SQLITE_OK : rc;
    sqlite3_finalize(stmt);
    if (saved != SQLITE_OK) {
        return fail(err, "NODATA:portfolio-write:" +
                             std::string(sqlite3_errmsg(db->raw())));
    }
    return true;
}

bool portfolio_checkpoint(const std::shared_ptr<PortfolioDb>& db, std::string* err) {
    if (err != nullptr) err->clear();
    if (db == nullptr) return fail(err, "NODATA:portfolio-not-attached");
    return exec_sql(db->raw(), "PRAGMA wal_checkpoint(TRUNCATE);", err);
}

} // namespace cyber::project::detail

namespace cyber::project {

static_assert(sizeof(ProjectQuota) == 2 * sizeof(uint64_t),
              "ProjectQuota is two 64-bit envelope bounds");

} // namespace cyber::project
