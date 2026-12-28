#pragma once

#include "cyber/core.hpp"
#include "cyber/merkle_ledger.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <limits>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace cyber::storage {

/* ============================================================================
 * 1. 28-Table SQLite WAL Engine (Plan 03 §1)
 * ============================================================================ */

/* Typed SQLite failure classes. The primary code alone cannot distinguish
 * SQLITE_FULL from SQLITE_IOERR_* or SQLITE_BUSY, so every failed write keeps
 * the EXTENDED code (sqlite3_extended_errcode) in WriteResult::extended_rc and
 * its class here. */
enum class WalFailureKind : uint8_t {
    None = 0,
    DiskFull,
    DiskReserveBreach,
    DiskUnmeasured,
    IoError,
    Busy,
    Locked,
    ReadOnly,
    NoMemory,
    Corrupt,
    CannotOpen,
    Constraint,
    Abort,
    Other
};

const char* wal_failure_kind_name(WalFailureKind kind) noexcept;
WalFailureKind classify_wal_failure(int extended_code) noexcept;

struct WriteResult {
    int rc = SQLITE_OK;
    std::string error;
    int changes = 0;
    /* Extended SQLite code when the failure came from SQLite; custom rc
     * (kWalRc*) for a governed refusal. */
    int extended_rc = SQLITE_OK;
    WalFailureKind failure = WalFailureKind::None;
    bool ok() const noexcept { return rc == SQLITE_OK; }
};

/* Governed refusals: never a raw SQLITE_FULL. The error string starts with the
 * typed reason ("NODATA:disk-reserve-breach:..." / "NODATA:disk-unmeasured:..."). */
inline constexpr int kWalRcDiskReserveBreach = 0x40000001;
inline constexpr int kWalRcDiskUnmeasured   = 0x40000002;

/* ============================================================================
 * 1.1 SQLite >= 3.51.3 durability pin (Plan 03 §1.1, REQ-07)
 *
 * The dynamic loader resolves system libsqlite3; opening a DB on an older
 * runtime is a typed refusal, never a silent downgrade. The version seam is a
 * pure function so a test can prove 3051002 fails and 3051003 passes without
 * replacing the host library.
 * ============================================================================ */
inline constexpr int kSqliteMinVersionNumber = 3051003; /* 3.51.3 */

struct SqliteVersionCheck {
    bool        ok = false;
    int         version_number = 0;
    std::string version; /* dotted form, e.g. "3.51.2" */
    std::string error;   /* "" when ok, else "NODATA:sqlite-too-old:..." */
};

/* Pure seam: evaluate a sqlite3_libversion_number() value against the pin. */
SqliteVersionCheck evaluate_sqlite_version(int version_number);
/* Read the loaded runtime version and evaluate it against the pin. */
SqliteVersionCheck check_sqlite_version();
/* Pure precondition shared by the schema-migration entry points: a runtime
 * below the pin is refused with the typed "NODATA:sqlite-too-old:..." reason
 * (the same string evaluate_sqlite_version() produces) instead of running DDL
 * the runtime may not support. */
bool schema_sqlite_version_supported(int version_number, std::string& error);

/* ============================================================================
 * 1.2 Versioned, reversible schema migrations (Plan 03 §1.4, REQ-38)
 *
 * schema_migrations(version PK, applied_ns, checksum_sha256, reversible) and
 * PRAGMA user_version are the durable record. Every registered migration has an
 * up_sql and a down_sql; a migration without down_sql is refused as RED, never
 * NODATA. Opening a DB whose user_version exceeds the binary's latest known
 * version fails closed.
 * ============================================================================ */
struct SchemaMigration {
    SchemaMigration() = default;
    SchemaMigration(int version_in, std::string name_in, std::string up_sql_in,
                    std::string down_sql_in, std::vector<std::string> tables_in = {},
                    std::string irreversible_reason_in = {})
        : version(version_in),
          name(std::move(name_in)),
          up_sql(std::move(up_sql_in)),
          down_sql(std::move(down_sql_in)),
          tables(std::move(tables_in)),
          irreversible_reason(std::move(irreversible_reason_in)) {}

    int         version = 0;
    std::string name;
    std::string up_sql;
    std::string down_sql;
    /* Tables whose lifecycle this migration owns (up creates or extends them,
     * down removes what up added). Bound both ways to
     * canonical_table_coverage() by schema_coverage_validate(). */
    std::vector<std::string> tables;
    /* Typed irreversible marker. A non-empty reason REQUIRES an empty down_sql
     * and a rollback across this version fails closed with
     * RED:irreversible-migration:<version>:<name>:<reason> (never NODATA).
     * No canonical migration is irreversible today; the field exists so a
     * future data-destroying step must declare itself instead of shipping a
     * silent no-op down. */
    std::string irreversible_reason;

    bool reversible() const noexcept { return !up_sql.empty() && !down_sql.empty(); }
    bool irreversible() const noexcept { return !irreversible_reason.empty(); }
    std::string checksum_sha256() const;
};
std::string schema_migration_checksum(const SchemaMigration& migration);

/* Canonical registry shipped by this binary. All entries are reversible. */
const std::vector<SchemaMigration>& canonical_schema_migrations();
/* Highest version known to this binary (max version in the canonical list). */
int latest_schema_version();

/* ----------------------------------------------------------------------------
 * Per-table coverage manifest (Plan 03 §1.3/§1.4)
 *
 * Every table the storage layer can create has exactly one disposition:
 *   ManagedReversible     - owned by a reversible migration (up creates,
 *                           down drops); migration_version must exist and
 *                           that migration's `tables` must name it.
 *   IrreversibleBaseline  - created by the canonical open before any
 *                           migration; a down would destroy durable ledger
 *                           rows, so it is declared irreversible with a
 *                           documented reason and version 0 is the
 *                           fail-closed floor.
 *   LazyAuxiliary         - created on first use by a feature path, never
 *                           dropped by a migration; if present it is
 *                           drift-checked, if absent that is not drift.
 *   RegistryInfrastructure- schema_migrations itself.
 * ------------------------------------------------------------------------- */
enum class SchemaTableDisposition {
    ManagedReversible = 0,
    IrreversibleBaseline = 1,
    LazyAuxiliary = 2,
    RegistryInfrastructure = 3,
};

struct SchemaTableCoverage {
    std::string            table;
    SchemaTableDisposition disposition = SchemaTableDisposition::IrreversibleBaseline;
    int                    migration_version = 0; /* >0 only for ManagedReversible */
    std::string            reason; /* required for every non-managed entry */
};

const char* schema_table_disposition_name(SchemaTableDisposition disposition);
const std::vector<SchemaTableCoverage>& canonical_table_coverage();
const SchemaTableCoverage* schema_coverage_find(const std::string& table,
                                                const std::vector<SchemaTableCoverage>& coverage);

/* Static registry invariants. Return "" when valid, else a typed
 * RED:<...> reason:
 *  - versions strictly increasing from 1, non-empty up;
 *  - every migration is reversible or carries an irreversible marker (never
 *    an empty down without a reason);
 *  - an irreversible marker requires an empty down;
 *  - no down_sql may DROP a table whose coverage is not ManagedReversible
 *    (the cut-wire that keeps a future "cleanup" migration from deleting the
 *    core ledger). */
std::string schema_registry_validate(const std::vector<SchemaMigration>& migrations);
/* Static coverage invariants: every canonical core table is an
 * IrreversibleBaseline entry, every managed entry is bound to exactly one
 * migration and vice versa, every non-managed entry carries a reason. */
std::string schema_coverage_validate(const std::vector<SchemaMigration>& migrations,
                                     const std::vector<SchemaTableCoverage>& coverage);

struct SchemaMigrationResult {
    bool             ok = false;
    int              user_version_before = 0;
    int              user_version_after = 0;
    std::vector<int> applied_versions;
    std::vector<int> rolled_back_versions;
    std::string      error; /* empty when ok; typed NODATA:<...> or RED:<...> */
    /* Set by the *_with_backup entry points: the verified restore point taken
     * before the first DDL statement ran. */
    std::string      backup_path;
    std::string      backup_cid;
};

/* Apply migrations from the current user_version up to target_version (-1 = latest).
 * Each migration runs in its own BEGIN IMMEDIATE and records a checksum row. */
SchemaMigrationResult schema_migrate(sqlite3* db, int target_version);
SchemaMigrationResult schema_migrate(sqlite3* db, int target_version,
                                     const std::vector<SchemaMigration>& migrations);
/* Exercise down migrations in CI: roll back applied versions > target_version,
 * refusing a non-reversible or checksum-mismatched migration with RED. */
SchemaMigrationResult schema_rollback(sqlite3* db, int target_version);
SchemaMigrationResult schema_rollback(sqlite3* db, int target_version,
                                      const std::vector<SchemaMigration>& migrations);
/* Verify user_version <= known and every applied schema_migrations row has the
 * registered checksum and reversible flag. */
SchemaMigrationResult schema_verify(sqlite3* db);
SchemaMigrationResult schema_verify(sqlite3* db,
                                    const std::vector<SchemaMigration>& migrations);
int schema_user_version(sqlite3* db, bool* ok = nullptr);

/* ----------------------------------------------------------------------------
 * Drift detection (Plan 03 §1.4/§1.5)
 *
 * Compares the live database against a reference built with the same open
 * path (canonical schema + observation migrations + every migration up to the
 * live user_version): missing tables, altered column signatures, missing
 * indexes and missing triggers are RED. Tables/indexes that exist but are not
 * part of the storage manifest are reported (uncovered/extra) but do not fail:
 * a shared control DB legitimately carries tables owned by other subsystems.
 * ------------------------------------------------------------------------- */
struct SchemaDriftReport {
    bool                     ok = false;
    int                      user_version = 0;
    std::vector<std::string>  missing_tables;
    std::vector<std::string>  altered_tables;
    std::vector<std::string>  uncovered_tables; /* observed, not failing */
    std::vector<std::string>  missing_indexes;
    std::vector<std::string>  extra_indexes;    /* observed, not failing */
    std::vector<std::string>  missing_triggers;
    std::string              detail; /* "OK" or typed NODATA:/RED: reason */
};
SchemaDriftReport schema_drift_check(sqlite3* db);
SchemaDriftReport schema_drift_check(sqlite3* db,
                                     const std::vector<SchemaMigration>& migrations);

/* ----------------------------------------------------------------------------
 * Backup / restore safety (Plan 03 §1.4: "Before migrating, take a
 * VACUUM INTO snapshot ... and record its CID")
 *
 * The snapshot is a consistent SQLite copy taken by VACUUM INTO (safe while
 * the WAL writer is live). Its content address is the SHA-256 of the snapshot
 * bytes; no backup is ever overwritten and a restore is fail-closed: the
 * expected CID, PRAGMA quick_check and the copied bytes are all re-verified
 * before the target path is replaced.
 * ------------------------------------------------------------------------- */
struct SchemaBackupResult {
    bool        ok = false;
    std::string path;
    std::string cid_sha256; /* SHA-256 of the snapshot bytes */
    uint64_t    bytes = 0;
    int         user_version = 0;
    std::string error; /* empty when ok; typed NODATA:/RED: reason */
};
SchemaBackupResult schema_backup(sqlite3* db, const std::string& path);
SchemaBackupResult schema_backup_verify(const std::string& path);
/* Restore a verified snapshot. `expected_cid_sha256` may be empty to accept the
 * snapshot's own CID; a mismatch is RED. An existing target is refused unless
 * `overwrite` is true (the caller must have closed every connection to it). */
bool schema_restore(const std::string& backup_path,
                    const std::string& expected_cid_sha256,
                    const std::string& target_path, bool overwrite,
                    std::string& detail);

/* Snapshot first, then migrate/rollback. A failed snapshot refuses the
 * operation (NODATA:schema-backup-required:<reason>) so no DDL runs without a
 * restore point. On failure the result still carries backup_path/backup_cid. */
SchemaMigrationResult schema_migrate_with_backup(sqlite3* db, int target_version,
                                                const std::string& backup_path);
SchemaMigrationResult schema_rollback_with_backup(sqlite3* db, int target_version,
                                                 const std::string& backup_path);

/* Run PRAGMA quick_check and the schema_migrations registry check. `detail`
 * carries "OK" or a typed NODATA:/RED: reason. */
bool storage_integrity_check(sqlite3* db, std::string& detail);

/* One event append through the Merkle-provenance path. The event row and its
 * Merkle leaf/frontier/root commit in the same SQLite transaction. */
struct EventAppend {
    std::string event_id;
    uint64_t    lamport_seq = 0;
    std::string event_kind;
    std::string payload_json;
    uint64_t    ts_ns = 0;
};

/* Result of re-walking the event ledger against the persisted Merkle state.
 * `first_bad_index` is UINT64_MAX when no index-specific fault was found. */
struct MerkleVerifyResult {
    bool        ok = false;
    bool        has_ledger = false;
    uint64_t    size = 0;
    uint64_t    first_bad_index = UINT64_MAX;
    std::string root;
    std::string error;
};

/* Disk guard configuration for the WAL writer. The reserve watermark is kept
 * free on the filesystem holding the database; below it the reclaim ladder
 * (checkpoint -> retention prune -> optional VACUUM) runs before any write. */
struct DiskGuardConfig {
    uint64_t reserve_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL; /* 2 GiB */
    bool enforce = true;
    bool vacuum_when_reclaiming = true;
};

/* Retention policy for the control DB. Sealed receipts are never deleted:
 * mutation_receipts are signed and immutable, and net_call_receipts /
 * session_turns belonging to a SEALED harness_native_session are pinned. */
struct RetentionPolicy {
    bool     enabled = true;
    /* Delete rows older than this; 0 disables the age rule. */
    uint64_t max_age_ns = 30ULL * 24ULL * 60ULL * 60ULL * 1000000000ULL; /* 30 d */
    /* Keep at most this many event rows (newest by ts_ns); 0 disables. */
    uint64_t max_events = 1'000'000;
    /* Archive rows to archive_path before deleting them. The archive is plain
     * newline-delimited text (tab-separated, escaped): no compressor is linked
     * into the harness (NODATA:no-compressor). If archiving fails, nothing is
     * deleted. */
    bool        archive_before_delete = false;
    std::string archive_path;
};

struct RetentionResult {
    uint64_t events_deleted = 0;
    uint64_t receipts_deleted = 0;
    uint64_t chat_deleted = 0;
    uint64_t turns_deleted = 0;
    uint64_t archived_rows = 0;
    std::string error;
};

/* Observability for the guard: what ran, in order, on the last reclaim. */
struct DiskGuardStats {
    uint64_t checks = 0;
    uint64_t breaches = 0;
    uint64_t reclaims = 0;
    uint64_t checkpoint_reclaims = 0;
    uint64_t prune_reclaims = 0;
    uint64_t vacuum_reclaims = 0;
    std::vector<std::string> last_ladder;
    /* Last retention/checkpoint/vacuum error seen on the reclaim path. */
    std::string last_retention_error;
};

class ReadOnlyConnection {
public:
    explicit ReadOnlyConnection(const std::string& db_path);
    ~ReadOnlyConnection();

    ReadOnlyConnection(const ReadOnlyConnection&) = delete;
    ReadOnlyConnection& operator=(const ReadOnlyConnection&) = delete;
    ReadOnlyConnection(ReadOnlyConnection&& other) noexcept;
    ReadOnlyConnection& operator=(ReadOnlyConnection&& other) noexcept;

    int query_int64(const std::string& sql, int64_t& out_val, std::string* err = nullptr) const;
    int query_string(const std::string& sql, std::string& out_val, std::string* err = nullptr) const;
    int query_rows(const std::string& sql,
                   std::vector<std::vector<std::string>>& out_rows,
                   std::string* err = nullptr) const;

    sqlite3* raw() const noexcept { return db_; }

private:
    sqlite3* db_ = nullptr;
};

class AsyncWalWriter {
public:
    static constexpr size_t   kMaxBatchOps              = 500;
    static constexpr uint32_t kMaxBatchWaitMs           = 25;
    static constexpr uint64_t kCheckpointCommitInterval = 50;
    static constexpr uint64_t kCheckpointWalThreshold   = 32ULL * 1024ULL * 1024ULL;
    static constexpr uint64_t kWalHardCeilingBytes      = 64ULL * 1024ULL * 1024ULL;

    /* WAL hygiene (Plan 03 §1.2 / §8).
     * journal_size_limit: the WAL file is truncated back to at most 64 MiB
     *   after a checkpoint (the documented hard ceiling).
     * wal_autocheckpoint: a 2000-page (~8 MiB at 4 KiB pages) passive backstop;
     *   the writer itself checkpoints every 50 commits or at 32 MiB WAL.
     * idle checkpoint: when the queue drains and the WAL is >= 4 MiB. */
    static constexpr uint64_t kJournalSizeLimitBytes  = 64ULL * 1024ULL * 1024ULL;
    static constexpr int      kWalAutocheckpointPages = 2000;
    static constexpr uint64_t kIdleCheckpointWalBytes = 4ULL * 1024ULL * 1024ULL;

    using WriteFn = std::function<int(sqlite3*, std::string&)>;

    explicit AsyncWalWriter(const std::string& db_path, bool init_schema = true);
    ~AsyncWalWriter();

    AsyncWalWriter(const AsyncWalWriter&) = delete;
    AsyncWalWriter& operator=(const AsyncWalWriter&) = delete;

    /* Submit a raw SQL statement or custom write callback asynchronously. */
    std::future<WriteResult> submit_sql(std::string sql);
    std::future<WriteResult> submit(WriteFn fn);

    /* Synchronous convenience wrappers. */
    WriteResult exec_sync(std::string sql);
    WriteResult run_sync(WriteFn fn);

    /* Wait until all currently queued operations have been committed. */
    void flush();

    /* Force an immediate SQLITE_CHECKPOINT_TRUNCATE on the writer thread. */
    WriteResult force_checkpoint();

    /* Open a concurrent mode=ro reader with PRAGMA query_only=ON. */
    ReadOnlyConnection open_reader() const;

    /* Introspection / telemetry. */
    const std::string& db_path() const noexcept { return db_path_; }
    uint64_t wal_size_bytes() const noexcept;
    uint64_t commit_count() const noexcept { return commit_count_.load(std::memory_order_acquire); }
    uint64_t checkpoint_count() const noexcept { return checkpoint_count_.load(std::memory_order_acquire); }
    uint64_t busy_error_count() const noexcept { return busy_error_count_.load(std::memory_order_acquire); }

    /* Disk guard / retention configuration (safe to call between writes). */
    void set_disk_guard(DiskGuardConfig config);
    DiskGuardConfig disk_guard() const;
    void set_retention_policy(RetentionPolicy policy);
    RetentionPolicy retention_policy() const;
    DiskGuardStats disk_guard_stats() const;

    /* Run the retention policy now on the writer thread. */
    RetentionResult apply_retention_now();

    /* Merkle provenance ledger (R30 S06).
     *
     * append_event() inserts the event row and folds its event_sha256 into the
     * append-only Merkle frontier in ONE transaction. The Merkle tables are
     * created lazily on the first append_event(), so the canonical 28-table
     * schema is unchanged for callers that never use this path.
     *
     * verify_ledger() re-walks the events table in rowid order and checks the
     * prev_sha256 chain, each event_sha256 against its persisted leaf, the
     * canonical event digest, and the recomputed parent root. A mismatch is a
     * typed RED naming the first bad index, never a silent pass.
     *
     * merkle_status() reports the reopen check: "OK", "OK:empty", or a typed
     * "RED:MERKLE_ROOT_MISMATCH" / "NODATA:..." string. */
    WriteResult append_event(const EventAppend& event);
    MerkleVerifyResult verify_ledger() const;
    std::string merkle_status() const;
    std::string merkle_root() const;

    /* Checkpoint diagnostics: a failed checkpoint is recorded, never swallowed. */
    uint64_t checkpoint_fail_count() const noexcept {
        return checkpoint_fail_count_.load(std::memory_order_acquire);
    }
    int last_checkpoint_rc() const;
    std::string last_checkpoint_error() const;

    static std::string sqlite_version();
    static int sqlite_version_number();

    /* Canonical 28-table DDL (exposed for schema verification). */
    static const char* canonical_schema_sql() noexcept;
    static const std::vector<std::string>& canonical_table_names();
    static const std::vector<std::string>& canonical_edge_families();
    /* Auxiliary tables outside the 28-table core (e.g. schema_migrations). */
    static const std::vector<std::string>& canonical_auxiliary_table_names();

private:
    struct PendingOp {
        WriteFn fn;
        std::promise<WriteResult> promise;
        bool is_checkpoint = false;
    };

    void writer_loop();
    void execute_batch(std::vector<PendingOp>& batch);
    void maybe_checkpoint(bool force = false);
    static int exec_simple(sqlite3* db, const char* sql, std::string& err);

    /* Disk guard + WAL hygiene internals (writer thread only). */
    bool query_free_bytes(uint64_t& free_out) const;
    int  disk_guard_check(std::string& reason);
    int  checkpoint_truncate(std::string& err_out);
    RetentionResult apply_retention_inner(sqlite3* db);
    uint64_t archive_events(sqlite3* db, int64_t cutoff, const std::string& path,
                            std::string& err);
    void record_ladder(const std::string& step);

    std::string db_path_;
    sqlite3* db_ = nullptr;

    mutable std::mutex cfg_mu_;
    DiskGuardConfig guard_cfg_;
    RetentionPolicy retention_cfg_;

    mutable std::mutex stats_mu_;
    DiskGuardStats guard_stats_;
    int last_checkpoint_rc_ = SQLITE_OK;
    std::string last_checkpoint_error_;
    std::atomic<uint64_t> checkpoint_fail_count_{0};

    /* Merkle reopen status (guarded; set once in the constructor, read later). */
    mutable std::mutex merkle_mu_;
    std::string merkle_status_;

    std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable flush_cv_;
    std::deque<PendingOp> queue_;
    bool stop_ = false;
    bool busy_in_batch_ = false;

    std::atomic<uint64_t> commit_count_{0};
    std::atomic<uint64_t> commits_since_ckpt_{0};
    std::atomic<uint64_t> checkpoint_count_{0};
    std::atomic<uint64_t> busy_error_count_{0};

    std::thread worker_;
};

/* ============================================================================
 * 2. 64-Byte-Aligned Mmap PCSR/CSR Graph (Plan 03 §2)
 * ============================================================================ */

static constexpr uint32_t kPcsrGapSentinel = 0xFFFFFFFFu;
static constexpr uint32_t kPcsrVersion     = 3u;
static constexpr int16_t  kPcsrTombstoneMarker = -32768;

struct alignas(64) CyberPcsrHeader {
    char     magic[8];          /* "CYBCSR03" */
    uint32_t version;           /* 3 */
    uint32_t node_count;        /* N */
    uint32_t edge_capacity;     /* E_cap (PMA-padded slots) */
    uint32_t edge_live_count;   /* E_live */
    uint64_t graph_epoch;       /* Monotonic Lamport epoch for MVCC readers */
    uint64_t offsets_byte_off;  /* 64B-aligned uint32_t[N+1] */
    uint64_t edges_byte_off;    /* 64B-aligned CyberPcsrEdge[E_cap] */
    uint64_t embeds_byte_off;   /* 64B-aligned int16_t[N][16] Q16 embeddings + 3D LOD */
    uint32_t header_crc32c;
    uint32_t reserved;
};

struct alignas(8) CyberPcsrEdge {
    uint32_t dst_cid;           /* 0xFFFFFFFF = PMA empty gap sentinel */
    uint16_t rel_id;            /* 1..139 canonical relation ID */
    uint8_t  family_id;         /* 0..14 canonical family ID */
    uint8_t  confidence_q8;     /* 0..255 fixed-point confidence */
};

/* Reverse CSR slot: one per live forward edge, grouped by its destination.
 * `src_cid` is the caller; 0xFFFFFFFF marks a PMA gap. The reverse index makes
 * caller / impact traversal O(in-degree) instead of an O(E_cap) sweep. */
struct alignas(8) CyberPcsrRevEdge {
    uint32_t src_cid;           /* 0xFFFFFFFF = PMA empty gap sentinel */
    uint16_t rel_id;
    uint8_t  family_id;
    uint8_t  confidence_q8;
};

/* Attribute column entry keyed by forward edge slot (the edge id in this
 * substrate). Lives in the mmap region: no per-edge heap allocation. */
struct alignas(8) CyberPcsrEdgeAttr {
    uint16_t confidence_q16;    /* 0..65535 fixed-point confidence */
    uint16_t rel_kind;          /* caller-defined relation sub-kind */
    uint32_t provenance_id;     /* opaque provenance / receipt id */
};

/* Attribute column entry keyed by node id. */
struct alignas(8) CyberPcsrNodeAttr {
    uint32_t provenance_id;
    uint16_t confidence_q16;
    uint16_t flags;
};

static_assert(sizeof(CyberPcsrHeader) == 64, "CyberPcsrHeader must be exactly 64 bytes");
static_assert(alignof(CyberPcsrHeader) == 64, "CyberPcsrHeader must be 64-byte aligned");
static_assert(sizeof(CyberPcsrEdge) == 8, "CyberPcsrEdge must be exactly 8 bytes");
static_assert(alignof(CyberPcsrEdge) == 8, "CyberPcsrEdge must be 8-byte aligned");
static_assert(sizeof(CyberPcsrRevEdge) == 8, "CyberPcsrRevEdge must be exactly 8 bytes");
static_assert(sizeof(CyberPcsrEdgeAttr) == 8, "CyberPcsrEdgeAttr must be exactly 8 bytes");
static_assert(sizeof(CyberPcsrNodeAttr) == 8, "CyberPcsrNodeAttr must be exactly 8 bytes");

/* Typed failure class for PcsrGraph::open. A boolean alone cannot distinguish a
 * short file from a CRC tamper, so every rejection keeps its class here. */
enum class PcsrOpenStatus : uint32_t {
    Ok = 0,
    OpenFailed,
    ShortFile,
    BadMagic,
    BadVersion,
    HeaderCrcMismatch,
    HeaderFieldMismatch,
    MisalignedSection,
    BoundsViolation,
    InvalidOffsets,
    EdgeCrcMismatch,
    ExtCrcMismatch,
};

const char* pcsr_open_status_name(PcsrOpenStatus status) noexcept;

class PcsrGraph {
public:
    PcsrGraph() = default;
    ~PcsrGraph();

    PcsrGraph(const PcsrGraph&) = delete;
    PcsrGraph& operator=(const PcsrGraph&) = delete;

    /* Create a new 64B-aligned mmap PCSR graph file on disk. */
    bool create(const std::string& path, uint32_t node_count, uint32_t edge_capacity);

    /* Open an existing mmap PCSR graph file and verify magic + CRC32C. */
    bool open(const std::string& path, bool read_only = false);

    /* Sync header CRC32C and msync to disk. */
    bool save();
    void close();

    /* Dynamic edge insertion into PMA gaps (with local rebalance or capacity growth). */
    bool insert_edge(uint32_t src_cid,
                     uint32_t dst_cid,
                     uint16_t rel_id = 1,
                     uint8_t family_id = 0,
                     uint8_t confidence_q8 = 255);

    /* Tombstone a node and clear its incident edges. */
    bool tombstone_node(uint32_t cid);
    bool is_tombstoned(uint32_t cid) const noexcept;

    /* Remove one logical edge (src -> dst, rel_id) from BOTH the forward and
     * reverse indexes. Returns false when the edge is not present. */
    bool remove_edge(uint32_t src_cid, uint32_t dst_cid, uint16_t rel_id);

    /* ---- Reverse CSR (caller / impact traversal) -------------------------
     * reverse_neighbors() copies the source cid of every live incoming edge of
     * `cid` and returns the number of incoming edges (like snprintf, the count
     * may exceed out_cap; out_cids is filled up to out_cap). O(in-degree).
     *
     * has_reverse() is false for a read-only file written by a pre-reverse
     * build; reverse_status() then reports "NODATA:legacy-layout" instead of
     * pretending the answer is an empty neighborhood. A read-write open
     * upgrades such a file in place. */
    uint32_t reverse_neighbors(uint32_t cid, uint32_t* out_cids,
                               uint32_t out_cap) const noexcept;
    bool has_reverse() const noexcept;
    const char* reverse_status() const noexcept;
    uint32_t reverse_edge_count() const noexcept;

    /* ---- Attribute columns (mmap-backed, no per-edge heap allocation) ----
     * Edge attributes are keyed by the forward edge slot and move with their
     * edge across PMA rebalance/compaction/grow. Node attributes are keyed by
     * node id. Lookups that miss return a zeroed value and set *found=false. */
    bool set_edge_attr(uint32_t src_cid, uint32_t dst_cid, uint16_t rel_id,
                       const CyberPcsrEdgeAttr& attr);
    CyberPcsrEdgeAttr edge_attr(uint32_t src_cid, uint32_t dst_cid, uint16_t rel_id,
                                bool* found = nullptr) const noexcept;
    const CyberPcsrEdgeAttr* edge_attrs() const noexcept; /* [edge_capacity] or null */
    bool set_node_attr(uint32_t cid, const CyberPcsrNodeAttr& attr);
    CyberPcsrNodeAttr node_attr(uint32_t cid, bool* found = nullptr) const noexcept;
    const CyberPcsrNodeAttr* node_attrs() const noexcept; /* [node_count] or null */

    /* ---- Generation sealing ---------------------------------------------
     * generation() is the last SEALED generation (0 when the file has no
     * reverse/attribute region). seal_generation() publishes the current
     * graph_epoch together with CRC32C of the reverse and attribute columns;
     * save() seals implicitly. Mutations bump graph_epoch but never the sealed
     * generation, so a reader can tell "changed since seal". */
    uint64_t generation() const noexcept;
    bool seal_generation();

    /* Zero-heap-allocation k-hop BFS using BumpArena (default 3 hops). */
    uint32_t bfs_k_hops(uint32_t root_cid,
                        uint32_t max_hops,
                        cyber::core::BumpArena& arena,
                        uint32_t* out_cids,
                        uint32_t out_cap) const noexcept;

    /* Read-only accessors. */
    const CyberPcsrHeader* header() const noexcept;
    const uint32_t* offsets() const noexcept;
    const CyberPcsrEdge* edges() const noexcept;
    const int16_t* embeds() const noexcept;
    uint32_t node_count() const noexcept;
    uint32_t edge_capacity() const noexcept;
    uint32_t edge_live_count() const noexcept;
    uint64_t graph_epoch() const noexcept;
    bool is_open() const noexcept { return base_ != nullptr; }
    /* Typed result of the last create()/open(); Ok after a successful open. */
    PcsrOpenStatus last_open_status() const noexcept { return open_status_; }

private:
    static uint64_t align64(uint64_t v) noexcept { return (v + 63ULL) & ~63ULL; }
    static uint32_t compute_header_crc(const CyberPcsrHeader& h) noexcept;

    CyberPcsrHeader* mut_header() noexcept;
    uint32_t* mut_offsets() noexcept;
    CyberPcsrEdge* mut_edges() noexcept;
    int16_t* mut_embeds() noexcept;

    bool rebalance_local(uint32_t pivot_cid);
    bool grow_capacity(uint32_t new_edge_capacity);

    /* Reverse-index / attribute-column internals (implemented in
     * src/storage/pcsr_graph.cpp; the on-disk extension layout stays private). */
    bool rebuild_reverse();
    bool reverse_insert(uint32_t dst_cid, uint32_t src_cid, uint16_t rel_id,
                        uint8_t family_id, uint8_t confidence_q8);
    bool reverse_remove(uint32_t dst_cid, uint32_t src_cid, uint16_t rel_id);
    bool seal_ext();

    std::string path_;
    int fd_ = -1;
    uint8_t* base_ = nullptr;
    size_t mapped_bytes_ = 0;
    bool read_only_ = false;
    PcsrOpenStatus open_status_ = PcsrOpenStatus::Ok;
};

/* ============================================================================
 * 3. NVMe Chunk Store (SYN-CCHUNK-V2\n, 4 MiB chunks, thread-safe LRU, Plan 03 §3)
 * ============================================================================ */

/* ============================================================================
 * 2.5 Möbius Differential Delta Cache (Plan 03 §6, REQ-03-R2-03/04)
 *
 * Activation state per temporal page is an integer vector. The cache stores a
 * keyframe base plus first-difference deltas d_t = x_t - x_{t-1}. apply is
 * elementwise add and cancel is elementwise subtract under two's-complement
 * wrapping arithmetic. All arithmetic is performed in uint64_t (std::bit_cast)
 * so INT64_MIN/INT64_MAX never invoke signed-overflow UB. Identical deltas at
 * different positions share one SHA-256 content address; journal records carry
 * state_index, digest and length.
 * ============================================================================ */
inline constexpr int64_t kDeltaInt64Min = std::numeric_limits<int64_t>::min();
inline constexpr int64_t kDeltaInt64Max = std::numeric_limits<int64_t>::max();

/* Wrapping two's-complement scalar helpers (never signed +, -, or unary -). */
int64_t mobius_wrap_add(int64_t a, int64_t b) noexcept;
int64_t mobius_wrap_sub(int64_t a, int64_t b) noexcept;
int64_t mobius_wrap_neg(int64_t a) noexcept;

/* Vector operations: out/state may alias prev/next? No; callers pass distinct
 * buffers. All loops use fixed-width int64_t and wrapping helpers. */
void mobius_delta_apply(int64_t* state, const int64_t* delta, size_t n) noexcept;
void mobius_delta_cancel(int64_t* state, const int64_t* delta, size_t n) noexcept;
void mobius_delta_diff(const int64_t* prev, const int64_t* next, int64_t* out_delta,
                       size_t n) noexcept;

struct MobiusDeltaRecord {
    uint64_t    state_index = 0;
    uint64_t    ts_ns = 0;
    std::string digest_sha256;
    uint64_t    length = 0; /* element count */
};

class MobiusDeltaCache {
public:
    static constexpr uint64_t kDefaultResidentBudgetBytes = 64ULL * 1024ULL * 1024ULL;

    explicit MobiusDeltaCache(size_t dimension,
                              uint64_t resident_budget_bytes = kDefaultResidentBudgetBytes);

    bool set_keyframe(const int64_t* base, size_t n, uint64_t keyframe_index = 0,
                      std::string* err = nullptr);
    bool record_state(const int64_t* state, size_t n, uint64_t state_index,
                      uint64_t ts_ns = 0, std::string* err = nullptr);
    bool reconstruct(uint64_t state_index, std::vector<int64_t>& out,
                     std::string* err = nullptr) const;
    /* Apply/cancel the single delta recorded at state_index to a caller buffer. */
    bool apply_record(uint64_t state_index, int64_t* state, size_t n,
                      std::string* err = nullptr) const;
    bool cancel_record(uint64_t state_index, int64_t* state, size_t n,
                       std::string* err = nullptr) const;

    size_t dimension() const noexcept { return dim_; }
    bool has_keyframe() const noexcept { return has_keyframe_; }
    uint64_t keyframe_index() const noexcept { return keyframe_index_; }
    const std::vector<int64_t>& keyframe() const noexcept { return keyframe_; }
    uint64_t resident_bytes() const noexcept { return resident_bytes_; }
    uint64_t resident_budget_bytes() const noexcept { return budget_bytes_; }
    uint64_t unique_deltas() const noexcept { return delta_store_.size(); }
    uint64_t encoded_delta_bytes() const noexcept { return encoded_delta_bytes_; }
    uint64_t journal_bytes() const noexcept { return journal_bytes_; }
    /* Content-deduplicated encoded footprint vs. storing every full state. */
    uint64_t encoded_footprint_bytes() const noexcept;
    uint64_t full_state_footprint_bytes() const noexcept;
    const std::vector<MobiusDeltaRecord>& journal() const noexcept { return journal_; }

    /* SHA-256 over canonical little-endian two's-complement delta bytes. */
    static std::string content_address(const int64_t* delta, size_t n);

private:
    const std::vector<int64_t>* find_delta(const std::string& digest) const noexcept;
    const MobiusDeltaRecord* find_record(uint64_t state_index) const noexcept;

    size_t   dim_ = 0;
    uint64_t budget_bytes_ = 0;
    uint64_t resident_bytes_ = 0;
    uint64_t encoded_delta_bytes_ = 0;
    uint64_t journal_bytes_ = 0;
    bool     has_keyframe_ = false;
    uint64_t keyframe_index_ = 0;
    std::vector<int64_t> keyframe_;
    std::vector<int64_t> prev_state_;
    std::vector<MobiusDeltaRecord> journal_;
    std::unordered_map<std::string, std::vector<int64_t>> delta_store_;
};

class ChunkStore {
public:
    static constexpr const char* kChunkMagic      = "SYN-CCHUNK-V2\n";
    static constexpr size_t      kChunkMagicLen   = 14;
    static constexpr size_t      kChunkSizeBytes  = 4ULL * 1024ULL * 1024ULL;

    struct ChunkStats {
        uint64_t stored_bytes = 0;
        uint64_t storage_cap_bytes = 0;
        uint64_t cache_bytes = 0;
        uint64_t cache_cap_bytes = 0;
        uint64_t cache_hits = 0;
        uint64_t cache_misses = 0;
        uint64_t rejected_over_cap = 0;
    };

    struct RefStats {
        uint64_t live_blobs = 0;      /* ledger entries with refcount > 0 */
        uint64_t total_refs = 0;       /* sum of all refcounts */
        uint64_t ledger_entries = 0;   /* distinct blob ids ever seen in the ledger */
        uint64_t ledger_bytes = 0;     /* on-disk journal size */
    };

    struct GcResult {
        uint64_t manifests_removed = 0;
        uint64_t chunks_removed = 0;
        uint64_t allocated_bytes_freed = 0;  /* st_blocks * 512, never apparent size */
        uint64_t quarantined = 0;            /* unreferenced but inside the grace window */
    };

    struct ClassBudget {
        std::string name;
        uint64_t used_bytes = 0;      /* allocated (st_blocks) */
        uint64_t budget_bytes = 0;
        std::string state;            /* UNDER | OVER | NODATA:no-budget */
    };

    struct EconomicsReport {
        uint64_t allocated_bytes = 0;
        double   bytes_per_day = 0.0;
        std::string slope_state;      /* MEASURED | NODATA:<reason> */
        uint64_t samples = 0;
        uint64_t last_sample_age_ns = 0;
        std::vector<ClassBudget> classes;
    };

    ChunkStore(const std::string& root_dir,
               uint64_t storage_cap_bytes = 250ULL * 1024ULL * 1024ULL * 1024ULL,
               uint64_t cache_cap_bytes   = 64ULL * 1024ULL * 1024ULL);

    ~ChunkStore();
    ChunkStore(const ChunkStore&) = delete;
    ChunkStore& operator=(const ChunkStore&) = delete;

    /* Store arbitrary payload (split into 4 MiB SHA-256 chunks) and increment its
     * refcount; returns blob SHA-256 hex or "" on over-cap/error.  Identical content
     * returns the same id and keeps exactly one physical blob. */
    std::string put(const void* data, size_t len, std::string* err = nullptr);

    /* Retrieve payload by blob SHA-256 hex; verifies chunk SHA-256 on read. */
    bool get(const std::string& blob_sha256, std::vector<uint8_t>& out_data, std::string* err = nullptr);

    /* Check if blob manifest exists. */
    bool contains(const std::string& blob_sha256) const;

    /* Refcount ledger (persisted, crash-safe append-only journal + atomic compaction). */
    uint64_t refcount(const std::string& blob_sha256) const;
    bool release(const std::string& blob_sha256, std::string* err = nullptr);
    bool compact_ledger(std::string* err = nullptr);
    RefStats ref_stats() const;

    /* Mark-and-sweep only: a manifest/chunk is freed iff no live manifest reaches it
     * and it is older than grace_seconds.  Live blobs are never deleted. */
    GcResult gc(uint64_t grace_seconds = 0, bool dry_run = false);

    /* Physical bytes (st_blocks * 512) of the whole store tree. */
    uint64_t allocated_bytes() const;

    /* Bytes/day slope accounting and per-class budget reporting (never enforcement). */
    void record_usage(uint64_t epoch_ns);
    void set_class_budget(const std::string& cls, uint64_t budget_bytes);
    EconomicsReport economics(uint64_t now_ns) const;

    ChunkStats stats() const;

private:
    struct CacheEntry {
        std::string chunk_sha;
        std::vector<uint8_t> data;
    };

    std::string chunk_path(const std::string& chunk_sha) const;
    std::string manifest_path(const std::string& blob_sha) const;
    std::string ledger_path() const;
    std::string samples_path() const;
    std::string budgets_path() const;
    bool write_chunk_locked(const std::string& chunk_sha, const uint8_t* ptr, size_t len, std::string* err);
    bool read_chunk_locked(const std::string& chunk_sha, std::vector<uint8_t>& out, std::string* err);
    void cache_insert_locked(const std::string& chunk_sha, std::vector<uint8_t> data);
    void scan_existing_storage();

    /* Ledger: append `+`/`-`/`=` records with fsync; replay ignores a torn tail. */
    bool load_ledger_locked(std::string* err);
    bool append_ledger_locked(char op, const std::string& blob_sha, uint64_t count = 0);
    bool compact_ledger_locked(std::string* err);
    std::vector<std::string> manifest_chunks_locked(const std::string& blob_sha) const;
    void sweep_unreferenced_chunks_locked(bool dry_run, uint64_t grace_seconds, GcResult& out);
    static uint64_t file_allocated_bytes(const std::string& path);
    static uint64_t tree_allocated_bytes(const std::string& path);
    static uint64_t file_age_seconds(const std::string& path, uint64_t now_ns);

    std::string root_dir_;
    uint64_t storage_cap_bytes_ = 0;
    uint64_t cache_cap_bytes_ = 0;

    mutable std::mutex mu_;
    uint64_t stored_bytes_ = 0;
    uint64_t cache_bytes_ = 0;
    uint64_t cache_hits_ = 0;
    uint64_t cache_misses_ = 0;
    uint64_t rejected_over_cap_ = 0;

    mutable std::unordered_map<std::string, uint64_t> refcounts_;
    int ledger_fd_ = -1;
    uint64_t ledger_bytes_ = 0;
    std::unordered_map<std::string, uint64_t> class_budgets_;

    std::list<CacheEntry> lru_list_;
    std::unordered_map<std::string, std::list<CacheEntry>::iterator> lru_map_;
};

} // namespace cyber::storage
