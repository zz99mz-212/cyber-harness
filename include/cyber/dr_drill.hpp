#pragma once

/* ============================================================================
 * Plan 09 §2b / REQ-A09-07: Disaster Recovery & Reversible Schema Migration
 *
 * Two drills that produce receipts, never bare assertions:
 *
 *   1. Backup / restore drill. A live SQLite control DB is WAL-checkpointed,
 *      the DB + WAL + optional chunk store are copied into a clean backup
 *      directory with a per-file SHA-256 manifest, restored into a clean
 *      directory, and the restore is accepted only when
 *        - every backed-up file matches its manifest SHA-256,
 *        - every SQLite page matches the page digest taken at backup time,
 *        - `PRAGMA integrity_check` returns `ok`,
 *        - the logical state hash of the restored ledger equals the
 *          pre-backup state hash (the replay comparison), and
 *        - every chunk referenced by a chunk-store manifest verifies its
 *          SHA-256 through the production ChunkStore reader.
 *      Targets are `RPO <= 1 checkpoint` and `RTO <= 15 min`. They are
 *      reported as TARGET/observed/verdict bars; nothing is ever bare GREEN.
 *      A checksum mismatch is `RED:CORRUPT_LEDGER`; an unmeasurable field is
 *      `NODATA:drill-*`.
 *
 *   2. Reversible migration drill. The migration registry is validated
 *      *before* the source DB is touched (a migration without a down step is
 *      `RED:SCHEMA_IRREVERSIBLE`). A consistent snapshot is taken into a
 *      scratch copy, `up` is applied and verified, `down` is applied, and the
 *      post-down logical state hash must equal the pre-migration hash with 0
 *      rows lost. A migration that drops data is refused as
 *      `RED:SCHEMA_IRREVERSIBLE`; a row-count regression is `RED:ROW_LOSS`.
 *
 * The logical state hash is a canonical dump hash: ordered schema rows from
 * sqlite_master, `PRAGMA user_version`, and every table's rows in rowid order
 * encoded with typed, length-prefixed fields. `schema_migrations` is
 * bookkeeping (its `user_version` is hashed) and is excluded so a clean
 * up/down round-trip returns to the exact pre-migration hash.
 * ========================================================================== */

#include "cyber/storage.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace cyber::upgrade {

/* ---- Plan 09 REQ-A09-07 targets ------------------------------------------ */

constexpr uint64_t kDrRpoMaxCheckpoints = 1;
constexpr uint64_t kDrRtoMaxMs          = 15ull * 60ull * 1000ull;

/* A bar is always TARGET/observed/verdict; there is no bare GREEN. */
struct DrBar {
    std::string name;      /* "rpo" | "rto" */
    std::string target;    /* "<=1 checkpoint" | "<=900000 ms" */
    std::string observed;  /* a measured value or NODATA:<reason> */
    std::string verdict;   /* MEETS | EXCEEDS | NODATA */
};

struct DrTargets {
    uint64_t rpo_max_checkpoints = kDrRpoMaxCheckpoints;
    uint64_t rto_max_ms          = kDrRtoMaxMs;
};

/* ---- canonical ledger identity ------------------------------------------ */

/* Logical state hash of a SQLite ledger (see the file comment). `err` is typed
 * (`NODATA:...` / `RED:...`) on failure and empty on success. */
std::string database_state_sha256(sqlite3* db, std::string* err = nullptr);
std::string database_state_sha256(const std::string& db_path, std::string* err = nullptr);

/* Total rows over every user table (schema_migrations excluded). */
uint64_t database_total_rows(sqlite3* db, std::string* err = nullptr);

/* ---- backup / restore drill --------------------------------------------- */

struct DrFileDigest {
    std::string rel_path;   /* relative to the backup root */
    uint64_t    size_bytes = 0;
    std::string sha256;
};

struct DrBackupManifest {
    std::string schema = "cyber.dr.backup.v1";
    uint64_t    created_ns = 0;
    std::string source_db;
    std::string source_db_state_sha256; /* pre-backup replay hash */
    std::string checkpoint_detail;      /* WAL checkpoint rc/frames */
    uint64_t    rpo_checkpoints = 0;    /* checkpoints of data loss bound */
    std::string chunk_store_root;       /* "" when no chunk store was backed up */
    std::vector<DrFileDigest> files;
    std::string manifest_sha256;        /* self hash over every field above */
};

struct DrBackupOptions {
    std::string db_path;
    std::string chunk_store_dir; /* optional */
    std::string backup_dir;
    bool        copy_wal = true;
    bool        copy_shm = false;
};

struct DrBackupResult {
    bool              ok = false;
    std::string       code;  /* OK | RED:... | NODATA:drill-... */
    std::string       detail;
    DrBackupManifest  manifest;
    std::string       pages_path; /* meta/pages.sha256 (per-page digests) */
    uint32_t          files_hashed = 0;
    uint64_t          bytes_hashed = 0;
};

/* Checkpoint, copy and manifest. Never restores. */
DrBackupResult create_dr_backup(const DrBackupOptions& options);

struct DrRestoreResult {
    bool        ok = false;
    std::string code; /* OK | RED:CORRUPT_LEDGER | RED:REPLAY_DIVERGE | NODATA:drill-... */
    std::string detail;
    std::string restore_dir;

    bool        manifest_verified = false;
    uint32_t    files_verified = 0;
    uint32_t    files_corrupt = 0;
    std::vector<std::string> corrupt_files;

    bool        integrity_check_ok = false;
    std::string integrity_detail;
    uint32_t    pages_verified = 0;

    bool        state_hash_match = false;
    std::string pre_backup_state_sha256;
    std::string restored_state_sha256;

    uint32_t    chunks_verified = 0;
    uint32_t    chunks_corrupt = 0;
    std::string chunk_state; /* VERIFIED | NODATA:drill-chunk-store-unconfigured | RED:... */

    uint64_t    elapsed_ms = 0;
};

struct DrRestoreOptions {
    std::string backup_dir;
    std::string restore_dir; /* must be clean or absent */
};

/* Restore a backup produced by create_dr_backup into a clean directory and
 * validate it. */
DrRestoreResult restore_dr_backup(const DrRestoreOptions& options);

struct DrDrillOptions {
    std::string db_path;
    std::string chunk_store_dir;
    std::string backup_dir;
    std::string restore_dir; /* empty = <backup_dir>/restore */
    DrTargets   targets;
    bool        restore           = true;
    bool        keep_restore      = true;
    bool        emit_receipt      = true;
    std::string receipt_path; /* empty = <backup_dir>/dr-drill-receipt.json */
};

struct DrDrillReceipt {
    bool        ok = false;
    std::string code; /* OK | RED:... | NODATA:drill-... */

    std::string backup_dir;
    std::string restore_dir;
    std::string manifest_sha256;
    std::string receipt_path;
    std::string receipt_sha256;
    std::string receipt_json; /* canonical body; sha256(receipt_json) == receipt_sha256 */

    DrBackupResult  backup;
    DrRestoreResult restore_result;
    bool            restore_performed = false;

    DrBar       rpo;
    DrBar       rto;
    uint64_t    rpo_checkpoints = 0;
    uint64_t    rto_ms = 0;
};

/* Backup + restore + receipt. */
DrDrillReceipt run_dr_drill(const DrDrillOptions& options);

/* ---- reversible schema migration drill ---------------------------------- */

struct MigrationDrillOptions {
    std::string db_path;     /* never mutated: the drill works on a snapshot copy */
    std::string scratch_dir; /* empty = <db_path>.migration-drill */
    int         up_target = -1; /* -1 = latest known to the registry */
    bool        keep_scratch = false;
    bool        emit_receipt = false;
    std::string receipt_path;
};

struct MigrationDrillResult {
    bool        ok = false;
    std::string code; /* OK | RED:SCHEMA_IRREVERSIBLE | RED:ROW_LOSS | NODATA:drill-... */
    std::string detail;

    int version_before      = 0;
    int version_after_up    = 0;
    int version_after_down  = 0;
    uint64_t rows_before      = 0;
    uint64_t rows_after_up    = 0;
    uint64_t rows_after_down  = 0;

    std::string hash_before;
    std::string hash_after_up;
    std::string hash_after_down;
    bool        replay_hash_identical = false;

    std::vector<int> up_applied;
    std::vector<int> down_applied;

    std::string receipt_path;
    std::string receipt_sha256;
    std::string receipt_json;
};

/* Uses the canonical registry shipped by this binary. */
MigrationDrillResult run_migration_drill(const MigrationDrillOptions& options);
/* Drill an explicit registry (tests inject irreversible / lossy migrations). */
MigrationDrillResult run_migration_drill(
    const MigrationDrillOptions& options,
    const std::vector<cyber::storage::SchemaMigration>& migrations);

} // namespace cyber::upgrade
