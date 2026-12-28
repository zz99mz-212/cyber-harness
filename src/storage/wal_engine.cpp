#include "cyber/storage.hpp"

#include <sys/statvfs.h>

#include <algorithm>
#include <bit>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

namespace cyber::storage {

namespace fs = std::filesystem;

/* ============================================================================
 * Lock-order registry (Plan 31 Wave 8.0 / U15)
 *
 * `cyber::sync::TrackedMutex` (include/cyber/core.hpp) behaves like a
 * std::mutex but, in debug builds, keeps a process-wide lock-order graph and
 * aborts with exactly `RED:lock-order-inversion` BEFORE an AB-BA cycle could
 * deadlock. Under NDEBUG it is a zero-overhead std::mutex pass-through.
 *
 * AsyncWalWriter's mutex members are declared in include/cyber/storage.hpp,
 * so the hot critical sections in this translation unit take their locks from
 * the registry below instead of the header-owned member mutexes. Ids are
 * stable across the process (every TrackedMutex id must be < 64):
 *
 *   id 10  wal writer queue lock ......... RESERVED, not converted here:
 *           std::condition_variable::wait() requires unique_lock<std::mutex>,
 *           so converting it needs the header-owned cv_ to become
 *           std::condition_variable_any (outside this lane's file ownership).
 *   id 11  wal config lock ............... guard_cfg_ / retention_cfg_
 *   id 12  wal stats + checkpoint lock ... guard_stats_ / checkpoint diagnostics
 *   id 13  wal merkle status lock ........ merkle_status_
 * ========================================================================== */
namespace {
cyber::sync::TrackedMutex g_wal_cfg_lock{11};
cyber::sync::TrackedMutex g_wal_stats_lock{12};
cyber::sync::TrackedMutex g_wal_merkle_lock{13};
} // namespace

/* ============================================================================
 * SQLite error diagnostics
 *
 * The dynamic API (sqlite_dyn.hpp) exposes only the primary errcode, so the
 * extended code and its text are resolved from the already-open library
 * handle. The primary code alone cannot tell SQLITE_FULL (13) apart from
 * SQLITE_IOERR_* (10), SQLITE_BUSY (5) or SQLITE_READONLY (8).
 * ============================================================================ */

namespace {

using ExtendedErrcodeFn = int (*)(sqlite3*);
using ErrstrFn = const char* (*)(int);

ExtendedErrcodeFn extended_errcode_fn() {
    static ExtendedErrcodeFn fn = []() -> ExtendedErrcodeFn {
        void* handle = cyber::sqlite::Api::get().handle;
        if (!handle) return nullptr;
        return reinterpret_cast<ExtendedErrcodeFn>(dlsym(handle, "sqlite3_extended_errcode"));
    }();
    return fn;
}

ErrstrFn errstr_fn() {
    static ErrstrFn fn = []() -> ErrstrFn {
        void* handle = cyber::sqlite::Api::get().handle;
        if (!handle) return nullptr;
        return reinterpret_cast<ErrstrFn>(dlsym(handle, "sqlite3_errstr"));
    }();
    return fn;
}

uint64_t sat_mul_u64(uint64_t a, uint64_t b) noexcept {
    if (a == 0 || b == 0) return 0;
    const uint64_t max = std::numeric_limits<uint64_t>::max();
    return (a > max / b) ? max : a * b;
}

uint64_t sat_add_u64(uint64_t a, uint64_t b) noexcept {
    const uint64_t max = std::numeric_limits<uint64_t>::max();
    return (a > max - b) ? max : a + b;
}

int extended_error_code(sqlite3* db, int rc) {
    if (db == nullptr) return rc;
    ExtendedErrcodeFn fn = extended_errcode_fn();
    if (fn) {
        const int ext = fn(db);
        if (ext != 0 && ((ext & 0xff) == (rc & 0xff))) return ext;
    }
    const int api_rc = cyber::sqlite::Api::get().errcode(db);
    return api_rc != 0 ? api_rc : rc;
}

const char* sqlite_primary_name(int primary) noexcept {
    switch (primary) {
        case 0:  return "SQLITE_OK";
        case 1:  return "SQLITE_ERROR";
        case 2:  return "SQLITE_INTERNAL";
        case 3:  return "SQLITE_PERM";
        case 4:  return "SQLITE_ABORT";
        case 5:  return "SQLITE_BUSY";
        case 6:  return "SQLITE_LOCKED";
        case 7:  return "SQLITE_NOMEM";
        case 8:  return "SQLITE_READONLY";
        case 9:  return "SQLITE_INTERRUPT";
        case 10: return "SQLITE_IOERR";
        case 11: return "SQLITE_CORRUPT";
        case 12: return "SQLITE_NOTFOUND";
        case 13: return "SQLITE_FULL";
        case 14: return "SQLITE_CANTOPEN";
        case 15: return "SQLITE_PROTOCOL";
        case 16: return "SQLITE_EMPTY";
        case 17: return "SQLITE_SCHEMA";
        case 18: return "SQLITE_TOOBIG";
        case 19: return "SQLITE_CONSTRAINT";
        case 20: return "SQLITE_MISMATCH";
        case 21: return "SQLITE_MISUSE";
        case 22: return "SQLITE_NOLFS";
        case 23: return "SQLITE_AUTH";
        case 24: return "SQLITE_FORMAT";
        case 25: return "SQLITE_RANGE";
        case 26: return "SQLITE_NOTADB";
        default: return "SQLITE_UNKNOWN";
    }
}

std::string format_sqlite_error(sqlite3* db, int extended, const std::string& detail) {
    (void)db; /* kept for call-site symmetry; the text comes from errstr(extended) */
    const int primary = extended & 0xff;
    std::string message = std::string(sqlite_primary_name(primary)) + "(" +
                          std::to_string(primary) + "/" + std::to_string(extended) + ")";
    const char* text = nullptr;
    if (ErrstrFn fn = errstr_fn()) text = fn(extended);
    if (text != nullptr && *text != '\0') message += std::string(": ") + text;
    if (!detail.empty() && (text == nullptr || detail != text)) message += ": " + detail;
    return message;
}

WriteResult make_error_result(sqlite3* db, int rc, const std::string& detail) {
    if (rc == SQLITE_OK) return WriteResult{};
    if (rc == kWalRcDiskReserveBreach || rc == kWalRcDiskUnmeasured) {
        return WriteResult{rc, detail, 0, rc, classify_wal_failure(rc)};
    }
    const int extended = extended_error_code(db, rc);
    return WriteResult{rc, format_sqlite_error(db, extended, detail), 0, extended,
                       classify_wal_failure(extended)};
}

} // namespace

const char* wal_failure_kind_name(WalFailureKind kind) noexcept {
    switch (kind) {
        case WalFailureKind::None:              return "None";
        case WalFailureKind::DiskFull:          return "DiskFull";
        case WalFailureKind::DiskReserveBreach: return "DiskReserveBreach";
        case WalFailureKind::DiskUnmeasured:    return "DiskUnmeasured";
        case WalFailureKind::IoError:           return "IoError";
        case WalFailureKind::Busy:              return "Busy";
        case WalFailureKind::Locked:            return "Locked";
        case WalFailureKind::ReadOnly:          return "ReadOnly";
        case WalFailureKind::NoMemory:          return "NoMemory";
        case WalFailureKind::Corrupt:           return "Corrupt";
        case WalFailureKind::CannotOpen:        return "CannotOpen";
        case WalFailureKind::Constraint:        return "Constraint";
        case WalFailureKind::Abort:             return "Abort";
        case WalFailureKind::Other:             return "Other";
    }
    return "Other";
}

WalFailureKind classify_wal_failure(int extended_code) noexcept {
    if (extended_code == kWalRcDiskReserveBreach) return WalFailureKind::DiskReserveBreach;
    if (extended_code == kWalRcDiskUnmeasured) return WalFailureKind::DiskUnmeasured;
    switch (extended_code & 0xff) {
        case 13: return WalFailureKind::DiskFull;
        case 10: return WalFailureKind::IoError;
        case 5:  return WalFailureKind::Busy;
        case 6:  return WalFailureKind::Locked;
        case 8:  return WalFailureKind::ReadOnly;
        case 7:  return WalFailureKind::NoMemory;
        case 11: return WalFailureKind::Corrupt;
        case 14: return WalFailureKind::CannotOpen;
        case 19: return WalFailureKind::Constraint;
        case 4:  return WalFailureKind::Abort;
        default: return WalFailureKind::Other;
    }
}

/* ============================================================================
 * Canonical 28-Table Schema DDL (Plan 03 §1.3)
 * ============================================================================ */

static constexpr const char* kCanonicalSchemaSql = R"SQL(
-- === CONTROL & DAG (7) ===
CREATE TABLE IF NOT EXISTS daemon_state (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL,
    lamport_seq     INTEGER NOT NULL DEFAULT 0,
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id         TEXT PRIMARY KEY,
    dedup_key       TEXT NOT NULL,
    phase           TEXT NOT NULL CHECK (phase IN ('P0','P1','P2','P3','P4','P5','P6')),
    granularity     TEXT NOT NULL CHECK (granularity IN ('MACRO','FILE','SYMBOL','HOLE')),
    status          TEXT NOT NULL CHECK (status IN (
                        'READY','WAITING_DEPS','WAITING_LEASE','RUNNING','VERIFYING',
                        'SEALED','FAILED','CONFLICT','NCR_FILED','SUPERSEDED')),
    pillar          TEXT NOT NULL,
    target_path     TEXT NOT NULL,
    target_cid      INTEGER NOT NULL DEFAULT 0,
    priority_q16    INTEGER NOT NULL DEFAULT 32768,
    attempts        INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 5 CHECK (attempts <= max_attempts),
    result_sha256   TEXT DEFAULT NULL,
    created_ns      INTEGER NOT NULL,
    updated_ns      INTEGER NOT NULL,
    CHECK (status != 'SEALED' OR (result_sha256 IS NOT NULL AND length(result_sha256) = 64))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_open_dedup ON tasks(dedup_key)
    WHERE status IN ('READY','WAITING_DEPS','WAITING_LEASE','RUNNING','VERIFYING');

CREATE TABLE IF NOT EXISTS task_deps (
    task_id         TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    depends_on_id   TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    dep_kind        TEXT NOT NULL DEFAULT 'HARD' CHECK (dep_kind IN ('HARD','SOFT','ORDER')),
    PRIMARY KEY (task_id, depends_on_id)
);

CREATE TABLE IF NOT EXISTS scope_leases (
    lease_id        TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    scope_path      TEXT NOT NULL,
    holder_id       TEXT NOT NULL,
    lease_mode      TEXT NOT NULL CHECK (lease_mode IN ('SHARED','EXCLUSIVE')),
    acquired_ns     INTEGER NOT NULL,
    expires_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS handoff_queue (
    handoff_id      TEXT PRIMARY KEY,
    from_phase      TEXT NOT NULL CHECK (from_phase IN ('P0','P1','P2','P3','P4','P5','P6')),
    to_phase        TEXT NOT NULL CHECK (to_phase IN ('P0','P1','P2','P3','P4','P5','P6')),
    task_id         TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    payload_json    TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('PENDING','CLAIMED','DONE','DEAD')),
    created_ns      INTEGER NOT NULL,
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_phase_dags (
    dag_id          TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    spec_toml       TEXT NOT NULL,
    spec_sha256     TEXT NOT NULL CHECK (length(spec_sha256) = 64),
    active          INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cvr_state (
    cvr_id          TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    cycle_index     INTEGER NOT NULL DEFAULT 0,
    state           TEXT NOT NULL CHECK (state IN ('INIT','CONVERGING','CONVERGED','DIVERGED','ABORTED')),
    residual_f64    REAL NOT NULL DEFAULT 0.0,
    updated_ns      INTEGER NOT NULL
);

-- === EVENTS & SESSIONS (6) ===
CREATE TABLE IF NOT EXISTS events (
    event_id        TEXT PRIMARY KEY,
    lamport_seq     INTEGER NOT NULL,
    event_kind      TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    prev_sha256     TEXT NOT NULL CHECK (length(prev_sha256) = 64),
    event_sha256    TEXT NOT NULL CHECK (length(event_sha256) = 64),
    ts_ns           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS harness_native_session (
    hns_id          TEXT PRIMARY KEY CHECK (hns_id LIKE 'hns_%'),
    task_id         TEXT NOT NULL REFERENCES tasks(task_id),
    route_kind      TEXT NOT NULL CHECK (route_kind IN ('local-inproc','local-http','cloud-http')),
    model_id        TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('ISSUED','EXECUTING','VERIFYING','SEALED','FAILED','ABORTED')),
    failure_reason  TEXT NOT NULL DEFAULT '',
    prompt_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens   INTEGER NOT NULL DEFAULT 0,
    ttft_ms         REAL DEFAULT NULL,
    tok_per_s       REAL DEFAULT NULL,
    receipt_sha256  TEXT DEFAULT NULL,
    created_ns      INTEGER NOT NULL,
    updated_ns      INTEGER NOT NULL,
    CHECK (status != 'FAILED' OR length(trim(failure_reason)) > 0)
);

CREATE TABLE IF NOT EXISTS session_turns (
    turn_id         TEXT PRIMARY KEY,
    hns_id          TEXT NOT NULL REFERENCES harness_native_session(hns_id) ON DELETE CASCADE,
    turn_index      INTEGER NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('system','user','assistant','tool')),
    content_sha256  TEXT NOT NULL CHECK (length(content_sha256) = 64),
    token_count     INTEGER NOT NULL DEFAULT 0,
    ts_ns           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS net_call_receipts (
    call_id         TEXT PRIMARY KEY,
    hns_id          TEXT NOT NULL REFERENCES harness_native_session(hns_id) ON DELETE CASCADE,
    provider        TEXT NOT NULL,
    endpoint_hash   TEXT NOT NULL CHECK (length(endpoint_hash) = 64),
    http_status     INTEGER NOT NULL,
    latency_ms      REAL NOT NULL,
    req_sha256      TEXT NOT NULL CHECK (length(req_sha256) = 64),
    resp_sha256     TEXT NOT NULL CHECK (length(resp_sha256) = 64),
    ts_ns           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mission_clauses (
    clause_sha256   TEXT PRIMARY KEY CHECK (length(clause_sha256) = 64),
    source          TEXT NOT NULL,
    text            TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('ACTIVE','SUPERSEDED','RETIRED')),
    created_ns      INTEGER NOT NULL,
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_history (
    msg_id          TEXT PRIMARY KEY,
    session_key     TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('operator','harness','system')),
    content         TEXT NOT NULL,
    clause_sha256   TEXT DEFAULT NULL REFERENCES mission_clauses(clause_sha256),
    ts_ns           INTEGER NOT NULL
);

-- === METROLOGY & ASSURANCE (8) ===
CREATE TABLE IF NOT EXISTS objectives (
    objective_id    TEXT PRIMARY KEY,
    clause_sha256   TEXT NOT NULL REFERENCES mission_clauses(clause_sha256),
    title           TEXT NOT NULL,
    target_metric   TEXT NOT NULL,
    reward_weight   REAL NOT NULL DEFAULT 1.0,
    stop_point      REAL DEFAULT NULL,
    status          TEXT NOT NULL CHECK (status IN ('ACTIVE','SATISFIED','PAUSED','RETIRED')),
    created_ns      INTEGER NOT NULL,
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mutation_receipts (
    receipt_sha256  TEXT PRIMARY KEY CHECK (length(receipt_sha256) = 64),
    prior_sha256    TEXT NOT NULL CHECK (length(prior_sha256) = 64),
    clause_sha256   TEXT NOT NULL REFERENCES mission_clauses(clause_sha256),
    old_spec_sha256 TEXT NOT NULL CHECK (length(old_spec_sha256) = 64),
    new_spec_sha256 TEXT NOT NULL CHECK (length(new_spec_sha256) = 64),
    signer          TEXT NOT NULL CHECK (length(trim(signer)) > 0),
    hmac_sig        TEXT NOT NULL CHECK (length(hmac_sig) = 64),
    ts_ns           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS frontier_bars (
    metric_id           TEXT PRIMARY KEY,
    dimension           TEXT NOT NULL,
    direction           TEXT NOT NULL CHECK (direction IN ('MAX','MIN')),
    t0_floor            REAL NOT NULL,
    t2_frontier         REAL NOT NULL,
    t3_stretch          REAL NOT NULL,
    producer_rule       TEXT NOT NULL DEFAULT '',
    last_receipt_sha256 TEXT DEFAULT NULL,
    updated_by          TEXT NOT NULL DEFAULT 'worker',
    updated_ns          INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_frontier_bar_signed_mutation
BEFORE UPDATE ON frontier_bars
WHEN NEW.updated_by != 'operator'
  OR NEW.last_receipt_sha256 IS NULL
  OR length(NEW.last_receipt_sha256) != 64
  OR NOT EXISTS (
      SELECT 1 FROM mutation_receipts
      WHERE receipt_sha256 = NEW.last_receipt_sha256
        AND signer = 'operator'
  )
BEGIN
    SELECT RAISE(ABORT, 'CUTWIRE_RED:CW_UNSIGNED_BAR_MUTATION:unsigned_frontier_bar_mutation');
END;

CREATE TRIGGER IF NOT EXISTS trg_frontier_bar_signed_insert
BEFORE INSERT ON frontier_bars
WHEN NEW.updated_by != 'system_init'
  AND (
      NEW.updated_by != 'operator'
      OR NEW.last_receipt_sha256 IS NULL
      OR length(NEW.last_receipt_sha256) != 64
      OR NOT EXISTS (
          SELECT 1 FROM mutation_receipts
          WHERE receipt_sha256 = NEW.last_receipt_sha256
            AND signer = 'operator'
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'CUTWIRE_RED:CW_UNSIGNED_BAR_MUTATION:unsigned_frontier_bar_insert');
END;

CREATE TABLE IF NOT EXISTS eye_cells (
    cell_id         TEXT PRIMARY KEY,
    layer           TEXT NOT NULL,
    family          TEXT NOT NULL,
    metric_id       TEXT NOT NULL,
    evidence_state  TEXT NOT NULL CHECK (evidence_state IN ('MEASURED','HARVESTED','NA_LAWFUL','NO_PRODUCER','NODATA')),
    nodata_reason   TEXT NOT NULL DEFAULT '',
    value_f64       REAL,
    sample_n        INTEGER,
    ci_lo           REAL,
    ci_hi           REAL,
    mde             REAL,
    producer_id     TEXT NOT NULL,
    producer_sha256 TEXT NOT NULL,
    git_rev         TEXT NOT NULL,
    updated_ns      INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_eye_provenance_insert BEFORE INSERT ON eye_cells
WHEN NEW.evidence_state = 'MEASURED'
  AND (length(NEW.producer_sha256) != 64 OR NEW.producer_id LIKE 'NODATA:%' OR NEW.value_f64 IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'CUTWIRE_RED:CW_FAKE_GREEN_NO_SHA:unprovable_measured_cell');
END;

CREATE TABLE IF NOT EXISTS tuner_arms (
    arm_id          TEXT PRIMARY KEY,
    parameter_key   TEXT NOT NULL,
    value_json      TEXT NOT NULL,
    pulls           INTEGER NOT NULL DEFAULT 0,
    reward_sum      REAL NOT NULL DEFAULT 0.0,
    reward_sq_sum   REAL NOT NULL DEFAULT 0.0,
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS gan_findings (
    finding_id      TEXT PRIMARY KEY,
    plane_id        TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
    target_path     TEXT NOT NULL,
    summary         TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('OPEN','VERIFIED','FIXED','FALSE_POSITIVE')),
    ts_ns           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sabotage_blocks (
    block_id        TEXT PRIMARY KEY,
    hns_id          TEXT NOT NULL REFERENCES harness_native_session(hns_id),
    model_id        TEXT NOT NULL CHECK (length(trim(model_id)) > 0 AND lower(model_id) != 'unknown'),
    vector_code     TEXT NOT NULL CHECK (vector_code != 'CLEAN' AND vector_code LIKE 'V%'),
    severity        TEXT NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
    action          TEXT NOT NULL CHECK (action IN ('ACCEPT','WARN_AND_FLAG','INVESTIGATE','BLOCK')),
    root_cause      TEXT NOT NULL CHECK (root_cause IN ('MODEL_SABOTAGE','PREEXISTING_BASELINE','TASK_CONTRADICTION','DETECTOR_DEFECT','FIXTURE_NOISE')),
    target_path     TEXT NOT NULL,
    merkle_sha256   TEXT NOT NULL CHECK (length(merkle_sha256) = 64),
    ts_ns           INTEGER NOT NULL,
    evidence        TEXT NOT NULL DEFAULT '',
    evidence_sha256 TEXT NOT NULL DEFAULT '' CHECK (evidence_sha256 = '' OR length(evidence_sha256) = 64),
    repeat_fp_count INTEGER NOT NULL DEFAULT 0 CHECK (repeat_fp_count >= 0),
    detector_defect INTEGER NOT NULL DEFAULT 0 CHECK (detector_defect IN (0,1))
);

CREATE TABLE IF NOT EXISTS provider_health (
    provider_id     TEXT PRIMARY KEY,
    state           TEXT NOT NULL CHECK (state IN ('HEALTHY','DEGRADED','CIRCUIT_OPEN','OFFLINE')),
    error_rate_f64  REAL NOT NULL DEFAULT 0.0,
    p95_latency_ms  REAL NOT NULL DEFAULT 0.0,
    last_check_ns   INTEGER NOT NULL
);

-- === COGNITION & EVOLUTION (7) ===
CREATE TABLE IF NOT EXISTS kg_file_hashes (
    file_path       TEXT PRIMARY KEY,
    content_sha256  TEXT NOT NULL CHECK (length(content_sha256) = 64),
    lang_id         TEXT NOT NULL,
    mtime_ns        INTEGER NOT NULL,
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kg_node_meta (
    cid             INTEGER PRIMARY KEY,
    symbol_usr      TEXT NOT NULL UNIQUE,
    file_path       TEXT NOT NULL,
    node_kind       TEXT NOT NULL,
    liveness        TEXT NOT NULL CHECK (liveness IN ('PRODUCT-LIVE','LIB-EXPORT','TEST-ONLY','TOOL-ONLY','ORPHAN')),
    risk_q16        INTEGER NOT NULL DEFAULT 0,
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kg_edge_families (
    family_id       INTEGER PRIMARY KEY CHECK (family_id >= 0 AND family_id < 15),
    family_name     TEXT NOT NULL UNIQUE CHECK (
                        family_name IN (
                            'calls','imports','inherits','implements','contains',
                            'references','reads','writes','builds','links',
                            'tests','owns','depends','mutates','verifies'
                        )
                    )
);

CREATE TABLE IF NOT EXISTS gnn_model_weights (
    weight_id       TEXT PRIMARY KEY,
    model_arch      TEXT NOT NULL,
    epoch           INTEGER NOT NULL,
    chunk_sha256    TEXT NOT NULL CHECK (length(chunk_sha256) = 64),
    loss_f64        REAL NOT NULL,
    created_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS map_elites_archive (
    cell_key        TEXT PRIMARY KEY,
    behavior_json   TEXT NOT NULL,
    fitness_f64     REAL NOT NULL,
    genome_sha256   TEXT NOT NULL CHECK (length(genome_sha256) = 64),
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS crash_antibodies (
    antibody_id     TEXT PRIMARY KEY,
    signature_sha   TEXT NOT NULL UNIQUE CHECK (length(signature_sha) = 64),
    pattern_text    TEXT NOT NULL,
    remediation     TEXT NOT NULL,
    hit_count       INTEGER NOT NULL DEFAULT 0,
    updated_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS skill_macros (
    macro_id        TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    trigger_pattern TEXT NOT NULL,
    body_json       TEXT NOT NULL,
    success_rate    REAL NOT NULL DEFAULT 0.0,
    updated_ns      INTEGER NOT NULL
);

-- Seed the 15 canonical lowercase KG edge families
INSERT OR IGNORE INTO kg_edge_families (family_id, family_name) VALUES
    (0,  'calls'),
    (1,  'imports'),
    (2,  'inherits'),
    (3,  'implements'),
    (4,  'contains'),
    (5,  'references'),
    (6,  'reads'),
    (7,  'writes'),
    (8,  'builds'),
    (9,  'links'),
    (10, 'tests'),
    (11, 'owns'),
    (12, 'depends'),
    (13, 'mutates'),
    (14, 'verifies');
)SQL";

const char* AsyncWalWriter::canonical_schema_sql() noexcept {
    return kCanonicalSchemaSql;
}

const std::vector<std::string>& AsyncWalWriter::canonical_table_names() {
    static const std::vector<std::string> kTables = {
        "daemon_state", "tasks", "task_deps", "scope_leases", "handoff_queue",
        "custom_phase_dags", "cvr_state",
        "events", "harness_native_session", "session_turns", "net_call_receipts",
        "mission_clauses", "chat_history",
        "objectives", "frontier_bars", "mutation_receipts", "eye_cells",
        "tuner_arms", "gan_findings", "sabotage_blocks", "provider_health",
        "kg_file_hashes", "kg_node_meta", "kg_edge_families", "gnn_model_weights",
        "map_elites_archive", "crash_antibodies", "skill_macros"
    };
    return kTables;
}

const std::vector<std::string>& AsyncWalWriter::canonical_edge_families() {
    static const std::vector<std::string> kFamilies = {
        "calls", "imports", "inherits", "implements", "contains",
        "references", "reads", "writes", "builds", "links",
        "tests", "owns", "depends", "mutates", "verifies"
    };
    return kFamilies;
}

const std::vector<std::string>& AsyncWalWriter::canonical_auxiliary_table_names() {
    static const std::vector<std::string> kAuxTables = {
        "schema_migrations",
        "receipts_v3"
    };
    return kAuxTables;
}

std::string AsyncWalWriter::sqlite_version() {
    const auto& api = cyber::sqlite::Api::get();
    return api.libversion ? std::string(api.libversion()) : std::string();
}

int AsyncWalWriter::sqlite_version_number() {
    const auto& api = cyber::sqlite::Api::get();
    return api.libversion_number ? api.libversion_number() : 0;
}

/* ============================================================================
 * SQLite >= 3.51.3 enforcement seam (Plan 03 §1.1, REQ-07)
 * ============================================================================ */

namespace {
std::string sqlite_version_dotted(int version_number) {
    const int major = version_number / 1000000;
    const int minor = (version_number / 1000) % 1000;
    const int patch = version_number % 1000;
    return std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(patch);
}
} // namespace

SqliteVersionCheck evaluate_sqlite_version(int version_number) {
    SqliteVersionCheck result;
    result.version_number = version_number;
    result.version = sqlite_version_dotted(version_number);
    if (version_number < kSqliteMinVersionNumber) {
        result.ok = false;
        result.error = "NODATA:sqlite-too-old:" + result.version + ":min=3.51.3:num=" +
                       std::to_string(version_number);
        return result;
    }
    result.ok = true;
    return result;
}

SqliteVersionCheck check_sqlite_version() {
    return evaluate_sqlite_version(AsyncWalWriter::sqlite_version_number());
}

bool schema_sqlite_version_supported(int version_number, std::string& error) {
    const SqliteVersionCheck check = evaluate_sqlite_version(version_number);
    error = check.error;
    return check.ok;
}

/* ============================================================================
 * ReadOnlyConnection
 * ============================================================================ */

ReadOnlyConnection::ReadOnlyConnection(const std::string& db_path) {
    const SqliteVersionCheck version_check = check_sqlite_version();
    if (!version_check.ok) {
        throw std::runtime_error("ReadOnlyConnection open refused: " + version_check.error);
    }
    const auto& api = cyber::sqlite::Api::get();
    std::string uri = "file:" + db_path + "?mode=ro";
    int rc = api.open_v2(uri.c_str(), &db_,
                         SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX,
                         nullptr);
    if (rc != SQLITE_OK || !db_) {
        std::string msg = db_ ? api.errmsg(db_) : "sqlite3_open_v2(ro) failed";
        if (db_) {
            api.close_v2(db_);
            db_ = nullptr;
        }
        throw std::runtime_error("ReadOnlyConnection open failed: " + msg);
    }
    api.busy_timeout(db_, 5000);
    char* errmsg = nullptr;
    rc = api.exec(db_, "PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;", nullptr, nullptr, &errmsg);
    if (errmsg) api.free(errmsg);
    if (rc != SQLITE_OK) {
        api.close_v2(db_);
        db_ = nullptr;
        throw std::runtime_error("ReadOnlyConnection pragma failed");
    }
    const int user_version = schema_user_version(db_);
    const int known_version = latest_schema_version();
    if (user_version > known_version) {
        api.close_v2(db_);
        db_ = nullptr;
        throw std::runtime_error("ReadOnlyConnection schema-version-too-new:current=" +
                                 std::to_string(user_version) + ":known=" +
                                 std::to_string(known_version));
    }
}

ReadOnlyConnection::~ReadOnlyConnection() {
    if (db_) {
        cyber::sqlite::Api::get().close_v2(db_);
        db_ = nullptr;
    }
}

ReadOnlyConnection::ReadOnlyConnection(ReadOnlyConnection&& other) noexcept
    : db_(other.db_) {
    other.db_ = nullptr;
}

ReadOnlyConnection& ReadOnlyConnection::operator=(ReadOnlyConnection&& other) noexcept {
    if (this != &other) {
        if (db_) cyber::sqlite::Api::get().close_v2(db_);
        db_ = other.db_;
        other.db_ = nullptr;
    }
    return *this;
}

int ReadOnlyConnection::query_int64(const std::string& sql, int64_t& out_val, std::string* err) const {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db_, sql.c_str(), static_cast<int>(sql.size()), &stmt, nullptr);
    if (rc != SQLITE_OK) {
        if (err) *err = api.errmsg(db_);
        return rc;
    }
    rc = api.step(stmt);
    if (rc == SQLITE_ROW) {
        out_val = api.column_int64(stmt, 0);
        api.finalize(stmt);
        return SQLITE_OK;
    }
    if (rc == SQLITE_DONE) {
        api.finalize(stmt);
        return SQLITE_DONE;
    }
    if (err) *err = api.errmsg(db_);
    api.finalize(stmt);
    return rc;
}

int ReadOnlyConnection::query_string(const std::string& sql, std::string& out_val, std::string* err) const {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db_, sql.c_str(), static_cast<int>(sql.size()), &stmt, nullptr);
    if (rc != SQLITE_OK) {
        if (err) *err = api.errmsg(db_);
        return rc;
    }
    rc = api.step(stmt);
    if (rc == SQLITE_ROW) {
        const unsigned char* txt = api.column_text(stmt, 0);
        int len = api.column_bytes(stmt, 0);
        out_val = txt ? std::string(reinterpret_cast<const char*>(txt), static_cast<size_t>(len)) : std::string();
        api.finalize(stmt);
        return SQLITE_OK;
    }
    if (rc == SQLITE_DONE) {
        api.finalize(stmt);
        return SQLITE_DONE;
    }
    if (err) *err = api.errmsg(db_);
    api.finalize(stmt);
    return rc;
}

int ReadOnlyConnection::query_rows(const std::string& sql,
                                   std::vector<std::vector<std::string>>& out_rows,
                                   std::string* err) const {
    const auto& api = cyber::sqlite::Api::get();
    out_rows.clear();
    struct Ctx {
        std::vector<std::vector<std::string>>* rows;
    } ctx{&out_rows};

    auto cb = [](void* userdata, int argc, char** argv, char** /*cols*/) -> int {
        auto* c = static_cast<Ctx*>(userdata);
        std::vector<std::string> row;
        row.reserve(static_cast<size_t>(argc));
        for (int i = 0; i < argc; ++i) {
            row.emplace_back(argv[i] ? argv[i] : "");
        }
        c->rows->push_back(std::move(row));
        return 0;
    };

    char* errmsg = nullptr;
    int rc = api.exec(db_, sql.c_str(), cb, &ctx, &errmsg);
    if (rc != SQLITE_OK) {
        if (err) *err = errmsg ? std::string(errmsg) : std::string(api.errmsg(db_));
    }
    if (errmsg) api.free(errmsg);
    return rc;
}

/* ============================================================================
 * Merkle provenance ledger helpers (R30 S06)
 *
 * The frontier is the classic append-only Merkle mountain range stack: one
 * peak hash per binary level. These helpers persist it next to the leaves so an
 * event row and its leaf commit in the same SQLite transaction.
 * ============================================================================ */

namespace {

constexpr const char* kMerkleSchemaSql = R"SQL(
CREATE TABLE IF NOT EXISTS merkle_nodes (
    leaf_index      INTEGER PRIMARY KEY,
    leaf_sha256     TEXT NOT NULL CHECK (length(leaf_sha256) = 64)
);
CREATE TABLE IF NOT EXISTS merkle_frontier (
    level           INTEGER PRIMARY KEY,
    node_sha256     TEXT NOT NULL CHECK (length(node_sha256) = 64)
);
CREATE TABLE IF NOT EXISTS merkle_root (
    id              INTEGER PRIMARY KEY CHECK (id = 0),
    root_sha256     TEXT NOT NULL CHECK (length(root_sha256) = 64),
    leaf_count      INTEGER NOT NULL
);
)SQL";

int merkle_exec(sqlite3* db, const std::string& sql, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    char* errmsg = nullptr;
    const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        err = errmsg ? std::string(errmsg) : std::string(api.errmsg(db));
    }
    if (errmsg) api.free(errmsg);
    return rc;
}

int merkle_prepare(sqlite3* db, const char* sql, sqlite3_stmt** stmt, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    const int rc = api.prepare_v2(db, sql, -1, stmt, nullptr);
    if (rc != SQLITE_OK) err = api.errmsg(db);
    return rc;
}

std::string merkle_column_text(sqlite3_stmt* stmt, int col) {
    const auto& api = cyber::sqlite::Api::get();
    const unsigned char* txt = api.column_text(stmt, col);
    const int len = api.column_bytes(stmt, col);
    return txt ? std::string(reinterpret_cast<const char*>(txt), static_cast<size_t>(len))
               : std::string();
}

uint64_t merkle_parse_u64(const std::string& text) {
    return static_cast<uint64_t>(std::strtoull(text.c_str(), nullptr, 10));
}

int merkle_tables_exist(sqlite3* db, bool& exists, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    exists = false;
    sqlite3_stmt* stmt = nullptr;
    int rc = merkle_prepare(
        db,
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN "
        "('merkle_nodes','merkle_frontier','merkle_root');",
        &stmt, err);
    if (rc != SQLITE_OK) return rc;
    rc = api.step(stmt);
    if (rc == SQLITE_ROW) {
        exists = api.column_int64(stmt, 0) == 3;
        rc = SQLITE_OK;
    } else if (rc == SQLITE_DONE) {
        rc = SQLITE_OK;
    } else {
        err = api.errmsg(db);
    }
    api.finalize(stmt);
    return rc;
}

int merkle_load(sqlite3* db, MerkleLedger& ledger, std::string& stored_root,
                uint64_t& leaf_count, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    stored_root.clear();
    leaf_count = 0;
    {
        sqlite3_stmt* stmt = nullptr;
        int rc = merkle_prepare(db, "SELECT root_sha256, leaf_count FROM merkle_root WHERE id=0;",
                                &stmt, err);
        if (rc != SQLITE_OK) return rc;
        rc = api.step(stmt);
        if (rc == SQLITE_ROW) {
            stored_root = merkle_column_text(stmt, 0);
            leaf_count = static_cast<uint64_t>(api.column_int64(stmt, 1));
            rc = SQLITE_OK;
        } else if (rc == SQLITE_DONE) {
            rc = SQLITE_OK;
        } else {
            err = api.errmsg(db);
        }
        api.finalize(stmt);
        if (rc != SQLITE_OK) return rc;
    }

    std::vector<std::string> frontier;
    sqlite3_stmt* stmt = nullptr;
    int rc = merkle_prepare(db, "SELECT level, node_sha256 FROM merkle_frontier ORDER BY level;",
                            &stmt, err);
    if (rc != SQLITE_OK) return rc;
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        const int64_t level = api.column_int64(stmt, 0);
        if (level < 0 || static_cast<uint64_t>(level) >= MerkleLedger::kMaxLevels) {
            err = "RED:MERKLE_FRONTIER_LEVEL_OUT_OF_RANGE:" + std::to_string(level);
            api.finalize(stmt);
            return SQLITE_ERROR;
        }
        const size_t lv = static_cast<size_t>(level);
        if (frontier.size() <= lv) frontier.resize(lv + 1);
        frontier[lv] = merkle_column_text(stmt, 1);
    }
    if (rc != SQLITE_DONE) {
        err = api.errmsg(db);
        api.finalize(stmt);
        return rc;
    }
    api.finalize(stmt);

    /* The frontier is the binary decomposition of the leaf count: exactly
     * popcount(leaf_count) non-empty peaks. A mismatch is corruption, not a
     * tree to append onto. */
    uint64_t peaks = 0;
    for (const auto& peak : frontier) {
        if (!peak.empty()) ++peaks;
    }
    if (peaks != static_cast<uint64_t>(std::popcount(leaf_count))) {
        err = "RED:MERKLE_FRONTIER_SHAPE_MISMATCH";
        return SQLITE_ERROR;
    }
    ledger.load_frontier(std::move(frontier), leaf_count);
    return SQLITE_OK;
}

int merkle_store(sqlite3* db, const MerkleLedger& ledger, uint64_t index,
                 const std::string& leaf_sha, const std::string& root, std::string& err) {
    std::string sql = "DELETE FROM merkle_frontier;";
    const auto& frontier = ledger.frontier();
    for (size_t level = 0; level < frontier.size(); ++level) {
        if (frontier[level].empty()) continue;
        sql += "INSERT INTO merkle_frontier(level,node_sha256) VALUES(" +
               std::to_string(level) + ",'" + frontier[level] + "');";
    }
    sql += "INSERT INTO merkle_nodes(leaf_index,leaf_sha256) VALUES(" +
           std::to_string(index) + ",'" + leaf_sha + "');";
    sql += "INSERT OR REPLACE INTO merkle_root(id,root_sha256,leaf_count) VALUES(0,'" + root +
           "'," + std::to_string(ledger.size()) + ");";
    return merkle_exec(db, sql, err);
}

std::string merkle_event_sha(const std::string& event_id, uint64_t lamport_seq,
                             const std::string& event_kind, const std::string& payload_json,
                             const std::string& prev_sha, uint64_t ts_ns) {
    std::string material;
    material.reserve(event_id.size() + event_kind.size() + payload_json.size() +
                     prev_sha.size() + 96);
    material.append(event_id);
    material.push_back('\n');
    material.append(std::to_string(lamport_seq));
    material.push_back('\n');
    material.append(event_kind);
    material.push_back('\n');
    material.append(payload_json);
    material.push_back('\n');
    material.append(prev_sha);
    material.push_back('\n');
    material.append(std::to_string(ts_ns));
    return cyber::core::sha256_hex(material);
}

std::string merkle_event_sha(const EventAppend& event, const std::string& prev_sha) {
    return merkle_event_sha(event.event_id, event.lamport_seq, event.event_kind,
                            event.payload_json, prev_sha, event.ts_ns);
}

int merkle_last_event_sha(sqlite3* db, std::string& out, bool& any, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    any = false;
    out.assign(64, '0');
    sqlite3_stmt* stmt = nullptr;
    int rc = merkle_prepare(db, "SELECT event_sha256 FROM events ORDER BY rowid DESC LIMIT 1;",
                            &stmt, err);
    if (rc != SQLITE_OK) return rc;
    rc = api.step(stmt);
    if (rc == SQLITE_ROW) {
        out = merkle_column_text(stmt, 0);
        any = true;
        rc = SQLITE_OK;
    } else if (rc == SQLITE_DONE) {
        rc = SQLITE_OK;
    } else {
        err = api.errmsg(db);
    }
    api.finalize(stmt);
    return rc;
}

/* Reopen check: recompute the root from the persisted frontier and compare it
 * to the persisted parent root. A mismatch is a typed RED, never a pass. */
void merkle_reopen_check(sqlite3* db, std::string& status) {
    status = "NODATA:merkle-ledger-absent";
    bool exists = false;
    std::string err;
    if (merkle_tables_exist(db, exists, err) != SQLITE_OK) {
        status = "NODATA:merkle-schema-query-failed";
        return;
    }
    if (!exists) return;
    MerkleLedger ledger;
    std::string root;
    uint64_t count = 0;
    if (merkle_load(db, ledger, root, count, err) != SQLITE_OK) {
        status = "RED:MERKLE_LOAD_FAILED";
        return;
    }
    if (count == 0) {
        status = "OK:empty";
        return;
    }
    if (ledger.root() != root) {
        status = "RED:MERKLE_ROOT_MISMATCH";
        return;
    }
    status = "OK";
}

/* Forward migration for sabotage_blocks (Plan 30 §8.5 L4.4): add the
 * evidence / detector-defect columns to databases created before them and
 * install the repeated-false-positive trigger.  Existing rows are preserved;
 * every added column has a non-NULL default. */
int exec_ddl(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    char* errmsg = nullptr;
    const int rc = api.exec(db, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        err = errmsg ? std::string(errmsg) : std::string(api.errmsg(db));
    }
    if (errmsg) api.free(errmsg);
    return rc;
}

constexpr const char* kSabotageRepeatTriggerSql = R"SQL(
CREATE TRIGGER IF NOT EXISTS trg_sabotage_blocks_repeat_fp
AFTER INSERT ON sabotage_blocks
WHEN length(NEW.evidence_sha256) = 64
BEGIN
    UPDATE sabotage_blocks
       SET repeat_fp_count = (
               SELECT COUNT(*) - 1 FROM sabotage_blocks s
                WHERE s.vector_code = NEW.vector_code
                  AND s.target_path = NEW.target_path
                  AND s.evidence_sha256 = NEW.evidence_sha256),
           detector_defect = CASE
               WHEN (SELECT COUNT(*) FROM sabotage_blocks s
                      WHERE s.vector_code = NEW.vector_code
                        AND s.target_path = NEW.target_path
                        AND s.evidence_sha256 = NEW.evidence_sha256) > 1 THEN 1 ELSE 0 END
     WHERE block_id = NEW.block_id;
END;
)SQL";

int sabotage_blocks_migrate(sqlite3* db, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    std::vector<std::string> columns;
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db, "PRAGMA table_info(sabotage_blocks);", -1, &stmt, nullptr) !=
        SQLITE_OK) {
        err = api.errmsg(db);
        return SQLITE_ERROR;
    }
    while (api.step(stmt) == SQLITE_ROW) {
        const unsigned char* name = api.column_text(stmt, 1);
        if (name != nullptr) columns.emplace_back(reinterpret_cast<const char*>(name));
    }
    api.finalize(stmt);

    struct ColumnAdd {
        const char* name;
        const char* ddl;
    };
    static const ColumnAdd kAdds[] = {
        {"evidence", "ALTER TABLE sabotage_blocks ADD COLUMN evidence TEXT NOT NULL DEFAULT '';"},
        {"evidence_sha256",
         "ALTER TABLE sabotage_blocks ADD COLUMN evidence_sha256 TEXT NOT NULL DEFAULT '' "
         "CHECK (evidence_sha256 = '' OR length(evidence_sha256) = 64);"},
        {"repeat_fp_count",
         "ALTER TABLE sabotage_blocks ADD COLUMN repeat_fp_count INTEGER NOT NULL DEFAULT 0 "
         "CHECK (repeat_fp_count >= 0);"},
        {"detector_defect",
         "ALTER TABLE sabotage_blocks ADD COLUMN detector_defect INTEGER NOT NULL DEFAULT 0 "
         "CHECK (detector_defect IN (0,1));"},
    };
    for (const auto& add : kAdds) {
        if (std::find(columns.begin(), columns.end(), add.name) == columns.end()) {
            if (exec_ddl(db, add.ddl, err) != SQLITE_OK) return SQLITE_ERROR;
        }
    }
    return exec_ddl(db, kSabotageRepeatTriggerSql, err);
}

/* ============================================================================
 * Reversible schema migration helpers (Plan 03 §1.4, REQ-38)
 * ============================================================================ */

constexpr const char* kSchemaMigrationsSql = R"SQL(
CREATE TABLE IF NOT EXISTS schema_migrations (
    version         INTEGER PRIMARY KEY,
    applied_ns      INTEGER NOT NULL,
    checksum_sha256 TEXT NOT NULL CHECK (length(checksum_sha256) = 64),
    reversible      INTEGER NOT NULL CHECK (reversible IN (0,1))
);
)SQL";

int schema_table_exists(sqlite3* db, bool& exists, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    exists = false;
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(
        db,
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations';",
        -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }
    rc = api.step(stmt);
    if (rc == SQLITE_ROW) {
        exists = api.column_int64(stmt, 0) > 0;
        rc = SQLITE_OK;
    } else if (rc == SQLITE_DONE) {
        rc = SQLITE_OK;
    } else {
        err = api.errmsg(db);
    }
    api.finalize(stmt);
    return rc;
}

int schema_read_user_version(sqlite3* db, int& out, std::string& err) {
    out = 0;
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, "PRAGMA user_version;", -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }
    rc = api.step(stmt);
    if (rc == SQLITE_ROW) {
        out = api.column_int(stmt, 0);
        rc = SQLITE_OK;
    } else {
        err = rc == SQLITE_DONE ? "PRAGMA user_version returned no row" : api.errmsg(db);
        if (rc == SQLITE_DONE) rc = SQLITE_ERROR;
    }
    api.finalize(stmt);
    return rc;
}

int schema_set_user_version(sqlite3* db, int version, std::string& err) {
    const std::string sql = "PRAGMA user_version = " + std::to_string(version) + ";";
    return exec_ddl(db, sql.c_str(), err);
}

/* Defined with the coverage manifest further down this TU; declared here so
 * registry validation can use it as a static cut-wire. */
bool schema_table_is_protected(const std::string& table);

/* Every table a SQL script drops with `DROP TABLE [IF EXISTS] name`. The scan
 * is deliberately simple and case-insensitive: the down SQL in this registry
 * is hand-written, so a quoted or expression-based drop is a review failure,
 * and the protected-table check below is the load-bearing guard. */
std::vector<std::string> schema_dropped_tables(const std::string& sql) {
    std::string lower;
    lower.reserve(sql.size());
    for (const char c : sql) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    std::vector<std::string> tables;
    size_t pos = 0;
    constexpr const char* kDropTable = "drop table";
    while ((pos = lower.find(kDropTable, pos)) != std::string::npos) {
        size_t i = pos + std::strlen(kDropTable);
        while (i < lower.size() && std::isspace(static_cast<unsigned char>(lower[i]))) ++i;
        constexpr const char* kIfExists = "if exists";
        if (lower.compare(i, std::strlen(kIfExists), kIfExists) == 0) {
            i += std::strlen(kIfExists);
            while (i < lower.size() && std::isspace(static_cast<unsigned char>(lower[i]))) ++i;
        }
        const size_t start = i;
        while (i < lower.size() && (std::isalnum(static_cast<unsigned char>(lower[i])) ||
                                   lower[i] == '_')) {
            ++i;
        }
        if (i > start) tables.push_back(lower.substr(start, i - start));
        pos = i > pos ? i : pos + 1;
    }
    return tables;
}

bool schema_registry_valid(const std::vector<SchemaMigration>& sorted, std::string& err) {
    int previous = 0;
    for (const auto& m : sorted) {
        if (m.version <= 0 || m.version <= previous) {
            err = "RED:schema-migration-registry-invalid:version=" + std::to_string(m.version);
            return false;
        }
        previous = m.version;
        if (m.up_sql.empty()) {
            err = "RED:schema-migration-invalid:empty-up:" + std::to_string(m.version);
            return false;
        }
        if (m.irreversible()) {
            if (!m.down_sql.empty()) {
                err = "RED:schema-migration-irreversible-with-down:" +
                      std::to_string(m.version) + ":" + m.name;
                return false;
            }
            if (m.irreversible_reason.size() < 8) {
                err = "RED:schema-migration-irreversible-reason-undocumented:" +
                      std::to_string(m.version) + ":" + m.name;
                return false;
            }
        } else if (m.down_sql.empty()) {
            err = "RED:non-reversible-migration:" + std::to_string(m.version) + ":" + m.name;
            return false;
        }
        for (const auto& dropped : schema_dropped_tables(m.down_sql)) {
            if (schema_table_is_protected(dropped)) {
                err = "RED:migration-drops-protected-table:" + std::to_string(m.version) +
                      ":" + dropped;
                return false;
            }
        }
    }
    return true;
}

const SchemaMigration* schema_find_migration(const std::vector<SchemaMigration>& registry,
                                             int version) {
    for (const auto& m : registry) {
        if (m.version == version) return &m;
    }
    return nullptr;
}

bool schema_row_exists(sqlite3* db, int version, bool& exists, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    exists = false;
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, "SELECT count(*) FROM schema_migrations WHERE version=?1;",
                            -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return false;
    }
    api.bind_int(stmt, 1, version);
    rc = api.step(stmt);
    if (rc == SQLITE_ROW) {
        exists = api.column_int64(stmt, 0) > 0;
        rc = SQLITE_OK;
    } else if (rc != SQLITE_DONE) {
        err = api.errmsg(db);
    }
    api.finalize(stmt);
    return rc == SQLITE_OK || rc == SQLITE_DONE;
}

bool schema_verify_inner(sqlite3* db, const std::vector<SchemaMigration>& registry,
                         int current, int max_known, std::string& err) {
    if (current > max_known) {
        err = "NODATA:schema-version-too-new:current=" + std::to_string(current) +
              ":known=" + std::to_string(max_known);
        return false;
    }
    bool table_exists = false;
    std::string qerr;
    if (schema_table_exists(db, table_exists, qerr) != SQLITE_OK) {
        err = "RED:schema-migrations-table-query-failed:" + qerr;
        return false;
    }
    if (!table_exists) {
        if (current == 0) return true;
        err = "RED:schema-migration-row-missing:table-absent:user_version=" +
              std::to_string(current);
        return false;
    }

    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(
        db, "SELECT version, checksum_sha256, reversible FROM schema_migrations ORDER BY version;",
        -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = "RED:schema-migrations-query-failed:" + std::string(api.errmsg(db));
        return false;
    }
    struct Row {
        int version = 0;
        std::string checksum;
        int reversible = 0;
    };
    std::vector<Row> rows;
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        Row row;
        row.version = api.column_int(stmt, 0);
        const unsigned char* txt = api.column_text(stmt, 1);
        const int len = api.column_bytes(stmt, 1);
        row.checksum = txt ? std::string(reinterpret_cast<const char*>(txt),
                                         static_cast<size_t>(len)) : std::string();
        row.reversible = api.column_int(stmt, 2);
        rows.push_back(std::move(row));
    }
    if (rc != SQLITE_DONE) {
        const std::string msg = api.errmsg(db);
        api.finalize(stmt);
        err = "RED:schema-migrations-query-failed:" + msg;
        return false;
    }
    api.finalize(stmt);

    if (current == 0 && !rows.empty()) {
        err = "RED:schema-version-mismatch:user_version=0:rows=" +
              std::to_string(rows.size());
        return false;
    }
    for (const auto& row : rows) {
        const SchemaMigration* m = schema_find_migration(registry, row.version);
        if (!m) {
            err = "RED:schema-migration-row-unknown:" + std::to_string(row.version);
            return false;
        }
        if (row.version > current) {
            err = "RED:schema-version-mismatch:row=" + std::to_string(row.version) +
                  ":user_version=" + std::to_string(current);
            return false;
        }
        if (row.checksum != m->checksum_sha256()) {
            err = "RED:schema-migration-checksum-mismatch:" + std::to_string(row.version);
            return false;
        }
        const int expected_reversible = m->reversible() ? 1 : 0;
        if (row.reversible != expected_reversible) {
            err = "RED:non-reversible-migration:" + std::to_string(row.version) + ":" + m->name;
            return false;
        }
    }
    for (const auto& m : registry) {
        if (m.version <= current) {
            bool found = false;
            for (const auto& row : rows) {
                if (row.version == m.version) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                err = "RED:schema-migration-row-missing:" + std::to_string(m.version);
                return false;
            }
        }
    }
    return true;
}

std::vector<SchemaMigration> schema_sorted_registry(
    const std::vector<SchemaMigration>& migrations) {
    std::vector<SchemaMigration> sorted = migrations.empty() ? canonical_schema_migrations()
                                                             : migrations;
    std::sort(sorted.begin(), sorted.end(),
              [](const SchemaMigration& a, const SchemaMigration& b) {
                  return a.version < b.version;
              });
    return sorted;
}

} // namespace

/* ============================================================================
 * Reversible schema migrations (Plan 03 §1.4, REQ-38)
 * ============================================================================ */

std::string schema_migration_checksum(const SchemaMigration& migration) {
    return cyber::core::sha256_hex(migration.up_sql + "\n--down--\n" + migration.down_sql);
}

std::string SchemaMigration::checksum_sha256() const {
    return schema_migration_checksum(*this);
}

namespace {

/* Plan 12 CP2 `cvr_state` promoted setpoint/belief ledger. The text is
 * byte-identical to cyber::control::cvr_state_migration_up_sql()/down_sql()
 * (src/control/setpoint_registry.cpp), which owns the governor-side SQL
 * builder; this registry owns when it runs. Both are compared by
 * tests/test_plan12_storage_migrations.cpp so they cannot drift. The ten
 * nullable columns leave every legacy six-column row and its digest intact. */
constexpr const char* kCvrStatePromoteUpSql =
    "ALTER TABLE cvr_state ADD COLUMN band INTEGER;\n"
    "ALTER TABLE cvr_state ADD COLUMN owner INTEGER;\n"
    "ALTER TABLE cvr_state ADD COLUMN setpoint_f64 REAL;\n"
    "ALTER TABLE cvr_state ADD COLUMN mde_f64 REAL;\n"
    "ALTER TABLE cvr_state ADD COLUMN deadband_f64 REAL;\n"
    "ALTER TABLE cvr_state ADD COLUMN hysteresis_f64 REAL;\n"
    "ALTER TABLE cvr_state ADD COLUMN estimate_f64 REAL;\n"
    "ALTER TABLE cvr_state ADD COLUMN cov_f64 REAL;\n"
    "ALTER TABLE cvr_state ADD COLUMN regime INTEGER;\n"
    "ALTER TABLE cvr_state ADD COLUMN spec_sha256 TEXT;";
constexpr const char* kCvrStatePromoteDownSql =
    "ALTER TABLE cvr_state DROP COLUMN spec_sha256;\n"
    "ALTER TABLE cvr_state DROP COLUMN regime;\n"
    "ALTER TABLE cvr_state DROP COLUMN cov_f64;\n"
    "ALTER TABLE cvr_state DROP COLUMN estimate_f64;\n"
    "ALTER TABLE cvr_state DROP COLUMN hysteresis_f64;\n"
    "ALTER TABLE cvr_state DROP COLUMN deadband_f64;\n"
    "ALTER TABLE cvr_state DROP COLUMN mde_f64;\n"
    "ALTER TABLE cvr_state DROP COLUMN setpoint_f64;\n"
    "ALTER TABLE cvr_state DROP COLUMN owner;\n"
    "ALTER TABLE cvr_state DROP COLUMN band;";

/* Plan 11 §2 receipt.v3 persistence ledger. The DDL is the `receipts_v3`
 * table shipped in sql/migrations/control_v3.sql (the manifest-checked
 * migration for build/cyberd_control.db): a Lamport-chained receipt ledger
 * with the producer != judge constraint enforced by the table itself. It is
 * an AUXILIARY table - the 28-table core inventory is unchanged. */
constexpr const char* kReceiptsV3UpSql = R"SQL(
CREATE TABLE IF NOT EXISTS receipts_v3 (
  receipt_id       TEXT    PRIMARY KEY,
  lamport_seq      INTEGER NOT NULL UNIQUE,
  prev_receipt_sha TEXT    NOT NULL,
  receipt_sha256   TEXT    NOT NULL UNIQUE,
  hmac_sha256_hex  TEXT    NOT NULL,
  task_id          TEXT    NOT NULL,
  workflow_id      TEXT    NOT NULL,
  producer_plane   TEXT    NOT NULL,
  judge_plane      TEXT    NOT NULL,
  verdict          TEXT    NOT NULL CHECK (verdict IN ('SEALED','FAILED','NODATA','WAIVED','REJECTED')),
  reason_code      TEXT    NOT NULL,
  adjusted_kill    REAL,
  clopper_lower95  REAL,
  verifier_power   REAL,
  joules_used      REAL,
  wall_ms          INTEGER NOT NULL,
  head_git_sha     TEXT    NOT NULL,
  artifact_json    TEXT    NOT NULL,
  created_at_ns    INTEGER NOT NULL,
  CHECK (producer_plane <> judge_plane)
);
CREATE INDEX IF NOT EXISTS idx_receipts_v3_task     ON receipts_v3(task_id);
CREATE INDEX IF NOT EXISTS idx_receipts_v3_verdict  ON receipts_v3(verdict, created_at_ns DESC);
CREATE INDEX IF NOT EXISTS idx_receipts_v3_lamport  ON receipts_v3(lamport_seq DESC);
)SQL";
constexpr const char* kReceiptsV3DownSql =
    "DROP INDEX IF EXISTS idx_receipts_v3_lamport;\n"
    "DROP INDEX IF EXISTS idx_receipts_v3_verdict;\n"
    "DROP INDEX IF EXISTS idx_receipts_v3_task;\n"
    "DROP TABLE IF EXISTS receipts_v3;";

} // namespace

const std::vector<SchemaMigration>& canonical_schema_migrations() {
    static const std::vector<SchemaMigration> kMigrations = {
        SchemaMigration{
            1,
            "events_ts_ns_index",
            "CREATE INDEX IF NOT EXISTS idx_events_ts_ns ON events(ts_ns);",
            "DROP INDEX IF EXISTS idx_events_ts_ns;"
        },
        SchemaMigration{
            2,
            "cvr_state_setpoint_ledger",
            kCvrStatePromoteUpSql,
            kCvrStatePromoteDownSql
        },
        SchemaMigration{
            3,
            "receipts_v3_persistence",
            kReceiptsV3UpSql,
            kReceiptsV3DownSql,
            {"receipts_v3"},
            {}
        }
    };
    return kMigrations;
}

int latest_schema_version() {
    const auto& registry = canonical_schema_migrations();
    return registry.empty() ? 0 : registry.back().version;
}

int schema_user_version(sqlite3* db, bool* ok) {
    if (ok) *ok = false;
    if (db == nullptr) return 0;
    int version = 0;
    std::string err;
    if (schema_read_user_version(db, version, err) != SQLITE_OK) return 0;
    if (ok) *ok = true;
    return version;
}

SchemaMigrationResult schema_migrate(sqlite3* db, int target_version) {
    return schema_migrate(db, target_version, canonical_schema_migrations());
}

SchemaMigrationResult schema_migrate(sqlite3* db, int target_version,
                                     const std::vector<SchemaMigration>& migrations) {
    SchemaMigrationResult result;
    if (db == nullptr) {
        result.error = "NODATA:schema-null-db";
        return result;
    }
    std::string sqlite_version_err;
    if (!schema_sqlite_version_supported(AsyncWalWriter::sqlite_version_number(),
                                         sqlite_version_err)) {
        result.error = sqlite_version_err;
        return result;
    }
    std::vector<SchemaMigration> registry = schema_sorted_registry(migrations);
    std::string registry_err;
    if (!schema_registry_valid(registry, registry_err)) {
        result.error = registry_err;
        return result;
    }
    int current = 0;
    std::string err;
    if (schema_read_user_version(db, current, err) != SQLITE_OK) {
        result.error = "RED:schema-version-unreadable:" + err;
        return result;
    }
    result.user_version_before = current;
    result.user_version_after = current;
    const int max_known = registry.empty() ? 0 : registry.back().version;
    if (current > max_known) {
        result.error = "NODATA:schema-version-too-new:current=" + std::to_string(current) +
                       ":known=" + std::to_string(max_known);
        return result;
    }
    const int target = target_version < 0 ? max_known : target_version;
    if (target > max_known) {
        result.error = "NODATA:schema-unknown-target:" + std::to_string(target) +
                       ":known=" + std::to_string(max_known);
        return result;
    }
    if (target < current) {
        result.error = "NODATA:schema-downgrade-refused:current=" + std::to_string(current) +
                       ":target=" + std::to_string(target);
        return result;
    }
    if (!schema_verify_inner(db, registry, current, max_known, err)) {
        result.error = err;
        return result;
    }

    for (const auto& m : registry) {
        if (m.version <= current || m.version > target) continue;
        if (exec_ddl(db, "BEGIN IMMEDIATE;", err) != SQLITE_OK) {
            result.error = "RED:schema-begin-failed:" + err;
            return result;
        }
        if (exec_ddl(db, kSchemaMigrationsSql, err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-migrations-table-create-failed:" + err;
            return result;
        }
        bool row_exists = false;
        if (!schema_row_exists(db, m.version, row_exists, err)) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-migration-row-check-failed:" + err;
            return result;
        }
        if (row_exists) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-migration-row-unexpected:" + std::to_string(m.version);
            return result;
        }
        if (exec_ddl(db, m.up_sql.c_str(), err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-migration-failed:" + std::to_string(m.version) + ":" + err;
            return result;
        }
        const std::string checksum = m.checksum_sha256();
        const uint64_t applied_ns = cyber::core::now_ns();
        const std::string insert_sql =
            "INSERT INTO schema_migrations(version, applied_ns, checksum_sha256, reversible) "
            "VALUES(" + std::to_string(m.version) + "," + std::to_string(applied_ns) + ",'" +
            checksum + "'," + std::to_string(m.reversible() ? 1 : 0) + ");";
        if (exec_ddl(db, insert_sql.c_str(), err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-migration-record-failed:" + std::to_string(m.version) +
                           ":" + err;
            return result;
        }
        if (schema_set_user_version(db, m.version, err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-user-version-failed:" + std::to_string(m.version) + ":" +
                           err;
            return result;
        }
        if (exec_ddl(db, "COMMIT;", err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-commit-failed:" + std::to_string(m.version) + ":" + err;
            return result;
        }
        current = m.version;
        result.user_version_after = current;
        result.applied_versions.push_back(m.version);
    }
    result.user_version_after = current;
    result.ok = true;
    return result;
}

SchemaMigrationResult schema_rollback(sqlite3* db, int target_version) {
    return schema_rollback(db, target_version, canonical_schema_migrations());
}

SchemaMigrationResult schema_rollback(sqlite3* db, int target_version,
                                      const std::vector<SchemaMigration>& migrations) {
    SchemaMigrationResult result;
    if (db == nullptr) {
        result.error = "NODATA:schema-null-db";
        return result;
    }
    std::string sqlite_version_err;
    if (!schema_sqlite_version_supported(AsyncWalWriter::sqlite_version_number(),
                                         sqlite_version_err)) {
        result.error = sqlite_version_err;
        return result;
    }
    if (target_version < 0) {
        result.error = "NODATA:schema-rollback-invalid-target:" +
                       std::to_string(target_version);
        return result;
    }
    std::vector<SchemaMigration> registry = schema_sorted_registry(migrations);
    std::string registry_err;
    if (!schema_registry_valid(registry, registry_err)) {
        result.error = registry_err;
        return result;
    }
    int current = 0;
    std::string err;
    if (schema_read_user_version(db, current, err) != SQLITE_OK) {
        result.error = "RED:schema-version-unreadable:" + err;
        return result;
    }
    result.user_version_before = current;
    result.user_version_after = current;
    const int max_known = registry.empty() ? 0 : registry.back().version;
    if (current > max_known) {
        result.error = "NODATA:schema-version-too-new:current=" + std::to_string(current) +
                       ":known=" + std::to_string(max_known);
        return result;
    }
    if (target_version > current) {
        result.error = "NODATA:schema-rollback-target-above-current:current=" +
                       std::to_string(current) + ":target=" + std::to_string(target_version);
        return result;
    }
    if (!schema_verify_inner(db, registry, current, max_known, err)) {
        result.error = err;
        return result;
    }
    if (target_version == current) {
        result.ok = true;
        return result;
    }
    if (target_version > 0) {
        bool exists = false;
        if (!schema_row_exists(db, target_version, exists, err)) {
            result.error = "RED:schema-row-check-failed:" + err;
            return result;
        }
        if (!exists) {
            result.error = "NODATA:schema-rollback-target-not-applied:" +
                           std::to_string(target_version);
            return result;
        }
    }

    std::vector<int> applied;
    {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* stmt = nullptr;
        int rc = api.prepare_v2(
            db, "SELECT version FROM schema_migrations WHERE version > ?1 ORDER BY version DESC;",
            -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            result.error = "RED:schema-rollback-query-failed:" + std::string(api.errmsg(db));
            return result;
        }
        api.bind_int(stmt, 1, target_version);
        while ((rc = api.step(stmt)) == SQLITE_ROW) {
            applied.push_back(api.column_int(stmt, 0));
        }
        if (rc != SQLITE_DONE) {
            const std::string msg = api.errmsg(db);
            api.finalize(stmt);
            result.error = "RED:schema-rollback-query-failed:" + msg;
            return result;
        }
        api.finalize(stmt);
    }

    /* Fail closed BEFORE any down runs: an irreversible marker is never
     * crossed, and the refusal names the documented data-loss reason. */
    for (const int version : applied) {
        const SchemaMigration* m = schema_find_migration(registry, version);
        if (m != nullptr && m->irreversible()) {
            result.error = "RED:irreversible-migration:" + std::to_string(version) + ":" +
                           m->name + ":" + m->irreversible_reason;
            return result;
        }
    }

    for (const int version : applied) {
        const SchemaMigration* m = schema_find_migration(registry, version);
        if (!m) {
            result.error = "RED:schema-migration-row-unknown:" + std::to_string(version);
            return result;
        }
        if (!m->reversible()) {
            result.error = "RED:non-reversible-migration:" + std::to_string(version) + ":" +
                           m->name;
            return result;
        }
        if (exec_ddl(db, "BEGIN IMMEDIATE;", err) != SQLITE_OK) {
            result.error = "RED:schema-begin-failed:" + err;
            return result;
        }
        if (exec_ddl(db, m->down_sql.c_str(), err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-rollback-failed:" + std::to_string(version) + ":" + err;
            return result;
        }
        const std::string delete_sql =
            "DELETE FROM schema_migrations WHERE version=" + std::to_string(version) + ";";
        if (exec_ddl(db, delete_sql.c_str(), err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-rollback-record-failed:" + std::to_string(version) + ":" +
                           err;
            return result;
        }
        int remaining = 0;
        {
            const auto& api = cyber::sqlite::Api::get();
            sqlite3_stmt* stmt = nullptr;
            int rc = api.prepare_v2(db, "SELECT COALESCE(MAX(version),0) FROM schema_migrations;",
                                    -1, &stmt, nullptr);
            if (rc != SQLITE_OK) {
                std::string rb_err;
                exec_ddl(db, "ROLLBACK;", rb_err);
                result.error = "RED:schema-rollback-version-query-failed:" +
                               std::string(api.errmsg(db));
                return result;
            }
            rc = api.step(stmt);
            if (rc != SQLITE_ROW) {
                const std::string msg = api.errmsg(db);
                api.finalize(stmt);
                std::string rb_err;
                exec_ddl(db, "ROLLBACK;", rb_err);
                result.error = "RED:schema-rollback-version-query-failed:" + msg;
                return result;
            }
            remaining = api.column_int(stmt, 0);
            api.finalize(stmt);
        }
        if (schema_set_user_version(db, remaining, err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-user-version-failed:" + std::to_string(remaining) + ":" +
                           err;
            return result;
        }
        if (exec_ddl(db, "COMMIT;", err) != SQLITE_OK) {
            std::string rb_err;
            exec_ddl(db, "ROLLBACK;", rb_err);
            result.error = "RED:schema-commit-failed:" + std::to_string(version) + ":" + err;
            return result;
        }
        current = remaining;
        /* Each rollback commits its own transaction, so a later failure must
         * report the version actually on disk, never the pre-attempt one. */
        result.user_version_after = current;
        result.rolled_back_versions.push_back(version);
    }
    result.user_version_after = current;
    result.ok = true;
    return result;
}

SchemaMigrationResult schema_verify(sqlite3* db) {
    return schema_verify(db, canonical_schema_migrations());
}

SchemaMigrationResult schema_verify(sqlite3* db,
                                    const std::vector<SchemaMigration>& migrations) {
    SchemaMigrationResult result;
    if (db == nullptr) {
        result.error = "NODATA:schema-null-db";
        return result;
    }
    std::string sqlite_version_err;
    if (!schema_sqlite_version_supported(AsyncWalWriter::sqlite_version_number(),
                                         sqlite_version_err)) {
        result.error = sqlite_version_err;
        return result;
    }
    std::vector<SchemaMigration> registry = schema_sorted_registry(migrations);
    std::string registry_err;
    if (!schema_registry_valid(registry, registry_err)) {
        result.error = registry_err;
        return result;
    }
    int current = 0;
    std::string err;
    if (schema_read_user_version(db, current, err) != SQLITE_OK) {
        result.error = "RED:schema-version-unreadable:" + err;
        return result;
    }
    result.user_version_before = current;
    result.user_version_after = current;
    const int max_known = registry.empty() ? 0 : registry.back().version;
    if (!schema_verify_inner(db, registry, current, max_known, err)) {
        result.error = err;
        return result;
    }
    result.ok = true;
    return result;
}

bool storage_integrity_check(sqlite3* db, std::string& detail) {
    detail.clear();
    if (db == nullptr) {
        detail = "RED:integrity-check-null-db";
        return false;
    }
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, "PRAGMA quick_check;", -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        detail = "RED:integrity-check-failed:" + std::string(api.errmsg(db));
        return false;
    }
    std::string joined;
    bool first = true;
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        const unsigned char* txt = api.column_text(stmt, 0);
        const int len = api.column_bytes(stmt, 0);
        const std::string row = txt ? std::string(reinterpret_cast<const char*>(txt),
                                                   static_cast<size_t>(len)) : std::string();
        if (!first) joined += "; ";
        joined += row;
        first = false;
    }
    if (rc != SQLITE_DONE) {
        const std::string msg = api.errmsg(db);
        api.finalize(stmt);
        detail = "RED:integrity-check-failed:" + msg;
        return false;
    }
    api.finalize(stmt);
    if (joined != "ok") {
        detail = "RED:integrity-check-failed:" +
                 (joined.empty() ? std::string("empty") : joined);
        return false;
    }
    SchemaMigrationResult vr = schema_verify(db);
    if (!vr.ok) {
        detail = vr.error;
        return false;
    }
    detail = "OK";
    return true;
}

/* ============================================================================
 * AsyncWalWriter
 * ============================================================================ */

int AsyncWalWriter::exec_simple(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    char* errmsg = nullptr;
    int rc = api.exec(db, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        err = errmsg ? std::string(errmsg) : std::string(api.errmsg(db));
    }
    if (errmsg) api.free(errmsg);
    return rc;
}

AsyncWalWriter::AsyncWalWriter(const std::string& db_path, bool init_schema)
    : db_path_(db_path) {
    const SqliteVersionCheck version_check = check_sqlite_version();
    if (!version_check.ok) {
        throw std::runtime_error("AsyncWalWriter open refused: " + version_check.error);
    }
    fs::path p(db_path_);
    if (p.has_parent_path()) {
        std::error_code ec;
        fs::create_directories(p.parent_path(), ec);
    }

    const auto& api = cyber::sqlite::Api::get();
    int rc = api.open_v2(db_path_.c_str(), &db_,
                         SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                         nullptr);
    if (rc != SQLITE_OK || !db_) {
        std::string msg = db_ ? api.errmsg(db_) : "sqlite3_open_v2(rw) failed";
        if (db_) {
            api.close_v2(db_);
            db_ = nullptr;
        }
        throw std::runtime_error("AsyncWalWriter open failed: " + msg);
    }

    api.busy_timeout(db_, 5000);
    std::string err;
    /* WAL hygiene: cap the on-disk WAL after checkpoint (64 MiB hard ceiling)
     * and keep a passive autocheckpoint backstop. The writer still checkpoints
     * itself every 50 commits or at 32 MiB WAL, and on idle/shutdown. */
    const std::string pragmas =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"
        "PRAGMA foreign_keys=ON;"
        "PRAGMA busy_timeout=5000;"
        "PRAGMA cache_size=-65536;"
        "PRAGMA temp_store=MEMORY;"
        "PRAGMA journal_size_limit=" + std::to_string(kJournalSizeLimitBytes) + ";"
        "PRAGMA wal_autocheckpoint=" + std::to_string(kWalAutocheckpointPages) + ";";
    if (exec_simple(db_, pragmas.c_str(), err) != SQLITE_OK) {
        api.close_v2(db_);
        db_ = nullptr;
        throw std::runtime_error("AsyncWalWriter pragma setup failed: " + err);
    }

    if (init_schema) {
        if (exec_simple(db_, kCanonicalSchemaSql, err) != SQLITE_OK) {
            api.close_v2(db_);
            db_ = nullptr;
            throw std::runtime_error("AsyncWalWriter schema init failed: " + err);
        }
        if (sabotage_blocks_migrate(db_, err) != SQLITE_OK) {
            api.close_v2(db_);
            db_ = nullptr;
            throw std::runtime_error("AsyncWalWriter sabotage_blocks migration failed: " + err);
        }
        const SchemaMigrationResult migration_result = schema_migrate(db_, -1);
        if (!migration_result.ok) {
            api.close_v2(db_);
            db_ = nullptr;
            throw std::runtime_error("AsyncWalWriter schema migration failed: " +
                                     migration_result.error);
        }
        int log_frames = 0, ckpt_frames = 0;
        api.wal_checkpoint_v2(db_, "main", SQLITE_CHECKPOINT_TRUNCATE, &log_frames, &ckpt_frames);
    }

    {
        std::string integrity_detail;
        if (!storage_integrity_check(db_, integrity_detail)) {
            api.close_v2(db_);
            db_ = nullptr;
            throw std::runtime_error("AsyncWalWriter storage integrity check failed: " +
                                     integrity_detail);
        }
    }

    /* Reopen check: if a Merkle ledger is already persisted, its parent root
     * must match the frontier. A mismatch is surfaced as a typed RED. */
    {
        std::string status;
        merkle_reopen_check(db_, status);
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_merkle_lock);
        merkle_status_ = std::move(status);
    }

    worker_ = std::thread(&AsyncWalWriter::writer_loop, this);
}

AsyncWalWriter::~AsyncWalWriter() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        stop_ = true;
    }
    cv_.notify_one();
    if (worker_.joinable()) {
        worker_.join();
    }
    if (db_) {
        const auto& api = cyber::sqlite::Api::get();
        std::string ckpt_err;
        const int ckpt_rc = checkpoint_truncate(ckpt_err);
        if (ckpt_rc != SQLITE_OK) {
            /* A destructor cannot return a value; report loudly instead of
             * swallowing the failure (Plan 03 §1.2). */
            std::fprintf(stderr, "[wal] shutdown checkpoint failed rc=%d: %s\n",
                         ckpt_rc, ckpt_err.c_str());
        }
        api.close_v2(db_);
        db_ = nullptr;
    }
}

std::future<WriteResult> AsyncWalWriter::submit_sql(std::string sql) {
    return submit([s = std::move(sql)](sqlite3* db, std::string& err) -> int {
        return exec_simple(db, s.c_str(), err);
    });
}

std::future<WriteResult> AsyncWalWriter::submit(WriteFn fn) {
    PendingOp op;
    op.fn = std::move(fn);
    auto fut = op.promise.get_future();
    {
        std::lock_guard<std::mutex> lk(mu_);
        queue_.push_back(std::move(op));
    }
    cv_.notify_one();
    return fut;
}

WriteResult AsyncWalWriter::exec_sync(std::string sql) {
    return submit_sql(std::move(sql)).get();
}

WriteResult AsyncWalWriter::run_sync(WriteFn fn) {
    return submit(std::move(fn)).get();
}

void AsyncWalWriter::flush() {
    std::unique_lock<std::mutex> lk(mu_);
    flush_cv_.wait(lk, [this] { return queue_.empty() && !busy_in_batch_; });
}

WriteResult AsyncWalWriter::force_checkpoint() {
    PendingOp op;
    op.is_checkpoint = true;
    auto fut = op.promise.get_future();
    {
        std::lock_guard<std::mutex> lk(mu_);
        queue_.push_back(std::move(op));
    }
    cv_.notify_one();
    return fut.get();
}

ReadOnlyConnection AsyncWalWriter::open_reader() const {
    return ReadOnlyConnection(db_path_);
}

uint64_t AsyncWalWriter::wal_size_bytes() const noexcept {
    std::error_code ec;
    auto sz = fs::file_size(db_path_ + "-wal", ec);
    return ec ? 0ULL : static_cast<uint64_t>(sz);
}

void AsyncWalWriter::writer_loop() {
    std::vector<PendingOp> batch;
    batch.reserve(kMaxBatchOps);

    while (true) {
        batch.clear();
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [this] { return stop_ || !queue_.empty(); });
            if (stop_ && queue_.empty()) {
                break;
            }
            busy_in_batch_ = true;

            /* Collect up to kMaxBatchOps or wait up to kMaxBatchWaitMs for coalescing. */
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kMaxBatchWaitMs);
            while (batch.size() < kMaxBatchOps) {
                while (!queue_.empty() && batch.size() < kMaxBatchOps) {
                    batch.push_back(std::move(queue_.front()));
                    queue_.pop_front();
                }
                if (batch.size() >= kMaxBatchOps || stop_) break;
                if (cv_.wait_until(lk, deadline, [this] { return stop_ || !queue_.empty(); })) {
                    continue;
                }
                break;
            }
        }

        if (!batch.empty()) {
            execute_batch(batch);
            /* Idle checkpoint: nothing queued and the WAL has grown past the
             * idle threshold, so checkpoint+truncate now (and ride retention
             * on the same cadence). */
            bool idle = false;
            {
                std::lock_guard<std::mutex> lk(mu_);
                idle = queue_.empty();
            }
            if (idle && wal_size_bytes() >= kIdleCheckpointWalBytes) {
                maybe_checkpoint(true);
            }
        }

        {
            std::lock_guard<std::mutex> lk(mu_);
            busy_in_batch_ = false;
            if (queue_.empty()) {
                flush_cv_.notify_all();
            }
        }
    }
}

void AsyncWalWriter::execute_batch(std::vector<PendingOp>& batch) {
    const auto& api = cyber::sqlite::Api::get();
    std::string err;

    /* Separate any checkpoint-only ops so they execute outside BEGIN IMMEDIATE. */
    std::vector<PendingOp> ckpt_ops;
    std::vector<PendingOp> tx_ops;
    tx_ops.reserve(batch.size());
    for (auto& op : batch) {
        if (op.is_checkpoint) ckpt_ops.push_back(std::move(op));
        else tx_ops.push_back(std::move(op));
    }
    batch = std::move(tx_ops);

    auto run_ckpts = [&]() {
        for (auto& cop : ckpt_ops) {
            std::string cerr;
            const int crc = checkpoint_truncate(cerr);
            if (crc == SQLITE_BUSY || crc == SQLITE_LOCKED) {
                busy_error_count_.fetch_add(1, std::memory_order_relaxed);
            }
            cop.promise.set_value(make_error_result(db_, crc, cerr));
        }
    };
    if (batch.empty()) {
        run_ckpts();
        return;
    }

    /* Disk guard: before any write, keep the reserve watermark free. Below it
     * the reclaim ladder runs (checkpoint -> retention prune -> VACUUM) and, if
     * it cannot restore the reserve, the batch is refused with a typed reason
     * instead of a raw SQLITE_FULL. */
    {
        std::string guard_reason;
        const int guard_rc = disk_guard_check(guard_reason);
        if (guard_rc != SQLITE_OK) {
            for (auto& op : batch) {
                op.promise.set_value(make_error_result(db_, guard_rc, guard_reason));
            }
            batch.clear();
            run_ckpts();
            return;
        }
    }

    /* Fast path: single BEGIN IMMEDIATE transaction for the whole batch. */
    int rc = exec_simple(db_, "BEGIN IMMEDIATE;", err);
    if (rc == SQLITE_OK) {
        bool batch_ok = true;
        std::vector<int> changes_vec(batch.size(), 0);
        for (size_t i = 0; i < batch.size(); ++i) {
            std::string op_err;
            int op_rc = batch[i].fn(db_, op_err);
            if (op_rc != SQLITE_OK) {
                if (op_rc == SQLITE_BUSY || op_rc == SQLITE_LOCKED) {
                    busy_error_count_.fetch_add(1, std::memory_order_relaxed);
                }
                batch_ok = false;
                break;
            }
            changes_vec[i] = api.changes(db_);
        }

        if (batch_ok) {
            rc = exec_simple(db_, "COMMIT;", err);
            if (rc == SQLITE_OK) {
                for (size_t i = 0; i < batch.size(); ++i) {
                    batch[i].promise.set_value(WriteResult{SQLITE_OK, {}, changes_vec[i]});
                }
                commit_count_.fetch_add(1, std::memory_order_release);
                commits_since_ckpt_.fetch_add(1, std::memory_order_relaxed);
                maybe_checkpoint(false);
                run_ckpts();
                return;
            }
        }
        std::string rb_err;
        exec_simple(db_, "ROLLBACK;", rb_err);
    } else if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
        busy_error_count_.fetch_add(1, std::memory_order_relaxed);
    }

    /* Fail-loud per-op fallback: isolate exact failing op(s) while committing valid ones. */
    for (auto& op : batch) {
        std::string op_err;
        int b_rc = exec_simple(db_, "BEGIN IMMEDIATE;", op_err);
        if (b_rc != SQLITE_OK) {
            if (b_rc == SQLITE_BUSY || b_rc == SQLITE_LOCKED) {
                busy_error_count_.fetch_add(1, std::memory_order_relaxed);
            }
            op.promise.set_value(make_error_result(db_, b_rc, op_err));
            continue;
        }
        int op_rc = op.fn(db_, op_err);
        if (op_rc == SQLITE_OK) {
            int chg = api.changes(db_);
            int c_rc = exec_simple(db_, "COMMIT;", op_err);
            if (c_rc == SQLITE_OK) {
                op.promise.set_value(WriteResult{SQLITE_OK, {}, chg});
                commit_count_.fetch_add(1, std::memory_order_release);
                commits_since_ckpt_.fetch_add(1, std::memory_order_relaxed);
                maybe_checkpoint(false);
            } else {
                /* Capture the extended code BEFORE ROLLBACK clears the error state. */
                WriteResult failure = make_error_result(db_, c_rc, op_err);
                std::string rb_err;
                exec_simple(db_, "ROLLBACK;", rb_err);
                op.promise.set_value(std::move(failure));
            }
        } else {
            if (op_rc == SQLITE_BUSY || op_rc == SQLITE_LOCKED) {
                busy_error_count_.fetch_add(1, std::memory_order_relaxed);
            }
            WriteResult failure = make_error_result(db_, op_rc, op_err);
            std::string rb_err;
            exec_simple(db_, "ROLLBACK;", rb_err);
            op.promise.set_value(std::move(failure));
        }
    }
    run_ckpts();
}

int AsyncWalWriter::checkpoint_truncate(std::string& err_out) {
    const auto& api = cyber::sqlite::Api::get();
    int log_frames = 0, ckpt_frames = 0;
    const int rc =
        api.wal_checkpoint_v2(db_, "main", SQLITE_CHECKPOINT_TRUNCATE, &log_frames, &ckpt_frames);
    if (rc == SQLITE_OK) {
        checkpoint_count_.fetch_add(1, std::memory_order_relaxed);
        commits_since_ckpt_.store(0, std::memory_order_relaxed);
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
        last_checkpoint_rc_ = SQLITE_OK;
        last_checkpoint_error_.clear();
        return SQLITE_OK;
    }

    err_out = format_sqlite_error(db_, extended_error_code(db_, rc), api.errmsg(db_));
    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
        last_checkpoint_rc_ = rc;
        last_checkpoint_error_ = err_out;
    }
    checkpoint_fail_count_.fetch_add(1, std::memory_order_relaxed);
    if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
        /* A reader momentarily holds a snapshot: fall back to PASSIVE so the
         * failure is still visible (recorded above) and progress is possible. */
        api.wal_checkpoint_v2(db_, "main", SQLITE_CHECKPOINT_PASSIVE, &log_frames, &ckpt_frames);
    }
    return rc;
}

void AsyncWalWriter::maybe_checkpoint(bool force) {
    const uint64_t since = commits_since_ckpt_.load(std::memory_order_relaxed);
    const uint64_t wal_sz = wal_size_bytes();
    if (!force && since < kCheckpointCommitInterval && wal_sz < kCheckpointWalThreshold) {
        return;
    }
    std::string ckpt_err;
    if (checkpoint_truncate(ckpt_err) != SQLITE_OK) {
        /* Failure is recorded in the checkpoint diagnostics; never swallowed. */
        return;
    }

    RetentionPolicy policy;
    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_cfg_lock);
        policy = retention_cfg_;
    }
    if (!policy.enabled) return;
    const RetentionResult rr = apply_retention_inner(db_);
    if (!rr.error.empty()) {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
        guard_stats_.last_retention_error = rr.error;
    }
}

/* ============================================================================
 * Disk guard, WAL hygiene and retention (Plan 22 §7, Plan 03 §8)
 * ============================================================================ */

void AsyncWalWriter::set_disk_guard(DiskGuardConfig config) {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_cfg_lock);
    guard_cfg_ = config;
}

DiskGuardConfig AsyncWalWriter::disk_guard() const {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_cfg_lock);
    return guard_cfg_;
}

void AsyncWalWriter::set_retention_policy(RetentionPolicy policy) {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_cfg_lock);
    retention_cfg_ = std::move(policy);
}

RetentionPolicy AsyncWalWriter::retention_policy() const {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_cfg_lock);
    return retention_cfg_;
}

DiskGuardStats AsyncWalWriter::disk_guard_stats() const {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
    return guard_stats_;
}

int AsyncWalWriter::last_checkpoint_rc() const {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
    return last_checkpoint_rc_;
}

std::string AsyncWalWriter::last_checkpoint_error() const {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
    return last_checkpoint_error_;
}

void AsyncWalWriter::record_ladder(const std::string& step) {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
    guard_stats_.last_ladder.push_back(step);
}

bool AsyncWalWriter::query_free_bytes(uint64_t& free_out) const {
    fs::path dir = fs::path(db_path_).parent_path();
    if (dir.empty()) dir = ".";
    struct statvfs st {};
    if (::statvfs(dir.c_str(), &st) != 0) return false;
    const uint64_t frsize = st.f_frsize != 0 ? static_cast<uint64_t>(st.f_frsize)
                                            : static_cast<uint64_t>(st.f_bsize);
    free_out = sat_mul_u64(static_cast<uint64_t>(st.f_bavail), frsize);
    return true;
}

int AsyncWalWriter::disk_guard_check(std::string& reason) {
    DiskGuardConfig cfg;
    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_cfg_lock);
        cfg = guard_cfg_;
    }
    if (!cfg.enforce) return SQLITE_OK;

    uint64_t free_bytes = 0;
    if (!query_free_bytes(free_bytes)) {
        {
            std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
            ++guard_stats_.checks;
            guard_stats_.last_ladder.clear();
            guard_stats_.last_ladder.emplace_back("statvfs-failed");
        }
        reason = "NODATA:disk-unmeasured:statvfs-failed:" + db_path_;
        return kWalRcDiskUnmeasured;
    }
    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
        ++guard_stats_.checks;
    }
    if (free_bytes >= cfg.reserve_bytes) return SQLITE_OK;

    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
        guard_stats_.last_ladder.clear();
    }

    /* Reclaim ladder, in order. Each rung is recorded even when it cannot
     * help, so the operator can see what ran. */
    record_ladder("checkpoint-truncate");
    std::string ckpt_err;
    const int ckpt_rc = checkpoint_truncate(ckpt_err);
    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
        ++guard_stats_.checkpoint_reclaims;
        if (ckpt_rc != SQLITE_OK) guard_stats_.last_retention_error = ckpt_err;
    }

    record_ladder("retention-prune");
    const RetentionResult rr = apply_retention_inner(db_);
    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
        ++guard_stats_.prune_reclaims;
        if (!rr.error.empty()) guard_stats_.last_retention_error = rr.error;
    }

    if (cfg.vacuum_when_reclaiming) {
        record_ladder("vacuum");
        std::string vacuum_err;
        const int vacuum_rc = exec_simple(db_, "VACUUM;", vacuum_err);
        {
            std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
            ++guard_stats_.vacuum_reclaims;
            if (vacuum_rc != SQLITE_OK) {
                guard_stats_.last_retention_error =
                    format_sqlite_error(db_, extended_error_code(db_, vacuum_rc), vacuum_err);
            }
        }
    }

    if (!query_free_bytes(free_bytes)) {
        {
            std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
            ++guard_stats_.breaches;
        }
        reason = "NODATA:disk-unmeasured:statvfs-failed-after-reclaim:" + db_path_;
        return kWalRcDiskUnmeasured;
    }
    if (free_bytes < cfg.reserve_bytes) {
        {
            std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
            ++guard_stats_.breaches;
        }
        reason = "NODATA:disk-reserve-breach:free_bytes=" + std::to_string(free_bytes) +
                 ":reserve_bytes=" + std::to_string(cfg.reserve_bytes);
        return kWalRcDiskReserveBreach;
    }
    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_stats_lock);
        ++guard_stats_.reclaims;
    }
    return SQLITE_OK;
}

RetentionResult AsyncWalWriter::apply_retention_now() {
    RetentionResult result;
    const WriteResult wr = run_sync([this, &result](sqlite3* db, std::string& err) -> int {
        result = apply_retention_inner(db);
        if (!result.error.empty()) {
            err = result.error;
            return SQLITE_ERROR;
        }
        return SQLITE_OK;
    });
    if (!wr.ok() && result.error.empty()) result.error = wr.error;
    return result;
}

/* ============================================================================
 * Merkle provenance ledger (R30 S06)
 * ============================================================================ */

WriteResult AsyncWalWriter::append_event(const EventAppend& event) {
    return run_sync([this, event](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();

        int rc = merkle_exec(db, kMerkleSchemaSql, err);
        if (rc != SQLITE_OK) return rc;

        MerkleLedger ledger;
        std::string stored_root;
        uint64_t leaf_count = 0;
        rc = merkle_load(db, ledger, stored_root, leaf_count, err);
        if (rc != SQLITE_OK) return rc;
        if (leaf_count > 0 && ledger.root() != stored_root) {
            err = "RED:MERKLE_ROOT_MISMATCH:on-append";
            return SQLITE_ERROR;
        }

        std::string prev_sha(64, '0');
        bool has_prev = false;
        rc = merkle_last_event_sha(db, prev_sha, has_prev, err);
        if (rc != SQLITE_OK) return rc;
        if (!has_prev) prev_sha.assign(64, '0');

        const std::string event_sha = merkle_event_sha(event, prev_sha);

        sqlite3_stmt* stmt = nullptr;
        rc = api.prepare_v2(
            db,
            "INSERT INTO events(event_id,lamport_seq,event_kind,payload_json,prev_sha256,"
            "event_sha256,ts_ns) VALUES(?,?,?,?,?,?,?);",
            -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        api.bind_text(stmt, 1, event.event_id.c_str(),
                      static_cast<int>(event.event_id.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_int64(stmt, 2, static_cast<int64_t>(event.lamport_seq));
        api.bind_text(stmt, 3, event.event_kind.c_str(),
                      static_cast<int>(event.event_kind.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 4, event.payload_json.c_str(),
                      static_cast<int>(event.payload_json.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 5, prev_sha.c_str(), static_cast<int>(prev_sha.size()),
                      CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 6, event_sha.c_str(), static_cast<int>(event_sha.size()),
                      CYBER_SQLITE_TRANSIENT);
        api.bind_int64(stmt, 7, static_cast<int64_t>(event.ts_ns));
        rc = api.step(stmt);
        if (rc != SQLITE_DONE) err = api.errmsg(db);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) return rc == SQLITE_ROW ? SQLITE_ERROR : rc;

        const MerkleAppend appended = ledger.append(event_sha);
        rc = merkle_store(db, ledger, appended.index, event_sha, appended.root, err);
        if (rc != SQLITE_OK) return rc;

        {
            std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_merkle_lock);
            merkle_status_ = "OK";
        }
        return SQLITE_OK;
    });
}

MerkleVerifyResult AsyncWalWriter::verify_ledger() const {
    MerkleVerifyResult result;
    result.first_bad_index = UINT64_MAX;
    try {
        ReadOnlyConnection reader = open_reader();

        int64_t root_tables = 0;
        if (reader.query_int64(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='merkle_root';",
                root_tables) != SQLITE_OK) {
            result.error = "NODATA:merkle-schema-query-failed";
            return result;
        }
        if (root_tables == 0) {
            int64_t events = 0;
            if (reader.query_int64("SELECT count(*) FROM events;", events) != SQLITE_OK) {
                result.error = "NODATA:events-count-failed";
                return result;
            }
            result.ok = (events == 0);
            result.error = events == 0 ? "OK:empty" : "NODATA:merkle-ledger-absent";
            return result;
        }

        result.has_ledger = true;
        std::string stored_root;
        if (reader.query_string("SELECT root_sha256 FROM merkle_root WHERE id=0;", stored_root) !=
            SQLITE_OK) {
            result.error = "RED:MERKLE_ROOT_MISSING";
            return result;
        }
        int64_t leaf_count = 0;
        if (reader.query_int64("SELECT leaf_count FROM merkle_root WHERE id=0;", leaf_count) !=
            SQLITE_OK) {
            result.error = "RED:MERKLE_ROOT_MISSING";
            return result;
        }

        std::vector<std::vector<std::string>> leaf_rows;
        std::vector<std::vector<std::string>> event_rows;
        if (reader.query_rows(
                "SELECT leaf_index, leaf_sha256 FROM merkle_nodes ORDER BY leaf_index;",
                leaf_rows) != SQLITE_OK) {
            result.error = "NODATA:merkle-nodes-query-failed";
            return result;
        }
        if (reader.query_rows(
                "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, "
                "event_sha256, ts_ns FROM events ORDER BY rowid;",
                event_rows) != SQLITE_OK) {
            result.error = "NODATA:events-query-failed";
            return result;
        }

        auto fail_at = [&result](uint64_t index, const std::string& code) {
            result.first_bad_index = index;
            result.size = index;
            result.error = code + ":index=" + std::to_string(index);
            return result;
        };

        const uint64_t declared = static_cast<uint64_t>(leaf_count);
        if (declared != leaf_rows.size() || leaf_rows.size() != event_rows.size()) {
            const uint64_t smallest =
                std::min({declared, static_cast<uint64_t>(leaf_rows.size()),
                          static_cast<uint64_t>(event_rows.size())});
            return fail_at(smallest, "RED:MERKLE_LEDGER_LENGTH_MISMATCH");
        }

        for (size_t i = 0; i < event_rows.size(); ++i) {
            const auto& row = event_rows[i];
            if (row.size() != 7 || leaf_rows[i].size() != 2) {
                return fail_at(i, "RED:EVENT_ROW_SHAPE");
            }
            if (merkle_parse_u64(leaf_rows[i][0]) != static_cast<uint64_t>(i)) {
                return fail_at(i, "RED:MERKLE_LEAF_INDEX_GAP");
            }
            const std::string expected_prev =
                (i == 0) ? std::string(64, '0') : event_rows[i - 1][5];
            if (row[4] != expected_prev) {
                return fail_at(i, "RED:CHAIN_BREAK");
            }
            if (row[5] != leaf_rows[i][1]) {
                return fail_at(i, "RED:MERKLE_LEAF_MISMATCH");
            }
            const std::string recomputed =
                merkle_event_sha(row[0], merkle_parse_u64(row[1]), row[2], row[3], row[4],
                                 merkle_parse_u64(row[6]));
            if (recomputed != row[5]) {
                return fail_at(i, "RED:EVENT_SHA_MISMATCH");
            }
        }

        MerkleLedger ledger;
        for (const auto& leaf : leaf_rows) ledger.append(leaf[1]);
        result.size = ledger.size();
        result.root = ledger.root();
        if (result.root != stored_root) {
            result.error = "RED:MERKLE_ROOT_MISMATCH";
            return result;
        }
        result.ok = true;
        result.error = "OK";
    } catch (const std::exception& e) {
        result.error = std::string("NODATA:verify-failed:") + e.what();
    }
    return result;
}

std::string AsyncWalWriter::merkle_status() const {
    std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_merkle_lock);
    return merkle_status_;
}

std::string AsyncWalWriter::merkle_root() const {
    try {
        ReadOnlyConnection reader = open_reader();
        int64_t exists = 0;
        if (reader.query_int64(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='merkle_root';",
                exists) != SQLITE_OK ||
            exists == 0) {
            return {};
        }
        std::string root;
        if (reader.query_string("SELECT root_sha256 FROM merkle_root WHERE id=0;", root) !=
            SQLITE_OK) {
            return {};
        }
        return root;
    } catch (const std::exception&) {
        return {};
    }
}

uint64_t AsyncWalWriter::archive_events(sqlite3* db, int64_t cutoff,
                                        const std::string& path, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    std::ofstream out(path, std::ios::app | std::ios::binary);
    if (!out) {
        err = "NODATA:archive-open-failed:" + path;
        return 0;
    }
    const std::string sql =
        "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns "
        "FROM events WHERE ts_ns < " + std::to_string(cutoff) + " ORDER BY ts_ns, rowid;";
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, sql.c_str(), static_cast<int>(sql.size()), &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = format_sqlite_error(db, extended_error_code(db, rc), api.errmsg(db));
        if (stmt) api.finalize(stmt);
        return 0;
    }

    auto escape = [&out](const unsigned char* text, int len) {
        for (int i = 0; i < len; ++i) {
            const char c = static_cast<char>(text[i]);
            switch (c) {
                case '\\': out << "\\\\"; break;
                case '\t': out << "\\t"; break;
                case '\n': out << "\\n"; break;
                case '\r': out << "\\r"; break;
                default: out << c; break;
            }
        }
    };

    uint64_t rows = 0;
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        out << "EVENT";
        for (int c = 0; c < 7; ++c) {
            const unsigned char* text = api.column_text(stmt, c);
            const int len = api.column_bytes(stmt, c);
            out << '\t';
            if (text != nullptr) escape(text, len);
        }
        out << '\n';
        ++rows;
    }
    api.finalize(stmt);
    if (rc != SQLITE_DONE) {
        err = format_sqlite_error(db, extended_error_code(db, rc), api.errmsg(db));
        return rows;
    }
    out.flush();
    if (!out) {
        err = "NODATA:archive-write-failed:" + path;
    }
    return rows;
}

RetentionResult AsyncWalWriter::apply_retention_inner(sqlite3* db) {
    RetentionResult result;
    RetentionPolicy policy;
    {
        std::lock_guard<cyber::sync::TrackedMutex> lk(g_wal_cfg_lock);
        policy = retention_cfg_;
    }
    if (!policy.enabled) return result;

    const auto& api = cyber::sqlite::Api::get();
    const uint64_t now = cyber::core::now_ns();
    int64_t cutoff = 0;
    if (policy.max_age_ns > 0 && now > policy.max_age_ns) {
        cutoff = static_cast<int64_t>(now - policy.max_age_ns);
    }

    if (cutoff > 0 && policy.archive_before_delete && !policy.archive_path.empty()) {
        result.archived_rows = archive_events(db, cutoff, policy.archive_path, result.error);
        if (!result.error.empty()) return result; /* never delete without the archive */
    }

    auto run_delete = [&](const std::string& sql, uint64_t& counter) -> bool {
        std::string err;
        if (exec_simple(db, sql.c_str(), err) != SQLITE_OK) {
            result.error = format_sqlite_error(db, extended_error_code(db, SQLITE_ERROR), err);
            return false;
        }
        counter += static_cast<uint64_t>(api.changes(db));
        return true;
    };

    if (cutoff > 0) {
        const std::string cut = std::to_string(cutoff);
        if (!run_delete("DELETE FROM events WHERE ts_ns < " + cut + ";", result.events_deleted)) {
            return result;
        }
        /* Sealed receipts are pinned: never delete a receipt belonging to a
         * SEALED harness_native_session. mutation_receipts are signed and are
         * never pruned at all. */
        if (!run_delete(
                "DELETE FROM net_call_receipts WHERE ts_ns < " + cut +
                    " AND hns_id IN (SELECT hns_id FROM harness_native_session "
                    "WHERE status <> 'SEALED');",
                result.receipts_deleted)) {
            return result;
        }
        if (!run_delete(
                "DELETE FROM session_turns WHERE ts_ns < " + cut +
                    " AND hns_id IN (SELECT hns_id FROM harness_native_session "
                    "WHERE status <> 'SEALED');",
                result.turns_deleted)) {
            return result;
        }
        if (!run_delete("DELETE FROM chat_history WHERE ts_ns < " + cut + ";",
                        result.chat_deleted)) {
            return result;
        }
    }

    if (policy.max_events > 0) {
        /* Keep the newest N events; rowid breaks ts_ns ties deterministically. */
        if (!run_delete(
                "DELETE FROM events WHERE rowid NOT IN (SELECT rowid FROM events "
                "ORDER BY ts_ns DESC, rowid DESC LIMIT " + std::to_string(policy.max_events) + ");",
                result.events_deleted)) {
            return result;
        }
    }
    return result;
}

/* ============================================================================
 * Monotone crystal epoch (durable floor)
 *
 * The epoch is (turn, cycle_n). cyberd is the single WAL writer, so the durable
 * row is the arbiter across processes and restarts. A merge is forward-only:
 *
 *   merged = std::max(local, durable)
 *
 * When the wall clock (or a restarted process) hands in a LOWER local epoch,
 * the durable value wins unchanged, a CrystalRebase row is appended, and the
 * caller learns it was rebased. The epoch never regresses.
 *
 * The auxiliary tables are created lazily so the canonical 28-table schema is
 * unchanged. Every statement is individually atomic and composes with the
 * writer's enclosing transaction.
 * ========================================================================= */

namespace {

constexpr const char* kCrystalSchemaSql =
    "CREATE TABLE IF NOT EXISTS monotone_crystal_epoch("
    " singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),"
    " durable_turn INTEGER NOT NULL DEFAULT 0,"
    " durable_cycle_n INTEGER NOT NULL DEFAULT 0,"
    " rebase_count INTEGER NOT NULL DEFAULT 0,"
    " updated_ts_ns INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS crystal_rebase_log("
    " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " local_turn INTEGER NOT NULL,"
    " durable_turn INTEGER NOT NULL,"
    " local_cycle_n INTEGER NOT NULL,"
    " durable_cycle_n INTEGER NOT NULL,"
    " reason TEXT NOT NULL,"
    " at_ns INTEGER NOT NULL,"
    " sha256 TEXT NOT NULL);";

struct CrystalStmt {
    sqlite3_stmt* s = nullptr;
    ~CrystalStmt() { if (s) cyber::sqlite::Api::get().finalize(s); }
    sqlite3_stmt* get() const noexcept { return s; }
};

bool crystal_prepare(sqlite3* db, const char* sql, CrystalStmt& out, std::string& err) {
    const auto&   api = cyber::sqlite::Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        err = db ? std::string(api.errmsg(db)) : std::string("sqlite prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    out.s = raw;
    return true;
}

bool crystal_exec(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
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

bool crystal_ensure(sqlite3* db, std::string& err) {
    if (db == nullptr) {
        err = "NODATA:crystal-epoch:null-db";
        return false;
    }
    return crystal_exec(db, kCrystalSchemaSql, err);
}

std::string crystal_rebase_sha(uint64_t local_turn, uint64_t durable_turn,
                               uint64_t local_cycle, uint64_t durable_cycle,
                               uint64_t at_ns) {
    std::string m = "crystal-rebase|v1|";
    for (const uint64_t v : {local_turn, durable_turn, local_cycle, durable_cycle, at_ns}) {
        m += std::to_string(v);
        m += '|';
    }
    return cyber::core::sha256_hex(m);
}

} // namespace

bool monotone_crystal_epoch_merge(sqlite3* db, uint64_t local_turn,
                                  uint64_t local_cycle_n, uint64_t now_ns,
                                  uint64_t& durable_turn, uint64_t& durable_cycle_n,
                                  uint64_t& rebase_count, bool& rebased,
                                  std::string& reason, std::string& err) {
    rebased             = false;
    reason.clear();
    durable_turn        = 0;
    durable_cycle_n     = 0;
    rebase_count        = 0;
    if (!crystal_ensure(db, err)) return false;

    uint64_t stored_turn  = 0;
    uint64_t stored_cycle = 0;
    uint64_t stored_rebases = 0;
    bool     have_row     = false;
    {
        CrystalStmt st;
        if (!crystal_prepare(db,
                             "SELECT durable_turn,durable_cycle_n,rebase_count"
                             " FROM monotone_crystal_epoch WHERE singleton_id=1;",
                             st, err)) {
            return false;
        }
        const int rc = cyber::sqlite::Api::get().step(st.get());
        if (rc == SQLITE_ROW) {
            const auto& api = cyber::sqlite::Api::get();
            stored_turn    = static_cast<uint64_t>(api.column_int64(st.get(), 0));
            stored_cycle   = static_cast<uint64_t>(api.column_int64(st.get(), 1));
            stored_rebases = static_cast<uint64_t>(api.column_int64(st.get(), 2));
            have_row       = true;
        } else if (rc != SQLITE_DONE) {
            err = std::string("crystal-select-failed:") + cyber::sqlite::Api::get().errmsg(db);
            return false;
        }
    }

    uint64_t merged_turn    = local_turn;
    uint64_t merged_cycle   = local_cycle_n;
    uint64_t merged_rebases = stored_rebases;
    if (have_row) {
        /* The epoch is the lexicographic pair (turn, cycle_n). A rewind is any
         * strictly-lower local pair - a stale process, a restarted clock, or a
         * cycle counter going backwards within the same turn. */
        const bool rewind =
            local_turn < stored_turn ||
            (local_turn == stored_turn && local_cycle_n < stored_cycle);
        merged_turn = std::max(local_turn, stored_turn);
        if (rewind) {
            /* Clock rewind / stale process: the durable floor wins unchanged. */
            rebased        = true;
            merged_cycle   = stored_cycle;
            merged_rebases = stored_rebases + 1;
            reason = "CrystalRebase:local-turn=" + std::to_string(local_turn) +
                     ":durable-turn=" + std::to_string(stored_turn) +
                     ":local-cycle=" + std::to_string(local_cycle_n) +
                     ":durable-cycle=" + std::to_string(stored_cycle);
        } else if (local_turn > stored_turn) {
            merged_cycle = local_cycle_n; /* a new turn starts a new cycle count */
        } else {
            merged_cycle = std::max(local_cycle_n, stored_cycle);
        }
    }

    {
        CrystalStmt st;
        if (!crystal_prepare(db,
                             "INSERT INTO monotone_crystal_epoch("
                             "singleton_id,durable_turn,durable_cycle_n,rebase_count,"
                             "updated_ts_ns) VALUES(1,?1,?2,?3,?4)"
                             " ON CONFLICT(singleton_id) DO UPDATE SET"
                             " durable_turn=excluded.durable_turn,"
                             " durable_cycle_n=excluded.durable_cycle_n,"
                             " rebase_count=excluded.rebase_count,"
                             " updated_ts_ns=excluded.updated_ts_ns;",
                             st, err)) {
            return false;
        }
        const auto& api = cyber::sqlite::Api::get();
        api.bind_int64(st.get(), 1, static_cast<int64_t>(merged_turn));
        api.bind_int64(st.get(), 2, static_cast<int64_t>(merged_cycle));
        api.bind_int64(st.get(), 3, static_cast<int64_t>(merged_rebases));
        api.bind_int64(st.get(), 4, static_cast<int64_t>(now_ns));
        if (api.step(st.get()) != SQLITE_DONE) {
            err = std::string("crystal-upsert-failed:") + api.errmsg(db);
            return false;
        }
    }

    if (rebased) {
        const uint64_t stored_turn_before  = have_row ? stored_turn : local_turn;
        const uint64_t stored_cycle_before = have_row ? stored_cycle : local_cycle_n;
        const std::string sha =
            crystal_rebase_sha(local_turn, stored_turn_before, local_cycle_n,
                               stored_cycle_before, now_ns);
        CrystalStmt st;
        if (!crystal_prepare(db,
                             "INSERT INTO crystal_rebase_log("
                             "local_turn,durable_turn,local_cycle_n,durable_cycle_n,"
                             "reason,at_ns,sha256) VALUES(?1,?2,?3,?4,?5,?6,?7);",
                             st, err)) {
            return false;
        }
        const auto& api = cyber::sqlite::Api::get();
        api.bind_int64(st.get(), 1, static_cast<int64_t>(local_turn));
        api.bind_int64(st.get(), 2, static_cast<int64_t>(stored_turn_before));
        api.bind_int64(st.get(), 3, static_cast<int64_t>(local_cycle_n));
        api.bind_int64(st.get(), 4, static_cast<int64_t>(stored_cycle_before));
        api.bind_text(st.get(), 5, reason.data(), static_cast<int>(reason.size()),
                      nullptr); // SQLITE_STATIC: reason outlives the step
        api.bind_int64(st.get(), 6, static_cast<int64_t>(now_ns));
        api.bind_text(st.get(), 7, sha.data(), static_cast<int>(sha.size()), nullptr);
        if (api.step(st.get()) != SQLITE_DONE) {
            err = std::string("crystal-rebase-log-failed:") + api.errmsg(db);
            return false;
        }
    }

    durable_turn    = merged_turn;
    durable_cycle_n = merged_cycle;
    rebase_count    = merged_rebases;
    err.clear();
    return true;
}

std::size_t crystal_rebase_log_count(sqlite3* db) {
    std::string err;
    if (!crystal_ensure(db, err)) return 0;
    CrystalStmt st;
    if (!crystal_prepare(db, "SELECT COUNT(*) FROM crystal_rebase_log;", st, err)) return 0;
    if (cyber::sqlite::Api::get().step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(cyber::sqlite::Api::get().column_int64(st.get(), 0));
}

bool crystal_rebase_log_at(sqlite3* db, std::size_t index, uint64_t& local_turn,
                           uint64_t& durable_turn, std::string& reason) {
    std::string err;
    if (!crystal_ensure(db, err)) return false;
    CrystalStmt st;
    if (!crystal_prepare(db,
                         "SELECT local_turn,durable_turn,reason FROM crystal_rebase_log"
                         " ORDER BY seq ASC LIMIT 1 OFFSET ?1;",
                         st, err)) {
        return false;
    }
    const auto& api = cyber::sqlite::Api::get();
    api.bind_int64(st.get(), 1, static_cast<int64_t>(index));
    if (api.step(st.get()) != SQLITE_ROW) return false;
    local_turn   = static_cast<uint64_t>(api.column_int64(st.get(), 0));
    durable_turn = static_cast<uint64_t>(api.column_int64(st.get(), 1));
    const unsigned char* txt = api.column_text(st.get(), 2);
    const int n = api.column_bytes(st.get(), 2);
    reason = txt ? std::string(reinterpret_cast<const char*>(txt),
                               static_cast<std::size_t>(n))
                 : std::string();
    return true;
}

/* ============================================================================
 * Möbius Differential Delta Cache (Plan 03 §6, REQ-03-R2-03/04)
 * ============================================================================ */

int64_t mobius_wrap_add(int64_t a, int64_t b) noexcept {
    return std::bit_cast<int64_t>(std::bit_cast<uint64_t>(a) + std::bit_cast<uint64_t>(b));
}

int64_t mobius_wrap_sub(int64_t a, int64_t b) noexcept {
    return std::bit_cast<int64_t>(std::bit_cast<uint64_t>(a) - std::bit_cast<uint64_t>(b));
}

int64_t mobius_wrap_neg(int64_t a) noexcept {
    return std::bit_cast<int64_t>(uint64_t{0} - std::bit_cast<uint64_t>(a));
}

void mobius_delta_apply(int64_t* state, const int64_t* delta, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) {
        state[i] = mobius_wrap_add(state[i], delta[i]);
    }
}

void mobius_delta_cancel(int64_t* state, const int64_t* delta, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) {
        state[i] = mobius_wrap_sub(state[i], delta[i]);
    }
}

void mobius_delta_diff(const int64_t* prev, const int64_t* next, int64_t* out_delta,
                       size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) {
        out_delta[i] = mobius_wrap_sub(next[i], prev[i]);
    }
}

MobiusDeltaCache::MobiusDeltaCache(size_t dimension, uint64_t resident_budget_bytes)
    : dim_(dimension), budget_bytes_(resident_budget_bytes) {}

std::string MobiusDeltaCache::content_address(const int64_t* delta, size_t n) {
    if (delta == nullptr || n == 0) {
        return cyber::core::sha256_hex(std::string_view{});
    }
    std::string bytes;
    bytes.resize(n * sizeof(int64_t));
    for (size_t i = 0; i < n; ++i) {
        const uint64_t v = std::bit_cast<uint64_t>(delta[i]);
        for (size_t b = 0; b < 8; ++b) {
            bytes[i * 8 + b] = static_cast<char>((v >> (8 * b)) & 0xffu);
        }
    }
    return cyber::core::sha256_hex(std::string_view(bytes.data(), bytes.size()));
}

bool MobiusDeltaCache::set_keyframe(const int64_t* base, size_t n, uint64_t keyframe_index,
                                    std::string* err) {
    auto fail = [err](const std::string& msg) {
        if (err) *err = msg;
        return false;
    };
    if (dim_ == 0 || n != dim_ || base == nullptr) {
        return fail("NODATA:delta-dimension-invalid:expected=" + std::to_string(dim_) +
                    ":got=" + std::to_string(n));
    }
    const uint64_t state_bytes = sat_mul_u64(static_cast<uint64_t>(dim_), sizeof(int64_t));
    const uint64_t projected = sat_mul_u64(state_bytes, 2ULL);
    if (projected > budget_bytes_) {
        return fail("NODATA:delta-cache-budget-exceeded:needed=" + std::to_string(projected) +
                    ":budget=" + std::to_string(budget_bytes_));
    }
    keyframe_.assign(base, base + n);
    prev_state_.assign(base, base + n);
    journal_.clear();
    delta_store_.clear();
    encoded_delta_bytes_ = 0;
    journal_bytes_ = 0;
    has_keyframe_ = true;
    keyframe_index_ = keyframe_index;
    resident_bytes_ = projected;
    if (err) err->clear();
    return true;
}

const std::vector<int64_t>* MobiusDeltaCache::find_delta(const std::string& digest) const noexcept {
    const auto it = delta_store_.find(digest);
    if (it == delta_store_.end()) return nullptr;
    return &it->second;
}

const MobiusDeltaRecord* MobiusDeltaCache::find_record(uint64_t state_index) const noexcept {
    for (const auto& rec : journal_) {
        if (rec.state_index == state_index) return &rec;
    }
    return nullptr;
}

bool MobiusDeltaCache::record_state(const int64_t* state, size_t n, uint64_t state_index,
                                    uint64_t ts_ns, std::string* err) {
    auto fail = [err](const std::string& msg) {
        if (err) *err = msg;
        return false;
    };
    if (!has_keyframe_) return fail("NODATA:delta-keyframe-absent");
    if (dim_ == 0 || n != dim_ || state == nullptr) {
        return fail("NODATA:delta-dimension-invalid:expected=" + std::to_string(dim_) +
                    ":got=" + std::to_string(n));
    }
    const uint64_t min_index = journal_.empty() ? keyframe_index_ : journal_.back().state_index;
    if (state_index <= min_index) {
        return fail("NODATA:delta-state-index-non-monotonic:index=" +
                    std::to_string(state_index) + ":previous=" + std::to_string(min_index));
    }
    std::vector<int64_t> delta(dim_);
    mobius_delta_diff(prev_state_.data(), state, delta.data(), dim_);
    const std::string digest = content_address(delta.data(), dim_);
    const bool is_new = delta_store_.find(digest) == delta_store_.end();
    const uint64_t payload_bytes = sat_mul_u64(static_cast<uint64_t>(dim_), sizeof(int64_t));
    const uint64_t entry_bytes = 64ULL + digest.size();
    uint64_t projected = sat_add_u64(resident_bytes_, entry_bytes);
    if (is_new) projected = sat_add_u64(projected, payload_bytes);
    if (projected > budget_bytes_) {
        return fail("NODATA:delta-cache-budget-exceeded:needed=" + std::to_string(projected) +
                    ":budget=" + std::to_string(budget_bytes_));
    }
    if (is_new) {
        delta_store_.emplace(digest, std::move(delta));
        encoded_delta_bytes_ = sat_add_u64(encoded_delta_bytes_, payload_bytes);
    }
    MobiusDeltaRecord rec;
    rec.state_index = state_index;
    rec.ts_ns = ts_ns;
    rec.digest_sha256 = digest;
    rec.length = static_cast<uint64_t>(dim_);
    journal_.push_back(std::move(rec));
    journal_bytes_ = sat_add_u64(journal_bytes_, entry_bytes);
    prev_state_.assign(state, state + n);
    resident_bytes_ = projected;
    if (err) err->clear();
    return true;
}

bool MobiusDeltaCache::reconstruct(uint64_t state_index, std::vector<int64_t>& out,
                                   std::string* err) const {
    auto fail = [err](const std::string& msg) {
        if (err) *err = msg;
        return false;
    };
    if (!has_keyframe_) return fail("NODATA:delta-keyframe-absent");
    if (state_index < keyframe_index_) {
        return fail("NODATA:delta-state-before-keyframe:index=" + std::to_string(state_index));
    }
    if (state_index != keyframe_index_ && find_record(state_index) == nullptr) {
        return fail("NODATA:delta-state-not-found:index=" + std::to_string(state_index));
    }
    out = keyframe_;
    if (state_index == keyframe_index_) {
        if (err) err->clear();
        return true;
    }
    for (const auto& rec : journal_) {
        if (rec.state_index > state_index) break;
        const std::vector<int64_t>* delta = find_delta(rec.digest_sha256);
        if (delta == nullptr || delta->size() != dim_) {
            return fail("RED:delta-content-missing:" + rec.digest_sha256);
        }
        mobius_delta_apply(out.data(), delta->data(), dim_);
        if (rec.state_index == state_index) break;
    }
    if (err) err->clear();
    return true;
}

bool MobiusDeltaCache::apply_record(uint64_t state_index, int64_t* state, size_t n,
                                    std::string* err) const {
    auto fail = [err](const std::string& msg) {
        if (err) *err = msg;
        return false;
    };
    if (dim_ == 0 || n != dim_ || state == nullptr) {
        return fail("NODATA:delta-dimension-invalid:expected=" + std::to_string(dim_) +
                    ":got=" + std::to_string(n));
    }
    const MobiusDeltaRecord* rec = find_record(state_index);
    if (rec == nullptr) {
        return fail("NODATA:delta-state-not-found:index=" + std::to_string(state_index));
    }
    const std::vector<int64_t>* delta = find_delta(rec->digest_sha256);
    if (delta == nullptr || delta->size() != dim_) {
        return fail("RED:delta-content-missing:" + rec->digest_sha256);
    }
    mobius_delta_apply(state, delta->data(), dim_);
    if (err) err->clear();
    return true;
}

bool MobiusDeltaCache::cancel_record(uint64_t state_index, int64_t* state, size_t n,
                                     std::string* err) const {
    auto fail = [err](const std::string& msg) {
        if (err) *err = msg;
        return false;
    };
    if (dim_ == 0 || n != dim_ || state == nullptr) {
        return fail("NODATA:delta-dimension-invalid:expected=" + std::to_string(dim_) +
                    ":got=" + std::to_string(n));
    }
    const MobiusDeltaRecord* rec = find_record(state_index);
    if (rec == nullptr) {
        return fail("NODATA:delta-state-not-found:index=" + std::to_string(state_index));
    }
    const std::vector<int64_t>* delta = find_delta(rec->digest_sha256);
    if (delta == nullptr || delta->size() != dim_) {
        return fail("RED:delta-content-missing:" + rec->digest_sha256);
    }
    mobius_delta_cancel(state, delta->data(), dim_);
    if (err) err->clear();
    return true;
}

uint64_t MobiusDeltaCache::encoded_footprint_bytes() const noexcept {
    return sat_add_u64(encoded_delta_bytes_, journal_bytes_);
}

uint64_t MobiusDeltaCache::full_state_footprint_bytes() const noexcept {
    const uint64_t state_bytes = sat_mul_u64(static_cast<uint64_t>(dim_), sizeof(int64_t));
    const uint64_t frames = journal_.empty() ? 1ULL : static_cast<uint64_t>(journal_.size()) + 1ULL;
    return sat_mul_u64(state_bytes, frames);
}

/* ============================================================================
 * Per-table coverage manifest, drift detection and backup/restore safety
 * (Plan 03 §1.3/§1.4, REQ-38)
 *
 * The migration registry above versions every additive change. This section
 * makes the claim inspectable table by table: every table the storage layer
 * can create has exactly one disposition, the registry cannot drop a table it
 * does not own, and the live schema can be diffed against a reference built by
 * the same open path. Backups are VACUUM INTO snapshots addressed by the
 * SHA-256 of their bytes; restores re-verify CID, quick_check and the copied
 * bytes before the target path is replaced.
 * ============================================================================ */

namespace {

std::string schema_quote_ident(const std::string& ident) {
    std::string out = "\"";
    for (const char c : ident) {
        out.push_back(c);
        if (c == '"') out.push_back('"');
    }
    out.push_back('"');
    return out;
}

std::string schema_join_list(const std::vector<std::string>& values) {
    std::string out;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += values[i];
    }
    return out;
}

int schema_list_objects(sqlite3* db, const char* type, std::vector<std::string>& out,
                        std::string& err) {
    out.clear();
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    const std::string sql = "SELECT name FROM sqlite_master WHERE type='" +
                            std::string(type) +
                            "' AND name NOT LIKE 'sqlite_%' ORDER BY name;";
    int rc = api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        const unsigned char* txt = api.column_text(stmt, 0);
        const int len = api.column_bytes(stmt, 0);
        out.emplace_back(txt ? std::string(reinterpret_cast<const char*>(txt),
                                         static_cast<size_t>(len))
                             : std::string());
    }
    if (rc != SQLITE_DONE) {
        err = api.errmsg(db);
        api.finalize(stmt);
        return SQLITE_ERROR;
    }
    api.finalize(stmt);
    return SQLITE_OK;
}

int schema_table_signature(sqlite3* db, const std::string& table, std::string& sig,
                           std::string& err) {
    sig.clear();
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql = "PRAGMA table_info(" + schema_quote_ident(table) + ");";
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        const unsigned char* name = api.column_text(stmt, 1);
        const unsigned char* type = api.column_text(stmt, 2);
        const int notnull = api.column_int(stmt, 3);
        const bool default_null = api.column_type(stmt, 4) == SQLITE_NULL;
        const unsigned char* dflt = api.column_text(stmt, 4);
        const int pk = api.column_int(stmt, 5);
        sig += name ? reinterpret_cast<const char*>(name) : "";
        sig += '|';
        sig += type ? reinterpret_cast<const char*>(type) : "";
        sig += '|';
        sig += std::to_string(notnull);
        sig += '|';
        sig += default_null ? std::string("<null>")
                            : std::string(dflt ? reinterpret_cast<const char*>(dflt) : "");
        sig += '|';
        sig += std::to_string(pk);
        sig += ';';
    }
    if (rc != SQLITE_DONE) {
        err = api.errmsg(db);
        api.finalize(stmt);
        return SQLITE_ERROR;
    }
    api.finalize(stmt);
    return SQLITE_OK;
}

struct SchemaSignature {
    std::map<std::string, std::string> table_columns;
    std::set<std::string>              indexes;
    std::set<std::string>              triggers;
};

int schema_capture_signature(sqlite3* db, SchemaSignature& out, std::string& err) {
    std::vector<std::string> tables;
    if (schema_list_objects(db, "table", tables, err) != SQLITE_OK) return SQLITE_ERROR;
    for (const auto& table : tables) {
        std::string sig;
        if (schema_table_signature(db, table, sig, err) != SQLITE_OK) return SQLITE_ERROR;
        out.table_columns[table] = std::move(sig);
    }
    std::vector<std::string> indexes;
    if (schema_list_objects(db, "index", indexes, err) != SQLITE_OK) return SQLITE_ERROR;
    for (auto& index : indexes) out.indexes.insert(std::move(index));
    std::vector<std::string> triggers;
    if (schema_list_objects(db, "trigger", triggers, err) != SQLITE_OK) return SQLITE_ERROR;
    for (auto& trigger : triggers) out.triggers.insert(std::move(trigger));
    return SQLITE_OK;
}

/* The reference is built through the same steps as AsyncWalWriter::open():
 * canonical schema, the observation-only sabotage_blocks forward migration,
 * then every registry migration up to `version`. Merkle/crystal auxiliary
 * tables are included so a present lazy table can be compared column by
 * column. */
int schema_build_reference(int version, SchemaSignature& out, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* ref = nullptr;
    if (api.open_v2(":memory:", &ref, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                    nullptr) != SQLITE_OK ||
        ref == nullptr) {
        if (ref) api.close_v2(ref);
        err = "open :memory: failed";
        return SQLITE_ERROR;
    }
    struct RefCloser {
        sqlite3* db;
        ~RefCloser() {
            if (db) cyber::sqlite::Api::get().close_v2(db);
        }
    } closer{ref};
    if (exec_ddl(ref, kCanonicalSchemaSql, err) != SQLITE_OK) return SQLITE_ERROR;
    if (sabotage_blocks_migrate(ref, err) != SQLITE_OK) return SQLITE_ERROR;
    for (const auto& m : canonical_schema_migrations()) {
        if (m.version > version) break;
        if (exec_ddl(ref, m.up_sql.c_str(), err) != SQLITE_OK) return SQLITE_ERROR;
    }
    if (version > 0 && exec_ddl(ref, kSchemaMigrationsSql, err) != SQLITE_OK) {
        return SQLITE_ERROR;
    }
    if (merkle_exec(ref, kMerkleSchemaSql, err) != SQLITE_OK) return SQLITE_ERROR;
    if (exec_ddl(ref, kCrystalSchemaSql, err) != SQLITE_OK) return SQLITE_ERROR;
    return schema_capture_signature(ref, out, err);
}

bool schema_quick_check(sqlite3* db, std::string& detail) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, "PRAGMA quick_check;", -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        detail = api.errmsg(db);
        return false;
    }
    std::string joined;
    bool first = true;
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        const unsigned char* txt = api.column_text(stmt, 0);
        const int len = api.column_bytes(stmt, 0);
        if (!first) joined += "; ";
        joined += txt ? std::string(reinterpret_cast<const char*>(txt),
                                   static_cast<size_t>(len))
                      : std::string();
        first = false;
    }
    if (rc != SQLITE_DONE) {
        detail = api.errmsg(db);
        api.finalize(stmt);
        return false;
    }
    api.finalize(stmt);
    if (joined != "ok") {
        detail = joined.empty() ? "empty" : joined;
        return false;
    }
    detail = "OK";
    return true;
}

std::string schema_file_sha256(const std::string& path, uint64_t& bytes, std::string& err) {
    bytes = 0;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        err = "file-unreadable";
        return std::string();
    }
    std::string material;
    char buf[65536];
    while (in) {
        in.read(buf, sizeof buf);
        const std::streamsize n = in.gcount();
        if (n > 0) {
            material.append(buf, static_cast<size_t>(n));
            bytes += static_cast<uint64_t>(n);
        }
    }
    return cyber::core::sha256_hex(material);
}

bool schema_table_is_protected(const std::string& table) {
    const SchemaTableCoverage* entry = schema_coverage_find(table, canonical_table_coverage());
    if (entry == nullptr) return false;
    return entry->disposition != SchemaTableDisposition::ManagedReversible;
}

} // namespace

const char* schema_table_disposition_name(SchemaTableDisposition disposition) {
    switch (disposition) {
        case SchemaTableDisposition::ManagedReversible: return "ManagedReversible";
        case SchemaTableDisposition::IrreversibleBaseline: return "IrreversibleBaseline";
        case SchemaTableDisposition::LazyAuxiliary: return "LazyAuxiliary";
        case SchemaTableDisposition::RegistryInfrastructure: return "RegistryInfrastructure";
    }
    return "Unknown";
}

const std::vector<SchemaTableCoverage>& canonical_table_coverage() {
    static const std::vector<SchemaTableCoverage> kCoverage = [] {
        std::vector<SchemaTableCoverage> out;
        const std::string baseline_reason =
            "created by the canonical open before any migration; a down would drop durable "
            "ledger rows (events chain, mission clauses), so the marker is irreversible and "
            "version 0 is the fail-closed floor";
        for (const auto& table : AsyncWalWriter::canonical_table_names()) {
            out.push_back(SchemaTableCoverage{
                table, SchemaTableDisposition::IrreversibleBaseline, 0, baseline_reason});
        }
        out.push_back(SchemaTableCoverage{
            "schema_migrations", SchemaTableDisposition::RegistryInfrastructure, 0,
            "the migration record itself; dropping it would erase which migrations ran"});
        out.push_back(SchemaTableCoverage{
            "merkle_nodes", SchemaTableDisposition::LazyAuxiliary, 0,
            "created on first Merkle commit; derived from events and rebuilt by "
            "verify_ledger; never dropped by a migration"});
        out.push_back(SchemaTableCoverage{
            "merkle_frontier", SchemaTableDisposition::LazyAuxiliary, 0,
            "created on first Merkle commit; derived from events and rebuilt by "
            "verify_ledger; never dropped by a migration"});
        out.push_back(SchemaTableCoverage{
            "merkle_root", SchemaTableDisposition::LazyAuxiliary, 0,
            "created on first Merkle commit; derived from events and rebuilt by "
            "verify_ledger; never dropped by a migration"});
        out.push_back(SchemaTableCoverage{
            "monotone_crystal_epoch", SchemaTableDisposition::LazyAuxiliary, 0,
            "created on first crystal epoch merge; durable epoch singleton; never dropped "
            "by a migration"});
        out.push_back(SchemaTableCoverage{
            "crystal_rebase_log", SchemaTableDisposition::LazyAuxiliary, 0,
            "created on first crystal epoch merge; append-only rebase audit log that is not "
            "rebuildable; never dropped by a migration"});
        out.push_back(SchemaTableCoverage{
            "receipts_v3", SchemaTableDisposition::ManagedReversible, 3,
            "owned by migration 3: up creates the receipt.v3 ledger, down drops it in CI "
            "after the content hash has been compared"});
        return out;
    }();
    return kCoverage;
}

const SchemaTableCoverage* schema_coverage_find(
    const std::string& table, const std::vector<SchemaTableCoverage>& coverage) {
    for (const auto& entry : coverage) {
        if (entry.table == table) return &entry;
    }
    return nullptr;
}

std::string schema_registry_validate(const std::vector<SchemaMigration>& migrations) {
    std::vector<SchemaMigration> registry = schema_sorted_registry(migrations);
    std::string err;
    if (!schema_registry_valid(registry, err)) return err;
    return std::string();
}

std::string schema_coverage_validate(
    const std::vector<SchemaMigration>& migrations,
    const std::vector<SchemaTableCoverage>& coverage) {
    const std::string registry_err = schema_registry_validate(migrations);
    if (!registry_err.empty()) return registry_err;
    const std::vector<SchemaMigration> registry = schema_sorted_registry(migrations);

    for (size_t i = 0; i < coverage.size(); ++i) {
        for (size_t j = i + 1; j < coverage.size(); ++j) {
            if (coverage[i].table == coverage[j].table) {
                return "RED:coverage-duplicate-table:" + coverage[i].table;
            }
        }
    }

    const auto& core = AsyncWalWriter::canonical_table_names();
    for (const auto& table : core) {
        const SchemaTableCoverage* entry = schema_coverage_find(table, coverage);
        if (entry == nullptr) return "RED:coverage-missing-core-table:" + table;
        if (entry->disposition != SchemaTableDisposition::IrreversibleBaseline) {
            return "RED:coverage-core-table-not-baseline:" + table;
        }
    }

    for (const auto& entry : coverage) {
        if (entry.disposition == SchemaTableDisposition::IrreversibleBaseline &&
            std::find(core.begin(), core.end(), entry.table) == core.end()) {
            return "RED:coverage-unknown-baseline-table:" + entry.table;
        }
        if (entry.disposition == SchemaTableDisposition::RegistryInfrastructure &&
            entry.table != "schema_migrations") {
            return "RED:coverage-unknown-infrastructure-table:" + entry.table;
        }
        if (entry.disposition != SchemaTableDisposition::ManagedReversible &&
            entry.reason.empty()) {
            return "RED:coverage-missing-reason:" + entry.table;
        }
    }

    const SchemaTableCoverage* infra = schema_coverage_find("schema_migrations", coverage);
    if (infra == nullptr ||
        infra->disposition != SchemaTableDisposition::RegistryInfrastructure) {
        return "RED:coverage-missing-infrastructure-table:schema_migrations";
    }

    for (const auto& entry : coverage) {
        if (entry.disposition != SchemaTableDisposition::ManagedReversible) continue;
        if (entry.migration_version <= 0) return "RED:coverage-unbound-table:" + entry.table;
        const SchemaMigration* m = schema_find_migration(registry, entry.migration_version);
        if (m == nullptr) {
            return "RED:coverage-migration-missing:" + entry.table + ":" +
                   std::to_string(entry.migration_version);
        }
        if (std::find(m->tables.begin(), m->tables.end(), entry.table) == m->tables.end()) {
            return "RED:coverage-table-not-owned-by-migration:" + entry.table + ":" +
                   std::to_string(entry.migration_version);
        }
    }

    for (const auto& m : registry) {
        for (const auto& table : m.tables) {
            const SchemaTableCoverage* entry = schema_coverage_find(table, coverage);
            if (entry == nullptr) return "RED:coverage-unregistered-table:" + table;
            if (entry->disposition != SchemaTableDisposition::ManagedReversible ||
                entry->migration_version != m.version) {
                return "RED:coverage-version-mismatch:" + table + ":" +
                       std::to_string(m.version);
            }
        }
    }
    return std::string();
}

SchemaDriftReport schema_drift_check(sqlite3* db) {
    return schema_drift_check(db, canonical_schema_migrations());
}

SchemaDriftReport schema_drift_check(sqlite3* db,
                                     const std::vector<SchemaMigration>& migrations) {
    SchemaDriftReport report;
    if (db == nullptr) {
        report.detail = "NODATA:schema-null-db";
        return report;
    }
    std::string coverage_err = schema_coverage_validate(migrations, canonical_table_coverage());
    if (!coverage_err.empty()) {
        report.detail = "RED:schema-drift-coverage-invalid:" + coverage_err;
        return report;
    }
    std::string err;
    int current = 0;
    if (schema_read_user_version(db, current, err) != SQLITE_OK) {
        report.detail = "RED:schema-version-unreadable:" + err;
        return report;
    }
    report.user_version = current;
    const int max_known = latest_schema_version();
    if (current > max_known) {
        report.detail = "NODATA:schema-version-too-new:current=" + std::to_string(current) +
                        ":known=" + std::to_string(max_known);
        return report;
    }

    SchemaSignature reference;
    if (schema_build_reference(current, reference, err) != SQLITE_OK) {
        report.detail = "RED:schema-drift-reference-failed:" + err;
        return report;
    }
    SchemaSignature live;
    if (schema_capture_signature(db, live, err) != SQLITE_OK) {
        report.detail = "RED:schema-drift-live-failed:" + err;
        return report;
    }

    const auto& coverage = canonical_table_coverage();
    for (const auto& [table, live_sig] : live.table_columns) {
        const SchemaTableCoverage* entry = schema_coverage_find(table, coverage);
        if (entry == nullptr) {
            report.uncovered_tables.push_back(table);
            continue;
        }
        const auto ref_it = reference.table_columns.find(table);
        if (ref_it == reference.table_columns.end()) {
            /* A legacy DB may carry a managed table before its migration row,
             * and lazy/auxiliary tables appear on first use. Both are covered;
             * anything else present but unexpected is drift. */
            const bool legacy_managed =
                entry->disposition == SchemaTableDisposition::ManagedReversible &&
                entry->migration_version > current;
            const bool lazy = entry->disposition == SchemaTableDisposition::LazyAuxiliary;
            const bool infra_at_zero =
                entry->disposition == SchemaTableDisposition::RegistryInfrastructure &&
                current == 0;
            if (!legacy_managed && !lazy && !infra_at_zero) {
                report.altered_tables.push_back(table);
            }
            continue;
        }
        if (ref_it->second != live_sig) report.altered_tables.push_back(table);
    }
    for (const auto& [table, ref_sig] : reference.table_columns) {
        (void)ref_sig;
        if (live.table_columns.find(table) != live.table_columns.end()) continue;
        const SchemaTableCoverage* entry = schema_coverage_find(table, coverage);
        if (entry != nullptr && entry->disposition == SchemaTableDisposition::LazyAuxiliary) {
            continue; /* not created yet on this DB */
        }
        report.missing_tables.push_back(table);
    }
    for (const auto& index : reference.indexes) {
        if (live.indexes.find(index) == live.indexes.end()) {
            report.missing_indexes.push_back(index);
        }
    }
    for (const auto& index : live.indexes) {
        if (reference.indexes.find(index) == reference.indexes.end()) {
            report.extra_indexes.push_back(index);
        }
    }
    for (const auto& trigger : reference.triggers) {
        if (live.triggers.find(trigger) == live.triggers.end()) {
            report.missing_triggers.push_back(trigger);
        }
    }

    report.ok = report.missing_tables.empty() && report.altered_tables.empty() &&
                report.missing_indexes.empty() && report.missing_triggers.empty();
    if (report.ok) {
        report.detail = "OK";
    } else {
        report.detail = "RED:schema-drift:missing=" + schema_join_list(report.missing_tables) +
                        ":altered=" + schema_join_list(report.altered_tables) +
                        ":missing-indexes=" + schema_join_list(report.missing_indexes) +
                        ":missing-triggers=" + schema_join_list(report.missing_triggers) +
                        ":uncovered=" + schema_join_list(report.uncovered_tables) +
                        ":extra-indexes=" + schema_join_list(report.extra_indexes);
    }
    return report;
}

SchemaBackupResult schema_backup(sqlite3* db, const std::string& path) {
    SchemaBackupResult result;
    result.path = path;
    if (db == nullptr) {
        result.error = "NODATA:schema-null-db";
        return result;
    }
    if (path.empty()) {
        result.error = "NODATA:backup-path-empty";
        return result;
    }
    std::error_code ec;
    if (fs::exists(path, ec)) {
        result.error = "NODATA:backup-exists:" + path;
        return result;
    }
    const fs::path parent = fs::path(path).parent_path();
    if (!parent.empty()) {
        fs::create_directories(parent, ec);
        if (ec) {
            result.error = "RED:backup-dir-create-failed:" + ec.message();
            return result;
        }
    }
    std::string escaped;
    for (const char c : path) {
        escaped.push_back(c);
        if (c == '\'') escaped.push_back('\'');
    }
    std::string err;
    if (exec_ddl(db, ("VACUUM INTO '" + escaped + "';").c_str(), err) != SQLITE_OK) {
        result.error = "RED:schema-backup-failed:" + err;
        return result;
    }
    SchemaBackupResult verified = schema_backup_verify(path);
    if (!verified.ok) {
        result.error = verified.error;
        return result;
    }
    verified.path = path;
    return verified;
}

SchemaBackupResult schema_backup_verify(const std::string& path) {
    SchemaBackupResult result;
    result.path = path;
    if (path.empty()) {
        result.error = "NODATA:backup-path-empty";
        return result;
    }
    std::string err;
    uint64_t bytes = 0;
    const std::string cid = schema_file_sha256(path, bytes, err);
    if (cid.empty()) {
        result.error = "NODATA:backup-unreadable:" + path + ":" + err;
        return result;
    }
    result.cid_sha256 = cid;
    result.bytes = bytes;

    const auto& api = cyber::sqlite::Api::get();
    sqlite3* backup = nullptr;
    const std::string uri = "file:" + path + "?mode=ro";
    if (api.open_v2(uri.c_str(), &backup,
                    SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX,
                    nullptr) != SQLITE_OK ||
        backup == nullptr) {
        if (backup) api.close_v2(backup);
        result.error = "RED:backup-open-failed:" + path;
        return result;
    }
    std::string quick_detail;
    const bool quick_ok = schema_quick_check(backup, quick_detail);
    int version = 0;
    std::string version_err;
    const int version_rc = schema_read_user_version(backup, version, version_err);
    api.close_v2(backup);
    if (!quick_ok) {
        result.error = "RED:backup-integrity-check-failed:" + quick_detail;
        return result;
    }
    if (version_rc != SQLITE_OK) {
        result.error = "RED:backup-version-unreadable:" + version_err;
        return result;
    }
    if (version > latest_schema_version()) {
        result.error = "NODATA:schema-version-too-new:current=" + std::to_string(version) +
                       ":known=" + std::to_string(latest_schema_version());
        return result;
    }
    result.user_version = version;
    result.ok = true;
    return result;
}

bool schema_restore(const std::string& backup_path,
                    const std::string& expected_cid_sha256,
                    const std::string& target_path, bool overwrite,
                    std::string& detail) {
    detail.clear();
    if (target_path.empty()) {
        detail = "NODATA:restore-target-empty";
        return false;
    }
    const SchemaBackupResult backup = schema_backup_verify(backup_path);
    if (!backup.ok) {
        detail = backup.error;
        return false;
    }
    if (!expected_cid_sha256.empty() && expected_cid_sha256 != backup.cid_sha256) {
        detail = "RED:restore-cid-mismatch:expected=" + expected_cid_sha256 +
                 ":actual=" + backup.cid_sha256;
        return false;
    }
    std::error_code ec;
    if (fs::exists(target_path, ec) && !overwrite) {
        detail = "NODATA:restore-target-exists:" + target_path;
        return false;
    }
    const std::string tmp = target_path + ".restore-tmp";
    fs::remove(tmp, ec);
    fs::copy_file(backup_path, tmp, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        detail = "RED:restore-copy-failed:" + ec.message();
        return false;
    }
    uint64_t copied_bytes = 0;
    std::string hash_err;
    const std::string copied = schema_file_sha256(tmp, copied_bytes, hash_err);
    if (copied != backup.cid_sha256) {
        fs::remove(tmp, ec);
        detail = "RED:restore-copy-hash-mismatch:expected=" + backup.cid_sha256 +
                 ":actual=" + copied;
        return false;
    }
    const SchemaBackupResult copied_check = schema_backup_verify(tmp);
    if (!copied_check.ok) {
        fs::remove(tmp, ec);
        detail = copied_check.error;
        return false;
    }
    fs::rename(tmp, target_path, ec);
    if (ec && overwrite) {
        std::error_code remove_ec;
        fs::remove(target_path, remove_ec);
        ec.clear();
        fs::rename(tmp, target_path, ec);
    }
    if (ec) {
        fs::remove(tmp, ec);
        detail = "RED:restore-rename-failed:" + ec.message();
        return false;
    }
    detail = "OK:" + backup.cid_sha256;
    return true;
}

SchemaMigrationResult schema_migrate_with_backup(sqlite3* db, int target_version,
                                                const std::string& backup_path) {
    SchemaMigrationResult result;
    const SchemaBackupResult backup = schema_backup(db, backup_path);
    if (!backup.ok) {
        result.error = "NODATA:schema-backup-required:" + backup.error;
        return result;
    }
    result = schema_migrate(db, target_version);
    result.backup_path = backup.path;
    result.backup_cid = backup.cid_sha256;
    return result;
}

SchemaMigrationResult schema_rollback_with_backup(sqlite3* db, int target_version,
                                                 const std::string& backup_path) {
    SchemaMigrationResult result;
    const SchemaBackupResult backup = schema_backup(db, backup_path);
    if (!backup.ok) {
        result.error = "NODATA:schema-backup-required:" + backup.error;
        return result;
    }
    result = schema_rollback(db, target_version);
    result.backup_path = backup.path;
    result.backup_cid = backup.cid_sha256;
    return result;
}

} // namespace cyber::storage
