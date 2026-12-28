-- File: sql/migrations/control_v3.sql
-- Target DB: build/cyberd_control.db (Single WAL writer via AsyncWalWriter)
-- Upgrades schema user_version 1 -> 2 -> 3 idempotently without losing prior receipts.
--
-- Table shapes for mission_clauses and sabotage_blocks mirror the shipped
-- runtime schema in src/storage/wal_engine.cpp (the single WAL writer).  They
-- were previously written to a superseded design (clause_id/body_json,
-- task_id/classification), which made the migrated database unusable by the
-- shipped consumers (cyber_mcp, autonomous_pipeline, self_model).  See
-- sql/migrations/README.md "Consumer schema" and tests/test_migrations.cpp
-- leg D.  No deployed database carries the superseded shape: the runtime
-- databases are created by wal_engine.cpp.

PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version          INTEGER PRIMARY KEY,
  name             TEXT    NOT NULL,
  applied_at_ns    INTEGER NOT NULL,
  migration_sha256 TEXT    NOT NULL
);

-- v1 baseline tables (preserved if already present).
-- mission_clauses is content-addressed: src/storage/wal_engine.cpp owns this
-- shape, cyber_mcp writes it, and objectives/chat_history/mutation_receipts
-- reference mission_clauses(clause_sha256).
CREATE TABLE IF NOT EXISTS mission_clauses (
  clause_sha256    TEXT    PRIMARY KEY CHECK (length(clause_sha256) = 64),
  source           TEXT    NOT NULL,
  text             TEXT    NOT NULL,
  status           TEXT    NOT NULL CHECK (status IN ('ACTIVE','SUPERSEDED','RETIRED')),
  created_ns       INTEGER NOT NULL,
  updated_ns       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS control_commands (
  cmd_id           TEXT    PRIMARY KEY,
  verb             TEXT    NOT NULL,
  payload_json     TEXT    NOT NULL,
  issuer           TEXT    NOT NULL,
  nonce            TEXT    NOT NULL UNIQUE,
  issued_at_ns     INTEGER NOT NULL,
  expires_at_ns    INTEGER NOT NULL,
  executed_at_ns   INTEGER,
  status           TEXT    NOT NULL CHECK (status IN ('PROPOSED','SIGNED','EXECUTED','REJECTED','EXPIRED')),
  hmac_sha256_hex  TEXT    NOT NULL
);

-- v2: Lamport-chained receipt.v3 ledger + producer != judge enforcement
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

-- v3: Sabotage blocks with mandatory evidence (fixes S04) + U09 handoff checkpoints.
-- sabotage_blocks mirrors src/storage/wal_engine.cpp; autonomous_pipeline.cpp
-- (vector_code/root_cause/model_id) and self_model.cpp read this shape.
CREATE TABLE IF NOT EXISTS sabotage_blocks (
  block_id         TEXT    PRIMARY KEY,
  hns_id           TEXT    NOT NULL REFERENCES harness_native_session(hns_id),
  model_id         TEXT    NOT NULL CHECK (length(trim(model_id)) > 0 AND lower(model_id) != 'unknown'),
  vector_code      TEXT    NOT NULL CHECK (vector_code != 'CLEAN' AND vector_code LIKE 'V%'),
  severity         TEXT    NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
  action           TEXT    NOT NULL CHECK (action IN ('ACCEPT','WARN_AND_FLAG','INVESTIGATE','BLOCK')),
  root_cause       TEXT    NOT NULL CHECK (root_cause IN ('MODEL_SABOTAGE','PREEXISTING_BASELINE','TASK_CONTRADICTION','DETECTOR_DEFECT','FIXTURE_NOISE')),
  target_path      TEXT    NOT NULL,
  merkle_sha256    TEXT    NOT NULL CHECK (length(merkle_sha256) = 64),
  ts_ns            INTEGER NOT NULL,
  evidence         TEXT    NOT NULL DEFAULT '',
  evidence_sha256  TEXT    NOT NULL DEFAULT '' CHECK (evidence_sha256 = '' OR length(evidence_sha256) = 64),
  repeat_fp_count  INTEGER NOT NULL DEFAULT 0 CHECK (repeat_fp_count >= 0),
  detector_defect  INTEGER NOT NULL DEFAULT 0 CHECK (detector_defect IN (0,1))
);

-- Shipped with the boundary above in wal_engine.cpp (sabotage_blocks_migrate).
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

CREATE TABLE IF NOT EXISTS handoff_checkpoints (
  checkpoint_id    TEXT    PRIMARY KEY,
  restart_reason   TEXT    NOT NULL,
  candidate_sha256 TEXT    NOT NULL,
  lkg_binary_path  TEXT    NOT NULL,
  active_dag_json  TEXT    NOT NULL,
  open_leases_json TEXT    NOT NULL,
  boot_canary_ok   INTEGER NOT NULL DEFAULT 0 CHECK (boot_canary_ok IN (0,1)),
  rolled_back      INTEGER NOT NULL DEFAULT 0 CHECK (rolled_back IN (0,1)),
  created_at_ns    INTEGER NOT NULL,
  verified_at_ns   INTEGER
);

INSERT OR IGNORE INTO schema_migrations(version, name, applied_at_ns, migration_sha256)
VALUES (3, 'control_v3_receipts_sabotage_handoff', strftime('%s','now') * 1000000000, 'TARGET:SHA256_AT_BUILD');

PRAGMA user_version = 3;
COMMIT;
