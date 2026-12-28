-- File: sql/migrations/architecture_ledger_v2.sql
-- Target DB: architecture proposal ledger. Every proposal carries its own
-- lifecycle state; a receipt id is the only way out of DISPATCHED.
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS arch_proposals (
  proposal_id         TEXT    PRIMARY KEY,
  origin_workflow     TEXT    NOT NULL,
  title               TEXT    NOT NULL,
  rationale_md        TEXT    NOT NULL,
  target_files_json   TEXT    NOT NULL,
  expected_evi        REAL    NOT NULL DEFAULT 0.0,
  lifecycle_state     TEXT    NOT NULL CHECK (lifecycle_state IN (
                        'PROPOSED','PROMOTED','DISPATCHED','SEALED','BASELINE_REFUSED','RETIRED')),
  goal_id             TEXT,
  receipt_id          TEXT,
  sheaf_h1_before     REAL,
  sheaf_h1_after      REAL,
  created_at_ns       INTEGER NOT NULL,
  updated_at_ns       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_arch_prop_state ON arch_proposals(lifecycle_state, expected_evi DESC);
PRAGMA user_version = 2;
COMMIT;
