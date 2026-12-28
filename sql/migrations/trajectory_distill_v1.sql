-- File: sql/migrations/trajectory_distill_v1.sql
-- Target DB: sealed trajectory / distillation eval ledger (U06). A trajectory is
-- exportable only with a rights class that permits it; a student is promoted
-- only from a non-empty disjoint holdout.
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS sealed_trajectories (
  traj_id             TEXT    PRIMARY KEY,
  receipt_id          TEXT    NOT NULL UNIQUE,
  teacher_provider    TEXT    NOT NULL,
  teacher_model       TEXT    NOT NULL,
  student_target      TEXT    NOT NULL,
  split               TEXT    NOT NULL CHECK (split IN ('TRAIN','HOLDOUT_DISJOINT','QUARANTINED')),
  rights_class        TEXT    NOT NULL CHECK (rights_class IN ('OPERATOR_OWNED','PERMISSIVE_OSS')),
  prompt_tokens       INTEGER NOT NULL,
  completion_tokens   INTEGER NOT NULL,
  shard_path          TEXT    NOT NULL,
  shard_sha256        TEXT    NOT NULL,
  exported_at_ns      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS distill_eval_runs (
  eval_id             TEXT    PRIMARY KEY,
  student_model       TEXT    NOT NULL,
  holdout_n           INTEGER NOT NULL CHECK (holdout_n > 0),
  baseline_pass_rate  REAL    NOT NULL,
  student_pass_rate   REAL    NOT NULL,
  tost_p_value        REAL    NOT NULL,
  promoted            INTEGER NOT NULL CHECK (promoted IN (0,1)),
  created_at_ns       INTEGER NOT NULL
);

PRAGMA user_version = 1;
COMMIT;
