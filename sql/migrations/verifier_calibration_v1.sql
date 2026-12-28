-- File: sql/migrations/verifier_calibration_v1.sql
-- Target DB: verifier calibration ledger (U02). A verifier is admissible only
-- when it is clean on the oracle AND kills the injected defects (power >= 0.67).
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS verifier_calibrations (
  cal_id              TEXT    PRIMARY KEY,
  target_binary       TEXT    NOT NULL,
  oracle_cmd          TEXT    NOT NULL,
  clean_exit_code     INTEGER NOT NULL,
  p1_logic_inverted   INTEGER NOT NULL CHECK (p1_logic_inverted IN (0,1)), -- 1 = killed
  p2_boundary_shifted INTEGER NOT NULL CHECK (p2_boundary_shifted IN (0,1)),
  p3_return_corrupted INTEGER NOT NULL CHECK (p3_return_corrupted IN (0,1)),
  power_score         REAL    NOT NULL CHECK (power_score >= 0.0 AND power_score <= 1.0),
  admissible          INTEGER NOT NULL CHECK (admissible IN (0,1)), -- 1 iff clean==0 && power_score >= 0.67
  head_git_sha        TEXT    NOT NULL,
  created_at_ns       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vcal_target_sha ON verifier_calibrations(target_binary, head_git_sha);
PRAGMA user_version = 1;
COMMIT;
