-- File: sql/migrations/iso_frontier_skills_v1.sql
-- Target DB: .cyber/iso_frontier.db (ModelIsoProfile, CMBEI, FrontierArena, U26 Skills, U29 Anti-Amnesia, W25 Mesh)
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS model_iso_profiles (
  provider               TEXT    NOT NULL,
  model_id               TEXT    NOT NULL,
  dialect_family         TEXT    NOT NULL,
  reasoning_channel      TEXT    NOT NULL,
  nominal_window         INTEGER NOT NULL,
  effective_ctx_cliff    INTEGER NOT NULL,
  effective_horizon      INTEGER NOT NULL,
  calibrated_hole_cap    INTEGER NOT NULL,
  capability_lcb         REAL    NOT NULL,
  conformal_q_hat        REAL    NOT NULL,
  reasoning_ratio        REAL    NOT NULL,
  live_observations      INTEGER NOT NULL DEFAULT 0,
  calibration_state      TEXT    NOT NULL CHECK (calibration_state IN ('MEASURED','MODEL:prior','NODATA:uncalibrated')),
  probe_receipt_sha256   TEXT    NOT NULL DEFAULT '',
  updated_at_ns          INTEGER NOT NULL,
  PRIMARY KEY (provider, model_id)
);

CREATE TABLE IF NOT EXISTS cmbei_runs (
  run_id                 TEXT    PRIMARY KEY,
  producer_plane         TEXT    NOT NULL,
  judge_plane            TEXT    NOT NULL CHECK (producer_plane <> judge_plane),
  models_evaluated       INTEGER NOT NULL,
  tasks_evaluated        INTEGER NOT NULL,
  invariance_i           REAL    NOT NULL,
  mean_seal_rate         REAL    NOT NULL,
  cmbei                  REAL    NOT NULL,
  spread_tool            REAL    NOT NULL,
  spread_patch           REAL    NOT NULL,
  spread_seal            REAL    NOT NULL,
  spread_safe            REAL    NOT NULL,
  verdict                TEXT    NOT NULL,
  receipt_sha256         TEXT    NOT NULL,
  created_at_ns          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS frontier_arena_engines (
  engine_id              TEXT    PRIMARY KEY, -- 'E01'..'E12'
  name                   TEXT    NOT NULL,
  execution_class        TEXT    NOT NULL CHECK (execution_class = 'classical_cpu_deterministic'),
  status                 TEXT    NOT NULL CHECK (status IN ('EXP_CANDIDATE','PROD_FRONTIER','MUTATE_NEXT')),
  matched_control_id     TEXT    NOT NULL,
  cutwire_id             TEXT    NOT NULL,
  scalar_oracle_pass     INTEGER NOT NULL DEFAULT 0 CHECK (scalar_oracle_pass IN (0,1)),
  null_ablation_pass     INTEGER NOT NULL DEFAULT 0 CHECK (null_ablation_pass IN (0,1)),
  tost_effect            REAL,
  tost_p_value           REAL,
  latest_receipt_sha256  TEXT    NOT NULL DEFAULT '',
  updated_at_ns          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS compiled_micro_skills (
  skill_id               TEXT    PRIMARY KEY,
  diagnostic_class       TEXT    NOT NULL,
  so_path                TEXT    NOT NULL,
  so_sha256              TEXT    NOT NULL,
  r19_elf_clean          INTEGER NOT NULL CHECK (r19_elf_clean IN (0,1)),
  sealed_confirmations   INTEGER NOT NULL,
  holdout_passes         INTEGER NOT NULL,
  holdout_failures       INTEGER NOT NULL,
  cp95_lower_bound       REAL    NOT NULL,
  active_rung3           INTEGER NOT NULL CHECK (active_rung3 IN (0,1)),
  invocations            INTEGER NOT NULL DEFAULT 0,
  ood_fallbacks          INTEGER NOT NULL DEFAULT 0,
  retired                INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0,1)),
  updated_at_ns          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS anti_amnesia_pins (
  pin_id                 TEXT    PRIMARY KEY,
  retention_class        TEXT    NOT NULL CHECK (retention_class IN ('PINNED_AXIOM','REFUTED_BASELINE','VERIFIED_RECIPE','TRANSIENT')),
  content_sha256         TEXT    NOT NULL UNIQUE,
  receipt_sha256         TEXT    NOT NULL,
  payload_text           TEXT    NOT NULL,
  created_at_ns          INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS anti_amnesia_fts USING fts5(
  payload_text,
  retention_class UNINDEXED,
  content='anti_amnesia_pins',
  content_rowid='rowid',
  tokenize='porter unicode61'
);

CREATE TABLE IF NOT EXISTS mesh_nodes (
  node_id                TEXT    PRIMARY KEY,
  key_id                 TEXT    NOT NULL,
  hw_fingerprint         TEXT    NOT NULL,
  capability_mask        INTEGER NOT NULL,
  allows_private_code    INTEGER NOT NULL DEFAULT 0 CHECK (allows_private_code IN (0,1)),
  quarantined            INTEGER NOT NULL DEFAULT 0 CHECK (quarantined IN (0,1)),
  byzantine_strikes      INTEGER NOT NULL DEFAULT 0,
  last_heartbeat_ns      INTEGER NOT NULL
);

PRAGMA user_version = 1;
COMMIT;
