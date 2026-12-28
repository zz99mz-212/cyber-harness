-- File: sql/migrations/uscwm_meta_v1.sql
-- Target DB: .cyber/uscwm_meta.db (Atomic MVCC head pointers for CYBUSC01 mmap generations)
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS uscwm_repos (
  repo_uid               TEXT    PRIMARY KEY,
  canonical_root         TEXT    NOT NULL UNIQUE,
  pack_id                TEXT    NOT NULL,
  rights_policy          TEXT    NOT NULL CHECK (rights_policy IN ('OPERATOR_OWNED','PERMISSIVE_OSS','COPYLEFT_GPL','QUARANTINE')),
  duplicate_of_repo_uid  TEXT    REFERENCES uscwm_repos(repo_uid),
  active_epoch           INTEGER NOT NULL DEFAULT 0,
  active_mmap_path       TEXT    NOT NULL DEFAULT '',
  active_gen_root_sha256 TEXT    NOT NULL DEFAULT '',
  clean_code_files       INTEGER NOT NULL DEFAULT 0,
  clean_loc              INTEGER NOT NULL DEFAULT 0,
  updated_at_ns          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS uscwm_generations (
  gen_id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  repo_uid               TEXT    NOT NULL REFERENCES uscwm_repos(repo_uid) ON DELETE CASCADE,
  epoch                  INTEGER NOT NULL,
  mmap_path              TEXT    NOT NULL,
  gen_root_sha256        TEXT    NOT NULL,
  node_count             INTEGER NOT NULL,
  fwd_edge_count         INTEGER NOT NULL,
  rev_edge_count         INTEGER NOT NULL,
  hnsw_q8_count          INTEGER NOT NULL,
  sheaf_h1_dim           INTEGER NOT NULL DEFAULT 0,
  betti0                 INTEGER NOT NULL DEFAULT 0,
  betti1                 INTEGER NOT NULL DEFAULT 0,
  betti2                 INTEGER NOT NULL DEFAULT 0,
  tropical_lambda        REAL    NOT NULL DEFAULT 0.0,
  sealed_at_ns           INTEGER NOT NULL,
  UNIQUE(repo_uid, epoch)
);

CREATE TABLE IF NOT EXISTS uscwm_change_coupling (
  repo_uid               TEXT    NOT NULL REFERENCES uscwm_repos(repo_uid) ON DELETE CASCADE,
  file_a                 TEXT    NOT NULL,
  file_b                 TEXT    NOT NULL,
  co_changes             INTEGER NOT NULL,
  changes_a              INTEGER NOT NULL,
  changes_b              INTEGER NOT NULL,
  coupling_ratio         REAL    NOT NULL,
  binomial_p_value       REAL    NOT NULL,
  hotspot_score          REAL    NOT NULL,
  PRIMARY KEY (repo_uid, file_a, file_b)
);

CREATE TABLE IF NOT EXISTS uscwm_clones (
  clone_id               INTEGER PRIMARY KEY AUTOINCREMENT,
  repo_uid               TEXT    NOT NULL REFERENCES uscwm_repos(repo_uid) ON DELETE CASCADE,
  clone_type             INTEGER NOT NULL CHECK (clone_type IN (1, 2, 3, 4)),
  entity_a               TEXT    NOT NULL,
  entity_b               TEXT    NOT NULL,
  jaccard_sim            REAL    NOT NULL,
  ted_distance           REAL    NOT NULL,
  token_span             INTEGER NOT NULL,
  detected_at_ns         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS uscwm_fusion_findings (
  finding_sha256         TEXT    PRIMARY KEY,
  repo_uid               TEXT    NOT NULL REFERENCES uscwm_repos(repo_uid) ON DELETE CASCADE,
  entity_id              TEXT    NOT NULL,
  feeder_engine          TEXT    NOT NULL,
  severity               TEXT    NOT NULL CHECK (severity IN ('INFO','WARN','HIGH','CRITICAL','CONTRADICT')),
  weighted_confidence    REAL    NOT NULL,
  summary                TEXT    NOT NULL,
  contradicts_sha256     TEXT    REFERENCES uscwm_fusion_findings(finding_sha256),
  created_at_ns          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_uscwm_gen_repo      ON uscwm_generations(repo_uid, epoch DESC);
CREATE INDEX IF NOT EXISTS idx_uscwm_coupling_hot  ON uscwm_change_coupling(repo_uid, hotspot_score DESC);
CREATE INDEX IF NOT EXISTS idx_uscwm_fusion_entity ON uscwm_fusion_findings(repo_uid, entity_id, severity);

PRAGMA user_version = 1;
COMMIT;
