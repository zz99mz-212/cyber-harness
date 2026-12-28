-- File: sql/migrations/agent_ingest_v3.sql
-- Target DB: .cyber/project_memory.db (Streaming 3-DB ingest: OpenCode v2, Codex, Antigravity)
-- Eliminates 6.5 GB raw JSON bloat via normalized columns + FTS5 + incremental watermarks.

PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
PRAGMA mmap_size = 268435456; -- 256 MiB bounded mmap

BEGIN IMMEDIATE;

-- Per-table streaming watermark.  Mirrors the table the shipped adapters
-- create and use: src/adapter/agent_db_ingest.cpp and src/adapter/agent_history.cpp
-- (source_kind/source_path/table_name key + file identity + rowid/ordinal
-- resume point).  The previous definition (source_db/db_path/last_ts_ns) was a
-- superseded design that no shipped consumer queries.
CREATE TABLE IF NOT EXISTS ingest_watermarks (
  source_kind      TEXT    NOT NULL,
  source_path      TEXT    NOT NULL,
  table_name       TEXT    NOT NULL,
  file_inode       INTEGER NOT NULL DEFAULT 0,
  file_size        INTEGER NOT NULL DEFAULT 0,
  file_mtime_ns    INTEGER NOT NULL DEFAULT 0,
  last_rowid       INTEGER NOT NULL DEFAULT 0,
  last_ts_ms       INTEGER NOT NULL DEFAULT 0,
  last_ordinal     INTEGER NOT NULL DEFAULT 0,
  last_byte_off    INTEGER NOT NULL DEFAULT 0,
  rows_ingested    INTEGER NOT NULL DEFAULT 0,
  updated_ts_ns    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (source_kind, source_path, table_name)
);

CREATE TABLE IF NOT EXISTS agent_sessions (
  session_uid      TEXT    PRIMARY KEY, -- "<source>:<native_id>"
  source_db        TEXT    NOT NULL CHECK (source_db IN ('opencode','codex','antigravity')),
  native_id        TEXT    NOT NULL,
  parent_uid       TEXT,
  workspace_root   TEXT    NOT NULL DEFAULT '',
  title            TEXT    NOT NULL DEFAULT '',
  started_at_ns    INTEGER NOT NULL,
  ended_at_ns      INTEGER,
  terminal_state   TEXT    NOT NULL DEFAULT 'UNKNOWN',
  total_tokens     INTEGER NOT NULL DEFAULT 0,
  is_automated     INTEGER NOT NULL DEFAULT 0 CHECK (is_automated IN (0,1))
);

CREATE INDEX IF NOT EXISTS idx_agent_sessions_src_ts ON agent_sessions(source_db, started_at_ns DESC);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_parent ON agent_sessions(parent_uid);

CREATE TABLE IF NOT EXISTS memory_records (
  record_id        INTEGER PRIMARY KEY AUTOINCREMENT,
  content_sha256   TEXT    NOT NULL UNIQUE, -- Dedup key (no in-RAM full-text hash set!)
  session_uid      TEXT    NOT NULL REFERENCES agent_sessions(session_uid) ON DELETE CASCADE,
  source_db        TEXT    NOT NULL,
  role             TEXT    NOT NULL CHECK (role IN ('human','assistant','system','tool','goal','annotation')),
  is_genuine_human INTEGER NOT NULL DEFAULT 0 CHECK (is_genuine_human IN (0,1)),
  created_at_ns    INTEGER NOT NULL,
  redacted_text    TEXT    NOT NULL,
  token_est        INTEGER NOT NULL DEFAULT 0,
  frustration_tag  INTEGER NOT NULL DEFAULT 0 CHECK (frustration_tag IN (0,1))
);

CREATE INDEX IF NOT EXISTS idx_memory_records_session ON memory_records(session_uid, created_at_ns);
CREATE INDEX IF NOT EXISTS idx_memory_records_human   ON memory_records(is_genuine_human, source_db, created_at_ns DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5(
  redacted_text,
  source_db UNINDEXED,
  session_uid UNINDEXED,
  content='memory_records',
  content_rowid='record_id',
  tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS trg_memory_records_ai AFTER INSERT ON memory_records BEGIN
  INSERT INTO records_fts(rowid, redacted_text, source_db, session_uid)
  VALUES (new.record_id, new.redacted_text, new.source_db, new.session_uid);
END;

CREATE TRIGGER IF NOT EXISTS trg_memory_records_ad AFTER DELETE ON memory_records BEGIN
  INSERT INTO records_fts(records_fts, rowid, redacted_text, source_db, session_uid)
  VALUES ('delete', old.record_id, old.redacted_text, old.source_db, old.session_uid);
END;

CREATE TRIGGER IF NOT EXISTS trg_memory_records_au AFTER UPDATE ON memory_records BEGIN
  INSERT INTO records_fts(records_fts, rowid, redacted_text, source_db, session_uid)
  VALUES ('delete', old.record_id, old.redacted_text, old.source_db, old.session_uid);
  INSERT INTO records_fts(rowid, redacted_text, source_db, session_uid)
  VALUES (new.record_id, new.redacted_text, new.source_db, new.session_uid);
END;

CREATE TABLE IF NOT EXISTS prompt_trace_links (
  link_id          INTEGER PRIMARY KEY AUTOINCREMENT,
  record_id        INTEGER NOT NULL REFERENCES memory_records(record_id) ON DELETE CASCADE,
  mandate_id       TEXT    NOT NULL, -- e.g. 'M01'..'M16' or 'REQ-30-01'..'REQ-30-54'
  confidence       REAL    NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
  extracted_by     TEXT    NOT NULL,
  created_at_ns    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_prompt_trace_mandate ON prompt_trace_links(mandate_id, confidence DESC);

PRAGMA user_version = 3;
COMMIT;
