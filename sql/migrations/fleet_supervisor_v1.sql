-- File: sql/migrations/fleet_supervisor_v1.sql
-- Target DB: build/cyberd_fleet.db (Cures FM01 Blind Parent, FM02 Ghost-Slots, FM03 Stale-Running, Codex 99.3% Leaks)
-- Plan 31 Appendix I.1. The same idempotent migration is embedded in
-- src/control/fleet_supervisor.cpp so a deployed binary never depends on the
-- source tree; keep the two texts identical.
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS fleet_lanes (
  lane_id                TEXT    PRIMARY KEY,
  wave_id                TEXT    NOT NULL,
  session_id             TEXT    NOT NULL DEFAULT '', -- Mandatory non-empty for LIVE state!
  pid                    INTEGER NOT NULL DEFAULT -1,
  worktree_path          TEXT    NOT NULL DEFAULT '',
  build_dir              TEXT    NOT NULL DEFAULT '',
  owned_files_json       TEXT    NOT NULL,
  ast_crdt_enabled       INTEGER NOT NULL DEFAULT 0 CHECK (ast_crdt_enabled IN (0,1)),
  state                  TEXT    NOT NULL CHECK (state IN ('RESERVED','LIVE_TOOL','LIVE_MODEL','TEXT_DONE','INTERRUPTED','MERGED','REAPED')),
  started_at_ns          INTEGER NOT NULL,
  last_part_at_ns        INTEGER NOT NULL,
  resume_attempts        INTEGER NOT NULL DEFAULT 0,
  diff_files             INTEGER NOT NULL DEFAULT 0,
  diff_added             INTEGER NOT NULL DEFAULT 0,
  diff_deleted           INTEGER NOT NULL DEFAULT 0,
  peak_rss_bytes         INTEGER NOT NULL DEFAULT 0,
  last_error             TEXT    NOT NULL DEFAULT '',
  merged_commit_sha      TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS fleet_heartbeat_log (
  hb_id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  lane_id                TEXT    NOT NULL REFERENCES fleet_lanes(lane_id) ON DELETE CASCADE,
  prev_state             TEXT    NOT NULL,
  new_state              TEXT    NOT NULL,
  rss_bytes              INTEGER NOT NULL,
  note                   TEXT    NOT NULL DEFAULT '',
  recorded_at_ns         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fleet_odr_checks (
  check_id               INTEGER PRIMARY KEY AUTOINCREMENT,
  lane_id                TEXT    NOT NULL REFERENCES fleet_lanes(lane_id) ON DELETE CASCADE,
  header_path            TEXT    NOT NULL,
  reverse_tu_count       INTEGER NOT NULL,
  odr_collisions         INTEGER NOT NULL,
  verdict                TEXT    NOT NULL CHECK (verdict IN ('PASS','RED:odr-collision','NODATA:parse-error')),
  checked_at_ns          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fleet_lanes_state   ON fleet_lanes(state, last_part_at_ns);
CREATE INDEX IF NOT EXISTS idx_fleet_hb_lane       ON fleet_heartbeat_log(lane_id, recorded_at_ns DESC);

-- Launch-receipt law (FM02): a LIVE row without a session_id is unrepresentable.
CREATE TRIGGER IF NOT EXISTS fleet_lanes_live_requires_session_insert
BEFORE INSERT ON fleet_lanes
WHEN NEW.state IN ('LIVE_TOOL','LIVE_MODEL') AND length(NEW.session_id) = 0
BEGIN
  SELECT RAISE(ABORT, 'NODATA:live-lane-without-session');
END;

CREATE TRIGGER IF NOT EXISTS fleet_lanes_live_requires_session_update
BEFORE UPDATE OF state, session_id ON fleet_lanes
WHEN NEW.state IN ('LIVE_TOOL','LIVE_MODEL') AND length(NEW.session_id) = 0
BEGIN
  SELECT RAISE(ABORT, 'NODATA:live-lane-without-session');
END;

PRAGMA user_version = 1;
COMMIT;
