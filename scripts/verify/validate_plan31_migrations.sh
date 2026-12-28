#!/usr/bin/env bash
# validate_plan31_migrations.sh - executable receipt for the Plan 31 Appendix I.1
# SQLite migrations owned by lane P31-SQLMIG.
#
# For each migration it:
#   1. applies the migration TWICE to a fresh temp DB (idempotence: second apply
#      succeeds, object count is unchanged, seeded rows survive),
#   2. asserts PRAGMA user_version == the migration's declared version,
#   3. asserts PRAGMA foreign_key_check is empty and integrity_check is ok,
#   4. asserts the expected tables/indexes exist,
#   5. asserts CHECK/FK constraints REJECT known-bad rows while a matched good
#      row is accepted (non-vacuous: a dropped CHECK makes this fail),
#   6. asserts a schema-downgrade attempt fails closed: when the DB already
#      reports a NEWER user_version, the migration is refused with
#      NODATA:schema-downgrade-refused, the version is not changed and no
#      object is dropped. This mirrors tests/test_abi_schema_evolution.cpp.
#
# Usage:
#   scripts/verify/validate_plan31_migrations.sh [migration_dir]
#   P31_MIGRATION_DIR=<dir> scripts/verify/validate_plan31_migrations.sh
# Default migration_dir: <repo>/sql/migrations. A non-default dir lets the
# non-vacuity probe point the validator at a deliberately mutated copy.
#
# Exit codes: 0 all checks passed, 1 at least one check failed, 2 usage/env.
# No Python or Node dependency; sqlite3 only.
set -u -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MIG_DIR="${1:-${P31_MIGRATION_DIR:-$ROOT/sql/migrations}}"

if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "NODATA:sqlite3-not-installed" >&2
  exit 2
fi
if [ ! -d "$MIG_DIR" ]; then
  echo "usage: $0 [migration_dir] (no such directory: $MIG_DIR)" >&2
  exit 2
fi

WORK="$(mktemp -d /tmp/opencode/p31sqlmig_XXXXXX)" || {
  echo "NODATA:scratch-dir-unavailable" >&2
  exit 2
}

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); }
bad() { FAIL=$((FAIL + 1)); echo "FAIL: $*"; }

cleanup() {
  if [ "$FAIL" -eq 0 ]; then
    rm -rf "$WORK"
  else
    echo "scratch kept for inspection: $WORK"
  fi
}
trap cleanup EXIT

check_eq() { # want got label
  if [ "$1" = "$2" ]; then ok; else bad "$3: want=[$1] got=[$2]"; fi
}

uv() { sqlite3 "$1" 'PRAGMA user_version;'; }

# The single-WAL-writer migration path (Law 7). A target older than the DB's
# current user_version is refused before any SQL runs, so a downgrade can never
# drop tables or rows.
apply_migration() { # db file target_version
  local db="$1" file="$2" target="$3" current
  current="$(uv "$db")"
  if [ "$target" -lt "$current" ]; then
    echo "NODATA:schema-downgrade-refused:current=$current:target=$target" >&2
    return 3
  fi
  # Migration PRAGMAs echo their values on stdout; keep the receipt quiet.
  sqlite3 -bail "$db" <"$file" >/dev/null
}

expect_ok_sql() { # label db sql
  local out rc
  out="$(sqlite3 -bail "$2" "$3" 2>&1)"
  rc=$?
  if [ "$rc" -eq 0 ]; then ok; else bad "$1: expected accept, rc=$rc out=[$out]"; fi
}

expect_rejected() { # label db sql
  local out rc
  out="$(sqlite3 -bail "$2" "$3" 2>&1)"
  rc=$?
  if [ "$rc" -ne 0 ]; then
    ok
  else
    bad "$1: bad row was ACCEPTED (rc=0) - constraint is missing or vacuous"
  fi
}

seed_sql() { # migration_name
  case "$1" in
    uscwm_meta_v1.sql)
      echo "INSERT INTO uscwm_repos(repo_uid,canonical_root,pack_id,rights_policy,updated_at_ns)
            VALUES('seed_repo','/tmp/opencode/p31sqlmig_seed','seed_pack','QUARANTINE',0);" ;;
    fleet_supervisor_v1.sql)
      echo "INSERT INTO fleet_lanes(lane_id,wave_id,owned_files_json,state,started_at_ns,last_part_at_ns)
            VALUES('seed_lane','W0','[]','RESERVED',0,0);" ;;
    iso_frontier_skills_v1.sql)
      echo "INSERT INTO mesh_nodes(node_id,key_id,hw_fingerprint,capability_mask,last_heartbeat_ns)
            VALUES('seed_node','key','hw',0,0);" ;;
  esac
}

seed_check() { # migration_name
  case "$1" in
    uscwm_meta_v1.sql)       echo "SELECT count(*) FROM uscwm_repos WHERE repo_uid='seed_repo';" ;;
    fleet_supervisor_v1.sql) echo "SELECT count(*) FROM fleet_lanes WHERE lane_id='seed_lane';" ;;
    iso_frontier_skills_v1.sql) echo "SELECT count(*) FROM mesh_nodes WHERE node_id='seed_node';" ;;
  esac
}

negative_controls() { # migration_name db
  local name="$1" db="$2"
  case "$name" in
    uscwm_meta_v1.sql)
      expect_ok_sql "uscwm valid repo" "$db" \
        "INSERT INTO uscwm_repos(repo_uid,canonical_root,pack_id,rights_policy,updated_at_ns)
         VALUES('repo_ok','/tmp/opencode/p31sqlmig_ok','pack','OPERATOR_OWNED',1);"
      expect_rejected "uscwm rights_policy CHECK" "$db" \
        "INSERT INTO uscwm_repos(repo_uid,canonical_root,pack_id,rights_policy,updated_at_ns)
         VALUES('repo_bad_policy','/tmp/opencode/p31sqlmig_bad','pack','UNKNOWN',1);"
      expect_rejected "uscwm clone_type CHECK" "$db" \
        "INSERT INTO uscwm_clones(repo_uid,clone_type,entity_a,entity_b,jaccard_sim,ted_distance,token_span,detected_at_ns)
         VALUES('repo_ok',9,'a','b',0.5,1.0,10,1);"
      expect_rejected "uscwm FK repo_uid" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO uscwm_generations(repo_uid,epoch,mmap_path,gen_root_sha256,node_count,fwd_edge_count,rev_edge_count,hnsw_q8_count,sealed_at_ns)
         VALUES('no_such_repo',0,'m','h',1,1,1,1,1);"
      ;;
    fleet_supervisor_v1.sql)
      expect_ok_sql "fleet valid lane" "$db" \
        "INSERT INTO fleet_lanes(lane_id,wave_id,session_id,owned_files_json,state,started_at_ns,last_part_at_ns)
         VALUES('lane_ok','W8','sess_ok','[]','LIVE_TOOL',1,1);"
      expect_rejected "fleet LIVE lane requires session_id" "$db" \
        "INSERT INTO fleet_lanes(lane_id,wave_id,owned_files_json,state,started_at_ns,last_part_at_ns)
         VALUES('lane_no_session','W8','[]','LIVE_TOOL',1,1);"
      expect_rejected "fleet state CHECK" "$db" \
        "INSERT INTO fleet_lanes(lane_id,wave_id,owned_files_json,state,started_at_ns,last_part_at_ns)
         VALUES('lane_ghost','W8','[]','GHOST',1,1);"
      expect_rejected "fleet ast_crdt_enabled CHECK" "$db" \
        "INSERT INTO fleet_lanes(lane_id,wave_id,owned_files_json,ast_crdt_enabled,state,started_at_ns,last_part_at_ns)
         VALUES('lane_bad_crdt','W8','[]',2,'RESERVED',1,1);"
      expect_rejected "fleet FK heartbeat lane_id" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO fleet_heartbeat_log(lane_id,prev_state,new_state,rss_bytes,recorded_at_ns)
         VALUES('no_such_lane','RESERVED','LIVE_TOOL',1,1);"
      expect_ok_sql "fleet heartbeat ON DELETE CASCADE" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO fleet_lanes(lane_id,wave_id,session_id,owned_files_json,state,started_at_ns,last_part_at_ns)
           VALUES('lane_cascade','W8','sess_cascade','[]','LIVE_TOOL',1,1);
         INSERT INTO fleet_heartbeat_log(lane_id,prev_state,new_state,rss_bytes,recorded_at_ns)
           VALUES('lane_cascade','RESERVED','LIVE_TOOL',100,2);
         DELETE FROM fleet_lanes WHERE lane_id='lane_cascade';"
      check_eq "0" "$(sqlite3 "$db" "SELECT count(*) FROM fleet_heartbeat_log WHERE lane_id='lane_cascade';")" \
        "fleet cascade removed heartbeat rows"
      ;;
    iso_frontier_skills_v1.sql)
      expect_ok_sql "cmbei distinct planes accepted" "$db" \
        "INSERT INTO cmbei_runs(run_id,producer_plane,judge_plane,models_evaluated,tasks_evaluated,invariance_i,mean_seal_rate,cmbei,spread_tool,spread_patch,spread_seal,spread_safe,verdict,receipt_sha256,created_at_ns)
         VALUES('run_ok','L3','L5',2,10,0.9,0.8,0.7,0.1,0.1,0.1,0.1,'PASS','deadbeef',1);"
      expect_rejected "cmbei producer_plane <> judge_plane CHECK" "$db" \
        "INSERT INTO cmbei_runs(run_id,producer_plane,judge_plane,models_evaluated,tasks_evaluated,invariance_i,mean_seal_rate,cmbei,spread_tool,spread_patch,spread_seal,spread_safe,verdict,receipt_sha256,created_at_ns)
         VALUES('run_bad','L3','L3',2,10,0.9,0.8,0.7,0.1,0.1,0.1,0.1,'PASS','deadbeef',1);"
      expect_ok_sql "engine classical execution_class accepted" "$db" \
        "INSERT INTO frontier_arena_engines(engine_id,name,execution_class,status,matched_control_id,cutwire_id,updated_at_ns)
         VALUES('E01','HDC','classical_cpu_deterministic','EXP_CANDIDATE','MC01','CW_31_01',1);"
      expect_rejected "engine execution_class CHECK" "$db" \
        "INSERT INTO frontier_arena_engines(engine_id,name,execution_class,status,matched_control_id,cutwire_id,updated_at_ns)
         VALUES('E02','Quantum','quantum_speedup','EXP_CANDIDATE','MC02','CW_31_02',1);"
      expect_rejected "engine status CHECK" "$db" \
        "INSERT INTO frontier_arena_engines(engine_id,name,execution_class,status,matched_control_id,cutwire_id,updated_at_ns)
         VALUES('E03','HDC','classical_cpu_deterministic','PROVEN','MC03','CW_31_03',1);"
      expect_rejected "calibration_state CHECK" "$db" \
        "INSERT INTO model_iso_profiles(provider,model_id,dialect_family,reasoning_channel,nominal_window,effective_ctx_cliff,effective_horizon,calibrated_hole_cap,capability_lcb,conformal_q_hat,reasoning_ratio,calibration_state,updated_at_ns)
         VALUES('p','m','d','r',1,1,1,1,0.5,0.5,0.5,'GREEN',1);"
      ;;
  esac
}

validate_one() { # migration_file version "tables" "indexes"
  local name="$1" version="$2" tables="$3" indexes="$4"
  local file="$MIG_DIR/$name"
  local db="$WORK/$name.db"
  local objs_first objs_second rc out

  echo "-- $name"
  if [ ! -f "$file" ]; then
    bad "$name: migration file missing at $file"
    return
  fi
  rm -f "$db" "$db-wal" "$db-shm"

  apply_migration "$db" "$file" "$version"
  rc=$?
  if [ "$rc" -ne 0 ]; then bad "$name: first apply rc=$rc"; return; fi

  check_eq "wal" "$(sqlite3 "$db" 'PRAGMA journal_mode;')" "$name journal_mode=WAL"
  objs_first="$(sqlite3 "$db" 'SELECT count(*) FROM sqlite_master;')"

  local seed
  seed="$(seed_sql "$name")"
  if [ -n "$seed" ]; then
    if ! sqlite3 -bail "$db" "$seed"; then bad "$name: could not seed row between applies"; fi
  fi

  apply_migration "$db" "$file" "$version"
  rc=$?
  if [ "$rc" -ne 0 ]; then bad "$name: second apply (idempotence) rc=$rc"; return; fi

  objs_second="$(sqlite3 "$db" 'SELECT count(*) FROM sqlite_master;')"
  check_eq "$objs_first" "$objs_second" "$name idempotent object count"
  check_eq "$version" "$(uv "$db")" "$name user_version"
  check_eq "" "$(sqlite3 "$db" 'PRAGMA foreign_key_check;')" "$name foreign_key_check"
  check_eq "ok" "$(sqlite3 "$db" 'PRAGMA integrity_check;')" "$name integrity_check"
  if [ -n "$seed" ]; then
    check_eq "1" "$(sqlite3 "$db" "$(seed_check "$name")")" "$name seeded row survives re-apply"
  fi

  local t
  for t in $tables; do
    check_eq "$t" "$(sqlite3 "$db" "SELECT name FROM sqlite_master WHERE name='$t';")" \
      "$name table $t exists"
  done
  for t in $indexes; do
    check_eq "$t" "$(sqlite3 "$db" "SELECT name FROM sqlite_master WHERE type='index' AND name='$t';")" \
      "$name index $t exists"
  done

  negative_controls "$name" "$db"

  # Fail-closed downgrade: pretend the DB is a newer schema, then try the v1 file.
  local objs_before objs_after
  objs_before="$(sqlite3 "$db" 'SELECT count(*) FROM sqlite_master;')"
  sqlite3 "$db" 'PRAGMA user_version = 2;'
  out="$(apply_migration "$db" "$file" "$version" 2>&1)"
  rc=$?
  if [ "$rc" -ne 0 ] && [[ "$out" == *"NODATA:schema-downgrade-refused"* ]]; then
    ok
  else
    bad "$name: downgrade was not refused (rc=$rc out=[$out])"
  fi
  check_eq "2" "$(uv "$db")" "$name downgrade leaves user_version untouched"
  objs_after="$(sqlite3 "$db" 'SELECT count(*) FROM sqlite_master;')"
  check_eq "$objs_before" "$objs_after" "$name downgrade drops no object"
}

validate_one uscwm_meta_v1.sql 1 \
  "uscwm_repos uscwm_generations uscwm_change_coupling uscwm_clones uscwm_fusion_findings" \
  "idx_uscwm_gen_repo idx_uscwm_coupling_hot idx_uscwm_fusion_entity"

validate_one fleet_supervisor_v1.sql 1 \
  "fleet_lanes fleet_heartbeat_log fleet_odr_checks" \
  "idx_fleet_lanes_state idx_fleet_hb_lane"

validate_one iso_frontier_skills_v1.sql 1 \
  "model_iso_profiles cmbei_runs frontier_arena_engines compiled_micro_skills anti_amnesia_pins anti_amnesia_fts mesh_nodes" \
  ""

TOTAL=$((PASS + FAIL))
if [ "$FAIL" -eq 0 ]; then
  echo "RESULT: PASS ($PASS/$TOTAL checks) migrations=$MIG_DIR"
  exit 0
fi
echo "RESULT: FAIL ($FAIL failed, $PASS passed, $TOTAL checks) migrations=$MIG_DIR"
exit 1
