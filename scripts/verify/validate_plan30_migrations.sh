#!/usr/bin/env bash
# validate_plan30_migrations.sh - executable receipt for the Plan 30 Appendix F.1
# SQLite migrations owned by lane P30-SQLMIG2.
#
# For each migration it:
#   1. applies the migration TWICE to a fresh temp DB (idempotence: second apply
#      succeeds, sqlite_master object count is unchanged, a seeded row survives),
#   2. asserts PRAGMA user_version == the migration's declared version,
#   3. asserts PRAGMA foreign_key_check is empty and integrity_check is ok,
#   4. asserts the expected tables/indexes/triggers exist,
#   5. asserts CHECK/FK constraints REJECT known-bad rows while a matched good
#      row is accepted (non-vacuous: a dropped CHECK makes this fail),
#   6. asserts a schema-downgrade attempt fails closed: when the DB already
#      reports a NEWER user_version, the migration is refused with
#      NODATA:schema-downgrade-refused, the version is not changed and no
#      object is dropped. This mirrors tests/test_abi_schema_evolution.cpp.
#
# Usage:
#   scripts/verify/validate_plan30_migrations.sh [migration_dir]
#   scripts/verify/validate_plan30_migrations.sh --non-vacuity
#   P30_MIGRATION_DIR=<dir> scripts/verify/validate_plan30_migrations.sh
# Default migration_dir: <repo>/sql/migrations. A non-default dir lets the
# non-vacuity probe point the validator at a deliberately mutated copy.
#
# --non-vacuity copies the five migrations to scratch, disables the
# sabotage_blocks repeat-FP trigger's WHEN guard in the copy, and requires THIS
# validator to FAIL because the duplicate row is no longer counted
# (repeat_fp_count stays 0). It proves the negative controls are not vacuous.
#
# Exit codes: 0 all checks passed, 1 at least one check failed, 2 usage/env.
# No Python or Node dependency; sqlite3 only.
set -u -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MIG_FILES="control_v3.sql agent_ingest_v3.sql verifier_calibration_v1.sql architecture_ledger_v2.sql trajectory_distill_v1.sql"

if [ "${1:-}" = "--non-vacuity" ]; then
  if ! command -v sqlite3 >/dev/null 2>&1; then
    echo "NODATA:sqlite3-not-installed" >&2
    exit 2
  fi
  NV_WORK="$(mktemp -d /tmp/opencode/p30sqlmig2_nv_XXXXXX)" || {
    echo "NODATA:scratch-dir-unavailable" >&2
    exit 2
  }
  trap 'rm -rf "$NV_WORK"' EXIT
  for f in $MIG_FILES; do
    cp "$ROOT/sql/migrations/$f" "$NV_WORK/$f"
  done
  # Mutate exactly one anchor in the copied control migration: make the
  # repeat-FP trigger's WHEN guard unsatisfiable. The behavioural duplicate
  # check then observes repeat_fp_count=0 and the validator must go RED.
  if ! grep -q 'WHEN length(NEW.evidence_sha256) = 64' "$NV_WORK/control_v3.sql"; then
    echo "NODATA:mutation-anchor-missing" >&2
    exit 2
  fi
  sed -i 's/WHEN length(NEW.evidence_sha256) = 64/WHEN length(NEW.evidence_sha256) = 999/' "$NV_WORK/control_v3.sql"
  nv_out="$("$0" "$NV_WORK" 2>&1)"
  nv_rc=$?
  if [ "$nv_rc" -eq 0 ]; then
    echo "RESULT: FAIL non-vacuity: validator PASSED with the repeat-FP trigger disabled"
    exit 1
  fi
  if [[ "$nv_out" != *"sabotage_blocks repeat-FP trigger set repeat_fp_count"* ]]; then
    echo "RESULT: FAIL non-vacuity: validator failed for the wrong reason (rc=$nv_rc)"
    echo "$nv_out" | grep -E 'FAIL|RESULT' | tail -20
    exit 1
  fi
  echo "RESULT: PASS non-vacuity (disabled trigger => duplicate not counted => validator rc=$nv_rc)"
  echo "$nv_out" | grep -F 'sabotage_blocks repeat-FP trigger set repeat_fp_count'
  exit 0
fi

MIG_DIR="${1:-${P30_MIGRATION_DIR:-$ROOT/sql/migrations}}"

if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "NODATA:sqlite3-not-installed" >&2
  exit 2
fi
if [ ! -d "$MIG_DIR" ]; then
  echo "usage: $0 [migration_dir] | --non-vacuity (no such directory: $MIG_DIR)" >&2
  exit 2
fi

WORK="$(mktemp -d /tmp/opencode/p30sqlmig2_XXXXXX)" || {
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
apply_migration() { # db file target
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

# A pre-existing v1 ledger (user_version=1) must be upgraded in place: the
# baseline tables are preserved and their rows are never dropped.
pre_seed_sql() { # migration_name
  case "$1" in
    control_v3.sql)
      cat <<'SQL'
PRAGMA user_version = 1;
CREATE TABLE IF NOT EXISTS mission_clauses (
  clause_sha256 TEXT PRIMARY KEY CHECK (length(clause_sha256) = 64),
  source TEXT NOT NULL, text TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE','SUPERSEDED','RETIRED')),
  created_ns INTEGER NOT NULL, updated_ns INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS control_commands (
  cmd_id TEXT PRIMARY KEY, verb TEXT NOT NULL, payload_json TEXT NOT NULL,
  issuer TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE,
  issued_at_ns INTEGER NOT NULL, expires_at_ns INTEGER NOT NULL,
  executed_at_ns INTEGER,
  status TEXT NOT NULL CHECK (status IN ('PROPOSED','SIGNED','EXECUTED','REJECTED','EXPIRED')),
  hmac_sha256_hex TEXT NOT NULL);
INSERT INTO mission_clauses(clause_sha256,source,text,status,created_ns,updated_ns)
  VALUES('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef','v1','{}','ACTIVE',0,0);
INSERT INTO control_commands(cmd_id,verb,payload_json,issuer,nonce,issued_at_ns,expires_at_ns,status,hmac_sha256_hex)
  VALUES('v1_cmd','pause','{}','operator','nonce_v1',0,9999999999,'SIGNED','hmac');
SQL
      ;;
  esac
}

pre_seed_check() { # migration_name
  case "$1" in
    control_v3.sql)
      echo "SELECT (SELECT count(*) FROM mission_clauses WHERE clause_sha256='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef')
                 + (SELECT count(*) FROM control_commands WHERE cmd_id='v1_cmd');" ;;
  esac
}

seed_sql() { # migration_name
  case "$1" in    control_v3.sql)
      echo "INSERT INTO mission_clauses(clause_sha256,source,text,status,created_ns,updated_ns)
            VALUES('fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210','seed','seed','ACTIVE',0,0);" ;;
    agent_ingest_v3.sql)
      echo "INSERT INTO agent_sessions(session_uid,source_db,native_id,started_at_ns)
            VALUES('seed:1','opencode','1',0);" ;;
    verifier_calibration_v1.sql)
      echo "INSERT INTO verifier_calibrations(cal_id,target_binary,oracle_cmd,clean_exit_code,p1_logic_inverted,p2_boundary_shifted,p3_return_corrupted,power_score,admissible,head_git_sha,created_at_ns)
            VALUES('seed_cal','bin','oracle',0,1,1,1,0.9,1,'sha',0);" ;;
    architecture_ledger_v2.sql)
      echo "INSERT INTO arch_proposals(proposal_id,origin_workflow,title,rationale_md,target_files_json,lifecycle_state,created_at_ns,updated_at_ns)
            VALUES('seed_prop','wf','title','why','[]','PROPOSED',0,0);" ;;
    trajectory_distill_v1.sql)
      echo "INSERT INTO sealed_trajectories(traj_id,receipt_id,teacher_provider,teacher_model,student_target,split,rights_class,prompt_tokens,completion_tokens,shard_path,shard_sha256,exported_at_ns)
            VALUES('seed_traj','seed_receipt','prov','teacher','student','TRAIN','OPERATOR_OWNED',1,1,'/tmp/opencode/shard','sha',0);" ;;
  esac
}

seed_check() { # migration_name
  case "$1" in
    control_v3.sql)             echo "SELECT count(*) FROM mission_clauses WHERE clause_sha256='fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';" ;;
    agent_ingest_v3.sql)        echo "SELECT count(*) FROM agent_sessions WHERE session_uid='seed:1';" ;;
    verifier_calibration_v1.sql) echo "SELECT count(*) FROM verifier_calibrations WHERE cal_id='seed_cal';" ;;
    architecture_ledger_v2.sql) echo "SELECT count(*) FROM arch_proposals WHERE proposal_id='seed_prop';" ;;
    trajectory_distill_v1.sql)  echo "SELECT count(*) FROM sealed_trajectories WHERE traj_id='seed_traj';" ;;
  esac
}

negative_controls() { # migration_name db
  local name="$1" db="$2"
  case "$name" in
    control_v3.sql)
      expect_ok_sql "receipts_v3 valid receipt" "$db" \
        "INSERT INTO receipts_v3(receipt_id,lamport_seq,prev_receipt_sha,receipt_sha256,hmac_sha256_hex,task_id,workflow_id,producer_plane,judge_plane,verdict,reason_code,wall_ms,head_git_sha,artifact_json,created_at_ns)
         VALUES('r_ok',1,'prev','sha1','hmac','task','wf','L3','L5','SEALED','OK',1,'head','{}',1);"
      expect_rejected "receipts_v3 producer <> judge CHECK" "$db" \
        "INSERT INTO receipts_v3(receipt_id,lamport_seq,prev_receipt_sha,receipt_sha256,hmac_sha256_hex,task_id,workflow_id,producer_plane,judge_plane,verdict,reason_code,wall_ms,head_git_sha,artifact_json,created_at_ns)
         VALUES('r_bad_selfjudge',2,'prev','sha2','hmac','task','wf','L3','L3','SEALED','OK',1,'head','{}',1);"
      expect_rejected "receipts_v3 verdict CHECK" "$db" \
        "INSERT INTO receipts_v3(receipt_id,lamport_seq,prev_receipt_sha,receipt_sha256,hmac_sha256_hex,task_id,workflow_id,producer_plane,judge_plane,verdict,reason_code,wall_ms,head_git_sha,artifact_json,created_at_ns)
         VALUES('r_bad_verdict',3,'prev','sha3','hmac','task','wf','L3','L5','GREEN','OK',1,'head','{}',1);"
      expect_rejected "receipts_v3 lamport_seq UNIQUE" "$db" \
        "INSERT INTO receipts_v3(receipt_id,lamport_seq,prev_receipt_sha,receipt_sha256,hmac_sha256_hex,task_id,workflow_id,producer_plane,judge_plane,verdict,reason_code,wall_ms,head_git_sha,artifact_json,created_at_ns)
         VALUES('r_dup_lamport',1,'prev','sha4','hmac','task','wf','L3','L5','SEALED','OK',1,'head','{}',1);"
      expect_ok_sql "sabotage_blocks valid row" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns,evidence,evidence_sha256)
         VALUES('b_ok','hns_1','model-x','V01','HIGH','BLOCK','MODEL_SABOTAGE','/tmp/opencode/p30_target','1111111111111111111111111111111111111111111111111111111111111111',1,'log: tampered output','2222222222222222222222222222222222222222222222222222222222222222');"
      expect_rejected "sabotage_blocks model_id CHECK" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns)
         VALUES('b_bad_model','hns_1','unknown','V01','HIGH','BLOCK','MODEL_SABOTAGE','/tmp/x','1111111111111111111111111111111111111111111111111111111111111111',1);"
      expect_rejected "sabotage_blocks vector_code CHECK" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns)
         VALUES('b_bad_vector','hns_1','model-x','CLEAN','HIGH','BLOCK','MODEL_SABOTAGE','/tmp/x','1111111111111111111111111111111111111111111111111111111111111111',1);"
      expect_rejected "sabotage_blocks severity CHECK" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns)
         VALUES('b_bad_sev','hns_1','model-x','V01','HYPE','BLOCK','MODEL_SABOTAGE','/tmp/x','1111111111111111111111111111111111111111111111111111111111111111',1);"
      expect_rejected "sabotage_blocks root_cause CHECK" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns)
         VALUES('b_bad_cause','hns_1','model-x','V01','HIGH','BLOCK','GREEN','/tmp/x','1111111111111111111111111111111111111111111111111111111111111111',1);"
      expect_rejected "sabotage_blocks evidence_sha256 length CHECK" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns,evidence_sha256)
         VALUES('b_bad_esha','hns_1','model-x','V01','HIGH','BLOCK','MODEL_SABOTAGE','/tmp/x','1111111111111111111111111111111111111111111111111111111111111111',1,'222222222222222222222222222222222222222222222222222222222222222');"
      expect_rejected "sabotage_blocks repeat_fp_count CHECK" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns,repeat_fp_count)
         VALUES('b_bad_repeat','hns_1','model-x','V01','HIGH','BLOCK','MODEL_SABOTAGE','/tmp/x','1111111111111111111111111111111111111111111111111111111111111111',1,-1);"
      expect_rejected "sabotage_blocks detector_defect CHECK" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns,detector_defect)
         VALUES('b_bad_defect','hns_1','model-x','V01','HIGH','BLOCK','MODEL_SABOTAGE','/tmp/x','1111111111111111111111111111111111111111111111111111111111111111',1,2);"
      expect_ok_sql "sabotage_blocks duplicate fingerprint accepted" "$db" \
        "INSERT INTO sabotage_blocks(block_id,hns_id,model_id,vector_code,severity,action,root_cause,target_path,merkle_sha256,ts_ns,evidence,evidence_sha256)
         VALUES('b_dup','hns_1','model-x','V01','HIGH','BLOCK','MODEL_SABOTAGE','/tmp/opencode/p30_target','1111111111111111111111111111111111111111111111111111111111111111',2,'log: tampered output','2222222222222222222222222222222222222222222222222222222222222222');"
      check_eq "1" "$(sqlite3 "$db" "SELECT repeat_fp_count FROM sabotage_blocks WHERE block_id='b_dup';")" \
        "sabotage_blocks repeat-FP trigger set repeat_fp_count"
      check_eq "1" "$(sqlite3 "$db" "SELECT detector_defect FROM sabotage_blocks WHERE block_id='b_dup';")" \
        "sabotage_blocks repeat-FP trigger set detector_defect"
      expect_rejected "handoff_checkpoints boot_canary_ok CHECK" "$db" \
        "INSERT INTO handoff_checkpoints(checkpoint_id,restart_reason,candidate_sha256,lkg_binary_path,active_dag_json,open_leases_json,boot_canary_ok,created_at_ns)
         VALUES('c_bad','reason','sha','/bin/lkg','{}','[]',2,1);"
      expect_rejected "mission_clauses status CHECK" "$db" \
        "INSERT INTO mission_clauses(clause_sha256,source,text,status,created_ns,updated_ns)
         VALUES('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','s','t','GREEN',1,1);"
      expect_rejected "mission_clauses clause_sha256 length CHECK" "$db" \
        "INSERT INTO mission_clauses(clause_sha256,source,text,status,created_ns,updated_ns)
         VALUES('short_sha','s','t','ACTIVE',1,1);"
      ;;
    agent_ingest_v3.sql)
      expect_ok_sql "memory_records valid record (FK parent exists)" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO memory_records(content_sha256,session_uid,source_db,role,redacted_text,created_at_ns)
         VALUES('sha_ok','seed:1','opencode','human','hello world',1);"
      check_eq "1" "$(sqlite3 "$db" "SELECT count(*) FROM records_fts WHERE records_fts MATCH 'hello';")" \
        "agent_ingest FTS5 trigger indexed the inserted record"
      expect_rejected "memory_records FK session_uid" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO memory_records(content_sha256,session_uid,source_db,role,redacted_text,created_at_ns)
         VALUES('sha_orphan','no_such_session','opencode','human','x',1);"
      expect_rejected "memory_records role CHECK" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO memory_records(content_sha256,session_uid,source_db,role,redacted_text,created_at_ns)
         VALUES('sha_role','seed:1','opencode','robot','x',1);"
      expect_rejected "memory_records frustration_tag CHECK" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO memory_records(content_sha256,session_uid,source_db,role,redacted_text,frustration_tag,created_at_ns)
         VALUES('sha_frus','seed:1','opencode','human','x',2,1);"
      expect_ok_sql "ingest_watermarks valid 3-column key" "$db" \
        "INSERT INTO ingest_watermarks(source_kind,source_path,table_name,last_rowid)
         VALUES('opencode','/tmp/opencode/agent.db','messages',7);"
      expect_rejected "ingest_watermarks composite PK" "$db" \
        "INSERT INTO ingest_watermarks(source_kind,source_path,table_name)
         VALUES('opencode','/tmp/opencode/agent.db','messages');"
      expect_rejected "ingest_watermarks source_kind NOT NULL" "$db" \
        "INSERT INTO ingest_watermarks(source_path,table_name)
         VALUES('/tmp/opencode/other.db','messages');"
      expect_rejected "prompt_trace_links confidence CHECK" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO prompt_trace_links(record_id,mandate_id,confidence,extracted_by,created_at_ns)
         VALUES((SELECT record_id FROM memory_records WHERE content_sha256='sha_ok'),'M01',1.5,'regex',1);"
      expect_ok_sql "prompt_trace_links valid link" "$db" \
        "PRAGMA foreign_keys=ON;
         INSERT INTO prompt_trace_links(record_id,mandate_id,confidence,extracted_by,created_at_ns)
         VALUES((SELECT record_id FROM memory_records WHERE content_sha256='sha_ok'),'M01',0.5,'regex',1);"
      expect_ok_sql "memory_records ON DELETE CASCADE chain" "$db" \
        "PRAGMA foreign_keys=ON;
         DELETE FROM agent_sessions WHERE session_uid='seed:1';"
      check_eq "0" "$(sqlite3 "$db" "SELECT count(*) FROM memory_records WHERE session_uid='seed:1';")" \
        "agent_ingest cascade removed memory_records"
      check_eq "0" "$(sqlite3 "$db" "SELECT count(*) FROM prompt_trace_links;")" \
        "agent_ingest cascade removed prompt_trace_links"
      ;;
    verifier_calibration_v1.sql)
      expect_ok_sql "verifier valid calibration" "$db" \
        "INSERT INTO verifier_calibrations(cal_id,target_binary,oracle_cmd,clean_exit_code,p1_logic_inverted,p2_boundary_shifted,p3_return_corrupted,power_score,admissible,head_git_sha,created_at_ns)
         VALUES('cal_ok','bin','oracle',0,1,1,1,0.9,1,'sha',1);"
      expect_rejected "verifier p1_logic_inverted CHECK" "$db" \
        "INSERT INTO verifier_calibrations(cal_id,target_binary,oracle_cmd,clean_exit_code,p1_logic_inverted,p2_boundary_shifted,p3_return_corrupted,power_score,admissible,head_git_sha,created_at_ns)
         VALUES('cal_bad1','bin','oracle',0,2,1,1,0.9,1,'sha',1);"
      expect_rejected "verifier power_score CHECK" "$db" \
        "INSERT INTO verifier_calibrations(cal_id,target_binary,oracle_cmd,clean_exit_code,p1_logic_inverted,p2_boundary_shifted,p3_return_corrupted,power_score,admissible,head_git_sha,created_at_ns)
         VALUES('cal_bad2','bin','oracle',0,1,1,1,1.5,1,'sha',1);"
      expect_rejected "verifier admissible CHECK" "$db" \
        "INSERT INTO verifier_calibrations(cal_id,target_binary,oracle_cmd,clean_exit_code,p1_logic_inverted,p2_boundary_shifted,p3_return_corrupted,power_score,admissible,head_git_sha,created_at_ns)
         VALUES('cal_bad3','bin','oracle',0,1,1,1,0.9,3,'sha',1);"
      ;;
    architecture_ledger_v2.sql)
      expect_ok_sql "architecture valid proposal" "$db" \
        "INSERT INTO arch_proposals(proposal_id,origin_workflow,title,rationale_md,target_files_json,lifecycle_state,created_at_ns,updated_at_ns)
         VALUES('prop_ok','wf','title','why','[]','SEALED',1,1);"
      expect_rejected "architecture lifecycle_state CHECK" "$db" \
        "INSERT INTO arch_proposals(proposal_id,origin_workflow,title,rationale_md,target_files_json,lifecycle_state,created_at_ns,updated_at_ns)
         VALUES('prop_bad','wf','title','why','[]','GREEN',1,1);"
      ;;
    trajectory_distill_v1.sql)
      expect_ok_sql "trajectory valid sealed row" "$db" \
        "INSERT INTO sealed_trajectories(traj_id,receipt_id,teacher_provider,teacher_model,student_target,split,rights_class,prompt_tokens,completion_tokens,shard_path,shard_sha256,exported_at_ns)
         VALUES('traj_ok','receipt_ok','prov','teacher','student','HOLDOUT_DISJOINT','PERMISSIVE_OSS',1,1,'/tmp/opencode/s','sha',1);"
      expect_rejected "trajectory split CHECK" "$db" \
        "INSERT INTO sealed_trajectories(traj_id,receipt_id,teacher_provider,teacher_model,student_target,split,rights_class,prompt_tokens,completion_tokens,shard_path,shard_sha256,exported_at_ns)
         VALUES('traj_bad_split','receipt_x','prov','teacher','student','TEST','OPERATOR_OWNED',1,1,'/tmp/opencode/s','sha',1);"
      expect_rejected "trajectory rights_class CHECK" "$db" \
        "INSERT INTO sealed_trajectories(traj_id,receipt_id,teacher_provider,teacher_model,student_target,split,rights_class,prompt_tokens,completion_tokens,shard_path,shard_sha256,exported_at_ns)
         VALUES('traj_bad_rights','receipt_y','prov','teacher','student','TRAIN','QUARANTINE',1,1,'/tmp/opencode/s','sha',1);"
      expect_rejected "distill_eval_runs holdout_n CHECK" "$db" \
        "INSERT INTO distill_eval_runs(eval_id,student_model,holdout_n,baseline_pass_rate,student_pass_rate,tost_p_value,promoted,created_at_ns)
         VALUES('eval_bad_n','student',0,0.5,0.6,0.1,0,1);"
      expect_rejected "distill_eval_runs promoted CHECK" "$db" \
        "INSERT INTO distill_eval_runs(eval_id,student_model,holdout_n,baseline_pass_rate,student_pass_rate,tost_p_value,promoted,created_at_ns)
         VALUES('eval_bad_prom','student',10,0.5,0.6,0.1,2,1);"
      expect_ok_sql "distill_eval_runs valid row" "$db" \
        "INSERT INTO distill_eval_runs(eval_id,student_model,holdout_n,baseline_pass_rate,student_pass_rate,tost_p_value,promoted,created_at_ns)
         VALUES('eval_ok','student',10,0.5,0.6,0.1,1,1);"
      ;;
  esac
}

validate_one() { # migration_file version "tables" "indexes" "triggers"
  local name="$1" version="$2" tables="$3" indexes="$4" triggers="$5"
  local file="$MIG_DIR/$name"
  local db="$WORK/$name.db"
  local objs_first objs_second rc out

  echo "-- $name"
  if [ ! -f "$file" ]; then
    bad "$name: migration file missing at $file"
    return
  fi
  rm -f "$db" "$db-wal" "$db-shm"

  local pre
  pre="$(pre_seed_sql "$name")"
  if [ -n "$pre" ]; then
    if ! sqlite3 -bail "$db" "$pre"; then bad "$name: could not pre-seed v1 baseline"; fi
    check_eq "1" "$(uv "$db")" "$name pre-existing v1 user_version"
  fi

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
  if [ -n "$pre" ]; then
    check_eq "2" "$(sqlite3 "$db" "$(pre_seed_check "$name")")" "$name pre-existing v1 rows survive upgrade"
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
  for t in $triggers; do
    check_eq "$t" "$(sqlite3 "$db" "SELECT name FROM sqlite_master WHERE type='trigger' AND name='$t';")" \
      "$name trigger $t exists"
  done

  negative_controls "$name" "$db"

  # Fail-closed downgrade: pretend the DB is a newer schema, then retry the file.
  local objs_before objs_after newer
  newer=$((version + 1))
  objs_before="$(sqlite3 "$db" 'SELECT count(*) FROM sqlite_master;')"
  sqlite3 "$db" "PRAGMA user_version = $newer;"
  out="$(apply_migration "$db" "$file" "$version" 2>&1)"
  rc=$?
  if [ "$rc" -ne 0 ] && [[ "$out" == *"NODATA:schema-downgrade-refused"* ]]; then
    ok
  else
    bad "$name: downgrade was not refused (rc=$rc out=[$out])"
  fi
  check_eq "$newer" "$(uv "$db")" "$name downgrade leaves user_version untouched"
  objs_after="$(sqlite3 "$db" 'SELECT count(*) FROM sqlite_master;')"
  check_eq "$objs_before" "$objs_after" "$name downgrade drops no object"
}

validate_one control_v3.sql 3 \
  "schema_migrations mission_clauses control_commands receipts_v3 sabotage_blocks handoff_checkpoints" \
  "idx_receipts_v3_task idx_receipts_v3_verdict idx_receipts_v3_lamport" \
  "trg_sabotage_blocks_repeat_fp"

validate_one agent_ingest_v3.sql 3 \
  "ingest_watermarks agent_sessions memory_records records_fts prompt_trace_links" \
  "idx_agent_sessions_src_ts idx_agent_sessions_parent idx_memory_records_session idx_memory_records_human idx_prompt_trace_mandate" \
  "trg_memory_records_ai trg_memory_records_ad trg_memory_records_au"

validate_one verifier_calibration_v1.sql 1 \
  "verifier_calibrations" \
  "idx_vcal_target_sha" \
  ""

validate_one architecture_ledger_v2.sql 2 \
  "arch_proposals" \
  "idx_arch_prop_state" \
  ""

validate_one trajectory_distill_v1.sql 1 \
  "sealed_trajectories distill_eval_runs" \
  "" \
  ""

TOTAL=$((PASS + FAIL))
if [ "$FAIL" -eq 0 ]; then
  echo "RESULT: PASS ($PASS/$TOTAL checks) migrations=$MIG_DIR"
  exit 0
fi
echo "RESULT: FAIL ($FAIL failed, $PASS passed, $TOTAL checks) migrations=$MIG_DIR"
exit 1
