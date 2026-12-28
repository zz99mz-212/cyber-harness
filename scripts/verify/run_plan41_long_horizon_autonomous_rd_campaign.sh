#!/usr/bin/env bash
# Reproducible Plan 41 long-horizon autonomous R&D campaign evidence runner.
#
# Runs four bounded campaigns on the owned repository corpus and verifies each
# with the independent Python verifier (scripts/verify/verify_plan41_autonomous_rd_campaign.py):
#   main_full    : fresh 4-cycle campaign -> PROMOTE/ADOPT
#   main_resume  : process A pauses after 2 cycles; process B resumes from the
#                  persisted state/ledger/trials -> identical artifacts and tip
#   null_control : on/off arms identical (H0) -> KILL_AND_RETIRE, branch pruned
#   budget_stop  : token budget fits one cycle -> budget-exhausted, no promote
#
# Usage: run_plan41_long_horizon_autonomous_rd_campaign.sh <repo_root> <evidence_dir> <driver_bin>
set -euo pipefail

ROOT="${1:?repo root required}"
EVIDENCE="${2:?evidence dir required}"
DRIVER="${3:?driver binary required}"
PY="${PYTHON:-python3}"
VERIFY="$ROOT/scripts/verify/verify_plan41_autonomous_rd_campaign.py"

mkdir -p "$EVIDENCE/logs"

run_verifier() {
    local name="$1"; shift
    local log="$EVIDENCE/logs/verify_${name}.log"
    "$PY" "$VERIFY" --repo-root "$ROOT" --json "$@" > "$log" 2>&1
    echo "verified $name: $(cat "$log")"
}

# 1. Fresh full campaign.
"$DRIVER" --repo "$ROOT" --dir "$EVIDENCE/main_full" \
    --campaign-id plan41-lh-rd-main --fresh \
    --max-cycles 4 --trials-per-cycle 16 --min-trials 60 --budget 50000 \
    > "$EVIDENCE/logs/main_full.log" 2>&1
run_verifier main_full --campaign-dir "$EVIDENCE/main_full" --expect-status promoted

# 2. Restart/resume in two separate processes.
"$DRIVER" --repo "$ROOT" --dir "$EVIDENCE/main_resume" \
    --campaign-id plan41-lh-rd-main --fresh \
    --max-cycles 4 --trials-per-cycle 16 --min-trials 60 --budget 50000 \
    --cycles-this-run 2 > "$EVIDENCE/logs/main_resume_A.log" 2>&1
"$DRIVER" --repo "$ROOT" --dir "$EVIDENCE/main_resume" \
    --campaign-id plan41-lh-rd-main --resume \
    --max-cycles 4 --trials-per-cycle 16 --min-trials 60 --budget 50000 \
    > "$EVIDENCE/logs/main_resume_B.log" 2>&1
run_verifier main_resume --campaign-dir "$EVIDENCE/main_resume" \
    --expect-status promoted --compare-dir "$EVIDENCE/main_full"

# 3. H0 null control (same ledger both arms) -> retire and prune.
"$DRIVER" --repo "$ROOT" --dir "$EVIDENCE/null_control" \
    --campaign-id plan41-lh-rd-null --fresh --null-control \
    --max-cycles 4 --trials-per-cycle 16 --min-trials 60 --budget 50000 \
    > "$EVIDENCE/logs/null_control.log" 2>&1
run_verifier null_control --campaign-dir "$EVIDENCE/null_control" \
    --expect-status retired --expect-null-control

# 4. Budget stop control (one cycle fits, second does not).
"$DRIVER" --repo "$ROOT" --dir "$EVIDENCE/budget_stop" \
    --campaign-id plan41-lh-rd-budget --fresh \
    --max-cycles 4 --trials-per-cycle 16 --min-trials 60 --budget 2000 \
    > "$EVIDENCE/logs/budget_stop.log" 2>&1
run_verifier budget_stop --campaign-dir "$EVIDENCE/budget_stop" \
    --expect-status budget-exhausted

echo "SCRATCH_ROOT=$EVIDENCE"
