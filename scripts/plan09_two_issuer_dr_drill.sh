#!/usr/bin/env bash
# Plan 09 REQ-A09-02 / REQ-A09-07 live drill.
#
# Produces real CLI receipts for:
#   - a two-distinct-issuer lease at the current promotion epoch (accepted),
#   - same-issuer, missing-second-issuer, unsigned-approval and stale-epoch
#     refusals through the real `cyber upgrade stage` promotion gate,
#   - a bounded DR backup/restore drill with measured RPO/RTO over copies of a
#     live control ledger and chunk store,
#   - the CW_DR_RESTORE_FAIL cut-wire: a corrupted backup copy must be refused
#     with RED:CORRUPT_LEDGER by `cyber upgrade dr-restore`.
#
# Every input is copied under OUT; the source ledger, chunk store and repository
# are never mutated. The shared build/ is never written: the staged candidate is
# a copy of BUILD_DIR's own artifacts, so the atomic swap is a no-op.
#
# Usage: scripts/plan09_two_issuer_dr_drill.sh <build-dir> <out-dir>
#        [control-db] [chunk-store]
set -u

BUILD_DIR=${1:?usage: $0 <build-dir> <out-dir> [control-db] [chunk-store]}
OUT=${2:?usage: $0 <build-dir> <out-dir> [control-db] [chunk-store]}
REPO=$(cd "$(dirname "$0")/.." && pwd)
CONTROL_DB=${3:-$REPO/build/cyberd_control.db}
CHUNK_STORE=${4:-$REPO/build/test_artifacts/chunk_store}
CYBER=$BUILD_DIR/cyber

[ -x "$CYBER" ] || { echo "no cyber binary at $CYBER" >&2; exit 1; }
[ -f "$CONTROL_DB" ] || { echo "no control db at $CONTROL_DB" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/db" "$OUT/state" "$OUT/candidate"

# Copies only: the source ledger is read, never opened read-write.
cp -p "$CONTROL_DB" "$OUT/db/control.db"
[ -f "$CONTROL_DB-wal" ] && cp -p "$CONTROL_DB-wal" "$OUT/db/control.db-wal"
[ -f "$CONTROL_DB-shm" ] && cp -p "$CONTROL_DB-shm" "$OUT/db/control.db-shm"
if [ -d "$CHUNK_STORE" ]; then
    cp -a "$CHUNK_STORE" "$OUT/chunk_store"
    CHUNK_ARG=(--chunk-store "$OUT/chunk_store")
else
    CHUNK_ARG=()
fi
cp -p "$BUILD_DIR/cyberd" "$OUT/candidate/cyberd"
cp -p "$BUILD_DIR/libcyber_harness.so" "$OUT/candidate/libcyber_harness.so"

record() { printf '%s rc=%s\n' "$1" "$2" >>"$OUT/summary.txt"; }

# ---------------------------------------------------------------- DR drill ---
"$CYBER" upgrade dr-drill --db "$OUT/db/control.db" --backup-dir "$OUT/backup" \
    "${CHUNK_ARG[@]}" --restore-dir "$OUT/restore" --receipt "$OUT/dr-receipt.json" \
    --json >"$OUT/dr.json" 2>"$OUT/dr.err"
record dr_drill $?

"$CYBER" upgrade dr-restore --backup-dir "$OUT/backup" \
    --restore-dir "$OUT/restore-clean" --json >"$OUT/dr-restore.json" 2>&1
record dr_restore_clean $?

# CW_DR_RESTORE_FAIL: corrupt one byte of a backed-up page in a copy.
cp -a "$OUT/backup" "$OUT/backup-corrupt"
python3 - "$OUT/backup-corrupt/files/control.db" <<'PY'
import sys
p = sys.argv[1]
with open(p, "r+b") as f:
    f.seek(4096 + 64)
    b = f.read(1)
    f.seek(4096 + 64)
    f.write(bytes([b[0] ^ 0x5A]))
PY
"$CYBER" upgrade dr-restore --backup-dir "$OUT/backup-corrupt" \
    --restore-dir "$OUT/restore-corrupt" --json >"$OUT/dr-restore-corrupt.json" 2>&1
record dr_restore_corrupt $?

# ------------------------------------------------- dual-issuer promotion ---
# stage_at <state-name> <case-name> [gate flags...]
stage_at() {
    local state=$1 name=$2
    shift 2
    "$CYBER" upgrade stage --dir "$OUT/state/$state" --candidate-dir "$OUT/candidate" \
        --build-ok --abi-ok --honeypots 60 --honeypot-fp 0 --mutation-kill-rate 0.9 \
        --measure-reps 31 "$@" >"$OUT/$name.out" 2>"$OUT/$name.err"
    record "stage_$name" $?
    grep -h '^upgrade dual ' "$OUT/$name.out" >>"$OUT/summary.txt" || true
    printf 'receipt %s %s\n' "$name" \
        "$(ls -t "$OUT/state/$state/receipts"/stage-*.json 2>/dev/null | head -1)" \
        >>"$OUT/summary.txt"
}

stage_at accepted accepted --dual-issuer --issuer issuer-a:key-a:approval-a \
    --issuer issuer-b:key-b:approval-b
stage_at same_issuer same_issuer --dual-issuer --issuer issuer-a:key-a:approval-a \
    --issuer issuer-a:key-b:approval-b
stage_at missing_second missing_second --dual-issuer
stage_at unsigned_second unsigned_second --dual-issuer --issuer issuer-a:key-a:approval-a \
    --issuer issuer-b:key-b

# A different lease from the superseded generation is stale: the persisted
# epoch is already 2.
stage_at accepted stale_epoch --dual-issuer --promotion-epoch 1 \
    --issuer issuer-c:key-c:approval-c --issuer issuer-d:key-d:approval-d

# Rolled-back-epoch attack: force the persisted epoch counter back to 1 while
# the consumed lease key survives. The gate must refuse it as a replay, not
# accept it because the counter looks current.
sed -i 's/^promotion_epoch=.*/promotion_epoch=1/' "$OUT/state/accepted/upgrade-state.txt"
stage_at accepted replay_after_epoch_rollback --dual-issuer --promotion-epoch 1 \
    --issuer issuer-a:key-a:approval-a --issuer issuer-b:key-b:approval-b

printf 'receipt dr %s\n' "$OUT/dr-receipt.json" >>"$OUT/summary.txt"
cat "$OUT/summary.txt"
