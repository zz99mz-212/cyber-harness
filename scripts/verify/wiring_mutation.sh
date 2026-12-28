#!/usr/bin/env bash
# scripts/verify/wiring_mutation.sh
#
# Plan 24 REQ-A24-07 / CW_A24_WIRING_MUTATION_SURVIVES:
# copy a small scratch source snapshot, verify the baseline registry oracle is
# OK, delete a known production call path/canary from the scratch tree, and
# require the oracle to turn RED (non-zero, typed reason). A surviving mutation
# is itself RED:CW_A24_WIRING_MUTATION_SURVIVES.
#
# The check is classic C++/shell verification glue, no Python/Node.
#
# Usage:
#   scripts/verify/wiring_mutation.sh [--test-bin PATH] [--root REPO]
#                                     [--scratch PARENT_DIR] [--keep] [--help]
# Env:
#   CYBER_WIRING_TEST_BIN  override the oracle test binary
#   TMPDIR                 scratch parent (default /tmp/opencode)
# Exit: 0 mutation caught, 1 mutation survived / RED writing, 2 NODATA/setup.

set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
TEST_BIN=${CYBER_WIRING_TEST_BIN:-}
SCRATCH_PARENT=${TMPDIR:-/tmp/opencode}
KEEP=0

usage() { sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --test-bin) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; TEST_BIN=$2; shift 2 ;;
        --root)     [[ $# -ge 2 ]] || { usage >&2; exit 2; }; ROOT=$(cd "$2" && pwd); shift 2 ;;
        --scratch)  [[ $# -ge 2 ]] || { usage >&2; exit 2; }; SCRATCH_PARENT=$2; shift 2 ;;
        --keep)     KEEP=1; shift ;;
        --help|-h)  usage; exit 0 ;;
        *) echo "NODATA:unknown-argument:$1" >&2; exit 2 ;;
    esac
done

if [[ -z "$TEST_BIN" ]]; then
    if [[ -x "$ROOT/build/test_wiring_conformance" ]]; then
        TEST_BIN="$ROOT/build/test_wiring_conformance"
    elif [[ -x "$ROOT/build/test_wiring_conformance.exe" ]]; then
        TEST_BIN="$ROOT/build/test_wiring_conformance.exe"
    fi
fi
if [[ -z "$TEST_BIN" || ! -x "$TEST_BIN" ]]; then
    echo "NODATA:test-binary-missing:test_wiring_conformance (pass --test-bin PATH)" >&2
    exit 2
fi
if [[ ! -f "$ROOT/src/core/capability.cpp" || ! -f "$ROOT/capabilities/registry.toml" ]]; then
    echo "NODATA:repository-incomplete:$ROOT" >&2
    exit 2
fi

mkdir -p "$SCRATCH_PARENT" || {
    echo "NODATA:scratch-parent-unwritable:$SCRATCH_PARENT" >&2
    exit 2
}
SCRATCH=$(mktemp -d "$SCRATCH_PARENT/wiring_mutation.XXXXXX") || {
    echo "NODATA:scratch-dir-failed:$SCRATCH_PARENT" >&2
    exit 2
}
cleanup() {
    if [[ "$KEEP" -eq 0 ]]; then rm -rf "$SCRATCH"; fi
}
trap cleanup EXIT

copy_file() {
    local rel=$1
    mkdir -p "$SCRATCH/$(dirname "$rel")" || return 1
    cp "$ROOT/$rel" "$SCRATCH/$rel" || return 1
}

for rel in \
    src/core/capability.cpp \
    src/core/hardware.cpp \
    src/core/resources.cpp \
    src/surfaces/cyber_cli.cpp \
    src/surfaces/cyberd.cpp \
    src/surfaces/cyber_mcp.cpp \
    src/storage/wal_engine.cpp \
    src/control/governor.cpp \
    src/control/autonomous_pipeline.cpp \
    src/metrology/tost_pmu.cpp \
    src/kg/rdf_projection.cpp \
    src/control/context_epoch.cpp \
    src/cognitive/hnsw.cpp \
    src/control/bottleneck.cpp \
    src/control/tournament.cpp \
    src/control/taste.cpp \
    src/control/patch_engine.cpp \
    src/adapter/agent_history.cpp \
    src/storage/pcsr_graph.cpp \
    src/control/cpn_fsm.cpp \
    src/control/leases_commit.cpp \
    include/cyber/statistics.hpp \
    src/control/conversation.cpp \
    src/control/self_model.cpp \
    src/sandbox/landlock_sandbox.cpp \
    src/fortress/fortress_engines.cpp \
    src/cognitive/gnn_avx2.cpp \
    src/adapter/workspace_index.cpp \
    capabilities/registry.toml; do
    if ! copy_file "$rel"; then
        echo "NODATA:scratch-copy-failed:$rel" >&2
        exit 2
    fi
done

BASE_OUT="$SCRATCH/baseline.json"
if command -v timeout >/dev/null 2>&1; then
    timeout 60 "$TEST_BIN" --repo-root "$SCRATCH" --json > "$BASE_OUT" 2>"$SCRATCH/baseline.err"
else
    "$TEST_BIN" --repo-root "$SCRATCH" --json > "$BASE_OUT" 2>"$SCRATCH/baseline.err"
fi
BASE_RC=$?
if [[ $BASE_RC -ne 0 ]]; then
    echo "NODATA:baseline-oracle-failed:rc=$BASE_RC:$(head -c 200 "$BASE_OUT" | tr '\n' ' ')" >&2
    exit 2
fi
if ! grep -q '"ok":true' "$BASE_OUT"; then
    echo "NODATA:baseline-not-ok:$(head -c 200 "$BASE_OUT" | tr '\n' ' ')" >&2
    exit 2
fi

# run_mutation FILE ANCHOR TAG: mutate one production anchor, require a typed
# RED/NODATA from the oracle, then restore the pristine file for the next case.
run_mutation() {
    local rel=$1 anchor=$2 tag=$3
    local target="$SCRATCH/$rel"
    local mut_out="$SCRATCH/mutated_$tag.json"

    cp "$ROOT/$rel" "$target" || {
        echo "NODATA:mutation-restore-failed:$rel" >&2
        exit 2
    }
    if ! grep -q "$anchor" "$target"; then
        echo "NODATA:mutation-anchor-missing:$rel:$anchor" >&2
        exit 2
    fi
    sed -i "s/${anchor}/${anchor}_removed/g" "$target"

    if command -v timeout >/dev/null 2>&1; then
        timeout 60 "$TEST_BIN" --repo-root "$SCRATCH" --json > "$mut_out" 2>"$SCRATCH/mutated_$tag.err"
    else
        "$TEST_BIN" --repo-root "$SCRATCH" --json > "$mut_out" 2>"$SCRATCH/mutated_$tag.err"
    fi
    local mut_rc=$?
    cp "$ROOT/$rel" "$target"
    if [[ $mut_rc -eq 0 ]]; then
        echo "RED:CW_A24_WIRING_MUTATION_SURVIVES:file=$rel:removed=$anchor:rc=0" >&2
        exit 1
    fi
    if ! grep -Eq '"(verdict|findings)":.*(RED:|NODATA:)' "$mut_out" && ! grep -Eq 'RED:|NODATA:' "$mut_out"; then
        echo "RED:untyped-mutation-result:rc=$mut_rc:$(head -c 200 "$mut_out" | tr '\n' ' ')" >&2
        exit 1
    fi
    local verdict
    verdict=$(grep -o '"verdict":"[^"]*"' "$mut_out" | tail -1 | sed 's/.*"verdict":"\([^"]*\)"/\1/')
    echo "PROVEN:wiring-mutation-caught:file=$rel:removed=$anchor:rc=$mut_rc:verdict=${verdict:-unknown}"
}

run_mutation "src/surfaces/cyberd.cpp" "record_pipeline_canary" "pipeline"
run_mutation "src/control/context_epoch.cpp" "ContextEpochStore" "context_epoch"
run_mutation "src/surfaces/cyber_cli.cpp" "run_frontier_canaries" "frontier_canary"
exit 0
