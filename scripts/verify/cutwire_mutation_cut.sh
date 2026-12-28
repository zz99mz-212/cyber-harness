#!/usr/bin/env bash
# =============================================================================
# cutwire_mutation_cut.sh - real two-sided cut for a Plan 15 canonical wire.
#
# For one canonical cut-wire id this script:
#   1. builds an INTACT private binary from the current test source and runs it
#      in keyed mode (CYBER_CUTWIRE_CUT=<id>); it must exit 0.  This is the
#      positive control: the keyed check passes on the real mechanism.
#   2. copies the production source to a scratch tree, applies ONE targeted
#      mutation that disables the guard the wire protects, builds a MUTANT
#      binary (mutant object + the same test source, linked against the
#      read-only shared library), and runs the same keyed check.
#   3. the mutation is BITTEN only when the mutant exits non-zero AND prints
#      the canonical RED:<id> token.  Then this script exits 1 (the cut leg
#      of the two-sided proof fails, as a cut must).
#      - intact leg fails            -> NODATA:<id>:intact-check-failed, exit 0
#      - mutant survives             -> NODATA:<id>:mutation-survived, exit 0
#      - mutant fails without token  -> NODATA:<id>:mutant-failed-unkeyed, exit 0
#
# The shared build/ is only read (library + rpath); every object and binary is
# written under the scratch directory (default /tmp/opencode,
# CYBER_CUTWIRE_SCRATCH overrides).  No file in the repository is modified.
#
# Usage: cutwire_mutation_cut.sh <CW_ID> [--rebuild]
# Exit: 1 mutation bitten (the cut), 0 no cut (typed NODATA printed),
#       2 usage/setup error.
# =============================================================================
set -u -o pipefail
export LC_ALL=C

ID=""
REBUILD=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --rebuild) REBUILD=1 ;;
    -h|--help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    CW_*) [ -z "$ID" ] || { echo "cutwire_mutation_cut: one id at a time" >&2; exit 2; }; ID=$1 ;;
    *) echo "cutwire_mutation_cut: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$ID" ] || { echo "cutwire_mutation_cut: missing CW_ID" >&2; exit 2; }

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
[ -d "$ROOT/include" ] && [ -d "$ROOT/build" ] || {
  echo "cutwire_mutation_cut: repository root or shared build missing: $ROOT" >&2; exit 2; }

SCRATCH=${CYBER_CUTWIRE_SCRATCH:-/tmp/opencode/w13_plan15_complete/mut}
mkdir -p "$SCRATCH" || exit 2
WORK="$SCRATCH/$ID"
mkdir -p "$WORK" || exit 2

# ------------------------------------------------------------------ spec table
# ONE row per canonical wire: id | production source | test source | mutation
# The mutation is a perl substitution that disables exactly the guard the wire
# protects.  Keep it minimal and reviewable; never delete unrelated code.
SPEC_SRC=""
SPEC_TEST=""
SPEC_MUT=""
case "$ID" in
  CW_M_UNPOWERED_BAR)
    SPEC_SRC="src/control/tournament.cpp"
    SPEC_TEST="tests/test_tournament.cpp"
    SPEC_MUT='s/if \(!r\.powered\) \{/if (false \&\& !r.powered) {/'
    ;;
  CW_D25_FINITE_DATA_THEOREM)
    SPEC_SRC="src/cognitive/discovery.cpp"
    SPEC_TEST="tests/test_discovery.cpp"
    SPEC_MUT='s/(if \(held_out\.empty\(\)\) \{\n        r\.verdict = Verdict::)NoData/${1}Proven/'
    ;;
  CW_D25_WITNESSLESS_REFUTATION)
    SPEC_SRC="src/cognitive/discovery.cpp"
    SPEC_TEST="tests/test_discovery.cpp"
    SPEC_MUT='s/r\.witness = "n="/r.witness.clear(); if (false) r.witness = "n="/g'
    ;;
  CW_D25_ARCHIVE_DOWNGRADE)
    SPEC_SRC="src/cognitive/discovery.cpp"
    SPEC_TEST="tests/test_discovery.cpp"
    SPEC_MUT='s/case Verdict::NoData: return EvidenceRank::NoData;/case Verdict::NoData: return EvidenceRank::Proven;/'
    ;;
  CW_A12_VIABILITY_BYPASS)
    SPEC_SRC="src/control/governor.cpp"
    SPEC_TEST="tests/test_control_sandbox.cpp"
    SPEC_MUT='s/if \(exceeds\("rss_mib", s\.rss_mib\)\)/if (false \&\& exceeds("rss_mib", s.rss_mib))/'
    ;;
  CW_A12_LYAPUNOV_INCREASE)
    SPEC_SRC="src/control/governor.cpp"
    SPEC_TEST="tests/test_lyapunov_eprocess.cpp"
    SPEC_MUT='s/if \(kp <= kc - epsilon_\)/if (true)/'
    ;;
  CW_M_SEMANTIC_EDGE_UNEVIDENCED)
    SPEC_SRC="src/kg/semantic_edge_eval.cpp"
    SPEC_TEST="tests/test_semantic_edge_eval.cpp"
    SPEC_MUT='s/if \(weak_evidence\(c\.evidence\)\)/if (false \&\& weak_evidence(c.evidence))/'
    ;;
  *)
    echo "NODATA:$ID:no-registered-cut"
    exit 0
    ;;
esac

[ -f "$ROOT/$SPEC_SRC" ] || { echo "cutwire_mutation_cut: source missing: $SPEC_SRC" >&2; exit 2; }
[ -f "$ROOT/$SPEC_TEST" ] || { echo "cutwire_mutation_cut: test missing: $SPEC_TEST" >&2; exit 2; }

CXX=${CXX:-g++}
CXXFLAGS=(-std=c++23 -O1 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror
          -fPIC -I"$ROOT/include" -ffile-prefix-map="$ROOT"=.
          -frandom-seed=cyber-harness -Werror=date-time)
LDFLAGS=(-L"$ROOT/build" -lcyber_harness -Wl,-rpath,"$ROOT/build" -ldl -lpthread
         -lssl -lcrypto -lsqlite3 -lz3 -lz -Wl,--build-id=none)

run_keyed() { # binary logfile
  CYBER_CUTWIRE_CUT="$ID" "$1" > "$2" 2>&1
  return $?
}

# ------------------------------------------------------------------ intact leg
INTACT_BIN="$WORK/intact"
INTACT_SHA_FILE="$WORK/intact.test.sha"
TEST_SHA=$(sha256sum "$ROOT/$SPEC_TEST" | cut -d' ' -f1)
if [ "$REBUILD" = 1 ] || [ ! -x "$INTACT_BIN" ] ||
   [ ! -f "$INTACT_SHA_FILE" ] || [ "$(cat "$INTACT_SHA_FILE")" != "$TEST_SHA" ]; then
  echo "cutwire_mutation_cut: building intact $ID ($SPEC_TEST)"
  "$CXX" "${CXXFLAGS[@]}" "$ROOT/$SPEC_TEST" "${LDFLAGS[@]}" -o "$INTACT_BIN" ||
    { echo "NODATA:$ID:intact-build-failed"; exit 0; }
  printf '%s\n' "$TEST_SHA" > "$INTACT_SHA_FILE"
fi

run_keyed "$INTACT_BIN" "$WORK/intact.log"
INTACT_RC=$?
if [ "$INTACT_RC" -ne 0 ]; then
  echo "NODATA:$ID:intact-check-failed"
  sed 's/^/  /' "$WORK/intact.log" | tail -5
  exit 0
fi
echo "INTACT $ID: $(tail -1 "$WORK/intact.log")"

# ------------------------------------------------------------------ mutant leg
MUT_SRC="$WORK/mutant_source.cpp"
cp "$ROOT/$SPEC_SRC" "$MUT_SRC"
perl -0pi -e "$SPEC_MUT" "$MUT_SRC" || {
  echo "NODATA:$ID:mutation-tool-failed"; exit 0; }
if cmp -s "$ROOT/$SPEC_SRC" "$MUT_SRC"; then
  echo "NODATA:$ID:mutation-did-not-apply"
  exit 0
fi

MUT_OBJ="$WORK/mutant.o"
MUT_BIN="$WORK/mutant"
MUT_KEY="$WORK/mutant.key"
KEY=$( { sha256sum "$MUT_SRC"; sha256sum "$ROOT/$SPEC_TEST"; } | sha256sum | cut -d' ' -f1)
if [ "$REBUILD" = 1 ] || [ ! -x "$MUT_BIN" ] || [ ! -f "$MUT_KEY" ] ||
   [ "$(cat "$MUT_KEY")" != "$KEY" ]; then
  echo "cutwire_mutation_cut: building mutant $ID ($SPEC_SRC)"
  "$CXX" "${CXXFLAGS[@]}" -c "$MUT_SRC" -o "$MUT_OBJ" ||
    { echo "NODATA:$ID:mutant-object-build-failed"; exit 0; }
  "$CXX" "${CXXFLAGS[@]}" "$ROOT/$SPEC_TEST" "$MUT_OBJ" "${LDFLAGS[@]}" -o "$MUT_BIN" ||
    { echo "NODATA:$ID:mutant-link-failed"; exit 0; }
  printf '%s\n' "$KEY" > "$MUT_KEY"
fi

run_keyed "$MUT_BIN" "$WORK/mutant.log"
MUT_RC=$?
if [ "$MUT_RC" -eq 0 ]; then
  echo "NODATA:$ID:mutation-survived"
  tail -1 "$WORK/mutant.log" | sed 's/^/  /'
  exit 0
fi
if ! grep -q "^RED:$ID" "$WORK/mutant.log"; then
  echo "NODATA:$ID:mutant-failed-unkeyed"
  tail -3 "$WORK/mutant.log" | sed 's/^/  /'
  exit 0
fi
LINE=$(grep -m1 "^RED:$ID" "$WORK/mutant.log")
echo "RED:$ID:${LINE#RED:$ID:}"
exit 1
