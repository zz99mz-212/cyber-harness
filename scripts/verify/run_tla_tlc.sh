#!/usr/bin/env bash
# run_tla_tlc.sh - CW_31_47 / Plan 31 Appendix F.1 (Lane P31-TLATLC).
#
# Locate a TLA+ TLC distribution (tla2tools.jar) and model-check the three
# executable concurrency specs in verification/tla/ with small CONSTANTS so the
# state space is exhaustible:
#
#   CyberdWalAndRing.tla    single-WAL authority + SPMC ring
#   WorktreeAstCrdt.tla     AST-patch CRDT merge determinism
#   ShadowCanaryHandoff.tla dual-daemon shadow canary / rc=42 handoff
#
# A scratch spec with a deliberately false invariant is also checked as a
# non-vacuity control: if TLC cannot refute `FALSE`, the TLC run proves nothing
# and this runner fails.  Absence of TLC (or java) is NODATA, never a pass.
#
# TLC is a heavy JVM process, so it always runs through
# scripts/verify/mem_capped.sh (8 GiB cgroup cap) with a JVM heap cap and a
# bounded wall-clock timeout.
#
# ShadowCanaryHandoff.tla can reach SWAPPED_RC42 and only then set immuneFrozen
# (TriggerImmuneFreeze is not guarded by prodState), so NeverSwapWhenFrozen is
# an *observed* violation of the shipped model.  It is reported with its trace
# (exit 3), not treated as a crash and not silently dropped.
#
# Discovery order for tla2tools.jar:
#   $TLA2TOOLS_JAR, verification/tla/vendor/tla2tools.jar (pinned, MIT,
#   SHA-256 recorded in verification/tla/vendor/SHA256SUMS), the usual system
#   java locations, ~/.cache/tla2tools/, then a bounded find under the repo and
#   $HOME.  When none is found the runner prints the exact paths it searched
#   and the one-line install instruction - it never reports a pass.
#
# Environment:
#   TLA2TOOLS_JAR  path to tla2tools.jar (wins over discovery)
#   JAVA           java binary (default: java)
#   TLC_TIMEOUT    per-run wall clock seconds (default: 120)
#   TLC_WORKERS    TLC workers (default: 1, deterministic traces)
#   TLC_MEM_MB     JVM heap cap in MiB (default: 1500)
#   TLC_JVM_OPTS   override the JVM memory options
#   TLC_KEEP=1     keep the scratch directory for inspection
#
# Exit codes:
#   0  all specs clean and the non-vacuity control was refuted
#   1  TLC error/timeout, unexpected violation, missing spec, vacuous control
#   2  NODATA:tlc-unavailable (no tla2tools.jar and/or no java) - never a pass
#   3  all specs ran, a known-expected violation was observed (see above)
set -uo pipefail

REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
SPEC_DIR="$REPO_ROOT/verification/tla"
MEM_CAPPED="$REPO_ROOT/scripts/verify/mem_capped.sh"
JAVA_BIN=${JAVA:-java}
TLC_TIMEOUT=${TLC_TIMEOUT:-120}
TLC_WORKERS=${TLC_WORKERS:-1}
TLC_MEM_MB=${TLC_MEM_MB:-1500}
TLC_JVM_OPTS=${TLC_JVM_OPTS:--XX:MaxRAM=${TLC_MEM_MB}m -Xmx${TLC_MEM_MB}m}
SCRATCH_ROOT=${SCRATCH_ROOT:-/tmp/opencode}

# Filled by find_tla2tools (globals, not stdout: command substitution would run
# the function in a subshell and lose the search list for the NODATA report).
SEARCHED=()
FOUND_JAR=""
find_tla2tools() {
    local candidate
    SEARCHED=()
    FOUND_JAR=""
    if [ -n "${TLA2TOOLS_JAR:-}" ]; then
        SEARCHED+=("\$TLA2TOOLS_JAR=$TLA2TOOLS_JAR")
        if [ -f "$TLA2TOOLS_JAR" ]; then
            FOUND_JAR=$TLA2TOOLS_JAR
            return 0
        fi
    fi
    for candidate in \
        "$REPO_ROOT/verification/tla/vendor/tla2tools.jar" \
        /usr/share/java/tla2tools.jar \
        "${HOME:-/nonexistent}/.cache/tla2tools/tla2tools.jar" \
        "${HOME:-/nonexistent}/tla2tools.jar" \
        /usr/local/share/java/tla2tools.jar \
        /opt/tla2tools.jar \
        /home/linuxbrew/.linuxbrew/share/java/tla2tools.jar; do
        SEARCHED+=("$candidate")
        if [ -f "$candidate" ]; then
            FOUND_JAR=$candidate
            return 0
        fi
    done
    local roots=("$REPO_ROOT")
    [ -n "${HOME:-}" ] && roots+=("$HOME")
    SEARCHED+=("find ${roots[*]} -type f -name 'tla2tools*.jar' (excluding .git)")
    candidate=$(timeout 60 find "${roots[@]}" -type f -name 'tla2tools*.jar' \
                    -not -path '*/.git/*' 2>/dev/null | head -n 1)
    if [ -n "$candidate" ]; then
        FOUND_JAR=$candidate
        return 0
    fi
    return 1
}

show_problem() {
    local log=$1
    if grep -q '^Error:' "$log"; then
        sed -n '/^Error:/,$p' "$log" | head -n 150
    else
        tail -n 100 "$log"
    fi
}

# Classify one TLC run from its output, not just its exit status.
classify() {
    local label=$1 rc=$2 log=$3 inv
    if grep -qF 'Model checking completed. No error has been found.' "$log"; then
        printf 'PASS\n'
        return 0
    fi
    inv=$(grep -oE 'Invariant [A-Za-z0-9_]+ is violated' "$log" | head -n 1 | awk '{print $2}')
    if [ -n "$inv" ]; then
        if [ "$label" = ShadowCanaryHandoff ] && [ "$inv" = NeverSwapWhenFrozen ]; then
            printf 'OBSERVED-VIOLATION\n'
        else
            printf 'FAIL:invariant:%s\n' "$inv"
        fi
        return 0
    fi
    if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ] || [ "$rc" -eq 143 ]; then
        printf 'TIMEOUT\n'
        return 0
    fi
    if grep -qF 'Parsing or semantic analysis failed.' "$log"; then
        printf 'SPEC-ERROR\n'
        return 0
    fi
    if grep -qE 'Deadlock reached|Exception|Error:|Cannot find|Parsing|Unknown' "$log"; then
        printf 'ERROR\n'
        return 0
    fi
    printf 'ERROR:rc=%s\n' "$rc"
}

find_tla2tools || true
JAR=$FOUND_JAR
if [ -z "$JAR" ] || ! command -v "$JAVA_BIN" >/dev/null 2>&1; then
    if command -v "$JAVA_BIN" >/dev/null 2>&1; then java_state=present; else java_state=absent; fi
    if [ -n "$JAR" ]; then jar_state=present; else jar_state=absent; fi
    printf 'NODATA:tlc-unavailable (java=%s, tla2tools=%s)\n' "$java_state" "$jar_state"
    printf 'searched for tla2tools.jar:\n'
    for candidate in "${SEARCHED[@]}"; do
        printf '  %s\n' "$candidate"
    done
    printf 'install (pinned, MIT): curl -fL -o %s %s\n' \
        "$REPO_ROOT/verification/tla/vendor/tla2tools.jar" \
        'https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar'
    printf 'or point TLA2TOOLS_JAR at an existing tla2tools.jar\n'
    exit 2
fi

mkdir -p -- "$SCRATCH_ROOT"
SCRATCH=$(mktemp -d "$SCRATCH_ROOT/p31tlatlc_XXXXXX") || {
    echo "cannot create scratch directory under $SCRATCH_ROOT" >&2
    exit 1
}
cleanup() {
    if [ "${TLC_KEEP:-0}" = "1" ]; then
        echo "scratch kept: $SCRATCH" >&2
    else
        rm -rf -- "$SCRATCH"
    fi
}
trap cleanup EXIT

for spec in CyberdWalAndRing WorktreeAstCrdt ShadowCanaryHandoff; do
    if [ ! -f "$SPEC_DIR/$spec.tla" ]; then
        echo "MISSING-SPEC: $SPEC_DIR/$spec.tla" >&2
        exit 1
    fi
    cp -- "$SPEC_DIR/$spec.tla" "$SCRATCH/$spec.tla"
done

# Small, finite CONSTANTS; CHECK_DEADLOCK FALSE because terminal states are
# expected once the bounded model is exhausted.  The invariants are the target.
# Configs are named <Module>.cfg: TLC silently ignores a config path that does
# not match that shape (for example <Module>.tla.cfg), falling back to defaults.
cat > "$SCRATCH/CyberdWalAndRing.cfg" <<'CFG'
CONSTANTS
    Consumers = {c1, c2}
    Capacity = 2
    MaxSeq = 4
INIT Init
NEXT Next
INVARIANTS TypeOK Law7SingleWalAuthority MonotonicConsumers NoProducerStall
CHECK_DEADLOCK FALSE
CFG

cat > "$SCRATCH/WorktreeAstCrdt.cfg" <<'CFG'
INIT Init
NEXT Next
INVARIANTS TypeOK PairwiseCommuteA PairwiseCommuteB NoSigWriteReadA RenameExclusiveA CanonicalA CanonicalB ContentIsFoldA ContentIsFoldB ContentDeterministic
CHECK_DEADLOCK FALSE
CFG

cat > "$SCRATCH/ShadowCanaryHandoff.cfg" <<'CFG'
CONSTANTS
    MinMirroredTicks = 2
INIT Init
NEXT Next
INVARIANTS NeverSwapWithDivergence NeverSwapWhenFrozen ShadowNeverMutatesProd
CHECK_DEADLOCK FALSE
CFG

# Non-vacuity control: a one-state spec with an invariant that is false in the
# initial state but not syntactically FALSE (TLC rejects a literal FALSE
# invariant as a config error instead of checking it).  TLC must report it
# violated; otherwise the checker accepts everything and proves nothing.
cat > "$SCRATCH/NonVacuity.tla" <<'TLA'
---- MODULE NonVacuity ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == UNCHANGED x
Inv == x = 1
====
TLA
cat > "$SCRATCH/NonVacuity.cfg" <<'CFG'
INIT Init
NEXT Next
INVARIANT Inv
CHECK_DEADLOCK FALSE
CFG

run_tlc() { # label spec cfg
    local label=$1 spec=$2 cfg=$3 log="$SCRATCH/$1.log"
    (
        cd -- "$SCRATCH" || exit 1
        # shellcheck disable=SC2086 # TLC_JVM_OPTS is intentionally word-split.
        CYBER_MEM_CAP_MIB=8192 "$MEM_CAPPED" \
            timeout -k 5 "$TLC_TIMEOUT" \
            "$JAVA_BIN" $TLC_JVM_OPTS -cp "$JAR" \
            tlc2.TLC -workers "$TLC_WORKERS" -config "$cfg" "$spec"
    ) >"$log" 2>&1
}

echo "tla2tools: $JAR"
if command -v sha256sum >/dev/null 2>&1; then
    echo "tla2tools sha256: $(sha256sum -- "$JAR" | awk '{print $1}')"
fi
echo "java: $("$JAVA_BIN" -version 2>&1 | head -n 1)"
echo

pass=0
observed=0
failed=0

for entry in CyberdWalAndRing.tla WorktreeAstCrdt.tla ShadowCanaryHandoff.tla; do
    label=${entry%.tla}
    run_tlc "$label" "$entry" "$label.cfg"
    rc=$?
    verdict=$(classify "$label" "$rc" "$SCRATCH/$label.log")
    echo "== $label: TLC rc=$rc verdict=$verdict =="
    case $verdict in
        PASS)
            pass=$((pass + 1))
            grep -E 'Model checking completed|^[0-9]+ states generated|^The depth' \
                "$SCRATCH/$label.log" | tail -n 3
            ;;
        OBSERVED-VIOLATION)
            observed=$((observed + 1))
            if grep -q 'behavior up to this point' "$SCRATCH/$label.log"; then
                echo "trace: present"
            else
                echo "trace: absent"
            fi
            show_problem "$SCRATCH/$label.log"
            ;;
        SPEC-ERROR)
            failed=$((failed + 1))
            head -n 200 "$SCRATCH/$label.log"
            ;;
        *)
            failed=$((failed + 1))
            show_problem "$SCRATCH/$label.log"
            ;;
    esac
    echo
done

run_tlc NONVACUITY NonVacuity.tla NonVacuity.cfg
nv_rc=$?
if grep -qE 'Invariant Inv is violated' "$SCRATCH/NONVACUITY.log"; then
    nonvacuity=REFUTED
    echo "== NONVACUITY: TLC rc=$nv_rc verdict=REFUTED (deliberately false invariant reported violated) =="
else
    nonvacuity=FAIL
    failed=$((failed + 1))
    echo "== NONVACUITY: TLC rc=$nv_rc verdict=FAIL (TLC did not refute the false invariant; run is vacuous) =="
    show_problem "$SCRATCH/NONVACUITY.log"
fi
echo

echo "SUMMARY: clean=$pass observed-violation=$observed failed=$failed nonvacuity=$nonvacuity"
if [ "$failed" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
if [ "$observed" -ne 0 ]; then
    echo "RESULT: CHECKED-WITH-OBSERVED-VIOLATION"
    exit 3
fi
echo "RESULT: PASS"
exit 0
