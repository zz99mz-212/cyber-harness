#!/bin/sh
# Cut-wire for Plan 12 CP1/CP8/CP11/CP12 control primitives.
#
# Static half (always runs):
#   1. The primitive module keeps every typed NODATA / SMITH_OVERRUN path.
#   2. The SOC statistic can never gate a band (no soc_gate_used = true).
#   3. The governor production hook feeds the bus with the caller's
#      queueing.measured flag, never a hard-coded true measurement, and calls
#      the align/observe hooks.
#   4. The test source retains the negative/tamper controls.
#
# Dynamic half (when CYBER_PLAN12_PRIMITIVES_TEST is set to the built binary):
#   5. Runs tests/test_plan12_control_primitives and requires 8 passed / 0
#      failed with no [FAIL] line.
#
# Exit: 0 PASS, 1 RED, 2 NODATA (missing test binary env is non-fatal).
set -u

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
cd "$root" || exit 2

fail=0
red() { printf 'RED:%s\n' "$1"; fail=1; }
pass() { printf 'PASS:%s\n' "$1"; }

require_grep() {
    pattern=$1
    file=$2
    label=$3
    if [ ! -f "$file" ]; then
        red "$label:file-absent"
    elif grep -Eq -- "$pattern" "$file"; then
        pass "$label"
    else
        red "$label:absent"
    fi
}

mod=src/control/plan12_control_primitives.cpp
require_grep 'NODATA:state-observation-absent' "$mod" cp1-missing-observation-nodata
require_grep 'NODATA:state-observation-time-regression' "$mod" cp1-time-regression-nodata
require_grep 'NODATA:state-nonfinite' "$mod" cp1-nonfinite-belief-nodata
require_grep 'NODATA:belief-invalid' "$mod" cp8-invalid-belief-nodata
require_grep 'SMITH_OVERRUN:predictor-disabled:gain-reduced' "$mod" cp8-overrun-cutwire
require_grep 'SMITH_STALE:predictor-disabled:gain-reduced' "$mod" cp8-stale-cutwire
require_grep 'NODATA:low-overlap' "$mod" cp11-low-ess-nodata
require_grep 'NODATA:support-violation' "$mod" cp11-support-violation-nodata
require_grep 'NODATA:direct-method-absent' "$mod" cp11-direct-method-nodata
require_grep 'NODATA:probability-invalid' "$mod" cp11-probability-invalid-nodata
require_grep 'NODATA:nonfinite-value' "$mod" cp12-nonfinite-input-nodata
require_grep 'soc_gate_used = false' "$mod" cp12-soc-never-gates

if grep -q 'soc_gate_used = true' "$mod"; then
    red "cp12-soc-gate-enabled"
else
    pass "cp12-no-soc-gate-true"
fi

gov=src/control/governor.cpp
require_grep 'plan12_production_bus\(\)' "$gov" governor-plan12-bus-call
require_grep 'observe_queueing\(queueing\.measured' "$gov" governor-measured-flag-passed
require_grep 'observe_control_signal\(' "$gov" governor-cp12-observation-hook
require_grep 'align_belief\(' "$gov" governor-cp8-align-hook

if grep -q 'observe_queueing(true' "$gov"; then
    red "governor-fabricated-measured-flag"
else
    pass "governor-no-fabricated-measured-flag"
fi

tests=tests/test_plan12_control_primitives.cpp
require_grep 'CW_A12_SMITH_OVERRUN' "$tests" test-cp8-overrun-control
require_grep 'NODATA:delay-timestamp-inversion' "$tests" test-cp8-inversion-control
require_grep 'NODATA:low-overlap' "$tests" test-cp11-low-ess-control
require_grep 'NODATA:direct-method-absent' "$tests" test-cp11-missing-qhat-control
require_grep 'NODATA:state-observation-invalid' "$tests" test-cp1-invalid-control
require_grep 'NODATA:nonfinite-value' "$tests" test-cp12-nonfinite-control
require_grep 'NODATA:belief-invalid' "$tests" test-cp8-invalid-belief-control

if [ -n "${CYBER_PLAN12_PRIMITIVES_TEST:-}" ]; then
    if [ ! -x "$CYBER_PLAN12_PRIMITIVES_TEST" ]; then
        red "plan12-test-binary-not-executable"
    else
        out=$(TMPDIR="${TMPDIR:-/tmp}" "$CYBER_PLAN12_PRIMITIVES_TEST" 2>&1)
        rc=$?
        printf '%s\n' "$out"
        if [ "$rc" -ne 0 ]; then
            red "plan12-test-binary-rc-$rc"
        elif printf '%s\n' "$out" | grep -q '^\[FAIL\]'; then
            red "plan12-test-fail-line"
        elif printf '%s\n' "$out" | grep -q 'tests_passed=8 tests_failed=0'; then
            pass "plan12-dynamic-tests-8-of-8"
        else
            red "plan12-dynamic-tests-missing-8-passed"
        fi
    fi
else
    printf 'NODATA:dynamic-cutwire-binary-not-provided (set CYBER_PLAN12_PRIMITIVES_TEST)\n'
fi

exit "$fail"
