#!/bin/sh
# Cut-wire for Plan 19 rights/export/budget/dedupe/crash bars.
#
# Static half (always runs):
#   1. WorkspaceIndexer::decide_export in src/adapter/workspace_index.cpp must
#      compose export_rights::decide_export_rights after the use-policy check
#      and map a refused verdict to a typed denied: reason.
#   2. The indexer must persist a ChunkStore usage sample (record_usage) so the
#      bytes/day slope is measured rather than NODATA.
#   3. include/cyber/plan19_budget.hpp must expose account_bytes_per_day with
#      typed NODATA states for missing window/source baseline.
#   4. tests/test_export_rights_guard.cpp must assert the quarantine denial,
#      the 100-point kill campaign, and zero orphan chunks on dedupe/GC.
#   5. scripts/verify/run_plan19_mutation_kill_campaign.py must define exactly
#      100 source mutants (100-point rights/export/security campaign).
#
# Dynamic half (release + ASan binaries supplied to exercise the assertions):
#   CYBER_PLAN19_RELEASE_TEST=/path/test_export_rights_guard
#   CYBER_PLAN19_ASAN_TEST=/path/test_export_rights_guard_asan
# runs the fast cut-wire subset of tests/test_export_rights_guard.cpp under
# both builds (workspace strict export gate, budget accounting, dedupe/GC
# reclaim, payload-chunk SIGKILL+resume) and requires 4 passed / 0 failed.
#
# Exit: 0 PASS release+ASan, 1 RED, 2 NODATA (dynamic binaries not supplied).
set -u

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
cd "$root" || exit 2

fail=0
nodata=0
red() { printf 'RED:%s\n' "$1"; fail=1; }
pass() { printf 'PASS:%s\n' "$1"; }

# --- 1: workspace strict export gate wired after local-use policy ----------
decide_line=$(grep -n 'SecretExportDecision decide_export' src/adapter/workspace_index.cpp | head -1 | cut -d: -f1)
strict_line=$(grep -n 'export_rights::decide_export_rights' src/adapter/workspace_index.cpp | head -1 | cut -d: -f1)
if [ -z "$decide_line" ] || [ -z "$strict_line" ]; then
    red "workspace-decide-export-strict-gate-missing"
elif [ "$strict_line" -le "$decide_line" ]; then
    red "workspace-strict-gate-outside-decide-export"
elif ! grep -q 'out.reason = std::string("denied:") + verdict.state' src/adapter/workspace_index.cpp; then
    red "workspace-strict-gate-not-typed-denial"
else
    pass "workspace-strict-export-gate-wired"
fi

# --- 2: bytes/day production usage sample --------------------------------
if grep -q 'payload_store->record_usage' src/adapter/workspace_index.cpp; then
    pass "workspace-chunk-usage-sample-wired"
else
    red "workspace-chunk-usage-sample-absent"
fi

# --- 3: budget helper typed absence --------------------------------------
for marker in 'account_bytes_per_day' 'NODATA:window-missing' 'NODATA:source-bytes-missing'; do
    if grep -q "$marker" include/cyber/plan19_budget.hpp; then
        pass "budget-marker:$marker"
    else
        red "budget-marker-absent:$marker"
    fi
done

# --- 4: regression assertions present ------------------------------------
for marker in \
    'CHECK(!quarantine_decision.allowed' \
    'quarantine admitted for purpose' \
    'CYBER_PLAN19_KILL_POINTS' \
    'CHECK(orphan_chunks == 0' \
    'CHECK(dedup_hits > 0' \
    'account_bytes_per_day(in)'; do
    if grep -qF "$marker" tests/test_export_rights_guard.cpp; then
        pass "test-assertion:$marker"
    else
        red "test-assertion-absent:$marker"
    fi
done

# --- 5: 100 curated mutants present --------------------------------------
mut_counts=$(python3 -B - <<'PY'
import importlib.util
spec = importlib.util.spec_from_file_location(
    "plan19_mut", "scripts/verify/run_plan19_mutation_kill_campaign.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
print(len(mod.MUTANTS), len({m["id"] for m in mod.MUTANTS}))
PY
)
mut_count=${mut_counts%% *}
mut_unique=${mut_counts##* }
if [ "$mut_count" = "100" ] && [ "$mut_unique" = "100" ]; then
    pass "mutation-mutants=100 unique=100"
else
    red "mutation-mutants=$mut_count unique=$mut_unique (expected 100/100)"
fi

# --- dynamic half: release + ASan fast cut-wire subset -------------------
cutwire_only=${CYBER_PLAN19_CUTWIRE_ONLY:-workspace_export_gate_observed,bytes_per_day_accounting,dedupe_reclaim,kill_payload_chunks}
expected_checks=$(( $(printf '%s' "$cutwire_only" | tr ',' '\n' | grep -c .) ))

run_dynamic() {
    label=$1
    bin=$2
    is_asan=$3
    if [ -z "$bin" ]; then
        printf 'NODATA:dynamic-cutwire-%s-not-supplied\n' "$label"
        nodata=1
        return
    fi
    if [ ! -x "$bin" ]; then
        red "cutwire-$label-binary-not-executable:$bin"
        return
    fi
    out="${TMPDIR:-/tmp}/cw19_${label}.$$.log"
    if [ "$is_asan" = "1" ]; then
        ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 \
        UBSAN_OPTIONS=halt_on_error=1 \
        CYBER_PLAN19_ONLY="$cutwire_only" "$bin" >"$out" 2>&1
    else
        CYBER_PLAN19_ONLY="$cutwire_only" "$bin" >"$out" 2>&1
    fi
    rc=$?
    summary=$(grep '^SUMMARY ' "$out" | tail -1)
    if [ "$rc" -ne 0 ]; then
        red "cutwire-$label-failed-rc=$rc:$summary"
    elif ! grep -q "SUMMARY checks=$expected_checks failures=0" "$out"; then
        red "cutwire-$label-checks-mismatch:$summary"
    elif [ "$is_asan" = "1" ] && grep -qE 'AddressSanitizer|LeakSanitizer|runtime error:' "$out"; then
        red "cutwire-$label-sanitizer-report"
    else
        pass "cutwire-$label:$summary"
    fi
    if [ "$rc" -ne 0 ] || [ "$is_asan" = "1" ]; then
        grep -E '^(FAIL|MEASURED workspace_decide_export|MEASURED dedupe_reclaim|SUMMARY)' "$out" || true
    fi
    rm -f "$out"
}

run_dynamic release "${CYBER_PLAN19_RELEASE_TEST:-}" 0
run_dynamic asan "${CYBER_PLAN19_ASAN_TEST:-}" 1

if [ "$fail" -ne 0 ]; then
    exit 1
fi
if [ "$nodata" -ne 0 ]; then
    exit 2
fi
exit 0
