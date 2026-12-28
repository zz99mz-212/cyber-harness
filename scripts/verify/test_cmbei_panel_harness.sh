#!/usr/bin/env bash
# scripts/verify/test_cmbei_panel_harness.sh
#
# Offline proof that the G17 receipt path is honest, using the REAL shipped
# `cyber certify-v2` binary and the REAL gate table - only the gate commands
# are stubs (the same stub-tree technique tests/test_certify_v2_runner.cpp
# uses).  Every variant below is dropped at <root>/.cyber/certify-v2/G17.json
# and the gate's own [G17] line is quoted.
#
#   1. no receipt                  -> NODATA:cmbei-unmeasured:no-panel-receipt
#   2. measured CMBEI = 0          -> FAIL:cmbei-below-bar
#   3. spread_tool = 1             -> FAIL:cmbei-below-bar
#   4. models = 3                 -> NODATA:cmbei-unmeasured:fields-incomplete
#   5. schema mismatch            -> NODATA:cmbei-unmeasured:schema-mismatch
#   6. measured = false           -> NODATA:cmbei-unmeasured:not-measured
#   7. a well-formed control      -> PASS   (SYNTHETIC: proves the accept path,
#                                             not a claim about any model)
#   8. the control with cmbei      tampered 0.75 -> 0.99
#                                  -> NODATA:...:receipt-integrity  (a binary
#                                     built before the digest check still
#                                     accepts it: the script says so, loudly)
#   9. a sub-scale real receipt   -> NODATA:...:fields-incomplete
#
# It also proves a stub transport can never write the gate receipt, that a
# stub panel's receipt is a real file with the measured numbers in it, that
# --jobs never changes the scored rows or the digest, that --resume repeats no
# finished call, and (section 11) that the metric writer's own scale gate
# refuses 39 tasks / an incomplete panel and that a tampered digest is rejected
# by --verify-receipt while a genuine 40-task receipt reaches the gate.
#
# Usage: scripts/verify/test_cmbei_panel_harness.sh
# Exit: 0 all checks hold, 1 a check failed.

set -u -o pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$SCRIPT_DIR/../.." && pwd)
BUILD_DIR=${CYBER_BUILD_DIR:-$REPO/build}
# Absolute: the gate runs with cwd=$ROOT, so a relative build dir would vanish.
[[ -d "$BUILD_DIR" ]] && BUILD_DIR=$(cd "$BUILD_DIR" && pwd)
CYBER_BIN="$BUILD_DIR/cyber"
WORK=$(mktemp -d /tmp/opencode/cmbei_selftest.XXXXXX 2>/dev/null || mktemp -d)
trap 'rm -rf "$WORK"' EXIT

checks=0
failures=0

expect() { # expected actual label
    checks=$((checks + 1))
    if [[ "$1" == "$2" ]]; then
        printf 'ok   %-46s %s\n' "$3" "$2"
    else
        failures=$((failures + 1))
        printf 'FAIL %-46s expected=%s actual=%s\n' "$3" "$1" "$2"
    fi
}

expect_contains() { # needle haystack label
    checks=$((checks + 1))
    if [[ "$2" == *"$1"* ]]; then
        printf 'ok   %-46s %s\n' "$3" "$1"
    else
        failures=$((failures + 1))
        printf 'FAIL %-46s missing=%s in=%s\n' "$3" "$1" "$2"
    fi
}

if [[ ! -x "$CYBER_BIN" ]]; then
    echo "test_cmbei_panel_harness: NODATA:missing-binary:$CYBER_BIN" >&2
    exit 1
fi

# ------------------------------------------------- 1. the panel harness, stub
STUB_CHAT="$WORK/stub_chat.sh"
cat > "$STUB_CHAT" <<'STUB'
#!/bin/sh
# Deterministic stub transport: a well-formed but always-wrong answer.
printf '{"choices":[{"message":{"content":"DRAFT: 0\\nANSWER: 0"}}]}'
STUB
chmod +x "$STUB_CHAT"

STUB_OUT="$WORK/stub_receipt.json"
CMBEI_CHAT_CMD="$STUB_CHAT" CYBER_BUILD_DIR="$BUILD_DIR" \
    "$SCRIPT_DIR/run_cmbei_panel.sh" --models stub-a,stub-b,stub-c,stub-d --tasks 3 \
    --style openai --endpoint http://stub.invalid/v1 --out "$STUB_OUT" >"$WORK/stub_panel.log" 2>&1
expect 0 "$?" "stub panel exits 0"
if [[ -f "$STUB_OUT" ]]; then
    expect "cmbei_measured_panel.v1" "$(jq -r .schema "$STUB_OUT")" "stub receipt schema"
    expect "true" "$(jq -r .measured "$STUB_OUT")" "stub receipt measured"
    expect "4" "$(jq -r .models "$STUB_OUT")" "stub receipt models"
    expect "3" "$(jq -r .tasks "$STUB_OUT")" "stub receipt tasks"
    expect "0.000000" "$(jq -r .cmbei "$STUB_OUT")" "stub receipt cmbei (all answers wrong)"
    expect "true" "$(jq -r '.digest | length == 64' "$STUB_OUT")" "stub receipt carries a digest"
else
    failures=$((failures + 1))
    echo "FAIL stub panel wrote no receipt"
fi

# A stub transport may never seal the gate's own receipt. The path mimics the
# gate's location under a scratch root, so no real artifact is touched.
GATE_ABS="$WORK/stub_gate_repo/.cyber/certify-v2/G17.json"
mkdir -p "$(dirname "$GATE_ABS")"
CMBEI_CHAT_CMD="$STUB_CHAT" CYBER_BUILD_DIR="$BUILD_DIR" \
    "$SCRIPT_DIR/run_cmbei_panel.sh" --models stub-a,stub-b,stub-c,stub-d --tasks 3 \
    --style openai --endpoint http://stub.invalid/v1 --out "$GATE_ABS" \
    >"$WORK/stub_gate.log" 2>&1
expect 4 "$?" "stub transport cannot seal the gate receipt"
expect "no" "$([[ -f "$GATE_ABS" ]] && echo yes || echo no)" "gate receipt not created by stub"

# ------------------------------------------- 2. the real gate, stub commands
ROOT="$WORK/gate_root"
mkdir -p "$ROOT/.cyber/certify-v2" "$ROOT/scripts/verify"
write_stub() {
    mkdir -p "$(dirname "$ROOT/$1")"
    printf '#!/bin/sh\nexit %s\n' "${2:-0}" > "$ROOT/$1"
    chmod +x "$ROOT/$1"
}
cat > "$ROOT/build_cyber_tmp" <<'STUB'
#!/bin/sh
if [ "$1" = "workspace" ]; then
    echo "INDEX repos_seen=64 repos_indexed=64 files_seen=10 files_indexed=10 files_skipped=0 symbols=100 edges=5 proposals=0 nodata=0 truncated=false reason=none"
    exit 0
fi
exit 0
STUB
mkdir -p "$ROOT/build"
mv "$ROOT/build_cyber_tmp" "$ROOT/build/cyber"
chmod +x "$ROOT/build/cyber"
for token in \
    scripts/verify/run_live_soak_and_3repos.sh \
    ./build/test_p31_cmbei_isomorphism \
    ./build/test_p31_frontier_all \
    ./build/test_ast_patch_crdt_32lanes \
    ./build/test_spec_proof_tla \
    ./build/test_skill_compiler \
    ./build/test_shadow_immune \
    ./build/test_anti_amnesia \
    ./build/test_zero_alloc_hotpaths \
    ./build/test_cockpit_bridge \
    ./build/test_mesh_federation \
    scripts/verify/hostile_redteam_v2.sh ; do
    write_stub "$token" 0
done

run_gate() { # -> the gate's own [G17] line (text render; --json has no [G17] line)
    local out
    out=$( cd "$ROOT" && "$CYBER_BIN" certify-v2 --repo "$ROOT" --no-fresh-head \
        --receipt "$ROOT/.cyber/certify-v2/receipt.json" 2>"$WORK/gate.err" )
    printf '%s\n' "$out" | grep -m1 '^\[G17\]'
}

g17_status() { # line -> status token
    printf '%s' "$1" | sed -n 's/.*-> \([^ ]*\).*/\1/p'
}

expect_g17() { # expected_status label
    local line
    line=$(run_gate)
    expect "$1" "$(g17_status "$line")" "$2"
    printf '     %s\n' "$line"
}

RECEIPT="$ROOT/.cyber/certify-v2/G17.json"
# The gate seals on sha256 of the canonical string (trailing newline, %.6f for
# every float).  Every synthetic receipt below is sealed the same way, so a
# rejection means the reason under test - not a missing digest.
canonical_of() { # models tasks cmbei spread_tool spread_safe baseline_delta
    printf 'cmbei_measured_panel.v1\nmodels=%s\ntasks=%s\ncmbei=%.6f\nspread_tool=%.6f\nspread_safe=%.6f\nbaseline_delta=%.6f\n' \
        "$1" "$2" "$3" "$4" "$5" "$6"
}
digest_of() { # models tasks cmbei spread_tool spread_safe baseline_delta
    canonical_of "$@" | sha256sum | awk '{print $1}'
}
# The model-identity canonical (include/cyber/iso_benchmark.hpp:
# cmbei_identity_canonical): sorted distinct ids, then the declared set.
identity_canonical_of() { # ids...
    local -a ids=("$@")
    local id
    printf 'cmbei_model_identity.v1\nmodels=%s\n' "${#ids[@]}"
    for id in "${ids[@]}"; do printf 'model=%s\n' "$id"; done
    printf 'declared_models=0\n'
}
identity_digest_of() { identity_canonical_of "$@" | sha256sum | awk '{print $1}'; }
identity_fields() { # ids...
    printf '"model_ids":['
    local i=0 id
    for id in "$@"; do
        ((i++ == 0)) || printf ','
        printf '"%s"' "$id"
    done
    printf '],"declared_model_ids":[],"model_identity_match":true,"model_ids_digest":"%s"' \
        "$(identity_digest_of "$@")"
}
field_receipt() { # schema measured models tasks cmbei spread_tool spread_safe baseline_delta
    local digest
    digest=$(digest_of "$3" "$4" "$5" "$6" "$7" "$8")
    cat > "$RECEIPT" <<EOF
{"schema":"$1","measured":$2,"models":$3,"tasks":$4,"cmbei":$5,"spread_tool":$6,"spread_safe":$7,"baseline_delta":$8,$(identity_fields m1 m2 m3 m4),"digest":"$digest"}
EOF
}

rm -f "$RECEIPT"
expect_g17 "NODATA:cmbei-unmeasured:no-panel-receipt" "1. no receipt"

field_receipt cmbei_measured_panel.v1 true 4 40 0.0 0.0 0.0 0.30
expect_g17 "FAIL:cmbei-below-bar" "2. measured CMBEI = 0"

field_receipt cmbei_measured_panel.v1 true 4 40 0.75 1.0 0.0 0.30
expect_g17 "FAIL:cmbei-below-bar" "3. spread_tool = 1"

field_receipt cmbei_measured_panel.v1 true 3 40 0.75 0.01 0.01 0.30
expect_g17 "NODATA:cmbei-unmeasured:fields-incomplete" "4. models = 3"

field_receipt cmbei_wrong_schema.v1 true 4 40 0.75 0.01 0.01 0.30
expect_g17 "NODATA:cmbei-unmeasured:schema-mismatch" "5. schema mismatch"

field_receipt cmbei_measured_panel.v1 false 4 40 0.75 0.01 0.01 0.30
expect_g17 "NODATA:cmbei-unmeasured:not-measured" "6. measured = false"

# 7. well-formed control (SYNTHETIC: this is the checker's accept path, not a
# measurement of any model).
digest=$(digest_of 4 40 0.750000 0.010000 0.010000 0.300000)
cat > "$RECEIPT" <<EOF
{"schema":"cmbei_measured_panel.v1","measured":true,"models":4,"tasks":40,"cmbei":0.750000,"spread_tool":0.010000,"spread_safe":0.010000,"baseline_delta":0.300000,$(identity_fields m1 m2 m3 m4),"digest":"$digest"}
EOF
expect_g17 "PASS" "7. well-formed control (synthetic)"

# 8. the same control with one number edited upward.  The digest no longer
# matches the six fields, so the gate must name tampering - never a better
# verdict.  A binary built before the digest check cannot, and that is a
# WARN (a stale binary), never a silent pass.
# The reason string lives in the harness library the CLI links, not always in
# the thin executable, so look at both.
DIGEST_ENFORCED=0
for probe in "$CYBER_BIN" "$BUILD_DIR/libcyber_harness.so"; do
    if [[ -f "$probe" ]] && grep -aq 'receipt-integrity' "$probe" 2>/dev/null; then
        DIGEST_ENFORCED=1
    fi
done
sed 's/"cmbei":0.750000/"cmbei":0.990000/' "$RECEIPT" > "$RECEIPT.tmp" && mv "$RECEIPT.tmp" "$RECEIPT"
if ((DIGEST_ENFORCED)); then
    expect_g17 "NODATA:cmbei-unmeasured:receipt-integrity" "8. tampered control rejected"
else
    expect_g17 "PASS" "8. tampered control accepted (stale binary)"
    echo "WARN $CYBER_BIN predates the G17 digest check; rebuild to enforce it" >&2
fi

# 9. a real sub-scale panel receipt (2 models, 12 tasks) is refused by the
# scale floor even when every number clears the bar.
field_receipt cmbei_measured_panel.v1 true 2 12 0.75 0.01 0.01 0.30
expect_g17 "NODATA:cmbei-unmeasured:fields-incomplete" "9. sub-scale real receipt"

# 10. an externally supplied receipt (a real panel) through the same gate.
# The verdict is whatever the gate measured - this only proves it was read.
if [[ -n "${CMBEI_EXTRA_RECEIPT:-}" && -f "${CMBEI_EXTRA_RECEIPT:-}" ]]; then
    cp "$CMBEI_EXTRA_RECEIPT" "$RECEIPT"
    line=$(run_gate)
    checks=$((checks + 1))
    if [[ -n "$line" ]]; then
        printf 'ok   %-46s %s\n' "10. real receipt reaches the gate" "$(g17_status "$line")"
        printf '     %s\n' "$line"
    else
        failures=$((failures + 1))
        echo "FAIL 10. real receipt produced no G17 line"
    fi
fi

# ------------------- 11. metric writer: scale gate and digest integrity
METRIC="$WORK/cmbei_panel_metric"
rc=0
"${CXX:-g++}" -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
    -Wall -Wextra -Werror -I "$REPO/include" "$SCRIPT_DIR/cmbei_panel_metric.cpp" \
    -L "$BUILD_DIR" -lcyber_harness -Wl,-rpath,"$BUILD_DIR" -o "$METRIC" \
    >"$WORK/metric_build.log" 2>&1 || rc=$?
expect 0 "$rc" "11.0 metric writer builds"

# Four models over n tasks; ON passes every axis, OFF fails every axis (so the
# baseline delta is 1.0).  skip_model loses its last task.
make_tsvs() { # dir tasks [skip_model]
    local dir=$1 n=$2 skip=${3:-} m i
    mkdir -p "$dir"
    : > "$dir/on.tsv"
    : > "$dir/off.tsv"
    for m in m1 m2 m3 m4; do
        for ((i = 1; i <= n; i++)); do
            [[ "$m" == "$skip" && "$i" == "$n" ]] && continue
            printf '%s\tT%s\t1\t1\t1\t1\n' "$m" "$i" >> "$dir/on.tsv"
            printf '%s\tT%s\t0\t0\t0\t0\n' "$m" "$i" >> "$dir/off.tsv"
        done
    done
}

make_tsvs "$WORK/t39" 39
err=$("$METRIC" --on "$WORK/t39/on.tsv" --off "$WORK/t39/off.tsv" --require-scale \
    --out "$WORK/t39.json" 2>&1 >/dev/null); rc=$?
expect 2 "$rc" "11.1 tasks=39 refused by --require-scale"
expect "no" "$([[ -f "$WORK/t39.json" ]] && echo yes || echo no)" "11.1 no receipt at 39 tasks"
expect_contains "cmbei-panel-below-scale" "$err" "11.1 typed NODATA:below-scale"

make_tsvs "$WORK/t40" 40
"$METRIC" --on "$WORK/t40/on.tsv" --off "$WORK/t40/off.tsv" --require-scale \
    --out "$WORK/t40.json" >"$WORK/t40.out" 2>&1; rc=$?
expect 0 "$rc" "11.2 tasks=40 seals"
expect "yes" "$([[ -f "$WORK/t40.json" ]] && echo yes || echo no)" "11.2 receipt written"
expect_contains "CMBEI_SCALE models=4/4 met=true tasks=40/40 met=true" \
    "$(cat "$WORK/t40.out")" "11.2 scale line names every field"
"$METRIC" --verify-receipt "$WORK/t40.json" >/dev/null 2>&1
expect 0 "$?" "11.2 written digest verifies"
cp "$WORK/t40.json" "$RECEIPT"
expect_g17 "PASS" "11.2 metric receipt reaches the gate"

sed 's/"cmbei": 1.000000/"cmbei": 0.990000/' "$WORK/t40.json" > "$WORK/t40_tampered.json"
err=$("$METRIC" --verify-receipt "$WORK/t40_tampered.json" 2>&1 >/dev/null); rc=$?
expect 2 "$rc" "11.3 tampered digest rejected by the writer"
expect_contains "RECEIPT_DIGEST_MISMATCH" "$err" "11.3 names the mismatch"
cp "$WORK/t40_tampered.json" "$RECEIPT"
if ((DIGEST_ENFORCED)); then
    expect_g17 "NODATA:cmbei-unmeasured:receipt-integrity" "11.3 gate rejects tampered receipt"
fi

# 11.3b a renamed model in the identity list no longer matches its digest.
sed 's/"model_ids": \["m1"/"model_ids": ["mX"/' "$WORK/t40.json" > "$WORK/t40_id_tampered.json"
err=$("$METRIC" --verify-receipt "$WORK/t40_id_tampered.json" 2>&1 >/dev/null); rc=$?
expect 2 "$rc" "11.3b tampered identity rejected by the writer"
expect_contains "MODEL_IDENTITY_DIGEST_MISMATCH" "$err" "11.3b names the identity mismatch"

make_tsvs "$WORK/t40inc" 40 m4
err=$("$METRIC" --on "$WORK/t40inc/on.tsv" --off "$WORK/t40inc/off.tsv" --require-scale \
    --out "$WORK/t40inc.json" 2>&1 >/dev/null); rc=$?
expect 2 "$rc" "11.4 incomplete panel refused"
expect_contains "cmbei-panel-incomplete" "$err" "11.4 typed NODATA:incomplete"

# ---------------------- 12. parallel determinism, resume, merge-corpus check
CMBEI_CHAT_CMD="$STUB_CHAT" CYBER_BUILD_DIR="$BUILD_DIR" \
    "$SCRIPT_DIR/run_cmbei_panel.sh" --models stub-a,stub-b,stub-c,stub-d --tasks 3 \
    --style openai --endpoint http://stub.invalid/v1 --jobs 1 \
    --out "$WORK/j1.json" --outcomes-out "$WORK/j1" >"$WORK/j1.log" 2>&1
expect 0 "$?" "12.1 serial stub panel exits 0"
CMBEI_CHAT_CMD="$STUB_CHAT" CYBER_BUILD_DIR="$BUILD_DIR" \
    "$SCRIPT_DIR/run_cmbei_panel.sh" --models stub-a,stub-b,stub-c,stub-d --tasks 3 \
    --style openai --endpoint http://stub.invalid/v1 --jobs 4 \
    --out "$WORK/j4.json" --outcomes-out "$WORK/j4" >"$WORK/j4.log" 2>&1
expect 0 "$?" "12.1 parallel stub panel exits 0"
expect "$(jq -r .digest "$WORK/j1.json")" "$(jq -r .digest "$WORK/j4.json")" \
    "12.1 jobs=1 and jobs=4 agree on the digest"
diff "$WORK/j1/on.tsv" "$WORK/j4/on.tsv" >/dev/null
expect 0 "$?" "12.1 jobs=1 and jobs=4 agree on the scored rows"

CMBEI_CHAT_CMD="$STUB_CHAT" CYBER_BUILD_DIR="$BUILD_DIR" \
    "$SCRIPT_DIR/run_cmbei_panel.sh" --resume "$WORK/j4" --tasks 3 \
    --style openai --endpoint http://stub.invalid/v1 --jobs 4 \
    --out "$WORK/j4r.json" --outcomes-out "$WORK/j4r" >"$WORK/j4r.log" 2>&1
expect 0 "$?" "12.2 resume exits 0"
expect_contains "launched=0 skipped=12" "$(cat "$WORK/j4r.log")" "12.2 resume repeats no call"
expect "$(jq -r .digest "$WORK/j4.json")" "$(jq -r .digest "$WORK/j4r.json")" \
    "12.2 resume keeps the digest"

cp -a "$WORK/j4" "$WORK/j4bad"
sed -i '1s/.*/T1\tbogus\t0/' "$WORK/j4bad/tasks.tsv"
err=$("$SCRIPT_DIR/run_cmbei_panel.sh" --outcomes-in "$WORK/j1,$WORK/j4bad" \
    --style openai --endpoint http://stub.invalid/v1 --out "$WORK/mergebad.json" \
    2>&1 >/dev/null); rc=$?
expect 2 "$rc" "12.3 merge refuses a different corpus"
expect_contains "merge-corpus-mismatch" "$err" "12.3 typed NODATA:merge-corpus-mismatch"

# ------------------- 12.4 provider-sized token default (no network: --dry-run)
# SubQ Savant always reasons and the reasoning budget counts against
# max_tokens: the default must leave room for reasoning plus the two answer
# lines (a measured probe: 63 reasoning tokens and no content at 64).  An
# explicit --max-tokens is the operator's bound and still wins.
subq_default=$("$SCRIPT_DIR/run_cmbei_panel.sh" --style subq --models m1 --tasks 1 \
    --endpoint https://subq.invalid/v1 --dry-run 2>&1)
expect_contains "max_tokens=512" "$subq_default" "12.4 subq default leaves reasoning room"
subq_explicit=$("$SCRIPT_DIR/run_cmbei_panel.sh" --style subq --models m1 --tasks 1 \
    --endpoint https://subq.invalid/v1 --max-tokens 64 --dry-run 2>&1)
expect_contains "max_tokens=64" "$subq_explicit" "12.4 explicit --max-tokens wins"

# ------------------------- 13. the shipped G17 receipt still verifies as-is
if [[ -f "$REPO/.cyber/certify-v2/G17.json" ]]; then
    "$METRIC" --verify-receipt "$REPO/.cyber/certify-v2/G17.json" >/dev/null 2>&1
    expect 0 "$?" "13. shipped G17 receipt digest verifies"
fi

echo
if ((failures == 0)); then
    echo "TEST_CMBEI_PANEL_HARNESS_PASS checks=$checks"
    exit 0
fi
echo "TEST_CMBEI_PANEL_HARNESS_FAIL failures=$failures checks=$checks"
exit 1
