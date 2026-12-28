#!/usr/bin/env bash
# Independent verifier for the Plan 48/49 full-weight multi-hop wiring receipt.
#
#   reports/receipts/plan48_49_full_weight_multihop_wiring.json
#
# Checks (fail-closed, typed):
#   1. payload_sha256 == SHA-256 of the canonical payload (jq -cS, sorted keys)
#   2. schema identity and required payload sections
#   3. every requirement carries a typed status and non-empty evidence; a
#      GREEN-prefixed status is only legal with a receipt path
#   4. no quantum-speedup / physical-spacetime claim anywhere in the payload
#   5. tests/controls/limits/nodata are non-empty and every test row carries an
#      exit code and a pass/fail count
#
# This is an unkeyed payload digest check for tamper detection, not a
# signature. Usage: verify_plan48_49_full_weight_multihop_wiring.sh [receipt]
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
receipt="${1:-$repo/reports/receipts/plan48_49_full_weight_multihop_wiring.json}"

fail() { echo "RED:$1"; exit 1; }

[ -f "$receipt" ] || fail "receipt-missing:$receipt"
command -v jq >/dev/null 2>&1 || fail "jq-missing"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum-missing"

schema="$(jq -r '.schema // ""' "$receipt")"
[ "$schema" = "cyber-llama.plan48-49.full-weight-multihop-wiring.v1" ] ||
    fail "schema:$schema"

recorded="$(jq -r '.payload_sha256 // ""' "$receipt")"
[ "${#recorded}" -eq 64 ] || fail "payload-sha256-missing"
computed="$(jq -cS '.payload' "$receipt" | sha256sum | awk '{print $1}')"
[ "$recorded" = "$computed" ] || fail "tamper:payload-sha256:$recorded!=$computed"

jq -e '.payload.integration.entry_point == "InferenceEngine::generate"' \
    "$receipt" >/dev/null || fail "integration-entry-point"
jq -e '.payload.integration.request_flag == "Request::enable_full_weight"' \
    "$receipt" >/dev/null || fail "integration-request-flag"

# Typed statuses only. No bare "GREEN" without a receipt.
jq -e '.payload.requirements_before_after | length > 0' "$receipt" >/dev/null ||
    fail "requirements-missing"
jq -e '.payload.requirements_before_after | all(.[];
        (.id | length > 0) and
        (.before | length > 0) and
        (.after | length > 0) and
        (.evidence | length > 0))' "$receipt" >/dev/null || fail "requirement-row"
jq -e '.payload.requirements_before_after | all(.[];
        ((.after | startswith("GREEN")) | not) or
        ((.receipt // "") | length > 0))' "$receipt" >/dev/null ||
    fail "unreceipted-green"
jq -e '.payload.requirements_before_after | all(.[];
        (.after | test("^(OK|OK:|TARGET|OBSERVED|OBSERVED-WIRING|NODATA|RED|GREEN)")))' \
    "$receipt" >/dev/null || fail "untyped-status"

# Classical-honesty audit (KG-MH-9): no quantum speedup / spacetime claim.
if jq -r '[paths(scalars) as $p | getpath($p) | strings] | join(" ")' "$receipt" |
        grep -Eiq 'quantum (speedup|advantage)|physical (spacetime|entanglement|time crystal)'; then
    fail "kg-mh-9-quantum-or-physical-claim"
fi

jq -e '.payload.tests | length > 0' "$receipt" >/dev/null || fail "tests-missing"
jq -e '.payload.tests | all(.[];
        (.name | length > 0) and (.exit_code | type == "number") and
        (.passed | type == "number") and (.failed | type == "number"))' \
    "$receipt" >/dev/null || fail "test-row"
jq -e '.payload.tests | all(.[]; .failed == 0 and .exit_code == 0)' \
    "$receipt" >/dev/null || fail "test-failure"

jq -e '.payload.controls | length > 0' "$receipt" >/dev/null ||
    fail "controls-missing"
jq -e '.payload.limits | length > 0' "$receipt" >/dev/null || fail "limits-missing"
jq -e '.payload.nodata | length > 0' "$receipt" >/dev/null || fail "nodata-missing"
jq -e '.payload.files | length > 0' "$receipt" >/dev/null || fail "files-missing"
jq -e '.payload.files | all(.[]; (.path | length > 0) and
        (.sha256 | test("^[0-9a-f]{64}$")))' "$receipt" >/dev/null ||
    fail "file-hash-row"

echo "OK payload_sha256=$computed"
