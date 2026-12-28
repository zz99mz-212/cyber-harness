#!/usr/bin/env bash
# Independent verifier for the Plan 48/49 full-weight residual-closure receipt.
#
#   reports/receipts/plan48_49_full_weight_residual_closure.json
#
# Checks (fail-closed, typed):
#   1. payload_sha256 == SHA-256 of the canonical payload (jq -cS, sorted keys)
#   2. schema identity and required payload sections
#   3. every gap row carries a typed before/after status and non-empty
#      evidence; a GREEN-prefixed status is only legal with a receipt path
#   4. no quantum-speedup / physical-spacetime claim anywhere in the payload
#   5. tests/controls/limits/nodata/files are non-empty and every test row
#      carries an exit code and a pass/fail count (a compile-only row must say
#      so explicitly and may not claim a pass)
#   6. the closure counts are internally consistent: the CW registration counts
#      never exceed the plan token counts, and a row whose `after` is CLOSED
#      names the file that closed it.
#
# This is an unkeyed payload digest check for tamper detection, not a
# signature. Usage: verify_plan48_49_full_weight_residual_closure.sh [receipt]
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
receipt="${1:-$repo/reports/receipts/plan48_49_full_weight_residual_closure.json}"

fail() { echo "RED:$1"; exit 1; }

[ -f "$receipt" ] || fail "receipt-missing:$receipt"
command -v jq >/dev/null 2>&1 || fail "jq-missing"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum-missing"

schema="$(jq -r '.schema // ""' "$receipt")"
[ "$schema" = "cyber-llama.plan48-49.full-weight-residual-closure.v1" ] ||
    fail "schema:$schema"

recorded="$(jq -r '.payload_sha256 // ""' "$receipt")"
[ "${#recorded}" -eq 64 ] || fail "payload-sha256-missing"
computed="$(jq -cS '.payload' "$receipt" | sha256sum | awk '{print $1}')"
[ "$recorded" = "$computed" ] || fail "tamper:payload-sha256:$recorded!=$computed"

jq -e '.payload.schema == .schema' "$receipt" >/dev/null || fail "payload-schema"

# Typed statuses only. No bare "GREEN" without a receipt.
jq -e '.payload.gap_closure | length > 0' "$receipt" >/dev/null ||
    fail "gap-closure-missing"
jq -e '.payload.gap_closure | all(.[];
        (.id | length > 0) and
        (.before | length > 0) and
        (.after | length > 0) and
        (.evidence | length > 0))' "$receipt" >/dev/null || fail "gap-row"
jq -e '.payload.gap_closure | all(.[];
        ((.after | startswith("GREEN")) | not) or
        ((.receipt // "") | length > 0))' "$receipt" >/dev/null ||
    fail "unreceipted-green"
jq -e '.payload.gap_closure | all(.[];
        (.after | test("^(OK|OK:|TARGET|OBSERVED|OBSERVED-WIRING|CLOSED|PARTIAL|NODATA|RED|GREEN|BLOCKED)")))' \
    "$receipt" >/dev/null || fail "untyped-status"

# Classical-honesty audit: no quantum speedup / spacetime claim.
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
jq -e '.payload.tests | all(.[];
        (.["kind"] // "executed") != "compile-only" or .passed == 0)' \
    "$receipt" >/dev/null || fail "compile-only-claims-pass"

# Count consistency: registered <= declared tokens; CLOSED rows name a file.
jq -e '.payload.cw_registry.cw_mh.registered <= .payload.cw_registry.cw_mh.declared_tokens and
       .payload.cw_registry.cw_nr.registered <= .payload.cw_registry.cw_nr.declared_tokens' \
    "$receipt" >/dev/null || fail "cw-count-inconsistent"
jq -e '.payload.gap_closure | all(.[];
        (((.after | startswith("CLOSED")) | not) or
         (((.closed_by // "") | length) > 0)))' "$receipt" >/dev/null ||
    fail "closed-without-file"

jq -e '.payload.controls | length > 0' "$receipt" >/dev/null ||
    fail "controls-missing"
jq -e '.payload.limits | length > 0' "$receipt" >/dev/null || fail "limits-missing"
jq -e '.payload.nodata | length > 0' "$receipt" >/dev/null || fail "nodata-missing"
jq -e '.payload.files | length > 0' "$receipt" >/dev/null || fail "files-missing"
jq -e '.payload.files | all(.[]; (.path | length > 0) and
        (.sha256 | test("^[0-9a-f]{64}$")))' "$receipt" >/dev/null ||
    fail "file-hash-row"

echo "OK payload_sha256=$computed"
