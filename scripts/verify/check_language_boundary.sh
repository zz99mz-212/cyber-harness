#!/usr/bin/env bash
# scripts/verify/check_language_boundary.sh
#
# Plan 24 §7 / REQ-A24-10 / REQ-A24-19 / CW_A24_NON_CPP_CS_CONTROL_PLANE:
# deterministic wrapper around the C++ language-boundary oracle
# (test_wiring_conformance --language-boundary).
#
# It classifies control-plane sources (src/, include/, gui/: C/C++/C# only),
# treats scripts/ and test-helper directories as external verification tools,
# reads the shipped ELF dynamic dependencies at bounded offsets, and checks
# every linked module against the explicit system-library allowlist.
#
# Fail-closed contract:
#   rc 0  -> PROVEN language boundary OK (JSON verified: schema + ok + verdict)
#   rc 1  -> RED (foreign runtime/source, drift, or wrapper/oracle mismatch)
#   rc 2  -> NODATA (missing binaries, missing oracle, usage/timeout)
# A zero exit with a missing/contradictory JSON verdict is RED drift, never OK.
#
# Bounded operation: oracle execution is bounded by --timeout seconds and the
# JSON capture/parse window by --offset/--max-bytes (both bounded and validated).
#
# Usage:
#   scripts/verify/check_language_boundary.sh [--repo-root DIR]
#       [--binary-dir DIR | --static] [--inject-module NAME]...
#       [--test-bin PATH] [--json] [--out FILE] [--offset BYTES]
#       [--max-bytes BYTES] [--timeout SECS] [--dry-run] [--help]
# Env:
#   CYBER_LANGUAGE_BOUNDARY_BIN   override oracle test binary
#   CYBER_LB_TIMEOUT              timeout seconds (default 60)
#   CYBER_LB_MAX_BYTES            max captured JSON bytes (default 1048576)
#   CYBER_LB_OFFSET               byte offset into captured JSON (default 0)
# Exit: 0 OK, 1 RED/drift, 2 NODATA/setup.

set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
REPO_ROOT=$ROOT
BINARY_DIR=""
TEST_BIN=${CYBER_LANGUAGE_BOUNDARY_BIN:-}
TIMEOUT_SEC=${CYBER_LB_TIMEOUT:-60}
MAX_BYTES=${CYBER_LB_MAX_BYTES:-1048576}
OFFSET=${CYBER_LB_OFFSET:-0}
JSON=0
OUT=""
DRY_RUN=0
STATIC_ONLY=0
INJECT=()

usage() {
    sed -n '2,38p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

is_uint() {
    [[ "$1" =~ ^[0-9]+$ ]]
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo-root)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            REPO_ROOT=$2; shift 2 ;;
        --binary-dir)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            BINARY_DIR=$2; shift 2 ;;
        --inject-module)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            INJECT+=("$2"); shift 2 ;;
        --test-bin)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            TEST_BIN=$2; shift 2 ;;
        --json)
            JSON=1; shift ;;
        --out)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            OUT=$2; shift 2 ;;
        --offset)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            OFFSET=$2; shift 2 ;;
        --max-bytes)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            MAX_BYTES=$2; shift 2 ;;
        --timeout)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            TIMEOUT_SEC=$2; shift 2 ;;
        --dry-run)
            DRY_RUN=1; shift ;;
        --static)
            STATIC_ONLY=1; shift ;;
        --help|-h)
            usage; exit 0 ;;
        *)
            echo "NODATA:unknown-argument:$1" >&2; exit 2 ;;
    esac
done

if ! is_uint "$TIMEOUT_SEC" || [[ "$TIMEOUT_SEC" -lt 1 || "$TIMEOUT_SEC" -gt 600 ]]; then
    echo "NODATA:invalid-timeout:$TIMEOUT_SEC" >&2
    exit 2
fi
if ! is_uint "$MAX_BYTES" || [[ "$MAX_BYTES" -lt 256 || "$MAX_BYTES" -gt 8388608 ]]; then
    echo "NODATA:invalid-max-bytes:$MAX_BYTES" >&2
    exit 2
fi
if ! is_uint "$OFFSET" || [[ "$OFFSET" -gt 8388608 ]]; then
    echo "NODATA:invalid-offset:$OFFSET" >&2
    exit 2
fi

if [[ -z "$REPO_ROOT" || ! -d "$REPO_ROOT/src" || ! -d "$REPO_ROOT/include" ]]; then
    echo "NODATA:repository-incomplete:$REPO_ROOT" >&2
    exit 2
fi
REPO_ROOT=$(cd "$REPO_ROOT" && pwd)

if [[ "$STATIC_ONLY" -eq 1 ]]; then
    BINARY_DIR=""
elif [[ -z "$BINARY_DIR" && -d "$ROOT/build" ]]; then
    BINARY_DIR="$ROOT/build"
fi
if [[ -n "$BINARY_DIR" && ! -d "$BINARY_DIR" ]]; then
    # Missing binary dir is typed NODATA from the oracle, not a wrapper crash.
    :
fi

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

CMD=("$TEST_BIN" --language-boundary --repo-root "$REPO_ROOT" --json)
if [[ -n "$BINARY_DIR" ]]; then
    CMD+=(--binary-dir "$BINARY_DIR")
fi
for module in "${INJECT[@]}"; do
    CMD+=(--inject-module "$module")
done

if [[ "$DRY_RUN" -eq 1 ]]; then
    printf 'DRY_RUN:cmd='
    printf '%q ' "${CMD[@]}"
    printf '\n'
    exit 0
fi

TMP_ROOT=${TMPDIR:-/tmp/opencode}
mkdir -p "$TMP_ROOT" 2>/dev/null || {
    echo "NODATA:tmp-root-unwritable:$TMP_ROOT" >&2
    exit 2
}
RAW_OUT=$(mktemp "$TMP_ROOT/language_boundary.XXXXXX.json") || {
    echo "NODATA:tmp-file-failed:$TMP_ROOT" >&2
    exit 2
}
ERR_OUT=$(mktemp "$TMP_ROOT/language_boundary.XXXXXX.err") || {
    rm -f "$RAW_OUT"
    echo "NODATA:tmp-file-failed:$TMP_ROOT" >&2
    exit 2
}
cleanup() { rm -f "$RAW_OUT" "$ERR_OUT"; }
trap cleanup EXIT

if command -v timeout >/dev/null 2>&1; then
    timeout --kill-after=5 "$TIMEOUT_SEC" "${CMD[@]}" >"$RAW_OUT" 2>"$ERR_OUT"
    RC=$?
else
    "${CMD[@]}" >"$RAW_OUT" 2>"$ERR_OUT"
    RC=$?
fi
if [[ "$RC" -eq 124 || "$RC" -eq 137 ]]; then
    echo "NODATA:oracle-timeout:${TIMEOUT_SEC}s" >&2
    exit 2
fi

# Bounded offset slice of the captured JSON (never reads unbounded output).
if [[ "$OFFSET" -gt 0 ]]; then
    tail -c +$((OFFSET + 1)) "$RAW_OUT" 2>/dev/null | head -c "$MAX_BYTES" > "$RAW_OUT.slice"
else
    head -c "$MAX_BYTES" "$RAW_OUT" > "$RAW_OUT.slice"
fi
BOUND_OUT="$RAW_OUT.slice"
cleanup() { rm -f "$RAW_OUT" "$ERR_OUT" "$BOUND_OUT"; }

VERDICT=$(grep -o '"verdict":"[^"]*"' "$BOUND_OUT" 2>/dev/null | tail -1 | \
    sed 's/.*"verdict":"\([^"]*\)".*/\1/')
OK_TRUE=0
if grep -q '"ok":true' "$BOUND_OUT" 2>/dev/null; then OK_TRUE=1; fi
SCHEMA_OK=0
if grep -q '"schema":"cyber.language_boundary.v1"' "$BOUND_OUT" 2>/dev/null; then
    SCHEMA_OK=1
fi

fail_red() {
    local reason=$1
    echo "RED:language-boundary-wrapper-drift:${reason}:rc=${RC}:verdict=${VERDICT:-missing}" >&2
    if [[ -s "$BOUND_OUT" ]]; then
        if [[ "$JSON" -eq 1 ]]; then cat "$BOUND_OUT"; else cat "$BOUND_OUT"; fi
    fi
    if [[ -s "$ERR_OUT" ]]; then cat "$ERR_OUT" >&2; fi
    exit 1
}

if [[ "$SCHEMA_OK" -ne 1 ]]; then
    fail_red "schema-missing"
fi
case "$RC" in
    0)
        if [[ "$OK_TRUE" -ne 1 || "$VERDICT" != "OK" ]]; then
            fail_red "ok-contradiction"
        fi
        if [[ -n "$OUT" ]]; then
            mkdir -p "$(dirname "$OUT")" 2>/dev/null || true
            cat "$BOUND_OUT" > "$OUT" 2>/dev/null || true
        fi
        cat "$BOUND_OUT"
        exit 0
        ;;
    1)
        if [[ "$OK_TRUE" -eq 1 || "$VERDICT" != RED:* ]]; then
            fail_red "red-contradiction"
        fi
        if [[ -n "$OUT" ]]; then
            mkdir -p "$(dirname "$OUT")" 2>/dev/null || true
            cat "$BOUND_OUT" > "$OUT" 2>/dev/null || true
        fi
        cat "$BOUND_OUT"
        if [[ -s "$ERR_OUT" ]]; then cat "$ERR_OUT" >&2; fi
        exit 1
        ;;
    2)
        if [[ "$OK_TRUE" -eq 1 || "$VERDICT" != NODATA:* ]]; then
            fail_red "nodata-contradiction"
        fi
        if [[ -n "$OUT" ]]; then
            mkdir -p "$(dirname "$OUT")" 2>/dev/null || true
            cat "$BOUND_OUT" > "$OUT" 2>/dev/null || true
        fi
        cat "$BOUND_OUT"
        if [[ -s "$ERR_OUT" ]]; then cat "$ERR_OUT" >&2; fi
        exit 2
        ;;
    *)
        echo "NODATA:oracle-failed:rc=${RC}" >&2
        if [[ -s "$ERR_OUT" ]]; then head -c 512 "$ERR_OUT" >&2; fi
        exit 2
        ;;
esac
