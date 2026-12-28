#!/usr/bin/env bash
# =============================================================================
# write_test_status.sh - the writer half of the P0 build/test baseline marker.
#
# The seal pipeline's T0 probe (probe_build_and_test_status in
# src/control/autonomous_pipeline.cpp) requires <build_dir>/test-status.json to
# be younger than 24h, green, and - when the marker declares them - to agree
# with the real checkout revision (`git_rev`) and the real library digest
# (`lib_sha256`). This script produces that marker from measured facts:
#
#   status      pass only when the test exit code is exactly 0; fail otherwise;
#               unknown when no exit code was supplied (never green)
#   rc          the test command's exit code (null when unknown)
#   at          UTC timestamp (ISO-8601, Z)
#   git_rev     `git -C <repo> rev-parse HEAD`; null + reason when not a repo
#   lib_sha256  SHA-256 of <build_dir>/libcyber_harness.so; null + reason when
#               the library (or a SHA-256 tool) is absent
#   passed_count / failed_count
#               only when the caller supplies TEST_PASSED / TEST_FAILED
#
# It never fabricates a green status: a non-zero exit code is written as
# `"status":"fail"` together with the code and the failure count, which the
# probe refuses as NODATA:test-status-not-green.
#
# USAGE
#   write_test_status.sh [OUT_PATH]
#
# OUT_PATH defaults to <build_dir>/test-status.json. The JSON is written to a
# temporary file in the same directory and renamed into place, so a reader (or
# an interrupt) only ever observes the previous complete marker or the new
# complete marker - never a partial document.
#
# ENVIRONMENT
#   TEST_RC      exit code of the test run (unset => "unknown")
#   TEST_PASSED  number of passing tests, if the runner counted them
#   TEST_FAILED  number of failing tests, if the runner counted them
#   BUILD_DIR    build directory (default: build); relative paths resolve
#                against REPO_ROOT, matching the probe's own resolution
#   REPO_ROOT    checkout root (default: git toplevel of $PWD, else the
#                repository this script lives in)
# =============================================================================
set -u

usage() {
    sed -n '2,50p' "$0" | sed 's/^# \{0,1\}//'
}

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
esac

# --- locate the checkout -----------------------------------------------------
if [ -z "${REPO_ROOT:-}" ]; then
    if REPO_ROOT=$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null); then
        :
    else
        REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
    fi
fi

# --- build dir / output path -------------------------------------------------
BUILD_DIR=${BUILD_DIR:-build}
case "$BUILD_DIR" in
    /*) build_dir=$BUILD_DIR ;;
    *)  build_dir=$REPO_ROOT/$BUILD_DIR ;;
esac

out=${1:-$build_dir/test-status.json}
out_dir=$(dirname "$out")
if ! mkdir -p "$out_dir"; then
    echo "write_test_status: cannot create $out_dir" >&2
    exit 2
fi

# --- measured facts ---------------------------------------------------------
at=$(date -u +%Y-%m-%dT%H:%M:%SZ)

git_rev=
git_rev_reason=
if git_rev=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null) && [ -n "$git_rev" ]; then
    :
else
    git_rev=
    git_rev_reason="NODATA:not-a-git-repo:$REPO_ROOT"
fi

lib_path=$build_dir/libcyber_harness.so
lib_sha=
lib_sha_reason=
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -r "$1" | awk '{print $1}'
    else
        return 1
    fi
}
if [ ! -f "$lib_path" ]; then
    lib_sha_reason="NODATA:build-artifact-missing:$lib_path"
elif ! lib_sha=$(sha256_of "$lib_path") || [ -z "$lib_sha" ]; then
    lib_sha=
    lib_sha_reason="NODATA:lib-unreadable:$lib_path"
fi

rc=${TEST_RC:-}
case "$rc" in
    '') ;;
    *[!0-9]*)
        echo "write_test_status: TEST_RC must be a non-negative integer, got '$rc'" >&2
        exit 2
        ;;
esac
if [ -n "$rc" ]; then
    rc_json=$rc
    if [ "$rc" -eq 0 ]; then
        status=pass
        passed=true
    else
        status=fail
        passed=false
    fi
else
    rc_json=null
    status=unknown
    passed=false
fi

# --- JSON helpers -----------------------------------------------------------
json_escape() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    s=${s//$'\t'/\\t}
    printf '%s' "$s"
}

is_count() {
    case "${1:-}" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

# --- atomic write: temp file in the same directory, then rename --------------
tmp=$(mktemp "$out_dir/.test-status.XXXXXX") || {
    echo "write_test_status: cannot create a temp file in $out_dir" >&2
    exit 2
}
trap 'rm -f "$tmp"' EXIT
trap 'rm -f "$tmp"; exit 130' INT
trap 'rm -f "$tmp"; exit 143' TERM

{
    printf '{"status":"%s","passed":%s,"rc":%s,"at":"%s"' \
        "$status" "$passed" "$rc_json" "$(json_escape "$at")"
    if [ -n "$git_rev" ]; then
        printf ',"git_rev":"%s"' "$(json_escape "$git_rev")"
    else
        printf ',"git_rev":null,"git_rev_reason":"%s"' "$(json_escape "$git_rev_reason")"
    fi
    if [ -n "$lib_sha" ]; then
        printf ',"lib_sha256":"%s"' "$(json_escape "$lib_sha")"
    else
        printf ',"lib_sha256":null,"lib_sha256_reason":"%s"' "$(json_escape "$lib_sha_reason")"
    fi
    printf ',"lib_path":"%s"' "$(json_escape "$lib_path")"
    if is_count "${TEST_PASSED:-}"; then
        printf ',"passed_count":%s' "$TEST_PASSED"
    fi
    if is_count "${TEST_FAILED:-}"; then
        printf ',"failed_count":%s' "$TEST_FAILED"
    fi
    printf '}\n'
} > "$tmp" || {
    echo "write_test_status: failed to write $tmp" >&2
    exit 3
}

if ! mv -f "$tmp" "$out"; then
    echo "write_test_status: failed to rename $tmp -> $out" >&2
    exit 3
fi
tmp=

echo "test-status: $status (rc=$rc_json) -> $out"
