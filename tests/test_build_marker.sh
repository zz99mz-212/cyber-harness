#!/usr/bin/env bash
# =============================================================================
# test_build_marker.sh - proves the P0 baseline marker writer is honest.
#
#   (a) a passing run writes status=pass, rc=0, a real git_rev and a 64-hex
#       lib_sha256 that matches the library bytes
#   (b) a failing run writes rc!=0 and never a green status
#   (c) the write is atomic: readers only observe complete documents, and an
#       aborted rename leaves the previous marker intact with no temp litter
#   (d) the fields the writer emits are exactly the ones the seal probe reads
#
# All output goes to a scratch directory; the shared build/test-status.json is
# never touched.
# =============================================================================
set -u

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WRITER=$REPO_ROOT/scripts/verify/write_test_status.sh
PROBE=$REPO_ROOT/src/control/autonomous_pipeline.cpp

failures=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check_eq() {
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (want '$2', got '$3')"; fi
}

scratch_base=/tmp/opencode
[ -d "$scratch_base" ] || scratch_base=${TMPDIR:-/tmp}
SCRATCH=$(mktemp -d "$scratch_base/w1-22-marker.XXXXXX") || exit 2
trap 'rm -rf "$SCRATCH"' EXIT

[ -x "$WRITER" ] || [ -f "$WRITER" ] || { fail "writer missing: $WRITER"; exit 1; }

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        openssl dgst -sha256 -r "$1" | awk '{print $1}'
    fi
}

# Flat single-line marker: pull one string/number field without a JSON parser.
field() { sed -n 's/.*"'"$2"'":"\([^"]*\)".*/\1/p' "$1" | head -n1; }
numfield() { sed -n 's/.*"'"$2"'":\([0-9][0-9]*\).*/\1/p' "$1" | head -n1; }

json_valid() {
    local f=$1 body
    [ -s "$f" ] || return 1
    body=$(tr -d '\n' < "$f")
    [ "${body#\{}" != "$body" ] || return 1
    [ "${body%\}}" != "$body" ] || return 1
    [ "$(printf '%s' "$body" | tr -cd '{' | wc -c)" -eq \
      "$(printf '%s' "$body" | tr -cd '}' | wc -c)" ] || return 1
    if command -v jq >/dev/null 2>&1; then
        jq -e . "$f" >/dev/null 2>&1
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$f" >/dev/null 2>&1
    else
        return 0
    fi
}

# A private build dir with a library whose digest we know.
fake_build=$SCRATCH/build
mkdir -p "$fake_build"
printf 'w1-22 fake library bytes\n' > "$fake_build/libcyber_harness.so"
lib_sha=$(sha256_of "$fake_build/libcyber_harness.so")
git_rev=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)

run_writer() { # out_path [extra env assignments...]
    local out=$1
    shift
    env REPO_ROOT="$REPO_ROOT" BUILD_DIR="$fake_build" "$@" \
        "$WRITER" "$out"
}

# --------------------------------------------------------------------------
# (a) passing run
# --------------------------------------------------------------------------
pass_marker=$SCRATCH/pass/test-status.json
run_writer "$pass_marker" TEST_RC=0 TEST_PASSED=5 TEST_FAILED=0 >/dev/null 2>&1
check_eq "a: writer exits 0 on a passing run" 0 "$?"

if [ -f "$pass_marker" ]; then
    check_eq "a: status is pass" pass "$(field "$pass_marker" status)"
    check_eq "a: rc is 0" 0 "$(numfield "$pass_marker" rc)"
    check_eq "a: passed_count is 5" 5 "$(numfield "$pass_marker" passed_count)"
    check_eq "a: failed_count is 0" 0 "$(numfield "$pass_marker" failed_count)"
    check_eq "a: lib_sha256 matches the library bytes" "$lib_sha" "$(field "$pass_marker" lib_sha256)"
    if printf '%s' "$(field "$pass_marker" lib_sha256)" | grep -Eq '^[0-9a-f]{64}$'; then
        pass "a: lib_sha256 is 64 lowercase hex"
    else
        fail "a: lib_sha256 is not 64 lowercase hex"
    fi
    if [ -n "$git_rev" ]; then
        check_eq "a: git_rev is the real HEAD" "$git_rev" "$(field "$pass_marker" git_rev)"
        if printf '%s' "$(field "$pass_marker" git_rev)" | grep -Eq '^[0-9a-f]{40,64}$'; then
            pass "a: git_rev is a hex object id"
        else
            fail "a: git_rev is not a hex object id"
        fi
    else
        check_eq "a: git_rev is null outside a repo" "" "$(field "$pass_marker" git_rev)"
        case "$(field "$pass_marker" git_rev_reason)" in
            NODATA:*) pass "a: missing git_rev is typed NODATA" ;;
            *) fail "a: missing git_rev has no NODATA reason" ;;
        esac
    fi
    if printf '%s' "$(field "$pass_marker" at)" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'; then
        pass "a: at is a UTC ISO-8601 timestamp"
    else
        fail "a: at is not a UTC ISO-8601 timestamp"
    fi
    if json_valid "$pass_marker"; then pass "a: marker is valid JSON"; else fail "a: marker is not valid JSON"; fi
else
    fail "a: writer produced no marker"
fi

# A missing library is NODATA, not an invented digest.
empty_build=$SCRATCH/empty-build
mkdir -p "$empty_build"
nolib_marker=$SCRATCH/nolib/test-status.json
env REPO_ROOT="$REPO_ROOT" BUILD_DIR="$empty_build" TEST_RC=0 "$WRITER" "$nolib_marker" >/dev/null 2>&1
check_eq "a: absent library yields a null lib_sha256" "" "$(field "$nolib_marker" lib_sha256)"
case "$(field "$nolib_marker" lib_sha256_reason)" in
    NODATA:*) pass "a: absent library is typed NODATA" ;;
    *) fail "a: absent library has no NODATA reason" ;;
esac

# --------------------------------------------------------------------------
# (b) failing run is never green
# --------------------------------------------------------------------------
fail_marker=$SCRATCH/fail/test-status.json
run_writer "$fail_marker" TEST_RC=7 TEST_PASSED=1 TEST_FAILED=3 >/dev/null 2>&1
check_eq "b: status is fail" fail "$(field "$fail_marker" status)"
check_eq "b: rc records the real exit code" 7 "$(numfield "$fail_marker" rc)"
check_eq "b: failed_count records the failure" 3 "$(numfield "$fail_marker" failed_count)"
if grep -Fq '"status":"pass"' "$fail_marker" || grep -Fq '"passed":true' "$fail_marker"; then
    fail "b: a failing run claimed a green status"
else
    pass "b: a failing run never claims a green status"
fi
if grep -Eq '"rc":0([,}])' "$fail_marker"; then
    fail "b: a failing run recorded rc=0"
else
    pass "b: a failing run never records rc=0"
fi

# No exit code at all is unknown, never green.
unknown_marker=$SCRATCH/unknown/test-status.json
run_writer "$unknown_marker" >/dev/null 2>&1
check_eq "b: absent exit code is unknown" unknown "$(field "$unknown_marker" status)"
if grep -Fq '"status":"pass"' "$unknown_marker"; then
    fail "b: an unmeasured run claimed a green status"
else
    pass "b: an unmeasured run is never green"
fi

# --------------------------------------------------------------------------
# (c) atomicity
# --------------------------------------------------------------------------
atomic_dir=$SCRATCH/atomic
mkdir -p "$atomic_dir"
atomic_marker=$atomic_dir/test-status.json
seed='{"status":"fail","rc":9}'
printf '%s\n' "$seed" > "$atomic_marker"

# A tight reader records every state it can observe while the writer rewrites
# the marker. With an atomic rename each observation is a complete document;
# a truncate-and-write would expose partial JSON.
observed=$atomic_dir/observed
stop=$atomic_dir/stop
: > "$observed"
(
    while [ ! -e "$stop" ]; do
        cat "$atomic_marker" 2>/dev/null >> "$observed"
        printf '\n---\n' >> "$observed"
    done
) &
reader=$!
i=0
while [ "$i" -lt 40 ]; do
    i=$((i + 1))
    run_writer "$atomic_marker" "TEST_RC=$((i % 2))" >/dev/null 2>&1
done
: > "$stop"
wait "$reader"

bad_states=$(awk 'BEGIN { RS="\n---\n"; bad=0 }
    { gsub(/\n+$/, ""); if (length($0) && substr($0, length($0), 1) != "}") bad++ }
    END { print bad }' "$observed")
check_eq "c: every state a reader observed was a complete document" 0 "$bad_states"
if grep -q '"status"' "$observed"; then
    pass "c: the reader actually observed the marker"
else
    fail "c: the reader observed nothing (test would be vacuous)"
fi

# Abort just before the rename: the previous marker must survive intact and
# the temp file must be cleaned up (EXIT trap), never left as partial JSON.
abort_dir=$SCRATCH/abort
mkdir -p "$abort_dir"
abort_marker=$abort_dir/test-status.json
printf '%s\n' "$seed" > "$abort_marker"
cat > "$SCRATCH/no-rename.sh" <<'EOF'
mv() { return 127; }
EOF
if BASH_ENV=$SCRATCH/no-rename.sh REPO_ROOT="$REPO_ROOT" BUILD_DIR="$fake_build" \
        TEST_RC=0 bash "$WRITER" "$abort_marker" >/dev/null 2>&1; then
    fail "c: writer reported success when the rename failed"
else
    pass "c: writer reports failure when the rename fails"
fi
check_eq "c: an aborted write leaves the previous marker intact" "$seed" "$(cat "$abort_marker")"
leftovers=$(find "$abort_dir" -maxdepth 1 -name '.test-status.*' | wc -l)
check_eq "c: an aborted write leaves no temp file behind" 0 "$leftovers"
leftovers=$(find "$atomic_dir" -maxdepth 1 -name '.test-status.*' | wc -l)
check_eq "c: completed writes leave no temp file behind" 0 "$leftovers"

# --------------------------------------------------------------------------
# (d) the probe reads exactly the fields the writer emits
# --------------------------------------------------------------------------
if [ -f "$PROBE" ]; then
    for needle in 'marker_field(body, "git_rev")' 'marker_field(body, "lib_sha256")' \
                  '\"status\":\"pass\"' 'artifact_sha256(lib_path)'; do
        if grep -Fq "$needle" "$PROBE"; then
            pass "d: probe validates '$needle'"
        else
            fail "d: probe does not validate '$needle'"
        fi
    done
    if grep -Fq '"git_rev":"' "$pass_marker" 2>/dev/null || [ -z "$git_rev" ]; then
        pass "d: the marker carries the probe's git_rev field"
    else
        fail "d: the marker is missing the probe's git_rev field"
    fi
    if grep -Fq '"lib_sha256":"' "$pass_marker"; then
        pass "d: the marker carries the probe's lib_sha256 field"
    else
        fail "d: the marker is missing the probe's lib_sha256 field"
    fi
else
    fail "d: probe source not found: $PROBE"
fi

# --------------------------------------------------------------------------
printf '\n%s: %d failure(s)\n' "$(basename "$0")" "$failures"
[ "$failures" -eq 0 ]
