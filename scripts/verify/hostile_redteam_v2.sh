#!/usr/bin/env bash
# scripts/verify/hostile_redteam_v2.sh
#
# Plan 31 Wave 15 L15.3 - Hostile Pre-Release Red-Team Gate v2
# (Anti-Smokescreen Rule 6, CW_31_44..50, Appendix N.2).
#
# Legs (RT-V2-1..5 are the plan's Appendix N.2 set):
#   RT-V2-1  zero *global* -mavx2/-mfma in baseline CFLAGS/CXXFLAGS
#            (per-target / per-function flags are allowed)
#   RT-V2-2  zero raw fork() calls in src/.  Comments and string/char/raw
#            literals are stripped before matching, so a `fork();` quoted as
#            fixture or diagnostic *data* is not a call while a real call
#            stays RED.  Exclusion: none is active unless
#            the Plan 31-sanctioned CLI-only gate runner src/cli/certify_v1.cpp
#            exists (fork for a sandboxed child, never in the daemon); the run
#            prints the active exclusion list, and a missing excluded path is
#            never silently treated as excluded.
#   RT-V2-3  zero assert(true)/assert(1)/assert(std::min(...)) smokescreens
#            in tests/ code (comments and string/char literals are stripped:
#            a detector test that embeds `assert(true);` as fixture *data* is
#            not a tautology assertion; a bare statement stays RED)
#   RT-V2-4  zero leaked API keys / secrets in tracked source, plans and
#            scripts (documented non-secret fixtures are stripped and the
#            remainder is re-tested, so a real leak on the same line stays RED)
#   RT-V2-5  built-only-module ratchet: ./build/test_entropy_ratchet must PASS
#            when present, else NODATA:test_entropy_ratchet-missing
#   RT-V2-6  stale sleep-zone / hardcoded local hour (carried from the Plan 30
#            RT-2 audit as the non-vacuity anchor; include/ src/ config/)
#   RT-V2-7  contracts registry: ./build/cyber contracts verify must report
#            ok=true with passed==total (typed NODATA when the binary or a
#            contract probe runner is absent, RED on a real registry failure).
#            Prerequisite: the probe runners named by the registry must exist
#            in the repository's default `build/` (classify_cutwire_probe
#            reconciles against build/<binary>, not a private --build-dir).
#            Build them before the gate, e.g.
#              make build/cyber build/test_fleet_supervisor build/test_p31_e2e_v2_release
#            (or a full `make test`).  Exit 3 from contracts verify is a
#            NODATA-only verdict and is reported as NODATA, never RED.
#
# A pattern hit is RED.  A check whose path or binary does not exist is
# NODATA:<reason> and counts as NOT passed - never a silent pass (Law 3).
# Comment-only lines are ignored for code-shape legs; secrets are kept in
# comments because a secret pasted in a comment is still a leak, but every
# secret-shaped match is REDACTED in the report (prefix kept, tail removed).
#
# Deterministic: hits are sorted with LC_ALL=C, no timestamps, no random
# scratch path is printed.  No network access.
#
# Usage: hostile_redteam_v2.sh [--root DIR] [--build-dir DIR] [--strict|--advisory]
#                              [--scanner auto|rg|grep] [--timeout S] [--help]
# Exit:  0 only when every check is PASS; 1 any RED; 2 no RED but any NODATA.
#        --strict is the default and is accepted for compatibility;
#        --advisory restores the old always-0 report mode.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
BUILD_DIR="build"
# Strict by default: exit 0 only when every check is PASS (Plan 31 L15.3).
STRICT=1
SCANNER="auto"
TIMEOUT=300

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

while (($# > 0)); do
    case "$1" in
        --root)      ROOT=${2:?--root needs a value}; shift 2 ;;
        --build-dir) BUILD_DIR=${2:?--build-dir needs a value}; shift 2 ;;
        --strict)    STRICT=1; shift ;;
        --advisory)  STRICT=0; shift ;;
        --scanner)   SCANNER=${2:?--scanner needs a value}; shift 2 ;;
        --timeout)   TIMEOUT=${2:?--timeout needs a value}; shift 2 ;;
        --help|-h)   usage; exit 0 ;;
        *) echo "hostile_redteam_v2: unknown argument: $1" >&2; usage >&2; exit 3 ;;
    esac
done

ROOT=$(cd "$ROOT" && pwd)
[[ -d "$ROOT" ]] || { echo "hostile_redteam_v2: root not a directory: $ROOT" >&2; exit 3; }

case "$SCANNER" in
    auto) if command -v rg >/dev/null 2>&1; then SCANNER=rg; else SCANNER=grep; fi ;;
    rg)   command -v rg >/dev/null 2>&1 || { echo "hostile_redteam_v2: rg not found" >&2; exit 3; } ;;
    grep) ;;
    *) echo "hostile_redteam_v2: bad scanner: $SCANNER" >&2; exit 3 ;;
esac

mkdir -p /tmp/opencode
SCRATCH=$(mktemp -d /tmp/opencode/p31l153_rt2.XXXXXX)
trap 'rm -rf "$SCRATCH"' EXIT
OUT="$SCRATCH/hits"
mkdir -p "$OUT"

RED=0
NODATA=0
PASS=0

# RT-V2-2 exclusion list.  The Plan 31 contract allows exactly one documented
# CLI-only gate runner to fork (a sandboxed child, never the daemon):
# src/cli/certify_v1.cpp.  An exclusion is active only while the file exists;
# the active list is printed on every run so an exclusion can never be silent.
FORK_EXCLUDED_CANDIDATES=(src/cli/certify_v1.cpp)
FORK_EXCLUDED_ACTIVE=()
for _ex in "${FORK_EXCLUDED_CANDIDATES[@]}"; do
    [[ -f "$ROOT/$_ex" ]] && FORK_EXCLUDED_ACTIVE+=("$_ex")
done
unset _ex

say() { printf '%s\n' "$*"; }
red() { RED=$((RED + 1)); say "[$1] RED:$2"; }
nodata() { NODATA=$((NODATA + 1)); say "[$1] NODATA:$2"; }
pass() { PASS=$((PASS + 1)); say "[$1] PASS"; }

# A report must never echo a live secret.  Keep the shape prefix, drop the tail.
redact() {
    sed -E \
        -e 's/(sk-)[A-Za-z0-9._-]{4,}/\1<redacted>/g' \
        -e 's/(subq_)[A-Za-z0-9._-]{4,}/\1<redacted>/g' \
        -e 's/(ghp_)[A-Za-z0-9._-]{4,}/\1<redacted>/g' \
        -e 's/(AKIA)[0-9A-Z]{4,}/\1<redacted>/g' \
        -e 's/(Bearer)[[:space:]]+[A-Za-z0-9._-]{4,}/\1 <redacted>/g'
}

# Drop comment-only lines for code-shape legs (RT-V2-4 keeps everything).
filter_comments() {
    awk '{ line = $0; sub(/^.*:[0-9]+:/, "", line)
           if (line ~ /^[ \t]*(\/\/|\/\*|\*)/) next
           print }'
}

# RT-V2-2 / RT-V2-3: strip comments and string/char literals from each hit
# line, keeping the file:line: prefix; the caller re-tests the pattern on what
# is left.  The stripper is C++-aware and carries state across lines (within a
# file): // line comments, /* ... */ block comments, "..." strings with
# backslash escapes, char literals (a digit separator such as 1'000'000 is not
# a char literal), and raw strings R"delim(...)delim" (also u8R/uR/UR/LR).
# Reset at a file boundary so an unterminated construct in one file can never
# swallow the next.
#   - RT-V2-2: a `fork(` inside a fixture/diagnostic literal is data, not a
#     call; a real call in code survives and stays RED.
#   - RT-V2-3: a detector test legitimately embeds `assert(true);` as *data*;
#     a bare `assert(true);` statement in ordinary test code stays RED.
strip_code() {
    awk '
    function strip(line,   out, i, n, c, d, ch, prev, j, delim, found) {
        out = ""; i = 1; n = length(line)
        while (i <= n) {
            c = substr(line, i, 1); d = substr(line, i + 1, 1)
            if (blk) {                       # inside a block comment
                if (c == "*" && d == "/") { blk = 0; i += 2 } else { i++ }
                continue
            }
            if (st == 1) {                   # normal string
                if (c == "\\") { i += 2; continue }
                if (c == "\"") st = 0
                i++; continue
            }
            if (st == 2) {                   # char literal
                if (c == "\\") { i += 2; continue }
                if (c == "\047") st = 0
                i++; continue
            }
            if (st == 3) {                   # raw string R"delim(...)delim"
                if (c == ")" && substr(line, i + 1, length(rawdelim) + 1) == rawdelim "\"") {
                    i += length(rawdelim) + 2; st = 0; continue
                }
                i++; continue
            }
            # st == 0: ordinary code
            if (c == "/" && d == "/") break
            if (c == "/" && d == "*") { blk = 1; i += 2; continue }
            if (c == "\"") { st = 1; i++; continue }
            if (c == "R" && d == "\"") {
                j = i + 2; delim = ""; found = 0
                while (j <= n) {
                    ch = substr(line, j, 1)
                    if (ch == "(") { found = 1; break }
                    delim = delim ch; j++
                }
                if (found) { rawdelim = delim; st = 3; i = j + 1; continue }
                out = out c; i++; continue
            }
            if (c == "\047") {
                prev = (i > 1) ? substr(line, i - 1, 1) : ""
                if (prev ~ /[0-9A-Fa-f]/ && d ~ /[0-9A-Fa-f]/) { out = out c; i++; continue }
                st = 2; i++; continue
            }
            out = out c; i++
        }
        return out
    }
    {
        line = $0; prefix = ""
        if (match(line, /^.*:[0-9]+:/)) { prefix = substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1) }
        fname = prefix; sub(/:[0-9]+:$/, "", fname)
        if (fname != lastfile) { blk = 0; st = 0; rawdelim = ""; lastfile = fname }
        # rg hands us only the matching lines, so a line that is a comment
        # continuation (leading `* ` or `*/`) has lost its opening `/*`.
        # Drop those; a `/* ... */ code` line is still processed so code after
        # the comment survives.
        if (st == 0 && blk == 0 && line ~ /^[ \t]*(\/\/|\*([ \t]|$))/) next
        print prefix strip(line)
    }'
}

print_hits() {
    local file=$1 id=${2:-}
    if [[ ! -s "$file" ]]; then return; fi
    if [[ "$id" == RT-V2-4 ]]; then
        head -10 "$file" | redact | sed 's/^/    /'
    else
        head -10 "$file" | sed 's/^/    /'
    fi
    local n
    n=$(grep -c . "$file" || true)
    if ((n > 10)); then say "    ... $((n - 10)) more"; fi
}

# check_scan <id> <pattern> <paths...>
check_scan() {
    local id=$1 pat=$2
    shift 2
    local raw="$OUT/$id.raw" sorted="$OUT/$id.sorted" final="$OUT/$id.final"
    : > "$raw"
    local p existing=0 missing=0
    for p in "$@"; do
        if [[ ! -e "$ROOT/$p" ]]; then missing=$((missing + 1)); continue; fi
        existing=$((existing + 1))
        if [[ "$SCANNER" == rg ]]; then
            rg -n --no-heading --color never \
               --glob '!**/.git/**' --glob '!**/build/**' --glob '!**/node_modules/**' \
               --glob '!**/target/**' --glob '!**/obj/**' --glob '!**/bin/**' \
               -e "$pat" "$ROOT/$p" >> "$raw" 2>/dev/null || true
        else
            grep -rInE --exclude-dir=.git --exclude-dir=build --exclude-dir=node_modules \
               --exclude-dir=target --exclude-dir=obj --exclude-dir=bin \
               -e "$pat" "$ROOT/$p" >> "$raw" 2>/dev/null || true
        fi
    done
    case "$id" in
        RT-V2-4) LC_ALL=C sort -u "$raw" > "$sorted" ;;
        # RT-V2-2: rg returns only matching lines, so stripping just those
        # loses the opening of a multi-line comment/raw string.  Re-read every
        # file that had a hit and strip it whole (stripping only removes text,
        # so this can never invent a match).  RT-V2-3 stays line-oriented.
        RT-V2-2)
            : > "$sorted"
            while IFS= read -r f; do
                [[ -f "$f" ]] || continue
                awk -v f="$f" '{ printf "%s:%d:%s\n", f, NR, $0 }' "$f"
            done < <(sed -E 's/:[0-9]+:.*$//' "$raw" | LC_ALL=C sort -u) \
                | strip_code | grep -E -e "$pat" | LC_ALL=C sort -u > "$sorted" || true
            ;;
        # Re-test the pattern on code with comments/strings removed: fixture
        # literals quoted as detector inputs are not assertions.
        RT-V2-3) strip_code < "$raw" | grep -E -e "$pat" | LC_ALL=C sort -u > "$sorted" || true ;;
        *)       filter_comments < "$raw" | LC_ALL=C sort -u > "$sorted" ;;
    esac
    if [[ "$id" == RT-V2-2 && ${#FORK_EXCLUDED_ACTIVE[@]} -gt 0 ]]; then
        local exargs=()
        for ex in "${FORK_EXCLUDED_ACTIVE[@]}"; do exargs+=(-e "/$ex:"); done
        grep -v "${exargs[@]}" "$sorted" > "$final" || true
    else
        cp "$sorted" "$final"
    fi
    if [[ "$id" == RT-V2-4 ]]; then
        # Strip the documented non-secret fixtures, then re-test the rest.
        local fx1 fx2 stripped
        fx1="ghp_""secretToken123456"
        fx2="sk-""live-secret-key-9999"
        stripped="$OUT/$id.stripped"
        sed -E "s/${fx1}//g; s/${fx2}//g" "$final" > "$stripped"
        grep -E -e "$pat" "$stripped" > "$final.retest" || true
        mv "$final.retest" "$final"
    fi

    if [[ -s "$final" ]]; then
        local n first
        n=$(grep -c . "$final" || true)
        first=$(head -1 "$final")
        [[ "$id" == RT-V2-4 ]] && first=$(printf '%s' "$first" | redact)
        red "$id" "$n match(es); first: $first"
        print_hits "$final" "$id"
        return
    fi
    if ((existing == 0)); then
        nodata "$id" "all-paths-missing"
        return
    fi
    # An existing path with no non-empty file is not evidence: an empty
    # directory cannot prove a pattern absent.  Count real input first.
    local evidence=0
    for p in "$@"; do
        if [[ -f "$ROOT/$p" ]]; then
            [[ -s "$ROOT/$p" ]] && evidence=$((evidence + 1))
        elif [[ -d "$ROOT/$p" ]]; then
            if find "$ROOT/$p" -type f -size +0c \
                   ! -path '*/.git/*' ! -path '*/build/*' ! -path '*/node_modules/*' \
                   ! -path '*/target/*' ! -path '*/obj/*' ! -path '*/bin/*' \
                   -print -quit 2>/dev/null | grep -q .; then
                evidence=$((evidence + 1))
            fi
        fi
    done
    if ((evidence == 0)); then
        nodata "$id" "nothing-scanned; existing paths hold no non-empty file"
        return
    fi
    if ((missing > 0)); then
        nodata "$id" "path-missing; scanned subset clean"
        return
    fi
    pass "$id"
}

# RT-V2-1: only *global* baseline flags are RED.  A per-target
# target_compile_options()/set_source_files_properties() flag is legitimate.
check_rt_v2_1() {
    local raw="$OUT/RT-V2-1.raw" defs=0 f
    : > "$raw"
    if [[ -f "$ROOT/Makefile" ]]; then
        # A zero-byte build definition declares nothing: it is not evidence.
        [[ -s "$ROOT/Makefile" ]] && defs=$((defs + 1))
        if [[ "$SCANNER" == rg ]]; then
            rg -n --no-heading --color never \
               -e '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*FLAGS[[:space:]]*(:|\?|\+)?=.*-m(avx2|fma)([[:space:]]|$)' \
               "$ROOT/Makefile" >> "$raw" 2>/dev/null || true
        else
            grep -nE \
               '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*FLAGS[[:space:]]*(:|\?|\+)?=.*-m(avx2|fma)([[:space:]]|$)' \
               "$ROOT/Makefile" >> "$raw" 2>/dev/null || true
        fi
    fi
    if [[ -f "$ROOT/CMakeLists.txt" ]]; then
        [[ -s "$ROOT/CMakeLists.txt" ]] && defs=$((defs + 1))
        if [[ "$SCANNER" == rg ]]; then
            rg -n --no-heading --color never \
               -e '^[[:space:]]*(set[[:space:]]*\([[:space:]]*CMAKE_(C|CXX)_FLAGS|add_compile_options\().*-m(avx2|fma)([[:space:]]|$)' \
               "$ROOT/CMakeLists.txt" >> "$raw" 2>/dev/null || true
        else
            grep -nE \
               '^[[:space:]]*(set[[:space:]]*\([[:space:]]*CMAKE_(C|CXX)_FLAGS|add_compile_options\().*-m(avx2|fma)([[:space:]]|$)' \
               "$ROOT/CMakeLists.txt" >> "$raw" 2>/dev/null || true
        fi
    fi
    LC_ALL=C sort -u "$raw" > "$OUT/RT-V2-1.final"
    if [[ -s "$OUT/RT-V2-1.final" ]]; then
        red "RT-V2-1" "global-mavx2-or-mfma-detected"
        print_hits "$OUT/RT-V2-1.final"
    elif ((defs == 0)); then
        nodata "RT-V2-1" "build-definition-missing-or-empty:Makefile,CMakeLists.txt"
    else
        pass "RT-V2-1"
    fi
}

# RT-V2-7: the contracts registry must verify itself through the shipped CLI.
# A missing binary (or a missing contract probe runner, which the CLI reports
# as an all-NODATA exit 3) is typed NODATA, never a pass; a real registry
# failure (exit 2) or a missing ok marker is RED.
check_rt_v2_7() {
    local bin="$ROOT/$BUILD_DIR/cyber" out rc total passed
    if [[ ! -e "$bin" ]]; then
        nodata "RT-V2-7" "missing-binary:$BUILD_DIR/cyber"
        return
    fi
    if [[ ! -x "$bin" ]]; then
        nodata "RT-V2-7" "not-executable:$BUILD_DIR/cyber"
        return
    fi
    if out=$(cd "$ROOT" && timeout --kill-after=15 "$TIMEOUT" "$bin" contracts verify 2>&1); then
        rc=0
    else
        rc=$?
    fi
    if ((rc == 124)); then
        red "RT-V2-7" "timeout:${TIMEOUT}s:contracts-verify"
        return
    fi
    if ((rc == 3)); then
        # Exit 3 is the CLI's NODATA-only verdict (cyber_cli.cpp: any_red ? 2 : 3):
        # every failure is a typed absence, never a RED.  The structural
        # reconciliation in classify_cutwire_probe() reads the repository's
        # default `build/` (contract_registry.cpp: root / "build" / binary), so a
        # private --build-dir does not satisfy it.  Name the missing runners and
        # the exact prerequisite instead of reporting a false RED gate.
        local nodata_bins
        nodata_bins=$(grep -oE 'missing-binary:[^;[:space:]]+' <<< "$out" \
                      | sed 's/^missing-binary://' | LC_ALL=C sort -u | tr '\n' ' ')
        if [[ -n "$nodata_bins" ]]; then
            nodata "RT-V2-7" "contract-runner-missing-in-build/:$nodata_bins(build first: make $(for b in $nodata_bins; do printf '%s ' "build/$b"; done))"
        else
            nodata "RT-V2-7" "contracts-verify-nodata:rc=3:$(tail -2 <<< "$out" | tr '\n' ' ')"
        fi
        return
    fi
    if ((rc != 0)); then
        red "RT-V2-7" "rc=$rc:contracts-verify:$(tail -2 <<< "$out" | tr '\n' ' ')"
        return
    fi
    if ! grep -q 'ok=true' <<< "$out"; then
        red "RT-V2-7" "rc=0-but-ok-marker-absent:contracts-verify"
        return
    fi
    total=$(grep -oE 'total=[0-9]+' <<< "$out" | head -1 | cut -d= -f2)
    passed=$(grep -oE 'passed=[0-9]+' <<< "$out" | head -1 | cut -d= -f2)
    if [[ -n "$total" && -n "$passed" && "$total" != "$passed" ]]; then
        red "RT-V2-7" "contracts-verify:passed=$passed-total=$total"
        return
    fi
    pass "RT-V2-7"
}

# RT-V2-5: the shipped ratchet binary is the authority.  The repo's binary
# rejects --require-zero-built-only with a usage error (tests/test_entropy_ratchet
# main()), so the no-argument fixture suite is run and its own PASS marker
# required - rc=0 alone is not a pass.
check_rt_v2_5() {
    local bin="$ROOT/$BUILD_DIR/test_entropy_ratchet" out rc
    if [[ ! -x "$bin" ]]; then
        nodata "RT-V2-5" "test_entropy_ratchet-missing"
        return
    fi
    if out=$(cd "$OUT" && timeout --kill-after=15 "$TIMEOUT" "$bin" 2>&1); then
        rc=0
    else
        rc=$?
    fi
    if ((rc == 124)); then
        red "RT-V2-5" "timeout:${TIMEOUT}s:test_entropy_ratchet"
    elif ((rc != 0)); then
        red "RT-V2-5" "rc=$rc:test_entropy_ratchet:$(tail -3 <<< "$out" | tr '\n' ' ')"
    elif ! grep -q 'test_entropy_ratchet: PASS' <<< "$out"; then
        red "RT-V2-5" "rc=0-but-pass-marker-absent:test_entropy_ratchet"
    else
        pass "RT-V2-5"
    fi
}

say "HOSTILE_REDTEAM_V2 root=$ROOT scanner=$SCANNER strict=$STRICT"

check_rt_v2_1
if ((${#FORK_EXCLUDED_ACTIVE[@]} > 0)); then
    say "RT-V2-2 exclusion active (documented CLI-only gate runner): ${FORK_EXCLUDED_ACTIVE[*]}"
else
    say "RT-V2-2 exclusion active: none (no documented CLI-only gate runner present)"
fi
check_scan RT-V2-2 '\b(::)?fork[[:space:]]*\(' src
check_scan RT-V2-3 'assert[[:space:]]*\([[:space:]]*(true|1|std::min\()' tests
check_scan RT-V2-4 \
    'sk-[A-Za-z0-9]{16,}|subq_[A-Za-z0-9]{16,}|Bearer [A-Za-z0-9._-]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}' \
    src include plans config scripts
check_rt_v2_5
check_scan RT-V2-6 \
    'local_hour_24[[:space:]]*=[[:space:]]*14|quiet_hours_start[[:space:]]*=[[:space:]]*22|local_hour_24[[:space:]]*>=[[:space:]]*22' \
    include src config
check_rt_v2_7

STATUS=PASS
((RED > 0)) && STATUS=RED
((RED == 0 && NODATA > 0)) && STATUS=NODATA
EXIT_CODE=0
if ((STRICT)); then
    if ((RED > 0)); then EXIT_CODE=1; elif ((NODATA > 0)); then EXIT_CODE=2; fi
fi
say "HOSTILE_REDTEAM_V2: pass=$PASS red=$RED nodata=$NODATA status=$STATUS strict=$STRICT exit=$EXIT_CODE"
if ((STRICT && EXIT_CODE == 0)); then say "HOSTILE_REDTEAM_V2_PASS"; fi
exit "$EXIT_CODE"
