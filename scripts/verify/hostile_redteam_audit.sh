#!/usr/bin/env bash
# scripts/verify/hostile_redteam_audit.sh
#
# Plan 30 §11.6 - hostile pre-release red-team audit gate (RT-1..RT-8).
#
#   RT-1  clamped assertions / hardcoded score floors
#   RT-2  stale 22:00 sleep zone / local_hour_24 = 14
#   RT-3  raw fork() in the tournament or the daemon
#   RT-4  global -mavx2 in the top-level Makefile / CMakeLists.txt
#   RT-5  secret-looking strings in source/config/plans
#   RT-6  R19 ELF crypto gate + reproducibility  (binary: test_r19_elf_gate)
#   RT-7  entropy ratchet, zero built-only wave modules (binary: test_entropy_ratchet)
#   RT-8  full seeded mutation recall (modelled + real corpus, 0 FP)
#         + zero CompileBindings="False" (binary: test_seeded_mutation_recall)
#
# A pattern hit is RED.  A check whose binary / source path does not exist is
# NODATA:<reason> and counts as NOT passed - never a silent pass (Law 3).
# Uses ripgrep when present, else grep -rE.
#
# Usage: scripts/verify/hostile_redteam_audit.sh [--root DIR] [--scanner auto|rg|grep]
#                                                 [--build-dir DIR] [--bin-cwd DIR]
#                                                 [--timeout S] [--json]
# Exit: 0 all passed, 1 RED, 2 NODATA only (not passed), 3 usage.
#
# --build-dir points the RT-6/7/8 binaries at a private build directory (the
# repo law forbids building in the shared build/); it defaults to build.
#
# --json writes one JSON document on stdout (human lines go to stderr):
#   {"schema":"hostile_redteam_audit.v2","hostile_redteam_exit":N,
#    "status":"PASS|RED|NODATA","pass":N,"red":N,"nodata":N,
#    "rt_failures":[{"leg":"RT-4","status":"RED","detail":"..."},...],
#    "legs":{"RT-1":{"status":"PASS","detail":""},...},
#    "checks":[{"status":"...","check":"...","detail":"..."},...]}
# hostile_redteam_exit is exactly the process exit code, and rt_failures lists
# every leg that is not a PASS (RED *and* NODATA: an unproven leg is not a pass).

set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
SCANNER="auto"
BUILD_DIR="build"
BIN_CWD=""
# The R19 reproducibility leg may compile two full trees (its own per-build
# timeout is 1800s), so 300s would fail a healthy run.
BIN_TIMEOUT=2400
JSON=0

usage() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"; }

while (($# > 0)); do
    case "$1" in
        --root)      ROOT=${2:?--root needs a value}; shift 2 ;;
        --scanner)   SCANNER=${2:?--scanner needs a value}; shift 2 ;;
        --build-dir) BUILD_DIR=${2:?--build-dir needs a value}; shift 2 ;;
        --bin-cwd)   BIN_CWD=${2:?--bin-cwd needs a value}; shift 2 ;;
        --timeout)   BIN_TIMEOUT=${2:?--timeout needs a value}; shift 2 ;;
        --json)      JSON=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) echo "hostile_redteam_audit: unknown argument: $1" >&2; usage >&2; exit 3 ;;
    esac
done

case "$ROOT" in /*) ;; *) ROOT=$(cd "$ROOT" && pwd) ;; esac
[[ -d "$ROOT" ]] || { echo "hostile_redteam_audit: root not a directory: $ROOT" >&2; exit 3; }

case "$SCANNER" in
    auto) if command -v rg >/dev/null 2>&1; then SCANNER=rg; else SCANNER=grep; fi ;;
    rg)   command -v rg >/dev/null 2>&1 || { echo "hostile_redteam_audit: rg not found" >&2; exit 3; } ;;
    grep) ;;
    *) echo "hostile_redteam_audit: bad scanner: $SCANNER" >&2; exit 3 ;;
esac

# --json is rendered with jq; without it the document cannot be emitted, so
# refuse up front instead of printing a half-written one at the end.
if ((JSON)) && ! command -v jq >/dev/null 2>&1; then
    echo "hostile_redteam_audit: --json needs jq" >&2
    exit 3
fi

mkdir -p /tmp/opencode
SCRATCH=$(mktemp -d /tmp/opencode/hostile_redteam.XXXXXX) || exit 3
trap 'rm -rf "$SCRATCH"' EXIT
BIN_CWD=${BIN_CWD:-$SCRATCH/bin-cwd}
mkdir -p "$BIN_CWD"

RED_COUNT=0
NODATA_COUNT=0
PASS_COUNT=0
RESULTS=()

say()  { if ((JSON == 0)); then printf '%s\n' "$*"; else printf '%s\n' "$*" >&2; fi; }
pass() { PASS_COUNT=$((PASS_COUNT + 1)); RESULTS+=("PASS|$1|"); say "[$1] PASS"; }
red()  { RED_COUNT=$((RED_COUNT + 1)); RESULTS+=("RED|$1|$2"); say "[$1] RED:$2"; }
nodata() { NODATA_COUNT=$((NODATA_COUNT + 1)); RESULTS+=("NODATA|$1|$2"); say "[$1] NODATA:$2"; }

# Per-check hit filters.  A hit line is not a finding when it is a negative
# control of a detector (a test that asserts the linter rejects a literal) or a
# documented non-secret fixture.  SCAN_ALLOW removes the fixture text and
# re-tests the pattern, so any *other* bad token on the same line stays RED.
declare -A SCAN_ALLOW=(
    [RT-1]='LintClaim\("[^"]*"\)|"[^"]*(RenderFps[[:space:]]*=[[:space:]]*60\.0|ssim[[:space:]]*=[[:space:]]*0\.996|std::min\([^"]*cap[^"]*\)[[:space:]]*<=)[^"]*"'
    [RT-5]='ghp_secretToken123456|sk-live-secret-key-9999|sk-lookup-unavailable'
)
# Comment lines mention fork()/secrets without calling or leaking anything.
# RT-1 is a code-shape hunt: a clamped assertion quoted in a comment is not an
# assertion.  RT-5 deliberately keeps comments: a secret pasted in a comment is
# still a leak.
declare -A SCAN_EXCLUDE=(
    [RT-1]='^[^:]+:[0-9]+:[[:space:]]*(/\*|\*/|\*[[:space:]]|//)'
    [RT-3]='(^|:)[0-9]+:[[:space:]]*(\*|//|/\*)'
)

# Binary-leg contracts.  rc=0 alone is not a pass: the binary must print its
# own PASS marker (so a binary replaced by /bin/true, or one that exits 0 after
# skipping its work, is RED, never a silent pass).  A leg that legitimately
# reports NODATA internally (R19 repro leg with no two-tree proof) is typed
# NODATA here instead of being promoted by its exit code (Law 3).
declare -A BIN_MARK=(
    [RT-6]='TEST_R19_ELF_GATE_PASS:'
    [RT-7]='test_entropy_ratchet: PASS'
    # The counts are the binary's own totals (12 modelled mutants + the real
    # source-level corpus), so they grow when the corpus grows.  The binary
    # asserts killed==reachable and reachable>=20 before exiting 0
    # (tests/test_seeded_mutation_recall.cpp), so the marker pins the shape and
    # a zero false-positive count instead of a transcribed total.
    [RT-8]='TEST_SEEDED_MUTATION_RECALL_PASS killed=[0-9]+/[0-9]+ fp=0'
)
declare -A BIN_NODATA=(
    [RT-6]='(^NODATA:|REPRO_VERDICT:NODATA)'
)

# scan <id> <pattern> <paths...>
scan() {
    local id=$1 pat=$2; shift 2
    local hits="" out p missing=0
    for p in "$@"; do
        if [[ ! -e "$ROOT/$p" ]]; then
            missing=1
            continue
        fi
        if [[ "$SCANNER" == rg ]]; then
            # Same generated-dir exclusions as the grep branch: the C# tree keeps
            # bin/ and obj/ next to the sources and they are not in .gitignore.
            out=$(rg -n --no-heading --color never \
                       --glob '!**/.git/**' --glob '!**/build/**' --glob '!**/obj/**' \
                       --glob '!**/bin/**' --glob '!**/node_modules/**' \
                       -e "$pat" "$ROOT/$p" 2>/dev/null || true)
        else
            out=$(grep -rInE --exclude-dir=.git --exclude-dir=build --exclude-dir=obj \
                       --exclude-dir=bin --exclude-dir=node_modules -e "$pat" "$ROOT/$p" 2>/dev/null || true)
        fi
        if [[ -n "$out" ]]; then hits+="$out"$'\n'; fi
    done
    local ex=${SCAN_EXCLUDE[$id]:-} al=${SCAN_ALLOW[$id]:-}
    if [[ -n "$hits" && -n "$ex" ]]; then
        hits=$(grep -vE -e "$ex" <<< "$hits" || true)
    fi
    if [[ -n "$hits" && -n "$al" ]]; then
        hits=$(sed -E "s/$al//g" <<< "$hits" | grep -E -e "$pat" || true)
    fi
    if [[ -n "$hits" ]]; then
        local n
        n=$(awk 'NF { n++ } END { print n + 0 }' <<< "$hits")
        red "$id" "$n match(es); first: $(head -1 <<< "$hits")"
        if ((JSON == 0)); then
            head -10 <<< "$hits" | sed 's/^/    /'
            ((n > 10)) && say "    ... $((n - 10)) more"
        fi
        return
    fi
    if ((missing == ${#@})); then
        nodata "$id" "all-paths-missing"
        return
    fi
    # A path that exists but holds no non-empty file is not evidence: scanning
    # an empty directory (or a zero-byte source) can never prove a pattern
    # absent.  Count real input before a clean scan may pass.
    local evidence=0
    for p in "$@"; do
        if [[ -f "$ROOT/$p" ]]; then
            [[ -s "$ROOT/$p" ]] && evidence=$((evidence + 1))
        elif [[ -d "$ROOT/$p" ]]; then
            if find "$ROOT/$p" -type f -size +0c \
                   ! -path '*/.git/*' ! -path '*/build/*' ! -path '*/obj/*' \
                   ! -path '*/bin/*' ! -path '*/node_modules/*' \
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
        # at least one path was missing: the check is only partial -> not a pass
        nodata "$id" "path-missing; scanned subset clean"
        return
    fi
    pass "$id"
}

# run_bin <id> <binary> [args...]   (binary is relative to ROOT or absolute)
run_bin() {
    local id=$1 bin=$2; shift 2
    local path
    case "$bin" in
        /*) path=$bin ;;
        *)  path=$ROOT/$bin ;;
    esac
    if [[ ! -x "$path" ]]; then
        nodata "$id" "binary-missing:$bin"
        return
    fi
    local out rc cwd=$BIN_CWD
    # The seeded-mutation binary locates the repository by walking up from the
    # process cwd (find_repo_root in tests/test_seeded_mutation_recall.cpp); a
    # scratch bin-cwd would starve its real source-level corpus into
    # NODATA:repo-root-not-found.  RT-8 therefore runs from the repo root.
    [[ "$id" == RT-8 ]] && cwd=$ROOT
    out=$(cd "$cwd" && timeout "$BIN_TIMEOUT" "$path" "$@" 2>&1)
    rc=$?
    if ((rc == 0)); then
        local nod=${BIN_NODATA[$id]:-} mark=${BIN_MARK[$id]:-}
        if [[ -n "$nod" ]] && grep -qE -e "$nod" <<< "$out"; then
            nodata "$id" "binary-reported-nodata:$(grep -m1 -E -e "$nod" <<< "$out" | tr '\n' ' ' | cut -c1-240)"
        elif [[ -n "$mark" ]] && ! grep -qE -e "$mark" <<< "$out"; then
            red "$id" "rc=0-but-pass-marker-absent:/$mark/:$bin"
        else
            pass "$id"
        fi
    elif ((rc == 124)); then
        red "$id" "timeout:${BIN_TIMEOUT}s:$bin"
    else
        red "$id" "rc=$rc:$bin:$(tail -3 <<< "$out" | tr '\n' ' ' | cut -c1-300)"
    fi
}

say "HOSTILE_REDTEAM_AUDIT root=$ROOT scanner=$SCANNER"

# RT-1 clamped assertions & hardcoded score/metric floors
scan RT-1 \
    'RenderFps[[:space:]]*=[[:space:]]*60\.0|ssim[[:space:]]*=[[:space:]]*0\.996|GetHashCode\(\).*ED25519|std::min\(.*cap.*\)[[:space:]]*<=' \
    src gui tests

# RT-2 stale 22:00 sleep zone / local_hour_24 = 14
scan RT-2 \
    'local_hour_24[[:space:]]*=[[:space:]]*14|quiet_hours_start[[:space:]]*=[[:space:]]*22|local_hour_24[[:space:]]*>=[[:space:]]*22' \
    include src config

# RT-3 raw fork() inside the multithreaded daemon or tournament.
# (\b before "::" can never match a real call such as `pid = ::fork();`, so the
# old pattern was vacuous; match any unqualified or qualified fork call and
# drop comment lines.)
scan RT-3 '(^|[^[:alnum:]_])fork[[:space:]]*\(' src/control/tournament.cpp src/surfaces/cyberd.cpp

# RT-4 global -mavx2 in the top-level build definitions
scan RT-4 '-mavx2' Makefile CMakeLists.txt

# RT-5 secret leaks / state.vscdb auth-key reads.  The prefixed forms mirror
# the repo's own kSecretPrefixes (src/license/license_spinout.cpp): a bare
# sk-[alnum] run misses sk-proj-..., sk-ant-..., sk_live_... and friends.
scan RT-5 \
    'sk-[A-Za-z0-9]{16,}|sk_(live|test)_[A-Za-z0-9]{16,}|sk-(proj|ant)-[A-Za-z0-9_-]{16,}|subq_[A-Za-z0-9]{16,}|Bearer [A-Za-z0-9._-]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|xox[bpsa]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,}' \
    src include config plans

# RT-6 R19 ELF crypto gate & bit-for-bit reproducible builds.
# The flag is part of the plan's interface, but tests/test_r19_elf_gate.cpp
# main() ignores argv ((void)argc at line 1052): the binary always runs the
# matcher differential, the fixture TU, the ELF scan and the repro leg.  It is
# kept so the invocation matches plan 30 §11.6; the leg's evidence is the
# binary's own PASS marker plus its absence of NODATA.
run_bin RT-6 "$BUILD_DIR/test_r19_elf_gate" --verify-repro-and-zero-nist-symbols

# RT-7 entropy ratchet (U20).  The fixture suite is the ratchet's real check:
# it plants a built-only module, requires the ratchet to refuse it, and
# requires wiring a caller to drop built_only_module_count to zero.
# NOTE: --require-zero-built-only-waves is NOT implemented by the binary:
# main() rejects an unknown --flag with usage and rc=2
# (tests/test_entropy_ratchet.cpp:604-613), so passing it would be RED without
# running anything useful.  The no-arg fixture suite is the real check; the
# repo-level built_only_module_count is measured by G13's entropy.json leg.
run_bin RT-7 "$BUILD_DIR/test_entropy_ratchet"

# RT-8 12/12 seeded mutation recall (0 FP) + no CompileBindings="False"
run_bin RT-8 "$BUILD_DIR/test_seeded_mutation_recall"
scan RT-8b 'CompileBindings="False"' gui/avalonia

STATUS=PASS
((RED_COUNT > 0)) && STATUS=RED
((RED_COUNT == 0 && NODATA_COUNT > 0)) && STATUS=NODATA
# The process exit code and the JSON's hostile_redteam_exit are one value.
EXIT_CODE=0
if ((RED_COUNT > 0)); then EXIT_CODE=1; elif ((NODATA_COUNT > 0)); then EXIT_CODE=2; fi
say "HOSTILE_REDTEAM_AUDIT: pass=$PASS_COUNT red=$RED_COUNT nodata=$NODATA_COUNT status=$STATUS exit=$EXIT_CODE"

if ((JSON)); then
    if ((${#RESULTS[@]} > 0)); then
        checks=$(printf '%s\n' "${RESULTS[@]}" \
            | jq -R 'split("|") | {status:.[0],check:.[1],detail:(.[2:] | join("|"))}' \
            | jq -s .)
    else
        checks='[]'
    fi
    jq -n --argjson exit_code "$EXIT_CODE" --arg status "$STATUS" \
        --argjson pass "$PASS_COUNT" --argjson red "$RED_COUNT" --argjson nodata "$NODATA_COUNT" \
        --argjson checks "$checks" \
        '{schema:"hostile_redteam_audit.v2",
          hostile_redteam_exit:$exit_code, status:$status,
          pass:$pass, red:$red, nodata:$nodata,
          rt_failures:($checks | map(select(.status != "PASS"))
                                | map({leg:.check, status:.status, detail:.detail})),
          legs:($checks | map({key:.check, value:{status:.status, detail:.detail}})
                          | from_entries),
          checks:$checks}'
fi

((EXIT_CODE == 0)) && say "HOSTILE_REDTEAM_AUDIT_PASS"
exit "$EXIT_CODE"
