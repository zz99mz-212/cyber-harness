#!/usr/bin/env bash
# scripts/verify/run_live_soak_and_3repos.sh
#
# Plan 31 Wave 15 L15.3 - live cyberd campaign runner and 3-external-repo
# harness for the Plan 31 G15/G16 bars:
#
#   --self        bounded live cyberd campaign on cyber-harness itself.
#                 Spawns ./build/cyberd --meta-once (default) or a
#                 bounded daemon pulse (--ticks N), with a private
#                 control DB, SPSC ring, goal store and meta ledger under
#                 the scratch root (--scratch / $CYBER_SOAK_SCRATCH, default
#                 /tmp/opencode).  The Plan 31 §13 G15 bar is enforced, not
#                 just reported: it requires >= 5 P6-sealed receipt.v2 lines
#                 (a P0..P5 progress line is not a seal) AND evidence of one
#                 W17 shadow-canary rc=42 cycle (a `restart_rc=42` /
#                 `daemon_exit rc=42` log line, or a stage upgrade receipt
#                 with exit_code 42 + swap_approved).  Any shortfall is a
#                 typed refusal (exit 2) - absence is never a PASS.
#
#                 --offline-synth (or CYBER_SOAK_OFFLINE_SYNTH=1) passes
#                 --offline-synth to cyberd, so the campaign seals through the
#                 deterministic offline synthesizer and needs no live model.
#
#                 A P6 seal is never counted from a regex alone.  The
#                 independent ledger (<repo>/.cyber/p6_independent_receipts
#                 .jsonl) is rewritten (truncated) by every cycle, so it can
#                 retain only the last cycle's receipts; therefore --cycles N
#                 runs N bounded campaigns and snapshots the ledger after each
#                 one that ends in a P6 line, and each snapshot is replayed by
#                 scripts/verify/verify_p6_ledger.py (canonical envelope digest,
#                 chain parent, Lamport order, producer != judge, one hns
#                 identity, and the HMAC when a key is available via
#                 --key-file / CYBER_OPERATOR_KEY_FILE).  The bar counts only
#                 verified snapshots; the daemon's own `sealed=1` log claims
#                 are reported separately, never counted as seals.
#
#                 Pollution: the run writes only inside its private scratch,
#                 its private HOME and <repo>/.cyber.  The repo root entry
#                 list and `git status --porcelain` must be unchanged (RED
#                 otherwise: that is attributable to this run).
#                 By default every run gets its OWN scratch parent
#                 (mktemp -d under $CYBER_SOAK_SCRATCH_PARENT, $TMPDIR or
#                 /tmp/opencode), so a change there is attributable and is
#                 RED:parent-dir-pollution.  When the operator pins a shared
#                 parent (--scratch / CYBER_SOAK_SCRATCH), or the repo's parent
#                 is outside this run's scratch, a change cannot be attributed
#                 to one process while lanes run in parallel: it is typed
#                 NODATA:parent-dir-changed-unattributed (exit 2), never a
#                 false RED and never a false PASS.
#
#                 --campaign-repo DIR runs the campaign against DIR (default
#                 the repo) so its .cyber ledger is private; --build-dir DIR is
#                 passed to cyberd (private build + its test-status.json);
#                 --upgrade-dir DIR overrides the W17 upgrade receipts dir.
#
#                 CYBER_SOAK_FIXTURE_DIR=<dir> is a TEST SEAM (never
#                 production evidence): it replaces the campaign with crafted
#                 receipts under <dir> so the accept/refuse logic can be
#                 proven without a run.  It is honoured only with --apply,
#                 <dir> must contain a FIXTURE marker, and every counted P6
#                 receipt must carry "fixture":true.  The G15 gate demotes any
#                 output containing SOAK_FIXTURE, so even a leaked override
#                 cannot certify.
#
#   --external-3  processes 3 LOCAL repos outside cyber-harness, each with a
#                 distinct ecosystem, selected by --repo-cpp/--repo-rust/
#                 --repo-py (defaults: local repos under ~/Documents/Github).
#                 For every repo it runs, bounded and memory-capped:
#                   (1) cyber workspace index --root <repo> --db <scratch>/<name>.db
#                         --max-seconds <index-seconds>
#                   (2) cyberd --pipeline-cycle --repo <scratch-mirror>
#                         --target <real source file> --symbol <real symbol>
#                         --db <scratch>/<name>_control.db --shm <scratch>/<name>.shm
#                         --allow-unsealed --no-research-phase [--offline-synth]
#                 The pipeline cycle runs against a scratch MIRROR of the repo
#                 (rsync copy under /tmp/opencode), because cyberd writes
#                 <repo>/.cyber and may rewrite the target: the external repo
#                 itself is never written (zero pollution).  Before/after the
#                 run its `git status --porcelain` (and HEAD) must be identical;
#                 a non-git repo is checked by file-list snapshot and reported
#                 as NODATA:not-a-git-repo.
#                 A repo path inside the cyber-harness worktree is refused
#                 (self-index protection).
#                 Per-repo results are captured verbatim (INDEX line, WORKSPACE
#                 line, pipeline_cycle line) and written as JSON to
#                 <scratch>/summary.jsonl.
#
#                 NOTE: `--max-cycles` is NOT a cyberd flag in this build
#                 (see `cyberd --help`); boundedness comes from
#                 `timeout --kill-after` plus the pipeline's own phase loop.
#
# Default mode is a read-only dry run: it prints the exact commands and the
# read-only dependency checks, and executes nothing.  --apply executes.
# Every executed command is bounded by `timeout --kill-after` and by
# scripts/verify/mem_capped.sh (CYBER_MEM_CAP_MIB=6144) and the script sets a
# hard `ulimit -v` ceiling.  rc=137 is SIGKILL and is NEVER assumed to be the
# memory cap: `timeout --kill-after` also SIGKILLs a command that ignored
# SIGTERM after the outer bound.  A 137 is typed as a timeout when the wall
# clock reached the bound, and as a memory-cap hit only with cgroup evidence
# (memory.events oom_kill>0, or memory.peak >= the cap).  Anything else is
# NODATA:untyped-sigkill - absence of evidence is never a pass.  The script
# itself never touches the network.
#
# Usage:
#   run_live_soak_and_3repos.sh [--self | --external-3] [--apply] [--strict]
#       [--timeout S] [--ticks N] [--target FILE] [--symbol NAME]
#       [--meta-cycles N] [--max-nodes N] [--index-seconds S] [--live]
#       [--offline-synth] [--cycles N] [--scratch DIR] [--build-dir DIR]
#       [--campaign-repo DIR] [--p6-ledger FILE] [--upgrade-dir DIR]
#       [--key-file FILE]
#       [--repo-cpp DIR] [--repo-rust DIR] [--repo-py DIR] [--selftest]
#       [--help]
#
# Env: CYBER_SOAK_TIMEOUT (default 900), CYBER_SOAK_INDEX_SECONDS (default 60),
#      CYBER_SOAK_SCRATCH (pinned shared scratch root; by default each run gets
#      its own mktemp dir under CYBER_SOAK_SCRATCH_PARENT, $TMPDIR or
#      /tmp/opencode), CYBER_SOAK_SCRATCH_PARENT (parent for that per-run dir),
#      CYBER_SOAK_HOME (sandboxed HOME), CYBER_SOAK_KEEP_HOME=1 to use the real
#      HOME, CYBER_MEM_CAP_MIB (default 6144), CYBER_SOAK_FIXTURE_DIR (test
#      seam for --self: crafted receipts; non-production, see --self above),
#      CYBER_SOAK_OFFLINE_SYNTH=1 (equivalent to --offline-synth),
#      CYBER_SOAK_CYCLES (default 5: bounded campaigns, one ledger snapshot
#      each), CYBER_SOAK_BUILD_DIR, CYBER_SOAK_REPO, CYBER_SOAK_P6_LEDGER,
#      CYBER_SOAK_UPGRADE_DIR, CYBER_OPERATOR_KEY_FILE (signs the P6 ledger),
#      CYBER_SOAK_SUBQ_READ_TIMEOUT_MS (default 240000; the per-read SubQ bound
#      exported as CYBER_SUBQ_READ_TIMEOUT_MS, enforced < the campaign timeout
#      so one stuck provider call cannot consume the whole budget),
#      CYBER_SOAK_CYBERD / CYBER_SOAK_CYBER (binary overrides, default
#      ./build/cyberd and ./build/cyber - for a lane's private build dir).
#
# Exit: 0 PASS / dry-run / every external repo documented (receipt or
#          NODATA/REFUSED); 1 RED; 2 NODATA under --strict; 3 usage.
#       --strict: --external-3 exits 2 unless every repo produced a full receipt
#       (any NODATA/REFUSED/PARTIAL repo makes it exit 2 instead of 0).
set -euo pipefail

# Lane OOM policy: hard virtual-memory ceiling for this process tree.  A
# command killed for it exits 137 and is reported as NODATA:memory-cap-hit.
ulimit -v 6291456 2>/dev/null || true

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

MODE="self"
APPLY=0
STRICT=0
SELFTEST=0
TIMEOUT=${CYBER_SOAK_TIMEOUT:-900}
INDEX_SECONDS=${CYBER_SOAK_INDEX_SECONDS:-60}
# Per-read SubQ bound exported to the daemon as CYBER_SUBQ_READ_TIMEOUT_MS.
# It must stay well below TIMEOUT: a stuck provider call then returns a typed
# ETransport and the retry/failover loop continues inside the campaign budget.
SUBQ_READ_TIMEOUT_MS=${CYBER_SOAK_SUBQ_READ_TIMEOUT_MS:-240000}
KILL_AFTER=15
# Evidence captured by run_bounded (cgroup scope of the bounded command).
RUN_ELAPSED=0
RUN_PEAK_BYTES=0
RUN_OOM_KILL=0
RUN_CGROUP=""
TICKS=0
META_CYCLES=1
MAX_NODES=8
TARGET="src/core/core.cpp"
SYMBOL="generate_ulid"
LIVE=0
OFFLINE_SYNTH=${CYBER_SOAK_OFFLINE_SYNTH:-0}
# Each bounded campaign leaves at most one cycle's receipts in the truncated
# independent ledger, so the >=5 seal bar needs >=5 campaigns (one snapshot
# each).  5 is the floor, not a shortcut: every campaign is a real cycle.
SELF_CYCLES=${CYBER_SOAK_CYCLES:-5}
BUILD_DIR_ARG=${CYBER_SOAK_BUILD_DIR:-}
CAMPAIGN_REPO=${CYBER_SOAK_REPO:-}
P6_LEDGER_OVERRIDE=${CYBER_SOAK_P6_LEDGER:-}
UPGRADE_DIR_OVERRIDE=${CYBER_SOAK_UPGRADE_DIR:-}
KEY_FILE=${CYBER_OPERATOR_KEY_FILE:-}
REPO_CPP=""
REPO_RUST=""
REPO_PY=""

# Sensible local defaults: small git repos under the operator's Github root
# with distinct ecosystems (C++/CMake, Rust, Python) and existing test trees.
# The operator can point at any other local repo (e.g. Anvil/Paneah/
# small_language) with the --repo-* flags.
GITHUB_ROOT="${CYBER_GITHUB_ROOT:-$HOME/Documents/Github}"
DEFAULT_REPO_CPP="$GITHUB_ROOT/Spectral-Stream-LLM-Engine-"
DEFAULT_REPO_RUST="$GITHUB_ROOT/hyperflare-inference"
DEFAULT_REPO_PY="$GITHUB_ROOT/g-worker-training"

SELF_SCRATCH_BASE="${CYBER_SOAK_SCRATCH:-}"
SCRATCH_EXPLICIT=0
SCRATCH_EXCLUSIVE=0
# Parent of the per-run scratch.  Prefer the operator's /tmp/opencode, then
# $TMPDIR, then /tmp.
SCRATCH_PARENT="${CYBER_SOAK_SCRATCH_PARENT:-${TMPDIR:-/tmp/opencode}}"
if [[ -n "$SELF_SCRATCH_BASE" ]]; then
    # Pinned by the operator: shared with other lanes, so pollution there
    # stays typed NODATA instead of being blamed on this run.
    SCRATCH_EXPLICIT=1
else
    SELF_SCRATCH_BASE=$SCRATCH_PARENT
fi
SELF_SCRATCH="$SELF_SCRATCH_BASE/p31l153_self"
EXT_SCRATCH="$SELF_SCRATCH_BASE/w2_l3r"
# Sandboxed HOME keeps a campaign from scanning or writing the operator's real
# home (history ingest, provider auth caches).  CYBER_SOAK_KEEP_HOME=1 opts out.
RUN_HOME="${CYBER_SOAK_HOME:-$SELF_SCRATCH_BASE/p31l153_home}"
KEEP_HOME="${CYBER_SOAK_KEEP_HOME:-0}"
# Independent ledger replay (chain, Lamport, producer != judge, HMAC).
P6_VERIFY="$SCRIPT_DIR/verify_p6_ledger.py"

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

while (($# > 0)); do
    case "$1" in
        --self)          MODE="self"; shift ;;
        --external-3)    MODE="external-3"; shift ;;
        --apply)         APPLY=1; shift ;;
        --strict)        STRICT=1; shift ;;
        --timeout)       TIMEOUT=${2:?--timeout needs a value}; shift 2 ;;
        --index-seconds) INDEX_SECONDS=${2:?--index-seconds needs a value}; shift 2 ;;
        --ticks)         TICKS=${2:?--ticks needs a value}; shift 2 ;;
        --target)        TARGET=${2:?--target needs a value}; shift 2 ;;
        --symbol)        SYMBOL=${2:?--symbol needs a value}; shift 2 ;;
        --meta-cycles)   META_CYCLES=${2:?--meta-cycles needs a value}; shift 2 ;;
        --max-nodes)     MAX_NODES=${2:?--max-nodes needs a value}; shift 2 ;;
        --live)          LIVE=1; shift ;;
        --offline-synth) OFFLINE_SYNTH=1; shift ;;
        --cycles)        SELF_CYCLES=${2:?--cycles needs a value}; shift 2 ;;
        --scratch)       SELF_SCRATCH_BASE=${2:?--scratch needs a value}
                         SCRATCH_EXPLICIT=1
                         SELF_SCRATCH="$SELF_SCRATCH_BASE/p31l153_self"
                         EXT_SCRATCH="$SELF_SCRATCH_BASE/w2_l3r"
                         RUN_HOME="${CYBER_SOAK_HOME:-$SELF_SCRATCH_BASE/p31l153_home}"
                         shift 2 ;;
        --build-dir)     BUILD_DIR_ARG=${2:?--build-dir needs a value}; shift 2 ;;
        --campaign-repo) CAMPAIGN_REPO=${2:?--campaign-repo needs a value}; shift 2 ;;
        --p6-ledger)     P6_LEDGER_OVERRIDE=${2:?--p6-ledger needs a value}; shift 2 ;;
        --upgrade-dir)   UPGRADE_DIR_OVERRIDE=${2:?--upgrade-dir needs a value}; shift 2 ;;
        --key-file)      KEY_FILE=${2:?--key-file needs a value}; shift 2 ;;
        --repo-cpp)      REPO_CPP=${2:?--repo-cpp needs a value}; shift 2 ;;
        --repo-rust)     REPO_RUST=${2:?--repo-rust needs a value}; shift 2 ;;
        --repo-py)       REPO_PY=${2:?--repo-py needs a value}; shift 2 ;;
        --selftest)      SELFTEST=1; shift ;;
        --help|-h)       usage; exit 0 ;;
        *) echo "run_live_soak_and_3repos: unknown argument: $1" >&2; usage >&2; exit 3 ;;
    esac
done

say() { printf '%s\n' "$*"; }
dry() { say "[dry-run] $*"; }

MEM_CAP="$ROOT/scripts/verify/mem_capped.sh"
[[ -x "$MEM_CAP" ]] || { say "NODATA:mem-cap-wrapper-missing:$MEM_CAP"; exit 2; }

# Binaries under test. Defaults are the shared ./build artifacts; a parallel
# lane can point at its private build dir without touching the shared one.
CYBERD_BIN="${CYBER_SOAK_CYBERD:-$ROOT/build/cyberd}"
CYBER_BIN="${CYBER_SOAK_CYBER:-$ROOT/build/cyber}"

# Deepest descendant cgroup that carries a real memory cap
# (memory.max != "max"), i.e. the transient scope mem_capped.sh creates via
# systemd-run.  Empty while none is visible yet.  The wrapper process itself
# stays in the caller's scope, so the process tree is walked (BFS) and the
# capped scope of a descendant is the one that belongs to this run.
capped_cgroup_of_tree() { # <root-pid>
    local -a queue=("$1") seen=()
    local best="" pid cg mx child
    while ((${#queue[@]} > 0)); do
        pid=${queue[0]}; queue=("${queue[@]:1}")
        case " ${seen[*]:-} " in *" $pid "*) continue ;; esac
        seen+=("$pid")
        cg=$(sed -n 's/^0:://p' "/proc/$pid/cgroup" 2>/dev/null | head -1)
        if [[ -n "$cg" ]]; then
            mx=$(cat "/sys/fs/cgroup$cg/memory.max" 2>/dev/null || echo max)
            if [[ "$mx" != "max" && -r "/sys/fs/cgroup$cg/memory.events" ]]; then
                best=$cg
            fi
        fi
        for child in $(cat "/proc/$pid/task/$pid/children" 2>/dev/null); do
            queue+=("$child")
        done
    done
    printf '%s' "$best"
}

# Fold one cgroup's memory counters into the RUN_* evidence (monotonic: keep
# the largest peak and oom_kill seen, even after the scope disappears).
cgroup_memory_read() { # <cgroup>
    local cg=$1 pk ok
    RUN_CGROUP=$cg
    if [[ -r "/sys/fs/cgroup$cg/memory.peak" ]]; then
        pk=$(cat "/sys/fs/cgroup$cg/memory.peak" 2>/dev/null || echo 0)
        if (( ${pk:-0} > RUN_PEAK_BYTES )); then RUN_PEAK_BYTES=$pk; fi
    fi
    if [[ -r "/sys/fs/cgroup$cg/memory.events" ]]; then
        ok=$(awk '$1 == "oom_kill" { print $2 }' "/sys/fs/cgroup$cg/memory.events" 2>/dev/null)
        if (( ${ok:-0} > RUN_OOM_KILL )); then RUN_OOM_KILL=${ok:-0}; fi
    fi
}

# Type a bounded command's exit.  rc=137 is ambiguous SIGKILL: `timeout
# --kill-after` KILLs a command that ignored SIGTERM after the outer bound,
# and the cgroup OOM killer also sends SIGKILL.  So a 137 is NEVER called a
# memory-cap hit without cgroup evidence (oom_kill>0, or memory.peak >= cap);
# a 137 whose wall clock reached the bound is a timeout; the rest is an
# explicitly untyped sigkill.  Prints "rc=N" for any other exit.
classify_bounded_rc() { # <rc> <elapsed_s> <limit_s> <label> <peak_bytes> <oom_kill> <cap_mib>
    local rc=$1 elapsed=$2 limit=$3 label=$4 peak=${5:-0} oom=${6:-0} cap_mib=${7:-0}
    local cap_bytes=$(( cap_mib * 1024 * 1024 ))
    local peak_mib=$(( peak / 1024 / 1024 ))
    if (( rc == 124 )); then
        printf 'NODATA:soak-timeout:%s:%ss\n' "$label" "$limit"
    elif (( rc == 137 )); then
        if (( oom > 0 )); then
            printf 'NODATA:memory-cap-hit:%s:oom_kill=%d:peak_mib=%d:cap_mib=%d\n' \
                "$label" "$oom" "$peak_mib" "$cap_mib"
        elif (( cap_bytes > 0 && peak >= cap_bytes )); then
            printf 'NODATA:memory-cap-hit:%s:peak_mib=%d:cap_mib=%d\n' \
                "$label" "$peak_mib" "$cap_mib"
        elif (( elapsed >= limit )); then
            printf 'NODATA:soak-timeout:%s:%ss:kill-after\n' "$label" "$elapsed"
        else
            printf 'NODATA:untyped-sigkill:%s:rc=137:elapsed=%ss:no-oom-evidence\n' \
                "$label" "$elapsed"
        fi
    else
        printf 'rc=%d\n' "$rc"
    fi
}

# Print one fully-bounded command line (dry run) or execute it under
# mem_capped.sh + timeout, capturing the log and the cgroup memory evidence
# in RUN_ELAPSED / RUN_PEAK_BYTES / RUN_OOM_KILL / RUN_CGROUP.
# Returns the command's rc.
run_bounded() {
    local log=$1
    shift
    # --kill-after guarantees boundedness even if the daemon ignores SIGTERM.
    local -a envp=( "CYBER_MEM_CAP_MIB=${CYBER_MEM_CAP_MIB:-6144}"
                    "CYBER_SUBQ_READ_TIMEOUT_MS=${SUBQ_READ_TIMEOUT_MS}" )
    if [[ "$KEEP_HOME" != 1 ]]; then envp+=( "HOME=$RUN_HOME" ); fi
    # An explicit operator key signs the P6 ledger even under the sandboxed
    # HOME, so the soak's seals carry a verifiable HMAC (never printed).
    if [[ -n "$KEY_FILE" ]]; then envp+=( "CYBER_OPERATOR_KEY_FILE=$KEY_FILE" ); fi
    local -a full=(env "${envp[@]}" "$MEM_CAP" timeout --kill-after="$KILL_AFTER" "$TIMEOUT" "$@")
    if ((APPLY)); then
        say "+ ${full[*]}"
        RUN_ELAPSED=0 RUN_PEAK_BYTES=0 RUN_OOM_KILL=0 RUN_CGROUP=""
        local started ended child rc cg
        started=$(date +%s)
        "${full[@]}" > "$log" 2>&1 &
        child=$!
        while kill -0 "$child" 2>/dev/null; do
            if [[ -z "$RUN_CGROUP" || ! -r "/sys/fs/cgroup$RUN_CGROUP/memory.events" ]]; then
                cg=$(capped_cgroup_of_tree "$child")
                [[ -n "$cg" ]] && cgroup_memory_read "$cg"
            else
                cgroup_memory_read "$RUN_CGROUP"
            fi
            sleep 0.2
        done
        if wait "$child"; then rc=0; else rc=$?; fi
        ended=$(date +%s)
        RUN_ELAPSED=$(( ended - started ))
        # One last read: the scope usually survives until systemd reaps it.
        if [[ -n "$RUN_CGROUP" && -r "/sys/fs/cgroup$RUN_CGROUP/memory.events" ]]; then
            cgroup_memory_read "$RUN_CGROUP"
        fi
        return "$rc"
    fi
    dry "${full[*]}"
    return 0
}

# Read-only dry-run form of a plain (non-heavy) command.
run_light() {
    local log=$1
    shift
    if ((APPLY)); then
        say "+ $*"
        "$@" > "$log" 2>&1
        return $?
    fi
    dry "$*"
    return 0
}

count_lines() {
    if [[ -f "$1" ]]; then wc -l < "$1" | tr -d ' '; else echo 0; fi
}

count_receipts_since() { # <file> <first_new_line> <key-regex>
    local file=$1 start=$2 key=$3
    if [[ ! -f "$file" ]]; then echo 0; return; fi
    tail -n "+$((start + 1))" "$file" 2>/dev/null | grep -cE "$key" || true
}

snapshot_top() {
    if [[ -d "$1" ]]; then
        find "$1" -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null | LC_ALL=C sort
    fi
}

# Give this run an exclusive scratch parent unless the operator pinned one.
# Only a directory this run created can attribute a change to this run; a
# pinned/shared directory stays NODATA on change.  Returns 2 when no unique
# directory can be made (fail closed, never silently shared).
prepare_scratch() {
    if (( SCRATCH_EXPLICIT )) || (( SCRATCH_EXCLUSIVE )); then return 0; fi
    if (( APPLY == 0 )); then
        dry "mktemp -d $SCRATCH_PARENT/soak.XXXXXX (per-run exclusive scratch parent)"
        return 0
    fi
    local base
    mkdir -p "$SCRATCH_PARENT" 2>/dev/null || true
    if base=$(mktemp -d "$SCRATCH_PARENT/soak.XXXXXX" 2>/dev/null); then
        SELF_SCRATCH_BASE=$base
        SCRATCH_EXCLUSIVE=1
    else
        say "NODATA:soak-scratch-not-unique:$SCRATCH_PARENT"
        return 2
    fi
    SELF_SCRATCH="$SELF_SCRATCH_BASE/p31l153_self"
    EXT_SCRATCH="$SELF_SCRATCH_BASE/w2_l3r"
    RUN_HOME="${CYBER_SOAK_HOME:-$SELF_SCRATCH_BASE/p31l153_home}"
    return 0
}

# Classify a top-level entry-list diff for <parent>.
#   attributable=1: the parent is this run's own exclusive scratch, so a
#                    change is attributable to this run -> RED (return 1).
#   attributable=0: the parent is shared with other lanes, so a change
#                    cannot be attributed -> NODATA (return 2), never a
#                    false RED and never a PASS.
# The sort and comm share LC_ALL=C: mixing locales makes comm's merge order
# undefined ("file 1 is not in sorted order").
classify_parent_pollution() { # <label> <parent> <before> <after> <attributable>
    local label=$1 parent=$2 before=$3 after=$4 attributable=$5 added line
    added=$(LC_ALL=C comm -13 <(LC_ALL=C sort "$before") <(LC_ALL=C sort "$after") || true)
    if [[ -z "$added" ]]; then
        say "PASS:parent-dir-clean:$label:$parent"
        return 0
    fi
    if (( attributable )); then
        say "RED:parent-dir-pollution:$label:$parent"
        while IFS= read -r line; do say "    + $line"; done <<< "$added"
        return 1
    fi
    say "NODATA:parent-dir-changed-unattributed:$label:$parent"
    while IFS= read -r line; do say "    ? $line"; done <<< "$added"
    return 2
}

first_nodata() {
    grep -oE 'NODATA:[A-Za-z0-9._:/-]+' "$1" 2>/dev/null | head -1 || true
}

json_escape() {
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' | tr -d '\r\n'
}

# ---------------------------------------------------------------- --self

# The G15 bar (Plan 31 §13): >= 5 real P6 seals AND one W17 rc=42 cycle.
P6_SEAL_FLOOR=5
# One P6 seal = a receipt.v2 line whose payload names the P6 phase and that
# carries a 64-hex receipt sha.  P0..P5 lines are progress, not seals.
P6_SEAL_RE='"payload":"cyber[.]receipt[.]v2[|][^"]*[|]P6[|][^"]*".*"sha256":"[0-9a-f]{64}"'

count_p6_seals() { # <file> <first_new_line>
    local file=$1 start=$2
    if [[ ! -f "$file" ]]; then echo 0; return; fi
    tail -n "+$((start + 1))" "$file" 2>/dev/null | grep -E "$P6_SEAL_RE" | wc -l | tr -d ' ' || true
}

count_unmarked_fixture_p6() { # <file>: P6 lines WITHOUT "fixture":true
    local file=$1
    if [[ ! -f "$file" ]]; then echo 0; return; fi
    grep -E "$P6_SEAL_RE" "$file" 2>/dev/null | grep -vc '"fixture":true' || true
}

# First durable W17 rc=42 cycle marker, or "": the daemon's own staged-upgrade
# / exit line, or a stage upgrade receipt that recorded exit_code 42 with
# swap_approved=true (the swap that arms the restart).
find_rc42_evidence() { # <campaign_log> <upgrade_receipts_dir>
    local log=$1 receipts=$2 line=""
    if [[ -f "$log" ]]; then
        line=$(grep -m1 -E '(restart_rc=42|daemon_exit rc=42)' "$log" || true)
    fi
    if [[ -z "$line" && -d "$receipts" ]]; then
        local f
        while IFS= read -r f; do
            if grep -qE '"exit_code":42' "$f" 2>/dev/null &&
               grep -qE '"swap_approved":true' "$f" 2>/dev/null; then
                line="upgrade-receipt:$(basename "$f")"
                break
            fi
        done < <(find "$receipts" -maxdepth 1 -type f -name '*.json' 2>/dev/null | LC_ALL=C sort)
    fi
    printf '%s' "$line"
}

# Count the daemon's own sealed-cycle claims in a campaign log.  A
# `pipeline_cycle sealed=1` line means P6 emitted and the in-process
# independent verifier accepted the chain.  It is the PRODUCER's claim, so it
# is reported next to the verified snapshots but never counted as one.
count_sealed_claims() { # <log>
    if [[ ! -f "$1" ]]; then echo 0; return; fi
    grep -cE '^pipeline_cycle sealed=1( |$)' "$1" 2>/dev/null || true
}

# True when the last non-empty ledger line is a P6 receipt.  The independent
# ledger is rewritten per cycle (build_independent_receipt_ledger truncates),
# so this is how a snapshot is attributed to the cycle that just ran.
ledger_ends_in_p6() { # <file>
    [[ -f "$1" ]] || return 1
    local last
    last=$(grep -v '^[[:space:]]*$' "$1" | tail -1)
    [[ -n "$last" ]] || return 1
    grep -qE '\|P6\|' <<< "$last"
}

run_self() {
    local S p6_ledger meta_ledger log repo
    local p6_before=0 ledger_before=0 campaign_rc=0 fixture=0
    local sealed=0 claims=0 snapshots=0 verified=0 parent_changed=0

    repo=${CAMPAIGN_REPO:-$ROOT}

    if [[ -n "${CYBER_SOAK_FIXTURE_DIR:-}" ]]; then
        if ((APPLY == 0)); then
            dry "CYBER_SOAK_FIXTURE_DIR=${CYBER_SOAK_FIXTURE_DIR} ignored without --apply"
            say "DRY_RUN_SELF: no command executed (--apply to run)"
            return 0
        fi
        if [[ ! -f "${CYBER_SOAK_FIXTURE_DIR}/FIXTURE" ]]; then
            say "REFUSED:soak-fixture-unmarked:${CYBER_SOAK_FIXTURE_DIR}:missing-FIXTURE-marker"
            return 2
        fi
        fixture=1
        S="$CYBER_SOAK_FIXTURE_DIR"
        p6_ledger="$S/p6_independent_receipts.jsonl"
        meta_ledger="$S/meta_ledger.jsonl"
        log="$S/campaign.log"
        say "SOAK_FIXTURE dir=$S (test seam: non-production evidence)"
    else
        say "SOAK_SELF root=$ROOT campaign_repo=$repo apply=$APPLY ticks=$TICKS meta_cycles=$META_CYCLES cycles=$SELF_CYCLES offline_synth=$OFFLINE_SYNTH timeout=${TIMEOUT}s scratch=$SELF_SCRATCH"
        S="$SELF_SCRATCH"
        p6_ledger="${P6_LEDGER_OVERRIDE:-$repo/.cyber/p6_independent_receipts.jsonl}"
        meta_ledger="$S/meta_ledger.jsonl"
        log="$S/campaign.log"

        if ((APPLY)); then
            rm -rf "$S"
            mkdir -p "$S/ledger"
        else
            dry "mkdir -p $S/ledger"
        fi

        if [[ ! -f "$repo/$TARGET" ]]; then
            say "NODATA:target-file-missing:$repo/$TARGET"
            return 2
        fi

        local -a cmd
        if ((TICKS > 0)); then
            cmd=( "$CYBERD_BIN" --max-ticks "$TICKS"
                  --db "$S/control.db" --shm "$S/ring.shm" --repo "$repo" )
        else
            cmd=( "$CYBERD_BIN" --meta-once
                  --max-meta-cycles "$META_CYCLES" --conductor-max-nodes "$MAX_NODES"
                  --db "$S/control.db" --shm "$S/ring.shm" --repo "$repo"
                  --meta-store "$S/goals.db" --meta-ledger "$meta_ledger"
                  --target "$TARGET" --symbol "$SYMBOL" )
        fi
        # The offline synthesizer is what lets a self-soak seal with no live
        # model; --external-3 has always passed it (see run_external).
        if ((OFFLINE_SYNTH)); then cmd+=( --offline-synth ); fi
        if [[ -n "$BUILD_DIR_ARG" ]]; then cmd+=( --build-dir "$BUILD_DIR_ARG" ); fi

        if ((APPLY)) && [[ ! -x "$CYBERD_BIN" ]]; then
            say "NODATA:binary-missing:cyberd"
            return 2
        fi
        if ((APPLY)) && [[ ! -x "$P6_VERIFY" ]]; then
            say "NODATA:p6-ledger-verifier-missing:$P6_VERIFY"
            return 2
        fi

        local parent scratch_parent before_parent="$S/parent_before.txt"
        local before_scratch="$S/scratch_before.txt" before_repo="$S/repo_before.txt"
        local git_before="$S/repo_git_before.txt"
        parent=$(dirname "$repo")
        scratch_parent=$SELF_SCRATCH_BASE
        if ((APPLY)); then
            snapshot_top "$parent" > "$before_parent"
            if [[ "$scratch_parent" != "$parent" ]]; then
                snapshot_top "$scratch_parent" > "$before_scratch"
            fi
            snapshot_top "$repo" > "$before_repo"
            git -C "$repo" status --porcelain=v1 2>/dev/null > "$git_before" || true
            p6_before=$(count_lines "$p6_ledger")
            ledger_before=$(count_lines "$meta_ledger")
        else
            dry "snapshot dirs: $parent $scratch_parent $repo"
            dry "line counts: $p6_ledger $meta_ledger"
        fi

        local i rc
        for (( i = 1; i <= SELF_CYCLES; i++ )); do
            log="$S/campaign_$i.log"
            if run_bounded "$log" "${cmd[@]}"; then rc=0; else rc=$?; fi
            campaign_rc=$rc
            if ((APPLY == 0)); then break; fi
            say "cyberd_rc[$i]=$rc log=$log elapsed=${RUN_ELAPSED}s cgroup=${RUN_CGROUP:-none} peak_mib=$(( RUN_PEAK_BYTES / 1024 / 1024 )) oom_kill=$RUN_OOM_KILL cap_mib=${CYBER_MEM_CAP_MIB:-6144}"
            claims=$(( claims + $(count_sealed_claims "$log") ))
            local typed
            typed=$(classify_bounded_rc "$rc" "$RUN_ELAPSED" "$TIMEOUT" "cyberd:$i" \
                        "$RUN_PEAK_BYTES" "$RUN_OOM_KILL" "${CYBER_MEM_CAP_MIB:-6144}")
            if [[ "$typed" == NODATA:* ]]; then
                say "$typed"
                return 2
            fi
            if ledger_ends_in_p6 "$p6_ledger"; then
                cp -f "$p6_ledger" "$S/ledger/p6_$i.jsonl"
                snapshots=$(( snapshots + 1 ))
                local -a vargs=( --ledger "$S/ledger/p6_$i.jsonl" --require-p6 )
                [[ -n "$KEY_FILE" ]] && vargs+=( --key-file "$KEY_FILE" )
                if "$P6_VERIFY" "${vargs[@]}"; then
                    verified=$(( verified + 1 ))
                fi
            fi
            # rc=42 restarts the daemon by design; a further cycle would run
            # against a half-swapped state.
            if (( rc == 42 )); then break; fi
        done

        if ((APPLY == 0)); then
            say "DRY_RUN_SELF: no command executed (--apply to run)"
            return 0
        fi
        sealed=$verified

        # Pollution.  The repo root and its worktree are attributable to this
        # run (only it writes .cyber here), so a change is RED.  A parent
        # directory is attributable only when this run owns it exclusively
        # (its per-run scratch); a shared parent is typed NODATA.
        local added_repo pv=0 repo_parent_exclusive=0 line
        snapshot_top "$repo" > "$before_repo.after"
        added_repo=$(LC_ALL=C comm -13 <(LC_ALL=C sort "$before_repo") <(LC_ALL=C sort "$before_repo.after") || true)
        git -C "$repo" status --porcelain=v1 2>/dev/null > "$git_before.after" || true
        if [[ -n "$added_repo" ]]; then
            say "RED:repo-root-pollution:$repo"
            while IFS= read -r line; do say "    + $line"; done <<< "$added_repo"
            return 1
        fi
        if ! cmp -s "$git_before" "$git_before.after"; then
            say "RED:repo-worktree-pollution:$repo"
            diff -u "$git_before" "$git_before.after" | head -20 || true
            return 1
        fi
        say "PASS:repo-root-clean:$repo"
        if (( SCRATCH_EXCLUSIVE )) &&
           [[ "$parent" == "$scratch_parent" || "$parent" == "$scratch_parent"/* ]]; then
            repo_parent_exclusive=1
        fi
        snapshot_top "$parent" > "$before_parent.after"
        classify_parent_pollution self "$parent" "$before_parent" "$before_parent.after" \
            "$repo_parent_exclusive" || pv=$?
        if (( pv == 1 )); then return 1; elif (( pv == 2 )); then parent_changed=1; fi
        if [[ "$scratch_parent" != "$parent" ]]; then
            pv=0
            snapshot_top "$scratch_parent" > "$before_scratch.after"
            classify_parent_pollution scratch "$scratch_parent" "$before_scratch" \
                "$before_scratch.after" "$SCRATCH_EXCLUSIVE" || pv=$?
            if (( pv == 1 )); then return 1; elif (( pv == 2 )); then parent_changed=1; fi
        fi
    fi

    local meta nd rc42 receipts_dir
    if ((fixture)); then
        sealed=$(count_p6_seals "$p6_ledger" "$p6_before")
        local unmarked
        unmarked=$(count_unmarked_fixture_p6 "$p6_ledger")
        if ((unmarked > 0)); then
            say "REFUSED:soak-fixture-unmarked-receipt:count=$unmarked"
            return 2
        fi
        receipts_dir="$S/upgrade/receipts"
        rc42=$(find_rc42_evidence "$log" "$receipts_dir")
    else
        receipts_dir="${UPGRADE_DIR_OVERRIDE:-$repo/.cyber/upgrade/receipts}"
        rc42=""
        for (( i = 1; i <= SELF_CYCLES; i++ )); do
            [[ -f "$S/campaign_$i.log" ]] || continue
            rc42=$(find_rc42_evidence "$S/campaign_$i.log" "$receipts_dir")
            if [[ -n "$rc42" ]]; then break; fi
        done
    fi
    meta=$(count_receipts_since "$meta_ledger" "$ledger_before" '"receipt_sha":"[0-9a-f]{64}"')
    if [[ -z "$rc42" ]] && ((campaign_rc == 42)); then rc42="cyberd-exit:42"; fi

    if ((fixture)); then
        say "P6_SEALS=$sealed META_RECEIPTS=$meta W17_RC42=${rc42:-none}"
    else
        say "P6_SEALS=$sealed P6_SEAL_CLAIMS=$claims P6_SNAPSHOTS=$snapshots META_RECEIPTS=$meta W17_RC42=${rc42:-none}"
    fi

    nd=$(first_nodata "$log")
    if [[ -z "$nd" && -f "$meta_ledger" ]]; then
        nd=$(grep -oE '"graph_nodata":"NODATA:[A-Za-z0-9._:/-]+' "$meta_ledger" 2>/dev/null | tail -1 | sed 's/^"graph_nodata":"//' || true)
    fi

    if ((sealed < P6_SEAL_FLOOR)); then
        if [[ -n "$nd" ]]; then say "$nd"; fi
        say "REFUSED:soak-p6-seals-below-5:got=$sealed:need=$P6_SEAL_FLOOR:rc=$campaign_rc"
        return 2
    fi
    if [[ -z "$rc42" ]]; then
        say "REFUSED:soak-w17-rc42-cycle-missing"
        return 2
    fi
    if ((parent_changed)); then
        say "NODATA:parent-dir-changed-unattributed:$parent"
        return 2
    fi

    say "W17_RC42_EVIDENCE=$rc42"
    if ((fixture)); then
        say "SOAK_SELF_FIXTURE_PASS (non-certifying: fixture receipts)"
    else
        say "SOAK_SELF_PASS"
    fi
    return 0
}

# ---------------------------------------------------------------- --external-3

# True when <path> is the cyber-harness worktree or inside it.
inside_self_worktree() {
    local repo=$1 canon root_canon
    canon=$(realpath -m "$repo" 2>/dev/null || echo "$repo")
    root_canon=$(realpath -m "$ROOT" 2>/dev/null || echo "$ROOT")
    [[ "$canon" == "$root_canon" || "$canon" == "$root_canon"/* ]]
}

# Snapshot the external repo's observable state:
#   git repo  -> porcelain status + HEAD (content-sensitive)
#   non-git   -> entry type + size + path for every file
# Writes the snapshot to <out> and echoes "git" or "nongit".
snapshot_repo_state() { # <repo> <out>
    local repo=$1 out=$2
    if git -C "$repo" rev-parse --git-dir >/dev/null 2>&1; then
        { git -C "$repo" status --porcelain=v1 2>/dev/null || true
          printf 'HEAD %s\n' "$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)"
        } > "$out"
        echo git
    else
        find "$repo" -mindepth 1 -not -path '*/.git/*' -printf '%y %s %P\n' 2>/dev/null \
            | LC_ALL=C sort > "$out"
        echo nongit
    fi
}

# First usable symbol defined in <file> for <lang> (skips language noise).
extract_symbol() { # <lang> <file>
    local lang=$1 f=$2 name
    local -a names=()
    case "$lang" in
        cpp)
            # Only definition-shaped lines (start of line, identifier before the
            # argument list, then '{'), so method calls inside bodies are not
            # mistaken for the target symbol.
            mapfile -t names < <(grep -E '^[A-Za-z_].*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*\([^;]*\)[[:space:]]*\{' "$f" 2>/dev/null \
                | sed -E 's/.*[^A-Za-z0-9_]([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*\([^;]*\)[[:space:]]*\{.*/\1/' || true)
            ;;
        rust)
            mapfile -t names < <(grep -oE 'fn[[:space:]]+[A-Za-z_][A-Za-z0-9_]*' "$f" 2>/dev/null \
                | sed -E 's/^fn[[:space:]]+//' || true)
            ;;
        py|python)
            mapfile -t names < <(grep -oE 'def[[:space:]]+[A-Za-z_][A-Za-z0-9_]*' "$f" 2>/dev/null \
                | sed -E 's/^def[[:space:]]+//' || true)
            ;;
    esac
    for name in "${names[@]:-}"; do
        case "$name" in
            ""|main|if|for|while|switch|catch|return|sizeof|print_usage|usage|help|\
            size|data|begin|end|empty|push_back|to_string|abs|max|min|find|remove|\
            __init__|__main__|setUp|tearDown) continue ;;
        esac
        printf '%s\n' "$name"
        return 0
    done
    return 1
}

# Discover a real small source file and a real symbol for <lang> in <repo>.
# Prints "<rel-file> <symbol>" or nothing.
discover_target() {
    local lang=$1 repo=$2 f sym
    local -a files=() ordered=()
    case "$lang" in
        cpp)
            mapfile -t files < <(find "$repo" -maxdepth 3 -type f \
                \( -name '*.cpp' -o -name '*.cc' -o -name '*.cxx' \) \
                -not -path '*/.git/*' 2>/dev/null | LC_ALL=C sort)
            ;;
        rust)
            mapfile -t files < <(find "$repo" -maxdepth 3 -type f -name '*.rs' \
                -not -path '*/.git/*' 2>/dev/null | LC_ALL=C sort)
            ;;
        py|python)
            mapfile -t files < <(find "$repo" -maxdepth 3 -type f -name '*.py' \
                -not -path '*/.git/*' 2>/dev/null | LC_ALL=C sort)
            ;;
    esac
    ((${#files[@]} > 0)) || return 0
    # Deterministic rank: src/ first, then non-test files, then the rest.
    mapfile -t ordered < <(
        for f in "${files[@]}"; do
            key=2
            if [[ "$f" == */src/* ]]; then
                key=0
            elif [[ "$f" != */tests/* && "$f" != *test_* ]]; then
                key=1
            fi
            printf '%d %s\n' "$key" "$f"
        done | LC_ALL=C sort -n -k1,1 -k2 | cut -d' ' -f2-)
    for f in "${ordered[@]}"; do
        if sym=$(extract_symbol "$lang" "$f"); then
            printf '%s %s\n' "${f#"$repo"/}" "$sym"
            return 0
        fi
    done
    return 0
}

# Extract one field from a key=value line: field <line> <key>
field() {
    local line=$1 key=$2
    sed -nE "s/.*(^| )${key}=([^ ]*).*/\\2/p" <<< "$line" | head -1
}

run_external() {
    say "SOAK_EXTERNAL_3 root=$ROOT apply=$APPLY timeout=${TIMEOUT}s index_seconds=${INDEX_SECONDS}s scratch=$EXT_SCRATCH"
    local -a tags=(cpp rust py)
    local -a repos=("$REPO_CPP" "$REPO_RUST" "$REPO_PY")
    local -a defaults=("$DEFAULT_REPO_CPP" "$DEFAULT_REPO_RUST" "$DEFAULT_REPO_PY")
    local i

    if ((APPLY)) && [[ ! -x "$CYBER_BIN" || ! -x "$CYBERD_BIN" ]]; then
        say "NODATA:binary-missing:cyber-or-cyberd"
        return 2
    fi

    # Resolve + validate every repo (and refuse self-index) before any run.
    for i in 0 1 2; do
        if [[ -z "${repos[$i]}" ]]; then repos[$i]=${defaults[$i]}; fi
        if [[ ! -d "${repos[$i]}" ]]; then
            say "NODATA:external-repo-missing:--repo-${tags[$i]}:${repos[$i]}"
            return 2
        fi
        if inside_self_worktree "${repos[$i]}"; then
            say "NODATA:external-repo-inside-self-worktree:--repo-${tags[$i]}:${repos[$i]}"
            say "REFUSED:self-index-protection (a repo inside $ROOT is not external)"
            return 2
        fi
    done

    local E="$EXT_SCRATCH"
    if ((APPLY)); then
        rm -rf "$E"
        mkdir -p "$E/mirrors"
    else
        dry "mkdir -p $E/mirrors"
    fi

    local failures=0 receipts=0 index_receipts=0 cycle_receipts=0
    local nodatas=0 refusals=0 partials=0
    for i in 0 1 2; do
        local tag=${tags[$i]} repo=${repos[$i]}
        local name
        name=$(basename "$repo" | tr -c 'A-Za-z0-9._-' '_')
        local db="$E/$name.db"
        local ctl="$E/${name}_control.db" shm="$E/${name}.shm"
        local mirror="$E/mirrors/$name"
        local index_log="$E/${name}.index.log" cycle_log="$E/${name}.cycle.log"
        local stats_log="$E/${name}.stats.log"
        local before="$E/${name}.before.txt" after="$E/${name}.after.txt"
        local state_kind="git" pollution="clean" index_verdict="NODATA:not-run"
        local cycle_verdict="NODATA:not-run" index_line="" cycle_line="" stats_line=""
        local target_file="" target_sym="" index_rc=0 cycle_rc=0

        say "--- $tag repo=$repo"

        # 0. Zero-pollution snapshot of the real repo (before).
        if ((APPLY)); then
            state_kind=$(snapshot_repo_state "$repo" "$before")
            say "SNAPSHOT:$tag:$state_kind:$(wc -l < "$before" | tr -d ' ') lines"
        else
            dry "snapshot $repo ($([ -d "$repo/.git" ] && echo git || echo nongit)) -> $before"
        fi

        # 1. Index the REAL repo (read-only) through CYBUSC01.
        if run_bounded "$index_log" "$CYBER_BIN" workspace index \
                --root "$repo" --db "$db" --max-seconds "$INDEX_SECONDS"; then
            index_rc=0
        else
            index_rc=$?
        fi
        if ((APPLY)); then
            index_line=$(grep -m1 '^INDEX ' "$index_log" || true)
            local indexed truncated reason
            indexed=$(field "$index_line" repos_indexed)
            truncated=$(field "$index_line" truncated)
            reason=$(field "$index_line" reason)
            local index_typed
            index_typed=$(classify_bounded_rc "$index_rc" "$RUN_ELAPSED" "$TIMEOUT" "index:$tag" \
                              "$RUN_PEAK_BYTES" "$RUN_OOM_KILL" "${CYBER_MEM_CAP_MIB:-6144}")
            if [[ "$index_typed" == NODATA:* ]]; then
                index_verdict=$index_typed
            elif [[ -n "$index_line" && "${indexed:-0}" -ge 1 && "$truncated" == "false" ]]; then
                index_verdict="RECEIPT:index"
                receipts=$((receipts + 1)); index_receipts=$((index_receipts + 1))
            elif [[ "$truncated" == "true" ]]; then
                index_verdict="NODATA:index-truncated:${reason:-unknown}"
            else
                local nd; nd=$(first_nodata "$index_log")
                if [[ -n "$nd" ]]; then index_verdict=$nd; else index_verdict="RED:index-failed:rc=$index_rc"; fi
            fi
            if [[ "$index_verdict" == RECEIPT:* ]]; then
                run_light "$stats_log" "$CYBER_BIN" workspace stats --db "$db" || true
                stats_line=$(grep -m1 '^WORKSPACE ' "$stats_log" || true)
            fi
            say "INDEX[$tag]: rc=$index_rc $index_verdict"
            [[ -n "$index_line" ]] && say "  $index_line"
            [[ -n "$stats_line" ]] && say "  $stats_line"
        fi

        # 2. Pipeline cycle on a scratch MIRROR (the external repo is never
        #    written: cyberd creates <repo>/.cyber and may rewrite the target).
        read -r target_file target_sym < <(discover_target "$tag" "$repo") || true
        if [[ -z "$target_file" || -z "$target_sym" ]]; then
            cycle_verdict="NODATA:no-target-symbol:$tag"
        fi
        if ((APPLY)); then
            if [[ -e "$mirror" ]]; then rm -rf "$mirror"; fi
            mkdir -p "$mirror"
            if ! timeout --kill-after=15 "$TIMEOUT" rsync -a "$repo"/ "$mirror"/; then
                cycle_verdict="NODATA:mirror-failed:$tag"
            elif [[ -z "$target_file" ]]; then
                :
            else
                local -a cycle=( "$CYBERD_BIN" --pipeline-cycle --repo "$mirror"
                                 --target "$target_file" --symbol "$target_sym"
                                 --db "$ctl" --shm "$shm" --allow-unsealed
                                 --no-research-phase )
                if ((LIVE == 0)); then cycle+=( --offline-synth ); fi
                if run_bounded "$cycle_log" "${cycle[@]}"; then cycle_rc=0; else cycle_rc=$?; fi
                cycle_line=$(grep -m1 '^pipeline_cycle ' "$cycle_log" || true)
                local cyc_receipts cyc_sealed cyc_error
                cyc_receipts=$(field "$cycle_line" receipts)
                cyc_sealed=$(field "$cycle_line" sealed)
                cyc_error=$(sed -nE 's/.* error=([^ ]*).*/\1/p' <<< "$cycle_line" | head -1)
                local cycle_typed
                cycle_typed=$(classify_bounded_rc "$cycle_rc" "$RUN_ELAPSED" "$TIMEOUT" "cycle:$tag" \
                                  "$RUN_PEAK_BYTES" "$RUN_OOM_KILL" "${CYBER_MEM_CAP_MIB:-6144}")
                if [[ "$cycle_typed" == NODATA:* ]]; then
                    cycle_verdict=$cycle_typed
                elif [[ -n "$cycle_line" && ${cyc_receipts:-0} -gt 0 ]]; then
                    cycle_verdict="RECEIPT:cycle:receipts=$cyc_receipts:sealed=${cyc_sealed:-0}"
                    receipts=$((receipts + 1)); cycle_receipts=$((cycle_receipts + 1))
                elif [[ -n "$cycle_line" && "${cyc_sealed:-0}" == "1" ]]; then
                    cycle_verdict="RECEIPT:cycle:sealed"
                    receipts=$((receipts + 1)); cycle_receipts=$((cycle_receipts + 1))
                elif [[ -n "$cyc_error" && "$cyc_error" == NODATA:* ]]; then
                    cycle_verdict=$cyc_error
                elif [[ -n "$cyc_error" ]]; then
                    cycle_verdict="REFUSED:$cyc_error"
                else
                    local nd; nd=$(first_nodata "$cycle_log")
                    if [[ -n "$nd" ]]; then cycle_verdict=$nd; else cycle_verdict="RED:cycle-failed:rc=$cycle_rc"; fi
                fi
                say "CYCLE[$tag]: rc=$cycle_rc $cycle_verdict ($target_file::$target_sym)"
                [[ -n "$cycle_line" ]] && say "  $cycle_line"
            fi
        else
            dry "mirror $repo -> $mirror (rsync -a)"
            dry "target=$target_file symbol=$target_sym"
        fi

        # 3. Zero-pollution verification (after) + aggregation.
        if ((APPLY)); then
            snapshot_repo_state "$repo" "$after" > /dev/null
            if ! cmp -s "$before" "$after"; then
                pollution="polluted"
                say "RED:external-repo-polluted:$tag:$repo"
                diff -u "$before" "$after" | head -20 || true
            elif [[ "$state_kind" != git ]]; then
                pollution="NODATA:not-a-git-repo"
                say "NODATA:not-a-git-repo:$tag:$repo (file-list snapshot unchanged)"
            else
                say "PASS:zero-pollution:$tag:$repo (git status + HEAD unchanged)"
            fi

            local repo_verdict idx_rc=0 cyc_rc=0
            if [[ "$index_verdict" == RECEIPT:* ]]; then idx_rc=1; fi
            if [[ "$cycle_verdict" == RECEIPT:* ]]; then cyc_rc=1; fi
            if [[ "$pollution" == polluted ]]; then
                repo_verdict="RED:pollution"
            elif [[ "$index_verdict" == RED:* || "$cycle_verdict" == RED:* ]]; then
                repo_verdict="RED"
            elif ((idx_rc && cyc_rc)); then
                repo_verdict="RECEIPT"
            elif ((idx_rc || cyc_rc)); then
                repo_verdict="PARTIAL"
                partials=$((partials + 1))
            elif [[ "$cycle_verdict" == REFUSED:* || "$index_verdict" == REFUSED:* ]]; then
                repo_verdict="REFUSED"
                refusals=$((refusals + 1))
            elif [[ "$cycle_verdict" == NODATA:* || "$index_verdict" == NODATA:* ]]; then
                repo_verdict="NODATA"
                nodatas=$((nodatas + 1))
            else
                repo_verdict="RED"
            fi
            if [[ "$repo_verdict" == RED* ]]; then failures=$((failures + 1)); fi
            say "VERDICT[$tag]: $repo_verdict index=$index_verdict cycle=$cycle_verdict pollution=$pollution"

            printf '{"tag":"%s","repo":"%s","mirror":"%s","target":"%s","symbol":"%s","index_rc":%d,"index_line":"%s","stats_line":"%s","index_verdict":"%s","cycle_rc":%d,"cycle_line":"%s","cycle_verdict":"%s","pollution":"%s","verdict":"%s"}\n' \
                "$tag" "$(json_escape <<< "$repo")" "$(json_escape <<< "$mirror")" \
                "$target_file" "$target_sym" "$index_rc" \
                "$(json_escape <<< "$index_line")" "$(json_escape <<< "$stats_line")" \
                "$index_verdict" "$cycle_rc" "$(json_escape <<< "$cycle_line")" \
                "$cycle_verdict" "$pollution" "$repo_verdict" >> "$E/summary.jsonl"
        fi
    done

    if ((APPLY == 0)); then
        say "DRY_RUN_EXTERNAL_3: no command executed (--apply to run)"
        return 0
    fi

    say "EXTERNAL_3: index_receipts=$index_receipts cycle_receipts=$cycle_receipts" \
        "repos_partial=$partials repos_nodata=$nodatas repos_refused=$refusals repos_red=$failures"
    say "EXTERNAL_3_SUMMARY: $E/summary.jsonl"
    if ((failures > 0)); then
        return 1
    fi
    if ((STRICT)) && ((partials + nodatas + refusals > 0)); then
        return 2
    fi
    if ((receipts == 6)); then
        say "EXTERNAL_3_PASS"
    else
        say "EXTERNAL_3_DOCUMENTED (no fabricated PASS: every repo is a receipt or a typed non-pass)"
    fi
    return 0
}

# ---------------------------------------------------------------- selftest

# Crafted proofs for the 137 classifier (--selftest, never a campaign):
#   1. a TERM-ignoring child killed by `timeout --kill-after` (rc=137, no OOM
#      evidence) must type as a timeout, never as a memory-cap hit;
#   2. a real 64 MiB cgroup scope running a memory hog must type as a
#      memory-cap hit from cgroup evidence (oom_kill>0 / peak >= cap).
# The OOM scope is created directly with systemd-run (KillMode=none keeps it
# readable after the kill); the soak's own runs use mem_capped.sh, which uses
# the same scope mechanism but tears the scope down at the OOM, so a missed
# counter can only ever produce a weaker NODATA, never a false memory claim.
run_selftest() {
    local rc=0 elapsed started ended typed
    say "SELFTEST: a pollution diff is RED for an exclusive parent, NODATA for a shared one"
    local fix work before after pv
    work=$(mktemp -d "${TMPDIR:-/tmp}/cyber_pollution.XXXXXX")
    fix="$work/parent"; mkdir -p "$fix"
    before="$work/before.txt"; after="$work/after.txt"
    snapshot_top "$fix" > "$before"
    : > "$fix/injected_by_fixture"
    snapshot_top "$fix" > "$after"
    pv=0
    classify_parent_pollution fixture-exclusive "$fix" "$before" "$after" 1 || pv=$?
    if (( pv != 1 )); then
        say "SELFTEST_FAIL:exclusive-parent-pollution-not-RED"
        rm -rf "$work"; return 1
    fi
    pv=0
    classify_parent_pollution fixture-shared "$fix" "$before" "$after" 0 || pv=$?
    rm -rf "$work"
    if (( pv != 2 )); then
        say "SELFTEST_FAIL:shared-parent-pollution-not-NODATA"
        return 1
    fi
    say "SELFTEST[pollution]: injected file -> RED (exclusive) / NODATA (shared)"

    say "SELFTEST: rc=137 from timeout --kill-after must type as a timeout"
    started=$(date +%s)
    timeout --kill-after=1 1 bash -c 'trap "" TERM; sleep 30' || rc=$?
    ended=$(date +%s); elapsed=$(( ended - started ))
    typed=$(classify_bounded_rc "$rc" "$elapsed" 1 crafted-timeout 0 0 6144)
    say "SELFTEST[timeout]: rc=$rc elapsed=${elapsed}s -> $typed"
    case "$typed" in
        NODATA:soak-timeout:*) ;;
        *) say "SELFTEST_FAIL:timeout-classification"; return 1 ;;
    esac

    say "SELFTEST: a real cgroup OOM must type as a memory-cap hit"
    local hog=/tmp/opencode/w17sr_oom_hog
    mkdir -p /tmp/opencode
    if ! cc -O0 -o "$hog" -x c - >/dev/null 2>&1 <<'EOF'
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char** argv) {
    size_t mb = argc > 1 ? (size_t)strtoull(argv[1], 0, 10) : 256;
    for (size_t i = 0; i < mb; ++i) {
        char* p = (char*)malloc(1024 * 1024);
        if (p == 0) return 3;
        for (size_t j = 0; j < 1024 * 1024; j += 4096) p[j] = (char)j;
        usleep(20000);
    }
    return 0;
}
EOF
    then
        say "SELFTEST_SKIP:cannot-build-oom-hog"
        return 0
    fi
    if ! systemd-run --user --scope -q -p MemoryMax=1M -- /bin/true >/dev/null 2>&1; then
        say "SELFTEST_SKIP:cgroup-unavailable-for-oom-fixture"
        return 0
    fi
    rc=0
    RUN_PEAK_BYTES=0 RUN_OOM_KILL=0 RUN_CGROUP=""
    started=$(date +%s)
    # KillMode=none keeps the scope alive after the OOM kill so its
    # memory.events/memory.peak stay readable; the hog's rc is preserved.
    systemd-run --user --scope -q -p MemoryMax=64M -p MemorySwapMax=0 \
        -p KillMode=none -- \
        bash -c 'rc=0; "$1" 256 || rc=$?; sleep 3; exit $rc' _ "$hog" \
        > /tmp/opencode/w17sr_oom_scope.log 2>&1 &
    local scope_pid=$! cg
    while kill -0 "$scope_pid" 2>/dev/null; do
        if [[ -z "$RUN_CGROUP" || ! -r "/sys/fs/cgroup$RUN_CGROUP/memory.events" ]]; then
            cg=$(capped_cgroup_of_tree "$scope_pid")
            [[ -n "$cg" ]] && cgroup_memory_read "$cg"
        else
            cgroup_memory_read "$RUN_CGROUP"
        fi
        sleep 0.1
    done
    if wait "$scope_pid"; then rc=0; else rc=$?; fi
    ended=$(date +%s); elapsed=$(( ended - started ))
    typed=$(classify_bounded_rc "$rc" "$elapsed" 60 crafted-oom \
                "$RUN_PEAK_BYTES" "$RUN_OOM_KILL" 64)
    say "SELFTEST[oom]: rc=$rc elapsed=${elapsed}s cgroup=${RUN_CGROUP:-none} peak_mib=$(( RUN_PEAK_BYTES / 1024 / 1024 )) oom_kill=$RUN_OOM_KILL -> $typed"
    case "$typed" in
        NODATA:memory-cap-hit:*) ;;
        *) say "SELFTEST_FAIL:oom-classification (no cgroup evidence: cgroup=${RUN_CGROUP:-none})"; return 1 ;;
    esac
    say "SELFTEST_PASS"
    return 0
}

# ---------------------------------------------------------------- main

if ((SELFTEST)); then
    rc=0; run_selftest || rc=$?
    exit "$rc"
fi

# The provider read bound must stay below the outer campaign bound: one stuck
# call then ends as a typed transport failure instead of eating the budget.
if (( SUBQ_READ_TIMEOUT_MS > 0 && TIMEOUT > 0 && SUBQ_READ_TIMEOUT_MS >= TIMEOUT * 1000 )); then
    say "NODATA:soak-subq-read-timeout-not-below-campaign-timeout:read=${SUBQ_READ_TIMEOUT_MS}ms:campaign=$(( TIMEOUT * 1000 ))ms"
    exit 2
fi

if ((APPLY)); then
    prepare_scratch || exit $?
    mkdir -p "$RUN_HOME"
else
    prepare_scratch || true
    dry "mkdir -p $RUN_HOME"
fi

case "$MODE" in
    self)       rc=0; run_self || rc=$? ;;
    external-3) rc=0; run_external || rc=$? ;;
    *)          say "run_live_soak_and_3repos: bad mode: $MODE" >&2; exit 3 ;;
esac
if ((STRICT)) && ((rc == 0)); then say "STRICT:PASS"; fi
exit "$rc"
