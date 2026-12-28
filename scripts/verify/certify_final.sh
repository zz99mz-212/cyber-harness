#!/usr/bin/env bash
# scripts/verify/certify_final.sh
#
# Final certification installer for the cyber-harness.
#
# It regenerates the certify-v1 gate artifacts and receipts in scratch, then
# installs a gate receipt into .cyber/certify-v1 only when that receipt is a
# fresh, HEAD-bound PASS.  Finally it runs `cyber certify-v2` and prints the
# per-gate table plus certified_v2.
#
# The contract it honours (all paths relative to the repo):
#   producer : .cyber/certify-v1/artifacts/<Gxx>/<artifact>
#              .cyber/certify-v1/<Gxx>.json              (certify-v1 --produce)
#   consumer : .cyber/certify-v1/<Gxx>.json              (certify-v2 gate table)
#              .cyber/certify-v1/<Gxx>/<evidence>         (receipt's evidence paths,
#                                                        verified against their sha256)
#
# USAGE
#   scripts/verify/certify_final.sh [options]
#
# OPTIONS
#   --dry-run              Print the planned backup, producer, install and
#                          certify-v2 commands.  Writes nothing and runs no
#                          producer.  With --from-receipts it also prints the
#                          per-gate INSTALL/KEEP plan from the raw checks.
#   --allow-dirty          Proceed with a non-empty `git status --porcelain`.
#                          Without it a dirty tree is refused.
#   --allow-incomplete     Exit 0 even when some gate is not installed or
#                          certify-v2 is not certified.  The report is still
#                          printed and no verdict is upgraded.
#   --build-dir DIR        Build tree holding cyber/cyberd/cyber-mcp and the
#                          test binaries (default $CYBER_BUILD_DIR or build).
#   --repo DIR             Repository root (default: this script's checkout).
#   --certify-root DIR     The .cyber control root to install into and back up.
#                          Default: $CYBER_CERTIFY_ROOT or <repo>/.cyber.
#                          Point it at a sandbox copy to rehearse safely.
#   --scratch DIR          Scratch dir (default a fresh /tmp/opencode dir).
#                          It is kept, not deleted: it holds the raw artifacts.
#   --from-receipts DIR    Skip the producer and certify-v1 --produce; treat
#                          DIR as an existing scratch receipt root (a dir with
#                          Gxx.json and Gxx/ evidence, as written by
#                          `certify-v1 --produce --root DIR`).
#   --only G01,G02         Restrict production/evaluation to these gates.
#   --heavy                Pass --heavy to produce_gate_artifacts.sh (G02
#                          sanitizer sweep, full G01 repro build).
#   --jobs N               Parallel jobs for the producer (default nproc).
#   --timeout S            Per-command timeout for the producer.
#   --require-bin NAME     Extra binary that must exist in --build-dir
#                          (repeatable).  cyber, cyberd, cyber-mcp and
#                          libcyber_harness.so are always required.
#   --skip-certify-v2      Do not run certify-v2 (sandbox validation only; it
#                          is forced when --certify-root is not <repo>/.cyber).
#   --help                 Show this header.
#
# ENV (flags win)
#   CYBER_BUILD_DIR  CYBER_CERTIFY_ROOT  CYBER_SCRATCH_DIR  CYBER_FROM_RECEIPTS
#   CYBER_ALLOW_DIRTY  CYBER_ALLOW_INCOMPLETE  CYBER_SKIP_CERTIFY_V2
#   CYBER_BACKUP_ROOT (default <certify-root>/backups)
#
# ORDER OF OPERATIONS
#   1. Preconditions: git HEAD + epoch recorded, clean tree (or --allow-dirty),
#      required binaries present, producer/consumer inputs resolvable.
#   2. Backup .cyber/certify-v1 and .cyber/certify-v2 into a timestamped dir
#      BEFORE anything is written.  No receipt is ever deleted.
#   3. Scratch: produce_gate_artifacts.sh --run --out <scratch>/artifacts, then
#      `cyber certify-v1 --produce --root <scratch>/receipts
#       --artifacts <scratch>/artifacts --require-fresh --head-epoch <HEAD>`.
#   4. Cross-check the scratch set with `cyber certify-v1 --require-fresh-sha`.
#   5. Per gate G01..G14: install only when the receipt is PASS, its head_sha is
#      exactly HEAD, its receipt/artifact/evidence files are at or after HEAD's
#      commit time, every evidence sha256 matches, and the aggregate also says
#      PASS.  Otherwise keep the existing receipt and report the reason.
#   6. `cyber certify-v2` from the repo, print its table and certified_v2.
#   7. Exit non-zero when a gate was not installed or v2 is not certified,
#      unless --allow-incomplete.
#
# RESTORE A BACKUP
#   The backup dir is printed as:
#     <certify-root>/backups/certify-final-<UTC>-<pid>/
#   It contains full copies of certify-v1/ and certify-v2/.  To restore:
#     cp -a "$BACKUP/certify-v1/." .cyber/certify-v1/
#     cp -a "$BACKUP/certify-v2/." .cyber/certify-v2/   # when present
#   This copies the saved receipts over the installed ones.  A receipt that did
#   not exist in the backup is left in place on purpose - the script never
#   deletes a receipt; remove it by hand only after comparing both trees.
#
# HONESTY FLOORS
#   - A receipt is installed only from a PASS that is bound to this HEAD and
#     whose evidence is fresh; a stale or NODATA receipt is never copied.
#   - Nothing is fabricated or rewritten: evidence shas are checked against the
#     receipt, and the receipt seal is checked by the shipped certify-v1.
#   - certify-v2 always runs when the real root is in use, even when gates are
#     incomplete; its verdict is reported as-is.
#
# Exit: 0 certified / --allow-incomplete, 1 incomplete or precondition failure,
#       2 usage error.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$SCRIPT_DIR/../.." && pwd)

DRY_RUN=0
ALLOW_DIRTY=${CYBER_ALLOW_DIRTY:-0}
ALLOW_INCOMPLETE=${CYBER_ALLOW_INCOMPLETE:-0}
SKIP_V2=${CYBER_SKIP_CERTIFY_V2:-0}
HEAVY=0
ONLY=""
JOBS=$(nproc 2>/dev/null || echo 4)
TIMEOUT=""
BUILD_DIR=${CYBER_BUILD_DIR:-}
CERTIFY_ROOT=${CYBER_CERTIFY_ROOT:-}
SCRATCH=${CYBER_SCRATCH_DIR:-}
FROM_RECEIPTS=${CYBER_FROM_RECEIPTS:-}
BACKUP_ROOT=${CYBER_BACKUP_ROOT:-}
EXTRA_BINS=()

GATES=(G01 G02 G03 G04 G05 G06 G07 G08 G09 G10 G11 G12 G13 G14)
HEAD_SHA=""
HEAD_EPOCH=0
BACKUP_DIR=""
RECEIPT_DIR=""
CHECK_JSON=""
V2_OK=0
INSTALLED=0
IN_SCOPE=0

usage() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"; }

die()  { printf 'certify_final: %s\n' "$*" >&2; exit 1; }
note() { printf 'certify_final: %s\n' "$*"; }
warn() { printf 'certify_final: WARN: %s\n' "$*" >&2; }

while (($# > 0)); do
    case "$1" in
        --dry-run)          DRY_RUN=1; shift ;;
        --allow-dirty)      ALLOW_DIRTY=1; shift ;;
        --allow-incomplete) ALLOW_INCOMPLETE=1; shift ;;
        --build-dir)        BUILD_DIR=${2:?--build-dir needs a value}; shift 2 ;;
        --repo)             REPO=${2:?--repo needs a value}; shift 2 ;;
        --certify-root)     CERTIFY_ROOT=${2:?--certify-root needs a value}; shift 2 ;;
        --scratch)          SCRATCH=${2:?--scratch needs a value}; shift 2 ;;
        --from-receipts)    FROM_RECEIPTS=${2:?--from-receipts needs a value}; shift 2 ;;
        --only)             ONLY=${2:?--only needs a value}; shift 2 ;;
        --heavy)            HEAVY=1; shift ;;
        --jobs)             JOBS=${2:?--jobs needs a value}; shift 2 ;;
        --timeout)          TIMEOUT=${2:?--timeout needs a value}; shift 2 ;;
        --require-bin)      EXTRA_BINS+=("${2:?--require-bin needs a value}"); shift 2 ;;
        --skip-certify-v2)  SKIP_V2=1; shift ;;
        --help|-h)          usage; exit 0 ;;
        *) printf 'certify_final: unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
done

# Resolve relative paths against the repo, like produce_gate_artifacts.sh.
abs_repo_path() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$REPO" "$1" ;; esac; }
REPO=$(abs_repo_path "$REPO")
REPO=$(cd "$REPO" && pwd)
BUILD_DIR=$(abs_repo_path "${BUILD_DIR:-build}")
CERTIFY_ROOT=$(abs_repo_path "${CERTIFY_ROOT:-.cyber}")
[[ -n "$BACKUP_ROOT" ]] && BACKUP_ROOT=$(abs_repo_path "$BACKUP_ROOT")
[[ -n "$SCRATCH" ]] && SCRATCH=$(abs_repo_path "$SCRATCH")
[[ -n "$FROM_RECEIPTS" ]] && FROM_RECEIPTS=$(abs_repo_path "$FROM_RECEIPTS")

selected() { # selected G0x
    local gate=$1 item
    local -a items
    [[ -z "$ONLY" ]] && return 0
    IFS=',' read -r -a items <<< "$ONLY"
    for item in "${items[@]}"; do [[ "$item" == "$gate" ]] && return 0; done
    return 1
}

# ------------------------------------------------------------------ JSON read
# Receipts are canonical compact JSON.  jq is used when present; the sed/grep
# fallbacks cover exactly the fixed field order written by the producers.
have_jq() { command -v jq >/dev/null 2>&1; }

json_str() { # json_str FILE KEY - top-level string field
    local file=$1 key=$2 value=""
    if have_jq; then
        # `has` keeps a boolean false (certified_v2:false) from collapsing to "".
        value=$(jq -r --arg k "$key" \
            'if type=="object" and has($k) then .[$k] else empty end' \
            "$file" 2>/dev/null || true)
    fi
    if [[ -z "$value" ]]; then
        value=$(grep -o "\"$key\":\"[^\"]*\"" "$file" | head -1 |
            sed 's/^[^:]*:"//; s/"$//' || true)
    fi
    if [[ -z "$value" ]]; then
        # Unquoted booleans/numbers (certified_v2:false, counts).
        value=$(grep -o "\"$key\":\(true\|false\|-\?[0-9][0-9.]*\)" "$file" | head -1 |
            sed 's/^[^:]*://' || true)
    fi
    printf '%s' "$value"
}

report_gate_status() { # report_gate_status REPORT_JSON GATE
    local file=$1 gate=$2
    if have_jq; then
        jq -r --arg g "$gate" '.gates[]? | select(.id==$g) | .status' "$file" | head -1
    else
        grep -o "\"id\":\"$gate\",\"title\":\"[^\"]*\",\"status\":\"[^\"]*\"" "$file" |
            head -1 | sed 's/.*"status":"//; s/"$//' || true
    fi
}

evidence_pairs() { # evidence_pairs RECEIPT -> "path<TAB>sha256" per entry
    local file=$1
    if have_jq; then
        jq -r '.evidence[]? | [.path, .sha256] | @tsv' "$file"
    else
        grep -o '"path":"[^"]*","sha256":"[^"]*"' "$file" |
            sed 's/"path":"//; s/","sha256":"/\t/; s/"$//' || true
    fi
}

mtime_of() { stat -c %Y "$1" 2>/dev/null || echo 0; }

# ---------------------------------------------------------------- preconditions
check_preconditions() {
    command -v git >/dev/null 2>&1 || die "git is required"
    [[ -d "$REPO/.git" ]] || die "not a git checkout: $REPO"
    HEAD_SHA=$(git -C "$REPO" rev-parse HEAD 2>/dev/null) || die "cannot resolve HEAD in $REPO"
    HEAD_EPOCH=$(git -C "$REPO" log -1 --format=%ct HEAD 2>/dev/null || true)
    [[ "$HEAD_EPOCH" =~ ^[0-9]+$ ]] && ((HEAD_EPOCH > 0)) ||
        die "cannot resolve HEAD commit time (needs a positive epoch)"
    note "HEAD=$HEAD_SHA epoch=$HEAD_EPOCH"

    local dirty
    dirty=$(git -C "$REPO" status --porcelain)
    if [[ -n "$dirty" ]]; then
        if ((ALLOW_DIRTY)); then
            warn "working tree is not clean; proceeding because --allow-dirty"
        elif ((DRY_RUN)); then
            warn "working tree is not clean (a real run would refuse without --allow-dirty)"
        else
            die "working tree is not clean; commit/stash or pass --allow-dirty"
        fi
    else
        note "working tree clean"
    fi

    [[ -d "$BUILD_DIR" ]] || die "build dir missing: $BUILD_DIR"
    local bin
    for bin in cyber cyberd cyber-mcp libcyber_harness.so "${EXTRA_BINS[@]+"${EXTRA_BINS[@]}"}"; do
        if [[ ! -e "$BUILD_DIR/$bin" ]]; then
            if ((DRY_RUN)); then warn "required binary missing: $BUILD_DIR/$bin"
            else die "required binary missing: $BUILD_DIR/$bin"; fi
        fi
    done

    if [[ -n "$FROM_RECEIPTS" ]]; then
        [[ -d "$FROM_RECEIPTS" ]] || die "--from-receipts dir missing: $FROM_RECEIPTS"
    else
        [[ -x "$REPO/scripts/verify/produce_gate_artifacts.sh" ]] ||
            die "producer not executable: $REPO/scripts/verify/produce_gate_artifacts.sh"
    fi

    if [[ "$CERTIFY_ROOT" != "$REPO/.cyber" ]] && ((SKIP_V2 == 0)); then
        # certify-v2 reads .cyber relative to the repo, so it cannot judge a
        # sandbox root.  The header documents this as forced; force it.
        SKIP_V2=1
        note "sandbox --certify-root: forcing --skip-certify-v2 (certify-v2 reads .cyber from the repo)"
    fi
    if ((SKIP_V2 == 0)) && [[ "$BUILD_DIR" != "$REPO/build" ]]; then
        # The shipped gate table runs "./build/cyber" and "./build/test_*".
        die "certify-v2's gate table runs ./build/*; use --build-dir $REPO/build or --skip-certify-v2"
    fi
}

# ---------------------------------------------------------------------- backup
make_backup() {
    local stamp dir
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    dir="${BACKUP_ROOT:-$CERTIFY_ROOT/backups}/certify-final-$stamp-$$"
    mkdir -p "$dir"
    local name
    for name in certify-v1 certify-v2; do
        if [[ -e "$CERTIFY_ROOT/$name" ]]; then
            cp -a "$CERTIFY_ROOT/$name" "$dir/"
            note "backed up $CERTIFY_ROOT/$name -> $dir/$name"
        else
            note "no $CERTIFY_ROOT/$name to back up"
        fi
    done
    BACKUP_DIR=$dir
    note "backup complete: $BACKUP_DIR (nothing was deleted)"
}

# -------------------------------------------------------------------- scratch
prepare_scratch() {
    if [[ -z "$SCRATCH" ]]; then
        mkdir -p /tmp/opencode 2>/dev/null || true
        SCRATCH=$(mktemp -d /tmp/opencode/certify-final.XXXXXXXX 2>/dev/null ||
                  mktemp -d)
    else
        mkdir -p "$SCRATCH"
    fi
    note "scratch: $SCRATCH"
}

run_producer() {
    local -a args=(--run --repo "$REPO" --build-dir "$BUILD_DIR"
                   --out "$SCRATCH/artifacts" --jobs "$JOBS")
    ((HEAVY)) && args+=(--heavy)
    [[ -n "$ONLY" ]] && args+=(--only "$ONLY")
    [[ -n "$TIMEOUT" ]] && args+=(--timeout "$TIMEOUT")
    local rc=0
    "$REPO/scripts/verify/produce_gate_artifacts.sh" "${args[@]}" || rc=$?
    ((rc == 1)) && die "produce_gate_artifacts.sh usage error"
    note "producer rc=$rc (2 means some producer rc was non-zero; classified below)"
}

run_produce_receipts() {
    local rc=0
    local -a only_args=()
    [[ -n "$ONLY" ]] && only_args=(--only "$ONLY")
    "$BUILD_DIR/cyber" certify-v1 --produce --root "$SCRATCH/receipts" \
        --artifacts "$SCRATCH/artifacts" --repo "$REPO" "${only_args[@]}" \
        --require-fresh --head-epoch "$HEAD_EPOCH" --json \
        > "$SCRATCH/certify_v1_produce.json" || rc=$?
    note "certify-v1 --produce rc=$rc (0 CERTIFIED, 2 FAIL, 3 NODATA)"
    RECEIPT_DIR="$SCRATCH/receipts"
}

check_scratch_receipts() {
    local rc=0
    CHECK_JSON="$SCRATCH/certify_v1_check.json"
    "$BUILD_DIR/cyber" certify-v1 --root "$RECEIPT_DIR" --require-fresh-sha \
        --head-time "$HEAD_EPOCH" --json > "$CHECK_JSON" || rc=$?
    note "certify-v1 --require-fresh-sha rc=$rc (cross-check of the scratch set)"
}

# ------------------------------------------------------------------ evaluation
# evaluate_gate Gxx -> prints a verdict; returns 0 only for an installable PASS.
# It never rewrites a receipt: every rejection is typed and named.
evaluate_gate() {
    local gate=$1
    local receipt="$RECEIPT_DIR/$gate.json"
    local status head art mtime agg path sha src actual emtime

    if [[ ! -f "$receipt" ]]; then printf 'NODATA:no-receipt'; return 1; fi
    status=$(json_str "$receipt" status)
    head=$(json_str "$receipt" head_sha)
    art=$(json_str "$receipt" artifact_path)

    if [[ "$status" != "PASS" ]]; then printf '%s' "$status"; return 1; fi
    if [[ "$head" != "$HEAD_SHA" ]]; then printf 'NODATA:head-mismatch:%s' "${head:-none}"; return 1; fi

    mtime=$(mtime_of "$receipt")
    if ((mtime < HEAD_EPOCH)); then printf 'NODATA:receipt-stale:mtime=%s' "$mtime"; return 1; fi

    if [[ -n "$CHECK_JSON" && -f "$CHECK_JSON" ]]; then
        agg=$(report_gate_status "$CHECK_JSON" "$gate")
        if [[ "$agg" != "PASS" ]]; then
            printf 'NODATA:aggregate-%s' "${agg:-missing}"; return 1
        fi
    fi

    if [[ -z "$art" || "$art" == NODATA:* ]]; then
        printf 'NODATA:no-artifact-path'; return 1
    fi
    # The contract is "all paths relative to the repo", so a relative
    # artifact_path resolves against --repo, never the caller's cwd.
    art=$(abs_repo_path "$art")
    if [[ ! -f "$art" ]]; then printf 'NODATA:artifact-path-missing:%s' "$art"; return 1; fi
    mtime=$(mtime_of "$art")
    if ((mtime < HEAD_EPOCH)); then printf 'NODATA:artifact-stale:%s' "$art"; return 1; fi

    while IFS=$'\t' read -r path sha; do
        [[ -z "$path" ]] && continue
        src="$RECEIPT_DIR/$path"
        if [[ ! -f "$src" ]]; then printf 'NODATA:evidence-missing:%s' "$path"; return 1; fi
        actual=$(sha256sum "$src" 2>/dev/null | awk '{print $1}' || true)
        if [[ "$actual" != "$sha" ]]; then printf 'FAIL:evidence-sha:%s' "$path"; return 1; fi
        emtime=$(mtime_of "$src")
        if ((emtime < HEAD_EPOCH)); then printf 'NODATA:evidence-stale:%s' "$path"; return 1; fi
    done < <(evidence_pairs "$receipt")

    printf 'PASS'
    return 0
}

install_gate() {
    local gate=$1 receipt="$RECEIPT_DIR/$1.json"
    local target="$CERTIFY_ROOT/certify-v1/$gate.json"
    local tmp="$target.tmp.$$"
    local old="absent" path sha src dst actual
    [[ -f "$target" ]] && old=$(json_str "$target" status)
    mkdir -p "$CERTIFY_ROOT/certify-v1"
    # Evidence first: the receipt is the seal that names it, so it is written
    # last, atomically.  Every copied file is re-hashed at its destination.
    while IFS=$'\t' read -r path sha; do
        [[ -z "$path" ]] && continue
        src="$RECEIPT_DIR/$path"
        dst="$CERTIFY_ROOT/certify-v1/$path"
        mkdir -p "$(dirname "$dst")"
        cp -p "$src" "$dst"
        actual=$(sha256sum "$dst" 2>/dev/null | awk '{print $1}' || true)
        [[ "$actual" == "$sha" ]] ||
            die "evidence copy failed sha check: $dst (expected $sha, got ${actual:-none})"
    done < <(evidence_pairs "$receipt")
    cp -p "$receipt" "$tmp"
    cmp -s "$receipt" "$tmp" || die "receipt copy mismatch: $tmp"
    mv -f "$tmp" "$target"
    note "INSTALL $gate -> $target (replaced: $old)"
    INSTALLED=$((INSTALLED + 1))
}

# Prints the plan/outcome for every gate in scope.  In dry-run it never writes.
process_gates() {
    local gate verdict
    for gate in "${GATES[@]}"; do
        selected "$gate" || continue
        IN_SCOPE=$((IN_SCOPE + 1))
        if verdict=$(evaluate_gate "$gate"); then
            if ((DRY_RUN)); then
                note "PLAN  install $gate (PASS, HEAD-bound, fresh)"
            else
                install_gate "$gate"
            fi
        else
            note "KEEP  $gate: $verdict"
        fi
    done
}

# ----------------------------------------------------------------- certify-v2
run_certify_v2() {
    if ((SKIP_V2)); then
        note "certify-v2 skipped (--skip-certify-v2)"
        return 0
    fi
    local receipt="$CERTIFY_ROOT/certify-v2/receipt.json"
    local rc=0 certified="false"
    note "running: cyber certify-v2 --repo $REPO --receipt $receipt"
    ( cd "$REPO" && "$BUILD_DIR/cyber" certify-v2 --repo "$REPO" --receipt "$receipt" ) || rc=$?
    if [[ -f "$receipt" ]]; then
        certified=$(json_str "$receipt" certified_v2)
    fi
    printf 'certified_v2=%s (certify-v2 exit=%s, receipt=%s)\n' "$certified" "$rc" "$receipt"
    [[ "$certified" == "true" ]] && V2_OK=1
}

# ------------------------------------------------------------------------ plan
print_plan() {
    note "dry-run: no backup, no producer, no install, no certify-v2 write"
    note "HEAD=$HEAD_SHA epoch=$HEAD_EPOCH"
    note "build=$BUILD_DIR certify-root=$CERTIFY_ROOT"
    note "backup would go to: ${BACKUP_ROOT:-$CERTIFY_ROOT/backups}/certify-final-<UTC>-<pid>/"
    if [[ -n "$FROM_RECEIPTS" ]]; then
        note "source receipts: $FROM_RECEIPTS (producer skipped)"
    else
        note "would run: scripts/verify/produce_gate_artifacts.sh --run --repo $REPO --build-dir $BUILD_DIR --out <scratch>/artifacts --jobs $JOBS$([[ -n $ONLY ]] && echo " --only $ONLY")$(((HEAVY)) && echo ' --heavy')"
        note "would run: $BUILD_DIR/cyber certify-v1 --produce --root <scratch>/receipts --artifacts <scratch>/artifacts --repo $REPO --require-fresh --head-epoch $HEAD_EPOCH --json"
    fi
    note "would run: $BUILD_DIR/cyber certify-v1 --root <scratch>/receipts --require-fresh-sha --head-time $HEAD_EPOCH --json"
    if ((SKIP_V2)); then
        note "would skip certify-v2 (--skip-certify-v2)"
    else
        note "would run: (cd $REPO && $BUILD_DIR/cyber certify-v2 --repo $REPO --receipt $CERTIFY_ROOT/certify-v2/receipt.json)"
    fi
}

# ------------------------------------------------------------------------ main
check_preconditions

if ((DRY_RUN)); then
    print_plan
    if [[ -n "$FROM_RECEIPTS" ]]; then
        # Raw checks only: the aggregate seal check runs in a real run.
        RECEIPT_DIR=$FROM_RECEIPTS
        CHECK_JSON=""
        process_gates
    fi
    exit 0
fi

prepare_scratch
make_backup

if [[ -n "$FROM_RECEIPTS" ]]; then
    RECEIPT_DIR=$FROM_RECEIPTS
    note "using existing receipts: $RECEIPT_DIR"
else
    run_producer
    run_produce_receipts
fi
check_scratch_receipts
process_gates

run_certify_v2

note "installed $INSTALLED/$IN_SCOPE in-scope gates"
if ((IN_SCOPE == 0)); then
    note "no gates were in scope ($ONLY)"
fi

if ((INSTALLED < IN_SCOPE)) || ((V2_OK == 0)); then
    if ((ALLOW_INCOMPLETE)); then
        note "INCOMPLETE (allowed by --allow-incomplete): not every gate is installed or certified"
        exit 0
    fi
    note "INCOMPLETE: a gate was not installed or certify-v2 is not certified"
    exit 1
fi
note "COMPLETE: every in-scope gate installed and certify-v2 certified"
exit 0
