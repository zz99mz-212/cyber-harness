#!/usr/bin/env bash
# repin_contracts.sh - re-pin STALE probe-source pins from a contracts verify report.
#
# WHY
#   src/metrology/contract_registry_pins.inc holds one SHA-256 per registered
#   probe: the Merkle composite over (path, sha256(bytes)) of the probe's source
#   artifact set.  `cyber contracts verify --require-fresh-sha` classifies each
#   probe FRESH / STALE / NODATA:<reason>.  A STALE probe means the source it was
#   validated against changed, so its claim must be re-validated.  The documented
#   procedure is to replace each STALE entry's pin with the verifier's *measured*
#   value - never the reverse, and never a pin that was not measured.
#
#   This tool automates exactly that procedure and refuses everything else.
#
# USAGE
#   scripts/verify/repin_contracts.sh [--dry-run|--apply] [--pins PATH] REPORT_JSON
#
#     REPORT_JSON   output of (run from the repository root):
#                     ./build/cyber contracts verify --require-fresh-sha --json
#                   The report may contain the human PROBE-FRESHNESS / RED lines
#                   before the JSON; the last cyber_contracts_report.v1 object
#                   is used.  A report with any other schema is refused.
#     --dry-run     default.  Print the planned old->new table, write nothing.
#     --apply       Write the pins file (atomic temp+rename, original kept as
#                   PATH.bak).  Only STALE entries are ever touched.
#     --pins PATH   pins file to edit (default:
#                   <repo>/src/metrology/contract_registry_pins.inc).
#
# WHAT IT CHANGES
#   Only an entry that is ALL of:
#     - classified STALE in the report (a failure of the form
#       RED:contracts:stale-artifact:<id>:pinned=<pinned>:measured=<measured>),
#     - present exactly once in the pins file,
#     - whose on-disk pin equals the report's pinned= value, and
#     - whose report measured= is exactly 64 hex characters.
#   FRESH entries and NODATA entries are never modified: the report names no
#   fresh id, and NODATA failures are ignored by the parser.
#
# REFUSALS (exit 1, nothing written)
#   - report missing, unreadable, or not a cyber_contracts_report.v1 object
#     with freshness.required=true and a failures array
#   - malformed stale failure line, bad id, or conflicting duplicate ids
#   - measured= empty or not exactly 64 hex
#   - pinned= is NONE (an unpinned probe is not "replaced"; pin it deliberately)
#   - an id absent from the pins file, or present more than once
#   - any STALE id whose on-disk pin differs from the report's pinned=
#   The whole report is preflighted before a single byte is written, so one bad
#   entry refuses the entire run.
#
# EXIT
#   0  success (dry-run: plan printed; apply: file written or already up to date)
#   1  refused / malformed input / I/O error
#
# DEPENDENCIES: bash, python3 (JSON parsing), awk/sed/grep, coreutils.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)

PINS="$REPO_ROOT/src/metrology/contract_registry_pins.inc"
MODE="dry-run"
REPORT=""

usage() {
    sed -n '2,60p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

die() { printf 'repin: REFUSE: %s\n' "$*" >&2; exit 1; }

while (($#)); do
    case "$1" in
        --dry-run) MODE="dry-run" ;;
        --apply) MODE="apply" ;;
        --pins)
            (($# >= 2)) || die "--pins needs a path"
            PINS="$2"
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        --)
            shift
            (($# == 1)) || die "expected exactly one report path"
            REPORT="$1"
            ;;
        -*)
            die "unknown option: $1"
            ;;
        *)
            [[ -z $REPORT ]] || die "expected exactly one report path"
            REPORT="$1"
            ;;
    esac
    shift
done

[[ -n $REPORT ]] || die "missing REPORT_JSON (see --help)"
[[ -f $REPORT ]] || die "report not found: $REPORT"
[[ -r $REPORT ]] || die "report not readable: $REPORT"
[[ -f $PINS ]] || die "pins file not found: $PINS"

command -v python3 >/dev/null 2>&1 || die "python3 is required to parse the JSON report"

# ---------------------------------------------------------------------------
# 1. Parse and validate the report.  Emit metadata plus one TAB-separated
#    "STALE<TAB>id<TAB>pinned<TAB>measured" line per stale probe.
# ---------------------------------------------------------------------------
PARSED=$(python3 - "$REPORT" <<'PY'
import json, re, sys

path = sys.argv[1]
try:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
except OSError as exc:
    sys.exit("cannot read report: %s" % exc)

obj = None
for line in reversed([l.strip() for l in raw.splitlines() if l.strip()]):
    if not line.startswith("{"):
        continue
    try:
        cand = json.loads(line)
    except Exception:
        continue
    if isinstance(cand, dict) and cand.get("schema") == "cyber_contracts_report.v1":
        obj = cand
        break
if obj is None:
    sys.exit("no cyber_contracts_report.v1 JSON object found")

freshness = obj.get("freshness")
if not isinstance(freshness, dict) or freshness.get("required") is not True:
    sys.exit("report has no freshness block with required=true")

failures = obj.get("failures")
if not isinstance(failures, list):
    sys.exit("report failures is not an array")

hex64 = re.compile(r"^[0-9a-fA-F]{64}$")
idre = re.compile(r"^[A-Za-z0-9_.-]+$")
seen = {}
nodata = 0
for item in failures:
    if not isinstance(item, str):
        sys.exit("non-string failure entry")
    if item.startswith("NODATA"):
        nodata += 1
        continue
    prefix = "RED:contracts:stale-artifact:"
    if not item.startswith(prefix):
        continue
    m = re.match(r"^([^:]+):pinned=([^:]*):measured=(.*)$", item[len(prefix):])
    if not m:
        sys.exit("malformed stale failure: %s" % item)
    pid, pinned, measured = m.groups()
    if not idre.match(pid):
        sys.exit("bad probe id in report: %r" % pid)
    if pinned != "NONE":
        if not hex64.match(pinned):
            sys.exit("pinned is not 64-hex or NONE for %s: %r" % (pid, pinned))
        pinned = pinned.lower()
    measured = measured.strip()
    if not hex64.match(measured):
        sys.exit("measured is empty or not 64-hex for %s: %r" % (pid, measured))
    measured = measured.lower()
    if pid in seen and seen[pid] != (pinned, measured):
        sys.exit("conflicting duplicate stale entry for %s" % pid)
    seen[pid] = (pinned, measured)

print("declared_stale=%s" % freshness.get("stale_artifacts"))
print("declared_fresh=%s" % freshness.get("fresh_artifacts"))
print("declared_nodata=%d" % nodata)
print("stale_entries=%d" % len(seen))
for pid in sorted(seen):
    pinned, measured = seen[pid]
    print("STALE\t%s\t%s\t%s" % (pid, pinned, measured))
PY
) || die "report rejected by parser"

DECLARED_STALE=""
DECLARED_FRESH=""
DECLARED_NODATA=""
STALE_ENTRIES=""
declare -A REPORT_PIN=() REPORT_MEASURED=()
while IFS= read -r line; do
    case "$line" in
        declared_stale=*) DECLARED_STALE=${line#*=} ;;
        declared_fresh=*) DECLARED_FRESH=${line#*=} ;;
        declared_nodata=*) DECLARED_NODATA=${line#*=} ;;
        stale_entries=*) STALE_ENTRIES=${line#*=} ;;
        STALE$'\t'*)
            IFS=$'\t' read -r _ id pinned measured <<<"$line"
            REPORT_PIN["$id"]=$pinned
            REPORT_MEASURED["$id"]=$measured
            ;;
        *) die "unexpected parser output: $line" ;;
    esac
done <<<"$PARSED"

((STALE_ENTRIES == ${#REPORT_PIN[@]})) ||
    die "parser reported $STALE_ENTRIES stale entries but emitted ${#REPORT_PIN[@]}"

# ---------------------------------------------------------------------------
# 2. Index the pins file.  Each pin line is exactly:
#        {"CW_30_01", "<64 hex>"},
#    (optional trailing comma, leading whitespace).  Comments are ignored.
# ---------------------------------------------------------------------------
mapfile -t PIN_LINES <"$PINS"
declare -A DISK_LINE=() DISK_PIN=()
pin_re='^[[:space:]]*\{"([A-Za-z0-9_.-]+)",[[:space:]]*"([0-9a-fA-F]{64})"\},?[[:space:]]*$'
for i in "${!PIN_LINES[@]}"; do
    line=${PIN_LINES[$i]}
    if [[ $line =~ $pin_re ]]; then
        id=${BASH_REMATCH[1]}
        sha=${BASH_REMATCH[2],,}
        if [[ -n ${DISK_LINE[$id]:-} ]]; then
            die "duplicate pin entry for $id in $PINS (lines $((DISK_LINE[$id] + 1)) and $((i + 1)))"
        fi
        DISK_LINE["$id"]=$i
        DISK_PIN["$id"]=$sha
    fi
done

# ---------------------------------------------------------------------------
# 3. Preflight every stale entry.  Nothing is written until all pass.
# ---------------------------------------------------------------------------
declare -A NEW_PIN=()
REFUSED=0
for id in "${!REPORT_PIN[@]}"; do
    pinned=${REPORT_PIN[$id]}
    measured=${REPORT_MEASURED[$id]}
    if [[ $pinned == NONE ]]; then
        printf 'repin: REFUSE: %s is STALE but unpinned (pinned=NONE); pin it deliberately\n' "$id" >&2
        REFUSED=1
        continue
    fi
    if [[ -z ${DISK_LINE[$id]:-} ]]; then
        printf 'repin: REFUSE: %s is STALE in the report but absent from %s\n' "$id" "$PINS" >&2
        REFUSED=1
        continue
    fi
    if [[ ${DISK_PIN[$id]} != "$pinned" ]]; then
        printf 'repin: REFUSE: %s on-disk pin %s != report pinned %s (report is for another tree?)\n' \
            "$id" "${DISK_PIN[$id]}" "$pinned" >&2
        REFUSED=1
        continue
    fi
    [[ $measured =~ ^[0-9a-f]{64}$ ]] ||
        die "$id measured is not exactly 64 lowercase hex: $measured"
    NEW_PIN["$id"]=$measured
done
((REFUSED == 0)) || die "preflight failed; no changes written"

# ---------------------------------------------------------------------------
# 4. Print the per-id table and counts.
# ---------------------------------------------------------------------------
CHANGED=0
NOOP=0
printf '%-10s %-64s -> %s\n' "id" "old pin" "new pin"
for id in $(printf '%s\n' "${!NEW_PIN[@]}" | sort); do
    old=${DISK_PIN[$id]}
    new=${NEW_PIN[$id]}
    if [[ $old == "$new" ]]; then
        ((NOOP += 1)) || true
    else
        ((CHANGED += 1)) || true
    fi
    printf '%-10s %-64s -> %s\n' "$id" "$old" "$new"
done
printf 'counts: stale_entries=%d declared_stale=%s declared_fresh=%s nodata_ignored=%s to_repin=%d noop=%d\n' \
    "$STALE_ENTRIES" "${DECLARED_STALE:-?}" "${DECLARED_FRESH:-?}" "${DECLARED_NODATA:-?}" "$CHANGED" "$NOOP"

if [[ $MODE == dry-run ]]; then
    printf 'mode: dry-run (no file written; rerun with --apply)\n'
    exit 0
fi

if ((CHANGED == 0)); then
    printf 'mode: apply (nothing to change)\n'
    exit 0
fi

# ---------------------------------------------------------------------------
# 5. Apply: rewrite only the matched lines, temp file in the same directory,
#    keep the original as .bak, then rename.
# ---------------------------------------------------------------------------
TMP=$(mktemp "${PINS}.repin.XXXXXX")
trap 'rm -f "$TMP"' EXIT
for i in "${!PIN_LINES[@]}"; do
    line=${PIN_LINES[$i]}
    replaced=0
    if [[ $line =~ $pin_re ]]; then
        id=${BASH_REMATCH[1]}
        if [[ -n ${NEW_PIN[$id]:-} && ${DISK_PIN[$id]} != "${NEW_PIN[$id]}" ]]; then
            old=${DISK_PIN[$id]}
            new=${NEW_PIN[$id]}
            line=${line/"$old"/"$new"}
            replaced=1
        fi
    fi
    if ((i > 0)); then printf '\n' >>"$TMP"; fi
    printf '%s' "$line" >>"$TMP"
    ((replaced == 0)) || true
done
# Preserve the source's trailing-newline shape.
if [[ -n $(tail -c 1 "$PINS") ]]; then :; else printf '\n' >>"$TMP"; fi

chmod "$(stat -c %a "$PINS")" "$TMP"
cp -p "$PINS" "${PINS}.bak"
mv -f "$TMP" "$PINS"
trap - EXIT
printf 'mode: apply (wrote %s, backup %s.bak, %d pin(s) updated)\n' "$PINS" "$PINS" "$CHANGED"
