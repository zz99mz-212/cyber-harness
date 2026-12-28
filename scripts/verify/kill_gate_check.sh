#!/usr/bin/env bash
# =============================================================================
# kill_gate_check.sh - enforce verification/KILL-GATES.tsv against the plans.
#
# Extracts every KG-* / KG_* gate id and EXP-* experiment id from
# plans/MASTER-*.md and plans/plans/*.md (ranges are expanded, A17-KG-nn is
# canonicalised to KG-A17-nn, placeholders such as KG-xx/KG-A17-nn are
# ignored), then verifies:
#
#   1. every discovered id has exactly one row in verification/KILL-GATES.tsv;
#   2. no stale id exists in the TSV that is absent from the plans;
#   3. every row has 6 TSV columns, a known source plan file, an owner, and a
#      valid status: RUNNABLE, DECLARED, or NODATA:<non-empty-reason>;
#   4. any non-"-" probe or receipt path exists on disk;
#   5. a RUNNABLE row names a real test source/script (tests/*.cpp|c,
#      scripts/verify/*.sh) or an executable build/test_* binary AND an
#      existing SHA-bound receipt file.  The receipt must itself be sealed
#      ("payload_sha256": <64 hex>) and must name both the probe path and the
#      probe's SHA-256, so a RUNNABLE row whose receipt does not bind the
#      probe is RED.  A DECLARED/NODATA row cannot be silently promoted to
#      RUNNABLE without those artifacts.
#
# Usage: kill_gate_check.sh [--root DIR] [--register FILE] [--extract]
#   --root DIR       repository root (default: two directories above this script)
#   --register FILE  TSV register to check (default: verification/KILL-GATES.tsv)
#   --extract        print the deterministic sorted id list discovered in plans
#   -h, --help       print this header
#
# Output: PASS/FAIL summary plus sorted RED:<reason> lines on failure.
# Exit: 0 pass, 1 validation failure, 2 usage/setup error.
# Pure bash + awk + coreutils; LC_ALL=C; deterministic; no network.
# =============================================================================
set -u -o pipefail
export LC_ALL=C

ROOT=""
REGISTER=""
EXTRACT=0

usage() {
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root)
      [ "$#" -ge 2 ] || { echo "kill_gate_check: --root needs a value" >&2; exit 2; }
      ROOT=$2; shift ;;
    --register)
      [ "$#" -ge 2 ] || { echo "kill_gate_check: --register needs a value" >&2; exit 2; }
      REGISTER=$2; shift ;;
    --extract) EXTRACT=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "kill_gate_check: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${ROOT:-$SCRIPT_DIR/../..}
[ -d "$ROOT" ] || { echo "kill_gate_check: root not found: $ROOT" >&2; exit 2; }
ROOT=$(cd "$ROOT" && pwd)
[ -d "$ROOT/plans/plans" ] || { echo "kill_gate_check: plans/plans not found under $ROOT" >&2; exit 2; }

if [ -z "$REGISTER" ]; then
  REGISTER="$ROOT/verification/KILL-GATES.tsv"
elif [ -f "$REGISTER" ]; then
  REGISTER=$(cd "$(dirname "$REGISTER")" && pwd)/$(basename "$REGISTER")
elif [ -f "$ROOT/$REGISTER" ]; then
  REGISTER="$ROOT/$REGISTER"
fi

SCRATCH=${TMPDIR:-/tmp}
[ -d /tmp/opencode ] && SCRATCH=/tmp/opencode
WORK=$(mktemp -d "$SCRATCH/killgate.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT

CORPUS="$WORK/corpus"
IDS="$WORK/expected_ids"
: > "$CORPUS"
: > "$IDS"

# Deterministic corpus: MASTER first, then numbered plans in sorted order.
for f in "$ROOT"/plans/MASTER-*.md; do
  [ -f "$f" ] || continue
  sed 's/A17-KG-/KG-A17-/g' "$f" >> "$CORPUS"
  printf '\n' >> "$CORPUS"
done
while IFS= read -r f; do
  [ -f "$f" ] || continue
  sed 's/A17-KG-/KG-A17-/g' "$f" >> "$CORPUS"
  printf '\n' >> "$CORPUS"
done < <(find "$ROOT/plans/plans" -maxdepth 1 -name '*.md' -type f 2>/dev/null | sort)

[ -s "$CORPUS" ] || { echo "kill_gate_check: plan corpus is empty" >&2; exit 2; }

# --------------------------------------------------------------- individual ids
# Global KG-01..26, owned suffix families (KG-03-R2-*, KG-06-A..F, KG-07-*,
# KG-09-*, KG-31..47-*, KG-A*-*), named KG_* gates, and EXP ids.
grep -oE 'KG-[0-9]{2}(-[A-Za-z0-9]+)*' "$CORPUS" \
  | grep -vE '^(KG-03-R2|KG-[0-9]{2})$' \
  | awk -F- 'NF >= 3 { print }' >> "$WORK/ids_tmp" || true
# Bare globals KG-01..26 only (reject headings such as KG-47-* or ranges).
grep -oE 'KG-[0-9]{2}' "$CORPUS" \
  | awk -F- '$2 >= 1 && $2 <= 26 { print }' >> "$WORK/ids_tmp" || true
# Re-add explicit local suffix gates while excluding the KG-03-R2 prefix stub.
grep -oE 'KG-[0-9]{2}-(R2-[0-9]+|[0-9]+|[A-Z][A-Za-z0-9]*)' "$CORPUS" \
  | grep -vE '^KG-03-R2$' >> "$WORK/ids_tmp" || true
# Only specific KG-02/03/... suffix families are valid; drop range fragments
# like KG-32-2..37 left by plain tokenisation.
awk 'BEGIN {
       ok["KG-03"]=1; ok["KG-06"]=1; ok["KG-07"]=1; ok["KG-09"]=1;
       for (i=31;i<=44;i++) ok[sprintf("KG-%02d",i)]=1;
       ok["KG-47"]=1;
     }
     /^KG-[0-9][0-9]-/ {
       split($0,a,"-"); p=a[1] "-" a[2];
       if (!(p in ok)) next;
     }
     { print }' "$WORK/ids_tmp" > "$WORK/ids_filtered" || true
cat "$WORK/ids_filtered" >> "$IDS"

grep -oE 'KG-A[0-9]{2}-[A-Za-z0-9]+' "$CORPUS" \
  | grep -vE '^KG-A17-nn$' >> "$IDS" || true
grep -oE 'KG_CC_[0-9]+' "$CORPUS" >> "$IDS" || true
grep -oE 'KG_(PROVENANCE_TAMPER|CAPABILITY_AMPLIFY|RIGHTS_RANK_LEAK)' "$CORPUS" >> "$IDS" || true
grep -oE 'EXP-[0-9]{2}(-[0-9]{2}|-[A-H])?' "$CORPUS" \
  | awk -F- 'NF == 2 && ($2 < 1 || $2 > 39) { next } { print }' >> "$IDS" || true
grep -oE 'EXP-25-[0-9]{2}' "$CORPUS" >> "$IDS" || true
grep -oE 'EXP-44-[A-H]' "$CORPUS" >> "$IDS" || true

# ------------------------------------------------------------------- ranges
# KG-01..26 / KG-19..KG-22
for pat in 'KG-0[1-9]\.\.(KG-)?([0-9]{1,2})' 'KG-1[0-9]\.\.(KG-)?([0-9]{1,2})' \
           'KG-2[0-6]\.\.(KG-)?([0-9]{1,2})'; do
  grep -oE "$pat" "$CORPUS" | while IFS= read -r r; do
    a=${r%%..*}; a=${a#KG-}
    b=${r#*..}; b=${b#KG-}
    for i in $(seq $((10#$a)) $((10#$b))); do printf 'KG-%02d\n' "$i"; done
  done >> "$IDS"
done
# KG-32-1..4 / KG-31-1..KG-31-8 (same-plan numeric ranges)
grep -oE 'KG-[0-9]{2}-[0-9]+\.\.(KG-[0-9]{2}-)?[0-9]+(-[0-9]+)?' "$CORPUS" | while IFS= read -r r; do
  left=${r%%..*}; right=${r#*..}
  prefix=${left%-*}; a=${left##*-}
  # Skip cross-plan shorthand (e.g. KG-32-2..37-2).
  if [[ "$right" == KG-* ]]; then
    rp=${right%-*}; [[ "$rp" == "$prefix" ]] || continue
  elif [[ "$right" == *-* ]]; then
    continue
  fi
  b=${right##*-}
  for i in $(seq $((10#$a)) $((10#$b))); do printf '%s-%d\n' "$prefix" "$i"; done
done >> "$IDS"
# KG-A12-1..13 / KG-A14-01..12 etc.
grep -oE 'KG-A[0-9]{2}-[0-9]+\.\.(KG-A[0-9]{2}-)?[0-9]+' "$CORPUS" | while IFS= read -r r; do
  left=${r%%..*}; right=${r#*..}
  prefix=${left%-*}; a=${left##*-}; b=${right##*-}
  if [[ "$right" == KG-* ]]; then
    rp=${right%-*}; [[ "$rp" == "$prefix" ]] || continue
  fi
  for i in $(seq $((10#$a)) $((10#$b))); do
    if [[ "$a" =~ ^0[0-9]$ ]]; then printf '%s-%02d\n' "$prefix" "$i"; else printf '%s-%d\n' "$prefix" "$i"; fi
  done
done >> "$IDS"
# KG-A15-A..H and KG-06-A..F
grep -oE 'KG-A15-[A-H]\.\.[A-H]' "$CORPUS" | while IFS= read -r r; do
  a=${r#KG-A15-}; a=${a%%..*}; b=${r##*..}
  for c in $(seq $(printf '%d' "'$a") $(printf '%d' "'$b")); do
    printf 'KG-A15-%b\n' "\\$(printf '%03o' "$c")"
  done
done >> "$IDS"
grep -oE 'KG-06-[A-F]\.\.[A-F]' "$CORPUS" | while IFS= read -r r; do
  a=${r#KG-06-}; a=${a%%..*}; b=${r##*..}
  for c in $(seq $(printf '%d' "'$a") $(printf '%d' "'$b")); do
    printf 'KG-06-%b\n' "\\$(printf '%03o' "$c")"
  done
done >> "$IDS"
# EXP-04..06 / EXP-19..34 etc.
grep -oE 'EXP-[0-9]{2}\.\.(EXP-)?[0-9]{2}' "$CORPUS" | while IFS= read -r r; do
  a=${r%%..*}; a=${a#EXP-}
  b=${r#*..}; b=${b#EXP-}
  for i in $(seq $((10#$a)) $((10#$b))); do printf 'EXP-%02d\n' "$i"; done
done >> "$IDS"

sort -u "$IDS" -o "$IDS"

if [ "$EXTRACT" -eq 1 ]; then
  cat "$IDS"
  exit 0
fi

[ -f "$REGISTER" ] || { echo "kill_gate_check: register not found: $REGISTER" >&2; exit 2; }

FAILS="$WORK/failures"
ROWS="$WORK/tsv_ids"
: > "$FAILS"
: > "$ROWS"

add_fail() { printf '%s\n' "$1" >> "$FAILS"; }

# ------------------------------------------------------------- parse register
lineno=0
header_seen=0
row_count=0
while IFS= read -r line || [ -n "$line" ]; do
  lineno=$((lineno + 1))
  line=${line%$'\r'}
  case "$line" in
    ''|'#'*) continue ;;
  esac
  if [ "$header_seen" -eq 0 ] && [[ "$line" == id$'\t'* ]]; then
    header_seen=1
    if [ "$line" != $'id\tsource_plan\towner\tprobe_binary_or_script\treceipt_path\tstatus' ]; then
      add_fail "RED:bad-header:line-$lineno"
    fi
    continue
  fi
  header_seen=1
  row_count=$((row_count + 1))
  IFS=$'\t' read -r id source owner probe receipt status extra <<< "$line"
  if [ -n "${extra:-}" ]; then
    add_fail "RED:extra-columns:line-$lineno"
    continue
  fi
  if [ -z "${id:-}" ] || [ -z "${source:-}" ] || [ -z "${owner:-}" ] || \
     [ -z "${probe:-}" ] || [ -z "${receipt:-}" ] || [ -z "${status:-}" ]; then
    add_fail "RED:missing-column:line-$lineno"
    continue
  fi
  if ! [[ "$id" =~ ^(KG-[A-Za-z0-9-]+|KG_[A-Za-z0-9_]+|EXP-[A-Za-z0-9-]+)$ ]]; then
    add_fail "RED:bad-id:$id"
  fi
  printf '%s\n' "$id" >> "$ROWS"
  if ! grep -qxF -- "$id" "$WORK/seen_ids" 2>/dev/null; then
    printf '%s\n' "$id" >> "$WORK/seen_ids"
  else
    add_fail "RED:duplicate-id:$id"
  fi
  if ! [[ "$source" =~ ^(MASTER|[0-9]{2})$ ]]; then
    add_fail "RED:bad-source-plan:$id:$source"
  elif [ "$source" != "MASTER" ]; then
    if ! compgen -G "$ROOT/plans/plans/$source-*.md" >/dev/null; then
      add_fail "RED:source-plan-missing:$id:$source"
    fi
  fi
  if ! [[ "$owner" =~ ^P[0-9]{2}(,\ P[0-9]{2})*$ ]]; then
    add_fail "RED:bad-owner:$id:$owner"
  fi

  # Probe/receipt existence checks apply to every non-"-" path regardless of
  # status; a RUNNABLE row additionally must carry a real probe + receipt.
  case "$status" in
    RUNNABLE)
      if [ "$probe" = "-" ] || [ -z "$probe" ]; then
        add_fail "RED:fake-runnable-no-probe:$id"
      else
        case "$probe" in
          tests/*.cpp|tests/*.c|scripts/verify/*.sh)
            [ -f "$ROOT/$probe" ] || add_fail "RED:missing-probe:$id:$probe" ;;
          build/test_*)
            [ -f "$ROOT/$probe" ] && [ -x "$ROOT/$probe" ] || add_fail "RED:missing-executable-probe:$id:$probe" ;;
          *)
            add_fail "RED:not-a-real-probe:$id:$probe" ;;
        esac
      fi
      if [ "$receipt" = "-" ] || [ -z "$receipt" ]; then
        add_fail "RED:fake-runnable-no-receipt:$id"
      elif [ ! -f "$ROOT/$receipt" ]; then
        add_fail "RED:missing-receipt:$id:$receipt"
      else
        # The receipt must be sealed and bind THIS probe: path + SHA-256.
        if ! grep -qE '"payload_sha256"[[:space:]]*:[[:space:]]*"[0-9a-f]{64}"' \
             "$ROOT/$receipt"; then
          add_fail "RED:receipt-not-sealed:$id:$receipt"
        fi
        probe_sha=$(sha256sum "$ROOT/$probe" 2>/dev/null | awk '{print $1}')
        if [ -n "$probe_sha" ]; then
          grep -qF -- "$probe" "$ROOT/$receipt" ||
            add_fail "RED:receipt-does-not-name-probe:$id:$probe"
          grep -qF -- "$probe_sha" "$ROOT/$receipt" ||
            add_fail "RED:receipt-does-not-bind-probe-sha:$id:$probe_sha"
        fi
      fi ;;
    DECLARED)
      if [ "$probe" != "-" ] && [ ! -f "$ROOT/$probe" ] && [ ! -x "$ROOT/$probe" ]; then
        add_fail "RED:missing-probe:$id:$probe"
      fi
      if [ "$receipt" != "-" ] && [ ! -f "$ROOT/$receipt" ]; then
        add_fail "RED:missing-receipt:$id:$receipt"
      fi ;;
    NODATA:*)
      reason=${status#NODATA:}
      if [ -z "$reason" ]; then
        add_fail "RED:nodata-without-reason:$id"
      fi
      if [ "$probe" != "-" ] && [ ! -f "$ROOT/$probe" ] && [ ! -x "$ROOT/$probe" ]; then
        add_fail "RED:missing-probe:$id:$probe"
      fi
      if [ "$receipt" != "-" ] && [ ! -f "$ROOT/$receipt" ]; then
        add_fail "RED:missing-receipt:$id:$receipt"
      fi ;;
    *)
      add_fail "RED:invalid-status:$id:$status" ;;
  esac
done < "$REGISTER"

if [ "$header_seen" -eq 0 ] || [ "$row_count" -eq 0 ]; then
  add_fail "RED:empty-or-headerless-register"
fi

if [ ! -f "$WORK/seen_ids" ]; then : > "$WORK/seen_ids"; fi
sort -u "$ROWS" -o "$ROWS"
sort -u "$WORK/seen_ids" -o "$WORK/seen_ids"

# Coverage: every discovered plan id must be in the TSV; extra TSV ids fail.
comm -23 "$IDS" "$WORK/seen_ids" > "$WORK/missing"
comm -13 "$IDS" "$WORK/seen_ids" > "$WORK/extra"
while IFS= read -r id; do [ -n "$id" ] && add_fail "RED:missing-gate:$id"; done < "$WORK/missing"
while IFS= read -r id; do [ -n "$id" ] && add_fail "RED:stale-gate:$id"; done < "$WORK/extra"

sort -u "$FAILS" -o "$FAILS"

expected=$(wc -l < "$IDS" | tr -d ' ')
rows=$(awk -F'\t' '!/^#/ && $1 != "id" && NF > 0 { n++ } END { print n + 0 }' "$REGISTER")
runnable=$(awk -F'\t' '$6 == "RUNNABLE" { n++ } END { print n + 0 }' "$REGISTER")
declared=$(awk -F'\t' '$6 == "DECLARED" { n++ } END { print n + 0 }' "$REGISTER")
nodata=$(awk -F'\t' '$6 ~ /^NODATA:/ { n++ } END { print n + 0 }' "$REGISTER")
missing=$(wc -l < "$WORK/missing" | tr -d ' ')
extra=$(wc -l < "$WORK/extra" | tr -d ' ')
fails=$(wc -l < "$FAILS" | tr -d ' ')

if [ "$fails" -gt 0 ]; then
  cat "$FAILS"
  echo "FAIL kill_gates expected=$expected rows=$rows runnable=$runnable declared=$declared nodata=$nodata missing=$missing extra=$extra failures=$fails register=$REGISTER"
  exit 1
fi

echo "PASS kill_gates expected=$expected rows=$rows runnable=$runnable declared=$declared nodata=$nodata missing=0 extra=0 failures=0 register=$REGISTER"
exit 0
