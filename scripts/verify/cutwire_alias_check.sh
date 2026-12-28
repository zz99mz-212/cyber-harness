#!/usr/bin/env bash
# =============================================================================
# cutwire_alias_check.sh - enforce the canonical cut-wire alias map.
#
# An alias is the SAME wire as its canonical id, never a second wire. This
# checker reconciles three sources:
#
#   verification/CUTWIRE-ALIASES.tsv     the declared canonical alias map
#   src/metrology/contract_registry*.inc the compiled cut-wire registry
#   plans/MASTER-*.md + plans/plans/*.md  the plan corpus that declares aliases
#
# Invariants (any violation is RED and exits 1):
#   1. map schema: exact 4-column header, CW_* ids, alias != canonical, no
#      duplicate alias, no alias mapped to two canonicals;
#   2. every source_plan resolves to plans/plans/<nn>-*.md;
#   3. both the alias and the canonical id appear in the plan corpus;
#   4. every registry alias row agrees with the map (no conflict);
#   5. family closure: every registered alias resolving to a canonical id in
#      the map is itself declared in the map;
#   6. REGISTERED rows exist in the registry with alias_of=canonical; NODATA
#      rows carry a reason and are NOT stale (the registry does not have them);
#   7. a canonical id is registered and is never itself an alias (no chains);
#   8. Plan 15's "alias of canonical" declarations are all mapped, and every
#      Plan 15 map row is actually declared by the plan;
#   9. the global registry alias graph has no duplicate/conflicting alias and
#      no chain.
#
# Out-of-family plan declarations are NOT asserted here (R306 owns Plan 15):
# each one is printed as typed NODATA/notice, never silently dropped and never
# counted as a pass. The notice names the actual blocker:
#   plan-alias-not-registered         neither the alias nor an alias_of row
#   plan-alias-target-not-registered  the alias is a wire, its canonical is not
#   plan-alias-unlinked               both wires exist but alias_of is unset
#   plan-alias-disagrees-with-registry alias_of points at a different canonical
#   plan-alias-two-canonical          the plan names TWO canonicals for one
#                                     alias; neither is chosen (R408 decision,
#                                     CW_A26_UNCERTIFIED_ACTION). Mapping the
#                                     alias, or linking it to one canonical, is
#                                     RED:multi-canonical-alias-{mapped,single-linked}.
#
# Usage: cutwire_alias_check.sh [--root DIR] [--map FILE]
# Exit: 0 pass, 1 RED violation, 2 usage/setup error.
# Pure bash + awk + grep + coreutils; LC_ALL=C; deterministic; no network.
# =============================================================================
set -u -o pipefail
export LC_ALL=C

ROOT=""
MAP=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) [ "$#" -ge 2 ] || { echo "cutwire_alias_check: --root needs a value" >&2; exit 2; }; ROOT=$2; shift ;;
    --map)  [ "$#" -ge 2 ] || { echo "cutwire_alias_check: --map needs a value" >&2; exit 2; }; MAP=$2; shift ;;
    -h|--help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) echo "cutwire_alias_check: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${ROOT:-$SCRIPT_DIR/../..}
[ -d "$ROOT" ] || { echo "cutwire_alias_check: root not found: $ROOT" >&2; exit 2; }
ROOT=$(cd "$ROOT" && pwd)
[ -d "$ROOT/plans/plans" ] || { echo "cutwire_alias_check: plans/plans not found under $ROOT" >&2; exit 2; }
MAP=${MAP:-$ROOT/verification/CUTWIRE-ALIASES.tsv}
[ -f "$MAP" ] || { echo "cutwire_alias_check: map not found: $MAP" >&2; exit 2; }

SCRATCH=${TMPDIR:-/tmp}
[ -d /tmp/opencode ] && SCRATCH=/tmp/opencode
WORK=$(mktemp -d "$SCRATCH/aliascheck.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT

FAILS=$WORK/failures
NOTES=$WORK/nodata
: > "$FAILS"
: > "$NOTES"

add_fail() { printf '%s\n' "$1" >> "$FAILS"; }
add_note() { printf '%s\n' "$1" >> "$NOTES"; }

CORPUS=$WORK/corpus
: > "$CORPUS"
for f in "$ROOT"/plans/MASTER-*.md; do
  [ -f "$f" ] && cat "$f" >> "$CORPUS"
done
while IFS= read -r f; do
  [ -f "$f" ] && cat "$f" >> "$CORPUS"
done < <(find "$ROOT/plans/plans" -maxdepth 1 -name '*.md' -type f | sort)
[ -s "$CORPUS" ] || { echo "cutwire_alias_check: plan corpus is empty" >&2; exit 2; }

REG_FILES=()
while IFS= read -r f; do REG_FILES+=("$f"); done \
  < <(find "$ROOT/src/metrology" -maxdepth 1 -name 'contract_registry*.inc' -type f | sort)
[ "${#REG_FILES[@]}" -gt 0 ] || { echo "cutwire_alias_check: no contract_registry*.inc under src/metrology" >&2; exit 2; }

# ------------------------------------------------------------- registry parse
REG_IDS=$WORK/reg_ids
REG_ALIAS=$WORK/reg_alias
{
  for f in "${REG_FILES[@]}"; do
    awk -F'"' '/^[[:space:]]*\{/ && $2 ~ /^CW_/ { print $2 }' "$f"
    grep -hoE '\.id = "CW_[A-Za-z0-9_]+"' "$f" 2>/dev/null \
      | sed -E 's/.*"([^"]+)"/\1/' || true
  done
} | sort -u > "$REG_IDS"
{
  for f in "${REG_FILES[@]}"; do
    case "$f" in
      *contract_registry_plans_00_11.inc)
        # Plans 00-11 shard: 8 quoted fields, alias_of is the 8th.
        awk -F'"' '/^[[:space:]]*\{/ && $2 ~ /^CW_/ && NF >= 17 && $16 ~ /^CW_/ {
          print $2 "\t" $16 }' "$f" ;;
      *contract_registry_plans_wave12.inc)
        # Wave 12 shard: optional fields default; normalise the unquoted
        # nullptr so positions stay fixed (11 = alias_of when present).
        sed 's/nullptr/"__null__"/g' "$f" \
          | awk -F'"' '/^[[:space:]]*\{/ && $2 ~ /^CW_/ {
              n = 0
              for (i = 2; i <= NF; i += 2) v[++n] = $i
              if (n >= 11 && v[11] ~ /^CW_/) print v[1] "\t" v[11]
            }' ;;
    esac
  done
} | sort -u > "$REG_ALIAS"

[ -s "$REG_IDS" ] || { echo "cutwire_alias_check: registry parse found no ids" >&2; exit 2; }

# ------------------------------------------------------------------ map parse
MAP_ROWS=$WORK/map_rows
: > "$MAP_ROWS"

parse_map() {
  awk -F'\t' '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    $1 == "alias" && $2 == "canonical" { next }
    { print }
  ' "$1"
}

parse_map "$MAP" > "$WORK/map_once"
parse_map "$MAP" > "$WORK/map_twice"
if ! diff -q "$WORK/map_once" "$WORK/map_twice" >/dev/null; then
  add_fail "RED:map-parse-nondeterministic"
fi

lineno=0
header_seen=0
while IFS= read -r line || [ -n "$line" ]; do
  lineno=$((lineno + 1))
  line=${line%$'\r'}
  case "$line" in
    ''|'#'*) continue ;;
  esac
  if [ "$header_seen" -eq 0 ]; then
    if [ "$line" != $'alias\tcanonical\tsource_plan\tregistry_status' ]; then
      add_fail "RED:bad-map-header:line-$lineno"
    fi
    header_seen=1
    continue
  fi
  header_seen=1
  IFS=$'\t' read -r alias canonical source status extra <<< "$line"
  if [ -n "${extra:-}" ]; then
    add_fail "RED:extra-columns:line-$lineno"
    continue
  fi
  if [ -z "${alias:-}" ] || [ -z "${canonical:-}" ] || \
     [ -z "${source:-}" ] || [ -z "${status:-}" ]; then
    add_fail "RED:missing-column:line-$lineno"
    continue
  fi
  if ! [[ "$alias" =~ ^CW_[A-Za-z0-9_]+$ ]]; then
    add_fail "RED:bad-alias:$alias"
  fi
  if ! [[ "$canonical" =~ ^CW_[A-Za-z0-9_]+$ ]]; then
    add_fail "RED:bad-canonical:$canonical"
  fi
  if [ "$alias" = "$canonical" ]; then
    add_fail "RED:self-alias:$alias"
  fi
  printf '%s\t%s\t%s\t%s\n' "$alias" "$canonical" "$source" "$status" >> "$MAP_ROWS"
done < "$MAP"

[ "$header_seen" -eq 1 ] || add_fail "RED:headerless-map"
[ -s "$MAP_ROWS" ] || add_fail "RED:empty-map"

cut -f1 "$MAP_ROWS" | sort | uniq -d | while IFS= read -r id; do
  add_fail "RED:duplicate-alias:$id"
done
cut -f1,2 "$MAP_ROWS" | sort | uniq -d | while IFS= read -r pair; do
  add_fail "RED:duplicate-alias-canonical-pair:${pair//$'\t'/->}"
done

MAP_CANONICALS=$WORK/map_canonicals
cut -f2 "$MAP_ROWS" | sort -u > "$MAP_CANONICALS"

# -------------------------------------------------------------- plan / source
while IFS=$'\t' read -r alias canonical source status; do
  if ! compgen -G "$ROOT/plans/plans/$source-*.md" >/dev/null; then
    add_fail "RED:source-plan-missing:$alias:$source"
  fi
  grep -qF -- "$alias" "$CORPUS" || add_fail "RED:alias-not-in-plan-corpus:$alias"
  grep -qF -- "$canonical" "$CORPUS" || add_fail "RED:canonical-not-in-plan-corpus:$canonical"
done < "$MAP_ROWS"

# ------------------------------------------------------- registry consistency
while IFS=$'\t' read -r rid rcanon; do
  mcanon=$(awk -F'\t' -v id="$rid" '$1 == id { print $2; exit }' "$MAP_ROWS")
  if [ -n "$mcanon" ] && [ "$mcanon" != "$rcanon" ]; then
    add_fail "RED:alias-conflict:$rid:$mcanon!=$rcanon"
  fi
done < "$REG_ALIAS"

while IFS= read -r canonical; do
  while IFS= read -r alias; do
    [ -n "$alias" ] || continue
    if ! grep -qxF -- "$alias" <(cut -f1 "$MAP_ROWS"); then
      add_fail "RED:alias-missing-from-map:$alias:$canonical"
    fi
  done < <(awk -F'\t' -v c="$canonical" '$2 == c { print $1 }' "$REG_ALIAS")
done < "$MAP_CANONICALS"

while IFS=$'\t' read -r alias canonical source status; do
  case "$status" in
    REGISTERED)
      if ! grep -qxF -- "$alias"$'\t'"$canonical" "$REG_ALIAS"; then
        add_fail "RED:alias-not-registered:$alias:$canonical"
      fi ;;
    NODATA:*)
      if [ -z "${status#NODATA:}" ]; then
        add_fail "RED:nodata-without-reason:$alias"
      fi
      if grep -qF -- "$alias"$'\t' "$REG_ALIAS"; then
        add_fail "RED:stale-nodata:$alias"
      fi ;;
    *)
      add_fail "RED:invalid-registry-status:$alias:$status" ;;
  esac
done < "$MAP_ROWS"

while IFS= read -r canonical; do
  if ! grep -qxF -- "$canonical" "$REG_IDS"; then
    add_fail "RED:canonical-not-registered:$canonical"
  fi
  if cut -f1 "$REG_ALIAS" | grep -qxF -- "$canonical"; then
    add_fail "RED:alias-chain:$canonical"
  fi
done < "$MAP_CANONICALS"

# The map itself must stay flat: a canonical id may never be an alias.
while IFS=$'\t' read -r alias canonical; do
  if cut -f2 "$MAP_ROWS" | grep -qxF -- "$alias"; then
    add_fail "RED:map-alias-chain:$alias->$canonical"
  fi
done < <(cut -f1,2 "$MAP_ROWS")

# ------------------------------------------------------------ global graph
cut -f1 "$REG_ALIAS" | sort | uniq -d | while IFS= read -r id; do
  add_fail "RED:registry-duplicate-alias:$id"
done
while IFS=$'\t' read -r alias canonical; do
  if cut -f1 "$REG_ALIAS" | grep -qxF -- "$canonical"; then
    add_fail "RED:registry-alias-chain:$alias->$canonical"
  fi
done < "$REG_ALIAS"

# -------------------------------------------------- Plan 15 declarations
PLAN15=$(compgen -G "$ROOT/plans/plans/15-*.md" | head -n 1)
if [ -z "$PLAN15" ]; then
  add_fail "RED:plan15-missing"
else
  while IFS= read -r line; do
    ntokens=$(printf '%s\n' "$line" | grep -oE 'CW_[A-Za-z0-9_]+' | wc -l | tr -d ' ')
    alias=$(printf '%s\n' "$line" | grep -oE 'CW_[A-Za-z0-9_]+' | sed -n 1p)
    canonical=$(printf '%s\n' "$line" | grep -oE 'CW_[A-Za-z0-9_]+' | sed -n 2p)
    if [ "$ntokens" -ne 2 ]; then
      add_note "NODATA:multi-canonical-declaration:$alias"
      continue
    fi
    if ! grep -qxF -- "$alias"$'\t'"$canonical" <(cut -f1,2 "$MAP_ROWS"); then
      add_fail "RED:plan15-alias-not-in-map:$alias:$canonical"
    fi
  done < <(grep -h 'alias of' "$PLAN15" || true)

  while IFS=$'\t' read -r alias canonical; do
    if ! grep -F -- "$alias" "$PLAN15" | grep -qF -- "$canonical"; then
      add_fail "RED:map-row-not-declared-by-plan15:$alias:$canonical"
    fi
  done < <(awk -F'\t' '$3 == "15" { print $1 "\t" $2 }' "$MAP_ROWS")
fi

# --------------------------------------------- out-of-family (typed notice)
# Every "CW_X ... (alias of ...)" plan declaration is reduced to
#   alias|canonical[|canonical...]
# where the ids after "alias of" stop at the first ) ; or , (so unrelated ids
# later in the sentence are not swallowed). Never asserted as a pass, only
# reported as NODATA/notice.
while IFS='|' read -ra DECL; do
  alias=${DECL[0]}
  [ -n "$alias" ] || continue
  ncan=$(( ${#DECL[@]} - 1 ))
  [ "$ncan" -gt 0 ] || continue
  reg=$(awk -F'\t' -v id="$alias" '$1 == id { print $2; exit }' "$REG_ALIAS")
  in_map=0
  grep -qxF -- "$alias" <(cut -f1 "$MAP_ROWS") && in_map=1

  if [ "$ncan" -gt 1 ]; then
    # Two-canonical declaration (Plan 26 §10 CW_A26_UNCERTIFIED_ACTION): one
    # alias row cannot assert both wires, so no canonical is chosen.
    if [ "$in_map" -eq 1 ]; then
      add_fail "RED:multi-canonical-alias-mapped:$alias"
      continue
    fi
    if [ -n "$reg" ]; then
      add_fail "RED:multi-canonical-alias-single-linked:$alias:$reg"
      continue
    fi
    if ! grep -qxF -- "$alias" "$REG_IDS"; then
      add_note "NODATA:plan-alias-not-registered:$alias"
      continue
    fi
    missing=0
    joined=""
    for ((i = 1; i < ${#DECL[@]}; i++)); do
      c=${DECL[$i]}
      joined=${joined:+$joined+}$c
      if ! grep -qxF -- "$c" "$REG_IDS"; then
        add_note "NODATA:plan-alias-target-not-registered:$alias:$c"
        missing=1
      fi
    done
    if [ "$missing" -eq 0 ]; then
      add_note "NODATA:plan-alias-two-canonical:$alias:$joined"
    fi
    continue
  fi

  canonical=${DECL[1]}
  if [ "$in_map" -eq 1 ]; then
    continue  # in-family rows are asserted above
  fi
  if [ -n "$reg" ]; then
    if [ "$reg" != "$canonical" ]; then
      add_note "NODATA:plan-alias-disagrees-with-registry:$alias:$canonical!=$reg"
    fi
  elif ! grep -qxF -- "$alias" "$REG_IDS"; then
    add_note "NODATA:plan-alias-not-registered:$alias:$canonical"
  elif ! grep -qxF -- "$canonical" "$REG_IDS"; then
    add_note "NODATA:plan-alias-target-not-registered:$alias:$canonical"
  else
    add_note "NODATA:plan-alias-unlinked:$alias:$canonical"
  fi
done < <(awk '
  /alias of/ {
    line = $0
    idx = index(line, "alias of")
    pre = substr(line, 1, idx - 1)
    post = substr(line, idx + length("alias of"))
    sub(/[);,].*/, "", post)
    alias = ""
    n = 0
    while (match(pre, /CW_[A-Za-z0-9_]+/)) {
      alias = substr(pre, RSTART, RLENGTH)
      pre = substr(pre, RSTART + RLENGTH)
    }
    while (match(post, /CW_[A-Za-z0-9_]+/)) {
      canon[n++] = substr(post, RSTART, RLENGTH)
      post = substr(post, RSTART + RLENGTH)
    }
    if (alias != "" && n > 0) {
      out = alias
      for (i = 0; i < n; i++) out = out "|" canon[i]
      print out
    }
  }
' "$CORPUS" | sort -u)

# ------------------------------------------------------------------ report
sort -u "$FAILS" -o "$FAILS"
sort -u "$NOTES" -o "$NOTES"

map_rows=$(wc -l < "$MAP_ROWS" | tr -d ' ')
family=$(wc -l < "$MAP_CANONICALS" | tr -d ' ')
reg_aliases=$(wc -l < "$REG_ALIAS" | tr -d ' ')
reg_ids=$(wc -l < "$REG_IDS" | tr -d ' ')
fails=$(wc -l < "$FAILS" | tr -d ' ')
notes=$(wc -l < "$NOTES" | tr -d ' ')

if [ "$notes" -gt 0 ]; then
  sed 's/^/  /' "$NOTES"
fi
if [ "$fails" -gt 0 ]; then
  cat "$FAILS"
  echo "FAIL cutwire_aliases map_rows=$map_rows family=$family registry_aliases=$reg_aliases registry_ids=$reg_ids failures=$fails nodata=$notes"
  exit 1
fi
echo "PASS cutwire_aliases map_rows=$map_rows family=$family registry_aliases=$reg_aliases registry_ids=$reg_ids chains=0 conflicts=0 failures=0 nodata=$notes"
exit 0
