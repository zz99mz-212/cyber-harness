#!/usr/bin/env bash
# =============================================================================
# guard_register_check.sh - GUARD-REGISTER enforcement (Plan 31 L15.4, CW_31_45).
#
# Derives the guard register of this repository and checks that every guard
# target it references actually exists:
#
#     TYPE | TARGET | SOURCE | STATUS
#
# Guard targets are referenced by the contracts registry or by the plans:
#
#   cutwire   CW_pp_nn                 src/**/contract_registry*.inc and
#                                     src/metrology/contract_registry.cpp
#   owner     owner_file of a wire    same registry
#   fixture   fixture_path of a wire  same registry
#   test      a test source           registry canonical_probe (./build/test_x
#                                     resolves to tests/test_x.cpp) and
#                                     tests/*.cpp referenced by a plan
#   script    a verify script         scripts/verify/*.sh referenced by a plan
#
# A guard target is WIRED when the file exists on disk (or, for a cut-wire,
# when the id is registered in the contracts registry).  Anything else is
# UNWIRED.  --strict exits 1 and prints RED:unwired-guard-target:<name> for
# every unwired target, and exits 2 when nothing is unwired but some check is
# NODATA (an unmeasured guard is not a pass).
#
# GUARD-REGISTER TSV
# ------------------
# An explicit guard register is a TSV of PATH<TAB>GUARD-NAME (blank lines and
# # comments ignored; an optional first header row is skipped; any further
# columns are informational provenance).  It is read from --register FILE or
# from GUARD-REGISTER.tsv / verification/GUARD-REGISTER.tsv /
# plans/GUARD-REGISTER.tsv under --root.  Every PATH must exist in the tree; a
# missing path is UNWIRED and names its GUARD-NAME in the RED line.  When a
# register is present it must also declare every path-bearing guard target the
# checker discovers: an existing guard the register omits is UNWIRED too (the
# register is the wiring manifest, not a suggestion).  When no register exists
# the run reports NODATA:no-guard-register - never a silent pass.
#
# The canonical register is verification/GUARD-REGISTER.tsv, pinned by
# verification/GUARD-REGISTER.receipt (rows + sha256):
#
#   bash scripts/verify/guard_register_check.sh --regenerate \
#       > verification/GUARD-REGISTER.tsv 2> verification/GUARD-REGISTER.receipt
#
# Regenerate with the same corpus flags (--doc / --all-plans) you check with.
#
# Usage: guard_register_check.sh [--strict] [--root DIR] [--doc FILE]... [--all-plans]
#                                [--register FILE]... [--regenerate]
#   --strict      exit 1 if any guard target is unwired (2 if only NODATA)
#   --root DIR    repository root (default: two directories above this script)
#   --doc FILE    scan FILE instead of the default corpus (repeatable)
#   --all-plans   also scan plans/recon/*.md in addition to plans/plans/*.md
#   --register FILE  GUARD-REGISTER TSV to enforce (repeatable)
#   --regenerate  print the discovered GUARD-REGISTER TSV to stdout and its
#                 receipt (rows + sha256) to stderr; a register is not read
#
# Pure bash + coreutils.  No network.  Deterministic: LC_ALL=C, sorted output.
# =============================================================================
set -u -o pipefail
export LC_ALL=C

STRICT=0
ROOT=""
ALL_PLANS=0
REGEN=0
DOC_ARGS=()
REGISTER_ARGS=()

usage() {
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --strict)    STRICT=1 ;;
    --root)      [ "$#" -ge 2 ] || { echo "guard_register_check: --root needs a value" >&2; exit 2; }
                 ROOT=$2; shift ;;
    --doc)       [ "$#" -ge 2 ] || { echo "guard_register_check: --doc needs a value" >&2; exit 2; }
                 DOC_ARGS+=("$2"); shift ;;
    --all-plans) ALL_PLANS=1 ;;
    --register)  [ "$#" -ge 2 ] || { echo "guard_register_check: --register needs a value" >&2; exit 2; }
                 REGISTER_ARGS+=("$2"); shift ;;
    --regenerate) REGEN=1 ;;
    -h|--help)   usage; exit 0 ;;
    *)           echo "guard_register_check: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${ROOT:-$SCRIPT_DIR/../..}
[ -d "$ROOT" ] || { echo "guard_register_check: root not found: $ROOT" >&2; exit 2; }
ROOT=$(cd "$ROOT" && pwd)
[ -d "$ROOT/plans" ] || { echo "guard_register_check: $ROOT/plans not found (wrong --root?)" >&2; exit 2; }

MASTER=$ROOT/plans/MASTER-ARCHITECTURE-AND-PRODUCTION-LOOP.md

# ---------------------------------------------------------------- doc corpus
DOCS=()
if [ "${#DOC_ARGS[@]}" -gt 0 ]; then
  for d in "${DOC_ARGS[@]}"; do
    if [ -f "$d" ]; then
      DOCS+=("$d")
    elif [ -f "$ROOT/$d" ]; then
      DOCS+=("$ROOT/$d")
    else
      echo "guard_register_check: doc not found: $d" >&2
      exit 2
    fi
  done
else
  [ -f "$MASTER" ] && DOCS+=("$MASTER")
  while IFS= read -r f; do DOCS+=("$f"); done \
    < <(find "$ROOT/plans/plans" -maxdepth 1 -name '*.md' 2>/dev/null | sort)
  if [ "$ALL_PLANS" -eq 1 ]; then
    while IFS= read -r f; do DOCS+=("$f"); done \
      < <(find "$ROOT/plans/recon" -maxdepth 1 -name '*.md' 2>/dev/null | sort)
  fi
fi
[ "${#DOCS[@]}" -gt 0 ] || { echo "guard_register_check: no documents to scan" >&2; exit 2; }

SCRATCH_BASE=${TMPDIR:-/tmp}
[ -d /tmp/opencode ] && SCRATCH_BASE=/tmp/opencode
WORK=$(mktemp -d "$SCRATCH_BASE/p31l154_guard.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
TARGETS=$WORK/targets.tsv
ROWS=$WORK/rows.tsv
: > "$TARGETS"

add_target() { # $1 type, $2 name, $3 source
  [ -n "$2" ] || return
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$TARGETS"
}

# --------------------------------------------------------------- registry side
REG_FILES=()
while IFS= read -r f; do REG_FILES+=("$f"); done \
  < <(find "$ROOT/src" -type f \( -name 'contract_registry.cpp' -o -name 'contract_registry*.inc' \) 2>/dev/null | sort)

CW_IDS=""
if [ "${#REG_FILES[@]}" -gt 0 ]; then
  CW_IDS=$(grep -hoE 'CW_[0-9]{2}_[0-9]{2}' "${REG_FILES[@]}" | sort -u)
fi

probe_target() { # $1 probe string, $2 source
  local tok src
  for tok in $(printf '%s\n' "$1" | grep -oE '\./build/[A-Za-z0-9_.+-]+' | sort -u); do
    tok=${tok#./build/}
    case "$tok" in
      test_*)          add_target test "tests/$tok.cpp" "$2" ;;
      cyber)           add_target test src/surfaces/cyber_cli.cpp "$2" ;;
      cyberd)          add_target test src/surfaces/cyberd.cpp "$2" ;;
      cyber-mcp)       add_target test src/surfaces/cyber_mcp.cpp "$2" ;;
      librt_audit_preload.so) add_target test tests/rt_audit_preload.c "$2" ;;
      *)               add_target binary "build/$tok" "$2" ;;
    esac
  done
}

for f in "${REG_FILES[@]}"; do
  rel=${f#"$ROOT"/}
  cur="?"
  # Each registry entry spans several lines and the .id line can also carry
  # .owner_file, so the fields are matched independently (a case would stop at
  # the first match and silently drop the owner).
  while IFS= read -r line; do
    if [[ $line == *'.id = "'* ]]; then
      cur=$(printf '%s' "$line" | sed -E 's/.*\.id = "([^"]+)".*/\1/')
    fi
    if [[ $line == *'.owner_file = "'* ]]; then
      v=$(printf '%s' "$line" | sed -E 's/.*\.owner_file = "([^"]+)".*/\1/')
      add_target owner "$v" "$cur@$rel"
    fi
    if [[ $line == *'.fixture_path = "'* ]]; then
      v=$(printf '%s' "$line" | sed -E 's/.*\.fixture_path = "([^"]+)".*/\1/')
      add_target fixture "$v" "$cur@$rel"
    fi
    if [[ $line == *'.canonical_probe = "'* ]]; then
      v=$(printf '%s' "$line" | sed -E 's/.*\.canonical_probe = "([^"]+)".*/\1/')
      probe_target "$v" "$cur@$rel"
    fi
  done < "$f"
done

while IFS= read -r id; do
  [ -n "$id" ] && add_target cutwire "$id" "registered@registry"
done < <(printf '%s\n' "$CW_IDS")

# --------------------------------------------------------------- register side
REGISTERS=()
REGISTER_ROWS=0
REGISTER_PRESENT=0
NODATA=0
DECLARED=$WORK/declared.txt
: > "$DECLARED"

if [ "$REGEN" -eq 0 ]; then
  for r in "${REGISTER_ARGS[@]}"; do
    if [ -f "$r" ]; then
      REGISTERS+=("$r")
    elif [ -f "$ROOT/$r" ]; then
      REGISTERS+=("$ROOT/$r")
    else
      echo "guard_register_check: register not found: $r" >&2
      exit 2
    fi
  done
  if [ "${#REGISTERS[@]}" -eq 0 ]; then
    for cand in GUARD-REGISTER.tsv verification/GUARD-REGISTER.tsv plans/GUARD-REGISTER.tsv; do
      [ -f "$ROOT/$cand" ] && REGISTERS+=("$ROOT/$cand")
    done
  fi

  for reg in "${REGISTERS[@]}"; do
    relreg=${reg#"$ROOT"/}
    while IFS=$'\t' read -r path guard _rest || [ -n "$path" ]; do
      path=${path%$'\r'}
      guard=${guard%$'\r'}
      case "$path" in
        ''|'#'*) continue ;;
      esac
      [ "$path" = "path" ] && continue          # optional header row
      REGISTER_ROWS=$((REGISTER_ROWS + 1))
      printf '%s\n' "$path" >> "$DECLARED"
      add_target register "$path" "${guard:-?}@$relreg"
    done < "$reg"
  done
  if [ "$REGISTER_ROWS" -eq 0 ]; then
    printf 'register\t<none>\tGUARD-REGISTER\t%s\n' "NODATA:no-guard-register" >> "$ROWS"
    NODATA=$((NODATA + 1))
  else
    REGISTER_PRESENT=1
    sort -u -o "$DECLARED" "$DECLARED"
  fi
fi

# ------------------------------------------------------------------- plan side
expand_token() { # $1 token with optional {a,b}, $2 source
  local tok=$1 src=$2 prefix rest inside suffix part
  if [[ $tok == *'{'* ]]; then
    prefix=${tok%%\{*}
    rest=${tok#*\{}
    inside=${rest%%\}*}
    suffix=${rest#*\}}
    for part in ${inside//,/ }; do
      add_target "$(target_type "$prefix$part$suffix")" "$prefix$part$suffix" "$src"
    done
  else
    add_target "$(target_type "$tok")" "$tok" "$src"
  fi
}

target_type() { # $1 path
  case "$1" in
    scripts/verify/*.sh) echo script ;;
    tests/*)             echo test ;;
    *)                   echo file ;;
  esac
}

for doc in "${DOCS[@]}"; do
  rel=${doc#"$ROOT"/}
  while IFS=: read -r ln text; do
    while IFS= read -r tok; do
      expand_token "$tok" "$rel:$ln"
    done < <(printf '%s\n' "$text" | grep -oE '(scripts/verify|tests)/[A-Za-z0-9_./{},+-]+\.(sh|cpp|c|h|hpp)')
    while IFS= read -r id; do
      add_target cutwire "$id" "$rel:$ln"
    done < <(printf '%s\n' "$text" | grep -oE 'CW_[0-9]{2}_[0-9]{2}')
  done < <(grep -nE '(scripts/verify|tests)/|CW_[0-9]{2}_[0-9]{2}' "$doc")
done

# ------------------------------------------------------------ dedupe and check
sort -t$'\t' -k1,1 -k2,2 -k3,3 "$TARGETS" | awk -F'\t' '!seen[$1 "|" $2]++' > "$WORK/targets.uniq"

# ----------------------------------------------------------- regenerate register
emit_register() {
  printf '# GUARD-REGISTER - declared guard targets for CW_31_45 (Plan 31 L15.4).\n'
  printf '# Format: PATH<TAB>GUARD-NAME<TAB>PROVENANCE.  The checker reads PATH and\n'
  printf '# GUARD-NAME; PROVENANCE (type@origin, ;-separated) is informational.\n'
  printf '# Every PATH must exist.  Every path-bearing guard the checker discovers\n'
  printf '# must appear here or it is UNWIRED.  Cut-wire ids are checked against the\n'
  printf '# contracts registry, not this path register.\n'
  printf '# Regenerate: bash scripts/verify/guard_register_check.sh --regenerate \\\n'
  printf '#   > verification/GUARD-REGISTER.tsv 2> verification/GUARD-REGISTER.receipt\n'
  printf 'path\tguard\tprovenance\n'
  awk -F'\t' '$1 != "cutwire" && $1 != "register" && $2 != "" { print $2 }' \
      "$TARGETS" | sort -u | while IFS= read -r path; do
    rows=$(awk -F'\t' -v p="$path" \
      '$2 == p && $1 != "cutwire" && $1 != "register"' "$TARGETS")
    ids=$(printf '%s\n' "$rows" | grep -oE 'CW_[0-9]{2}_[0-9]{2}' | sort -u | paste -sd, -)
    prov=$(printf '%s\n' "$rows" | awk -F'\t' '{
        origin = ($3 ~ /contract_registry/) ? "registry" : "plan";
        print $1 "@" origin }' | sort -u | paste -sd';' -)
    guard=${ids:-$(basename "$path")}
    printf '%s\t%s\t%s\n' "$path" "$guard" "$prov"
  done
}

if [ "$REGEN" -eq 1 ]; then
  REG_OUT=$WORK/register.tsv
  emit_register > "$REG_OUT"
  cat "$REG_OUT"
  reg_rows=$(awk -F'\t' '!/^#/ && NF > 0 && $1 != "path" { n++ } END { print n + 0 }' "$REG_OUT")
  printf 'REGISTER rows=%s sha256=%s\n' "$reg_rows" \
    "$(sha256sum "$REG_OUT" | cut -d' ' -f1)" >&2
  exit 0
fi

while IFS=$'\t' read -r type name src; do
  case "$type" in
    cutwire)
      if grep -qxF -- "$name" <<< "$CW_IDS"; then st=WIRED; else st=UNWIRED; fi ;;
    register)
      if [ -e "$name" ] || [ -e "$ROOT/$name" ]; then st=WIRED; else st=UNWIRED; fi ;;
    *)
      if [ -e "$ROOT/$name" ]; then
        if [ "$REGISTER_PRESENT" -eq 1 ] && ! grep -qxF -- "$name" "$DECLARED"; then
          st=UNWIRED   # exists, but the register does not declare it
        else
          st=WIRED
        fi
      else
        st=UNWIRED
      fi ;;
  esac
  printf '%s\t%s\t%s\t%s\n' "$type" "$name" "$src" "$st" >> "$ROWS"
done < "$WORK/targets.uniq"

# ------------------------------------------------------------------- reporting
awk -F'\t' '
  function rep(c, n,   s) { s = sprintf("%" n "s", ""); gsub(/ /, c, s); return s }
  { rows[NR] = $0
    if (length($1) > w1) w1 = length($1)
    if (length($2) > w2) w2 = length($2)
    if (length($3) > w3) w3 = length($3)
    if (length($4) > w4) w4 = length($4) }
  END {
    if (w4 < 6) w4 = 6
    printf "%-*s | %-*s | %-*s | %s\n", w1, "TYPE", w2, "TARGET", w3, "SOURCE", "STATUS"
    printf "%s-|-%s-|-%s-|-%s\n", rep("-", w1), rep("-", w2), rep("-", w3), rep("-", w4)
    for (i = 1; i <= NR; i++) {
      split(rows[i], f, "\t")
      printf "%-*s | %-*s | %-*s | %s\n", w1, f[1], w2, f[2], w3, f[3], f[4]
    }
  }' "$ROWS"

total=$(wc -l < "$ROWS" | tr -d ' ')
wired=$(awk -F'\t' '$4 == "WIRED" { n++ } END { print n + 0 }' "$ROWS")
unwired=$(awk -F'\t' '$4 == "UNWIRED" { n++ } END { print n + 0 }' "$ROWS")
nodata=$(awk -F'\t' '$4 ~ /^NODATA/ { n++ } END { print n + 0 }' "$ROWS")
echo "SUMMARY guards=$((total - nodata)) wired=$wired unwired=$unwired nodata=$nodata register_rows=$REGISTER_ROWS registers=${#REGISTERS[@]} docs=${#DOCS[@]} registry_files=${#REG_FILES[@]}"

if [ "$STRICT" -eq 1 ] && [ "$unwired" -gt 0 ]; then
  awk -F'\t' '$4 == "UNWIRED" {
      nm = $2
      if ($1 == "register" && index($3, "@") > 0) { nm = substr($3, 1, index($3, "@") - 1) }
      print "RED:unwired-guard-target:" nm
    }' "$ROWS" | sort
  exit 1
fi
if [ "$STRICT" -eq 1 ] && [ "$nodata" -gt 0 ]; then
  exit 2
fi
exit 0
