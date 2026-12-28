#!/usr/bin/env bash
# =============================================================================
# doc_drift_gver.sh - G-VER doc-vs-code drift gate (Plan 31 L15.4, CW_31_44).
#
# Extracts quantitative claims from the plan corpus and compares each one
# against the tree.  Every claim becomes exactly one row:
#
#     CLAIM | DOC | CODE | VERDICT
#
# VERDICT is OK only when the number asserted by the document agrees with the
# number measured in the tree.  A claim that cannot be measured is
# NODATA:<reason> - it is never OK and never counts as a pass.
# --strict exits 1 when at least one claim is DRIFT (NODATA alone never fails).
#
# Claim families and their CODE measurement
# -----------------------------------------
# cutwire-range    CW_pp_lo..hi          registry: distinct CW_pp_nn found in
#                                        src/**/contract_registry*.inc and
#                                        src/metrology/contract_registry.cpp
# cutwire-count    "N cut-wires"         registry: distinct CW_pp_nn for the
#                                        plan resolved from the same line
# req-range        REQ-x-01..hi          corpus: distinct REQ-x-nn named in
#                                        plans/**/*.md (total-span claims only)
# subsystem-count  "N subsystems"        register: rows of MASTER section 3.1
#                                        (+ the Plan 30 module table when the
#                                        line says so), or frontier engine TUs
#                                        (src/cognitive/frontier_*.cpp minus
#                                        frontier_arena.cpp) when it says
#                                        frontier
# subsystem-rows   "N subsystem rows"    register: rows of MASTER section 3.1
# built-only       "N built-only .cpp"   NODATA: the call-graph half needs the
#                                        EntropyRatchet, not a static grep
# unregistered-cpp "N .cpp ... unregistered"
#                                        src .cpp files not named by the
#                                        Makefile or CMakeLists (N of total)
# source-count     "N clean source files" NODATA: the external workspace corpus
# guards           "N guards"            NODATA: the guard register of another
#                                        repository (small_language)
#
# Usage: doc_drift_gver.sh [--strict] [--root DIR] [--doc FILE]... [--all-plans]
#                          [--master FILE] [--agents FILE]
#   --strict      exit 1 if any claim is DRIFT
#   --root DIR    repository root (default: two directories above this script)
#   --doc FILE    scan FILE instead of the default corpus (repeatable; a
#                 scratch copy is the supported way to prove the gate is
#                 non-vacuous without touching the real document)
#   --all-plans   also scan plans/recon/*.md in addition to plans/plans/*.md
#   --master FILE plane-map document (default: plans/MASTER-... in --root)
#   --agents FILE AGENTS.md cross-checked against the Makefile (default:
#                 AGENTS.md in --root; a scratch copy proves the gate is live)
#
# Structural checks (always measured, independent of --doc):
#   plane-count   the plane-map statement ("Eleven planes") equals the number
#                 of distinct L<n> labels in the plane diagram / plane table
#   plane-set     the plane map is exactly L0..L10: 11 planes, no L11
#   make-target   every `make <target>` documented in AGENTS.md has a rule
#   make-var      every `make VAR=...` documented in AGENTS.md is a Makefile
#                 variable
# A structural check that cannot be measured (missing document) is NODATA,
# never OK.
#
# Pure bash + coreutils.  No network.  Deterministic: LC_ALL=C, sorted output.
# =============================================================================
set -u -o pipefail
export LC_ALL=C

STRICT=0
ROOT=""
ALL_PLANS=0
DOC_ARGS=()
MASTER_OVERRIDE=""
AGENTS_OVERRIDE=""

usage() {
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --strict)    STRICT=1 ;;
    --root)      [ "$#" -ge 2 ] || { echo "doc_drift_gver: --root needs a value" >&2; exit 2; }
                 ROOT=$2; shift ;;
    --doc)       [ "$#" -ge 2 ] || { echo "doc_drift_gver: --doc needs a value" >&2; exit 2; }
                 DOC_ARGS+=("$2"); shift ;;
    --all-plans) ALL_PLANS=1 ;;
    --master)    [ "$#" -ge 2 ] || { echo "doc_drift_gver: --master needs a value" >&2; exit 2; }
                 MASTER_OVERRIDE=$2; shift ;;
    --agents)    [ "$#" -ge 2 ] || { echo "doc_drift_gver: --agents needs a value" >&2; exit 2; }
                 AGENTS_OVERRIDE=$2; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           echo "doc_drift_gver: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${ROOT:-$SCRIPT_DIR/../..}
[ -d "$ROOT" ] || { echo "doc_drift_gver: root not found: $ROOT" >&2; exit 2; }
ROOT=$(cd "$ROOT" && pwd)
[ -d "$ROOT/plans" ] || { echo "doc_drift_gver: $ROOT/plans not found (wrong --root?)" >&2; exit 2; }

MASTER=${MASTER_OVERRIDE:-$ROOT/plans/MASTER-ARCHITECTURE-AND-PRODUCTION-LOOP.md}
AGENTS=${AGENTS_OVERRIDE:-$ROOT/AGENTS.md}
MAKEFILE=$ROOT/Makefile

# ---------------------------------------------------------------- doc corpus
DOCS=()
if [ "${#DOC_ARGS[@]}" -gt 0 ]; then
  for d in "${DOC_ARGS[@]}"; do
    if [ -f "$d" ]; then
      DOCS+=("$d")
    elif [ -f "$ROOT/$d" ]; then
      DOCS+=("$ROOT/$d")
    else
      echo "doc_drift_gver: doc not found: $d" >&2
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
[ "${#DOCS[@]}" -gt 0 ] || { echo "doc_drift_gver: no documents to scan" >&2; exit 2; }

SCRATCH_BASE=${TMPDIR:-/tmp}
[ -d /tmp/opencode ] && SCRATCH_BASE=/tmp/opencode
WORK=$(mktemp -d "$SCRATCH_BASE/p31l154_drift.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
CLAIMS=$WORK/claims.tsv
ROWS=$WORK/rows.tsv
: > "$CLAIMS"
: > "$ROWS"

# ------------------------------------------------------------ code measurements
REG_FILES=()
while IFS= read -r f; do REG_FILES+=("$f"); done \
  < <(find "$ROOT/src" -type f \( -name 'contract_registry.cpp' -o -name 'contract_registry*.inc' \) 2>/dev/null | sort)

CW_IDS=""
if [ "${#REG_FILES[@]}" -gt 0 ]; then
  CW_IDS=$(grep -hoE 'CW_[0-9]{2}_[0-9]{2}' "${REG_FILES[@]}" | sort -u)
fi

# REQ ids are measured over the whole plan corpus, not just the scanned docs,
# so restricting --doc never changes a requirement count.
REQ_IDS=$(grep -rhoE --include='*.md' 'REQ-(M|[0-9]{2})-[0-9]{2}' "$ROOT/plans" | sort -u)

count_range() { # $1 prefix, $2 separator, $3 lo, $4 hi; ids on stdin
  awk -v p="$1" -v s="$2" -v lo="$3" -v hi="$4" '
    index($0, p s) == 1 {
      n = substr($0, length(p) + length(s) + 1) + 0
      if (n >= lo && n <= hi) c++
    }
    END { print c + 0 }'
}

count_cw_plan() { # $1 plan number
  printf '%s\n' "$CW_IDS" \
    | awk -v p="CW_$1" 'index($0, p "_") == 1 { c++ } END { print c + 0 }'
}

master_subsystem_rows() {
  awk '/^### 3\.1 / { f = 1; in_table = 0; next }
       f && /^#/ { f = 0 }
       f && /^\|/ { n++; in_table = 1; next }
       f && in_table { f = 0 }
       END { print (n > 2 ? n - 2 : 0) }' "$MASTER"
}

master_plan30_module_rows() {
  awk '/^\| Plan 30 module \|/ { f = 1; next }
       f && /^\|/ { n++; next }
       f { f = 0 }
       END { print (n > 1 ? n - 1 : 0) }' "$MASTER"
}

frontier_tus() {
  find "$ROOT/src/cognitive" -maxdepth 1 -name 'frontier_*.cpp' \
    ! -name 'frontier_arena.cpp' 2>/dev/null | wc -l | tr -d ' '
}

SRC_CPP=$(find "$ROOT/src" -name '*.cpp' 2>/dev/null | wc -l | tr -d ' ')

unregistered_cpp() {
  if [ ! -f "$ROOT/Makefile" ] || [ ! -f "$ROOT/CMakeLists.txt" ]; then
    echo "NODATA:build-manifest-missing"
    return
  fi
  local n
  n=$(find "$ROOT/src" -name '*.cpp' | sort | while IFS= read -r f; do
        b=${f##*/}
        grep -q -- "$b" "$ROOT/Makefile" "$ROOT/CMakeLists.txt" 2>/dev/null || echo "$f"
      done | wc -l | tr -d ' ')
  echo "unregistered:$n/$SRC_CPP"
}

# --------------------------------------------------------------- claim scanning
# Each emitted claim is: kind <TAB> scope <TAB> doc-value <TAB> label <TAB> ref.
emit() { # $1 kind, $2 scope, $3 doc-value, $4 label, $5 ref
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >> "$CLAIMS"
}

num() { # first integer in a string, thousands separators removed
  printf '%s' "$1" | tr -d ',' | grep -oE '[0-9]+' | head -1
}

scan() { # $1 doc, $2 kind, $3 ERE
  local doc=$1 kind=$2 pat=$3 ref text m rest pre pos start ctx ln
  while IFS= read -r ref; do
    ln=${ref%%:*}
    text=${ref#*:}
    rest=$text
    while IFS= read -r m; do
      # Match-local context: 40 chars before and 120 after the match.
      pre=${rest%%"$m"*}
      pos=$(( ${#text} - ${#rest} + ${#pre} ))
      start=$(( pos > 40 ? pos - 40 : 0 ))
      ctx=${text:start:${#m}+120}
      rest=${rest#*"$m"}
      case "$kind" in
        cutwire-range)
          local p lo hi n
          p=$(printf '%s' "$m" | sed -E 's/^CW_?([0-9]{2})_.*/\1/')
          lo=$(printf '%s' "$m" | sed -E 's/.*_([0-9]{2})\.\.[0-9]{2}$/\1/')
          hi=$(printf '%s' "$m" | sed -E 's/.*\.\.([0-9]{2})$/\1/')
          n=$((10#$hi - 10#$lo + 1))
          emit "$kind" "CW_$p:$((10#$lo)):$((10#$hi))" "$n" \
               "CW_${p}_${lo}..${hi}" "$doc:$ln"
          ;;
        cutwire-count)
          local n p
          n=$(num "$m")
          p=$(printf '%s' "$m" | sed -nE 's/.*Plan ([0-9]+) cut-wires.*/\1/p')
          if [ -z "$p" ]; then
            p=$(printf '%s' "$text" | grep -oE 'CW_[0-9]{2}_[0-9]{2}' | head -1 | sed -E 's/^CW_([0-9]{2})_.*/\1/')
          fi
          if [ -z "$p" ]; then
            p=$(printf '%s' "$text" | grep -oE 'REQ-[0-9]{2}-[0-9]{2}' | head -1 | sed -E 's/^REQ-([0-9]{2})-.*/\1/')
          fi
          if [ -n "$p" ]; then
            emit "$kind" "CW_$p" "$n" "$n cut-wires (plan $p)" "$doc:$ln"
          else
            emit "$kind" "UNSCOPED" "$n" "$n cut-wires (plan unresolved)" "$doc:$ln"
          fi
          ;;
        req-range)
          local x lo hi
          case "$text" in \|*) continue ;; esac # register table rows define, they do not assert a span
          x=$(printf '%s' "$m" | sed -E 's/^REQ-(M|[0-9]{2})-.*/\1/')
          lo=$(printf '%s' "$m" | sed -E 's/.*-([0-9]{2})\.\.[0-9]{2}$/\1/')
          hi=$(printf '%s' "$m" | sed -E 's/.*\.\.([0-9]{2})$/\1/')
          [ "$((10#$lo))" -eq 1 ] || continue # sub-ranges are citations, not span claims
          emit "$kind" "REQ_$x:$((10#$hi))" "$((10#$hi))" \
               "REQ-${x}-01..${hi}" "$doc:$ln"
          ;;
        subsystem-count)
          local n key
          n=$(num "$m")
          key=unknown
          case "$ctx" in
            *'Master §3.1'*'Plan 30'*|*'Master §3.1'*'new unified modules'*) key=master+plan30 ;;
            *'Master §3.1'*)  key=master ;;
            *frontier*)       key=frontier ;;
            *'subsystem rows'*) key=master ;;
          esac
          emit "$kind" "$key" "$n" "$n subsystems ($key)" "$doc:$ln"
          ;;
        subsystem-rows)
          local n
          n=$(num "$m")
          emit "$kind" master "$n" "$n subsystem rows" "$doc:$ln"
          ;;
        built-only)
          emit "$kind" entropy "$(num "$m")" "$(num "$m") built-only .cpp" "$doc:$ln"
          ;;
        unregistered-cpp)
          emit "$kind" src_cpp "$(num "$m")" "$(num "$m") .cpp library files unregistered" "$doc:$ln"
          ;;
        source-count)
          emit "$kind" external "$(num "$m")" "$(num "$m") clean source files" "$doc:$ln"
          ;;
        guards)
          emit "$kind" external-repo "$(num "$m")" "$(num "$m") guards" "$doc:$ln"
          ;;
      esac
    done < <(printf '%s\n' "$text" | grep -oE "$pat")
  done < <(grep -nE "$pat" "$doc")
}

for doc in "${DOCS[@]}"; do
  scan "$doc" cutwire-range    'CW_?[0-9]{2}_[0-9]{2}\.\.[0-9]{2}'
  scan "$doc" cutwire-count    '[0-9]+ (Plan [0-9]+ )?cut-wires'
  scan "$doc" req-range        'REQ-(M|[0-9]{2})-[0-9]{2}\.\.[0-9]{2}'
  scan "$doc" subsystem-count  '(^|[^0-9.])[0-9]+ subsystems'
  scan "$doc" subsystem-rows   '[0-9]+ subsystem rows'
  scan "$doc" built-only       '[0-9]+` built-only'
  scan "$doc" unregistered-cpp '[0-9]+` `\.cpp` library files unregistered'
  scan "$doc" source-count     '[0-9,]+` clean source files'
  scan "$doc" guards          '[0-9]+` guards'
done

# ---------------------------------------------------- dedupe, measure, verdict
measure() { # $1 kind, $2 scope -> CODE string
  case "$1" in
    cutwire-range)
      local p lo hi got
      IFS=: read -r p lo hi <<<"$2"
      p=${p#CW_}
      got=$(printf '%s\n' "$CW_IDS" | count_range "CW_$p" _ "$lo" "$hi")
      echo "registry:$got/$3"
      ;;
    cutwire-count)
      if [ "$2" = UNSCOPED ]; then
        echo "NODATA:no-plan-scope"
      else
        echo "registry:$(count_cw_plan "${2#CW_}")"
      fi
      ;;
    req-range)
      local x hi got
      IFS=: read -r x hi <<<"$2"
      x=${x#REQ_}
      got=$(printf '%s\n' "$REQ_IDS" | count_range "REQ-$x" - 1 "$hi")
      echo "corpus:$got/$hi"
      ;;
    subsystem-count)
      case "$2" in
        frontier)      echo "frontier_tus:$(frontier_tus)" ;;
        master)        echo "register:$(master_subsystem_rows)" ;;
        master+plan30) echo "register:$(( $(master_subsystem_rows) + $(master_plan30_module_rows) ))" ;;
        *)             echo "NODATA:no-subsystem-manifest" ;;
      esac
      ;;
    subsystem-rows)
      echo "register:$(master_subsystem_rows)"
      ;;
    built-only)
      echo "NODATA:requires-entropy-ratchet"
      ;;
    unregistered-cpp)
      unregistered_cpp
      ;;
    source-count)
      echo "NODATA:external-workspace"
      ;;
    guards)
      echo "NODATA:external-repo"
      ;;
    *)
      echo "NODATA:no-measurement"
      ;;
  esac
}

sort -t$'\t' -k1,1 -k2,2 -k3,3n -k5,5 "$CLAIMS" \
  | awk -F'\t' '!seen[$1 "|" $2 "|" $3]++' > "$WORK/claims.uniq"

while IFS=$'\t' read -r kind scope docval label ref; do
  code=$(measure "$kind" "$scope" "$docval")
  case "$code" in
    NODATA:*) verdict=NODATA ;;
    *)
      cnum=$(printf '%s' "${code#*:}" | grep -oE '[0-9]+' | head -1)
      if [ "$cnum" = "$docval" ]; then verdict=OK; else verdict=DRIFT; fi
      ;;
  esac
  rel=${ref#"$ROOT"/}
  printf '%s\t%s\t%s\t%s\t%s\n' "$kind $label ($rel)" "$docval" "$code" "$verdict" "$kind:$label" >> "$ROWS"
done < "$WORK/claims.uniq"

# ----------------------------------------------------- structural checks
# Repo invariants, not corpus claims: always measured against --master/--agents.
declare -A STRUCT_SEEN=()
add_row() { # $1 claim, $2 doc, $3 code, $4 verdict, $5 id
  [ -n "${STRUCT_SEEN[$5]:-}" ] && return
  STRUCT_SEEN[$5]=1
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >> "$ROWS"
}

plane_structural_checks() {
  if [ ! -f "$MASTER" ]; then
    add_row "plane-set (master missing)" "-" "NODATA:master-missing" NODATA "plane-set"
    add_row "plane-count (master missing)" "-" "NODATA:master-missing" NODATA "plane-count"
    return
  fi
  local labels count set expected l11 stated n v
  # ASCII-only match on the §2.1 plane-contract table (the box-drawing diagram
  # is not byte-safe under LC_ALL=C); an L11 anywhere in the document is caught
  # separately below.
  labels=$(grep -E '^\|[[:space:]]*L[0-9]+' "$MASTER" \
             | grep -oE 'L[0-9]+' | sort -u \
             | sed 's/^L//' | sort -n | sed 's/^/L/')
  count=$(printf '%s\n' "$labels" | grep -c . || true)
  set=$(printf '%s\n' "$labels" | tr '\n' ' ' | sed 's/ $//')
  expected="L0 L1 L2 L3 L4 L5 L6 L7 L8 L9 L10"
  if [ "$set" = "$expected" ] && ! grep -qE '(^|[^A-Za-z0-9])L11([^0-9]|$)' "$MASTER"; then
    add_row "plane-set (L0..L10, no L11)" "L0..L10" "labels:$count [$set]" OK "plane-set"
  else
    l11=$(grep -nE '(^|[^A-Za-z0-9])L11([^0-9]|$)' "$MASTER" | head -1 | cut -d: -f1)
    add_row "plane-set (L0..L10, no L11)" "L0..L10" \
            "labels:$count [$set] forbidden_L11_at:${l11:-none}" DRIFT "plane-set"
  fi
  stated=$(sed -n '/^## 2\. The One Architecture/,/^### 2\.1/p' "$MASTER" \
             | grep -oE '(Eleven|Ten|Twelve|Thirteen|[0-9]+) planes' | head -1)
  if [ -z "$stated" ]; then
    add_row "plane-count statement" "-" "NODATA:no-plane-count-statement" NODATA "plane-count"
  else
    n=$(num "$stated")
    case "$stated" in
      Eleven*)   n=11 ;;
      Ten*)      n=10 ;;
      Twelve*)   n=12 ;;
      Thirteen*) n=13 ;;
    esac
    if [ "$n" = "$count" ]; then v=OK; else v=DRIFT; fi
    add_row "plane-count statement ('$stated')" "$n" "labels:$count" "$v" "plane-count"
  fi
}

make_structural_checks() {
  if [ ! -f "$AGENTS" ]; then
    add_row "make-commands (AGENTS.md missing)" "-" "NODATA:agents-missing" NODATA "make-commands"
    return
  fi
  if [ ! -f "$MAKEFILE" ]; then
    add_row "make-commands (Makefile missing)" "-" "NODATA:makefile-missing" NODATA "make-commands"
    return
  fi
  local cands ln cmd tok var def saw
  cands=$(awk '
    /^[[:space:]]*```/ { fence = !fence; next }
    fence { line = $0; sub(/[[:space:]]#.*$/, "", line); print "F\t" NR "\t" line; next }
    { line = $0
      while (match(line, /`[^`]*make[^`]*`/)) {
        print "B\t" NR "\t" substr(line, RSTART + 1, RLENGTH - 2)
        line = substr(line, RSTART + RLENGTH)
      }
    }' "$AGENTS" \
    | awk -F'\t' '$3 ~ /^[[:space:]]*make([[:space:]]|$)/ { print $2 "\t" $3 }')
  while IFS=$'\t' read -r ln cmd; do
    [ -n "$ln" ] || continue
    saw=0
    for tok in ${cmd#*make}; do
      case "$tok" in
        -*|'') continue ;;
        *=*)
          saw=1
          var=${tok%%=*}
          if grep -qE "^[[:space:]]*${var}[[:space:]]*[:?+]?=" "$MAKEFILE" \
             || grep -qE "\\\$\(${var}\)|\\\$\{${var}\}" "$MAKEFILE"; then
            add_row "make-var $var (AGENTS.md:$ln)" "$var" "Makefile:$var" OK "make-var:$var"
          else
            add_row "make-var $var (AGENTS.md:$ln)" "$var" "Makefile:$var:absent" DRIFT "make-var:$var"
          fi ;;
        *)
          saw=1
          if grep -qE "^[[:space:]]*${tok}[[:space:]]*:" "$MAKEFILE"; then
            add_row "make-target $tok (AGENTS.md:$ln)" "$tok" "Makefile:$tok" OK "make-target:$tok"
          else
            add_row "make-target $tok (AGENTS.md:$ln)" "$tok" "Makefile:$tok:absent" DRIFT "make-target:$tok"
          fi ;;
      esac
    done
    if [ "$saw" -eq 0 ]; then
      def=$(awk '/^[[:space:]]*\./ { next } /^[A-Za-z0-9_.-]+[[:space:]]*:([^=]|$)/ { sub(/[[:space:]]*:.*/, ""); print; exit }' "$MAKEFILE")
      if [ -n "$def" ] && grep -qE "^[[:space:]]*${def}[[:space:]]*:" "$MAKEFILE"; then
        add_row "make-default $def (AGENTS.md:$ln)" "make" "Makefile:$def" OK "make-default:$def"
      else
        add_row "make-default (AGENTS.md:$ln)" "make" "Makefile:no-default-rule" DRIFT "make-default"
      fi
    fi
  done <<< "$cands"
}

plane_structural_checks
make_structural_checks

# ------------------------------------------------------------------- reporting
awk -F'\t' '
  { rows[NR] = $0
    if (length($1) > w1) w1 = length($1)
    if (length($2) > w2) w2 = length($2)
    if (length($3) > w3) w3 = length($3)
    if (length($4) > w4) w4 = length($4) }
  function rep(c, n,   s) { s = sprintf("%" n "s", ""); gsub(/ /, c, s); return s }
  END {
    printf "%-*s | %-*s | %-*s | %s\n", w1, "CLAIM", w2, "DOC", w3, "CODE", "VERDICT"
    printf "%s-|-%s-|-%s-|-%s\n", rep("-", w1), rep("-", w2), rep("-", w3), rep("-", w4)
    for (i = 1; i <= NR; i++) {
      split(rows[i], f, "\t")
      printf "%-*s | %-*s | %-*s | %s\n", w1, f[1], w2, f[2], w3, f[3], f[4]
    }
  }' "$ROWS"

ok=$(awk -F'\t' '$4 == "OK" { n++ } END { print n + 0 }' "$ROWS")
drift=$(awk -F'\t' '$4 == "DRIFT" { n++ } END { print n + 0 }' "$ROWS")
nodata=$(awk -F'\t' '$4 == "NODATA" { n++ } END { print n + 0 }' "$ROWS")
echo "SUMMARY claims=$((ok + drift + nodata)) ok=$ok drift=$drift nodata=$nodata docs=${#DOCS[@]}"

if [ "$STRICT" -eq 1 ] && [ "$drift" -gt 0 ]; then
  awk -F'\t' '$4 == "DRIFT" { print "RED:doc-count-drift:" $5 }' "$ROWS" | sort
  exit 1
fi
exit 0
