#!/usr/bin/env bash
# check_nextgen_provenance.sh - read-only validator for verification/NEXTGEN-PROVENANCE.tsv.
#
# Contract:
#   * schema: exact 7-column TSV header (module, files, origin, rights, clean_room, refs, status)
#   * enums:  origin / rights / clean_room / status are checked token by token
#   * files:  every listed file must exist on disk; every file under
#             cyber-llama:{include/cyber_llama,src/cyber,tests/cyber} must be listed
#   * drift:  missing files, unregistered files, duplicate rows/files and schema errors are DRIFT
#   * exit:   0 = PASS, 1 = at least one hard violation, 2 = usage/IO error
#   * --strict also fails on UNVERIFIED rows and NODATA:* fields (honest absence is reported, not hidden)
#
# Read-only: this script never writes to either repository.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TSV="$ROOT/verification/NEXTGEN-PROVENANCE.tsv"
CYBER_LLAMA="${CYBER_LLAMA_ROOT:-$ROOT/../cyber-llama}"
STRICT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --tsv) TSV="$2"; shift 2 ;;
    --cyber-llama) CYBER_LLAMA="$2"; shift 2 ;;
    --strict) STRICT=1; shift ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "usage: $0 [--tsv FILE] [--cyber-llama DIR] [--strict]" >&2; exit 2 ;;
  esac
done

[ -r "$TSV" ] || { echo "NODATA:tsv-not-found:$TSV" >&2; exit 2; }
[ -d "$CYBER_LLAMA" ] || { echo "NODATA:cyber-llama-not-found:$CYBER_LLAMA" >&2; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

HEADER_EXPECTED=$'module\tfiles\torigin\trights\tclean_room\trefs\tstatus'
HEADER_ACTUAL="$(head -n 1 "$TSV")"
VIOLATIONS=0
WARNINGS=0

violation() { VIOLATIONS=$((VIOLATIONS + 1)); printf 'VIOLATION[%s] %s\n' "$1" "$2"; }
warning()   { WARNINGS=$((WARNINGS + 1));   printf 'WARN[%s] %s\n' "$1" "$2"; }

if [ "$HEADER_ACTUAL" != "$HEADER_EXPECTED" ]; then
  violation DRIFT:schema-header "expected 7-column header; got: $HEADER_ACTUAL"
fi

# --- field-shape check -------------------------------------------------------
awk -F'\t' 'NR>1 && NF!=7 { printf "DRIFT:schema-fields\tline %d has %d fields\n", NR, NF }' "$TSV" > "$TMP/shape"
while IFS=$'\t' read -r kind detail; do violation "$kind" "$detail"; done < "$TMP/shape"

# --- enums ------------------------------------------------------------------
awk -F'\t' 'NR>1 {print $1"\t"$3"\t"$4"\t"$5"\t"$7}' "$TSV" > "$TMP/enums"
while IFS=$'\t' read -r module origin rights clean_room status; do
  case "$origin" in
    original-invention|workspace-inspired-concept|external-paper-method|standard-engineering|upstream-llama-fork|mixed) ;;
    NODATA:*) warning "$origin" "$module origin is typed absence" ;;
    *) violation DRIFT:unknown-origin "$module: $origin" ;;
  esac
  case "$clean_room" in
    clean-room|concept-only|code-reuse-with-notice) ;;
    verbatim-copy) violation RIGHTS:verbatim-copy "$module" ;;
    NODATA:*) warning "$clean_room" "$module clean_room is typed absence" ;;
    *) violation DRIFT:unknown-clean-room "$module: $clean_room" ;;
  esac
  case "$status" in
    OBSERVED) ;;
    UNVERIFIED) warning UNVERIFIED "$module" ;;
    DRIFT) violation DRIFT:row-status "$module" ;;
    NODATA:*) warning "$status" "$module status is typed absence" ;;
    *) violation DRIFT:unknown-status "$module: $status" ;;
  esac
  # rights: ;-separated tokens, each BASE or src-concept=REPO:LICENSE
  local_ok=1
  IFS=';' read -r -a toks <<< "$rights"
  for tok in "${toks[@]}"; do
    case "$tok" in
      MIT-llama-fork|owner-proprietary|Quasar-V5:proprietary|Spectral-Stream:SS-SAPL-1.0|hyperflare:Apache-2.0|saguaro:private-owner-authorized|small_language:private-owner-authorized|syntergic:private-owner-authorized|Lattice-Wake:AGPL-3.0) ;;
      src-concept=*)
        src="${tok#src-concept=}"
        case "${src%%:*}" in
          Quasar-V5|Spectral-Stream|hyperflare|saguaro|small_language|syntergic|Lattice-Wake|workspace-mixed) ;;
          *) local_ok=0 ;;
        esac
        case "${src#*:}" in
          proprietary|SS-SAPL-1.0|Apache-2.0|private-owner-authorized|AGPL-3.0|see-refs) ;;
          *) local_ok=0 ;;
        esac
        ;;
      NODATA:*) ;;
      *) local_ok=0 ;;
    esac
  done
  [ "$local_ok" -eq 1 ] || violation DRIFT:unknown-rights "$module: $rights"
  case "$rights" in
    *Lattice-Wake:AGPL-3.0*) [ "$clean_room" = "concept-only" ] || violation RIGHTS:agpl-source-not-concept-only "$module" ;;
  esac
  case "$rights" in
    *Quasar-V5:proprietary*) warning RIGHTS-REVIEW:quasar-agpl-backup "$module: Quasar-V5 has an AGPLv3 backup license file; operative license is proprietary" ;;
  esac
done < "$TMP/enums"

# --- duplicate modules / files ----------------------------------------------
awk -F'\t' 'NR>1 {print $1}' "$TSV" | sort | uniq -d > "$TMP/dupmod"
while read -r m; do [ -n "$m" ] && violation DRIFT:duplicate-module "$m"; done < "$TMP/dupmod"

awk -F'\t' 'NR>1 {n=split($2,a,","); for(i=1;i<=n;i++) print a[i]}' "$TSV" | sort > "$TMP/listed"
sort "$TMP/listed" | uniq -d > "$TMP/dupfile"
while read -r f; do [ -n "$f" ] && violation DRIFT:duplicate-file "$f"; done < "$TMP/dupfile"

# --- file existence ---------------------------------------------------------
while IFS= read -r entry; do
  repo="${entry%%:*}"; path="${entry#*:}"
  case "$repo" in
    cyber-harness) base="$ROOT" ;;
    cyber-llama)   base="$CYBER_LLAMA" ;;
    *) violation DRIFT:unknown-repo-prefix "$entry"; continue ;;
  esac
  [ -e "$base/$path" ] || violation "NODATA:file-not-found" "$entry"
done < "$TMP/listed"

# --- coverage of the cyber-llama nextgen dirs -------------------------------
{
  for d in include/cyber_llama src/cyber tests/cyber; do
    [ -d "$CYBER_LLAMA/$d" ] || { violation "NODATA:scope-dir-missing" "cyber-llama:$d"; continue; }
    find "$CYBER_LLAMA/$d" -type f | sed "s|^$CYBER_LLAMA/|cyber-llama:|"
  done
} | sort > "$TMP/disk"
grep '^cyber-llama:' "$TMP/listed" | sort > "$TMP/listed_cl"
comm -23 "$TMP/disk" "$TMP/listed_cl" > "$TMP/missing"
while IFS= read -r f; do [ -n "$f" ] && violation DRIFT:unregistered-file "$f"; done < "$TMP/missing"

# --- remediation checks: notice present, tests/cyber trackable ---------------
NOTICE_FILE="$CYBER_LLAMA/NOTICE.cyber.md"
if [ ! -f "$NOTICE_FILE" ]; then
  violation "NODATA:notice-missing" "cyber-llama:NOTICE.cyber.md"
fi
GI="$CYBER_LLAMA/tests/.gitignore"
if [ ! -f "$GI" ]; then
  violation "NODATA:gitignore-missing" "cyber-llama:tests/.gitignore"
elif ! grep -Eq '^!cyber/(\*\*)?$' "$GI"; then
  violation "DRIFT:gitignore-cyber-hidden" "tests/.gitignore does not re-include cyber/"
fi

# --- counts -----------------------------------------------------------------
ROWS=$(($(wc -l < "$TSV") - 1))
FILES=$(sort -u "$TMP/listed" | wc -l)
printf 'nextgen-provenance: tsv=%s rows=%s files=%s cyber-llama-files-on-disk=%s\n' "$TSV" "$ROWS" "$FILES" "$(wc -l < "$TMP/disk")"
awk -F'\t' 'NR>1 {c[$7]++} END {for (k in c) printf "status.%s=%d ", k, c[k]; print ""}' "$TSV"
printf 'warnings=%d violations=%d\n' "$WARNINGS" "$VIOLATIONS"

if [ "$VIOLATIONS" -gt 0 ]; then
  echo "result=FAIL"
  exit 1
fi
if [ "$STRICT" -eq 1 ] && [ "$WARNINGS" -gt 0 ]; then
  echo "result=FAIL(strict: warnings present)"
  exit 1
fi
echo "result=PASS"
exit 0
