#!/usr/bin/env bash
# restore_project_memory.sh - read (and optionally restore) one archived row
#
# The archive produced by `compact_project_memory.sh --archive-cold` is the
# only copy of the pruned rows, so retrieval is deliberately paranoid:
#   1. the compressed archive's sha256 must match the manifest
#      (a corrupted archive is refused before it is even decompressed);
#   2. the row is looked up by sha256 (the id used by the archive);
#   3. with --apply the row is re-inserted with INSERT OR IGNORE, so the FTS
#      triggers rebuild the index entry for it.
#
# Usage:
#   scripts/verify/restore_project_memory.sh --archive FILE --id SHA256 [options]
#
# Options:
#   --archive PATH    compressed archive (.db.zst/.db.gz/.db)   [required]
#   --manifest PATH   manifest (default <archive>.manifest.json)
#   --db PATH         live DB to restore into (required with --apply)
#   --id SHA256       row id (sha256 PRIMARY KEY)                [required]
#   --table NAME      records | quarantine_records (default: auto-detect)
#   --apply           actually insert the row (default: print only)
#   --json            print the row as JSON (default)
#   -h, --help
#
# Exit codes: 0 found (and restored if --apply), 1 archive unverified,
#             2 usage, 4 row not found.
set -euo pipefail

ARCHIVE=""
MANIFEST=""
DB=""
ID=""
TABLE=""
APPLY=0

usage() {
  awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
}
die() { echo "$*" >&2; exit 2; }
red() { echo "RED:$*" >&2; }
json_str() {
  local s="$1"
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/\\r}
  printf '"%s"' "$s"
}
sql_lit() { printf "'%s'" "${1//\'/\'\'}"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --archive)  [ "$#" -ge 2 ] || die "NODATA:missing-arg:--archive"; ARCHIVE="$2"; shift 2 ;;
    --archive=*) ARCHIVE="${1#*=}"; shift ;;
    --manifest) [ "$#" -ge 2 ] || die "NODATA:missing-arg:--manifest"; MANIFEST="$2"; shift 2 ;;
    --manifest=*) MANIFEST="${1#*=}"; shift ;;
    --db)       [ "$#" -ge 2 ] || die "NODATA:missing-arg:--db"; DB="$2"; shift 2 ;;
    --db=*)     DB="${1#*=}"; shift ;;
    --id)       [ "$#" -ge 2 ] || die "NODATA:missing-arg:--id"; ID="$2"; shift 2 ;;
    --id=*)     ID="${1#*=}"; shift ;;
    --table)    [ "$#" -ge 2 ] || die "NODATA:missing-arg:--table"; TABLE="$2"; shift 2 ;;
    --table=*)  TABLE="${1#*=}"; shift ;;
    --apply)    APPLY=1; shift ;;
    --json)     shift ;;
    -h|--help)  usage; exit 0 ;;
    -*)         die "NODATA:unknown-option:$1 (see --help)" ;;
    *)          die "NODATA:unexpected-argument:$1" ;;
  esac
done

[ -n "$ARCHIVE" ] || die "NODATA:--archive-required"
[ -n "$ID" ] || die "NODATA:--id-required"
[ -f "$ARCHIVE" ] || die "NODATA:archive-missing:$ARCHIVE"
MANIFEST="${MANIFEST:-$ARCHIVE.manifest.json}"
[ -f "$MANIFEST" ] || die "NODATA:manifest-missing:$MANIFEST"
[ "$APPLY" -eq 1 ] && { [ -n "$DB" ] || die "NODATA:--db-required-with--apply"; [ -f "$DB" ] || die "NODATA:db-missing:$DB"; }

jq -e . "$MANIFEST" >/dev/null 2>&1 || die "NODATA:manifest-invalid:$MANIFEST"
FILE_SHA=$(sha256sum "$ARCHIVE" | awk '{print $1}')
WANT_SHA=$(jq -r '.archive_sha256 // empty' "$MANIFEST")
if [ -n "$WANT_SHA" ] && [ "$FILE_SHA" != "$WANT_SHA" ]; then
  red "archive-corrupt:file-sha256=$FILE_SHA manifest=$WANT_SHA (restore refused)"
  exit 1
fi

WORK=$(mktemp -d /tmp/opencode/restore_pm.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
RAW="$WORK/archive.db"
COMP=$(jq -r '.compression // empty' "$MANIFEST")
case "$ARCHIVE" in *.zst) COMP=zstd ;; *.gz) COMP=gzip ;; *.db) COMP=none ;; esac
case "$COMP" in
  zstd) zstd -d -q -f "$ARCHIVE" -o "$RAW" ;;
  gzip) gzip -dc "$ARCHIVE" > "$RAW" ;;
  none) cp "$ARCHIVE" "$RAW" ;;
  *)    red "archive-corrupt:unknown-compression:${COMP:-NODATA} (restore refused)"; exit 1 ;;
esac

# auto-detect the table that holds the id
if [ -z "$TABLE" ]; then
  for t in records quarantine_records; do
    if [ "$(sqlite3 "$RAW" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='$t';")" -gt 0 ] &&
       [ "$(sqlite3 "$RAW" "SELECT COUNT(*) FROM \"$t\" WHERE sha256=$(sql_lit "$ID");")" -gt 0 ]; then
      TABLE="$t"; break
    fi
  done
fi
[ -n "$TABLE" ] || { echo "NOTFOUND:$ID (no table in the archive holds it)" >&2; exit 4; }
ROWS=$(sqlite3 "$RAW" "SELECT COUNT(*) FROM \"$TABLE\" WHERE sha256=$(sql_lit "$ID");")
[ "$ROWS" -gt 0 ] || { echo "NOTFOUND:$ID table=$TABLE" >&2; exit 4; }

COLS=$(sqlite3 "$RAW" "SELECT name FROM pragma_table_info('$TABLE') ORDER BY cid;")
EXPR=""
for c in $COLS; do EXPR="${EXPR}${EXPR:+,}json_quote(\"$c\")"; done
ROW_JSON=$(sqlite3 "$RAW" "SELECT json_object('table',$(sql_lit "$TABLE"),'sha256',json_quote(sha256),'row',json_array($EXPR)) FROM \"$TABLE\" WHERE sha256=$(sql_lit "$ID");")
echo "$ROW_JSON"

if [ "$APPLY" -eq 1 ]; then
  COL_LIST=$(printf '%s\n' $COLS | paste -sd, -)
  LIVE=$(sqlite3 "$DB" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='$TABLE';")
  [ "$LIVE" -gt 0 ] || die "NODATA:live-table-missing:$TABLE"
  BEFORE=$(sqlite3 "$DB" "SELECT COUNT(*) FROM \"$TABLE\" WHERE sha256=$(sql_lit "$ID");")
  sqlite3 "$DB" "ATTACH $(sql_lit "$RAW") AS arc; INSERT OR IGNORE INTO main.\"$TABLE\"($COL_LIST) SELECT $COL_LIST FROM arc.\"$TABLE\" WHERE sha256=$(sql_lit "$ID");"
  AFTER=$(sqlite3 "$DB" "SELECT COUNT(*) FROM \"$TABLE\" WHERE sha256=$(sql_lit "$ID");")
  FTS_STATE="n/a"
  if [ "$TABLE" = "records" ]; then
    TEXT=$(sqlite3 "$RAW" "SELECT text FROM records WHERE sha256=$(sql_lit "$ID");")
    TERM=$(printf '%s' "$TEXT" | tr -cs 'A-Za-z0-9_' '\n' | awk 'length($0)>=4 && length($0)<=24' | head -1 || true)
    if [ -n "$TERM" ] && [ "$(sqlite3 "$DB" "SELECT COUNT(*) FROM sqlite_master WHERE name='records_fts';")" -gt 0 ]; then
      FTS_STATE=$(sqlite3 "$DB" "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH $(sql_lit "$TERM");" 2>/dev/null || echo NODATA)
    fi
  fi
  echo "[restore] table=$TABLE id=$ID before=$BEFORE after=$AFTER fts_matches(${TERM:-})=$FTS_STATE"
  [ "$AFTER" -ge 1 ] || { red "restore-failed:$ID"; exit 1; }
  echo "PASS:restored:$ID table=$TABLE fts=$FTS_STATE"
fi
