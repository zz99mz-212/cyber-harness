#!/usr/bin/env bash
# compact_project_memory.sh - safe-by-default compaction for .cyber/project_memory.db
#
# Nothing destructive happens unless you ask for it:
#   * the default mode is ANALYSIS (read-only, no backup, no writes);
#   * --apply performs a verified backup first, then only provably safe
#     maintenance (wal_checkpoint(TRUNCATE), incremental_vacuum when
#     auto_vacuum is on, VACUUM);
#   * conversation rows are only ever deleted with an explicit
#     --purge-redundant, and then only rows that are provably redundant
#     (duplicate sha256 where sha256 is not unique, or a raw_json blob whose
#     every key is already stored in an equal normalized column).
#
# Usage:
#   scripts/verify/compact_project_memory.sh [options]
#
# Options:
#   --db PATH            database (default .cyber/project_memory.db)
#   --analyze            read-only analysis (default)
#   --apply              backup + safe compaction (VACUUM)
#   --purge-redundant    with --apply: also delete provably redundant rows
#   --force              run --apply even when a process holds the DB open
#                        (backup is then verified, but a live writer can make
#                        the copy inconsistent - prefer stopping the writer)
#   --backup-dir DIR     backup root (default $CYBER_MEM_BACKUP_DIR or /tmp/opencode)
#   --bar-mib N          size target to report against (default 512)
#   --min-free-gib N     refuse --apply unless N GiB stay free (default 2)
#   --no-fts-optimize    skip the FTS5 'optimize' merge (it is on by default)
#   --receipt PATH       write the JSON receipt here (default
#                        $BACKUP_DIR/pm_compact_receipt_<UTC>.json)
#
# Retention / archive options (all OFF by default):
#   --archive-cold       archive cold rows, verify the archive, then prune them
#                        from the DB.  Requires --apply to actually write; in
#                        analysis mode it only prints the policy selection.
#   --cold-records-days N       records with ts_ms older than N days are cold
#                               (default 30; the adopted policy, ADR-0011)
#   --cold-quarantine-days N    quarantine_records older than N days are cold
#                               (default 30; the adopted policy, ADR-0011;
#                               0 archives the whole table)
#   --archive-dir DIR    where archives live (default $BACKUP_DIR/pm_archive)
#   --archive-file PATH  explicit archive path (compressed)
#   --manifest PATH      explicit manifest path (default <archive>.manifest.json)
#   --archive-compress MODE     auto|zstd|gzip|none (default auto: zstd if found)
#   --archive-only       create + verify the archive, do NOT prune, do NOT
#                        vacuum (useful to inspect or to test corruption)
#   --archive-prune PATH verify an existing archive and prune only what it
#                        proves, then compact (requires --apply)
#   --verify-archive PATH       verify an archive against --db and exit; no
#                               writes, no backup, no --apply needed
#   -h, --help
#
# Archive policy and format (--archive-cold):
#   * ADOPTED RETENTION POLICY (operator decision 2026-12-20, ADR-0011): 30
#     days for records and quarantine - the defaults above.  This keeps a
#     month of history in the archive.
#   * The 512 MiB bar (--bar-mib, REQ-31-05) is NOT reachable at 30 days.  It
#     was only met at a 14-day window, measured on a copy of the real DB:
#     168 MiB live plus a 333 MiB zstd archive (bar MET).  At 30 days the live
#     DB stays on the order of 3.3 GiB; compaction alone reclaims megabytes.
#     An operator who wants the bar met must choose the 14-day window.
#   * Adopting the policy does NOT prune the live DB.  Running --archive-cold
#     --apply against .cyber/project_memory.db deletes the archived rows from
#     it (the archive is then the only copy), so it needs explicit operator
#     confirmation first.  Analysis mode (the default) only reports the
#     selection.
#   * Cold = age based, explicitly: `records.ts_ms < now - N days` and
#     `quarantine_records.ts_ms < now - M days`.  It is a retention choice,
#     not a compaction: the rows leave the live DB.
#   * The archive is a SQLite file holding full copies of every selected row
#     (all columns), compressed with zstd/gzip.  Next to it is a JSON manifest
#     with per-table row counts, a canonical per-table sha256 and the sha256
#     of the compressed archive itself.
#   * Verification is mandatory and happens before any DELETE: the archive
#     file hash is checked, every archived row is read back and compared
#     column-by-column against the source, and the canonical per-table digests
#     must match the manifest.  A corrupted archive therefore refuses the
#     prune.
#   * Only after verification does one BEGIN IMMEDIATE ... COMMIT delete the
#     archived ids.  The archive is never deleted by this script.
#
# Dedupe policy (--purge-redundant) - only provably redundant rows go:
#   * rows sharing a sha256 value that is NOT unique in their table (keep the
#     first rowid).  On a store where sha256 is the PRIMARY KEY this removes
#     nothing, by construction.
#   * raw_json blobs whose every key is already stored in an equal normalized
#     column (the blob is then set to '{}', never dropped).
#   It never removes: same text under a different session/source (distinct
#   evidence), semantically superseded rows, or anything FTS still references.
#   The default --apply removes no row at all - only maintenance.
#
# Safety contract:
#   1. The holder check (lsof + fuser) runs before any connection is opened.
#      Analysis is always read-only and allowed; --apply refuses while the DB
#      is held open unless --force.
#   2. --apply copies the DB, -wal and -shm with cp --reflink=auto into
#      /tmp/opencode/pm_backup_<UTC>/, then verifies the copy with
#      PRAGMA integrity_check, quick_check and a records count against the
#      source.  Any mismatch aborts before the original is touched.
#   3. The default maintenance is only wal_checkpoint(TRUNCATE), VACUUM (and
#      incremental_vacuum when auto_vacuum is enabled).  No row is deleted.
#   4. --purge-redundant prints the exact rows and bytes it will remove, does
#      the deletes in one BEGIN IMMEDIATE ... COMMIT, and re-runs
#      integrity_check, an FTS5 MATCH query and the records count afterwards.
#   5. Post-checks: integrity_check ok, quick_check ok, FTS5 MATCH still
#      returns rows, FTS integrity-check ok, records count == expected.
#
# Exit codes: 0 pass, 1 invariant violated, 2 usage/NODATA, 3 backup unverified.
set -euo pipefail

DB=".cyber/project_memory.db"
BACKUP_DIR="${CYBER_MEM_BACKUP_DIR:-/tmp/opencode}"
BAR_MIB=512
MODE="analyze"
PURGE=0
FORCE=0
MIN_FREE_GIB=2
FTS_OPT=1
RECEIPT=""
# retention/archive knobs (off by default)
ARCHIVE_MODE="none"          # none | create | prune
ARCHIVE_ONLY=0
ARCHIVE_PRUNE=""
VERIFY_ARCHIVE=""
COLD_RECORDS_DAYS=30
COLD_QUARANTINE_DAYS=30
ARCHIVE_DIR=""
ARCHIVE_FILE=""
ARCHIVE_COMPRESS="auto"
MANIFEST=""
NOW_MS=${CYBER_PM_NOW_MS:-$(date +%s%3N)}

usage() {
  awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
}

die() { echo "$*" >&2; exit 2; }
red() { echo "RED:$*" >&2; }
human() { numfmt --to=iec --suffix=B "$1" 2>/dev/null || echo "$1 bytes"; }
# Minimal JSON string escaping for the receipt (paths and table names).
json_str() {
  local s="$1"
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/\\r}
  printf '"%s"' "$s"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --db)             [ "$#" -ge 2 ] || die "NODATA:missing-arg:--db"; DB="$2"; shift 2 ;;
    --db=*)           DB="${1#*=}"; shift ;;
    --analyze)        MODE="analyze"; shift ;;
    --apply)          MODE="apply"; shift ;;
    --purge-redundant) PURGE=1; shift ;;
    --force)          FORCE=1; shift ;;
    --backup-dir)     [ "$#" -ge 2 ] || die "NODATA:missing-arg:--backup-dir"; BACKUP_DIR="$2"; shift 2 ;;
    --backup-dir=*)   BACKUP_DIR="${1#*=}"; shift ;;
    --bar-mib)        [ "$#" -ge 2 ] || die "NODATA:missing-arg:--bar-mib"; BAR_MIB="$2"; shift 2 ;;
    --bar-mib=*)      BAR_MIB="${1#*=}"; shift ;;
    --min-free-gib)   [ "$#" -ge 2 ] || die "NODATA:missing-arg:--min-free-gib"; MIN_FREE_GIB="$2"; shift 2 ;;
    --min-free-gib=*) MIN_FREE_GIB="${1#*=}"; shift ;;
    --no-fts-optimize) FTS_OPT=0; shift ;;
    --receipt)        [ "$#" -ge 2 ] || die "NODATA:missing-arg:--receipt"; RECEIPT="$2"; shift 2 ;;
    --receipt=*)      RECEIPT="${1#*=}"; shift ;;
    --archive-cold)   ARCHIVE_MODE="create"; shift ;;
    --archive-only)   ARCHIVE_ONLY=1; shift ;;
    --archive-prune)  [ "$#" -ge 2 ] || die "NODATA:missing-arg:--archive-prune"; ARCHIVE_MODE="prune"; ARCHIVE_PRUNE="$2"; shift 2 ;;
    --archive-prune=*) ARCHIVE_MODE="prune"; ARCHIVE_PRUNE="${1#*=}"; shift ;;
    --verify-archive) [ "$#" -ge 2 ] || die "NODATA:missing-arg:--verify-archive"; VERIFY_ARCHIVE="$2"; shift 2 ;;
    --verify-archive=*) VERIFY_ARCHIVE="${1#*=}"; shift ;;
    --cold-records-days) [ "$#" -ge 2 ] || die "NODATA:missing-arg:--cold-records-days"; COLD_RECORDS_DAYS="$2"; shift 2 ;;
    --cold-records-days=*) COLD_RECORDS_DAYS="${1#*=}"; shift ;;
    --cold-quarantine-days) [ "$#" -ge 2 ] || die "NODATA:missing-arg:--cold-quarantine-days"; COLD_QUARANTINE_DAYS="$2"; shift 2 ;;
    --cold-quarantine-days=*) COLD_QUARANTINE_DAYS="${1#*=}"; shift ;;
    --archive-dir)    [ "$#" -ge 2 ] || die "NODATA:missing-arg:--archive-dir"; ARCHIVE_DIR="$2"; shift 2 ;;
    --archive-dir=*)  ARCHIVE_DIR="${1#*=}"; shift ;;
    --archive-file)   [ "$#" -ge 2 ] || die "NODATA:missing-arg:--archive-file"; ARCHIVE_FILE="$2"; shift 2 ;;
    --archive-file=*) ARCHIVE_FILE="${1#*=}"; shift ;;
    --archive-compress) [ "$#" -ge 2 ] || die "NODATA:missing-arg:--archive-compress"; ARCHIVE_COMPRESS="$2"; shift 2 ;;
    --archive-compress=*) ARCHIVE_COMPRESS="${1#*=}"; shift ;;
    --manifest)       [ "$#" -ge 2 ] || die "NODATA:missing-arg:--manifest"; MANIFEST="$2"; shift 2 ;;
    --manifest=*)     MANIFEST="${1#*=}"; shift ;;
    -h|--help)        usage; exit 0 ;;
    -*)               die "NODATA:unknown-option:$1 (see --help)" ;;
    *)                die "NODATA:unexpected-argument:$1" ;;
  esac
done

case "$BAR_MIB$MIN_FREE_GIB" in *[!0-9]*) die "NODATA:non-numeric-option";; esac
case "$COLD_RECORDS_DAYS$COLD_QUARANTINE_DAYS" in *[!0-9]*) die "NODATA:non-numeric-retention-days";; esac
[ "$PURGE" -eq 1 ] && [ "$MODE" != "apply" ] && die "NODATA:--purge-redundant-requires--apply"
[ "$ARCHIVE_ONLY" -eq 1 ] && [ "$ARCHIVE_MODE" != "create" ] && die "NODATA:--archive-only-requires--archive-cold"
[ "$ARCHIVE_ONLY" -eq 1 ] && [ "$MODE" != "apply" ] && die "NODATA:--archive-only-requires--apply"
[ "$ARCHIVE_MODE" = "prune" ] && [ "$MODE" != "apply" ] && die "NODATA:--archive-prune-requires--apply"
[ "$ARCHIVE_MODE" = "prune" ] && [ -n "$VERIFY_ARCHIVE" ] && die "NODATA:--archive-prune-and--verify-archive-are-exclusive"
[ "$ARCHIVE_MODE" = "prune" ] && [ ! -f "$ARCHIVE_PRUNE" ] && die "NODATA:archive-missing:$ARCHIVE_PRUNE"
[ -z "$VERIFY_ARCHIVE" ] || [ -f "$VERIFY_ARCHIVE" ] || die "NODATA:archive-missing:$VERIFY_ARCHIVE"
[ -f "$DB" ] || die "NODATA:db-missing:$DB"
DB_DIR=$(cd "$(dirname "$DB")" && pwd)
DB_ABS="$DB_DIR/$(basename "$DB")"
SIZE=$(stat -c %s "$DB_ABS")
BAR_BYTES=$(( BAR_MIB * 1048576 ))
# Explicit cold policy: a row is cold when it is older than N days.
CUT_R=$(( NOW_MS - COLD_RECORDS_DAYS * 86400000 ))
CUT_Q=$(( NOW_MS - COLD_QUARANTINE_DAYS * 86400000 ))
mkdir -p /tmp/opencode

WORK=$(mktemp -d /tmp/opencode/compact_pm.XXXXXX)
trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------- holder gate
# Run before opening any connection so we never see our own sqlite3 in lsof.
holders() {
  local pids pid
  pids="$(lsof -t -- "$DB_ABS" 2>/dev/null || true) $(fuser "$DB_ABS" 2>/dev/null || true)"
  printf '%s\n' $pids | grep -E '^[0-9]+$' | sort -un | while IFS= read -r pid; do
    [ "$pid" = "$$" ] && continue
    printf '%s\n' "$pid"
  done
}
HOLDER_PIDS=$(holders || true)
HOLDER_DESC=""
if [ -n "$HOLDER_PIDS" ]; then
  HOLDER_DESC=$(while IFS= read -r pid; do
    ps -o pid=,comm= -p "$pid" 2>/dev/null | sed 's/^ */pid /' || true
  done <<< "$HOLDER_PIDS" | paste -sd, -)
fi

if [ -n "$HOLDER_PIDS" ]; then
  echo "[holder] DB is open by: ${HOLDER_DESC:-$HOLDER_PIDS}"
  if [ "$MODE" = "apply" ] && [ "$FORCE" -ne 1 ]; then
    die "NODATA:db-in-use:${HOLDER_DESC:-$HOLDER_PIDS} (stop the writer or pass --force)"
  fi
  [ "$MODE" = "apply" ] && echo "[holder] --force given: proceeding, the backup is verified but a live writer may race the copy"
else
  echo "[holder] no process holds $DB_ABS open"
fi

# ---------------------------------------------------------------- sqlite helpers
uri() { local p="$1"; printf 'file:%s?mode=ro' "${p// /%20}"; }
q()   { sqlite3 "$(uri "$DB_ABS")" "$1"; }
qat() { sqlite3 "$(uri "$1")" "$2"; }
ro_rw() { sqlite3 "$1" "$2"; }

PAGE_SIZE=$(q "PRAGMA page_size;")
PAGE_COUNT=$(q "PRAGMA page_count;")
FREELIST=$(q "PRAGMA freelist_count;")
AUTO_VACUUM=$(q "PRAGMA auto_vacuum;")
JOURNAL=$(q "PRAGMA journal_mode;")
TOTAL_BYTES=$(( PAGE_SIZE * PAGE_COUNT ))
FREE_BYTES=$(( FREELIST * PAGE_SIZE ))

TABLES=$(q "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;")
printf '%s\n' "$TABLES" | grep -qx records || die "NODATA:records-table-missing:$DB_ABS"
RECORDS=$(q "SELECT COUNT(*) FROM records;")
HAS_FTS=$(q "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='records_fts';")
HAS_QUAR=$(q "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='quarantine_records';")

pick_term() {
  local where="1"
  if [ "$ARCHIVE_MODE" = "create" ]; then where="ts_ms >= $CUT_R"; fi
  q "SELECT text FROM records WHERE $where AND rowid=(SELECT MIN(rowid) FROM records WHERE $where);" 2>/dev/null |
    tr -cs 'A-Za-z0-9_' '\n' | awk 'length($0)>=4 && length($0)<=24' | head -1 || true
}
FTS_TERM=$(pick_term)
fts_count() { # db-file term -> count or NODATA
  local db="$1" term="$2"
  [ -n "$term" ] || { echo NODATA; return 0; }
  qat "$db" "SELECT COUNT(*) FROM records_fts WHERE records_fts MATCH '$term';" 2>/dev/null || echo NODATA
}

# ---------------------------------------------------------------- archive helpers
# Cold data is MOVED, never discarded: the archive keeps every column of every
# selected row, the manifest pins per-table digests, and the prune only runs
# after every archived row has been read back and compared with the source.
sql_lit() { printf "'%s'" "${1//\'/\'\'}"; }
cols_of() { qat "$1" "SELECT name FROM pragma_table_info('$2') ORDER BY cid;"; }
canon_expr() { # db table -> json_array(json_quote(col),...)
  local db="$1" t="$2" c out=""
  for c in $(cols_of "$db" "$t"); do
    out="${out}${out:+,}json_quote(\"$c\")"
  done
  printf 'json_array(%s)' "$out"
}
table_digest() { # db table where -> sha256 of canonical rows, ordered by sha256
  local db="$1" t="$2" where="${3:-1}" expr
  expr=$(canon_expr "$db" "$t")
  qat "$db" "SELECT $expr FROM \"$t\" WHERE $where ORDER BY sha256;" | sha256sum | awk '{print $1}'
}
table_rows() { qat "$1" "SELECT COUNT(*) FROM \"$2\" WHERE ${3:-1};"; }
table_text_bytes() { qat "$1" "SELECT COALESCE(SUM(LENGTH(text)),0) FROM \"$2\" WHERE ${3:-1};"; }
policy_where() { # table -> explicit cold SQL
  case "$1" in
    records)            printf 'ts_ms < %s' "$CUT_R" ;;
    quarantine_records) printf 'ts_ms < %s' "$CUT_Q" ;;
    *)                  printf '0' ;;
  esac
}
archive_tables() { # tables the archive policy covers and that exist
  printf 'records\n'
  [ "$HAS_QUAR" -gt 0 ] && printf 'quarantine_records\n'
  return 0
}
decompress_archive() { # archive-file manifest -> raw path in $WORK
  local f="$1" mf="$2" raw="$WORK/verify_archive.db" comp
  comp=$(jq -r '.compression // empty' "$mf" 2>/dev/null || true)
  case "$f" in *.zst) comp=zstd ;; *.gz) comp=gzip ;; *.db) comp=none ;; esac
  rm -f "$raw"
  case "$comp" in
    zstd) zstd -d -q -f "$f" -o "$raw" ;;
    gzip) gzip -dc "$f" > "$raw" ;;
    none) cp "$f" "$raw" ;;
    *)    red "archive-corrupt:unknown-compression:${comp:-NODATA}"; return 1 ;;
  esac
  printf '%s' "$raw"
}
verify_archive() { # archive-file manifest db -> 0 only if every row reads back identical
  local af="$1" mf="$2" db="$3" raw t where cols c cmp joined mismatch
  local a_rows a_dig s_rows s_dig want_rows want_dig file_sha want_sha mrc mqc
  [ -f "$af" ] || { red "archive-missing:$af"; return 1; }
  [ -f "$mf" ] || { red "manifest-missing:$mf"; return 1; }
  jq -e . "$mf" >/dev/null 2>&1 || { red "manifest-invalid:$mf"; return 1; }
  # The archive's own policy decides which source rows it claims.
  mrc=$(jq -r '.policy.records_cutoff_ms // empty' "$mf"); [ -n "$mrc" ] || mrc="$CUT_R"
  mqc=$(jq -r '.policy.quarantine_cutoff_ms // empty' "$mf"); [ -n "$mqc" ] || mqc="$CUT_Q"
  file_sha=$(sha256sum "$af" | awk '{print $1}')
  want_sha=$(jq -r '.archive_sha256 // empty' "$mf")
  if [ -n "$want_sha" ] && [ "$file_sha" != "$want_sha" ]; then
    red "archive-corrupt:file-sha256=$file_sha manifest=$want_sha (prune refused)"
    return 1
  fi
  raw=$(decompress_archive "$af" "$mf") || return 1
  for t in $(archive_tables); do
    want_rows=$(jq -r ".tables[\"$t\"].rows // empty" "$mf")
    [ -n "$want_rows" ] || continue
    want_dig=$(jq -r ".tables[\"$t\"].sha256 // empty" "$mf")
    case "$t" in
      records)            where="ts_ms < $mrc" ;;
      quarantine_records) where="ts_ms < $mqc" ;;
      *)                  where="0" ;;
    esac
    a_rows=$(table_rows "$raw" "$t")
    a_dig=$(table_digest "$raw" "$t")
    s_rows=$(table_rows "$db" "$t" "$where")
    s_dig=$(table_digest "$db" "$t" "$where")
    if [ "$a_rows" != "$want_rows" ] || [ "$a_dig" != "$want_dig" ]; then
      red "archive-corrupt:$t rows=$a_rows/$want_rows sha=$a_dig/$want_dig (prune refused)"; return 1
    fi
    if [ "$s_rows" != "$a_rows" ] || [ "$s_dig" != "$a_dig" ]; then
      red "archive-source-mismatch:$t source_rows=$s_rows archive_rows=$a_rows source_sha=$s_dig archive_sha=$a_dig (prune refused)"
      return 1
    fi
    # read every archived row back and compare every column with the source
    cmp=""
    for c in $(cols_of "$raw" "$t"); do cmp="$cmp OR a.\"$c\" IS NOT s.\"$c\""; done
    joined=$(sqlite3 "$db" "ATTACH $(sql_lit "$raw") AS arc; SELECT COUNT(*) FROM arc.\"$t\" a JOIN main.\"$t\" s ON s.sha256=a.sha256;" 2>/dev/null) ||
      { red "archive-row-check-failed:$t (prune refused)"; return 1; }
    mismatch=$(sqlite3 "$db" "ATTACH $(sql_lit "$raw") AS arc; SELECT COUNT(*) FROM arc.\"$t\" a LEFT JOIN main.\"$t\" s ON s.sha256=a.sha256 WHERE s.sha256 IS NULL$cmp;" 2>/dev/null) ||
      { red "archive-row-check-failed:$t (prune refused)"; return 1; }
    if [ "$joined" != "$a_rows" ] || [ "$mismatch" != "0" ]; then
      red "archive-roundtrip-mismatch:$t joined=$joined expected=$a_rows mismatched=$mismatch (prune refused)"
      return 1
    fi
    echo "[archive-verify] $t rows=$a_rows sha256=$a_dig roundtrip=identical"
  done
  return 0
}

ARCH_FILE_FINAL=""
MANIFEST_FINAL=""
ARCHIVE_RAW=""
ARCHIVED_RECORDS=0
ARCHIVED_QUAR=0
ARCHIVE_PRUNED=0

create_archive() { # utc -> writes compressed archive + manifest, sets globals
  local utc="$1" comp ext raw rows dig txt srows sdig ssize stxt t
  case "$ARCHIVE_COMPRESS" in
    auto) if command -v zstd >/dev/null 2>&1; then comp=zstd; else comp=gzip; fi ;;
    zstd|gzip|none) comp="$ARCHIVE_COMPRESS" ;;
    *) die "NODATA:unknown-compression:$ARCHIVE_COMPRESS" ;;
  esac
  case "$comp" in zstd) ext=.db.zst ;; gzip) ext=.db.gz ;; none) ext=.db ;; esac
  ARCHIVE_DIR="${ARCHIVE_DIR:-$BACKUP_DIR/pm_archive}"
  mkdir -p "$ARCHIVE_DIR"
  ARCH_FILE_FINAL="${ARCHIVE_FILE:-$ARCHIVE_DIR/project_memory_archive_$utc$ext}"
  MANIFEST_FINAL="${MANIFEST:-$ARCH_FILE_FINAL.manifest.json}"
  raw="$WORK/archive.db"
  ARCHIVE_RAW="$raw"
  rm -f "$raw"
  echo "[archive] policy records_older_than_days=$COLD_RECORDS_DAYS (cutoff_ms=$CUT_R) quarantine_older_than_days=$COLD_QUARANTINE_DAYS (cutoff_ms=$CUT_Q)"
  {
    echo "ATTACH $(sql_lit "$(uri "$DB_ABS")") AS src;"
    echo "CREATE TABLE archive_meta(key TEXT PRIMARY KEY, value TEXT);"
    echo "INSERT INTO archive_meta VALUES('format','project-memory-archive/v1'),('source_db',$(sql_lit "$DB_ABS")),('created_utc',$(sql_lit "$utc")),('records_cutoff_ms','$CUT_R'),('quarantine_cutoff_ms','$CUT_Q');"
    for t in $(archive_tables); do
      echo "CREATE TABLE \"$t\" AS SELECT * FROM src.\"$t\" WHERE 0;"
      echo "INSERT INTO \"$t\" SELECT * FROM src.\"$t\" WHERE $(policy_where "$t") ORDER BY rowid;"
    done
  } > "$WORK/archive_build.sql"
  sqlite3 "$raw" < "$WORK/archive_build.sql"

  local tables_json="{}"
  for t in $(archive_tables); do
    rows=$(table_rows "$raw" "$t")
    dig=$(table_digest "$raw" "$t")
    txt=$(table_text_bytes "$raw" "$t")
    tables_json=$(jq -c --arg t "$t" --argjson r "$rows" --arg d "$dig" --argjson b "$txt" \
      '.[$t]={rows:$r,sha256:$d,text_bytes:$b}' <<< "$tables_json")
  done
  # compress
  case "$comp" in
    zstd) zstd -T0 -3 -q -f "$raw" -o "$ARCH_FILE_FINAL" ;;
    gzip) gzip -c "$raw" > "$ARCH_FILE_FINAL" ;;
    none) cp "$raw" "$ARCH_FILE_FINAL" ;;
  esac
  local abytes usha ubytes total
  abytes=$(stat -c %s "$ARCH_FILE_FINAL")
  usha=$(sha256sum "$ARCH_FILE_FINAL" | awk '{print $1}')
  ubytes=$(stat -c %s "$raw")
  total=$(printf '%s' "$tables_json" | jq '[.[].rows] | add // 0')
  ssize=$(stat -c %s "$DB_ABS")
  jq -n --arg utc "$utc" --arg db "$DB_ABS" --argjson ssize "$ssize" \
        --argjson rd "$COLD_RECORDS_DAYS" --argjson qd "$COLD_QUARANTINE_DAYS" \
        --argjson rc "$CUT_R" --argjson qc "$CUT_Q" --arg comp "$comp" \
        --arg af "$ARCH_FILE_FINAL" --arg sha "$usha" --argjson abytes "$abytes" \
        --argjson ubytes "$ubytes" --argjson tables "$tables_json" --argjson total "$total" \
    '{format:"project-memory-archive/v1", created_utc:$utc, source_db:$db, source_size:$ssize,
      policy:{records_older_than_days:$rd, quarantine_older_than_days:$qd,
              records_cutoff_ms:$rc, quarantine_cutoff_ms:$qc},
      compression:$comp, archive_file:$af, archive_sha256:$sha,
      archive_bytes:$abytes, uncompressed_bytes:$ubytes,
      tables:$tables, total_rows:$total}' > "$MANIFEST_FINAL"
  echo "[archive] file=$ARCH_FILE_FINAL bytes=$abytes ($(human "$abytes")) uncompressed=$ubytes ($(human "$ubytes")) total_rows=$total manifest=$MANIFEST_FINAL"
  echo "[archive] per-table: $(printf '%s' "$tables_json" | jq -c .)"
}

prune_archive() { # raw archive -> deletes archived ids in ONE transaction
  local raw="$1" pre_r pre_q post_r post_q n_r n_q t
  n_r=$(table_rows "$raw" records)
  n_q=0; [ "$HAS_QUAR" -gt 0 ] && n_q=$(table_rows "$raw" quarantine_records)
  pre_r=$(q "SELECT COUNT(*) FROM records;")
  pre_q=0; [ "$HAS_QUAR" -gt 0 ] && pre_q=$(q "SELECT COUNT(*) FROM quarantine_records;")
  {
    echo ".timeout 30000"
    echo "ATTACH $(sql_lit "$raw") AS arc;"
    echo "BEGIN IMMEDIATE;"
    echo "DELETE FROM records WHERE sha256 IN (SELECT sha256 FROM arc.records);"
    [ "$HAS_QUAR" -gt 0 ] && echo "DELETE FROM quarantine_records WHERE sha256 IN (SELECT sha256 FROM arc.quarantine_records);"
    echo "COMMIT;"
  } > "$WORK/archive_prune.sql"
  sqlite3 "$DB_ABS" < "$WORK/archive_prune.sql"
  post_r=$(q "SELECT COUNT(*) FROM records;")
  post_q=0; [ "$HAS_QUAR" -gt 0 ] && post_q=$(q "SELECT COUNT(*) FROM quarantine_records;")
  ARCHIVED_RECORDS=$(( pre_r - post_r ))
  ARCHIVED_QUAR=$(( pre_q - post_q ))
  [ "$ARCHIVED_RECORDS" = "$n_r" ] || { red "archive-prune-records:$ARCHIVED_RECORDS!=$n_r"; return 1; }
  [ "$ARCHIVED_QUAR" = "$n_q" ] || { red "archive-prune-quarantine:$ARCHIVED_QUAR!=$n_q"; return 1; }
  ARCHIVE_PRUNED=1
  echo "[archive] pruned records=$ARCHIVED_RECORDS quarantine_records=$ARCHIVED_QUAR in one transaction"
}

append_run_log() { # result-field -> JSONL receipt next to the archive
  local result="$1" log
  log="$ARCHIVE_DIR/archive_run_log.jsonl"
  mkdir -p "$ARCHIVE_DIR"
  jq -nc --arg utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg db "$DB_ABS" \
         --arg af "$ARCH_FILE_FINAL" --arg mf "$MANIFEST_FINAL" \
         --arg result "$result" --argjson pruned "$ARCHIVE_PRUNED" \
         --argjson rr "$ARCHIVED_RECORDS" --argjson rq "$ARCHIVED_QUAR" \
         --argjson rd "$COLD_RECORDS_DAYS" --argjson qd "$COLD_QUARANTINE_DAYS" \
    '{utc:$utc, db:$db, archive:$af, manifest:$mf, result:$result,
      pruned:($pruned==1), records_archived:$rr, quarantine_archived:$rq,
      policy:{records_older_than_days:$rd, quarantine_older_than_days:$qd}}' >> "$log"
  echo "[archive] run-log $log"
}

if [ -n "$VERIFY_ARCHIVE" ]; then
  VMF="${MANIFEST:-$VERIFY_ARCHIVE.manifest.json}"
  if verify_archive "$VERIFY_ARCHIVE" "$VMF" "$DB_ABS"; then
    echo "PASS:archive-verified:$VERIFY_ARCHIVE"
    exit 0
  fi
  echo "FAIL:archive-not-verified:$VERIFY_ARCHIVE" >&2
  exit 1
fi


echo "[db] $DB_ABS size=$SIZE ($(human "$SIZE")) page_size=$PAGE_SIZE pages=$PAGE_COUNT freelist=$FREELIST auto_vacuum=$AUTO_VACUUM journal=$JOURNAL records=$RECORDS bar=$BAR_MIB MiB"

# ---------------------------------------------------------------- analysis
INTEG=$(q "PRAGMA integrity_check;" | head -1)
echo "[check] integrity_check=$INTEG"
[ "$INTEG" = "ok" ] || red "integrity_check:$INTEG (analysis only, nothing touched)"

HAVE_DBSTAT=0
if q "SELECT COUNT(*) FROM dbstat;" >/dev/null 2>&1; then HAVE_DBSTAT=1; fi
SLACK=0
echo "[size] top consumers ($([ "$HAVE_DBSTAT" -eq 1 ] && echo dbstat || echo 'MODEL:payload-bytes (dbstat unavailable)')):"
if [ "$HAVE_DBSTAT" -eq 1 ]; then
  q "SELECT name, SUM(pgsize), SUM(unused), SUM(payload) FROM dbstat GROUP BY name ORDER BY 2 DESC LIMIT 15;" > "$WORK/top.txt"
  while IFS='|' read -r n b u p; do
    printf '  %-30s %12s  unused=%12s  payload=%12s\n' "$n" "$(human "$b")" "$(human "$u")" "$(human "$p")"
  done < "$WORK/top.txt"
  SLACK=$(q "SELECT COALESCE(SUM(unused),0) FROM dbstat;")
else
  echo "  NODATA:dbstat-unavailable"
  printf '  %-30s %12s\n' "whole-database" "$(human "$TOTAL_BYTES")"
  printf '  %-30s %12s\n' "freelist" "$(human "$FREE_BYTES")"
  for t in $TABLES; do
    printf '  %-30s rows=%s\n' "$t" "$(q "SELECT COUNT(*) FROM \"$t\";")"
  done
fi
RECLAIM_EST=$(( FREE_BYTES + SLACK ))
PROJECTED=$(( SIZE - RECLAIM_EST ))
echo "[size] total=$TOTAL_BYTES ($(human "$TOTAL_BYTES")) freelist=$FREE_BYTES ($(human "$FREE_BYTES")) page_slack=${SLACK} ($(human "$SLACK"))"
echo "[size] MODEL:vacuum-reclaim-estimate=$RECLAIM_EST ($(human "$RECLAIM_EST")) projected-after-vacuum=$PROJECTED ($(human "$PROJECTED"))"
echo "[size] NODATA:exact-post-vacuum-size (only a real VACUUM measures it)"

if [ "$HAS_FTS" -gt 0 ]; then
  echo "[fts] term='${FTS_TERM:-}' match_count=$(fts_count "$DB_ABS" "${FTS_TERM:-}")"
else
  echo "[fts] NODATA:records_fts-absent"
fi

# redundancy inventory (read-only): what COULD be purged vs what cannot
echo "[redundancy] provably-redundant candidates:"
SHA_TABLES=$(for t in $TABLES; do
  n=$(q "SELECT COUNT(*) FROM pragma_table_info('$t') WHERE name='sha256';")
  if [ "$n" -gt 0 ]; then echo "$t"; fi
done)
for t in $SHA_TABLES; do
  dup=$(q "SELECT COUNT(*)-COUNT(DISTINCT sha256) FROM \"$t\";")
  printf '  %-24s duplicate-sha256-rows=%s\n' "$t" "$dup"
done
if [ -n "$SHA_TABLES" ]; then
  DUP_TEXT=$(q "SELECT COALESCE(SUM(n-1),0) FROM (SELECT text, COUNT(*) n FROM records GROUP BY text HAVING n>1);")
  DUP_TEXT_BYTES=$(q "SELECT COALESCE(SUM((n-1)*len),0) FROM (SELECT text, COUNT(*) n, LENGTH(text) len FROM records GROUP BY text HAVING n>1);")
  DUP_TEXT_MULTI_SESSION=$(q "SELECT COUNT(*) FROM (SELECT text FROM records GROUP BY text HAVING COUNT(*)>1 AND COUNT(DISTINCT session_id)>1);")
  echo "  NOT-purgeable: identical-text extras=$DUP_TEXT bytes=$DUP_TEXT_BYTES ($(human "$DUP_TEXT_BYTES")) groups_with_multiple_sessions=$DUP_TEXT_MULTI_SESSION"
  echo "    (same text under different sessions/sources is distinct evidence, not a duplicate row)"
fi
RAW_JSON_TABLES=$(for t in $TABLES; do
  n=$(q "SELECT COUNT(*) FROM pragma_table_info('$t') WHERE name='raw_json';")
  if [ "$n" -gt 0 ]; then echo "$t"; fi
done)
if [ -z "$RAW_JSON_TABLES" ]; then
  echo "  raw_json-blob dedupe: NODATA:no-raw_json-column"
fi

if [ "$PROJECTED" -le "$BAR_BYTES" ]; then
  REACH="yes"
else
  REACH="no"
  NEED_DELETE=$(( PROJECTED - BAR_BYTES ))
fi
echo "[bar] bar=$BAR_BYTES ($BAR_MIB MiB) projected=$PROJECTED reachable_by_vacuum=$REACH"
if [ "$REACH" = "no" ]; then
  echo "[bar] an extra $NEED_DELETE bytes ($(human "$NEED_DELETE")) would have to be deleted to reach the bar - that is an evidence-deleting decision, not compaction"
fi

if [ "$ARCHIVE_MODE" = "create" ]; then
  SEL_R=$(q "SELECT COUNT(*) FROM records WHERE $(policy_where records);")
  SEL_RB=$(q "SELECT COALESCE(SUM(LENGTH(text)),0) FROM records WHERE $(policy_where records);")
  SEL_Q=0; SEL_QB=0
  if [ "$HAS_QUAR" -gt 0 ]; then
    SEL_Q=$(q "SELECT COUNT(*) FROM quarantine_records WHERE $(policy_where quarantine_records);")
    SEL_QB=$(q "SELECT COALESCE(SUM(LENGTH(text)),0) FROM quarantine_records WHERE $(policy_where quarantine_records);")
  fi
  echo "[archive] cold-policy records_older_than_days=$COLD_RECORDS_DAYS quarantine_older_than_days=$COLD_QUARANTINE_DAYS"
  echo "[archive] selected records=$SEL_R text_bytes=$SEL_RB ($(human "$SEL_RB")) quarantine_records=$SEL_Q text_bytes=$SEL_QB ($(human "$SEL_QB"))"
  echo "[archive] retained records=$(( RECORDS - SEL_R )) of $RECORDS (MODEL: the archive is the only copy of the selected rows after prune)"
  UPPER=$(( SIZE - SEL_RB - SEL_QB ))
  echo "[archive] MODEL:post-archive-live-upper-bound=$UPPER ($(human "$UPPER")) assumes only the archived text bytes leave the DB; bar=$BAR_MIB MiB (ADR-0011: 30-day policy does NOT meet the bar, 14 days does)"
fi

if [ "$MODE" = "analyze" ]; then
  echo "[mode] analyze: read-only, no backup written, no SQL that writes executed"
  exit 0
fi

# ---------------------------------------------------------------- apply: disk space
mkdir -p "$BACKUP_DIR"   # df must have a real directory to measure
free_bytes() { df -B1 --output=avail "$1" | tail -1 | tr -d ' '; }
min_free=$(( MIN_FREE_GIB * 1073741824 ))
need_db=$(( SIZE + 268435456 + min_free ))   # VACUUM needs a full second copy nearby
need_bak=$(( SIZE + 67108864 + min_free ))
free_db=$(free_bytes "$DB_DIR")
free_bak=$(free_bytes "$BACKUP_DIR")
[ "$free_db" -ge "$need_db" ] || die "NODATA:disk-space:db-dir free=$free_db need=$need_db"
[ "$free_bak" -ge "$need_bak" ] || die "NODATA:disk-space:backup-dir free=$free_bak need=$need_bak"

# ---------------------------------------------------------------- apply: backup
UTC=$(date -u +%Y%m%dT%H%M%SZ)
BAK_DIR="$BACKUP_DIR/pm_backup_$UTC"
mkdir -p "$BAK_DIR"
BAK="$BAK_DIR/$(basename "$DB_ABS")"
echo "[backup] $DB_ABS -> $BAK (cp --reflink=auto, plus -wal/-shm)"
cp --reflink=auto --preserve=mode,timestamps "$DB_ABS" "$BAK"
for s in -wal -shm; do
  [ -e "$DB_ABS$s" ] && cp --reflink=auto --preserve=mode,timestamps "$DB_ABS$s" "$BAK$s"
done
sync

BAK_INTEG=$(ro_rw "$BAK" "PRAGMA integrity_check;" | head -1)
BAK_QUICK=$(ro_rw "$BAK" "PRAGMA quick_check;" | head -1)
BAK_RECORDS=$(ro_rw "$BAK" "SELECT COUNT(*) FROM records;")
SRC_RECORDS=$(q "SELECT COUNT(*) FROM records;")
if [ "$BAK_INTEG" != "ok" ] || [ "$BAK_QUICK" != "ok" ] || [ "$BAK_RECORDS" != "$SRC_RECORDS" ]; then
  red "backup-unverified:integrity=$BAK_INTEG quick=$BAK_QUICK records=$BAK_RECORDS expected=$SRC_RECORDS (original untouched)"
  exit 3
fi
echo "[backup] verified integrity=ok quick=ok records=$BAK_RECORDS size=$(stat -c %s "$BAK") dir=$BAK_DIR"

# ---------------------------------------------------------------- apply: witnesses
PRE_RECORDS=$(q "SELECT COUNT(*) FROM records;")
PRE_FTS=$(fts_count "$DB_ABS" "${FTS_TERM:-}")
PRE_INTEG=$(q "PRAGMA integrity_check;" | head -1)
[ "$PRE_INTEG" = "ok" ] || red "pre-integrity:$PRE_INTEG (aborting, original untouched)"

# per-table counts of every table we are not allowed to change
snapshot() { # db-file -> table|rows (FTS tables excluded: derived, merged)
  local db="$1" t
  for t in $TABLES; do
    case "$t" in records_fts|records_fts_*) continue ;; esac
    printf '%s|%s\n' "$t" "$(qat "$db" "SELECT COUNT(*) FROM \"$t\";")"
  done
}
snapshot "$DB_ABS" > "$WORK/counts_pre.txt"

PRE_QUAR=0; [ "$HAS_QUAR" -gt 0 ] && PRE_QUAR=$(q "SELECT COUNT(*) FROM quarantine_records;")

# ---------------------------------------------------------------- apply: archive cold rows
# The archive is written and verified BEFORE any DELETE.  If verification
# fails (corrupt archive, digest mismatch, a row that does not read back
# identical) the prune is refused and the DB is left untouched.
if [ "$ARCHIVE_MODE" = "create" ]; then
  create_archive "$UTC"
  if ! verify_archive "$ARCH_FILE_FINAL" "$MANIFEST_FINAL" "$DB_ABS"; then
    append_run_log "verify-failed-no-prune"
    red "archive-unverified:no rows deleted (prune refused)"
    exit 1
  fi
  jq '.verified=true' "$MANIFEST_FINAL" > "$MANIFEST_FINAL.tmp" && mv "$MANIFEST_FINAL.tmp" "$MANIFEST_FINAL"
  echo "[archive] verified: every archived row read back identical"
  if [ "$ARCHIVE_ONLY" -eq 1 ]; then
    append_run_log "archive-only-no-prune"
    echo "[archive] --archive-only: no rows deleted, no maintenance run"
    echo "PASS:project-memory-archive-only archive=$ARCH_FILE_FINAL rows=$(table_rows "$ARCHIVE_RAW" records)"
    exit 0
  fi
  prune_archive "$ARCHIVE_RAW" || { append_run_log "prune-failed"; exit 1; }
  append_run_log "pruned"
elif [ "$ARCHIVE_MODE" = "prune" ]; then
  ARCHIVE_DIR="${ARCHIVE_DIR:-$BACKUP_DIR/pm_archive}"
  ARCH_FILE_FINAL="$ARCHIVE_PRUNE"
  MANIFEST_FINAL="${MANIFEST:-$ARCHIVE_PRUNE.manifest.json}"
  if ! verify_archive "$ARCH_FILE_FINAL" "$MANIFEST_FINAL" "$DB_ABS"; then
    append_run_log "verify-failed-no-prune"
    red "archive-unverified:no rows deleted (prune refused)"
    exit 1
  fi
  ARCHIVE_RAW=$(decompress_archive "$ARCH_FILE_FINAL" "$MANIFEST_FINAL")
  prune_archive "$ARCHIVE_RAW" || { append_run_log "prune-failed"; exit 1; }
  append_run_log "pruned"
fi

PURGED_RECORDS=0
PURGE_LINES="$WORK/purge_summary.txt"
: > "$PURGE_LINES"
: > "$WORK/purge.sql"

if [ "$PURGE" -eq 1 ]; then
  echo "[purge] computing provably redundant rows (no deletes yet)"
  for t in $SHA_TABLES; do
    dup=$(q "SELECT COUNT(*)-COUNT(DISTINCT sha256) FROM \"$t\";")
    if [ "$dup" -gt 0 ]; then
      bytes=$(q "SELECT COALESCE(SUM(LENGTH(COALESCE(text,''))),0) FROM \"$t\" WHERE rowid NOT IN (SELECT MIN(rowid) FROM \"$t\" GROUP BY sha256);")
      printf '%s|duplicate-sha256|%s|%s\n' "$t" "$dup" "$bytes" >> "$PURGE_LINES"
      printf 'DELETE FROM "%s" WHERE rowid NOT IN (SELECT MIN(rowid) FROM "%s" GROUP BY sha256);\n' "$t" "$t" >> "$WORK/purge.sql"
      [ "$t" = "records" ] && PURGED_RECORDS=$(( PURGED_RECORDS + dup ))
    else
      printf '%s|duplicate-sha256|0|0\n' "$t" >> "$PURGE_LINES"
    fi
  done

  for t in $RAW_JSON_TABLES; do
    keys=$(q "SELECT DISTINCT key FROM \"$t\", json_each(raw_json) WHERE json_valid(raw_json) ORDER BY key;")
    provable=1
    while IFS= read -r k; do
      [ -n "$k" ] || continue
      if [ "$(q "SELECT COUNT(*) FROM pragma_table_info('$t') WHERE name='$k';")" -eq 0 ]; then
        provable=0; break
      fi
      mismatch=$(q "SELECT COUNT(*) FROM \"$t\" WHERE json_valid(raw_json) AND json_extract(raw_json,'\$.$k') IS NOT \"$k\";")
      [ "$mismatch" -eq 0 ] || { provable=0; break; }
    done <<< "$keys"
    if [ "$provable" -eq 1 ] && [ -n "$keys" ]; then
      n=$(q "SELECT COUNT(*) FROM \"$t\" WHERE json_valid(raw_json) AND raw_json NOT IN ('{}','');")
      bytes=$(q "SELECT COALESCE(SUM(LENGTH(raw_json)),0) FROM \"$t\" WHERE json_valid(raw_json) AND raw_json NOT IN ('{}','');")
      printf '%s|raw-json-duplicates-columns|%s|%s\n' "$t" "$n" "$bytes" >> "$PURGE_LINES"
      printf 'UPDATE \"%s\" SET raw_json='"'"'{}'"'"' WHERE json_valid(raw_json) AND raw_json NOT IN ('"'"'{}'"'"','"'"''"'"');\n' "$t" >> "$WORK/purge.sql"
    else
      printf '%s|raw-json-duplicates-columns|0|0 (NODATA:keys-not-all-normalized)\n' "$t" >> "$PURGE_LINES"
    fi
  done

  echo "[purge] plan (table|reason|rows|bytes):"
  sed 's/^/  /' "$PURGE_LINES"
  if [ -s "$WORK/purge.sql" ]; then
    if [ "$HOLDER_PIDS" ] && [ "$FORCE" -eq 1 ]; then
      echo "[purge] WARNING: a live writer holds the DB; the delete transaction may fail with SQLITE_BUSY"
    fi
    {
      echo ".timeout 30000"
      echo "BEGIN IMMEDIATE;"
      cat "$WORK/purge.sql"
      echo "COMMIT;"
    } > "$WORK/purge_tx.sql"
    echo "[purge] executing one transaction ($(wc -l < "$WORK/purge.sql") statement(s))"
    sqlite3 "$DB_ABS" < "$WORK/purge_tx.sql"
    echo "[purge] committed"
  else
    echo "[purge] nothing provably redundant: transaction skipped"
  fi

  POST_PURGE_RECORDS=$(q "SELECT COUNT(*) FROM records;")
  POST_PURGE_FTS=$(fts_count "$DB_ABS" "${FTS_TERM:-}")
  POST_PURGE_INTEG=$(q "PRAGMA integrity_check;" | head -1)
  EXPECTED_RECORDS=$(( PRE_RECORDS - PURGED_RECORDS ))
  FTS_STATE="skipped-no-term"
  if [ -n "${FTS_TERM:-}" ] && [ "$HAS_FTS" -gt 0 ]; then
    FTS_STATE="pre=$PRE_FTS post=$POST_PURGE_FTS"
    [ "$POST_PURGE_FTS" != "NODATA" ] && [ "$POST_PURGE_FTS" -gt 0 ] || red "post-purge-fts-query-empty:term=$FTS_TERM"
  fi
  echo "[purge] verify records=$PRE_RECORDS->$POST_PURGE_RECORDS expected=$EXPECTED_RECORDS deleted=$PURGED_RECORDS integrity=$POST_PURGE_INTEG fts($FTS_TERM)=$FTS_STATE"
  [ "$POST_PURGE_INTEG" = "ok" ] || { red "post-purge-integrity:$POST_PURGE_INTEG (backup kept at $BAK)"; exit 1; }
  [ "$POST_PURGE_RECORDS" = "$EXPECTED_RECORDS" ] || { red "post-purge-records:$POST_PURGE_RECORDS!=$EXPECTED_RECORDS (backup kept at $BAK)"; exit 1; }
  if [ "$HAS_FTS" -gt 0 ]; then
    FTS_CHECK=$(sqlite3 "$DB_ABS" "INSERT INTO records_fts(records_fts) VALUES('integrity-check');" 2>&1 && echo ok || echo fail)
    echo "[purge] fts5 integrity-check=$FTS_CHECK"
    [ "$FTS_CHECK" = "ok" ] || { red "post-purge-fts-integrity (backup kept at $BAK)"; exit 1; }
  fi
else
  echo "[purge] not requested (default): no conversation row is deleted"
fi

# ---------------------------------------------------------------- apply: maintenance
{
  echo ".timeout 30000"
  echo "PRAGMA wal_checkpoint(TRUNCATE);"
  # Merge the FTS5 segment b-tree before VACUUM: 'optimize' folds every segment
  # into one and drops tombstones, so the vacuumed file is the smallest index
  # that still answers every MATCH.  It never changes MATCH results.
  if [ "$FTS_OPT" -eq 1 ] && [ "$HAS_FTS" -gt 0 ]; then
    echo "INSERT INTO records_fts(records_fts) VALUES('optimize');"
  fi
  if [ "$AUTO_VACUUM" -ne 0 ]; then echo "PRAGMA incremental_vacuum;"; fi
  echo "VACUUM;"
  echo "PRAGMA wal_checkpoint(TRUNCATE);"
} > "$WORK/maint.sql"
MERGED=""
[ "$FTS_OPT" -eq 1 ] && [ "$HAS_FTS" -gt 0 ] && MERGED=" + fts_optimize"
echo "[compact] $([ "$AUTO_VACUUM" -ne 0 ] && echo 'wal_checkpoint + incremental_vacuum + VACUUM' || echo 'wal_checkpoint + VACUUM')$MERGED (no deletes)"
rc=0
sqlite3 "$DB_ABS" < "$WORK/maint.sql" > "$WORK/maint.out" 2> "$WORK/maint.err" || rc=$?
if [ "$rc" -ne 0 ]; then
  red "maintenance-failed:rc=$rc:$(tail -2 "$WORK/maint.err" | tr '\n' ' ') backup=$BAK"
  exit 1
fi

# ---------------------------------------------------------------- apply: final checks
AFTER_SIZE=$(stat -c %s "$DB_ABS")
AFTER_RECORDS=$(q "SELECT COUNT(*) FROM records;")
AFTER_INTEG=$(q "PRAGMA integrity_check;" | head -1)
AFTER_QUICK=$(q "PRAGMA quick_check;" | head -1)
snapshot "$DB_ABS" > "$WORK/counts_post.txt"

EXPECTED_AFTER=$(( PRE_RECORDS - PURGED_RECORDS - ARCHIVED_RECORDS ))
FAIL=""
[ "$AFTER_INTEG" = "ok" ] || FAIL="$FAIL integrity($AFTER_INTEG)"
[ "$AFTER_QUICK" = "ok" ] || FAIL="$FAIL quick_check($AFTER_QUICK)"
[ "$AFTER_RECORDS" = "$EXPECTED_AFTER" ] || FAIL="$FAIL records($AFTER_RECORDS!=$EXPECTED_AFTER)"
if [ "$HAS_QUAR" -gt 0 ]; then
  AFTER_QUAR=$(q "SELECT COUNT(*) FROM quarantine_records;")
  EXPECTED_QUAR=$(( PRE_QUAR - ARCHIVED_QUAR ))
  [ "$AFTER_QUAR" = "$EXPECTED_QUAR" ] || FAIL="$FAIL quarantine($AFTER_QUAR!=$EXPECTED_QUAR)"
fi

# After an archive prune the old MATCH term may have been archived with its
# row, so pick a term that still exists and check the index answers it.
if [ "$ARCHIVE_PRUNED" -eq 1 ]; then
  FTS_TERM=$(q "SELECT text FROM records WHERE rowid=(SELECT MIN(rowid) FROM records);" 2>/dev/null |
    tr -cs 'A-Za-z0-9_' '\n' | awk 'length($0)>=4 && length($0)<=24' | head -1 || true)
  PRE_FTS="NODATA:rows-archived"
fi
FTS_AFTER="NODATA:no-term"
if [ "$HAS_FTS" -gt 0 ] && [ -n "${FTS_TERM:-}" ]; then
  FTS_AFTER=$(fts_count "$DB_ABS" "$FTS_TERM")
  if [ "$FTS_AFTER" = "NODATA" ] || [ "$FTS_AFTER" -lt 1 ]; then FAIL="$FAIL fts_match($FTS_TERM=$FTS_AFTER)"; fi
  # With no purge the MATCH hit count must be exactly unchanged: optimize and
  # VACUUM may move index bytes but never change which rows match.
  if [ "$PURGE" -eq 0 ] && [ "$ARCHIVE_PRUNED" -eq 0 ] && [ "$FTS_AFTER" != "NODATA" ] && [ "$PRE_FTS" != "NODATA" ] &&
     [ "$FTS_AFTER" != "$PRE_FTS" ]; then
    FAIL="$FAIL fts_match_changed($PRE_FTS->$FTS_AFTER)"
  fi
  FTS_CHECK=$(sqlite3 "$DB_ABS" "INSERT INTO records_fts(records_fts) VALUES('integrity-check');" 2>&1 && echo ok || echo fail)
  [ "$FTS_CHECK" = "ok" ] || FAIL="$FAIL fts_integrity($FTS_CHECK)"
fi

# every table except the ones the explicit purge/archive touched must be unchanged
if [ "$PURGE" -eq 1 ] || [ "$ARCHIVE_PRUNED" -eq 1 ]; then
  : # rows may only differ in tables listed in the purge plan or the archive
  {
    [ -s "$PURGE_LINES" ] && awk -F'|' '{print $1}' "$PURGE_LINES"
    [ "$ARCHIVE_PRUNED" -eq 1 ] && printf 'records\nquarantine_records\n'
  } | sort -u > "$WORK/purged_tables.txt"
  while IFS='|' read -r t n; do
    grep -qx "$t" "$WORK/purged_tables.txt" && continue
    grep -qx "$t|$n" "$WORK/counts_post.txt" || FAIL="$FAIL table_count($t)"
  done < "$WORK/counts_pre.txt"
else
  cmp -s "$WORK/counts_pre.txt" "$WORK/counts_post.txt" || FAIL="$FAIL table_counts_changed"
fi

BAR_STATE="NOT-MET"
[ "$AFTER_SIZE" -le "$BAR_BYTES" ] && BAR_STATE="MET"
echo "[result] size $SIZE -> $AFTER_SIZE ($(human "$AFTER_SIZE")) records $PRE_RECORDS -> $AFTER_RECORDS (purged=$PURGED_RECORDS archived=$ARCHIVED_RECORDS) quarantine_archived=$ARCHIVED_QUAR integrity=$AFTER_INTEG quick=$AFTER_QUICK fts_match=$FTS_AFTER"
echo "[bar] bar=$BAR_BYTES state=$BAR_STATE (${BAR_MIB}MiB target)"

# ---------------------------------------------------------------- apply: receipt
RECEIPT="${RECEIPT:-$BACKUP_DIR/pm_compact_receipt_${UTC}.json}"
REMOVED_JSON=""
if [ -s "$PURGE_LINES" ]; then
  while IFS='|' read -r rt rr rn rb; do
    [ -n "$rt" ] || continue
    REMOVED_JSON="${REMOVED_JSON}${REMOVED_JSON:+,}{\"table\":$(json_str "$rt"),\"reason\":$(json_str "$rr"),\"rows\":${rn:-0},\"bytes\":$(json_str "${rb:-0}")}"
  done < "$PURGE_LINES"
fi
REMOVED_JSON="[$REMOVED_JSON]"
RESULT="PASS"; [ -n "$FAIL" ] && RESULT="FAIL"
FTS_OPT_JSON=false; [ "$FTS_OPT" -eq 1 ] && [ "$HAS_FTS" -gt 0 ] && FTS_OPT_JSON=true
IVAC_JSON=false; [ "$AUTO_VACUUM" -ne 0 ] && IVAC_JSON=true
mkdir -p "$(dirname "$RECEIPT")"
{
  printf '{\n'
  printf '  "script": "compact_project_memory",\n'
  printf '  "db": %s,\n' "$(json_str "$DB_ABS")"
  printf '  "mode": "apply",\n'
  printf '  "purge_requested": %s,\n' "$([ "$PURGE" -eq 1 ] && echo true || echo false)"
  printf '  "bytes_before": %s,\n' "$SIZE"
  printf '  "bytes_after": %s,\n' "$AFTER_SIZE"
  printf '  "bytes_reclaimed": %s,\n' "$(( SIZE - AFTER_SIZE ))"
  printf '  "records_before": %s,\n' "$PRE_RECORDS"
  printf '  "records_after": %s,\n' "$AFTER_RECORDS"
  printf '  "records_removed": %s,\n' "$PURGED_RECORDS"
  printf '  "archive": {"mode": %s, "file": %s, "manifest": %s, "records_archived": %s, "quarantine_archived": %s, "pruned": %s},\n' \
    "$(json_str "$ARCHIVE_MODE")" "$(json_str "${ARCH_FILE_FINAL:-}")" "$(json_str "${MANIFEST_FINAL:-}")" \
    "$ARCHIVED_RECORDS" "$ARCHIVED_QUAR" "$([ "$ARCHIVE_PRUNED" -eq 1 ] && echo true || echo false)"
  printf '  "removed": %s,\n' "$REMOVED_JSON"
  printf '  "maintenance": {"wal_checkpoint": "truncate", "fts_optimize": %s, "incremental_vacuum": %s, "vacuum": true},\n' "$FTS_OPT_JSON" "$IVAC_JSON"
  printf '  "fts": {"present": %s, "term": %s, "matches_before": %s, "matches_after": %s, "integrity": %s},\n' \
    "$([ "$HAS_FTS" -gt 0 ] && echo true || echo false)" "$(json_str "${FTS_TERM:-}")" \
    "$(json_str "${PRE_FTS:-NODATA}")" "$(json_str "$FTS_AFTER")" "$(json_str "${FTS_CHECK:-NODATA}")"
  printf '  "integrity": {"before": %s, "after": %s, "quick_after": %s},\n' \
    "$(json_str "$PRE_INTEG")" "$(json_str "$AFTER_INTEG")" "$(json_str "$AFTER_QUICK")"
  printf '  "bar": {"bytes": %s, "state": %s},\n' "$BAR_BYTES" "$(json_str "$BAR_STATE")"
  printf '  "result": %s\n' "$(json_str "$RESULT")"
  printf '}\n'
} > "$RECEIPT"
echo "[receipt] $RECEIPT"

if [ -n "$FAIL" ]; then
  red "compaction-invariant-violated:$FAIL (backup kept at $BAK)"
  exit 1
fi
echo "PASS:project-memory-compaction mode=$MODE purge=$PURGE size_before=$SIZE size_after=$AFTER_SIZE records=$AFTER_RECORDS purged=$PURGED_RECORDS archived=$ARCHIVED_RECORDS bar=$BAR_STATE archive=${ARCH_FILE_FINAL:-none} backup=$BAK"
