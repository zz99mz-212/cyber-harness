#!/usr/bin/env bash
# compact_memory_db.sh - retention compaction for project_memory.db with proofs.
#
# Applies the operator's retention policy to the `records` table (and optionally
# archives cold rows to a local, verifiable archive before deleting them),
# rebuilds the FTS index and VACUUMs the database.  Every destructive step is
# preceded by a verified online backup and followed by invariant checks.
#
# Usage:
#   scripts/verify/compact_memory_db.sh [options] [DB_PATH] [RETAIN_DAYS]
# Defaults: .cyber/project_memory.db, 90 days.
#
# Options:
#   --db PATH             database (same as positional DB_PATH)
#   --retain-days N       retention window in days (same as positional RETAIN_DAYS)
#   --backup-dir DIR      where the verified backup is written (default: $CYBER_MEM_BACKUP_DIR or /tmp/opencode)
#   --archive-dir DIR     archive cold rows here before deleting them (default off).
#                         DIR is one archive run directory; it is created if absent,
#                         or verified and reused when it already holds a manifest.tsv.
#   --archive-chunk-rows N  rows per archive chunk file (default 25000)
#   --archive-only        build/verify the archive but do not delete or VACUUM
#   --delete-batch-rows N  rows per DELETE statement inside the one transaction (default 5000)
#   --dry-run             read-only: print the plan, write nothing, no backup
#   --apply               perform the compaction (default)
#   --mem-cap-mib N       cap SQLite address space with ulimit -v (0 = off, default 0)
#   --min-free-gib N      refuse to run unless N GiB stay free on disk (default 20)
#   --bar-mib N           size target to report against (default 512)
#   --require-bar         exit non-zero when the size target is not met
#   --protect-kinds LIST  record kinds that are never deleted (default pin,axiom,refuted-baseline)
#   --mutable-tables LIST tables the retention policy may shrink (default records)
#   --no-exclusive        do not take an exclusive lock during maintenance
#   -h, --help
#
# Safety contract (all checked before anything is deleted):
#   1. Pre-flight integrity_check + quick_check must be ok.
#   2. A full online backup is written first; its integrity_check, quick_check,
#      record count and every preserved table's row count must match the source,
#      or the script aborts without touching the DB.
#   3. Pinned / axiom / refuted-baseline records are never deleted or archived
#      even when they are older than the window (kind list plus metadata markers,
#      see PIN_SQL).  The same protection applies to quarantine_records.
#   4. With --archive-dir every row is copied to a chunk file in the archive,
#      read back, and compared row-by-row by a sha3-256 content hash over every
#      column.  Only rows whose (sha256, content hash) is proven present in a
#      chunk whose file sha256 matches the manifest are deleted, in one
#      BEGIN IMMEDIATE ... COMMIT transaction.
#   5. After DELETE + VACUUM + FTS rebuild: integrity_check, quick_check and the
#      FTS integrity-check must pass; every table outside --mutable-tables must
#      have an identical row count; the FTS docsize must equal the record count;
#      the rowid->sha256 map of surviving records must be unchanged (the FTS
#      external content depends on it); and for every archived table
#      live_rows + archived_rows == original_rows.
#   6. A 20-row content sample and 3 FTS MATCH queries are replayed against the
#      backup and must match exactly (queries restricted to surviving rowids).
#   7. --dry-run writes nothing.  A failure keeps the verified backup in place.
#      A kill -9 during the run leaves either the original DB (the delete
#      transaction rolls back) or the fully committed post-delete DB, never a
#      half-deleted one; the verified backup predates both.
#
# Exit codes: 0 pass, 1 invariant violated, 2 usage/NODATA, 3 backup unverified,
#             4 memory cap hit, 5 archive verification failed.
set -euo pipefail

DB=""
DAYS=""
BACKUP_DIR="${CYBER_MEM_BACKUP_DIR:-/tmp/opencode}"
ARCHIVE_DIR=""
ARCHIVE_CHUNK_ROWS=25000
ARCHIVE_ONLY=0
DELETE_BATCH_ROWS=5000
DRY_RUN=0
MEM_CAP_MIB=0
MIN_FREE_GIB=20
BAR_MIB=512
REQUIRE_BAR=0
PROTECT_KINDS="pin,axiom,refuted-baseline"
MUTABLE_TABLES="records"
EXCLUSIVE=1

usage() {
  awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
}

die() { echo "$*" >&2; exit 2; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --db)              [ "$#" -ge 2 ] || die "NODATA:missing-arg:--db"; DB="$2"; shift 2 ;;
    --db=*)            DB="${1#*=}"; shift ;;
    --retain-days)     [ "$#" -ge 2 ] || die "NODATA:missing-arg:--retain-days"; DAYS="$2"; shift 2 ;;
    --retain-days=*)   DAYS="${1#*=}"; shift ;;
    --backup-dir)      [ "$#" -ge 2 ] || die "NODATA:missing-arg:--backup-dir"; BACKUP_DIR="$2"; shift 2 ;;
    --backup-dir=*)    BACKUP_DIR="${1#*=}"; shift ;;
    --archive-dir)     [ "$#" -ge 2 ] || die "NODATA:missing-arg:--archive-dir"; ARCHIVE_DIR="$2"; shift 2 ;;
    --archive-dir=*)   ARCHIVE_DIR="${1#*=}"; shift ;;
    --archive-chunk-rows)   [ "$#" -ge 2 ] || die "NODATA:missing-arg:--archive-chunk-rows"; ARCHIVE_CHUNK_ROWS="$2"; shift 2 ;;
    --archive-chunk-rows=*) ARCHIVE_CHUNK_ROWS="${1#*=}"; shift ;;
    --archive-only)    ARCHIVE_ONLY=1; shift ;;
    --delete-batch-rows)    [ "$#" -ge 2 ] || die "NODATA:missing-arg:--delete-batch-rows"; DELETE_BATCH_ROWS="$2"; shift 2 ;;
    --delete-batch-rows=*)  DELETE_BATCH_ROWS="${1#*=}"; shift ;;
    --dry-run)         DRY_RUN=1; shift ;;
    --apply)           DRY_RUN=0; shift ;;
    --mem-cap-mib)     [ "$#" -ge 2 ] || die "NODATA:missing-arg:--mem-cap-mib"; MEM_CAP_MIB="$2"; shift 2 ;;
    --mem-cap-mib=*)   MEM_CAP_MIB="${1#*=}"; shift ;;
    --min-free-gib)    [ "$#" -ge 2 ] || die "NODATA:missing-arg:--min-free-gib"; MIN_FREE_GIB="$2"; shift 2 ;;
    --min-free-gib=*)  MIN_FREE_GIB="${1#*=}"; shift ;;
    --bar-mib)         [ "$#" -ge 2 ] || die "NODATA:missing-arg:--bar-mib"; BAR_MIB="$2"; shift 2 ;;
    --bar-mib=*)       BAR_MIB="${1#*=}"; shift ;;
    --require-bar)     REQUIRE_BAR=1; shift ;;
    --protect-kinds)   [ "$#" -ge 2 ] || die "NODATA:missing-arg:--protect-kinds"; PROTECT_KINDS="$2"; shift 2 ;;
    --protect-kinds=*) PROTECT_KINDS="${1#*=}"; shift ;;
    --mutable-tables)  [ "$#" -ge 2 ] || die "NODATA:missing-arg:--mutable-tables"; MUTABLE_TABLES="$2"; shift 2 ;;
    --mutable-tables=*) MUTABLE_TABLES="${1#*=}"; shift ;;
    --no-exclusive)    EXCLUSIVE=0; shift ;;
    -h|--help)         usage; exit 0 ;;
    --)                shift; break ;;
    -*)                die "NODATA:unknown-option:$1 (see --help)" ;;
    *)                 if [ -z "$DB" ]; then DB="$1"; elif [ -z "$DAYS" ]; then DAYS="$1"; else die "NODATA:too-many-positional-args:$1"; fi; shift ;;
  esac
done
while [ "$#" -gt 0 ]; do
  if [ -z "$DB" ]; then DB="$1"; elif [ -z "$DAYS" ]; then DAYS="$1"; else die "NODATA:too-many-positional-args:$1"; fi
  shift
done

DB="${DB:-.cyber/project_memory.db}"
DAYS="${DAYS:-90}"
ARCHIVE_ON=0
[ -n "$ARCHIVE_DIR" ] && ARCHIVE_ON=1
case "$DAYS" in ''|*[!0-9]*) die "NODATA:bad-retain-days:$DAYS";; esac
case "$MEM_CAP_MIB$MIN_FREE_GIB$BAR_MIB$ARCHIVE_CHUNK_ROWS$DELETE_BATCH_ROWS" in *[!0-9]*) die "NODATA:non-numeric-option";; esac
[ "$ARCHIVE_CHUNK_ROWS" -gt 0 ] || die "NODATA:bad-archive-chunk-rows"
[ "$DELETE_BATCH_ROWS" -gt 0 ] || die "NODATA:bad-delete-batch-rows"

[ -f "$DB" ] || die "NODATA:db-missing:$DB"
DB_DIR=$(cd "$(dirname "$DB")" && pwd)
DB_ABS="$DB_DIR/$(basename "$DB")"
SIZE=$(stat -c %s "$DB_ABS")
mkdir -p "$BACKUP_DIR"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/compact_memory_db.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------- sqlite helpers
run_sqlite() { # run sqlite3, optionally under a hard address-space cap
  if [ "$MEM_CAP_MIB" -gt 0 ]; then
    ( ulimit -v $((MEM_CAP_MIB * 1024)); exec sqlite3 "$@" )
  else
    sqlite3 "$@"
  fi
}
ro_uri() { printf 'file:%s?mode=ro' "$1"; }
q() { run_sqlite "$(ro_uri "$DB_ABS")" "$1"; }
qro() { run_sqlite "$(ro_uri "$1")" "$2"; }

mem_cap_hit() { # rc, stderr-file -> true when the cap (not disk/lock) caused it
  [ "$MEM_CAP_MIB" -gt 0 ] || return 1
  grep -qiE 'out of memory|cannot allocate|memory allocation|unable to allocate' "$2"
}

# ---------------------------------------------------------------- preflight
free_bytes() { df -B1 --output=avail "$1" | tail -1 | tr -d ' '; }
need_db=$(( SIZE * 2 + 268435456 ))
need_bak=$(( SIZE + 67108864 ))
min_free=$(( MIN_FREE_GIB * 1073741824 ))
free_db=$(free_bytes "$DB_DIR")
free_bak=$(free_bytes "$BACKUP_DIR")
if [ "$free_db" -lt $(( need_db + min_free )) ]; then
  die "NODATA:disk-space:db-dir free=$free_db need=$(( need_db + min_free )) (2x db + ${MIN_FREE_GIB}GiB reserve)"
fi
if [ "$free_bak" -lt $(( need_bak + min_free )) ]; then
  die "NODATA:disk-space:backup-dir free=$free_bak need=$(( need_bak + min_free ))"
fi
if [ "$ARCHIVE_ON" -eq 1 ]; then
  ad="$ARCHIVE_DIR"
  while [ ! -d "$ad" ]; do ad=$(dirname "$ad"); done
  free_arc=$(free_bytes "$ad")
  if [ "$free_arc" -lt "$min_free" ]; then
    die "NODATA:disk-space:archive-dir free=$free_arc need=$min_free (${MIN_FREE_GIB}GiB reserve)"
  fi
fi

TABLES=$(q "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;")
echo "$TABLES" | grep -qx records || die "NODATA:records-table-missing:$DB_ABS"
HAS_FTS=$(q "SELECT COUNT(*) FROM sqlite_master WHERE name='records_fts';")
HAS_QUARANTINE=$(q "SELECT COUNT(*) FROM sqlite_master WHERE name='quarantine_records';")
COLS=$(q "PRAGMA table_info(records);" | awk -F'|' '{print $2}')

TS_COL=""
for c in ts_ms created_at_ms time_created timestamp_ms ts created_at; do
  if echo "$COLS" | grep -qx "$c"; then TS_COL="$c"; break; fi
done
[ -n "$TS_COL" ] || die "NODATA:no-timestamp-column-found (records columns: $(echo "$COLS" | tr '\n' ' '))"

# Pin protection: kinds plus best-effort metadata markers.  The kind list is
# authoritative; the markers cover records tagged durable in metadata_json.
pin_sql_for() { # newline-separated column list -> SQL boolean
  local cols="$1" sql="0" kinds="" k m
  if [ -n "$PROTECT_KINDS" ] && echo "$cols" | grep -qx kind; then
    IFS=',' read -ra _ka <<< "$PROTECT_KINDS"
    for k in "${_ka[@]}"; do
      [ -n "$k" ] || continue
      k=${k//\'/\'\'}
      kinds="${kinds:+$kinds,}'$k'"
    done
    [ -n "$kinds" ] && sql="(kind IN ($kinds))"
  fi
  if echo "$cols" | grep -qx metadata_json; then
    for m in '"pin":true' '"pinned":true' '"axiom":true' '"refuted_baseline":true' '"refuted-baseline":true'; do
      sql="$sql OR metadata_json LIKE '%$m%'"
    done
  fi
  printf '(%s)' "$sql"
}
PIN_SQL=$(pin_sql_for "$COLS")

QCOLS=""
Q_PIN_SQL="(0)"
Q_TOTAL=0
Q_PROTECTED=0
Q_ARCH=0
if [ "$HAS_QUARANTINE" -gt 0 ]; then
  QCOLS=$(q "PRAGMA table_info(quarantine_records);" | awk -F'|' '{print $2}')
  Q_PIN_SQL=$(pin_sql_for "$QCOLS")
  Q_TOTAL=$(q "SELECT COUNT(*) FROM quarantine_records;")
  Q_PROTECTED=$(q "SELECT COUNT(*) FROM quarantine_records WHERE $Q_PIN_SQL;")
  Q_ARCH=$(( Q_TOTAL - Q_PROTECTED ))
fi

CUT=$(( $(date +%s%3N) - DAYS * 86400000 ))

# A reused archive defines its own retention cutoff: applying it must select
# exactly the rows that were archived, not a wall-clock-shifted superset.
if [ "$ARCHIVE_ON" -eq 1 ] && [ -f "$ARCHIVE_DIR/manifest.tsv" ]; then
  m_cut=$(awk -F'\t' '$1=="# cutoff_ms"{print $2}' "$ARCHIVE_DIR/manifest.tsv")
  if [ -n "$m_cut" ]; then
    CUT="$m_cut"
    echo "[archive] reuse cutoff_ms=$CUT from manifest (positional --retain-days is informational)"
  fi
fi

TOTAL=$(q "SELECT COUNT(*) FROM records;")
KEEP=$(q "SELECT COUNT(*) FROM records WHERE $TS_COL >= $CUT;")
PROTECTED=$(q "SELECT COUNT(*) FROM records WHERE $TS_COL < $CUT AND $PIN_SQL;")
DELETE=$(q "SELECT COUNT(*) FROM records WHERE $TS_COL < $CUT AND NOT $PIN_SQL;")
EXPECTED_KEEP=$(( TOTAL - DELETE ))

# Tables the policy is allowed to change.  quarantine_records is mutable only
# when it is being archived, and its reconciliation is asserted separately.
PRESERVED_MUTABLE="$MUTABLE_TABLES"
if [ "$ARCHIVE_ON" -eq 1 ] && [ "$HAS_QUARANTINE" -gt 0 ]; then
  PRESERVED_MUTABLE="$PRESERVED_MUTABLE quarantine_records"
fi

list_preserved() { # $1 db target -> tables the policy must not touch
  run_sqlite "$1" "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;" |
  while IFS= read -r t; do
    case " $PRESERVED_MUTABLE " in *" $t "*) continue;; esac
    case "$t" in records_fts|records_fts_*) continue;; esac
    printf '%s\n' "$t"
  done
}
counts_snapshot() { # $1 db target -> table|rows for preserved tables
  local t
  list_preserved "$1" | while IFS= read -r t; do
    printf '%s|%s\n' "$t" "$(run_sqlite "$1" "SELECT COUNT(*) FROM \"$t\";")"
  done
}

echo "[preflight] db=$DB_ABS size=$SIZE ts_column=$TS_COL retain_days=$DAYS cutoff_ms=$CUT"
echo "[preflight] disk db_dir_free=$free_db backup_dir_free=$free_bak reserve=${MIN_FREE_GIB}GiB archive=$([ "$ARCHIVE_ON" -eq 1 ] && echo "$ARCHIVE_DIR" || echo off)"
echo "[policy] total=$TOTAL keep_in_window=$KEEP protected_out_of_window=$PROTECTED delete=$DELETE expected_keep=$EXPECTED_KEEP pin_sql=$PIN_SQL"
if [ "$HAS_QUARANTINE" -gt 0 ]; then
  echo "[policy] quarantine total=$Q_TOTAL protected=$Q_PROTECTED archive=$Q_ARCH pin_sql=$Q_PIN_SQL"
fi

# ---------------------------------------------------------------- archive helpers
ARCH_TABLES="records"
[ "$HAS_QUARANTINE" -gt 0 ] && ARCH_TABLES="$ARCH_TABLES quarantine_records"
ARCH_REC=0
ARCH_Q=0
ARCHIVE_MANIFEST=""
ARCHIVE_REUSE=0
SRC_SHA=""

archive_where() { # table -> boolean selection (no outer parens added)
  case "$1" in
    records) printf '%s < %s AND NOT %s' "$TS_COL" "$CUT" "$PIN_SQL" ;;
    quarantine_records) printf 'NOT %s' "$Q_PIN_SQL" ;;
    *) printf '0' ;;
  esac
}
col_list() { # table -> "col1","col2",...
  q "PRAGMA table_info(\"$1\");" | awk -F'|' '{printf "%s\"%s\"", (NR>1?",":""), $2}'
}
canon_expr() { # table -> quote(col)||char(31)||...
  q "PRAGMA table_info(\"$1\");" | awk -F'|' '{printf "%squote(\"%s\")", (NR>1?"||char(31)||":""), $2}'
}
manifest_chunk_value() { # relpath field -> value from an existing manifest
  awk -F'\t' -v f="$1" -v k="$2" '
    $1=="chunk" {
      file=""; v="";
      for(i=3;i<=NF;i++){ split($i,a,"="); if(a[1]=="file") file=a[2]; if(a[1]==k) v=a[2] }
      if(file==f){ print v; exit }
    }' "$ARCHIVE_MANIFEST"
}

prepare_archive() {
  local t f rows last seq fsha expr wh
  ARCHIVE_MANIFEST="$ARCHIVE_DIR/manifest.tsv"
  : > "$WORK/chunks.tsv"
  : > "$WORK/chunks.list"

  if [ -f "$ARCHIVE_MANIFEST" ]; then
    # ------------------------------------------------------------ reuse mode
    ARCHIVE_REUSE=1
    [ -f "$ARCHIVE_DIR/MANIFEST.sha256" ] || { echo "RED:archive-manifest-digest-missing:$ARCHIVE_DIR" >&2; exit 5; }
    ( cd "$ARCHIVE_DIR" && sha256sum -c --quiet MANIFEST.sha256 ) || { echo "RED:archive-manifest-digest-mismatch" >&2; exit 5; }
    local m_src_sha
    m_src_sha=$(awk -F'\t' '$1=="# source_sha256"{print $2}' "$ARCHIVE_MANIFEST")
    [ -n "$m_src_sha" ] && [ "$m_src_sha" = "$SRC_SHA" ] || {
      echo "RED:archive-source-mismatch:manifest=$m_src_sha db=$SRC_SHA" >&2; exit 5; }
    awk -F'\t' '$1=="chunk"{print}' "$ARCHIVE_MANIFEST" > "$WORK/chunks.tsv"
    awk -F'\t' '$1=="chunk"{rel=""; for(i=2;i<=NF;i++) if($i ~ /^file=/){rel=substr($i,6)}; print $2"\t"rel}' "$ARCHIVE_MANIFEST" > "$WORK/chunks.list"
    ARCH_REC=$(awk -F'\t' '$1=="chunk" && $2=="records"{for(i=3;i<=NF;i++) if($i ~ /^rows=/){s+=substr($i,6)}} END{print s+0}' "$ARCHIVE_MANIFEST")
    ARCH_Q=$(awk -F'\t' '$1=="chunk" && $2=="quarantine_records"{for(i=3;i<=NF;i++) if($i ~ /^rows=/){s+=substr($i,6)}} END{print s+0}' "$ARCHIVE_MANIFEST")
    echo "[archive] reusing $ARCHIVE_MANIFEST (source sha matches, chunks re-verified below)"
  else
    # ------------------------------------------------------------ create mode
    mkdir -p "$ARCHIVE_DIR/chunks"
    seq=0
    for t in $ARCH_TABLES; do
      last=""
      while :; do
        f=$(printf '%s/chunks/chunk-%03d-%s.db' "$ARCHIVE_DIR" "$seq" "$t")
        local keycond=""
        [ -n "$last" ] && keycond="AND sha256 > '$last'"
        run_sqlite "$(ro_uri "$DB_ABS")" ".timeout 30000" "
ATTACH '$f' AS c;
CREATE TABLE c.\"$t\" AS SELECT $(col_list "$t") FROM main.\"$t\" WHERE ($(archive_where "$t")) $keycond ORDER BY sha256 LIMIT $ARCHIVE_CHUNK_ROWS;
CREATE TABLE c._chunk_meta(k TEXT PRIMARY KEY, v TEXT);
INSERT INTO c._chunk_meta VALUES('table','$t'),('source_sha256','$SRC_SHA');
INSERT INTO c._chunk_meta SELECT 'rows', COUNT(*) FROM c.\"$t\";
INSERT INTO c._chunk_meta SELECT 'first_sha', COALESCE(MIN(sha256),'') FROM c.\"$t\";
INSERT INTO c._chunk_meta SELECT 'last_sha', COALESCE(MAX(sha256),'') FROM c.\"$t\";"
        rows=$(run_sqlite "$f" "SELECT v FROM _chunk_meta WHERE k='rows';")
        if [ "$rows" -eq 0 ]; then rm -f "$f"; break; fi
        last=$(run_sqlite "$f" "SELECT v FROM _chunk_meta WHERE k='last_sha';")
        fsha=$(sha256sum "$f" | cut -d' ' -f1)
        printf 'chunk\t%s\trows=%s\tsha256=%s\tfile=%s\tfirst_sha=%s\tlast_sha=%s\n' \
          "$t" "$rows" "$fsha" "chunks/$(basename "$f")" \
          "$(run_sqlite "$f" "SELECT v FROM _chunk_meta WHERE k='first_sha';")" "$last" >> "$WORK/chunks.tsv"
        printf '%s\t%s\n' "$t" "chunks/$(basename "$f")" >> "$WORK/chunks.list"
        seq=$((seq+1))
        [ "$rows" -lt "$ARCHIVE_CHUNK_ROWS" ] && break
      done
    done
    ARCH_REC=$(awk -F'\t' '$1=="chunk" && $2=="records"{for(i=3;i<=NF;i++) if($i ~ /^rows=/){s+=substr($i,6)}} END{print s+0}' "$WORK/chunks.tsv")
    ARCH_Q=$(awk -F'\t' '$1=="chunk" && $2=="quarantine_records"{for(i=3;i<=NF;i++) if($i ~ /^rows=/){s+=substr($i,6)}} END{print s+0}' "$WORK/chunks.tsv")
  fi

  # ------------------------------------------------ verify every chunk (read-back + per-row hash)
  local n=0
  while IFS=$'\t' read -r t rel; do
    f="$ARCHIVE_DIR/$rel"
    [ -f "$f" ] || { echo "RED:archive-chunk-missing:$f" >&2; exit 5; }
    if [ "$ARCHIVE_REUSE" -eq 1 ]; then
      local exp_sha
      exp_sha=$(manifest_chunk_value "$rel" sha256)
      [ -n "$exp_sha" ] && [ "$(sha256sum "$f" | cut -d' ' -f1)" = "$exp_sha" ] || {
        echo "RED:archive-chunk-sha-mismatch:$f (cut-wire: refusing to delete)" >&2; exit 5; }
    fi
    local ic; ic=$(run_sqlite "$f" "PRAGMA integrity_check;" | head -1)
    [ "$ic" = ok ] || { echo "RED:archive-chunk-integrity:$f:$ic" >&2; exit 5; }
    local first last
    first=$(run_sqlite "$f" "SELECT v FROM _chunk_meta WHERE k='first_sha';")
    last=$(run_sqlite "$f" "SELECT v FROM _chunk_meta WHERE k='last_sha';")
    expr=$(canon_expr "$t")
    wh=$(archive_where "$t")
    run_sqlite "$(ro_uri "$DB_ABS")" "SELECT sha256, hex(sha3($expr)) FROM \"$t\" WHERE ($wh) AND sha256 >= '$first' AND sha256 <= '$last' ORDER BY sha256;" > "$WORK/src.hash"
    run_sqlite "$f" "SELECT sha256, hex(sha3($expr)) FROM \"$t\" ORDER BY sha256;" > "$WORK/arc.hash"
    if ! cmp -s "$WORK/src.hash" "$WORK/arc.hash"; then
      echo "RED:archive-row-hash-mismatch:$f (read-back differs from source; refusing to delete)" >&2
      exit 5
    fi
    n=$(( n + 1 ))
  done < "$WORK/chunks.list"
  echo "[archive] verified chunks=$n records_archived=$ARCH_REC quarantine_archived=$ARCH_Q (per-row sha3 content hash, read-back)"

  if [ "$ARCHIVE_REUSE" -eq 0 ]; then
    # ---------------------------------------------------------- manifest
    {
      echo "# cyber-memory-archive v1"
      printf '# source_db\t%s\n' "$DB_ABS"
      printf '# source_sha256\t%s\n' "$SRC_SHA"
      printf '# created_at\t%s\n' "$(date -Is)"
      printf '# cutoff_ms\t%s\n' "$CUT"
      printf '# retain_days\t%s\n' "$DAYS"
      printf '# chunk_rows\t%s\n' "$ARCHIVE_CHUNK_ROWS"
      for t in $ARCH_TABLES; do
        printf '# columns\t%s\t%s\n' "$t" "$(q "PRAGMA table_info(\"$t\");" | awk -F'|' '{printf "%s%s", (NR>1?",":""), $2}')"
      done
      for t in $ARCH_TABLES; do
        local orig arch cnt
        case "$t" in
          records) orig=$TOTAL; arch=$ARCH_REC ;;
          quarantine_records) orig=$Q_TOTAL; arch=$ARCH_Q ;;
          *) orig=0; arch=0 ;;
        esac
        cnt=$(awk -F'\t' -v t="$t" '$1=="chunk" && $2==t' "$WORK/chunks.tsv" | wc -l)
        printf '# table\t%s\toriginal=%s\tarchived=%s\tlive_after=%s\tchunks=%s\n' "$t" "$orig" "$arch" "$(( orig - arch ))" "$cnt"
      done
      cat "$WORK/chunks.tsv"
    } > "$ARCHIVE_MANIFEST"
    ( cd "$ARCHIVE_DIR" && sha256sum manifest.tsv > MANIFEST.sha256 )
    cat > "$ARCHIVE_DIR/RESTORE.sh" <<'EOS'
#!/usr/bin/env bash
# Restore every archived row into TARGET_DB (which must already have the schema).
# This is a LOCAL restore: the archive never left the host and keeps the
# quarantine classification of every row.
set -euo pipefail
target=${1:?usage: RESTORE.sh TARGET_DB}
dir=$(cd "$(dirname "$0")" && pwd)
grep -E '^chunk' "$dir/manifest.tsv" | while IFS=$'\t' read -r _ tbl _ _ file _ _; do
  f="$dir/${file#file=}"
  sqlite3 "$target" "ATTACH '$f' AS a; INSERT INTO \"$tbl\" SELECT * FROM a.\"$tbl\"; DETACH a;"
done
EOS
    chmod +x "$ARCHIVE_DIR/RESTORE.sh"
    cat > "$ARCHIVE_DIR/README.txt" <<EOS
cyber memory archive (local, operator-only)
===========================================
source db      : $DB_ABS
source sha256  : $SRC_SHA
created        : $(date -Is)
retain days    : $DAYS
chunk rows     : $ARCHIVE_CHUNK_ROWS

This archive holds cold rows removed from the live project memory database.
It stays on this host inside the operator's own disk space.  Nothing is
exported, packed for training or shared; quarantined rows keep their
quarantine classification and rights default-deny still applies.

Verify : cd $ARCHIVE_DIR && sha256sum -c MANIFEST.sha256
         (chunk file sha256 and per-row content hashes are in manifest.tsv)
Restore: $ARCHIVE_DIR/RESTORE.sh TARGET_DB
EOS
    echo "[archive] manifest=$ARCHIVE_MANIFEST sha256=$(cut -d' ' -f1 "$ARCHIVE_DIR/MANIFEST.sha256") size=$(du -sb "$ARCHIVE_DIR" | cut -f1)"
  fi

  # reconcile against the live source before any delete
  [ "$(( ARCH_REC ))" -le "$TOTAL" ] || { echo "RED:archive-record-count-exceeds-source" >&2; exit 5; }
  [ "$(( ARCH_Q ))" -le "$Q_TOTAL" ] || { echo "RED:archive-quarantine-count-exceeds-source" >&2; exit 5; }
}

# ---------------------------------------------------------------- dry run
if [ "$DRY_RUN" -eq 1 ]; then
  QC=$(q "PRAGMA quick_check;" | head -1)
  echo "[dry-run] quick_check=$QC integrity=skipped(dry-run, use --apply for the full check)"
  echo "[dry-run] records=$TOTAL would_delete=$DELETE would_keep=$EXPECTED_KEEP protected=$PROTECTED"
  if [ "$ARCHIVE_ON" -eq 1 ]; then
    if [ -f "$ARCHIVE_DIR/manifest.tsv" ]; then
      echo "[dry-run] archive: would REUSE and re-verify $ARCHIVE_DIR/manifest.tsv then delete its rows"
    else
      echo "[dry-run] archive plan dir=$ARCHIVE_DIR chunk_rows=$ARCHIVE_CHUNK_ROWS"
      echo "[dry-run] archive records=$DELETE chunks~$(( (DELETE + ARCHIVE_CHUNK_ROWS - 1) / ARCHIVE_CHUNK_ROWS ))"
      if [ "$HAS_QUARANTINE" -gt 0 ]; then
        echo "[dry-run] archive quarantine_records=$Q_ARCH chunks~$(( (Q_ARCH + ARCHIVE_CHUNK_ROWS - 1) / ARCHIVE_CHUNK_ROWS )) (protected=$Q_PROTECTED kept live)"
      fi
    fi
    echo "[dry-run] NODATA:post-size-requires-vacuum (projected size is only measured after a real VACUUM)"
  fi
  echo "[dry-run] preserved tables (row counts must not change):"
  counts_snapshot "$(ro_uri "$DB_ABS")" | sed 's/^/[dry-run]   /'
  echo "[dry-run] current_size=$SIZE bar=$(( BAR_MIB * 1048576 )) NODATA:post-size-requires-vacuum"
  echo "[dry-run] no backup written, no SQL executed against the database (read-only)"
  exit 0
fi

# ---------------------------------------------------------------- pre integrity
if [ "$ARCHIVE_ONLY" -eq 0 ]; then
  echo "[check] pre-flight integrity_check + quick_check"
  PRE_INTEG=$(q "PRAGMA integrity_check;" | head -1)
  PRE_QUICK=$(q "PRAGMA quick_check;" | head -1)
  if [ "$PRE_INTEG" != "ok" ] || [ "$PRE_QUICK" != "ok" ]; then
    die "NODATA:pre-integrity:integrity=$PRE_INTEG quick=$PRE_QUICK"
  fi
  echo "[check] pre-flight ok"
fi

# ---------------------------------------------------------------- backup
BACKUP=""
if [ "$ARCHIVE_ONLY" -eq 0 ]; then
  BACKUP="$BACKUP_DIR/$(basename "$DB_ABS").backup.$(date +%Y%m%d_%H%M%S).db"
  echo "[backup] $DB_ABS -> $BACKUP"
  rc=0
  run_sqlite "$DB_ABS" ".timeout 10000" ".backup '$BACKUP'" 2>"$WORK/backup.err" || rc=$?
  if [ "$rc" -ne 0 ]; then
    if mem_cap_hit "$rc" "$WORK/backup.err"; then
      echo "NODATA:memory-cap-hit (backup, cap=${MEM_CAP_MIB}MiB) - rerun with --mem-cap-mib 0" >&2
      exit 4
    fi
    die "NODATA:backup-failed:$(tail -1 "$WORK/backup.err")"
  fi
  BAK_INTEG=$(run_sqlite "$BACKUP" "PRAGMA integrity_check;" | head -1)
  BAK_QUICK=$(run_sqlite "$BACKUP" "PRAGMA quick_check;" | head -1)
  BAK_ROWS=$(run_sqlite "$BACKUP" "SELECT COUNT(*) FROM records;")
  counts_snapshot "$BACKUP" > "$WORK/preserved_pre.txt"
  counts_snapshot "$(ro_uri "$DB_ABS")" > "$WORK/preserved_live.txt"
  if [ "$BAK_INTEG" != "ok" ] || [ "$BAK_QUICK" != "ok" ] || [ "$BAK_ROWS" != "$TOTAL" ]; then
    echo "RED:backup-unverified:integrity=$BAK_INTEG quick=$BAK_QUICK rows=$BAK_ROWS expected=$TOTAL" >&2
    exit 3
  fi
  if ! cmp -s "$WORK/preserved_pre.txt" "$WORK/preserved_live.txt"; then
    echo "RED:backup-unverified:preserved-table-counts-differ" >&2
    diff "$WORK/preserved_live.txt" "$WORK/preserved_pre.txt" >&2 || true
    exit 3
  fi
  echo "[backup] verified integrity=ok quick=ok rows=$BAK_ROWS size=$(stat -c %s "$BACKUP") preserved=$(paste -sd, "$WORK/preserved_pre.txt")"
fi

# ---------------------------------------------------------------- archive
if [ "$ARCHIVE_ON" -eq 1 ]; then
  SRC_SHA=$(sha256sum "$DB_ABS" | cut -d' ' -f1)
  echo "[archive] source_sha256=$SRC_SHA dir=$ARCHIVE_DIR"
  prepare_archive
  if [ "$ARCHIVE_ONLY" -eq 1 ]; then
    echo "PASS:archive-only records=$TOTAL archived_records=$ARCH_REC quarantine=$Q_TOTAL archived_quarantine=$ARCH_Q live_unchanged=1 manifest=$ARCHIVE_MANIFEST"
    exit 0
  fi
fi

# ---------------------------------------------------------------- pre-state witnesses
sample_table() { # db table limit where_sql
  local db="$1" t="$2" lim="$3" wh="${4:-}" cols expr="" c ty e
  cols=$(run_sqlite "$db" "PRAGMA table_info(\"$t\");" | awk -F'|' '{print $2"|"$3}')
  [ -n "$cols" ] || return 0
  while IFS='|' read -r c ty; do
    case "$ty" in
      *TEXT*|*BLOB*|*CHAR*|*CLOB*) e="hex(\"$c\")" ;;
      *) e="quote(\"$c\")" ;;
    esac
    expr="${expr:+$expr||'|'||}$e"
  done <<< "$cols"
  run_sqlite "$db" "SELECT '$t'||'|'||$expr FROM \"$t\" ${wh} ORDER BY rowid LIMIT $lim;"
}
SURV_WHERE="WHERE NOT ($TS_COL < $CUT AND NOT $PIN_SQL)"

: > "$WORK/sample_pre.txt"
sample_table "$BACKUP" records 12 "$SURV_WHERE" >> "$WORK/sample_pre.txt"
list_preserved "$BACKUP" > "$WORK/preserved_tables.txt"
while IFS= read -r t; do
  [ "$(wc -l < "$WORK/sample_pre.txt")" -ge 20 ] && break
  sample_table "$BACKUP" "$t" 2 >> "$WORK/sample_pre.txt"
done < "$WORK/preserved_tables.txt"
head -20 "$WORK/sample_pre.txt" > "$WORK/sample_pre20.txt"
SAMPLE_PRE_SHA=$(sha256sum "$WORK/sample_pre20.txt" | cut -d' ' -f1)
SAMPLE_N=$(wc -l < "$WORK/sample_pre20.txt")

map_sha() { run_sqlite "$1" "SELECT rowid, sha256 FROM records $SURV_WHERE ORDER BY rowid;" | sha256sum | cut -d' ' -f1; }
ROWID_MAP_PRE=$(map_sha "$BACKUP")
run_sqlite "$BACKUP" "SELECT rowid FROM records $SURV_WHERE ORDER BY rowid;" > "$WORK/survivor_rowids.txt"

TERMS=""
if [ "$HAS_FTS" -gt 0 ]; then
  i=0
  while [ "$i" -lt 3 ]; do
    w=$(run_sqlite "$BACKUP" "SELECT text FROM records $SURV_WHERE ORDER BY sha256 LIMIT 1 OFFSET $i;" 2>/dev/null |
        tr -cs 'A-Za-z0-9_' '\n' | awk 'length($0)>=4 && length($0)<=24' | head -1 || true)
    [ -n "$w" ] && TERMS="$TERMS $w"
    i=$(( i + 1 ))
  done
  TERMS=$(printf '%s\n' $TERMS | sort -u | tr '\n' ' ')
  for term in $TERMS; do
    run_sqlite "$BACKUP" "SELECT rowid FROM records_fts WHERE records_fts MATCH '$term' ORDER BY rowid;" > "$WORK/fts_pre_$term.txt"
  done
fi

# ---------------------------------------------------------------- maintenance
build_maintenance_sql() {
  local SQL="PRAGMA cache_size=-32768;
PRAGMA temp_store=FILE;
PRAGMA mmap_size=0;
PRAGMA soft_heap_limit=268435456;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;"
  if [ "$EXCLUSIVE" -eq 1 ]; then SQL="$SQL
PRAGMA locking_mode=EXCLUSIVE;"; fi
  if [ "$ARCHIVE_ON" -eq 1 ]; then
    SQL="$SQL
CREATE TEMP TABLE arch_sha(tbl TEXT NOT NULL, sha TEXT NOT NULL);"
    local i=0 t rel
    while IFS=$'\t' read -r t rel; do
      SQL="$SQL
ATTACH '$ARCHIVE_DIR/$rel' AS a$i;
INSERT INTO temp.arch_sha SELECT '$t', sha256 FROM a$i.\"$t\";
DETACH a$i;"
      i=$(( i + 1 ))
    done < "$WORK/chunks.list"
    SQL="$SQL
BEGIN IMMEDIATE;"
    for t in $ARCH_TABLES; do
      local n b j
      case "$t" in
        records) n=$ARCH_REC ;;
        quarantine_records) n=$ARCH_Q ;;
        *) n=0 ;;
      esac
      b=$(( (n + DELETE_BATCH_ROWS - 1) / DELETE_BATCH_ROWS + 1 ))
      j=0
      while [ "$j" -lt "$b" ]; do
        SQL="$SQL
DELETE FROM \"$t\" WHERE rowid IN (SELECT rowid FROM \"$t\" WHERE sha256 IN (SELECT sha FROM temp.arch_sha WHERE tbl='$t') LIMIT $DELETE_BATCH_ROWS);"
        j=$(( j + 1 ))
      done
    done
    SQL="$SQL
COMMIT;"
  else
    SQL="$SQL
BEGIN IMMEDIATE;
DELETE FROM records WHERE $TS_COL < $CUT AND NOT $PIN_SQL;
COMMIT;"
  fi
  SQL="$SQL
PRAGMA wal_checkpoint(TRUNCATE);"
  if [ "$HAS_FTS" -gt 0 ]; then SQL="$SQL
INSERT INTO records_fts(records_fts) VALUES('rebuild');
PRAGMA wal_checkpoint(TRUNCATE);"; fi
  SQL="$SQL
VACUUM;
PRAGMA wal_checkpoint(TRUNCATE);"
  printf '%s\n' "$SQL"
}

build_maintenance_sql > "$WORK/maint.sql"
echo "[compact] bounded-memory DELETE + VACUUM + FTS rebuild (cap=${MEM_CAP_MIB}MiB exclusive=$EXCLUSIVE archive=$ARCHIVE_ON batches=$DELETE_BATCH_ROWS)"
rc=0
run_sqlite -cmd '.timeout 30000' "$DB_ABS" < "$WORK/maint.sql" >"$WORK/maint.out" 2>"$WORK/maint.err" || rc=$?
if [ "$rc" -ne 0 ]; then
  if mem_cap_hit "$rc" "$WORK/maint.err"; then
    echo "NODATA:memory-cap-hit (maintenance, cap=${MEM_CAP_MIB}MiB) - backup kept at $BACKUP; rerun with --mem-cap-mib 0" >&2
    exit 4
  fi
  echo "RED:maintenance-failed:rc=$rc:$(tail -2 "$WORK/maint.err") backup=$BACKUP" >&2
  exit 1
fi

# ---------------------------------------------------------------- post checks
AFTER_SIZE=$(stat -c %s "$DB_ABS")
AFTER_ROWS=$(run_sqlite "$DB_ABS" "SELECT COUNT(*) FROM records;")
INTEG=$(run_sqlite "$DB_ABS" "PRAGMA integrity_check;" | head -1)
QUICK=$(run_sqlite "$DB_ABS" "PRAGMA quick_check;" | head -1)
counts_snapshot "$DB_ABS" > "$WORK/preserved_post.txt"
FTS_OK="nodata:fts-absent"
FTS_DOCSIZE="nodata"
if [ "$HAS_FTS" -gt 0 ]; then
  FTS_OK=$(run_sqlite "$DB_ABS" "INSERT INTO records_fts(records_fts) VALUES('integrity-check');" 2>&1 && echo ok || echo fail)
  FTS_DOCSIZE=$(run_sqlite "$DB_ABS" "SELECT COUNT(*) FROM records_fts_docsize;")
fi
ROWID_MAP_POST=$(map_sha "$DB_ABS")

FAIL=""
[ "$AFTER_ROWS" = "$EXPECTED_KEEP" ] || FAIL="$FAIL rows($AFTER_ROWS!=$EXPECTED_KEEP)"
[ "$INTEG" = "ok" ] || FAIL="$FAIL integrity($INTEG)"
[ "$QUICK" = "ok" ] || FAIL="$FAIL quick_check($QUICK)"
if [ "$HAS_FTS" -gt 0 ]; then
  [ "$FTS_OK" = "ok" ] || FAIL="$FAIL fts($FTS_OK)"
  [ "$FTS_DOCSIZE" = "$AFTER_ROWS" ] || FAIL="$FAIL fts_docsize($FTS_DOCSIZE!=$AFTER_ROWS)"
fi
if ! cmp -s "$WORK/preserved_pre.txt" "$WORK/preserved_post.txt"; then
  FAIL="$FAIL preserved-tables-changed"
  diff "$WORK/preserved_pre.txt" "$WORK/preserved_post.txt" >&2 || true
fi

Q_AFTER=0
if [ "$ARCHIVE_ON" -eq 1 ]; then
  [ "$HAS_QUARANTINE" -gt 0 ] && Q_AFTER=$(run_sqlite "$DB_ABS" "SELECT COUNT(*) FROM quarantine_records;")
  [ "$(( AFTER_ROWS + ARCH_REC ))" = "$TOTAL" ] || FAIL="$FAIL reconcile-records($(( AFTER_ROWS + ARCH_REC ))!= $TOTAL)"
  [ "$(( Q_AFTER + ARCH_Q ))" = "$Q_TOTAL" ] || FAIL="$FAIL reconcile-quarantine($(( Q_AFTER + ARCH_Q ))!= $Q_TOTAL)"
  echo "[reconcile] records live=$AFTER_ROWS archived=$ARCH_REC original=$TOTAL | quarantine live=$Q_AFTER archived=$ARCH_Q original=$Q_TOTAL"
fi

# 20-row content sample
: > "$WORK/sample_post.txt"
sample_table "$DB_ABS" records 12 "$SURV_WHERE" >> "$WORK/sample_post.txt"
while IFS= read -r t; do
  [ "$(wc -l < "$WORK/sample_post.txt")" -ge 20 ] && break
  sample_table "$DB_ABS" "$t" 2 >> "$WORK/sample_post.txt"
done < "$WORK/preserved_tables.txt"
head -20 "$WORK/sample_post.txt" > "$WORK/sample_post20.txt"
SAMPLE_POST_SHA=$(sha256sum "$WORK/sample_post20.txt" | cut -d' ' -f1)
[ "$SAMPLE_PRE_SHA" = "$SAMPLE_POST_SHA" ] || FAIL="$FAIL sample20($SAMPLE_PRE_SHA!=$SAMPLE_POST_SHA)"

# FTS query replay: post results must equal pre results restricted to survivors.
if [ "$HAS_FTS" -gt 0 ] && [ -n "$TERMS" ]; then
  for term in $TERMS; do
    run_sqlite "$DB_ABS" "SELECT rowid FROM records_fts WHERE records_fts MATCH '$term' ORDER BY rowid;" > "$WORK/fts_post_$term.txt"
    awk 'NR==FNR{k[$1]=1;next} ($1 in k)' "$WORK/survivor_rowids.txt" "$WORK/fts_pre_$term.txt" > "$WORK/fts_expected_$term.txt"
    cmp -s "$WORK/fts_post_$term.txt" "$WORK/fts_expected_$term.txt" || FAIL="$FAIL fts_query($term)"
  done
elif [ "$HAS_FTS" -gt 0 ]; then
  echo "[proof] NODATA:no-fts-sample-terms (query replay skipped, integrity-check still required)" >&2
fi

ROWID_STATE="preserved"
[ "$ROWID_MAP_PRE" = "$ROWID_MAP_POST" ] || ROWID_STATE="REMAPPED(warn: FTS rebuilt after VACUUM)"

BAR_BYTES=$(( BAR_MIB * 1048576 ))
if [ "$AFTER_SIZE" -le "$BAR_BYTES" ]; then BAR_STATE="MET"; else BAR_STATE="NOT-MET"; fi
human() { numfmt --to=iec --suffix=B "$1" 2>/dev/null || echo "$1 bytes"; }

echo "[result] rows $TOTAL -> $AFTER_ROWS (expected $EXPECTED_KEEP, protected $PROTECTED kept), size $SIZE -> $AFTER_SIZE bytes $(human "$AFTER_SIZE"), integrity=$INTEG quick=$QUICK fts=$FTS_OK fts_docsize=$FTS_DOCSIZE"
echo "[proof] preserved=$(paste -sd, "$WORK/preserved_post.txt") sample20=$SAMPLE_N rows sha=$SAMPLE_POST_SHA rowid_map=$ROWID_STATE fts_terms='$TERMS'"
echo "[bar] size=$AFTER_SIZE bar=$BAR_BYTES state=$BAR_STATE (${BAR_MIB}MiB target)"

if [ -n "$FAIL" ]; then
  echo "RED:compaction-invariant-violated:$FAIL (backup preserved at $BACKUP)" >&2
  exit 1
fi
if [ "$BAR_STATE" != "MET" ] && [ "$REQUIRE_BAR" -eq 1 ]; then
  echo "RED:size-bar-not-met:size=$AFTER_SIZE bar=$BAR_BYTES (backup preserved at $BACKUP)" >&2
  exit 1
fi
echo "PASS:memory-compaction retain_days=$DAYS delete=$DELETE keep=$AFTER_ROWS size=$AFTER_SIZE bar=$BAR_STATE archive=$([ "$ARCHIVE_ON" -eq 1 ] && echo "$ARCHIVE_DIR" || echo off) backup=$BACKUP"
