#!/usr/bin/env bash
# clean_goals_db.sh - normalize .cyber/goals.v2.tsv and re-import it into .cyber/goals.db.
#
# WHY
#   A goal's compile_cmd/test_cmd/bench_cmd are executed as shell commands by the
#   production loop (cyberd -> CycleRequest -> autonomous_pipeline). A placeholder is
#   not a command:
#     * a compile_cmd with -fsyntax-only never produces {BIN};
#     * a test_cmd pointing at a raw tests/*.cpp exits 126 (not executable);
#     * the literal string "NODATA:..." is handed to /bin/sh (autonomous_pipeline
#       checks .empty() only), so typed absence becomes a shell error.
#   This script rewrites ONLY those three columns, in place:
#     compile_cmd  NODATA:... -> empty; -fsyntax-only (or no {BIN}) -> canonical
#                  {BIN}/{SRC} build template (an already-empty field stays empty so
#                  target_oracle derives one);
#     test_cmd     NODATA:... -> empty; a *.cpp token -> build/<stem> (compiled binary);
#     bench_cmd    NODATA:... -> empty (the oracle derives a bench, else bench-unavailable).
#   Goal ids, titles, targets, statements and every other column are preserved.
#
# IMPORT (goals.v2.tsv -> goals.db)
#   The TSV is the source of truth for a goal's identity, target, statement and tooling
#   commands; the DB also carries runtime state the TSV never mentions (state, receipts,
#   prerequisite edges, revisions, candidate caches). The cleaned TSV is imported into a
#   TEMP table `incoming` with sqlite3 `.import`, then UPSERTed into `goals`, preserving
#   those runtime columns - unlike GoalStore::save(), which DELETE+INSERTs. Rows whose
#   TSV-owned columns changed get candidate_symbols/candidate_nodata cleared so
#   GoalStore::populate_candidates() re-derives them. A cache with exactly 16 entries is
#   the known old truncation and is always cleared (--refresh-all-candidates clears all).
#
# SAFETY
#   * backs up BOTH ledgers before writing (SQLite online .backup for the DB, cp -p for
#     the TSV) and never deletes either;
#   * refuses structurally broken input (wrong field count, empty id/target/statement,
#     duplicate id) - placeholders are repaired, structure is never guessed;
#   * --prune drops DB goals absent from the TSV (mirrors GoalStore::save);
#   * idempotent: a second run over the same TSV and DB changes nothing and makes no
#     backup;
#   * --selftest proves non-vacuity: a seeded bad row must be detected and repaired.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

DB="$ROOT/.cyber/goals.db"
TSV="$ROOT/.cyber/goals.v2.tsv"
BACKUP_DIR=""
REFRESH_ALL=0
PRUNE=0
DRY_RUN=0
QUIET=0
REWRITE_TSV=1
SELFTEST=0

usage() {
    cat <<'EOF'
clean_goals_db.sh - normalize .cyber/goals.v2.tsv and re-import it into .cyber/goals.db

Usage:
  scripts/clean_goals_db.sh [options]

Options:
  --db PATH                  goals DB     (default: <repo>/.cyber/goals.db)
  --tsv PATH                 goals TSV    (default: <repo>/.cyber/goals.v2.tsv)
  --backup-dir DIR           backups      (default: <dir of --db>/backups)
  --refresh-all-candidates   clear every candidate_symbols cache, not just stale ones
  --prune                    delete DB goals absent from the TSV (mirrors GoalStore::save)
  --keep-tsv                 clean only the imported copy; never rewrite the TSV
  --dry-run                  report what would change, write nothing
  --selftest                 prove the sanitizer is non-vacuous on a seeded bad row
  --quiet                    only errors and the final summary line
  -h, --help                 this help

Invariants enforced on the TSV and the DB (all must be 0):
  syntax_only     compile_cmd contains -fsyntax-only
  raw_cpp_test    test_cmd references a *.cpp source instead of a binary
  literal_nodata  compile_cmd/test_cmd/bench_cmd is the literal string NODATA:...

Exit codes: 0 ok/up-to-date, 2 bad input (TSV/DB/args), 3 missing prerequisite,
            4 post-import invariant violated.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --db)            DB="${2:?--db needs a value}"; shift 2 ;;
        --tsv)           TSV="${2:?--tsv needs a value}"; shift 2 ;;
        --backup-dir)    BACKUP_DIR="${2:?--backup-dir needs a value}"; shift 2 ;;
        --refresh-all-candidates) REFRESH_ALL=1; shift ;;
        --prune)         PRUNE=1; shift ;;
        --keep-tsv)      REWRITE_TSV=0; shift ;;
        --dry-run)       DRY_RUN=1; shift ;;
        --selftest)      SELFTEST=1; shift ;;
        --quiet)         QUIET=1; shift ;;
        -h|--help)       usage; exit 0 ;;
        *) echo "clean_goals_db: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

say() { [[ "$QUIET" == 1 ]] || echo "clean_goals_db: $*"; }

# Canonical self-contained build template used when a row has no usable {BIN} command.
CANON_COMPILE='g++ -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -Iinclude -o {BIN} {SRC}'

# --- sanitizer: repair placeholder tooling, preserve every other column ---------
# stdin -> stdout. Blank lines and comments pass through untouched.
sanitize() {
    awk -F'\t' -v OFS='\t' -v canon="$CANON_COMPILE" '
        /^[[:space:]]*$/ { print; next }
        /^#/             { print; next }
        {
            compile = $7; test = $8; bench = $9

            if (compile ~ /^[[:space:]]*NODATA:/) {
                compile = ""
            } else if (compile ~ /-fsyntax-only/ ||
                       (compile != "" && compile !~ /\{BIN\}/)) {
                hdr = (compile ~ /-x[[:space:]]+c\+\+-header/) ? " -x c++-header" : ""
                compile = canon
                if (hdr != "") sub(/ \{SRC\}$/, hdr " {SRC}", compile)
            }

            if (test ~ /^[[:space:]]*NODATA:/) {
                test = ""
            } else if (test ~ /\.cpp([[:space:]]|$)/) {
                n = split(test, tok, /[[:space:]]+/); out = ""
                for (i = 1; i <= n; i++) {
                    if (tok[i] ~ /\.cpp$/) {
                        p = tok[i]; sub(/^.*\//, "", p); sub(/\.cpp$/, "", p)
                        tok[i] = "build/" p
                    }
                    if (tok[i] != "") out = (out == "" ? tok[i] : out " " tok[i])
                }
                test = out
            }

            if (bench ~ /^[[:space:]]*NODATA:/) bench = ""

            $7 = compile; $8 = test; $9 = bench
            print
        }'
}

# Invariant counts for a TSV-shaped file: "syntax_only=N raw_cpp_test=N literal_nodata=N".
counts() {
    awk -F'\t' '
        NF == 9 && $0 !~ /^#/ {
            if ($7 ~ /-fsyntax-only/)                              syn++
            if ($8 ~ /\.cpp([[:space:]]|$)/)                       cpp++
            if ($7 ~ /^[[:space:]]*NODATA:/ ||
                $8 ~ /^[[:space:]]*NODATA:/ ||
                $9 ~ /^[[:space:]]*NODATA:/)                        nod++
        }
        END { printf "syntax_only=%d raw_cpp_test=%d literal_nodata=%d", syn, cpp, nod }
    ' "$1"
}

is_clean() { [[ "$1" == "syntax_only=0 raw_cpp_test=0 literal_nodata=0" ]]; }

# --- non-vacuity selftest: a seeded bad row is detected AND repaired ------------
if [[ "$SELFTEST" == 1 ]]; then
    d="$(mktemp -d)"
    trap 'rm -rf -- "$d"' EXIT
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        'goal:selftest-good' 'L5' '24' 'src/core/core.cpp' 'sha256_hex' 'keep me' \
        'g++ -std=c++23 -O2 -Iinclude -o {BIN} {SRC}' 'build/test_core' '' > "$d/in.tsv"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        'goal:selftest-bad' 'L5' '24' 'src/core/core.cpp' 'sha256_hex' 'fix me' \
        'g++ -std=c++23 -fsyntax-only -Iinclude {SRC}' 'tests/test_core.cpp' \
        'NODATA:no-bench-harness' >> "$d/in.tsv"
    before="$(counts "$d/in.tsv")"
    sanitize < "$d/in.tsv" > "$d/out.tsv"
    after="$(counts "$d/out.tsv")"
    bad_compile="$(awk -F'\t' 'NR == 2 { print $7 }' "$d/out.tsv")"
    bad_test="$(awk -F'\t' 'NR == 2 { print $8 }' "$d/out.tsv")"
    bad_bench="$(awk -F'\t' 'NR == 2 { print $9 }' "$d/out.tsv")"
    echo "clean_goals_db: selftest before: $before"
    echo "clean_goals_db: selftest after:  $after"
    rc=0
    [[ "$before" == "syntax_only=1 raw_cpp_test=1 literal_nodata=1" ]] || {
        echo "clean_goals_db: selftest FAIL: seeded row was not detected" >&2; rc=4; }
    is_clean "$after" || {
        echo "clean_goals_db: selftest FAIL: seeded row was not repaired" >&2; rc=4; }
    [[ "$(cut -f1-6 "$d/in.tsv")" == "$(cut -f1-6 "$d/out.tsv")" ]] || {
        echo "clean_goals_db: selftest FAIL: id/target/statement columns changed" >&2; rc=4; }
    [[ "$(sed -n 1p "$d/in.tsv")" == "$(sed -n 1p "$d/out.tsv")" ]] || {
        echo "clean_goals_db: selftest FAIL: a clean row was rewritten" >&2; rc=4; }
    [[ "$bad_compile" == *'{BIN}'* && "$bad_compile" == *'{SRC}'* && "$bad_compile" != *-fsyntax-only* ]] || {
        echo "clean_goals_db: selftest FAIL: compile_cmd not repaired: $bad_compile" >&2; rc=4; }
    [[ "$bad_test" == 'build/test_core' ]] || {
        echo "clean_goals_db: selftest FAIL: test_cmd not repaired: $bad_test" >&2; rc=4; }
    [[ -z "$bad_bench" ]] || {
        echo "clean_goals_db: selftest FAIL: bench_cmd not cleared: $bad_bench" >&2; rc=4; }
    if [[ "$rc" == 0 ]]; then
        echo "clean_goals_db: selftest PASS (seeded 1/1/1 -> 0/0/0, ids preserved)"
    fi
    exit "$rc"
fi

command -v sqlite3 >/dev/null 2>&1 || {
    echo "clean_goals_db: NODATA:sqlite3-missing" >&2
    exit 3
}
[[ -f "$TSV" ]] || { echo "clean_goals_db: NODATA:tsv-missing:$TSV" >&2; exit 3; }
for p in "$DB" "$TSV" "$BACKUP_DIR"; do
    case "$p" in
        *"'"*) echo "clean_goals_db: unsupported single quote in path: $p" >&2; exit 2 ;;
    esac
done
[[ -n "$BACKUP_DIR" ]] || BACKUP_DIR="$(dirname -- "$DB")/backups"

clean_tsv=""
import_tsv=""
tsv_tmp=""
cleanup() { rm -f -- "$clean_tsv" "$import_tsv" "$tsv_tmp" 2>/dev/null || true; }
trap cleanup EXIT
clean_tsv="$(mktemp)"
import_tsv="$(mktemp)"

# --- normalize + structural preflight -----------------------------------------
before_counts="$(counts "$TSV")"
sanitize < "$TSV" > "$clean_tsv"
after_counts="$(counts "$clean_tsv")"

struct_err="$(awk -F'\t' '
    /^[[:space:]]*$/ { next }
    /^#/ { next }
    {
        rows++
        if (NF != 9) {
            printf "%s:%d: expected 9 tab fields, got %d\n", FILENAME, FNR, NF; bad = 1; next
        }
        if ($1 == "") { printf "%s:%d: empty goal id\n", FILENAME, FNR; bad = 1 }
        if ($4 == "") { printf "%s:%d: empty target file\n", FILENAME, FNR; bad = 1 }
        if ($5 == "") { printf "%s:%d: empty target symbol\n", FILENAME, FNR; bad = 1 }
        if ($6 == "") { printf "%s:%d: empty statement\n", FILENAME, FNR; bad = 1 }
        if (seen[$1]++) { printf "%s:%d: duplicate goal id %s\n", FILENAME, FNR, $1; bad = 1 }
    }
    END {
        if (rows == 0) { printf "%s: no goal rows\n", FILENAME; bad = 1 }
        exit bad ? 1 : 0
    }
' "$clean_tsv" 2>&1)" || {
    printf '%s\n' "$struct_err" >&2
    echo "clean_goals_db: refusing structurally broken TSV: $TSV" >&2
    exit 2
}
if [[ -n "$struct_err" ]]; then printf '%s\n' "$struct_err" >&2; fi

# Data rows only: blank lines/comments are preserved in the TSV, never imported.
awk -F'\t' 'NF == 9 && $0 !~ /^#/' "$clean_tsv" > "$import_tsv"
tsv_rows="$(wc -l < "$import_tsv" | tr -d '[:space:]')"

tsv_dirty=0
cmp -s -- "$TSV" "$clean_tsv" || tsv_dirty=1

say "counts before: tsv=$TSV $before_counts"
say "counts after:  tsv=$TSV $after_counts"

# Mirrors the goals DDL in GoalStore::open() (meta_orchestrator.cpp). IF NOT EXISTS,
# so an existing production DB keeps its schema; a missing one gets the same one.
GOALS_DDL="CREATE TABLE IF NOT EXISTS goals(
    id TEXT PRIMARY KEY, statement TEXT NOT NULL, master_plane TEXT,
    owning_plan TEXT, target_file TEXT, target_symbol TEXT,
    state TEXT NOT NULL, created_ns INTEGER NOT NULL DEFAULT 0,
    updated_ns INTEGER NOT NULL DEFAULT 0, source TEXT,
    receipt_sha TEXT, retire_reason TEXT,
    parked INTEGER NOT NULL DEFAULT 0, park_reason TEXT,
    revisions INTEGER NOT NULL DEFAULT 0,
    revision_budget INTEGER NOT NULL DEFAULT 3,
    expansions INTEGER NOT NULL DEFAULT 0,
    expansion_cap INTEGER NOT NULL DEFAULT 3,
    compile_cmd TEXT, test_cmd TEXT, bench_cmd TEXT,
    candidate_symbols TEXT, candidate_nodata TEXT, prerequisite_goal_id TEXT,
    prerequisite_of TEXT, prerequisite_depth INTEGER NOT NULL DEFAULT 0,
    prerequisite_done INTEGER NOT NULL DEFAULT 0,
    prerequisite_ok INTEGER NOT NULL DEFAULT 0,
    prerequisite_result TEXT, plan_nodata TEXT);"

INCOMING_DDL="CREATE TEMP TABLE incoming(
    id TEXT PRIMARY KEY, master_plane TEXT, owning_plan TEXT, target_file TEXT,
    target_symbol TEXT, statement TEXT, compile_cmd TEXT, test_cmd TEXT,
    bench_cmd TEXT);"

# A goal row differs from the TSV when any TSV-owned column differs.
CHANGED_PRED="g.id IS NULL
    OR ifnull(g.master_plane,'')   IS NOT i.master_plane
    OR ifnull(g.owning_plan,'')    IS NOT i.owning_plan
    OR ifnull(g.target_file,'')    IS NOT i.target_file
    OR ifnull(g.target_symbol,'')  IS NOT i.target_symbol
    OR ifnull(g.statement,'')      IS NOT i.statement
    OR ifnull(g.compile_cmd,'')    IS NOT i.compile_cmd
    OR ifnull(g.test_cmd,'')       IS NOT i.test_cmd
    OR ifnull(g.bench_cmd,'')      IS NOT i.bench_cmd"

CANDIDATE_COUNT="(length(candidate_symbols) - length(replace(candidate_symbols, char(10), '')) + 1)"
if [[ "$REFRESH_ALL" == 1 ]]; then
    STALE_PRED="ifnull(candidate_symbols,'') <> ''"
else
    STALE_PRED="ifnull(candidate_symbols,'') <> '' AND $CANDIDATE_COUNT = 16"
fi

if [[ "$PRUNE" == 1 ]]; then
    PRUNE_SQL="DELETE FROM goals WHERE id NOT IN (SELECT id FROM incoming);"
else
    PRUNE_SQL="-- orphans kept (pass --prune to mirror GoalStore::save)"
fi

# --- diff: is there anything to do? ------------------------------------------
db_existed=0
[[ -f "$DB" ]] && db_existed=1
# Never create the DB file just to diff it: an absent DB diffs against memory.
diff_db="$DB"
[[ "$db_existed" == 1 ]] || diff_db=":memory:"
diff_out="$(sqlite3 -batch "$diff_db" <<SQL
.bail on
.output /dev/null
PRAGMA busy_timeout=5000;
$GOALS_DDL
$INCOMING_DDL
.mode tabs
.import '$import_tsv' incoming
.output stdout
.mode list
SELECT 'tsv_rows='         || count(*) FROM incoming;
SELECT 'new_rows='         || count(*) FROM incoming i LEFT JOIN goals g ON g.id = i.id WHERE g.id IS NULL;
SELECT 'changed_rows='     || count(*) FROM incoming i JOIN goals g ON g.id = i.id WHERE $CHANGED_PRED;
SELECT 'orphan_rows='      || count(*) FROM goals g LEFT JOIN incoming i ON i.id = g.id WHERE i.id IS NULL;
SELECT 'stale_candidates=' || count(*) FROM goals WHERE $STALE_PRED;
SQL
)"
val() { sed -n "s/^$1=//p" <<<"$diff_out"; }
new_rows="$(val new_rows)"
changed_rows="$(val changed_rows)"
orphan_rows="$(val orphan_rows)"
stale_candidates="$(val stale_candidates)"
prunable=0
[[ "$PRUNE" == 1 ]] && prunable="$orphan_rows"
pending=$((new_rows + changed_rows + stale_candidates + prunable))

if [[ "$pending" -eq 0 && "$tsv_dirty" -eq 0 ]]; then
    echo "clean_goals_db: up-to-date rows=$tsv_rows db=$DB counts=$after_counts"
    exit 0
fi

if [[ "$PRUNE" == 1 ]]; then
    say "plan tsv_rows=$tsv_rows new=$new_rows changed=$changed_rows stale_candidates=$stale_candidates prune=$orphan_rows rewrite_tsv=$tsv_dirty db=$DB"
else
    say "plan tsv_rows=$tsv_rows new=$new_rows changed=$changed_rows stale_candidates=$stale_candidates keep_orphans=$orphan_rows rewrite_tsv=$tsv_dirty db=$DB"
fi
if [[ "$DRY_RUN" == 1 ]]; then
    say "dry-run: nothing written"
    exit 0
fi

# --- backup both ledgers before any write --------------------------------------
mkdir -p -- "$BACKUP_DIR"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup=""
if [[ "$db_existed" == 1 ]]; then
    backup="$BACKUP_DIR/$(basename -- "$DB").$stamp.$$.bak"
    sqlite3 -batch "$DB" ".backup '$backup'"
    [[ -s "$backup" ]] || { echo "clean_goals_db: backup-failed:$backup" >&2; exit 4; }
    say "backup=$backup"
else
    say "no existing db; creating $DB"
fi
tsv_backup="$BACKUP_DIR/$(basename -- "$TSV").$stamp.$$.bak"
cp -p -- "$TSV" "$tsv_backup"
say "tsv_backup=$tsv_backup"

# --- rewrite the TSV in place (atomic, same directory) -------------------------
if [[ "$tsv_dirty" == 1 && "$REWRITE_TSV" == 1 ]]; then
    tsv_tmp="$(dirname -- "$TSV")/.clean_goals_db.$$.tmp"
    cp -- "$clean_tsv" "$tsv_tmp"
    chmod --reference="$TSV" "$tsv_tmp" 2>/dev/null || chmod 664 "$tsv_tmp"
    mv -f -- "$tsv_tmp" "$TSV"
    tsv_tmp=""
    say "rewrote=$TSV"
elif [[ "$tsv_dirty" == 1 ]]; then
    say "keep-tsv: $TSV left dirty; only the imported copy is clean"
fi

# --- import into goals.db ------------------------------------------------------
if [[ "$pending" -gt 0 ]]; then
    now_ns="$(date +%s%N 2>/dev/null || echo 0)"
    [[ "$now_ns" =~ ^[0-9]+$ ]] || now_ns=0
    sqlite3 -batch "$DB" <<SQL
.bail on
.output /dev/null
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
BEGIN IMMEDIATE;
$GOALS_DDL
$INCOMING_DDL
.mode tabs
.import '$import_tsv' incoming
.mode list
CREATE TEMP TABLE refresh AS
    SELECT i.id FROM incoming i LEFT JOIN goals g ON g.id = i.id WHERE $CHANGED_PRED
    UNION
    SELECT id FROM goals WHERE $STALE_PRED;
INSERT INTO goals(id, statement, master_plane, owning_plan, target_file,
                  target_symbol, state, created_ns, updated_ns, source,
                  compile_cmd, test_cmd, bench_cmd)
    SELECT id, statement, master_plane, owning_plan, target_file,
           target_symbol, 'active', $now_ns, $now_ns, 'goals.v2.tsv',
           compile_cmd, test_cmd, bench_cmd
    FROM incoming
    WHERE true -- disambiguates ON CONFLICT from a join constraint (SQLite parser)
    ON CONFLICT(id) DO UPDATE SET
        statement     = excluded.statement,
        master_plane  = excluded.master_plane,
        owning_plan   = excluded.owning_plan,
        target_file   = excluded.target_file,
        target_symbol = excluded.target_symbol,
        updated_ns    = excluded.updated_ns,
        source        = excluded.source,
        compile_cmd   = excluded.compile_cmd,
        test_cmd      = excluded.test_cmd,
        bench_cmd     = excluded.bench_cmd;
UPDATE goals SET candidate_symbols = NULL, candidate_nodata = NULL
    WHERE id IN (SELECT id FROM refresh);
$PRUNE_SQL
COMMIT;
PRAGMA wal_checkpoint(TRUNCATE);
SQL
    say "imported tsv=$TSV -> db=$DB (upsert; runtime columns preserved)"
fi

# --- verify: TSV and DB must be free of placeholder tooling --------------------
is_clean "$after_counts" || {
    echo "clean_goals_db: post-clean TSV invariant violated: $after_counts" >&2
    exit 4
}

verify_out="$(sqlite3 -batch "$DB" <<'SQL'
.bail on
.output /dev/null
PRAGMA busy_timeout=5000;
.output stdout
.mode list
SELECT 'rows='             || count(*) FROM goals;
SELECT 'bad_compile='      || count(*) FROM goals WHERE ifnull(compile_cmd,'') LIKE '%-fsyntax-only%';
SELECT 'bad_test='         || count(*) FROM goals WHERE instr(ifnull(test_cmd,''), '.cpp') > 0;
SELECT 'bad_shell_nodata=' || count(*) FROM goals
    WHERE ifnull(compile_cmd,'') LIKE 'NODATA:%'
       OR ifnull(test_cmd,'')    LIKE 'NODATA:%'
       OR ifnull(bench_cmd,'')   LIKE 'NODATA:%';
SELECT 'candidate_rows='   || count(*) FROM goals WHERE ifnull(candidate_symbols,'') <> '';
SELECT 'max_candidates='   || ifnull(max(CASE WHEN ifnull(candidate_symbols,'') = '' THEN 0
                                             ELSE length(candidate_symbols) - length(replace(candidate_symbols, char(10), '')) + 1 END), 0)
    FROM goals;
SQL
)"
vval() { sed -n "s/^$1=//p" <<<"$verify_out"; }
db_counts="syntax_only=$(vval bad_compile) raw_cpp_test=$(vval bad_test) literal_nodata=$(vval bad_shell_nodata)"
bad=$(( $(vval bad_compile) + $(vval bad_test) + $(vval bad_shell_nodata) ))
say "counts after:  db=$DB $db_counts"
if [[ "$bad" -ne 0 ]]; then
    echo "clean_goals_db: post-import invariant violated: $verify_out" >&2
    exit 4
fi
echo "clean_goals_db: done rows=$(vval rows) candidate_rows=$(vval candidate_rows) max_candidates=$(vval max_candidates) backup=${backup:-none}"
