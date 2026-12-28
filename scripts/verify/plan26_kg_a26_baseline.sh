#!/usr/bin/env bash
# Plan 26 KG-A26-2 semantic-edge floor: honest baseline measurement.
#
# Reads a persisted workspace-index database with sqlite3 in READ-ONLY mode
# (file:<db>?mode=ro), counts file/include edges vs function-to-function
# semantic edges, optionally runs the existing semantic-edge probe binaries,
# and emits one JSON document.
#
# The gate can never be reported PASS from counts alone:
#   KG-A26-2 pass condition = non-zero function-to-function edges on
#   compdb/LSP repos AND precision >= 0.99 on a hand-adjudicated set.
# This script has no labelled set, so a non-zero count is at most
# NODATA:no-labelled-edge-set and zero is NODATA:semantic-graph-empty.
#
# Usage:
#   scripts/verify/plan26_kg_a26_baseline.sh [--db <ws.db>] [--bin-dir <dir>]
# Env fallbacks: CYBER_PLAN26_WS_DB, CYBER_PLAN26_BIN_DIR.
# No DB is ever created or written; an absent DB is typed NODATA.

set -u

DB="${CYBER_PLAN26_WS_DB:-}"
BIN_DIR="${CYBER_PLAN26_BIN_DIR:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --db) DB="${2:-}"; shift 2 ;;
        --bin-dir) BIN_DIR="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g'
}

measured_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

db_path=""
db_state="NODATA:no-workspace-index"
total_edges=0
include_edges=0
function_edges=0
symbols=0
repos=0
by_relation=""

if [ -n "$DB" ] && [ -f "$DB" ]; then
    if command -v sqlite3 >/dev/null 2>&1; then
        db_path="$DB"
        db_state="MEASURED:read-only"
        ro="file:${DB}?mode=ro"
        total_edges=$(sqlite3 "$ro" "SELECT count(*) FROM edges;" 2>/dev/null || echo 0)
        include_edges=$(sqlite3 "$ro" \
            "SELECT count(*) FROM edges WHERE relation IN ('includes','include','imports','import','included-by');" \
            2>/dev/null || echo 0)
        function_edges=$(sqlite3 "$ro" \
            "SELECT count(*) FROM edges WHERE relation NOT IN ('includes','include','imports','import','included-by');" \
            2>/dev/null || echo 0)
        symbols=$(sqlite3 "$ro" "SELECT count(*) FROM symbols;" 2>/dev/null || echo 0)
        repos=$(sqlite3 "$ro" "SELECT count(*) FROM repos;" 2>/dev/null || echo 0)
        by_relation=$(sqlite3 "$ro" \
            "SELECT relation || '=' || confidence || ':' || count(*) FROM edges GROUP BY relation, confidence ORDER BY relation, confidence;" \
            2>/dev/null | paste -sd, - || true)
    else
        db_state="NODATA:sqlite3-absent"
    fi
fi

gate_status="NODATA:semantic-graph-empty"
if [ "$function_edges" != "0" ]; then
    gate_status="NODATA:no-labelled-edge-set"
fi

eval_rc="NODATA:binary-absent"
eval_out=""
if [ -n "$BIN_DIR" ] && [ -x "$BIN_DIR/test_semantic_edge_eval" ]; then
    eval_out="$("$BIN_DIR/test_semantic_edge_eval" 2>&1)"
    eval_rc="$?"
fi
wiring_rc="NODATA:binary-absent"
wiring_out=""
if [ -n "$BIN_DIR" ] && [ -x "$BIN_DIR/test_semantic_edge_wiring" ]; then
    wiring_out="$("$BIN_DIR/test_semantic_edge_wiring" 2>&1)"
    wiring_rc="$?"
fi

printf '{"schema":"plan26.kg-a26.baseline.v1","plan":"26","gate":"KG-A26-2",'
printf '"pass_condition":"non-zero function-to-function semantic edges on compdb/LSP repos AND precision >= 0.99 on a hand-adjudicated set",'
printf '"measured_at_utc":"%s",' "$(json_escape "$measured_at")"
printf '"workspace_index":{"db":"%s","state":"%s","read_only":true,"repos":%s,"symbols":%s,"total_edges":%s,"file_include_edges":%s,"function_semantic_edges":%s,"by_relation_confidence":"%s"},' \
    "$(json_escape "$db_path")" "$(json_escape "$db_state")" "$repos" "$symbols" \
    "$total_edges" "$include_edges" "$function_edges" "$(json_escape "$by_relation")"
printf '"probes":{"semantic_edge_eval":{"rc":"%s","output":"%s"},' \
    "$(json_escape "$eval_rc")" "$(json_escape "$eval_out")"
printf '"semantic_edge_wiring":{"rc":"%s","output":"%s"}},' \
    "$(json_escape "$wiring_rc")" "$(json_escape "$wiring_out")"
printf '"kg_a26_2":{"status":"%s","note":"a fixture-level precision PASS is not corpus evidence; the gate stays DECLARED until real compdb/LSP edges are measured against a hand-adjudicated set"},' \
    "$(json_escape "$gate_status")"
printf '"limits":["single persisted index, not the full R17 workspace","no hand-adjudicated labelled set in this probe","counts are edges, not precision"]}\n'
