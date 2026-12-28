#!/usr/bin/env bash
# scripts/verify/gui_gate_receipts.sh
#
# Plan 10 gap closer (R29/R81): bounded GUI SLO / accessibility receipt runner.
# Runs ONLY the additive HeadlessVisionQa-filtered C# test
# GuiSloReceiptEmit (CPU dotnet/Avalonia.Headless; no GPU inference), which
# measures real frame latency, RSS, global + per-process VRAM attribution,
# WCAG 2.2 AA contrast (theme + live controls), Dyson 50k scene latency and
# non-visual tabular equivalent and writes gui_slo.json.
#
# Output: reports/receipts/gui_slo.json by default (override with
# GUI_SLO_RECEIPT_OUT or --out <path>). If dotnet / the test project is
# unavailable, the test times out or fails, or it does not emit a valid
# receipt, this script writes a fail-closed typed NODATA document and exits
# non-zero. It never invents a number and never writes GREEN.
#
# This script does NOT edit or replace scripts/verify/produce_gate_artifacts.sh.
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${GUI_SLO_RECEIPT_OUT:-$REPO/reports/receipts/gui_slo.json}"
TIMEOUT_SEC="${GUI_GATE_TIMEOUT:-110}"
TMP_ROOT="${GUI_GATE_TMP:-/tmp/opencode}"
OUT_DIR="$TMP_ROOT/r29_gui_gate"
LOG="$OUT_DIR/dotnet_test.log"

while (($# > 0)); do
    case "$1" in
        --out) OUT="${2:-$OUT}"; shift 2 ;;
        --timeout) TIMEOUT_SEC="${2:-$TIMEOUT_SEC}"; shift 2 ;;
        -h|--help)
            printf 'usage: %s [--out <gui_slo.json>] [--timeout <seconds>]\n' "$0"
            exit 0
            ;;
        *) printf 'gui_gate_receipts: unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done

mkdir -p "$OUT_DIR" "$(dirname "$OUT")"
rm -f "$OUT_DIR/gui_slo.json"

CMD_DESC="DOTNET_ROOT=\$HOME/.dotnet PATH=\$HOME/.dotnet:\$PATH dotnet test gui/avalonia/Tests/TestProject.csproj --filter FullyQualifiedName~GuiSloReceiptEmit (R29_GUI_SLO_OUT=temp dir)"
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$HOME/.dotnet:$PATH"

DOTNET_BIN=""
if [[ -x "$HOME/.dotnet/dotnet" ]]; then
    DOTNET_BIN="$HOME/.dotnet/dotnet"
elif command -v dotnet >/dev/null 2>&1; then
    DOTNET_BIN="$(command -v dotnet)"
fi
TEST_PROJ="$REPO/gui/avalonia/Tests/TestProject.csproj"

write_nodata() {
    local reason="$1"
    local rc="${2:-0}"
    local detail="${3:-NODATA:$reason}"
    detail="${detail//\\/\\\\}"
    detail="${detail//\"/\\\"}"
    cat > "$OUT" <<EOF
{
  "schema": "cyber.gui_slo.receipt.v1",
  "producer_plane": "scripts.verify.gui_gate_receipts",
  "judge_plane": "cyber.control.operator",
  "verdict": "NODATA:$reason",
  "measurement_state": "NODATA:$reason",
  "evidence_note": "$detail",
  "command": "$CMD_DESC",
  "exit_code": $rc,
  "spsc_frames_streamed": "NODATA:$reason",
  "frame_samples": "NODATA:$reason",
  "frame_p50_ms": "NODATA:$reason",
  "frame_p95_ms": "NODATA:$reason",
  "frame_p99_ms": "NODATA:$reason",
  "frame_max_ms": "NODATA:$reason",
  "frame_p95_within_budget": "NODATA:$reason",
  "frame_p99_within_plan_target": "NODATA:$reason",
  "process_rss_mib": "NODATA:$reason",
  "cockpit_rss_mib": "NODATA:$reason",
  "rss_within_budget": "NODATA:$reason",
  "vram_delta_mib": "NODATA:$reason",
  "vram_per_process_probe": "NODATA:$reason",
  "vram_per_process_status": "NODATA:$reason",
  "vram_per_process_reason": "NODATA:$reason",
  "vram_per_process_drm_fd_count": "NODATA:$reason",
  "process_dedicated_vram_mib": "NODATA:$reason",
  "scene_nodes_50k_lod": "NODATA:$reason",
  "dyson_50k_requested_nodes": "NODATA:$reason",
  "dyson_50k_projected_nodes": "NODATA:$reason",
  "dyson_50k_lod_dropped_nodes": "NODATA:$reason",
  "dyson_50k_projection_backend": "NODATA:$reason",
  "dyson_50k_window_p99_ms": "NODATA:$reason",
  "dyson_50k_window_p99_within_plan_target": "NODATA:$reason",
  "dyson_50k_window_verdict": "NODATA:$reason",
  "dyson_50k_direct_p99_ms": "NODATA:$reason",
  "dyson_50k_direct_p99_within_plan_target": "NODATA:$reason",
  "dyson_50k_direct_verdict": "NODATA:$reason",
  "wcag_aa_contrast": "NODATA:$reason",
  "dyson_tabular_equivalent": "NODATA:$reason",
  "dyson_accessible_name": "NODATA:$reason",
  "accessibility": {
    "interactive_controls": "NODATA:$reason",
    "unnamed_controls_count": "NODATA:$reason",
    "unnamed_controls_token": "NODATA:$reason",
    "wcag_aa_contrast": "NODATA:$reason",
    "dyson_tabular_equivalent": "NODATA:$reason",
    "keyboard_only_verdict": "NODATA:$reason"
  },
  "wcag_aa_contrast_audit": "NODATA:$reason",
  "dyson_tabular_audit": "NODATA:$reason",
  "automation_inventory": "NODATA:$reason"
}
EOF
}

if [[ -z "$DOTNET_BIN" ]]; then
    write_nodata "dotnet-missing" 2 "dotnet binary not found at \$HOME/.dotnet/dotnet or PATH"
    printf 'gui_gate_receipts: NODATA:dotnet-missing -> %s\n' "$OUT"
    exit 2
fi

if [[ ! -f "$TEST_PROJ" ]]; then
    write_nodata "test-project-missing" 2 "missing $TEST_PROJ"
    printf 'gui_gate_receipts: NODATA:test-project-missing -> %s\n' "$OUT"
    exit 2
fi

printf 'gui_gate_receipts: running bounded dotnet test (timeout=%ss)\n' "$TIMEOUT_SEC"
timeout --kill-after=5 "$TIMEOUT_SEC" env \
    DOTNET_ROOT="$HOME/.dotnet" PATH="$HOME/.dotnet:$PATH" \
    R29_GUI_SLO_OUT="$OUT_DIR" \
    "$DOTNET_BIN" test "$TEST_PROJ" \
    --filter "FullyQualifiedName~GuiSloReceiptEmit" \
    --logger "console;verbosity=normal" >"$LOG" 2>&1
rc=$?

if ((rc == 124 || rc == 137)); then
    write_nodata "dotnet-test-timeout" "$rc" "bounded dotnet test exceeded ${TIMEOUT_SEC}s; log=$LOG"
    printf 'gui_gate_receipts: NODATA:dotnet-test-timeout (rc=%s) -> %s\n' "$rc" "$OUT"
    exit 2
fi

if ((rc != 0)); then
    tail_line="$(tail -n 3 "$LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-240)"
    write_nodata "dotnet-test-failed:rc=$rc" "$rc" "dotnet test failed; log=$LOG ${tail_line}"
    printf 'gui_gate_receipts: NODATA:dotnet-test-failed (rc=%s) -> %s\n' "$rc" "$OUT"
    exit 2
fi

SRC="$OUT_DIR/gui_slo.json"
if [[ ! -s "$SRC" ]] || ! grep -q '"schema"[[:space:]]*:[[:space:]]*"cyber.gui_slo.receipt.v1"' "$SRC"; then
    write_nodata "test-did-not-emit-receipt" "$rc" "expected measured $SRC after rc=0"
    printf 'gui_gate_receipts: NODATA:test-did-not-emit-receipt -> %s\n' "$OUT"
    exit 2
fi
if grep -q '"GREEN"' "$SRC"; then
    write_nodata "bare-green-rejected" "$rc" "emitted receipt contained a bare GREEN token"
    printf 'gui_gate_receipts: NODATA:bare-green-rejected -> %s\n' "$OUT"
    exit 2
fi

cp "$SRC" "$OUT"
printf 'gui_gate_receipts: MEASURED receipt written -> %s\n' "$OUT"
exit 0
