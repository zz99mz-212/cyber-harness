#!/usr/bin/env bash
# launch_cockpit.sh - launch the Avalonia cockpit with live repo wiring.
#
# Resolves the repository root from this script's location, exports the live
# telemetry ring / snapshot / CLI / capability / MAG inputs that the cockpit
# panels read, and starts the built CyberMissionControl binary. It never builds
# or mutates harness state; build with `make` / `dotnet build` first.
#
# Environment overrides:
#   CYBER_RING_SHM, CYBER_COCKPIT_SNAPSHOT, CYBER_CLI_PATH, CYBER_MCP_PATH,
#   CYBER_CAPABILITY_JSON, CYBER_MAG_JSON, CYBER_GUI_MCP_FALLBACK,
#   CYBER_GUI_WORKSPACE, CYBER_EVOLUTION_ROOT.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
DLL="${REPO_ROOT}/gui/avalonia/bin/Debug/net10.0/CyberMissionControl.dll"

export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/.dotnet}"
export PATH="${DOTNET_ROOT}:$PATH"

if [[ ! -f "${DLL}" ]]; then
    echo "cockpit: NODATA:cockpit-not-built:${DLL} (run: make -C '${REPO_ROOT}' all test-bins && dotnet build '${REPO_ROOT}/gui/avalonia/CyberMissionControl.csproj')" >&2
    exit 2
fi

if [[ -z "${DISPLAY:-}" && -z "${WAYLAND_DISPLAY:-}" ]]; then
    echo "cockpit: NODATA:no-display:set DISPLAY or WAYLAND_DISPLAY" >&2
    exit 2
fi

export CYBER_RING_SHM="${CYBER_RING_SHM:-${REPO_ROOT}/build/cyberd_ring.shm}"
export CYBER_COCKPIT_SNAPSHOT="${CYBER_COCKPIT_SNAPSHOT:-${REPO_ROOT}/.cyber/cockpit/kg_snapshot.json}"
export CYBER_CLI_PATH="${CYBER_CLI_PATH:-${REPO_ROOT}/build/cyber}"
export CYBER_MCP_PATH="${CYBER_MCP_PATH:-${REPO_ROOT}/build/cyber-mcp}"
if [[ -f "${REPO_ROOT}/.cyber/self-check.json" ]]; then
    export CYBER_CAPABILITY_JSON="${CYBER_CAPABILITY_JSON:-${REPO_ROOT}/.cyber/self-check.json}"
fi
if [[ -f "${REPO_ROOT}/.cyber/mag.json" ]]; then
    export CYBER_MAG_JSON="${CYBER_MAG_JSON:-${REPO_ROOT}/.cyber/mag.json}"
fi
if [[ -f "${REPO_ROOT}/.cyber/mcp_clients/stdio/receipts.v3.jsonl" ]]; then
    export CYBER_RECEIPT_JSONL="${CYBER_RECEIPT_JSONL:-${REPO_ROOT}/.cyber/mcp_clients/stdio/receipts.v3.jsonl}"
fi
export CYBER_GUI_MCP_FALLBACK="${CYBER_GUI_MCP_FALLBACK:-1}"

# Record the cockpit PID for monitoring (exec keeps the same PID).
printf '%s\n' "$$" > "${CYBER_GUI_PID_FILE:-/tmp/opencode/gui.pid}"

cd "${REPO_ROOT}"
exec dotnet "${DLL}" "$@"
