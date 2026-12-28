#!/usr/bin/env bash
# Emit the RX 6600 (NAVI23 / RDNA2) environment and llama.cpp flags for
# cyber-llama from the cyber-harness GPU envelope.
#
#   eval "$(scripts/cyber_llama_rdna2_env.sh)"
#
# The profile is autotuned from the measured VRAM headroom and edge
# temperature. A host without a NAVI23 device exits 3 with a typed NODATA and
# exports nothing. CYBER_BIN overrides the binary path.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
CYBER_BIN="${CYBER_BIN:-${REPO_ROOT}/build/cyber}"

if [[ ! -x "${CYBER_BIN}" ]]; then
    printf 'NODATA:cyber-binary-absent:%s\n' "${CYBER_BIN}" >&2
    exit 3
fi

exec "${CYBER_BIN}" hardware profile --shell "$@"
