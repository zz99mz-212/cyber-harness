#!/usr/bin/env bash
# Wrapper: delegate to the canonical cyber-llama dev-mode toggle.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
CANON="${CYBER_LLAMA_REPO:-${SCRIPT_DIR}/../../cyber-llama}/scripts/cyber_llama_dev_mode.sh"
if [[ -x "${CANON}" ]]; then
    exec "${CANON}" "$@"
fi
printf 'ERROR: canonical dev-mode script not found at %s (set CYBER_LLAMA_REPO)\n' "${CANON}" >&2
exit 1
