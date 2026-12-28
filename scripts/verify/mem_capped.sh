#!/usr/bin/env bash
# mem_capped.sh - run a command inside a hard memory cgroup so a runaway build/test
# can never OOM the workstation.
#
# Usage:
#   scripts/verify/mem_capped.sh make -j2 build/test_foo
#   CYBER_MEM_CAP_MIB=8192 scripts/verify/mem_capped.sh ./build/test_ingest_streaming
#
# Mechanism (Linux):
#   systemd-run --user --scope -p MemoryMax=<cap> -p MemorySwapMax=0 -- <cmd>
# The kernel OOM-kills only the processes inside the scope when the cap is hit;
# MemorySwapMax=0 prevents swap thrash. If systemd-run is unavailable, falls back
# to the plain command with MAKEFLAGS forced to -j2.
#
# Exit codes: the wrapped command's code, or 137 if the scope was OOM-killed.
set -euo pipefail

CAP_MIB="${CYBER_MEM_CAP_MIB:-8192}"

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <command> [args...]" >&2
  exit 2
fi

if command -v systemd-run >/dev/null 2>&1 && \
   systemd-run --user --scope -q -p MemoryMax=1M -- /bin/true >/dev/null 2>&1; then
  exec systemd-run --user --scope -q \
    -p "MemoryMax=${CAP_MIB}M" \
    -p MemorySwapMax=0 \
    -- "$@"
fi

# Fallback: no user cgroup manager. At least bound build parallelism.
export MAKEFLAGS="${MAKEFLAGS:--j2}"
echo "mem_capped: NODATA:cgroup-unavailable, running with MAKEFLAGS=${MAKEFLAGS}" >&2
exec "$@"
