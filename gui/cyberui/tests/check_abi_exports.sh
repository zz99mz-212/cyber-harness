#!/bin/sh
# C ABI export check for the platform accessibility bridge.
#
# Usage: sh tests/check_abi_exports.sh <libcyberui.a | binary>
#
# The entry points are only meaningful if a host can actually bind them, so
# this asserts each one is a defined global text symbol - not a local helper,
# not a declaration that was never implemented.
set -eu

target=${1:?usage: check_abi_exports.sh <archive-or-binary>}

for sym in \
    cyberui_ax_platform_capabilities \
    cyberui_ax_platform_status \
    cyberui_ax_platform_publish
do
    if nm -g --defined-only "$target" | grep -qE "[[:space:]]T[[:space:]]+${sym}$"; then
        echo "EXPORTED:${sym}"
    else
        echo "MISSING:${sym}" >&2
        exit 1
    fi
done
