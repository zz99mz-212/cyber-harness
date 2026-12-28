#!/usr/bin/env bash
# scripts/verify/ir_mutation_gate.sh
#
# Plan 07 §3.1 operator entry point for the LLVM-IR semantic mutation gate.
# It compiles scripts/verify/ir_mutation_driver.cpp against libcyber_harness
# and runs the gate on a C/C++ fixture + oracle:
#
#   ir_mutation_gate.sh <source.c> <oracle.c|-> <work_dir> [test_cmd]
#
# The gate itself lives in src/metrology/diff_mutator.cpp:
#   clang -S -emit-llvm -> semantic IR mutants -> opt verify -> llc -> link
#   -> oracle execution -> KILLED / SURVIVED with a SHA-bound receipt.
#
# Nothing is written into the repository: the driver binary and every mutant
# live under the work_dir (default scratch /tmp/opencode/w13_plan07/ir_gate).
#
# Env:
#   CYBER_LIB_DIR   directory holding libcyber_harness.so (default <repo>/build)
#   CYBER_SCRATCH   scratch root (default /tmp/opencode/w13_plan07)
#   CXX             C++ compiler for the driver (default g++)
#   CYBER_IR_EXTRA_OBJECTS
#                   optional space-separated objects linked before the
#                   library. Only needed to bootstrap an un-integrated tree
#                   where the installed library predates the IR engine; an
#                   integrated build needs nothing here.
#
# Exit: 0 GREEN, 1 RED, 2 setup/usage, 3 typed NODATA (e.g. no LLVM tools).

set -u -o pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

if [[ $# -lt 3 ]]; then
    sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 2
fi

SCRATCH_ROOT=${CYBER_SCRATCH:-/tmp/opencode/w13_plan07}
LIB_DIR=${CYBER_LIB_DIR:-$ROOT/build}
CXX=${CXX:-g++}
DRIVER_SRC="$ROOT/scripts/verify/ir_mutation_driver.cpp"
DRIVER_BIN="$SCRATCH_ROOT/ir_mutation_driver"

[[ -f "$DRIVER_SRC" ]] || { echo "NODATA:driver-source-missing:$DRIVER_SRC" >&2; exit 2; }
[[ -e "$LIB_DIR/libcyber_harness.so" ]] || {
    echo "NODATA:library-missing:$LIB_DIR/libcyber_harness.so (set CYBER_LIB_DIR)" >&2
    exit 2
}
mkdir -p "$SCRATCH_ROOT" || { echo "NODATA:scratch-unwritable:$SCRATCH_ROOT" >&2; exit 2; }

# Rebuild the driver only when its source is newer, so repeated calls are cheap.
EXTRA_OBJECTS=${CYBER_IR_EXTRA_OBJECTS:-}
if [[ ! -x "$DRIVER_BIN" || "$DRIVER_SRC" -nt "$DRIVER_BIN" ]]; then
    # shellcheck disable=SC2086 # EXTRA_OBJECTS is a deliberate word list
    "$CXX" -std=c++23 -O1 -I"$ROOT/include" "$DRIVER_SRC" $EXTRA_OBJECTS \
        -L"$LIB_DIR" -lcyber_harness -Wl,-rpath,"$LIB_DIR" -o "$DRIVER_BIN" || {
        echo "NODATA:driver-build-failed" >&2
        exit 2
    }
fi

exec "$DRIVER_BIN" "$@"
