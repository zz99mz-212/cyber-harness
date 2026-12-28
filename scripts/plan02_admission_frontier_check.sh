#!/usr/bin/env bash
#
# Plan 02 admission frontier + capability singleton algebra check.
#
# Builds the control-plane module (src/control/admission.cpp), the CPN FSM
# integration (src/control/cpn_fsm.cpp) and the two-sided cut-wire test into a
# PRIVATE directory - never the shared build/ - and runs it. The prebuilt
# build/libcyber_harness.so supplies the rest of the harness symbols.
#
# Usage: scripts/plan02_admission_frontier_check.sh [private-build-dir] [release|asan]
#
# Honest limits: this is a unit/integration check of the control-plane module
# and the FSM seam. It is not a full cyberd cycle and does not measure daemon
# queueing behaviour.

set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-/tmp/opencode/plan02_admission_frontier}
MODE=${2:-release}

case "$MODE" in
    release) FLAGS=(-O3) ;;
    asan)    FLAGS=(-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
                    -Wno-error=maybe-uninitialized) ;;
    *)       echo "unknown mode: $MODE (release|asan)" >&2; exit 2 ;;
esac

LIB="$ROOT/build/libcyber_harness.so"
if [[ ! -f "$LIB" ]]; then
    echo "NODATA:shared-library-absent:$LIB (build a private tree first)" >&2
    exit 3
fi

CXX=${CXX:-g++}
BASE=(-std=c++23 "${FLAGS[@]}" -fno-fast-math -ffp-contract=off -Wall -Wextra
      -Werror -fPIC -I"$ROOT/include")
LINK=()
if [[ "$MODE" == asan ]]; then
    LINK=(-fsanitize=address,undefined)
fi

mkdir -p "$OUT"

nice -n 10 "$CXX" "${BASE[@]}" -c "$ROOT/src/control/admission.cpp" -o "$OUT/admission.o"
nice -n 10 "$CXX" "${BASE[@]}" -c "$ROOT/src/control/cpn_fsm.cpp" -o "$OUT/cpn_fsm.o"
# The daemon wiring TU is huge; -O1 is deliberate: the check exercises the
# constructor's journal attach, not optimizer-dependent behaviour.
PIPE_FLAGS=(-O1)
if [[ "$MODE" == asan ]]; then
    PIPE_FLAGS+=(-g -fsanitize=address,undefined -fno-omit-frame-pointer
                 -Wno-error=maybe-uninitialized)
fi
nice -n 10 "$CXX" -std=c++23 "${PIPE_FLAGS[@]}" -fno-fast-math -ffp-contract=off \
    -Wall -Wextra -Werror -fPIC -I"$ROOT/include" \
    -c "$ROOT/src/control/autonomous_pipeline.cpp" -o "$OUT/autonomous_pipeline.o"
nice -n 10 "$CXX" "${BASE[@]}" -c "$ROOT/tests/test_plan02_admission_frontier.cpp" -o "$OUT/test_plan02.o"
nice -n 10 "$CXX" "${LINK[@]}" "$OUT/test_plan02.o" "$OUT/admission.o" "$OUT/cpn_fsm.o" \
    "$OUT/autonomous_pipeline.o" \
    -L"$ROOT/build" -lcyber_harness -Wl,-rpath,"$ROOT/build" -ldl -lpthread \
    -o "$OUT/test_plan02_admission_frontier"

"$OUT/test_plan02_admission_frontier"
