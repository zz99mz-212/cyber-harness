#!/usr/bin/env bash
# Plan 37 math-lab closure - private-lane build, release + ASan/UBSan test,
# and the bounded single-host benchmark.  NEVER touches the shared build/:
# every artifact lives under /tmp/opencode/w13_plan37.
#
# Usage: scripts/verify/plan37_mathlab_closure.sh [--bench]
# Exit: 0 all lanes green, 1 a lane failed.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRIV="${CYBER_PLAN37_PRIV:-/tmp/opencode/w13_plan37}"
BUILD="$PRIV/build"
JOBS="${JOBS:-$(nproc)}"
CXX="${CXX:-g++}"
WARN="-Wall -Wextra -Werror"
BASE="-std=c++23 -fno-fast-math -ffp-contract=off $WARN -fPIC -I$REPO/include"
REL="-O3"
SAN="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"

NEW_SRCS=(
  "$REPO/src/cognitive/frontier_split_radix_fft.cpp"
  "$REPO/src/cognitive/frontier_sampler_seam.cpp"
  "$REPO/src/cognitive/frontier_nbts_killline.cpp"
)
TEST_SRC="$REPO/tests/test_plan37_mathlab_closure.cpp"
BENCH_SRC="$REPO/benchmarks/bench_plan37_split_radix.cpp"

mkdir -p "$PRIV"
echo "== Plan 37 mathlab closure =="
echo "repo=$REPO priv=$PRIV"

# 1. Private library build (no writes to the shared build tree).
if [ ! -f "$BUILD/libcyber_harness.so" ]; then
  echo "-- building private libcyber_harness.so (BUILD_DIR=$BUILD)"
  make -C "$REPO" -j"$JOBS" BUILD_DIR="$BUILD" "$BUILD/libcyber_harness.so"
else
  echo "-- reusing private library $BUILD/libcyber_harness.so"
fi

# 2. Release test.
echo "-- release test"
"$CXX" $BASE $REL "$TEST_SRC" "${NEW_SRCS[@]}" \
  -L"$BUILD" -lcyber_harness -Wl,-rpath,"$BUILD" -o "$PRIV/test_plan37_mathlab_closure"
"$PRIV/test_plan37_mathlab_closure" | tee "$PRIV/test_release.log"

# 3. ASan/UBSan test (new sources + test instrumented; prebuilt library is not,
#    which is recorded in the receipt as the sanitizer scope).
echo "-- asan/ubsan test"
"$CXX" $BASE $SAN "$TEST_SRC" "${NEW_SRCS[@]}" \
  -L"$BUILD" -lcyber_harness -Wl,-rpath,"$BUILD" -o "$PRIV/test_plan37_mathlab_closure_asan"
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  "$PRIV/test_plan37_mathlab_closure_asan" | tee "$PRIV/test_asan.log"

# 4. Optional bounded benchmark (noisy single-host timings).
if [ "${1:-}" = "--bench" ]; then
  echo "-- benchmark"
  "$CXX" $BASE $REL "$BENCH_SRC" "${NEW_SRCS[@]}" \
    -L"$BUILD" -lcyber_harness -Wl,-rpath,"$BUILD" -o "$PRIV/bench_plan37"
  "$PRIV/bench_plan37" | tee "$PRIV/bench.log"
fi

echo "== all Plan 37 closure lanes passed =="
