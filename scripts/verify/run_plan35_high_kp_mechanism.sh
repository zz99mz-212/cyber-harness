#!/usr/bin/env bash
# Build and run the Plan 35 high-Kp mechanism discrimination test.
#
# This test is intentionally NOT added to Makefile/CMake TEST_BINS here because
# those files are actively edited by concurrent lanes.  It uses the same
# compiler flags as the Makefile and links the private libcyber_harness.so.
#
# Usage: scripts/verify/run_plan35_high_kp_mechanism.sh [--log <path>]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-/tmp/opencode/w13_plan35c/build}"
LOG=""
if [[ "${1:-}" == "--log" ]]; then
  LOG="${2:?--log requires a path}"
fi

cd "$ROOT"
if [[ ! -f "$BUILD_DIR/libcyber_harness.so" ]]; then
  echo "missing private library: $BUILD_DIR/libcyber_harness.so" >&2
  echo "build it privately with: make BUILD_DIR=$BUILD_DIR -j2 $BUILD_DIR/libcyber_harness.so" >&2
  exit 2
fi

CXXFLAGS=(-std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -fPIC \
  -Iinclude -ffile-prefix-map="$ROOT"=. -frandom-seed=cyber-harness -Werror=date-time)
LDFLAGS=(-L"$BUILD_DIR" -lcyber_harness -Wl,-rpath,"$BUILD_DIR" -ldl -lpthread \
  -lssl -lcrypto -lsqlite3 -lz3 -lz)

nice -n 10 g++ "${CXXFLAGS[@]}" tests/test_plan35_high_kp_mechanism.cpp \
  "${LDFLAGS[@]}" -o "$BUILD_DIR/test_plan35_high_kp_mechanism"

if [[ -n "$LOG" ]]; then
  "$BUILD_DIR/test_plan35_high_kp_mechanism" | tee "$LOG"
else
  "$BUILD_DIR/test_plan35_high_kp_mechanism"
fi
