#!/usr/bin/env bash
# verify_census_fixes.sh - private-scratch verification of the census fixes.
#
# Reproduces R341's independent verification using ONLY a private scratch dir
# (default /tmp/opencode/r341/verify; override via CYBER_R341_SCRATCH):
#   1. test_assurance_ratchets   (current assurance.hpp baseline 2349)
#   2. test_tunables             (current src/control/tunables.cpp + docs sync)
#   3. test_plan40_manifest      (current live_local_bench.cpp --check-manifest)
#   4. test_concept_miner_wiring (cyber-mcp auto-discovery, no env override)
#   5. test_prefix_cache_eviction (reduced 2,048-insert fixture)
#   6. test_wiring_conformance   (current capabilities/registry.toml)
#   7. test_frontier_mps_kv_seam (R307 Plan 44 MPS-KV seam)
#
# The shared build tree is READ-ONLY: build/libcyber_harness.so and the shipped
# binaries are copied into the private scratch dir and linked against there.
# No shared object, Makefile target, or test-all process is touched.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
SCRATCH="${CYBER_R341_SCRATCH:-/tmp/opencode/r341/verify}"
mkdir -p "${SCRATCH}"

cd "${REPO}"

for f in build/libcyber_harness.so build/cyber build/cyberd build/cyber-mcp; do
    [[ -f "${f}" ]] || { echo "NODATA:missing-shared-artifact:${f}" >&2; exit 2; }
done

cp -p build/libcyber_harness.so "${SCRATCH}/libcyber_harness.so"
cp -p build/cyber           "${SCRATCH}/cyber"
cp -p build/cyberd          "${SCRATCH}/cyberd"
cp -p build/cyber-mcp       "${SCRATCH}/cyber-mcp"

CXXFLAGS=(-std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror
          -fPIC -Iinclude "-ffile-prefix-map=${REPO}=." -frandom-seed=cyber-harness
          -Werror=date-time)
LDFLAGS=(-ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz
         -Wl,-rpath,/home/linuxbrew/.linuxbrew/opt/sqlite/lib -Wl,--build-id=none)
export SOURCE_DATE_EPOCH=0

compile() { # src obj log
    if ! g++ "${CXXFLAGS[@]}" -c "$1" -o "$2" >"$3" 2>&1; then
        echo "FAIL compile $1 (log: $3)" >&2
        tail -20 "$3" >&2
        return 1
    fi
}

link_bin() { # out objs...
    local out="$1"; shift
    g++ "${CXXFLAGS[@]}" -Wl,-rpath,"${SCRATCH}" "$@" \
        -L"${SCRATCH}" -lcyber_harness "${LDFLAGS[@]}" -o "${SCRATCH}/${out}"
}

echo "== compile (private scratch: ${SCRATCH}) =="
compile tests/test_assurance_ratchets.cpp    "${SCRATCH}/test_assurance_ratchets.o"    "${SCRATCH}/c_assurance.log"
compile src/metrology/gan_gsn_ratchets.cpp   "${SCRATCH}/gan_gsn_ratchets_current.o"   "${SCRATCH}/c_gan.log"
compile tests/test_tunables.cpp              "${SCRATCH}/test_tunables.o"             "${SCRATCH}/c_tunables.log"
compile src/control/tunables.cpp             "${SCRATCH}/tunables_current.o"           "${SCRATCH}/c_tunables_src.log"
compile tests/test_plan40_manifest.cpp       "${SCRATCH}/test_plan40_manifest.o"       "${SCRATCH}/c_plan40.log"
compile benchmarks/eval_v2/live_local_bench.cpp "${SCRATCH}/live_local_bench.o"        "${SCRATCH}/c_live_bench.log"
compile tests/test_concept_miner_wiring.cpp  "${SCRATCH}/test_concept_miner_wiring.o"  "${SCRATCH}/c_concept.log"
compile tests/test_prefix_cache_eviction.cpp "${SCRATCH}/test_prefix_cache_eviction.o" "${SCRATCH}/c_prefix.log"
compile tests/test_wiring_conformance.cpp    "${SCRATCH}/test_wiring_conformance.o"    "${SCRATCH}/c_wiring.log"
compile tests/test_frontier_mps_kv_seam.cpp  "${SCRATCH}/test_frontier_mps_kv_seam.o"  "${SCRATCH}/c_mps.log"

echo "== link =="
link_bin test_assurance_ratchets  "${SCRATCH}/test_assurance_ratchets.o" "${SCRATCH}/gan_gsn_ratchets_current.o"
link_bin test_tunables            "${SCRATCH}/test_tunables.o" "${SCRATCH}/tunables_current.o"
link_bin test_plan40_manifest     "${SCRATCH}/test_plan40_manifest.o"
link_bin live_local_bench         "${SCRATCH}/live_local_bench.o"
link_bin test_concept_miner_wiring "${SCRATCH}/test_concept_miner_wiring.o"
link_bin test_prefix_cache_eviction "${SCRATCH}/test_prefix_cache_eviction.o"
link_bin test_wiring_conformance  "${SCRATCH}/test_wiring_conformance.o"
link_bin test_frontier_mps_kv_seam "${SCRATCH}/test_frontier_mps_kv_seam.o"

fail=0
TIMEFORMAT=''
run() { # name timeout cmd...
    local name="$1" secs="$2"; shift 2
    local log="${SCRATCH}/run_${name}.log"
    local t0 t1 rc
    t0=$(date +%s%N)
    set +e
    timeout "${secs}" "$@" >"${log}" 2>&1
    rc=$?
    set -e
    t1=$(date +%s%N)
    echo "${name}: rc=${rc} elapsed_ms=$(( (t1 - t0) / 1000000 )) log=${log}"
    if (( rc != 0 )); then fail=1; fi
    tail -3 "${log}"
}

echo "== run =="
run assurance 120 env -u CYBER_MCP_BIN -u CYBER_BIN_DIR -u CYBER_HARNESS_ROOT "${SCRATCH}/test_assurance_ratchets"
run tunables  120 "${SCRATCH}/test_tunables"
run plan40    120 env CYBER_LIVE_LOCAL_BENCH_BIN="${SCRATCH}/live_local_bench" "${SCRATCH}/test_plan40_manifest"
run concept    90 env -u CYBER_MCP_BIN -u CYBER_BIN_DIR -u CYBER_HARNESS_ROOT "${SCRATCH}/test_concept_miner_wiring"
run prefix    120 "${SCRATCH}/test_prefix_cache_eviction"
run wiring    120 "${SCRATCH}/test_wiring_conformance"
run mps        60 "${SCRATCH}/test_frontier_mps_kv_seam"

echo "== exact check assertions =="
check_log() { # file pattern description
    if ! grep -qE "$2" "$1"; then
        echo "FAIL expectation: $3 (missing /$2/ in $1)" >&2
        fail=1
    else
        echo "PASS expectation: $3"
    fi
}
check_log "${SCRATCH}/run_assurance.log" "Summary: 27 passed, 0 failed\." "assurance 27/0"
check_log "${SCRATCH}/run_tunables.log"  "ALL TUNABLES CHECKS PASSED" "tunables all passed"
if [[ "$(grep -c '^ok ' "${SCRATCH}/run_tunables.log")" != "162" ]] ||
   [[ "$(grep -c '^FAIL ' "${SCRATCH}/run_tunables.log")" != "0" ]]; then
    echo "FAIL expectation: tunables 162 ok / 0 fail" >&2; fail=1
else
    echo "PASS expectation: tunables 162 ok / 0 fail"
fi
check_log "${SCRATCH}/run_plan40.log" "plan40_manifest tests: 352 checks, 0 failures" "plan40 352/0"
if grep -q "SKIP live_local_bench" "${SCRATCH}/run_plan40.log"; then
    echo "FAIL expectation: plan40 live_local_bench checks were skipped" >&2; fail=1
else
    echo "PASS expectation: plan40 live_local_bench --check-manifest exercised"
fi
check_log "${SCRATCH}/run_concept.log" "PASS test_concept_miner_wiring \(82 checks\)" "concept_miner 82 checks"
check_log "${SCRATCH}/run_prefix.log"  "prefix cache eviction: all [0-9]+ checks passed" "prefix cache all checks"
check_log "${SCRATCH}/run_wiring.log"  "test_wiring_conformance: 265 passed, 0 failed" "wiring conformance 265/0"
check_log "${SCRATCH}/run_mps.log"     "72 checks, 0 failures" "frontier mps_kv_seam 72/0"

# Prefix fixture timing bound (reduced fixture should finish in seconds, not 456 s).
prefix_elapsed_ms=$(sed -n 's/.*elapsed_ms=\([0-9][0-9]*\).*/\1/p' "${SCRATCH}/run_prefix.log" | tail -1)
if [[ -n "${prefix_elapsed_ms}" ]] && (( prefix_elapsed_ms < 120000 )); then
    echo "PASS expectation: prefix reduced fixture bounded (${prefix_elapsed_ms} ms)"
else
    echo "FAIL expectation: prefix reduced fixture bounded (${prefix_elapsed_ms:-NODATA} ms)" >&2; fail=1
fi

if (( fail != 0 )); then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"
