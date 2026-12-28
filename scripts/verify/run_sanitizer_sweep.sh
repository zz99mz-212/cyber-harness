#!/usr/bin/env bash
# run_sanitizer_sweep.sh - bounded ASan+UBSan / TSan test sweep (Plan 30 G02).
#
# Builds the sanitizer tree into a PRIVATE build dir (never the shared build/),
# runs each produced test binary one at a time with the sanitizer options and a
# per-binary timeout, and writes a per-binary JSON summary. Builds are long-running
# work and go through scripts/verify/mem_capped.sh at -j<=4. ASan RUNS are NOT
# capped with a virtual-memory limit (ASan reserves a huge shadow mapping and
# aborts under `ulimit -v`): they run uncapped with
# ASAN_OPTIONS=hard_rss_limit_mb=4096 and the real peak RSS is recorded.
#
# The environment matches `make test`, not just the TEST_BINS list:
#   * the sibling binaries the tests spawn (cyber, cyberd, cyber-mcp) and the
#     rt audit preload are built into the same private BUILD_DIR, so
#     tests/harness_bin.hpp resolves them beside the test executable;
#   * test_cyberui_rt runs with LD_PRELOAD=$(BUILD_DIR)/librt_audit_preload.so
#     (the Makefile's rule) in the ASan lane;
#   * BUILD_DIR/include is a symlink to the source include tree, so
#     target_oracle's generated-driver fallback resolves cyber/verifier.hpp
#     from the directory holding the harness library;
#   * each binary runs under /usr/bin/time (when present) in BOTH lanes, so the
#     peak RSS is recorded for TSan too and the 4 GB cap is enforceable there
#     (TSAN_OPTIONS also carries hard_rss_limit_mb=4096).
#
# TSan lane specifics:
#   * RUNS are uncapped too (TSan reserves a huge shadow address space and
#     aborts under `ulimit -v`); the child is started with RLIMIT_AS lifted.
#   * setarch <arch> -R disables ASLR, which this host's TSan needs for its
#     fixed shadow mapping ("FATAL: unexpected memory mapping" otherwise).
#   * TSAN_OPTIONS carries suppressions=<root>/tests/tsan.supp. That file only
#     names EXTERNAL libraries (currently libz3.so.4) and is cut-wired against a
#     deliberate harness race and a harness mutex misuse.
#   * test_cyberui_rt needs LD_PRELOAD=librt_audit_preload.so (staged into the
#     private build dir like every other sibling). A malloc interposer loaded
#     before TSan is initialised cannot coexist with TSan (the loader calls the
#     shim malloc while TSan's __tls_get_addr interceptor is still
#     bootstrapping), so under TSan the target is a typed
#     NODATA:tsan-ld-preload-incompatible, never a FAIL and never dropped; the
#     ASan lane and the native lane still run the rt audit with the preload.
#
# Usage:
#   scripts/verify/run_sanitizer_sweep.sh [options]
#
# Options:
#   --tsan                 TSan lane instead of ASan+UBSan (private build/san_tsan).
#   --only <csv>           Only binaries whose basename matches one of the comma
#                          separated substrings (e.g. --only test_core,test_engineering_pool).
#   --only-exact <csv>     Only binaries whose basename exactly equals one of the
#                          comma separated names (used to shard a full sweep safely).
#   --timeout <secs>       Per-binary wall-clock timeout (default 180).
#   --jobs <n>             Build parallelism, clamped to 1..4 (default 4).
#   --extra-cxxflags <f>   Extra flags appended to the sanitizer CXXFLAGS (recorded
#                          in the summary; use only to waive unrelated -Werror
#                          noise, never to hide a sanitizer finding).
#   --tag <tag>            Private build dir becomes build/san_<tag> (default asan|tsan).
#   --build-dir <dir>      Override the private build dir entirely (e.g. a scratch path).
#   --json <path>          Summary path (default /tmp/opencode/p30sansweep_<tag>/summary.json).
#   --build-only           Build the selected binaries and stop.
#   --no-build             Reuse an existing private build dir; run only.
#   --list                 Print the selected binaries and exit.
#   --self-test            Prove the classifier with four tiny fixtures in scratch:
#                          clean -> PASS, non-zero -> FAIL, hanging -> TIMED_OUT,
#                          ASan heap-overflow -> FAIL with the ASan excerpt captured.
#                          Uses the ASan+UBSan flags read from the Makefile; cannot
#                          be combined with --tsan.
#   -h | --help            This text.
#
# Semantics (one `status` per binary, in the JSON `results` array):
#   * rc==0                                -> PASS
#   * rc==124, or rc==137 after the timeout -> TIMED_OUT (never a pass)
#   * hard/soft RSS limit message, sanitizer OOM / failed mmap, or rc==137
#     before the timeout (OOM kill)        -> MEMORY_CAP (NODATA:memory-cap); the
#                                             binary is recorded and the sweep
#                                             continues, exit code 4. A cap hit is
#                                             NOT a failure.
#   * TSan + an LD_PRELOAD-only target    -> NODATA:tsan-ld-preload-incompatible
#     (test_cyberui_rt)                      (recorded, not run, not dropped).
#   * any other non-zero rc                -> FAIL, with the sanitizer report excerpt.
#
# The test set is the Makefile's TEST_BINS (the same set `make test` runs); no
# binary list is hardcoded here. The fuzz harness and the roofline benchmark are
# not part of TEST_BINS because they have no pass/fail semantics.
#
# Exit codes: 0 all passed | 1 failures or timeouts | 3 build failed |
#             4 NODATA (memory-cap or a typed extern incompatibility) | 2 usage.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

MODE="asan"
TAG=""
ONLY=""
ONLY_EXACT=""
TIMEOUT=180
JOBS=4
EXTRA_CXXFLAGS=""
JSON_PATH=""
BUILD_ONLY=0
NO_BUILD=0
LIST_ONLY=0
SELF_TEST=0
BUILD_DIR_OVERRIDE=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --tsan)        MODE="tsan" ;;
    --only)        ONLY="${2:?--only needs a value}"; shift ;;
    --only-exact)  ONLY_EXACT="${2:?--only-exact needs a value}"; shift ;;
    --timeout)     TIMEOUT="${2:?--timeout needs a value}"; shift ;;
    --jobs)        JOBS="${2:?--jobs needs a value}"; shift ;;
    --extra-cxxflags) EXTRA_CXXFLAGS="${2:?--extra-cxxflags needs a value}"; shift ;;
    --tag)         TAG="${2:?--tag needs a value}"; shift ;;
    --build-dir)   BUILD_DIR_OVERRIDE="${2:?--build-dir needs a value}"; shift ;;
    --json)        JSON_PATH="${2:?--json needs a value}"; shift ;;
    --build-only)  BUILD_ONLY=1 ;;
    --no-build)    NO_BUILD=1 ;;
    --list)        LIST_ONLY=1 ;;
    --self-test)   SELF_TEST=1 ;;
    -h|--help)     sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "run_sanitizer_sweep: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

[ -n "$TAG" ] || TAG="$MODE"
case "$JOBS" in ''|*[!0-9]*) echo "run_sanitizer_sweep: --jobs must be an integer" >&2; exit 2 ;; esac
[ "$JOBS" -ge 1 ] || JOBS=1
[ "$JOBS" -le 4 ] || JOBS=4
case "$TIMEOUT" in ''|*[!0-9]*) echo "run_sanitizer_sweep: --timeout must be an integer" >&2; exit 2 ;; esac
if [ "$SELF_TEST" -eq 1 ] && [ "$MODE" = "tsan" ]; then
  echo "run_sanitizer_sweep: --self-test proves the ASan classifier; do not combine it with --tsan" >&2
  exit 2
fi

BUILD_DIR="build/san_${TAG}"
[ -n "$BUILD_DIR_OVERRIDE" ] && BUILD_DIR="$BUILD_DIR_OVERRIDE"
SCRATCH="/tmp/opencode/p30sansweep_${TAG}"
RUN_LOGS="$SCRATCH/runs"
mkdir -p "$SCRATCH" "$RUN_LOGS"
[ -n "$JSON_PATH" ] || JSON_PATH="$SCRATCH/summary.json"

if [ "$MODE" = "tsan" ]; then
  SAN_LABEL="tsan"
else
  SAN_LABEL="asan+ubsan"
fi

# ---------------------------------------------------------------------------
# Read the exact make variables (flags, TEST_BINS) so the script never
# duplicates or drifts from the Makefile.
# ---------------------------------------------------------------------------
VARS_MK="$SCRATCH/print_vars.mk"
cat > "$VARS_MK" <<'MK'
include Makefile
print-vars:
	@printf 'TEST_BINS=%s\n' '$(TEST_BINS)'
	@printf 'ASAN_CXXFLAGS=%s\n' '$(ASAN_CXXFLAGS)'
	@printf 'ASAN_LDFLAGS=%s\n' '$(ASAN_LDFLAGS)'
	@printf 'TSAN_CXXFLAGS=%s\n' '$(TSAN_CXXFLAGS)'
	@printf 'TSAN_LDFLAGS=%s\n' '$(TSAN_LDFLAGS)'
	@printf 'SQLITE_LIB_DIR=%s\n' '$(SQLITE_LIB_DIR)'
MK

TEST_BINS="" ASAN_CXXFLAGS="" ASAN_LDFLAGS="" TSAN_CXXFLAGS="" TSAN_LDFLAGS="" SQLITE_LIB_DIR=""
while IFS='=' read -r key val; do
  case "$key" in
    TEST_BINS)     TEST_BINS="$val" ;;
    ASAN_CXXFLAGS) ASAN_CXXFLAGS="$val" ;;
    ASAN_LDFLAGS)  ASAN_LDFLAGS="$val" ;;
    TSAN_CXXFLAGS) TSAN_CXXFLAGS="$val" ;;
    TSAN_LDFLAGS)  TSAN_LDFLAGS="$val" ;;
    SQLITE_LIB_DIR) SQLITE_LIB_DIR="$val" ;;
  esac
done < <(make -s --no-print-directory -f "$VARS_MK" BUILD_DIR="$BUILD_DIR" print-vars) || {
  echo "run_sanitizer_sweep: could not read Makefile variables" >&2
  exit 3
}

if [ "$MODE" = "tsan" ]; then
  SAN_CXXFLAGS="$TSAN_CXXFLAGS"
  SAN_LDFLAGS="$TSAN_LDFLAGS"
else
  SAN_CXXFLAGS="$ASAN_CXXFLAGS"
  SAN_LDFLAGS="$ASAN_LDFLAGS"
fi
[ -n "$EXTRA_CXXFLAGS" ] && SAN_CXXFLAGS="$SAN_CXXFLAGS $EXTRA_CXXFLAGS"

# Runtime TSan options. Suppressions are external-library-only (tests/tsan.supp).
# hard_rss_limit_mb makes the same 4 GB cap the ASan lane gets from
# ASAN_OPTIONS enforceable here; the abort message is classified MEMORY_CAP by
# log_has_cap.
TSAN_RUN_OPTIONS="halt_on_error=1:second_deadlock_stack=1:hard_rss_limit_mb=4096"
if [ "$MODE" = "tsan" ] && [ -f "$ROOT/tests/tsan.supp" ]; then
  TSAN_RUN_OPTIONS="suppressions=$ROOT/tests/tsan.supp:$TSAN_RUN_OPTIONS"
fi
# LSan suppressions are external-library-only (tests/lsan.supp), matching the
# tsan.supp law: no harness frame may appear there.
LSAN_RUN_OPTIONS=""
if [ "$MODE" != "tsan" ] && [ -f "$ROOT/tests/lsan.supp" ]; then
  LSAN_RUN_OPTIONS="suppressions=$ROOT/tests/lsan.supp"
fi

# A test that spawns a shipped harness child (cyber-mcp/cyberd) also spawns
# the child's live-KG startup guard: CYBER_LATTICE_REPLAY_MAX_MIB defaults to
# 192 MiB of process RSS.  Instrumentation alone puts a trivial sanitized
# process near 700 MiB, so the guard would measure the sanitizer and refuse
# startup, turning every MCP-spawning test into a slow NODATA path (measured:
# test_mcp_and_chat and test_capability exceeded a 120 s timeout; with this
# allowance they pass in 88 s / 102 s).  Give the child a finite sanitizer
# allowance equal to the 4 GB hard RSS cap already enforced below, unless the
# caller or the test set its own value.  The native lane keeps the 192 MiB
# default and an explicit value always wins.
export CYBER_LATTICE_REPLAY_MAX_MIB="${CYBER_LATTICE_REPLAY_MAX_MIB:-4096}"

# Under a sanitizer the shipped `cyber self-check` auto-enables the tier-A
# in-process libllama canary when a local GGUF exists; loading a real model via
# the external Vulkan/ggml backend is minutes-slow under ASan and leaks in
# libggml-vulkan (suppressed separately).  Point the canary at an absent GGUF
# so every self-check remains deterministic and bounded; tests that exercise
# the tier-A path supply their own explicit fixtures/absent paths.  Callers
# can override the variable.
export CYBER_LLAMA_CANARY_GGUF="${CYBER_LLAMA_CANARY_GGUF:-/nonexistent/cyber-sweep-tier-a.gguf}"

# ---------------------------------------------------------------------------
# Run/classify helpers, shared by the real sweep and --self-test.
# ---------------------------------------------------------------------------
now_ms() { date +%s%3N; }

log_has_cap() {
  # Deliberately narrow: only sanitizer-internal memory exhaustion counts as a
  # cap hit. A product's own "out of memory" message must stay a FAIL.
  grep -qE 'hard rss limit exhausted|soft rss limit exhausted|AddressSanitizer: allocator is out of memory|AddressSanitizer: out of memory|ERROR: Failed to mmap' "$1" 2>/dev/null
}

# classify <rc> <elapsed_ms> <timeout_secs> <log>
classify() {
  local rc="$1" ms="$2" tmo="$3" log="$4" limit_ms=$(( $3 * 1000 ))
  if [ "$rc" -eq 0 ]; then printf 'PASS'; return; fi
  if log_has_cap "$log"; then printf 'MEMORY_CAP'; return; fi
  if [ "$rc" -eq 124 ]; then printf 'TIMED_OUT'; return; fi
  if [ "$rc" -eq 137 ] && [ "$ms" -ge "$limit_ms" ]; then printf 'TIMED_OUT'; return; fi
  if [ "$rc" -eq 137 ]; then printf 'MEMORY_CAP'; return; fi
  printf 'FAIL'
}

# report_excerpt <log> <status> - the sanitizer report lines, single line, capped.
report_excerpt() {
  local log="$1" status="$2" out=""
  case "$status" in
    FAIL|MEMORY_CAP) ;;
    *) printf ''; return ;;
  esac
  out=$(grep -m3 -E \
    'ERROR: (AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer)|WARNING: (AddressSanitizer|ThreadSanitizer)|SUMMARY: (AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer|ThreadSanitizer)|runtime error:|AddressSanitizer:DEADLYSIGNAL|hard rss limit|soft rss limit|AddressSanitizer: allocator is out of memory|AddressSanitizer: out of memory|ERROR: Failed to mmap|\[FAIL\]|Assertion .* failed|terminate called' \
    "$log" 2>/dev/null | tr -d '\r' | sed -E 's/^==[0-9]+==//' | cut -c1-300 | paste -sd'|' -)
  if [ -z "$out" ]; then
    out=$(grep -m1 -v '^[[:space:]]*$' "$log" 2>/dev/null | tr -d '\r' | cut -c1-300)
  fi
  printf '%s' "$out"
}

# run_binary <bin> <log> <timeout_secs> [args...] -> RUN_RC RUN_MS RUN_STATUS
#                                                    RUN_EXCERPT RUN_PEAK_RSS_KB
# RUN_PRELOAD, when set, is exported as LD_PRELOAD for this run only (the rt
# audit trap for test_cyberui_rt, exactly as the Makefile injects it).
run_binary() {
  local bin="$1" log="$2" tmo="$3"; shift 3
  local start_ms rc rss_file="$log.rss" preload="${RUN_PRELOAD:-}"
  local asan_opts="hard_rss_limit_mb=4096:detect_leaks=1:halt_on_error=1"
  # A non-sanitizer LD_PRELOAD audit shim is loaded before the executable's
  # NEEDED libasan for test_cyberui_rt; allow that explicit order for the
  # preload target only (ASan still instruments the target).
  [ -n "$preload" ] && asan_opts="$asan_opts:verify_asan_link_order=0"
  start_ms=$(now_ms)
  rm -f "$rss_file"
  if [ "$MODE" = "tsan" ]; then
    # TSan reserves a huge shadow address space and aborts under `ulimit -v`,
    # so the run is uncapped (the TSan-lane OOM policy) and inherits no
    # RLIMIT_AS from a capped build shell. setarch -R disables ASLR, which this
    # host's TSan needs for its fixed shadow mapping. TSAN_OPTIONS carries the
    # external-library suppressions from tests/tsan.supp and the 4 GB RSS cap.
    # /usr/bin/time wraps the whole chain so peak RSS is recorded (never
    # NODATA:not-recorded) and a cap breach is visible.
    (
      ulimit -v unlimited 2>/dev/null || true
      [ -n "$preload" ] && export LD_PRELOAD="$preload"
      local -a chain=(timeout --signal=TERM --kill-after=5 "$tmo" "$bin" "$@")
      if command -v setarch >/dev/null 2>&1; then
        chain=(setarch "$(uname -m)" -R "${chain[@]}")
      fi
      if [ -x /usr/bin/time ]; then
        TSAN_OPTIONS="$TSAN_RUN_OPTIONS" /usr/bin/time -v -o "$rss_file" \
          "${chain[@]}" >"$log" 2>&1
      else
        TSAN_OPTIONS="$TSAN_RUN_OPTIONS" "${chain[@]}" >"$log" 2>&1
      fi
    )
    rc=$?
  elif [ -x /usr/bin/time ]; then
    # OOM POLICY: ASan cannot run under `ulimit -v` (its shadow reservation
    # aborts). Run uncapped, cap RSS inside ASan, and record the real peak RSS.
    (
      [ -n "$preload" ] && export LD_PRELOAD="$preload"
      ASAN_OPTIONS="$asan_opts" \
      LSAN_OPTIONS="$LSAN_RUN_OPTIONS" \
      UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
        /usr/bin/time -v -o "$rss_file" \
        timeout --signal=TERM --kill-after=5 "$tmo" "$bin" "$@" >"$log" 2>&1
    )
    rc=$?
  else
    (
      [ -n "$preload" ] && export LD_PRELOAD="$preload"
      ASAN_OPTIONS="$asan_opts" \
      LSAN_OPTIONS="$LSAN_RUN_OPTIONS" \
      UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
        timeout --signal=TERM --kill-after=5 "$tmo" "$bin" "$@" >"$log" 2>&1
    )
    rc=$?
  fi
  RUN_RC=$rc
  RUN_MS=$(( $(now_ms) - start_ms ))
  RUN_STATUS=$(classify "$rc" "$RUN_MS" "$tmo" "$log")
  RUN_EXCERPT=$(report_excerpt "$log" "$RUN_STATUS")
  RUN_PEAK_RSS_KB=""
  if [ -s "$rss_file" ]; then
    RUN_PEAK_RSS_KB=$(awk -F': ' '/Maximum resident set size/ {print $2}' "$rss_file" | tr -dc '0-9')
  fi
}

# ---------------------------------------------------------------------------
# --self-test: prove the classifier is non-vacuous with four tiny fixtures.
# ---------------------------------------------------------------------------
self_test() {
  local fixdir="$SCRATCH/selftest" tmo=3 name i fails=0
  mkdir -p "$fixdir"
  cat > "$fixdir/fixture_clean.cpp" <<'EOF'
int main() { return 0; }
EOF
  cat > "$fixdir/fixture_fail.cpp" <<'EOF'
#include <cstdio>
int main() { std::fprintf(stderr, "deliberate non-zero exit\n"); return 3; }
EOF
  cat > "$fixdir/fixture_hang.cpp" <<'EOF'
int main() { volatile unsigned long n = 0; for (;;) { n = n + 1; } }
EOF
  # A heap-use-after-free: ASan catches it, UBSan does not, and routing the
  # address through uintptr_t keeps GCC's -Wuse-after-free (part of -Wall) quiet.
  cat > "$fixdir/fixture_asan.cpp" <<'EOF'
#include <cstdint>
__attribute__((noinline)) void store_at(std::uintptr_t addr, int v) {
  *reinterpret_cast<int *>(addr) = v;
}
int main(int argc, char**) {
  int *p = new int[argc + 1];
  int r = p[argc];
  std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(p);
  delete[] p;
  store_at(addr, r + 1);
  return 0;
}
EOF

  for name in clean fail hang asan; do
    # shellcheck disable=SC2086
    g++ $SAN_CXXFLAGS -o "$fixdir/fixture_$name" "$fixdir/fixture_$name.cpp" $SAN_LDFLAGS \
      || { echo "run_sanitizer_sweep: self-test fixture build failed: $name" >&2; return 1; }
  done

  local names=(clean fail hang asan)
  local expect=(PASS FAIL TIMED_OUT FAIL)
  echo "run_sanitizer_sweep: self-test (timeout=${tmo}s, fixtures in $fixdir)"
  for i in 0 1 2 3; do
    run_binary "$fixdir/fixture_${names[$i]}" "$fixdir/${names[$i]}.log" "$tmo"
    local verdict="ok"
    if [ "$RUN_STATUS" != "${expect[$i]}" ]; then verdict="MISMATCH"; fails=$((fails + 1)); fi
    if [ "${names[$i]}" = "hang" ] && [ "$RUN_MS" -lt $(( (tmo - 1) * 1000 )) ]; then
      verdict="MISMATCH(too-fast)"; fails=$((fails + 1))
    fi
    if [ "${names[$i]}" = "asan" ] && ! printf '%s' "$RUN_EXCERPT" | grep -q 'AddressSanitizer'; then
      verdict="MISMATCH(no-asan-excerpt)"; fails=$((fails + 1))
    fi
    printf '  %-6s rc=%-3s status=%-10s expected=%-10s duration_ms=%-6s peak_rss_kb=%-8s %s\n' \
      "${names[$i]}" "$RUN_RC" "$RUN_STATUS" "${expect[$i]}" "$RUN_MS" "${RUN_PEAK_RSS_KB:-?}" "$verdict"
    if [ -n "$RUN_EXCERPT" ]; then printf '         excerpt: %s\n' "$RUN_EXCERPT"; fi
  done
  if [ "$fails" -ne 0 ]; then
    echo "run_sanitizer_sweep: self-test FAILED ($fails check(s))" >&2
    return 1
  fi
  echo "run_sanitizer_sweep: self-test PASSED (4/4: PASS, FAIL, TIMED_OUT, FAIL+ASan excerpt)"
  return 0
}

if [ "$SELF_TEST" -eq 1 ]; then
  self_test
  exit $?
fi

# ---------------------------------------------------------------------------
# Select binaries (TEST_BINS already carries the BUILD_DIR prefix).
# ---------------------------------------------------------------------------
SELECTED=()
for t in $TEST_BINS; do
  base="${t##*/}"
  keep=1
  if [ -n "$ONLY" ]; then
    keep=0
    IFS=',' read -r -a toks <<< "$ONLY"
    for tok in "${toks[@]}"; do
      [ -n "$tok" ] || continue
      case "$base" in *"$tok"*) keep=1; break ;; esac
    done
  fi
  if [ -n "$ONLY_EXACT" ]; then
    keep=0
    IFS=',' read -r -a toks <<< "$ONLY_EXACT"
    for tok in "${toks[@]}"; do
      [ -n "$tok" ] || continue
      if [ "$base" = "$tok" ]; then keep=1; break; fi
    done
  fi
  [ "$keep" -eq 1 ] && SELECTED+=("$base")
done

if [ "${#SELECTED[@]}" -eq 0 ]; then
  echo "run_sanitizer_sweep: --only '${ONLY}' matched no TEST_BINS" >&2
  exit 2
fi

if [ "$LIST_ONLY" -eq 1 ]; then
  printf '%s\n' "${SELECTED[@]}"
  exit 0
fi

echo "run_sanitizer_sweep: mode=$SAN_LABEL build_dir=$BUILD_DIR binaries=${#SELECTED[@]} timeout=${TIMEOUT}s jobs=$JOBS"

# ---------------------------------------------------------------------------
# JSON helpers (no jq dependency).
# ---------------------------------------------------------------------------
json_escape() {
  sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' -e 's/\r/\\r/g' \
      -e 's/\x1b/\\u001b/g' | tr -d '\000-\010\013\014\016-\037'
}

json_str_array() {
  local first=1 item
  printf '['
  for item in "$@"; do
    [ -n "$item" ] || continue
    [ "$first" -eq 1 ] || printf ', '
    first=0
    printf '"%s"' "$(printf '%s' "$item" | json_escape)"
  done
  printf ']'
}

json_results() {
  local first=1 entry
  printf '['
  for entry in "${RESULT_JSON[@]:-}"; do
    [ -n "$entry" ] || continue
    [ "$first" -eq 1 ] || printf ', '
    first=0
    printf '%s' "$entry"
  done
  printf ']'
}

# json_result <binary> <rc|null> <status> <duration_ms> <excerpt> <peak_rss_kb>
json_result() {
  local bin="$1" rc="$2" status="$3" ms="$4" excerpt="$5" peak="$6" rc_json
  [ "$rc" = "null" ] && rc_json="null" || rc_json="$rc"
  [ -n "$peak" ] || peak="null"
  printf '{"binary": "%s", "rc": %s, "status": "%s", "duration_ms": %s, "asan_report_excerpt": "%s", "peak_rss_kb": %s}' \
    "$(printf '%s' "$bin" | json_escape)" "$rc_json" "$status" "$ms" \
    "$(printf '%s' "$excerpt" | json_escape)" "$peak"
}

write_summary() {
  local status="$1" phase="${2:-run}" build_rc="${3:-}"
  {
    printf '{\n'
    printf '  "mode": "%s",\n' "$SAN_LABEL"
    printf '  "build_dir": "%s",\n' "$BUILD_DIR"
    printf '  "generated_at": "%s",\n' "$(date -Is)"
    printf '  "timeout_secs": %s,\n' "$TIMEOUT"
    printf '  "extra_cxxflags": "%s",\n' "$(printf '%s' "$EXTRA_CXXFLAGS" | json_escape)"
    printf '  "phase": "%s",\n' "$phase"
    [ -n "$build_rc" ] && printf '  "build_rc": %s,\n' "$build_rc"
    printf '  "status": "%s",\n' "$status"
    printf '  "total": %s,\n' "$TOTAL"
    printf '  "passed": %s,\n' "$PASSED"
    printf '  "failed": %s,\n' "$FAILED"
    printf '  "timed_out": %s,\n' "$TIMED_OUT"
    printf '  "cap_hits": %s,\n' "$CAP_HITS"
    printf '  "nodata": %s,\n' "${NODATA:-0}"
    printf '  "skipped": %s,\n' "$SKIPPED"
    printf '  "results": %s,\n' "$(json_results)"
    printf '  "timed_out_binaries": %s,\n' "$(json_str_array "${TIMED_OUT_BINS[@]:-}")"
    printf '  "cap_hit_binaries": %s,\n' "$(json_str_array "${CAP_HIT_BINS[@]:-}")"
    printf '  "nodata_binaries": %s,\n' "$(json_str_array "${NODATA_BINS[@]:-}")"
    printf '  "skipped_binaries": %s\n' "$(json_str_array "${SKIPPED_BINS[@]:-}")"
    printf '}\n'
  } > "$JSON_PATH"
}

# ---------------------------------------------------------------------------
# Build phase (capped, private BUILD_DIR, -j<=4).
# ---------------------------------------------------------------------------
# The tests spawn shipped siblings from their own directory (tests/harness_bin.hpp)
# and test_cyberui_rt needs the preload; build all of them in the same private
# tree so the sweep environment matches `make test`.
SIBLING_TARGETS=(
  "$BUILD_DIR/cyber"
  "$BUILD_DIR/cyberd"
  "$BUILD_DIR/cyber-mcp"
  "$BUILD_DIR/librt_audit_preload.so"
)
TARGETS=()
for base in "${SELECTED[@]}"; do TARGETS+=("$BUILD_DIR/$base"); done
TARGETS+=("${SIBLING_TARGETS[@]}")

BUILD_RC=0
if [ "$NO_BUILD" -eq 0 ]; then
  BUILD_LOG="$SCRATCH/build_${TAG}.log"
  echo "run_sanitizer_sweep: building ${#TARGETS[@]} target(s) under the memory cap..."
  scripts/verify/mem_capped.sh make -j"$JOBS" BUILD_DIR="$BUILD_DIR" \
      CXXFLAGS="$SAN_CXXFLAGS" LDFLAGS="$SAN_LDFLAGS" "${TARGETS[@]}" \
      2>&1 | tee "$BUILD_LOG"
  BUILD_RC="${PIPESTATUS[0]}"
  if [ "$BUILD_RC" -eq 137 ]; then
    echo "run_sanitizer_sweep: NODATA:memory-cap (build killed at the memory cap)" >&2
    TOTAL=0 PASSED=0 FAILED=0 TIMED_OUT=0 CAP_HITS=0 SKIPPED=0
    RESULT_JSON=(); TIMED_OUT_BINS=(); CAP_HIT_BINS=(); SKIPPED_BINS=()
    write_summary "NODATA:memory-cap" "build" "$BUILD_RC"
    echo "run_sanitizer_sweep: summary -> $JSON_PATH"
    exit 4
  elif [ "$BUILD_RC" -ne 0 ]; then
    echo "run_sanitizer_sweep: build FAILED (rc=$BUILD_RC); tail of $BUILD_LOG:" >&2
    tail -n 40 "$BUILD_LOG" >&2
    TOTAL=0 PASSED=0 FAILED=0 TIMED_OUT=0 CAP_HITS=0 SKIPPED=0
    RESULT_JSON=(); TIMED_OUT_BINS=(); CAP_HIT_BINS=(); SKIPPED_BINS=()
    write_summary "fail" "build" "$BUILD_RC"
    echo "run_sanitizer_sweep: summary -> $JSON_PATH"
    exit 3
  fi
else
  echo "run_sanitizer_sweep: --no-build, reusing $BUILD_DIR"
fi

if [ "$BUILD_ONLY" -eq 1 ]; then
  echo "run_sanitizer_sweep: build complete ($BUILD_DIR); --build-only, not running"
  exit 0
fi

# The generated oracle driver includes cyber/verifier.hpp and links
# libcyber_harness.so; when the caller supplies no -I, target_oracle falls back
# to the include tree beside the harness library. Point it at the source tree
# from the build directory (never clobber a real directory).
if [ -L "$BUILD_DIR/include" ] || [ ! -e "$BUILD_DIR/include" ]; then
  ln -sfn "$ROOT/include" "$BUILD_DIR/include"
else
  echo "run_sanitizer_sweep: $BUILD_DIR/include exists and is not a symlink; not staging it" >&2
fi

# The Makefile's native test rule injects the pinned SQLite directory through
# LD_LIBRARY_PATH because TEST_LDFLAGS strips the RPATH.  The sweep must do the
# same or sqlite-backed tests resolve the older system libsqlite3 and fail the
# pinned minimum-version guard (NODATA:sqlite-too-old).  This mirrors
# $(TEST_SQLITE_ENV) from the Makefile for both sanitizer lanes.
if [ -n "$SQLITE_LIB_DIR" ]; then
  export LD_LIBRARY_PATH="$SQLITE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

# ---------------------------------------------------------------------------
# Run phase: one binary at a time, sanitizer options, per-binary timeout.
# ---------------------------------------------------------------------------
TOTAL=0 PASSED=0 FAILED=0 TIMED_OUT=0 CAP_HITS=0 NODATA=0 SKIPPED=0
RESULT_JSON=(); TIMED_OUT_BINS=(); CAP_HIT_BINS=(); NODATA_BINS=(); SKIPPED_BINS=()
idx=0

for base in "${SELECTED[@]}"; do
  idx=$((idx + 1))
  TOTAL=$((TOTAL + 1))
  bin="$BUILD_DIR/$base"
  log="$RUN_LOGS/$base.log"
  if [ ! -x "$bin" ]; then
    FAILED=$((FAILED + 1))
    RESULT_JSON+=("$(json_result "$base" null FAIL 0 "binary not produced by build" "")")
    echo "[$idx] FAIL $base (missing binary $bin)" >&2
    continue
  fi

  # TSan cannot host an LD_PRELOAD malloc interposer: the loader reaches the
  # shim's malloc while TSan is still resolving its own interceptors, and TSan's
  # __tls_get_addr interceptor recurses back into that malloc (gdb:
  # ___interceptor___tls_get_addr <- shim malloc <- _dl_exception_create_format).
  # test_cyberui_rt exists only to exercise that preload, so under TSan it is a
  # typed NODATA: the target is recorded, not run, not dropped. The native lane
  # (make test) still runs the rt audit with LD_PRELOAD.
  if [ "$MODE" = "tsan" ] && [ "$base" = "test_cyberui_rt" ]; then
    NODATA=$((NODATA + 1)); NODATA_BINS+=("$base")
    RESULT_JSON+=("$(json_result "$base" null "NODATA:tsan-ld-preload-incompatible" 0 \
      "TSan cannot run an LD_PRELOAD malloc interposer; the native rt audit still runs in the native lane" "")")
    echo "[$idx] NODATA:tsan-ld-preload-incompatible $base (native rt audit unaffected)" >&2
    continue
  fi

  # The Makefile's test rule injects the rt audit trap for this target; the
  # trap is staged beside the test binary by the sibling build above.
  RUN_PRELOAD=""
  if [ "$base" = "test_cyberui_rt" ] && [ -f "$BUILD_DIR/librt_audit_preload.so" ]; then
    RUN_PRELOAD="$BUILD_DIR/librt_audit_preload.so"
  fi

  run_args=()
  case "$base" in
    bench_tost) run_args=(--bench crc32c_scalar --iters 8) ;;
  esac

  run_binary "$bin" "$log" "$TIMEOUT" "${run_args[@]}"
  RUN_PRELOAD=""

  case "$RUN_STATUS" in
    PASS)
      PASSED=$((PASSED + 1))
      echo "[$idx] PASS $base (${RUN_MS}ms)"
      ;;
    TIMED_OUT)
      TIMED_OUT=$((TIMED_OUT + 1)); TIMED_OUT_BINS+=("$base")
      echo "[$idx] TIMED_OUT $base (rc=$RUN_RC, ${RUN_MS}ms >= ${TIMEOUT}s)" >&2
      ;;
    MEMORY_CAP)
      CAP_HITS=$((CAP_HITS + 1)); CAP_HIT_BINS+=("$base")
      echo "[$idx] NODATA:memory-cap $base (rc=$RUN_RC): $RUN_EXCERPT" >&2
      ;;
    FAIL)
      FAILED=$((FAILED + 1))
      echo "[$idx] FAIL $base (rc=$RUN_RC): $RUN_EXCERPT" >&2
      ;;
  esac
  RESULT_JSON+=("$(json_result "$base" "$RUN_RC" "$RUN_STATUS" "$RUN_MS" "$RUN_EXCERPT" "$RUN_PEAK_RSS_KB")")
done

if [ "$CAP_HITS" -gt 0 ]; then
  status="NODATA:memory-cap"
elif [ "$FAILED" -gt 0 ] || [ "$TIMED_OUT" -gt 0 ]; then
  status="fail"
elif [ "$NODATA" -gt 0 ]; then
  status="NODATA:tsan-ld-preload-incompatible"
else
  status="pass"
fi

write_summary "$status" "run"

echo
echo "run_sanitizer_sweep: total=$TOTAL passed=$PASSED failed=$FAILED timed_out=$TIMED_OUT cap_hits=$CAP_HITS nodata=$NODATA skipped=$SKIPPED status=$status"
echo "run_sanitizer_sweep: summary -> $JSON_PATH"
echo "run_sanitizer_sweep: per-binary logs -> $RUN_LOGS"

case "$status" in
  pass) exit 0 ;;
  NODATA:*) exit 4 ;;
  *) exit 1 ;;
esac
