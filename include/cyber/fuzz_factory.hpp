#pragma once

/*
 * Adversarial red-team co-evolutionary fuzz factory (Plan 31 W15, REQ-31-44).
 *
 * run_coevo_fuzz_round() fuzzes one caller-supplied harness in-process under
 * ASan+UBSan with coverage guidance, shrinks every failing input, and returns a
 * deterministic receipt.  It is the coverage-guided half of the W15 state
 * machine:
 *
 *   TargetInspected -> HarnessSynthesized (U24 prop_fuzz_oracle)
 *     -> CalibrationCheck (U02 >= 0.67, passed in as u02_calibration_power)
 *     -> CoverageGuidedFuzzRound -> DeltaShrinkWitness -> CorpusPromote
 *
 * Harness ABI: the harness translation unit defines
 *
 *     extern "C" int fuzz_target(const uint8_t* data, size_t size);
 *
 * returning 0 for success, 1..N for a property violation (N indexes
 * CoEvoFuzzConfig::property_names, i.e. code 1 is property_names[0]) and
 * letting memory errors abort under the sanitizers.  A U24-generated oracle
 * driver is not itself a harness (it owns main()); the caller wraps its checks
 * in a fuzz_target, or points the fuzzer at its own parser.
 *
 * Mechanism, all measured, nothing assumed:
 *   - the harness is compiled with -fsanitize=address,undefined and
 *     -fsanitize-coverage=trace-pc,trace-cmp (GCC) into an instrumented
 *     object; the runner is compiled without coverage so its callbacks are
 *     not instrumented themselves;
 *   - each execution forks a child that runs fuzz_target once; the parent
 *     owns the deterministic mutation RNG, the corpus and the edge map, so
 *     results never depend on scheduler order;
 *   - the edge map is an AFL-style (pc ^ prev_pc) bitmap in shared memory, and
 *     comparison operands feed a Redqueen-lite value dictionary;
 *   - any failing input is delta-shrunk (chunk removal then byte zeroing)
 *     while the same failure class reproduces, then replayed shrink_replays
 *     times; reproduces_deterministically is that measured result.
 *
 * Determinism: for a fixed harness, seed, budget and replay count, the
 * counterexample bytes, the counters and receipt_sha256 are identical across
 * runs.  A run that hits max_time_ms stops early (time_capped) and is then
 * only as reproducible as its exec count; the receipt records time_capped
 * rather than pretending the run was stable.
 *
 * Budget honesty: a fuzz "pass" with zero executions is NODATA, never a
 * convergence.  budget_execs == 0 refuses the round with
 * NODATA:zero-exec-budget, and a runner that reports no executions (or no
 * instrumented edge, i.e. the target never ran) yields NODATA:no-executions /
 * NODATA:no-coverage.  An unrunnable target is NODATA:<build-stage>, never
 * CoEvoConverged.  When the sanitizer itself cannot start because its shadow
 * reservation does not fit a finite RLIMIT_AS (e.g. `ulimit -v`), the round is
 * NODATA:asan-unavailable-under-rlimit-as: the caller may retry with
 * require_asan_ubsan == false, and the memory-safety leg is then only as good
 * as the target's own hardening.
 */

#include <cstdint>
#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace cyber::metrology {

struct ShrunkCounterexample {
    std::vector<uint8_t> bytes;
    std::string violated_property;  // "BoundsNoUb" for a memory error, else a property name
    bool reproduces_deterministically = false;
    /* Extensions. */
    size_t original_size = 0;
    int failure_code = 0;          // raw exit code (or 128+signal)
    std::string failure_class;     // "asan" | "ubsan" | "signal:<n>" | "property:<n>"
    uint64_t execs_to_find = 0;
    std::string sha256;            // digest of the bytes
};

struct CoEvoFuzzConfig {
    std::string target_symbol_uid;
    uint64_t budget_execs = 50000;
    uint64_t max_time_ms = 15000;
    uint64_t seed = 0x5eedc0deULL;
    bool require_asan_ubsan = true;
    std::string corpus_dir;

    /* Extensions. */
    /* Harness TU (relative to the workspace root) that defines fuzz_target. */
    std::string harness_cpp;
    /* Exit code i (1-based) names property_names[i-1]. */
    std::vector<std::string> property_names;
    /* Scratch directory; empty => /tmp/opencode/p31l84_fuzz/<uid>-<hash>. */
    std::string work_dir;
    std::string compiler = "g++";
    std::string extra_cxxflags;
    std::string extra_ldflags;
    /* Extra seed inputs read into the initial corpus. */
    std::vector<std::string> extra_seed_files;
    /* How many times a minimized input is replayed to prove reproduction. */
    uint32_t shrink_replays = 3;
    /* U02 gate from the property oracle.  A negative value means the gate was
     * not supplied; a value below kPropertyOraclePowerFloor refuses the round
     * with NODATA:prop-oracle-not-admitted. */
    double u02_calibration_power = -1.0;
};

struct CoEvoFuzzReceipt {
    uint64_t execs_run = 0;
    uint64_t edges_covered = 0;
    uint64_t new_corpus_seeds = 0;
    std::vector<ShrunkCounterexample> counterexamples;
    std::string verdict;
    std::string receipt_sha256;

    /* Extensions. */
    bool time_capped = false;
    uint64_t corpus_size = 0;
    std::string harness_sha256;
    std::string target_symbol_uid;
    std::string work_dir;
    std::string nodata_reason;
    /* Retained compiler output when a build stage (harness, runner or link)
     * failed: the path of the build.log under work_dir.  Empty when every
     * stage built.  A NODATA:<stage>-failed verdict always carries this path
     * so the failure is diagnosable after the fact instead of being an
     * anonymous verdict. */
    std::string build_log_path;
};

CoEvoFuzzReceipt run_coevo_fuzz_round(const CoEvoFuzzConfig& config,
                                      const std::filesystem::path& wt_root);

} // namespace cyber::metrology
