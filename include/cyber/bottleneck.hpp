#pragma once

/* ============================================================================
 * Bottleneck-first diagnosis (invention / tournament loop input).
 *
 * A vague ask ("make it advanced") is turned into a concrete, measurable
 * ceiling: the workload is profiled on this host, the limiting resource is
 * classified from measured ratios against documented thresholds, and the
 * report carries the evidence, the ceilings and the next experiments that
 * would discriminate between competing explanations.
 *
 * Honesty rules (same contract as the rest of the harness):
 *   - every number is MEASURED or typed NODATA; no counter is fabricated;
 *   - the PMU counters are claimed only when perf_event_open actually
 *     succeeded and the counter was read;
 *   - too few repeats or no decisive measurement yields Unknown/NoData with
 *     the reason, never a guessed class;
 *   - `sha256` binds the *diagnosis* (identity, class, typed absence and the
 *     experiment set), not the noisy timing numbers, so it is reproducible.
 *
 * Thresholds are documented next to their use in src/control/bottleneck.cpp.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::diag {

enum class BottleneckClass : uint8_t {
    MemoryBound = 0,
    ComputeBound,
    CacheBound,
    LatencyBound,
    AllocationBound,
    LockContention,
    Unknown,
    NoData,
    /* Appended so every pre-existing enumerator keeps its value. */
    BranchBound,
    FrontendBound
};

const char* bottleneck_class_name(BottleneckClass cls) noexcept;

/* Experiment taxonomy. Every next experiment is mapped to one kind so the
 * invention loop can route it: repair an existing mechanism, narrow the
 * search, build a new oracle, open a new axis, simulate, or audit a claim. */
enum class ExperimentKind : uint8_t {
    Repair = 0,
    Narrow,
    NewOracle,
    NewAxis,
    Simulation,
    Audit
};

const char* experiment_kind_name(ExperimentKind kind) noexcept;

struct WorkloadSpec {
    std::string           name;
    std::function<void()> run;
    std::string           source_file;
    std::string           symbol;
    size_t                working_set_bytes = 0;
    uint64_t              expected_ops      = 0;
    /* Optional: allocations performed by one run, as reported by the
     * workload. Zero means "not reported" (never assumed). */
    uint64_t              allocation_count  = 0;
};

struct BottleneckReport {
    BottleneckClass          cls = BottleneckClass::NoData;
    double                   confidence = 0.0;
    std::vector<std::string>  evidence;
    std::vector<std::string>  ceilings;
    std::vector<std::string>  next_experiments;
    std::string              nodata;
    std::string              sha256;

    /* Measured summary for downstream consumers. Excluded from sha256: it is
     * noisy by nature. Zero / empty means the metric was not measured. */
    double   wall_seconds        = 0.0;
    double   cpu_seconds         = 0.0;
    double   ops_per_second      = 0.0;
    double   gbps                = 0.0;
    double   arithmetic_intensity = 0.0;
    double   machine_balance     = 0.0;
    double   ipc                 = 0.0;
    uint32_t cache_level         = 0;
};

BottleneckReport diagnose(const WorkloadSpec& spec, int repeats = 5);

/* =========================================================================
 * Pure PMU classification (injected counters, synthetic or measured)
 *
 * Every counter is optional: absent is typed absence, never a zero, while a
 * measured zero is still a measurement. Classification is a documented MODEL
 * over the counters that are present and requires IPC (cycles AND
 * instructions); without them the verdict is NODATA:pmu-unavailable, never a
 * guessed class. Wall-clock time alone is refused as insufficient evidence.
 * ========================================================================= */

struct PmuCounters {
    std::optional<uint64_t> cycles;
    std::optional<uint64_t> instructions;
    std::optional<uint64_t> cache_references;
    std::optional<uint64_t> cache_misses;        // LLC misses
    std::optional<uint64_t> branch_instructions;
    std::optional<uint64_t> branch_misses;
    std::optional<uint64_t> frontend_stalls;
};

/* A wall-clock-only observation. A distinct type so it can never be mistaken
 * for a counter set: time says *that* a workload is slow, not *why*. */
struct WallClockOnly {
    double wall_seconds = 0.0;
};

/* Documented thresholds (rationale next to their use in bottleneck.cpp). */
inline constexpr double kPmuMemoryMissRate          = 0.20;
inline constexpr double kPmuBranchMissRate          = 0.10;
inline constexpr double kPmuComputeIpc              = 1.5;
inline constexpr double kPmuFrontendIpc             = 0.8;
inline constexpr double kPmuFrontendStallFraction   = 0.30;

/* Derived rates. A field is available only when both of its counters were
 * supplied and the denominator is non-zero; unavailable rates keep 0.0 and
 * are announced by their `have_*` flag (never a fabricated zero). */
struct PmuRates {
    bool   have_ipc                     = false;
    bool   have_cache_miss_rate         = false;
    bool   have_branch_miss_rate        = false;
    bool   have_frontend_stall_fraction = false;
    double ipc                     = 0.0;
    double cache_miss_rate         = 0.0;
    double branch_miss_rate        = 0.0;
    double frontend_stall_fraction = 0.0;
};

PmuRates derive_pmu_rates(const PmuCounters& counters) noexcept;

/* Classifies a counter set. Returns NoData with "NODATA:pmu-unavailable" when
 * the counters needed for IPC are absent, and NoData with
 * "NODATA:insufficient-evidence:wall-clock-only" for a time-only sample. */
BottleneckReport classify_pmu(const PmuCounters& counters, std::string name = {});
BottleneckReport classify_pmu(const WallClockOnly& sample, std::string name = {});

} // namespace cyber::diag
