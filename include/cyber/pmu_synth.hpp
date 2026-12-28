#pragma once

/* ============================================================================
 * W21 - Hardware-PMU microarchitecture-guided kernel auto-synthesizer.
 *
 * Plan 31 §7.8, lane P31-L12.6, REQ-31-50.  Stacks on U30 (PMU feedback),
 * U19 (zero-alloc), U03 (e-graph) and the `tess-dagsched` loss graveyard.
 *
 * Purpose
 * -------
 * Close the loop between measured hardware counters and kernel generation:
 *
 *   PmuProfileBaseline -> MicroArchBottleneckClassify
 *     -> CandidateKernelSynthesize (hook)
 *     -> ScalarBitParityAndZeroAllocCheck
 *     -> PairedPmuAndTostGate
 *     -> PromoteOrGraveyard
 *
 * The counters are *injected*: this lane never calls perf_event_open itself.
 * A measured `cyber::hw::PmuCounterSnapshot` from include/cyber/pmu_feedback.hpp
 * is accepted as a real classifier input through `counters_from_snapshot()` /
 * `classify_bottleneck(const PmuCounterSnapshot&)` (the header only needs the
 * snapshot type; the PMU syscall code stays in pmu_feedback.cpp).  Every
 * counter is a `std::optional<std::uint64_t>`, so an absent counter is typed
 * absence and a measured zero is still a measurement.  A derived rate returns
 * `std::nullopt` when its source counter is absent - it is NEVER 0.0.  The
 * same rule governs the receipt: on NODATA every measurement field is NaN
 * (`kNoMeasurement`), never 0.0, so a caller cannot mistake "not measured"
 * for "measured zero misses".
 *
 * Classification is a documented MODEL over the counters that are present
 * (generic perf events are not Intel TOPDOWN.* or AMD slots).  Precedence:
 * allocation events, LLC misses, branch misses, L1d misses, frontend stalls;
 * with no discriminating signal a high IPC is ALU-port saturation and a low
 * IPC is a frontend/dependency stall, otherwise NoData.  A classification
 * never invents a counter: cycles and instructions are required, and each
 * class is only reachable through the counter named for it (except the two
 * IPC-only fallbacks, which are labelled as a model).
 *
 * Gates (all must hold to PROMOTE)
 * -------------------------------
 *   scalar bit parity      : candidate is bit-identical to the scalar oracle
 *   zero allocation        : measured heap allocations <= policy bound
 *   non-LTO %ymm audit     : disassembly audit passed (supplied, not re-run)
 *   paired TOST/Holm       : paired lower confidence bound on the speedup
 *                            gain is positive AND the "not worse by margin"
 *                            null is rejected at alpha
 *   pre-registered MDE     : speedup_ratio >= policy.min_speedup
 *   energy                 : joules_ratio <= max_joules_ratio when measured
 *
 * Graveyard: a candidate whose id is a retired `parity_only` mechanism
 * (include/cyber/parity_graveyard.hpp) is rejected as
 * `RED:graveyard-pattern-banned`.  The lookup is a hook so a caller may
 * supply its own ledger.
 *
 * Zero allocation: classification and gating allocate only the receipt's
 * strings (std::string fields required by the interface sketch); no counter,
 * sample or policy path allocates.
 * ========================================================================== */

#include "cyber/pmu_feedback.hpp"

#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::hw {

/* Typed absence for a double: NaN, never 0.0. */
inline constexpr double kNoMeasurement = std::numeric_limits<double>::quiet_NaN();

/* Static verdict tokens (string_view: allocation free, compares equal to the
 * literal). `kPmuSynthNoDataUnavailable` is the blocked-PMU verdict; it is
 * never replaced by a guessed bottleneck class. */
inline constexpr std::string_view kPmuSynthNoDataUnavailable   = "NODATA:pmu-unavailable";
inline constexpr std::string_view kPmuSynthNoDataInconclusive  = "NODATA:inconclusive-classification";

enum class MicroArchBottleneck : std::uint8_t {
    NoData = 0,
    L1dBound,
    LlcMemoryBound,
    BranchMispredictBound,
    FrontendBound,
    AluPortBound,
    AllocBound,
};

const char* micro_arch_bottleneck_name(MicroArchBottleneck bottleneck) noexcept;

/* Documented classification thresholds (per instruction unless stated). */
inline constexpr double kAllocEventsPerInstruction  = 0.01;
inline constexpr double kLlcMissPerInstruction      = 0.02;
inline constexpr double kBranchMispredictPerInstr   = 0.05;
inline constexpr double kL1dMissPerInstruction      = 0.05;
/* Frontend stall cycles as a fraction of cycles. */
inline constexpr double kFrontendStallFraction      = 0.20;
/* IPC-only model fallbacks. */
inline constexpr double kAluSaturatedIpc            = 2.0;
inline constexpr double kLowIpc                     = 0.5;

/* Injected counter set.  `alloc_events` comes from a malloc/new probe and
 * `energy_microjoules` from RAPL - neither is a perf event, both are optional
 * and both carry the same typed-absence contract. */
struct PmuCounters {
    std::optional<std::uint64_t> cycles;
    std::optional<std::uint64_t> instructions;
    std::optional<std::uint64_t> l1d_misses;
    std::optional<std::uint64_t> llc_misses;
    std::optional<std::uint64_t> branch_misses;
    std::optional<std::uint64_t> frontend_stalls;
    std::optional<std::uint64_t> alloc_events;
    std::optional<std::uint64_t> energy_microjoules;

    /* True when at least one counter is a real measurement. */
    bool measured_any() const noexcept {
        return cycles || instructions || l1d_misses || llc_misses ||
               branch_misses || frontend_stalls || alloc_events ||
               energy_microjoules;
    }
    /* True when the counters needed to form IPC are both present. */
    bool has_rate_counters() const noexcept { return cycles && instructions; }
};

/* Derived metrics.  Each returns nullopt - never 0.0 - when a source counter
 * is absent or the denominator is a measured zero (the rate is then
 * undefined, not zero). */
std::optional<double> ipc(const PmuCounters& counters) noexcept;
std::optional<double> l1d_miss_rate(const PmuCounters& counters) noexcept;
std::optional<double> llc_miss_rate(const PmuCounters& counters) noexcept;
std::optional<double> branch_miss_rate(const PmuCounters& counters) noexcept;
std::optional<double> frontend_stall_fraction(const PmuCounters& counters) noexcept;
std::optional<double> alloc_event_rate(const PmuCounters& counters) noexcept;

/* Documented MODEL classification; see the file header for precedence. */
MicroArchBottleneck classify_bottleneck(const PmuCounters& counters) noexcept;

/* -------------------------------------------------------------------------
 * Measured PMU snapshot adapter (U30 -> W21 wiring)
 *
 * A real hardware snapshot is a first-class classifier input: the five
 * measured counters are copied into PmuCounters and the same documented
 * classifier runs.  Fields with no perf source (frontend stalls, allocation
 * events, energy) stay typed absent - the adapter never invents them.
 *
 * A blocked snapshot (every counter nullopt) classifies as NoData and its
 * reason is kPmuSynthNoDataUnavailable - never a guessed class.  A snapshot
 * with counters but no discriminating signal is NoData with
 * kPmuSynthNoDataInconclusive.
 * ---------------------------------------------------------------------- */
PmuCounters counters_from_snapshot(const PmuCounterSnapshot& snapshot) noexcept;

/* instructions / cycles as an optional: nullopt when a source is absent or
 * cycles is a measured zero (undefined, not 0.0). */
std::optional<double> ipc(const PmuCounterSnapshot& snapshot) noexcept;

MicroArchBottleneck classify_bottleneck(const PmuCounterSnapshot& snapshot) noexcept;

/* Empty when a class was produced; otherwise the typed NODATA token. */
std::string_view bottleneck_nodata_reason(const PmuCounterSnapshot& snapshot) noexcept;

/* -------------------------------------------------------------------------
 * Kernel synthesis and gating
 * ---------------------------------------------------------------------- */

struct KernelSynthRequest {
    std::string         kernel_symbol;
    PmuCounters         baseline;
    /* Paired timing samples (ns) of the scalar baseline, same length as the
     * candidate's.  Empty means "not measured" - TOST then cannot pass. */
    std::vector<double> baseline_ns;
};

struct CandidateKernel {
    std::string          name;  // also the graveyard lookup id
    MicroArchBottleneck  aims_at{MicroArchBottleneck::NoData};
    PmuCounters          counters;
    std::vector<double>  candidate_ns;
    bool                 scalar_bit_parity_ok{false};
    bool                 non_lto_ymm_audit_ok{false};
    std::uint32_t        heap_allocs{0};
};

/* Candidate synthesis hook: deterministic function pointer so the hot path
 * cannot carry a capturing closure or hidden allocation.  nullopt is the
 * typed refusal (no candidate), never an empty candidate. */
using CandidateSynthFn = std::optional<CandidateKernel> (*)(const KernelSynthRequest&) noexcept;

/* Graveyard rejection hook: true when `pattern_id` is a banned mechanism. */
using GraveyardRejectFn = bool (*)(std::string_view pattern_id) noexcept;

/* Consults the compiled parity_only graveyard. */
bool default_graveyard_reject(std::string_view pattern_id) noexcept;

struct KernelSynthHooks {
    CandidateSynthFn synthesize{nullptr};
    GraveyardRejectFn is_banned{&default_graveyard_reject};
};

struct KernelSynthPolicy {
    /* Pre-registered minimum detectable speedup (MDE), ratio form. */
    double min_speedup{1.05};
    /* Equivalence margin for the non-inferiority half of the TOST gate,
     * relative to the baseline mean. */
    double tost_margin{0.05};
    double alpha{0.05};
    double max_joules_ratio{1.0};
    std::uint32_t max_heap_allocs{0};
    /* When true, an unmeasured joules ratio blocks promotion (NODATA). */
    bool require_energy_measurement{false};
    /* When true, the candidate must aim at the diagnosed bottleneck. */
    bool require_target_match{true};
};

struct KernelSynthReceipt {
    std::string kernel_symbol;
    MicroArchBottleneck diagnosed{MicroArchBottleneck::NoData};
    /* NaN when the corresponding counter set is absent.  The interface
     * sketch shows 0.0 defaults; 0.0 would violate "never 0.0 misses", so the
     * producer always writes kNoMeasurement for typed absence. */
    double baseline_ipc{kNoMeasurement};
    double candidate_ipc{kNoMeasurement};
    double baseline_llc_miss_rate{kNoMeasurement};
    double candidate_llc_miss_rate{kNoMeasurement};
    double speedup_ratio{kNoMeasurement};
    double joules_ratio{kNoMeasurement};
    bool scalar_bit_parity_ok{false};
    bool zero_alloc_ok{false};
    bool non_lto_ymm_audit_ok{false};
    bool tost_holm_ok{false};
    /* PROMOTED | GRAVEYARDED | NODATA:<reason>. */
    std::string verdict;
    std::string receipt_sha256;
    /* Extension: the exact gate token that produced the verdict
     * ("RED:graveyard-pattern-banned", "RED:tost", "NODATA:pmu-unavailable",
     * ...).  Empty only for PROMOTED, so a rejection is never inferred. */
    std::string rejection_reason;
};

/* Gate an already-synthesized candidate.  Fills every receipt field; a field
 * whose source counter is absent stays NaN (never 0.0).  NODATA is a verdict,
 * not a zero: a NODATA receipt may still carry the measurements it did have
 * (e.g. an inconclusive classification), but it never invents one. */
KernelSynthReceipt gate_candidate(const KernelSynthRequest& request,
                                  const CandidateKernel& candidate,
                                  const KernelSynthHooks& hooks = {},
                                  const KernelSynthPolicy& policy = {});

/* Run the synthesis hook, then gate its candidate.  A missing hook or a
 * nullopt refusal is a typed NODATA verdict, never a fabricated candidate. */
KernelSynthReceipt synthesize_kernel(const KernelSynthRequest& request,
                                     const KernelSynthHooks& hooks,
                                     const KernelSynthPolicy& policy = {});

/* -------------------------------------------------------------------------
 * Registration hook
 * ---------------------------------------------------------------------- */

struct PmuSynthDescriptor {
    std::string_view engine_id;
    std::string_view lane;
    std::string_view requirement;
    std::string_view red_verdict;
    std::string_view oracle_case;
};

PmuSynthDescriptor w21_descriptor() noexcept;

/* Deterministic in-process canary: classification, typed absence, an honest
 * promotion and a graveyard rejection.  Returns false on any invariant
 * violation.  Shared build-system registration is owned by the parent lane. */
bool w21_canary() noexcept;

} // namespace cyber::hw
