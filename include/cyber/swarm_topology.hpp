#pragma once

/* ============================================================================
 * Plan 31 §8 U39 · Dynamic Self-Organizing Swarm Topology
 * Lane P31-L13.2 · cut-wire CW_31_17 (`RED:swarm-oscillation-or-smt`)
 *
 * One question per supervisor tick: given the memory band, the thermal/energy
 * sample, the degradation rung, the DAG's parallel width and the SLA urgency,
 * what topology should the swarm morph into?
 *
 *   WideParallelAst         embarrassingly parallel AST/CRDT waves
 *   DeepSerialCriticalPath  narrow DAG or high urgency: stay on the spine
 *   AdversarialPairs        pressure: pair every worker with a red-team lane
 *   DeterministicRung3      zero-LLM maintenance: one lane, no speculation
 *
 * Two hard invariants are structural, not caller discipline:
 *   1. physical_core_mask only ever sets bits 0..7 (Ryzen 7 2700X physical
 *      cores). SMT siblings 8..15 are never handed to an AVX2 lane.
 *   2. Lane promotion is 4x slower than lane demotion (4x asymmetric
 *      hysteresis): a 2-tick NORMAL->HOT->NORMAL blip can demote immediately
 *      but cannot promote back until the restore hold and four clean ticks
 *      have elapsed. Topology never thrashes.
 *
 * O(1) per tick: fixed-size arithmetic, no allocation beyond the rationale
 * string. The rationale SHA-256 makes every plan receipt-able and
 * reproducible: identical inputs and state produce an identical digest.
 * ========================================================================== */

#include <cstdint>
#include <string>
#include <string_view>

#include "cyber/pipeline.hpp"  /* control::DegradationRung */
#include "cyber/resources.hpp" /* resources::MemoryBand, GovernorProbeSnapshot */

namespace cyber::control {

enum class SwarmMode : uint8_t {
    WideParallelAst = 0,
    DeepSerialCriticalPath = 1,
    AdversarialPairs = 2,
    DeterministicRung3 = 3,
};

std::string_view swarm_mode_name(SwarmMode mode) noexcept;

/* A light view over hw::ThermalEnergySample (declared in
 * src/core/hardware.cpp, which has no public header). Keeping the view here
 * avoids a lane dependency on a private TU: the caller fills it from the real
 * sample, and absence stays absence (`temp_available == false`, never 0 C). */
struct ThermalView {
    bool temp_available{false};
    double temp_c{0.0};
    bool avx2_throttled{false};
    bool hard_lockout{false};
};

struct SwarmPlan {
    SwarmMode mode{SwarmMode::WideParallelAst};
    uint32_t active_lanes{4};
    uint32_t physical_core_mask{0xFF}; /* bits 0..7 only, always */
    uint32_t redteam_reserved_lanes{1};
    std::string rationale_sha256;
    std::string rationale;
    bool hysteresis_held{false}; /* true when a promotion was intentionally delayed */
    uint32_t promote_ticks{0};   /* consecutive clean ticks toward promotion */
};

class DynamicSwarmCoordinator {
public:
    /* Ryzen 7 2700X: 8 physical cores (0..7), 8 SMT siblings (8..15). AVX2
     * lanes are pinned to physical cores only. */
    static constexpr uint32_t kPhysicalCores = 8;
    static constexpr uint32_t kPhysicalCoreMask = 0xFF;

    /* 4x asymmetric hysteresis: demote in one tick (safety direction is fast),
     * promote only after four consecutive favorable ticks, and only once a
     * four-tick restore hold set by the last demotion has expired. */
    static constexpr uint32_t kDemoteTicks = 1;
    static constexpr uint32_t kPromoteTicks = 4;
    static constexpr uint32_t kRestoreHoldTicks = 4;

    SwarmPlan morph(const resources::GovernorProbeSnapshot& mem,
                    const ThermalView& therm,
                    DegradationRung rung,
                    uint32_t dag_parallelism_width,
                    double sla_urgency);

    /* Pure reference control: the same policy with NO hysteresis. It exists so
     * tests can prove the hysteresis is non-vacuous (the reference oscillates
     * on NORMAL->HOT->NORMAL where morph() holds). Never used by morph(). */
    static SwarmPlan instantaneous(const resources::GovernorProbeSnapshot& mem,
                                   const ThermalView& therm,
                                   DegradationRung rung,
                                   uint32_t dag_parallelism_width,
                                   double sla_urgency);

    uint32_t active_lanes() const noexcept { return lanes_; }
    uint32_t promote_threshold_ticks() const noexcept { return kPromoteTicks; }
    uint32_t demote_threshold_ticks() const noexcept { return kDemoteTicks; }
    void reset() noexcept;

private:
    bool initialized_{false};
    SwarmMode mode_{SwarmMode::WideParallelAst};
    uint32_t lanes_{0};
    uint32_t redteam_{0};
    uint32_t promote_ticks_{0};
    uint32_t hold_ticks_{0};
};

} // namespace cyber::control
