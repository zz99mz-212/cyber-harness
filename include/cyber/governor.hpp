#pragma once

/* ============================================================================
 * U17 degradation-ladder hysteresis (Plan 30 §6.17, REQ-30-38).
 *
 * evaluate_degradation_rung() is a pure classification of one tick.  A rung,
 * however, is a capability claim that other work is admitted against, so a
 * single noisy tick must not move it back and forth.  This filter keeps the
 * *stable* rung and applies two asymmetric thresholds:
 *
 *   worsening (rung number increases) : 2 consecutive observations
 *   improving (rung number decreases) : 8 consecutive observations
 *
 * Losing a capability is believed quickly; getting it back requires a stable
 * run, because admitting work onto a capability that just flickered back is
 * the expensive mistake.  The first observation initializes the stable rung
 * without hysteresis - there is no history to flap against yet.
 *
 * Implemented in src/control/governor.cpp.
 * ============================================================================ */

#include "cyber/pipeline.hpp"

#include <cstdint>

namespace cyber::control {

struct RungHysteresisPolicy {
    uint32_t demote_ticks  = 2; /* consecutive worse observations to demote */
    uint32_t promote_ticks = 8; /* consecutive better observations to promote */
};

class HystereticDegradationLadder {
public:
    explicit HystereticDegradationLadder(RungHysteresisPolicy policy = {}) noexcept;

    /* Classifies one tick, applies the hysteresis, and returns a plan that
     * describes the STABLE rung - never the raw observation.  Permissions in
     * the plan therefore always belong to the rung work is admitted against. */
    DegradationPlan evaluate(const DegradationInputs& in) noexcept;

    /* Deterministic-task dispatch and registration delegate to the inner
     * ladder, so a plan from evaluate() runs exactly like a raw plan. */
    DegradationReceipt run(const DegradationPlan& plan, uint64_t now_ns = 0);
    void register_task(std::string name, MaintenanceTaskClass klass, DeterministicTask task);

    DegradationRung stable_rung() const noexcept { return stable_; }
    DegradationRung observed_rung() const noexcept { return observed_; }
    uint32_t        pending_ticks() const noexcept { return candidate_ticks_; }
    uint32_t        transition_count() const noexcept { return transitions_; }
    const RungHysteresisPolicy& policy() const noexcept { return policy_; }

private:
    RungHysteresisPolicy policy_;
    DegradationLadder    ladder_;
    DegradationRung      stable_    = DegradationRung::Rung0_FullFrontier;
    DegradationRung      observed_  = DegradationRung::Rung0_FullFrontier;
    DegradationRung      candidate_ = DegradationRung::Rung0_FullFrontier;
    uint32_t             candidate_ticks_ = 0;
    uint32_t             transitions_     = 0;
    bool                 initialized_     = false;
};

} // namespace cyber::control
