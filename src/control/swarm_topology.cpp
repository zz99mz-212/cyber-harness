/* Plan 31 §8 U39 · Dynamic Self-Organizing Swarm Topology.
 * Lane P31-L13.2 · CW_31_17. See include/cyber/swarm_topology.hpp. */

#include "cyber/swarm_topology.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <system_error>

namespace cyber::control {
namespace {

constexpr double kThermalStepDownC = 72.0;
constexpr double kThermalLockoutC = 76.0;
constexpr double kSerialUrgency = 0.8;

uint32_t sanitize_width(uint32_t width) noexcept { return width == 0 ? 1u : width; }

double sanitize_urgency(double urgency) noexcept {
    if (!std::isfinite(urgency)) return 0.0;
    return std::clamp(urgency, 0.0, 1.0);
}

std::string fixed3(double v) {
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::fixed, 3);
    if (res.ec != std::errc{}) return "NODATA:format";
    return std::string(buf, res.ptr);
}

bool thermal_hard(const ThermalView& t) noexcept {
    return t.hard_lockout || (t.temp_available && t.temp_c >= kThermalLockoutC);
}

uint32_t thermal_cap(const ThermalView& t) noexcept {
    if (thermal_hard(t)) return 1;
    if (t.avx2_throttled || (t.temp_available && t.temp_c >= kThermalStepDownC)) return 4;
    return DynamicSwarmCoordinator::kPhysicalCores;
}

uint32_t band_cap(resources::MemoryBand band) noexcept {
    switch (band) {
    case resources::MemoryBand::NORMAL: return 8;
    case resources::MemoryBand::WARM: return 6;
    case resources::MemoryBand::HOT: return 4;
    case resources::MemoryBand::EMERGENCY: return 1;
    }
    return 1;
}

uint32_t rung_cap(DegradationRung rung) noexcept {
    switch (rung) {
    case DegradationRung::Rung0_FullFrontier: return 8;
    case DegradationRung::Rung1_CloudSleepMode: return 6;
    case DegradationRung::Rung2_LocalAirGapped: return 4;
    case DegradationRung::Rung3_DeterministicOps: return 1;
    case DegradationRung::Rung4_SafeQuiesce: return 1;
    }
    return 1;
}

/* Bits 0..7 only. Lanes are capped at 8 physical cores before this is called,
 * but the mask is masked again here so no future lane change can leak an SMT
 * sibling (8..15) into an AVX2 lane set. */
uint32_t low_core_mask(uint32_t lanes) noexcept {
    constexpr uint32_t kMask = DynamicSwarmCoordinator::kPhysicalCoreMask;
    const uint32_t raw =
        lanes >= DynamicSwarmCoordinator::kPhysicalCores ? kMask : ((1u << lanes) - 1u);
    return raw & kMask;
}

std::string rationale_for(const SwarmPlan& plan,
                          const resources::GovernorProbeSnapshot& mem,
                          const ThermalView& therm,
                          DegradationRung rung,
                          uint32_t width,
                          double urgency,
                          bool held,
                          uint32_t promote_ticks) {
    std::string s = "mode=";
    s += swarm_mode_name(plan.mode);
    s += " lanes=";
    s += std::to_string(plan.active_lanes);
    s += " mask=";
    s += std::to_string(plan.physical_core_mask);
    s += " redteam=";
    s += std::to_string(plan.redteam_reserved_lanes);
    s += " band=";
    s += std::to_string(static_cast<int>(mem.band));
    s += " rung=";
    s += std::to_string(static_cast<int>(rung));
    s += " dag_width=";
    s += std::to_string(width);
    s += " sla=";
    s += fixed3(urgency);
    s += " temp_c=";
    s += therm.temp_available ? fixed3(therm.temp_c) : std::string("NODATA");
    s += " avx2_throttled=";
    s += therm.avx2_throttled ? '1' : '0';
    s += " lockout=";
    s += thermal_hard(therm) ? '1' : '0';
    s += " held=";
    s += held ? '1' : '0';
    s += " promote_ticks=";
    s += std::to_string(promote_ticks);
    return s;
}

uint32_t cap_for(const resources::GovernorProbeSnapshot& mem,
                 const ThermalView& therm,
                 DegradationRung rung) noexcept {
    return std::min({band_cap(mem.band), thermal_cap(therm), rung_cap(rung)});
}

} // namespace

std::string_view swarm_mode_name(SwarmMode mode) noexcept {
    switch (mode) {
    case SwarmMode::WideParallelAst: return "WideParallelAst";
    case SwarmMode::DeepSerialCriticalPath: return "DeepSerialCriticalPath";
    case SwarmMode::AdversarialPairs: return "AdversarialPairs";
    case SwarmMode::DeterministicRung3: return "DeterministicRung3";
    }
    return "NODATA:unknown-swarm-mode";
}

void DynamicSwarmCoordinator::reset() noexcept {
    initialized_ = false;
    mode_ = SwarmMode::WideParallelAst;
    lanes_ = 0;
    redteam_ = 0;
    promote_ticks_ = 0;
    hold_ticks_ = 0;
}

SwarmPlan DynamicSwarmCoordinator::instantaneous(
    const resources::GovernorProbeSnapshot& mem,
    const ThermalView& therm,
    DegradationRung rung,
    uint32_t dag_parallelism_width,
    double sla_urgency) {
    const uint32_t width = sanitize_width(dag_parallelism_width);
    const double urgency = sanitize_urgency(sla_urgency);

    const bool hard =
        rung >= DegradationRung::Rung3_DeterministicOps ||
        mem.band == resources::MemoryBand::EMERGENCY || thermal_hard(therm);
    const bool adversarial =
        !hard && (rung == DegradationRung::Rung2_LocalAirGapped || therm.avx2_throttled ||
                  mem.band == resources::MemoryBand::HOT);
    const bool serial = !hard && !adversarial && (width <= 2 || urgency >= kSerialUrgency);

    SwarmPlan plan;
    plan.mode = hard      ? SwarmMode::DeterministicRung3
                : adversarial ? SwarmMode::AdversarialPairs
                : serial      ? SwarmMode::DeepSerialCriticalPath
                              : SwarmMode::WideParallelAst;

    const uint32_t cap = cap_for(mem, therm, rung);
    uint32_t lanes = 1;
    switch (plan.mode) {
    case SwarmMode::DeterministicRung3: lanes = 1; break;
    case SwarmMode::DeepSerialCriticalPath: lanes = std::min(cap, 2u); break;
    case SwarmMode::AdversarialPairs:
        lanes = std::min(cap, std::max(2u, width));
        if (lanes > 1 && (lanes & 1u) != 0) --lanes;
        break;
    case SwarmMode::WideParallelAst: lanes = std::min(cap, std::max(2u, width)); break;
    }
    lanes = std::clamp(lanes, 1u, kPhysicalCores);

    plan.active_lanes = lanes;
    plan.physical_core_mask = low_core_mask(lanes);
    if (plan.mode == SwarmMode::DeterministicRung3) {
        plan.redteam_reserved_lanes = 0;
    } else if (plan.mode == SwarmMode::AdversarialPairs) {
        plan.redteam_reserved_lanes = std::max(1u, lanes / 2u);
    } else {
        plan.redteam_reserved_lanes = lanes >= 2 ? 1u : 0u;
    }
    plan.redteam_reserved_lanes = std::min(plan.redteam_reserved_lanes, lanes);

    plan.rationale = rationale_for(plan, mem, therm, rung, width, urgency, false, 0);
    plan.rationale_sha256 = cyber::core::sha256_hex(plan.rationale);
    return plan;
}

SwarmPlan DynamicSwarmCoordinator::morph(const resources::GovernorProbeSnapshot& mem,
                                        const ThermalView& therm,
                                        DegradationRung rung,
                                        uint32_t dag_parallelism_width,
                                        double sla_urgency) {
    const SwarmPlan desired = instantaneous(mem, therm, rung, dag_parallelism_width, sla_urgency);
    bool held = false;

    if (!initialized_) {
        initialized_ = true;
        mode_ = desired.mode;
        lanes_ = desired.active_lanes;
        redteam_ = desired.redteam_reserved_lanes;
        promote_ticks_ = 0;
        hold_ticks_ = 0;
    } else if (desired.active_lanes < lanes_) {
        /* Demotion is the safety direction: immediate, and it arms the
         * restore hold so the next favorable blip cannot promote. */
        mode_ = desired.mode;
        lanes_ = desired.active_lanes;
        redteam_ = desired.redteam_reserved_lanes;
        promote_ticks_ = 0;
        hold_ticks_ = kRestoreHoldTicks;
    } else if (desired.active_lanes > lanes_) {
        if (hold_ticks_ > 0) {
            --hold_ticks_;
            promote_ticks_ = 0;
            held = true;
        } else if (++promote_ticks_ >= kPromoteTicks) {
            mode_ = desired.mode;
            lanes_ = desired.active_lanes;
            redteam_ = desired.redteam_reserved_lanes;
            promote_ticks_ = 0;
        } else {
            held = true;
        }
    } else {
        mode_ = desired.mode;
        redteam_ = desired.redteam_reserved_lanes;
        promote_ticks_ = 0;
        if (hold_ticks_ > 0) --hold_ticks_;
    }

    SwarmPlan plan;
    plan.mode = mode_;
    plan.active_lanes = lanes_;
    plan.physical_core_mask = low_core_mask(lanes_);
    plan.redteam_reserved_lanes = std::min(redteam_, lanes_);
    plan.hysteresis_held = held;
    plan.promote_ticks = promote_ticks_;
    plan.rationale = rationale_for(plan, mem, therm, rung,
                                   sanitize_width(dag_parallelism_width),
                                   sanitize_urgency(sla_urgency), held, promote_ticks_);
    plan.rationale_sha256 = cyber::core::sha256_hex(plan.rationale);
    return plan;
}

} // namespace cyber::control
