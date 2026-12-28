// Plan 31 · Lane P31-L13.2 · U39 (CW_31_17, RED:swarm-oscillation-or-smt).
//
//   hysteresis_and_phys_cores_only  NORMAL->HOT->NORMAL holds the downshift;
//                                   the no-hysteresis control oscillates
//   physical_core_mask_only        mask never sets SMT siblings 8..15
//   smt_siblings_never_assigned    for every lane count 1..8 the mask is
//                                   exactly the low physical-core bits
//   swarm_deterministic            identical input sequences -> identical plans
//   swarm_mode_ladder              mode selection across rung/band/thermal/width
//   hysteresis_asymmetry           promotion ticks == 4 * demotion ticks
//
// Registration hook (not owned by this lane): add `$(BUILD_DIR)/test_swarm_topology`
// to TEST_BINS. The pattern rule already builds it from this file.

#include "cyber/swarm_topology.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

using cyber::control::DegradationRung;
using cyber::control::DynamicSwarmCoordinator;
using cyber::control::SwarmMode;
using cyber::control::SwarmPlan;
using cyber::control::ThermalView;
using cyber::resources::GovernorProbeSnapshot;
using cyber::resources::MemoryBand;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++failures;
}

GovernorProbeSnapshot mem(MemoryBand band) {
    GovernorProbeSnapshot s;
    s.band = band;
    s.m2_measured = true;
    return s;
}

int direction_changes(const std::vector<uint32_t>& xs) {
    int changes = 0;
    int last = 0;
    for (std::size_t i = 1; i < xs.size(); ++i) {
        const int d = (xs[i] > xs[i - 1]) - (xs[i] < xs[i - 1]);
        if (d == 0) continue;
        if (last != 0 && d != last) ++changes;
        last = d;
    }
    return changes;
}

void test_hysteresis_and_phys_cores_only() {
    DynamicSwarmCoordinator c;
    const ThermalView cool;
    std::vector<uint32_t> hysteretic;

    const SwarmPlan p0 =
        c.morph(mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1);
    hysteretic.push_back(p0.active_lanes);
    check(p0.active_lanes == 8, "NORMAL/dag 8 starts at 8 physical lanes");
    check((p0.physical_core_mask & 0xFF00u) == 0, "mask clears SMT siblings 8..15");

    const SwarmPlan p1 =
        c.morph(mem(MemoryBand::HOT), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1);
    hysteretic.push_back(p1.active_lanes);
    check(p1.active_lanes < p0.active_lanes, "HOT demotes immediately (safety direction)");
    check((p1.physical_core_mask & 0xFF00u) == 0, "demoted mask still clears 8..15");

    const SwarmPlan p2 =
        c.morph(mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1);
    hysteretic.push_back(p2.active_lanes);
    check(p2.active_lanes == p1.active_lanes,
          "NORMAL one tick later does not promote (hysteresis holds)");
    check(p2.hysteresis_held, "held promotion is reported, not silent");

    // The 2-tick NORMAL->HOT->NORMAL blip: the no-hysteresis control reverses
    // twice, the hysteretic coordinator never reverses.
    const std::vector<uint32_t> reference = {
        DynamicSwarmCoordinator::instantaneous(
            mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1)
            .active_lanes,
        DynamicSwarmCoordinator::instantaneous(
            mem(MemoryBand::HOT), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1)
            .active_lanes,
        DynamicSwarmCoordinator::instantaneous(
            mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1)
            .active_lanes,
    };
    check(direction_changes(reference) >= 1, "no-hysteresis control oscillates (non-vacuity)");
    check(direction_changes(hysteretic) == 0, "hysteretic lane count does not oscillate");

    SwarmPlan p = p2;
    for (int i = 0; i < 12; ++i) {
        p = c.morph(mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1);
    }
    check(p.active_lanes == 8, "after restore hold + 4 clean ticks lanes recover to 8");
}

void test_physical_core_mask_only() {
    DynamicSwarmCoordinator c;
    const uint32_t widths[] = {1, 2, 3, 8, 9, 16, 64, 1000};
    const MemoryBand bands[] = {MemoryBand::NORMAL, MemoryBand::WARM, MemoryBand::HOT,
                                MemoryBand::EMERGENCY};
    bool mask_ok = true;
    bool lanes_ok = true;
    bool redteam_ok = true;
    for (const MemoryBand band : bands) {
        for (const uint32_t width : widths) {
            const SwarmPlan p = c.morph(mem(band), ThermalView{},
                                        DegradationRung::Rung0_FullFrontier, width, 0.5);
            if ((p.physical_core_mask & 0xFF00u) != 0) mask_ok = false;
            const uint32_t expected_mask =
                (p.active_lanes >= DynamicSwarmCoordinator::kPhysicalCores)
                    ? DynamicSwarmCoordinator::kPhysicalCoreMask
                    : ((1u << p.active_lanes) - 1u);
            if (p.physical_core_mask != expected_mask) mask_ok = false;
            if (p.active_lanes < 1 || p.active_lanes > 8) lanes_ok = false;
            if (p.redteam_reserved_lanes > p.active_lanes) redteam_ok = false;
        }
    }
    check(mask_ok, "physical_core_mask never sets bits 8..15 over bands x widths");
    check(lanes_ok, "active_lanes stays within 1..8 physical cores");
    check(redteam_ok, "redteam_reserved_lanes never exceeds active_lanes");

    const SwarmPlan det = c.morph(mem(MemoryBand::NORMAL), ThermalView{},
                                  DegradationRung::Rung3_DeterministicOps, 64, 1.0);
    check(det.mode == SwarmMode::DeterministicRung3, "Rung3 selects DeterministicRung3");
    check(det.active_lanes == 1 && det.physical_core_mask == 0x1,
          "Rung3 runs one lane on physical core 0");
    check(det.redteam_reserved_lanes == 0, "Rung3 reserves no speculative red-team lane");
}

void test_smt_siblings_never_assigned() {
    /* Pure (no hysteresis) so the requested width really maps to its lanes. */
    bool exact = true;
    for (uint32_t width = 1; width <= DynamicSwarmCoordinator::kPhysicalCores; ++width) {
        const SwarmPlan p = DynamicSwarmCoordinator::instantaneous(
            mem(MemoryBand::NORMAL), ThermalView{}, DegradationRung::Rung0_FullFrontier, width,
            0.0);
        const uint32_t expected =
            (p.active_lanes >= DynamicSwarmCoordinator::kPhysicalCores)
                ? DynamicSwarmCoordinator::kPhysicalCoreMask
                : ((1u << p.active_lanes) - 1u);
        if (p.physical_core_mask != expected) exact = false;
        if ((p.physical_core_mask >> DynamicSwarmCoordinator::kPhysicalCores) != 0) exact = false;
        if (static_cast<uint32_t>(__builtin_popcount(p.physical_core_mask)) != p.active_lanes) {
            exact = false;
        }
    }
    check(exact, "each lane count maps to exactly its low physical-core bits (2700X: 0..7)");
    check(DynamicSwarmCoordinator::kPhysicalCoreMask == 0xFFu,
          "2700X physical core mask is 0xFF (8 cores), SMT siblings 8..15 excluded");
}

void test_swarm_deterministic() {
    const auto run = [] {
        DynamicSwarmCoordinator c;
        std::vector<SwarmPlan> seq;
        const MemoryBand bands[] = {MemoryBand::NORMAL, MemoryBand::HOT, MemoryBand::NORMAL,
                                    MemoryBand::NORMAL, MemoryBand::WARM, MemoryBand::NORMAL,
                                    MemoryBand::NORMAL, MemoryBand::NORMAL, MemoryBand::NORMAL};
        for (const MemoryBand band : bands) {
            seq.push_back(c.morph(mem(band), ThermalView{},
                                  DegradationRung::Rung0_FullFrontier, 6, 0.4));
        }
        return seq;
    };
    const std::vector<SwarmPlan> a = run();
    const std::vector<SwarmPlan> b = run();
    bool same = a.size() == b.size() && !a.empty();
    if (same) {
        for (std::size_t i = 0; i < a.size(); ++i) {
            if (a[i].rationale_sha256 != b[i].rationale_sha256 ||
                a[i].active_lanes != b[i].active_lanes ||
                a[i].physical_core_mask != b[i].physical_core_mask ||
                a[i].mode != b[i].mode) {
                same = false;
            }
        }
    }
    check(same, "identical input sequences -> identical plans + rationale SHA-256");
}

void test_swarm_mode_ladder() {
    DynamicSwarmCoordinator c;
    const SwarmPlan hot = c.morph(mem(MemoryBand::HOT), ThermalView{},
                                  DegradationRung::Rung0_FullFrontier, 8, 0.0);
    check(hot.mode == SwarmMode::AdversarialPairs, "HOT selects AdversarialPairs");
    check(hot.active_lanes == 4 && hot.redteam_reserved_lanes == 2,
          "HOT pairs 4 lanes with 2 red-team lanes");

    DynamicSwarmCoordinator c2;
    const SwarmPlan serial = c2.morph(mem(MemoryBand::NORMAL), ThermalView{},
                                     DegradationRung::Rung0_FullFrontier, 1, 0.0);
    check(serial.mode == SwarmMode::DeepSerialCriticalPath,
          "narrow DAG selects DeepSerialCriticalPath");
    check(serial.active_lanes == 2 && serial.redteam_reserved_lanes == 1,
          "serial path keeps one worker + one verifier");

    DynamicSwarmCoordinator c3;
    const SwarmPlan wide = c3.morph(mem(MemoryBand::NORMAL), ThermalView{},
                                   DegradationRung::Rung0_FullFrontier, 8, 0.1);
    check(wide.mode == SwarmMode::WideParallelAst, "wide DAG at NORMAL selects WideParallelAst");

    ThermalView lockout;
    lockout.temp_available = true;
    lockout.temp_c = 77.0;
    DynamicSwarmCoordinator c4;
    const SwarmPlan locked = c4.morph(mem(MemoryBand::NORMAL), lockout,
                                     DegradationRung::Rung0_FullFrontier, 8, 0.0);
    check(locked.mode == SwarmMode::DeterministicRung3 && locked.active_lanes == 1,
          "thermal lockout collapses to one deterministic lane");

    ThermalView absent; // temp_available == false is NODATA, not 0 C
    DynamicSwarmCoordinator c5;
    const SwarmPlan nodata = c5.morph(mem(MemoryBand::NORMAL), absent,
                                     DegradationRung::Rung0_FullFrontier, 8, 0.0);
    check(nodata.mode == SwarmMode::WideParallelAst,
          "unreadable temperature does not fabricate a thermal emergency");
}

void test_hysteresis_asymmetry() {
    const DynamicSwarmCoordinator c;
    check(c.promote_threshold_ticks() == 4 * c.demote_threshold_ticks(),
          "promotion is 4x slower than demotion (4x asymmetric hysteresis)");
    check(c.demote_threshold_ticks() == 1, "demotion is immediate (one tick)");
}

struct Case {
    const char* name;
    void (*fn)();
};

const Case kCases[] = {
    {"hysteresis_and_phys_cores_only", test_hysteresis_and_phys_cores_only},
    {"physical_core_mask_only", test_physical_core_mask_only},
    {"smt_siblings_never_assigned", test_smt_siblings_never_assigned},
    {"swarm_deterministic", test_swarm_deterministic},
    {"swarm_mode_ladder", test_swarm_mode_ladder},
    {"hysteresis_asymmetry", test_hysteresis_asymmetry},
};

} // namespace

int main(int argc, char** argv) {
    std::string_view want = "all";
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--case" && i + 1 < argc) want = argv[++i];
    }

    int ran = 0;
    for (const Case& c : kCases) {
        if (want != "all" && want != c.name) continue;
        std::printf("=== case %s\n", c.name);
        c.fn();
        ++ran;
    }
    if (ran == 0) {
        std::printf("FAIL unknown case '%s'\n", std::string(want).c_str());
        return 2;
    }
    std::printf("%s (%d case(s), %d failure(s))\n", failures == 0 ? "PASS" : "FAIL", ran,
                failures);
    return failures == 0 ? 0 : 1;
}
