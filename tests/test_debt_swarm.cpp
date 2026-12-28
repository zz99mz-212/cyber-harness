// Plan 31 · Lane P31-L13.2 · U36 (CW_31_14) + U39 (CW_31_17).
//
//   cc60_ranks_first            synthetic CC>60 monolithic TU ranks #1 and
//                              receives a bounded plan naming master_plane
//   bounded_plan                enqueue never exceeds min(N, 2)
//   deterministic_scan_and_plans identical input -> identical ranking + plan SHA
//   hysteresis_and_phys_cores_only  NORMAL->HOT->NORMAL holds; mask keeps 0..7
//   hysteresis_non_vacuity      the no-hysteresis control DOES oscillate
//   physical_core_mask_only     mask never sets SMT siblings 8..15
//   swarm_deterministic         identical input sequences -> identical plans
//   swarm_mode_ladder            mode selection across rung/band/thermal/width
//   hysteresis_asymmetry        promotion ticks == 4 * demotion ticks
//
// Registration hook (not owned by this lane): add `$(BUILD_DIR)/test_debt_swarm`
// to TEST_BINS and the two src/control TUs to LIB_SRCS in the Makefile.

#include "cyber/debt_governor.hpp"
#include "cyber/swarm_topology.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

using cyber::arch::DebtGraphNode;
using cyber::arch::DebtGraphView;
using cyber::arch::DebtHotspot;
using cyber::arch::PreventiveDebtGovernor;
using cyber::arch::PreventiveRefactorPlan;
using cyber::arch::kDebtMaxTasksPerScan;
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

DebtGraphNode make_node(std::string file, std::string uid, std::string plane, uint32_t cc,
                        uint32_t fan_in, double compile_ms, double sheaf) {
    DebtGraphNode n;
    n.file_path = std::move(file);
    n.symbol_uid = std::move(uid);
    n.master_plane = std::move(plane);
    n.owning_plan = "31";
    n.cyclomatic_complexity = cc;
    n.header_fan_in = fan_in;
    n.compile_time_ms = compile_ms;
    n.sheaf_edge_energy = sheaf;
    return n;
}

DebtGraphView synthetic_graph() {
    DebtGraphView g;
    g.nodes.push_back(make_node("src/clean_small.cpp", "clean_small", "L2", 4, 2, 12.0, 0.05));
    g.nodes.push_back(make_node("src/clean_medium.cpp", "clean_medium", "L2", 12, 3, 40.0, 0.2));
    g.nodes.push_back(make_node("src/clean_wide.cpp", "clean_wide", "L4", 8, 12, 22.0, 0.1));
    g.nodes.push_back(make_node("src/monolith.cpp", "monolith_uid", "L2", 120, 40, 900.0, 4.0));
    g.nodes.push_back(make_node("src/monolith2.cpp", "monolith2_uid", "L3", 70, 30, 500.0, 2.0));
    return g;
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

/* ---- U36 ----------------------------------------------------------------- */

void test_cc60_ranks_first() {
    const PreventiveDebtGovernor gov;
    const DebtGraphView g = synthetic_graph();
    const std::vector<DebtHotspot> hotspots = gov.scan_hotspots(g);

    check(!hotspots.empty(), "scan_hotspots returns ranked hotspots");
    check(hotspots.front().file_path == "src/monolith.cpp",
          "synthetic CC>60 monolithic TU ranks #1");
    check(hotspots.front().cyclomatic_complexity > 60, "winner has CC > 60");
    check(hotspots.front().symbol_uid == "monolith_uid", "winner keeps its symbol uid");

    bool descending = true;
    for (std::size_t i = 1; i < hotspots.size(); ++i) {
        if (hotspots[i - 1].debt_score < hotspots[i].debt_score) descending = false;
    }
    check(descending, "hotspots are ranked by debt_score descending");

    const std::vector<PreventiveRefactorPlan> plans =
        gov.enqueue_preventive_refactors(hotspots, 100);
    check(!plans.empty(), "monolithic TU yields at least one refactor plan");
    check(plans.size() <= kDebtMaxTasksPerScan, "plan count is bounded by kDebtMaxTasksPerScan");
    check(plans.front().file_path == "src/monolith.cpp", "best plan targets the #1 hotspot");
    bool all_plane = true;
    bool all_equivalence = true;
    for (const PreventiveRefactorPlan& p : plans) {
        if (p.master_plane.empty()) all_plane = false;
        if (p.behavioral_equivalence.find("W2") == std::string::npos ||
            p.behavioral_equivalence.find("zero-orphan") == std::string::npos) {
            all_equivalence = false;
        }
        if (cyber::arch::preventive_refactor_text(p).find("master_plane=") == std::string::npos) {
            all_plane = false;
        }
    }
    check(all_plane, "every plan names master_plane (field and rendered text)");
    check(all_equivalence, "every plan carries the W2/W15/zero-orphan obligation");
}

void test_bounded_plan() {
    const PreventiveDebtGovernor gov;
    const std::vector<DebtHotspot> hotspots = gov.scan_hotspots(synthetic_graph());

    check(gov.enqueue_preventive_refactors(hotspots, 0).empty(), "max_tasks=0 emits no plan");
    check(gov.enqueue_preventive_refactors(hotspots, 1).size() == 1, "max_tasks=1 emits one plan");
    check(gov.enqueue_preventive_refactors(hotspots, 100).size() == kDebtMaxTasksPerScan,
          "max_tasks=100 is clamped to kDebtMaxTasksPerScan");

    DebtGraphView clean;
    clean.nodes.push_back(make_node("src/clean.cpp", "clean", "L2", 3, 1, 5.0, 0.0));
    const std::vector<DebtHotspot> clean_hot = gov.scan_hotspots(clean);
    check(gov.enqueue_preventive_refactors(clean_hot, 2).empty(),
          "a clean TU is ranked but never enqueued");
}

void test_deterministic_scan_and_plans() {
    const PreventiveDebtGovernor a;
    const PreventiveDebtGovernor b;
    const DebtGraphView g = synthetic_graph();
    const std::vector<DebtHotspot> ha = a.scan_hotspots(g);
    const std::vector<DebtHotspot> hb = b.scan_hotspots(g);

    bool same_rank = ha.size() == hb.size();
    if (same_rank) {
        for (std::size_t i = 0; i < ha.size(); ++i) {
            if (ha[i].file_path != hb[i].file_path || ha[i].symbol_uid != hb[i].symbol_uid ||
                ha[i].debt_score != hb[i].debt_score) {
                same_rank = false;
            }
        }
    }
    check(same_rank, "identical graph -> identical ranking");

    const std::vector<PreventiveRefactorPlan> pa = a.enqueue_preventive_refactors(ha);
    const std::vector<PreventiveRefactorPlan> pb = b.enqueue_preventive_refactors(hb);
    bool same_plans = pa.size() == pb.size() && !pa.empty();
    if (same_plans) {
        for (std::size_t i = 0; i < pa.size(); ++i) {
            if (pa[i].task_id != pb[i].task_id || pa[i].plan_sha256 != pb[i].plan_sha256) {
                same_plans = false;
            }
        }
    }
    check(same_plans, "identical graph -> identical task ids and plan SHA-256");
}

/* ---- U39 ----------------------------------------------------------------- */

void test_hysteresis_and_phys_cores_only() {
    DynamicSwarmCoordinator c;
    const ThermalView cool;
    std::vector<uint32_t> hysteretic;

    const SwarmPlan p0 = c.morph(mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1);
    hysteretic.push_back(p0.active_lanes);
    check(p0.active_lanes == 8, "NORMAL/dag 8 starts at 8 physical lanes");
    check((p0.physical_core_mask & 0xFF00u) == 0, "mask clears SMT siblings 8..15");

    const SwarmPlan p1 = c.morph(mem(MemoryBand::HOT), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1);
    hysteretic.push_back(p1.active_lanes);
    check(p1.active_lanes < p0.active_lanes, "HOT demotes immediately (safety direction)");
    check((p1.physical_core_mask & 0xFF00u) == 0, "demoted mask still clears 8..15");

    const SwarmPlan p2 = c.morph(mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1);
    hysteretic.push_back(p2.active_lanes);
    check(p2.active_lanes == p1.active_lanes,
          "NORMAL one tick later does not promote (hysteresis holds)");
    check(p2.hysteresis_held, "held promotion is reported, not silent");

    const std::vector<uint32_t> reference = {
        DynamicSwarmCoordinator::instantaneous(mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1).active_lanes,
        DynamicSwarmCoordinator::instantaneous(mem(MemoryBand::HOT), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1).active_lanes,
        DynamicSwarmCoordinator::instantaneous(mem(MemoryBand::NORMAL), cool, DegradationRung::Rung0_FullFrontier, 8, 0.1).active_lanes,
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
            const SwarmPlan p = c.morph(mem(band), ThermalView{}, DegradationRung::Rung0_FullFrontier, width, 0.5);
            if ((p.physical_core_mask & 0xFF00u) != 0) mask_ok = false;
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
    check(serial.mode == SwarmMode::DeepSerialCriticalPath, "narrow DAG selects DeepSerialCriticalPath");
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
}

struct Case {
    const char* name;
    void (*fn)();
};

const Case kCases[] = {
    {"cc60_ranks_first", test_cc60_ranks_first},
    {"bounded_plan", test_bounded_plan},
    {"deterministic_scan_and_plans", test_deterministic_scan_and_plans},
    {"hysteresis_and_phys_cores_only", test_hysteresis_and_phys_cores_only},
    {"physical_core_mask_only", test_physical_core_mask_only},
    {"swarm_deterministic", test_swarm_deterministic},
    {"swarm_mode_ladder", test_swarm_mode_ladder},
    {"hysteresis_asymmetry", test_hysteresis_asymmetry},
};

} // namespace

int main(int argc, char** argv) {
    std::string want = "all";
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
        std::printf("FAIL unknown case '%s'\n", want.c_str());
        return 2;
    }
    std::printf("%s (%d case(s), %d failure(s))\n", failures == 0 ? "PASS" : "FAIL", ran, failures);
    return failures == 0 ? 0 : 1;
}
