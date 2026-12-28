// Plan 31 · Lane P31-L13.2 · U36 (CW_31_14, RED:hotspot-missed).
//
//   cc60_ranks_first             synthetic CC>60 monolithic TU ranks #1 and
//                                receives a bounded, behavior-preserving plan
//   bounded_plan                 enqueue never exceeds min(N, 2)
//   deterministic_scan_and_plans identical input -> identical ranking + plan SHA
//   complexity_dominates_cost    a slow but simple TU does not outrank a
//                                monolithic one (CC is the dominant term)
//
// Registration hook (not owned by this lane): add `$(BUILD_DIR)/test_debt_governor`
// to TEST_BINS. The pattern rule already builds it from this file.

#include "cyber/debt_governor.hpp"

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

void test_cc60_ranks_first() {
    const PreventiveDebtGovernor gov;
    const DebtGraphView g = synthetic_graph();
    const std::vector<DebtHotspot> hotspots = gov.scan_hotspots(g);

    check(!hotspots.empty(), "scan_hotspots returns ranked hotspots");
    check(hotspots.front().file_path == "src/monolith.cpp",
          "synthetic CC>60 monolithic TU ranks #1");
    check(hotspots.front().cyclomatic_complexity > 60, "winner has CC > 60");
    check(hotspots.front().header_fan_in == 40, "winner carries its high header fan-in");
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
    check(plans.front().kind == "extract-function", "CC>=60 selects extract-function");

    bool all_plane = true;
    bool all_equivalence = true;
    bool all_sha = true;
    for (const PreventiveRefactorPlan& p : plans) {
        if (p.master_plane.empty()) all_plane = false;
        if (p.behavioral_equivalence.find("W2") == std::string::npos ||
            p.behavioral_equivalence.find("W15") == std::string::npos ||
            p.behavioral_equivalence.find("zero-orphan") == std::string::npos) {
            all_equivalence = false;
        }
        if (p.plan_sha256.size() != 64) all_sha = false;
        const std::string text = cyber::arch::preventive_refactor_text(p);
        if (text.find("master_plane=") == std::string::npos ||
            text.find("owning_plan=") == std::string::npos) {
            all_plane = false;
        }
    }
    check(all_plane, "every plan names master_plane + owning_plan (field and rendered text)");
    check(all_equivalence, "every plan carries the W2/W15/zero-orphan obligation");
    check(all_sha, "every plan carries a 64-hex SHA-256 receipt");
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
    check(clean_hot.size() == 1, "a clean TU is still ranked");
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

    // Negative control: one extra node changes the ranking.
    DebtGraphView mutated = g;
    mutated.nodes.push_back(make_node("src/new.cpp", "new_uid", "L2", 200, 80, 1000.0, 8.0));
    check(a.scan_hotspots(mutated).front().file_path == "src/new.cpp",
          "a more complex TU displaces the previous #1");
}

void test_complexity_dominates_cost() {
    DebtGraphView g;
    // Slow, header-heavy but structurally simple.
    g.nodes.push_back(make_node("src/slow_simple.cpp", "slow", "L2", 10, 200, 5000.0, 0.0));
    // Monolithic, fast compile.
    g.nodes.push_back(make_node("src/monolith.cpp", "mono", "L2", 120, 40, 10.0, 0.0));

    const PreventiveDebtGovernor gov;
    const std::vector<DebtHotspot> ranked = gov.scan_hotspots(g);
    check(ranked.front().symbol_uid == "mono",
          "a CC=120 TU outranks a CC=10 TU even with 5 s compile + fan-in 200");
    const double slow_score = cyber::arch::compute_debt_score(g.nodes[0]);
    const double mono_score = cyber::arch::compute_debt_score(g.nodes[1]);
    check(mono_score > slow_score, "monolith score exceeds the slow-simple score");
}

struct Case {
    const char* name;
    void (*fn)();
};

const Case kCases[] = {
    {"cc60_ranks_first", test_cc60_ranks_first},
    {"bounded_plan", test_bounded_plan},
    {"deterministic_scan_and_plans", test_deterministic_scan_and_plans},
    {"complexity_dominates_cost", test_complexity_dominates_cost},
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
