#include "cyber/frontier_planner.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
}

bool near(double a, double b, double eps = 1e-10) {
    return std::fabs(a - b) <= eps;
}

using cyber::frontier::BetheOrder;
using cyber::frontier::NbPlan;
using cyber::frontier::PlannerEdge;
using cyber::frontier::PlannerStatus;
using cyber::frontier::TropicalPotentials;

// Independent brute-force minimum-cost simple path oracle.
double brute_force_shortest_simple_path(uint32_t n,
                                        const std::vector<PlannerEdge>& edges,
                                        uint32_t src, uint32_t dst) {
    double best = std::numeric_limits<double>::infinity();
    std::vector<char> vis(n, 0);
    auto dfs = [&](auto&& self, uint32_t u, double cost) -> void {
        if (u == dst) {
            best = std::min(best, cost);
            return;
        }
        for (const PlannerEdge& e : edges) {
            if (e.from != u || vis[e.to] != 0) continue;
            vis[e.to] = 1;
            self(self, e.to, cost + e.cost);
            vis[e.to] = 0;
        }
    };
    vis[src] = 1;
    dfs(dfs, src, 0.0);
    return best;
}

void test_tropical_potentials_against_bruteforce() {
    // Non-negative graph -> Dijkstra path.
    const std::vector<PlannerEdge> pos{
        {0, 1, 4.0}, {0, 2, 1.0}, {2, 1, 2.0}, {1, 3, 1.0},
        {2, 3, 5.0}, {3, 4, 2.0}, {0, 4, 9.0}, {4, 1, 0.5},
        {2, 1, 1.5}, // parallel cheaper edge
    };
    const TropicalPotentials pot = cyber::frontier::tropical_potentials(6, pos, 0);
    check(pot.status == PlannerStatus::Ok, "positive graph potentials Ok");
    check(pot.used_dijkstra, "non-negative graph uses Dijkstra");
    for (uint32_t v = 0; v < 5; ++v) {
        const double bf = brute_force_shortest_simple_path(6, pos, 0, v);
        check(near(pot.dist[v], bf), "CW_37_09: Dijkstra potential matches brute force");
    }
    check(std::isinf(pot.dist[5]) && pot.dist[5] > 0.0, "unreachable node is +inf");
    check(cyber::frontier::tropical_path(pot, pos, 0, 5).empty(),
          "unreachable node path is empty");
    check(cyber::frontier::tropical_path(pot, pos, 0, 4) == std::vector<uint32_t>({0, 2, 1, 3, 4}),
          "exact argmin path matches hand-verified route");

    // Flip edge weight -> potential and path must move (differential check).
    std::vector<PlannerEdge> perturbed = pos;
    perturbed.push_back({0, 4, 0.25});
    const TropicalPotentials pot2 = cyber::frontier::tropical_potentials(6, perturbed, 0);
    check(near(pot2.dist[4], 0.25), "CW_37_09: perturbing edge moves potential");
    check(cyber::frontier::tropical_path(pot2, perturbed, 0, 4) == std::vector<uint32_t>({0, 4}),
          "CW_37_09: perturbing edge moves chosen path");

    // Negative edges without negative cycle -> Bellman-Ford path.
    const std::vector<PlannerEdge> neg_ok{
        {0, 1, 5.0}, {0, 2, 2.0}, {1, 2, -4.0}, {2, 3, 3.0},
        {1, 3, 4.0}, {3, 4, -2.0}, {0, 4, 10.0},
    };
    const TropicalPotentials np = cyber::frontier::tropical_potentials(5, neg_ok, 0);
    check(np.status == PlannerStatus::Ok, "negative-edge DAG potentials Ok");
    check(!np.used_dijkstra, "negative-edge graph uses Bellman-Ford");
    for (uint32_t v = 0; v < 5; ++v) {
        const double bf = brute_force_shortest_simple_path(5, neg_ok, 0, v);
        check(near(np.dist[v], bf), "CW_37_09: Bellman-Ford potential matches brute force");
    }

    // Reachable negative cycle -> certificate + downstream -inf.
    const std::vector<PlannerEdge> neg_cyc{
        {0, 1, 1.0}, {1, 2, 2.0}, {2, 1, -4.0}, {2, 3, 5.0}, {0, 4, 7.0},
    };
    const TropicalPotentials nc = cyber::frontier::tropical_potentials(5, neg_cyc, 0);
    check(nc.status == PlannerStatus::NegativeCycle, "negative cycle detected");
    check(nc.negative_cycle.size() == 2 && nc.negative_cycle_cost < 0.0,
          "negative cycle certificate is non-empty and negative");
    check(std::isinf(nc.dist[1]) && nc.dist[1] < 0.0 &&
              std::isinf(nc.dist[2]) && nc.dist[2] < 0.0 &&
              std::isinf(nc.dist[3]) && nc.dist[3] < 0.0,
          "cycle and downstream nodes have -inf potential");
    check(near(nc.dist[4], 7.0), "unaffected node keeps finite exact potential");

    // Invalid input checks.
    check(cyber::frontier::tropical_potentials(0, {}, 0).status == PlannerStatus::InvalidInput,
          "n==0 is InvalidInput");
    const std::vector<PlannerEdge> bad_nan{{0, 1, std::numeric_limits<double>::quiet_NaN()}};
    check(cyber::frontier::tropical_potentials(2, bad_nan, 0).status == PlannerStatus::InvalidInput,
          "NaN edge cost is InvalidInput");
}

void test_bethe_hessian_order() {
    // Two 10-node sparse communities (2-step ring edges) joined by a single bridge.
    std::vector<std::pair<uint32_t, uint32_t>> sbm;
    for (uint32_t c = 0; c < 2; ++c) {
        const uint32_t base = c * 10;
        for (uint32_t i = 0; i < 10; ++i) {
            sbm.emplace_back(base + i, base + (i + 1) % 10);
            sbm.emplace_back(base + i, base + (i + 2) % 10);
        }
    }
    sbm.emplace_back(0, 10); // single bridge

    const BetheOrder b1 = cyber::frontier::bethe_hessian_order(20, sbm);
    const BetheOrder b2 = cyber::frontier::bethe_hessian_order(20, sbm);
    check(b1.status == PlannerStatus::Ok, "sparse two-community Bethe order Ok");
    check(b1.order.size() == 20 && b1.embedding.size() == 20, "Bethe embedding covers all nodes");
    check(b1.order == b2.order, "Bethe order is deterministic");
    check(b1.smallest_eigenvalue < 0.0, "Bethe smallest eigenvalue is negative");
    const bool sign0 = b1.embedding[0] >= 0.0;
    bool all_separated = true;
    for (uint32_t i = 0; i < 10; ++i)
        if ((b1.embedding[i] >= 0.0) != sign0) all_separated = false;
    for (uint32_t i = 10; i < 20; ++i)
        if ((b1.embedding[i] >= 0.0) == sign0) all_separated = false;
    check(all_separated, "Bethe embedding separates both communities by sign");

    // Dense guard.
    std::vector<std::pair<uint32_t, uint32_t>> dense;
    for (uint32_t i = 0; i < 30; ++i)
        for (uint32_t j = i + 1; j < 30; ++j) dense.emplace_back(i, j);
    const BetheOrder dn = cyber::frontier::bethe_hessian_order(30, dense);
    check(dn.status == PlannerStatus::Nodata && dn.nodata_reason == "NODATA:dense-graph",
          "dense graph triggers NODATA:dense-graph");

    // Empty / edgeless guards.
    check(cyber::frontier::bethe_hessian_order(0, {}).nodata_reason == "NODATA:empty-graph",
          "empty graph returns NODATA:empty-graph");
    check(cyber::frontier::bethe_hessian_order(5, {}).nodata_reason == "NODATA:no-edges",
          "edgeless graph returns NODATA:no-edges");

    // Hashimoto spectral radius estimate.
    const double rho = cyber::frontier::nb_spectral_radius_estimate(20, sbm);
    check(std::isfinite(rho) && rho > 1.0, "Hashimoto spectral radius > 1 on sparse community graph");
    check(std::isnan(cyber::frontier::nb_spectral_radius_estimate(4, {})),
          "Hashimoto radius returns NaN on edgeless graph");
}

void test_nb_plan_zero_backtrack_invariant() {
    // Bidirected graph with tempting short reverse edges at every step.
    const std::vector<PlannerEdge> bidir{
        {0, 1, 1.0}, {1, 0, 1.0},
        {1, 2, 1.0}, {2, 1, 1.0},
        {2, 3, 1.0}, {3, 2, 1.0},
        {0, 4, 2.0}, {4, 0, 2.0},
        {4, 3, 2.0}, {3, 4, 2.0},
        {1, 5, 0.5}, {5, 1, 0.5},
    };
    const NbPlan plan = cyber::frontier::nb_plan(6, bidir, 0, 3, 100);
    check(plan.status == PlannerStatus::Ok, "CW_37_03: nb_plan reaches goal");
    check(plan.backtracks == 0, "CW_37_03: nb_plan reports zero backtracks");
    check(cyber::frontier::count_backtracks(plan.directed_walk) == 0,
          "CW_37_03: independent count_backtracks == 0");
    check(plan.backtracks_skipped > 0,
          "CW_37_03: structural reverse-edge exclusion actually engaged");
    check(near(plan.path_cost, 3.0), "nb_plan finds optimal non-backtracking cost");

    // Differential tie-break test using node_score on two equal-cost paths 0->1->3 and 0->2->3.
    const std::vector<PlannerEdge> diamond{
        {0, 1, 1.0}, {1, 3, 1.0},
        {0, 2, 1.0}, {2, 3, 1.0},
    };
    const std::vector<double> prefer1{0.0, 10.0, 1.0, 0.0};
    const std::vector<double> prefer2{0.0, 1.0, 10.0, 0.0};
    const NbPlan p1 = cyber::frontier::nb_plan(4, diamond, 0, 3, 50, prefer1);
    const NbPlan p2 = cyber::frontier::nb_plan(4, diamond, 0, 3, 50, prefer2);
    check(p1.path == std::vector<uint32_t>({0, 1, 3}), "node_score breaks tie toward node 1");
    check(p2.path == std::vector<uint32_t>({0, 2, 3}), "flipping node_score breaks tie toward node 2");

    // Budget exhaustion, unreachable, negative cycle, trivial start==goal.
    check(cyber::frontier::nb_plan(6, bidir, 0, 3, 1).status == PlannerStatus::BudgetExhausted,
          "nb_plan reports BudgetExhausted when budget=1");
    check(cyber::frontier::nb_plan(7, bidir, 0, 6, 50).status == PlannerStatus::Unreachable,
          "nb_plan reports Unreachable for isolated goal");
    const std::vector<PlannerEdge> neg{{0, 1, 1.0}, {1, 0, -3.0}, {1, 2, 1.0}};
    check(cyber::frontier::nb_plan(3, neg, 0, 2, 50).status == PlannerStatus::NegativeCycle,
          "nb_plan reports NegativeCycle when cycle reaches goal");
    const NbPlan triv = cyber::frontier::nb_plan(3, neg, 2, 2, 10);
    check(triv.status == PlannerStatus::Ok && triv.path == std::vector<uint32_t>({2}) &&
              triv.path_cost == 0.0,
          "nb_plan handles start == goal trivially");

    // Negative control for count_backtracks itself.
    const std::vector<std::pair<uint32_t, uint32_t>> bt_walk{{0, 1}, {1, 0}, {0, 2}};
    check(cyber::frontier::count_backtracks(bt_walk) == 1,
          "count_backtracks detects immediate reversal");
    const std::vector<std::pair<uint32_t, uint32_t>> disc_walk{{0, 1}, {2, 3}};
    check(cyber::frontier::count_backtracks(disc_walk) == 1,
          "count_backtracks detects disconnected step");
}

// NBTS composite (A4 signature + A2 NB mask + A3 tropical + A1 Sinkhorn):
// composition, ablation cut-wires, PUCT control.
void test_nbts_composite() {
    using cyber::frontier::count_backtracks;
    using cyber::frontier::NbtsComponent;
    using cyber::frontier::NbtsConfig;
    using cyber::frontier::NbtsFacetCosts;
    using cyber::frontier::NbtsPlan;
    using cyber::frontier::nbts_ablation_report;
    using cyber::frontier::nbts_component_name;
    using cyber::frontier::nbts_edge_increment;
    using cyber::frontier::nbts_plan;
    using cyber::frontier::puct_plan;

    // A4 edge increment: time component + spatial chord, deterministic.
    {
        const PlannerEdge e{2, 5, 1.0};
        const auto d1 = nbts_edge_increment(e);
        const auto d2 = nbts_edge_increment(e);
        check(d1 == d2, "NBTS: edge log-sig increment is deterministic");
        check(d1[0] == 1.0f, "NBTS: increment has a time component");
        check(d1[1 + (2 % 8)] == -1.0f, "NBTS: increment has -1 at the source residue");
        check(d1[1 + (5 % 8)] == 1.0f, "NBTS: increment has +1 at the target residue");
    }
    check(std::string(nbts_component_name(NbtsComponent::Signature)) == "signature" &&
              std::string(nbts_component_name(NbtsComponent::Sinkhorn)) == "sinkhorn",
          "NBTS: component names are stable");

    // Invalid inputs are typed, not silent.
    {
        const std::vector<PlannerEdge> e{{0, 1, 1.0}};
        check(nbts_plan(0, {}, 0, 0).status == PlannerStatus::InvalidInput,
              "NBTS: n == 0 is InvalidInput");
        check(nbts_plan(2, e, 0, 5).nodata_reason == "NODATA:endpoint-out-of-range",
              "NBTS: out-of-range goal is typed");
        const std::vector<PlannerEdge> bad{{0, 1, std::numeric_limits<double>::quiet_NaN()}};
        check(nbts_plan(2, bad, 0, 1).nodata_reason == "NODATA:invalid-edge",
              "NBTS: NaN edge is typed");
        NbtsConfig zero_budget;
        zero_budget.budget = 0;
        check(nbts_plan(2, e, 0, 1, zero_budget).status == PlannerStatus::BudgetExhausted,
              "NBTS: zero budget is BudgetExhausted");
        const NbtsPlan triv = nbts_plan(2, e, 1, 1);
        check(triv.status == PlannerStatus::Ok && triv.path == std::vector<uint32_t>({1}) &&
                  triv.path_cost == 0.0 && triv.reached_goal,
              "NBTS: start == goal is trivially Ok");
    }

    // NB hard mask: reverse-edge exclusion is structural; the walk never
    // backtracks while the mask is on. Zero-cost reverse cycles make the
    // unmasked search waste budget on the reverse states.
    {
        std::vector<PlannerEdge> e;
        for (uint32_t i = 0; i + 1 < 5; ++i) {
            e.push_back({i, i + 1, 1.0});
            e.push_back({i + 1, i, -1.0});
        }
        NbtsConfig cfg;
        cfg.budget = 5;
        cfg.top_p = 2;
        const NbtsPlan full = nbts_plan(5, e, 0, 4, cfg);
        check(full.status == PlannerStatus::Ok && full.reached_goal,
              "NBTS NB: masked plan reaches the goal within budget");
        check(full.backtracks == 0 && count_backtracks(full.directed_walk) == 0,
              "NBTS NB: hard invariant zero backtracks in the emitted walk");
        check(full.backtracks_skipped > 0, "NBTS NB: reverse-edge exclusion engaged");
        NbtsConfig ab = cfg;
        ab.enabled = static_cast<uint8_t>(ab.enabled & ~static_cast<uint8_t>(NbtsComponent::NonBacktracking));
        const NbtsPlan abl = nbts_plan(5, e, 0, 4, ab);
        check(abl.backtracks_skipped == 0, "NBTS NB: ablation stops counting exclusions");
        check(abl.expansions > full.expansions,
              "NBTS NB: ablation spends extra expansions on reverse states");
    }

    // A4 signature readout changes the top-P choice (cut-wire).
    {
        const std::vector<PlannerEdge> e{{0, 1, 1.0}, {1, 2, 1.0}, {0, 2, 2.0}};
        NbtsConfig cfg;
        cfg.budget = 10;
        cfg.top_p = 1;
        cfg.beta = 1.0;
        cfg.signature_weights.fill(0.0f);
        cfg.signature_weights[3] = 1.0f;  // readout of the 0->2 level-1 slot
        cfg.enabled = static_cast<uint8_t>(NbtsComponent::Signature) |
                      static_cast<uint8_t>(NbtsComponent::NonBacktracking) |
                      static_cast<uint8_t>(NbtsComponent::Tropical);
        const NbtsPlan full = nbts_plan(3, e, 0, 2, cfg);
        NbtsConfig ab = cfg;
        ab.enabled = static_cast<uint8_t>(ab.enabled & ~static_cast<uint8_t>(NbtsComponent::Signature));
        const NbtsPlan abl = nbts_plan(3, e, 0, 2, ab);
        check(full.reached_goal && abl.reached_goal, "NBTS A4: both runs reach the goal");
        check(full.expansions == 1 && abl.expansions == 2,
              "NBTS A4: signature directs the search to the goal in one expansion");
        check(full.signature_readout != 0.0 && abl.signature_readout == 0.0,
              "NBTS A4: readout is live only with the component enabled");
        check(full.path_signature.v[3] != 0.0f, "NBTS A4: path signature recorded");
    }

    // A3 tropical potentials prune the decoy branch under a tight budget.
    {
        const std::vector<PlannerEdge> e{
            {0, 1, 0.1}, {1, 2, 0.1}, {2, 3, 0.1}, {3, 4, 10.0}, {0, 4, 5.0}};
        NbtsConfig cfg;
        cfg.budget = 2;
        cfg.top_p = 2;
        cfg.enabled = static_cast<uint8_t>(NbtsComponent::NonBacktracking) |
                      static_cast<uint8_t>(NbtsComponent::Tropical);
        const NbtsPlan full = nbts_plan(5, e, 0, 4, cfg);
        check(full.reached_goal && full.first_goal_expansion == 1,
              "NBTS A3: exact potentials pop the goal first");
        NbtsConfig ab = cfg;
        ab.enabled = static_cast<uint8_t>(ab.enabled & ~static_cast<uint8_t>(NbtsComponent::Tropical));
        const NbtsPlan abl = nbts_plan(5, e, 0, 4, ab);
        check(!abl.reached_goal && abl.status == PlannerStatus::BudgetExhausted,
              "NBTS A3: without potentials the decoy branch exhausts the budget");
    }

    // A1 Sinkhorn quotas correct a signature-distorted top-P choice.
    {
        const std::vector<PlannerEdge> e{
            {0, 1, 1.0}, {1, 2, 2.0}, {1, 3, 1.0}, {2, 4, 1.0}, {3, 4, 3.0}};
        NbtsConfig cfg;
        cfg.budget = 10;
        cfg.top_p = 1;
        cfg.beta = 1.0;
        cfg.quota_weight = 0.5;
        cfg.sinkhorn_eps = 0.1f;
        cfg.sinkhorn_iters = 200;
        cfg.signature_weights.fill(0.0f);
        cfg.signature_weights[4] = 1.0f;  // over-rewards the 1->3 edge
        NbtsFacetCosts facets;
        facets.num_facets = 1;
        facets.cost = {2.0, 0.0, 5.0, 2.0, 2.0};  // facet favours 1->2
        const NbtsPlan full = nbts_plan(5, e, 0, 4, cfg, facets);
        check(full.sinkhorn_used && !full.sinkhorn_fallback,
              "NBTS A1: Sinkhorn converges with a certified residual");
        check(full.sinkhorn_residual <= cfg.sinkhorn_residual_max,
              "NBTS A1: primal-dual gap is under the plan hard line");
        check(full.edge_quota.size() == e.size(), "NBTS A1: quota covers every edge");
        bool nonuniform = false;
        for (double q : full.edge_quota) nonuniform = nonuniform || std::fabs(q - 1.0) > 1e-3;
        check(nonuniform, "NBTS A1: facet costs produce a non-uniform quota");
        check(full.path_cost == 4.0, "NBTS A1: quota steers to the cheaper realized path");
        NbtsConfig ab = cfg;
        ab.enabled = static_cast<uint8_t>(ab.enabled & ~static_cast<uint8_t>(NbtsComponent::Sinkhorn));
        const NbtsPlan abl = nbts_plan(5, e, 0, 4, ab, facets);
        check(abl.edge_quota.empty(), "NBTS A1: ablation allocates no quota");
        check(abl.path_cost == 5.0, "NBTS A1: without quotas the distorted path wins");

        // Missing facets is typed absence with uniform fallback, never a silent accept.
        const NbtsPlan nof = nbts_plan(5, e, 0, 4, cfg);
        check(nof.sinkhorn_fallback && nof.sinkhorn_nodata == "NODATA:sinkhorn-no-facets",
              "NBTS A1: missing facets is NODATA:sinkhorn-no-facets");
    }

    // Negative cycle reaching the goal is a certificate, not a path.
    {
        const std::vector<PlannerEdge> e{{0, 1, 1.0}, {1, 0, -3.0}, {1, 2, 1.0}};
        const NbtsPlan p = nbts_plan(3, e, 0, 2);
        check(p.status == PlannerStatus::NegativeCycle,
              "NBTS: negative cycle to the goal is typed");
        check(p.negative_cycle.size() >= 1 && p.negative_cycle_cost < 0.0,
              "NBTS: negative cycle certificate verifies");
    }

    // Determinism: identical inputs produce identical receipts.
    {
        const std::vector<PlannerEdge> e{
            {0, 1, 1.0}, {1, 2, 0.5}, {0, 2, 2.0}, {2, 3, 1.0}, {1, 3, 3.0}};
        NbtsConfig cfg;
        cfg.budget = 32;
        const NbtsPlan a = nbts_plan(4, e, 0, 3, cfg);
        const NbtsPlan b = nbts_plan(4, e, 0, 3, cfg);
        check(a.path == b.path && a.directed_walk == b.directed_walk &&
                  a.path_cost == b.path_cost && a.expansions == b.expansions,
              "NBTS: plan is deterministic");
    }

    // Ablation report cut-wires: one dedicated fixture per component.
    {
        std::vector<PlannerEdge> chain;
        for (uint32_t i = 0; i + 1 < 5; ++i) {
            chain.push_back({i, i + 1, 1.0});
            chain.push_back({i + 1, i, -1.0});
        }
        NbtsConfig cfg;
        cfg.budget = 5;
        cfg.top_p = 2;
        const NbtsPlan rep = nbts_ablation_report(5, chain, 0, 4, cfg);
        const auto& nb = rep.components[1];
        check(nb.component == NbtsComponent::NonBacktracking && nb.measurable && nb.degrades,
              "NBTS ablation: NB mask removal is measurable and degrades");
        check(nb.delta_backtracks_skipped > 0, "NBTS ablation: NB skip counter drops");
        check(rep.num_components_flagged >= 1,
              "NBTS ablation: non-contributing components are flagged");
    }
    {
        const std::vector<PlannerEdge> e{{0, 1, 1.0}, {1, 2, 1.0}, {0, 2, 2.0}};
        NbtsConfig cfg;
        cfg.budget = 10;
        cfg.top_p = 1;
        cfg.beta = 1.0;
        cfg.signature_weights.fill(0.0f);
        cfg.signature_weights[3] = 1.0f;
        cfg.enabled = static_cast<uint8_t>(NbtsComponent::Signature) |
                      static_cast<uint8_t>(NbtsComponent::NonBacktracking) |
                      static_cast<uint8_t>(NbtsComponent::Tropical);
        const NbtsPlan rep = nbts_ablation_report(3, e, 0, 2, cfg);
        check(rep.components[0].component == NbtsComponent::Signature &&
                  rep.components[0].measurable && rep.components[0].degrades,
              "NBTS ablation: signature removal is measurable and degrades");
        check(rep.components[0].delta_expansions > 0,
              "NBTS ablation: signature removal costs an expansion");
    }
    {
        const std::vector<PlannerEdge> e{
            {0, 1, 0.1}, {1, 2, 0.1}, {2, 3, 0.1}, {3, 4, 10.0}, {0, 4, 5.0}};
        NbtsConfig cfg;
        cfg.budget = 2;
        cfg.top_p = 2;
        cfg.enabled = static_cast<uint8_t>(NbtsComponent::NonBacktracking) |
                      static_cast<uint8_t>(NbtsComponent::Tropical);
        const NbtsPlan rep = nbts_ablation_report(5, e, 0, 4, cfg);
        check(rep.components[2].component == NbtsComponent::Tropical &&
                  rep.components[2].measurable && rep.components[2].degrades,
              "NBTS ablation: tropical removal is measurable and degrades");
        check(rep.components[2].delta_reached_goal > 0,
              "NBTS ablation: tropical removal loses the goal");
    }
    {
        const std::vector<PlannerEdge> e{
            {0, 1, 1.0}, {1, 2, 2.0}, {1, 3, 1.0}, {2, 4, 1.0}, {3, 4, 3.0}};
        NbtsConfig cfg;
        cfg.budget = 10;
        cfg.top_p = 1;
        cfg.beta = 1.0;
        cfg.quota_weight = 0.5;
        cfg.sinkhorn_eps = 0.1f;
        cfg.sinkhorn_iters = 200;
        cfg.signature_weights.fill(0.0f);
        cfg.signature_weights[4] = 1.0f;
        NbtsFacetCosts facets;
        facets.num_facets = 1;
        facets.cost = {2.0, 0.0, 5.0, 2.0, 2.0};
        const NbtsPlan rep = nbts_ablation_report(5, e, 0, 4, cfg, facets);
        check(rep.components[3].component == NbtsComponent::Sinkhorn &&
                  rep.components[3].measurable && rep.components[3].degrades,
              "NBTS ablation: sinkhorn removal is measurable and degrades");
        check(rep.components[3].delta_path_cost > 0,
              "NBTS ablation: sinkhorn removal raises the realized path cost");
    }

    // PUCT matched control: same goal, more expansions to it, deterministic.
    {
        const std::vector<PlannerEdge> e{
            {0, 1, 0.1}, {1, 2, 0.1}, {2, 3, 0.1}, {3, 4, 10.0}, {0, 4, 5.0}};
        NbtsConfig cfg;
        cfg.budget = 8;
        cfg.top_p = 2;
        cfg.enabled = static_cast<uint8_t>(NbtsComponent::NonBacktracking) |
                      static_cast<uint8_t>(NbtsComponent::Tropical);
        const NbtsPlan nb = nbts_plan(5, e, 0, 4, cfg);
        const NbPlan pu = puct_plan(5, e, 0, 4, 8);
        check(nb.reached_goal && pu.status == PlannerStatus::Ok,
              "NBTS vs PUCT: both reach the goal");
        check(nb.first_goal_expansion < pu.expansions,
              "NBTS vs PUCT: NBTS reaches the goal in fewer expansions");
        check(nb.backtracks == 0, "NBTS vs PUCT: NBTS walk never backtracks");
        const NbPlan pu2 = puct_plan(5, e, 0, 4, 8);
        check(pu.path == pu2.path && pu.expanded_nodes == pu2.expanded_nodes,
              "NBTS vs PUCT: PUCT control is deterministic");
    }
}

// NBTS component kill line (REQ-37-11 / CW_37_08): a component whose removal
// does not degrade the outcome must be flagged RED and retired; a component
// with a measurable drop clears the 3% line.
void test_nbts_ablation_kill_line() {
    using cyber::frontier::mathlab_nbts_ablation;
    using cyber::frontier::NbtsComponent;
    using cyber::frontier::NbtsConfig;
    using cyber::frontier::NbtsPlan;
    using cyber::frontier::nbts_ablation_report;

    // Bidirectional chain, no facet costs: Sinkhorn has nothing to allocate.
    const std::vector<PlannerEdge> chain{
        {0, 1, 1.0}, {1, 0, 1.0}, {1, 2, 1.0},
        {2, 1, 1.0}, {2, 3, 1.0}, {3, 2, 1.0}};
    NbtsConfig cfg;
    cfg.budget = 8;
    cfg.top_p = 2;
    const NbtsPlan rep = nbts_ablation_report(4, chain, 0, 3, cfg);

    constexpr std::array<NbtsComponent, 4> kExpected{
        NbtsComponent::Signature, NbtsComponent::NonBacktracking,
        NbtsComponent::Tropical, NbtsComponent::Sinkhorn};
    bool ids_ok = true;
    for (std::size_t i = 0; i < kExpected.size(); ++i) {
        if (rep.components[i].component != kExpected[i]) ids_ok = false;
    }
    check(ids_ok, "NBTS kill line: ablation report carries the 4 components in order");

    const auto sink = mathlab_nbts_ablation(rep, NbtsComponent::Sinkhorn);
    check(sink.retire, "NBTS kill line: zero-drop Sinkhorn ablation retires");
    check(sink.token == "RED:nbts-zero-drop-ablation:sinkhorn",
          "NBTS kill line: zero-drop emits the RED contract token");
    check(sink.effect == 0.0, "NBTS kill line: zero-drop effect is exactly zero");

    const auto nb = mathlab_nbts_ablation(rep, NbtsComponent::NonBacktracking);
    check(nb.ok && !nb.retire, "NBTS kill line: NB mask has a measurable drop");
    check(nb.effect >= 0.03, "NBTS kill line: NB drop clears the 3% line");

    // Disabled component: typed NODATA, never a fabricated RED.
    NbtsConfig no_trop = cfg;
    no_trop.enabled = static_cast<uint8_t>(NbtsComponent::NonBacktracking);
    const NbtsPlan rep2 = nbts_ablation_report(4, chain, 0, 3, no_trop);
    const auto dis = mathlab_nbts_ablation(rep2, NbtsComponent::Tropical);
    check(!dis.ok && !dis.retire &&
              dis.token == "NODATA:ablation-not-applicable:tropical",
          "NBTS kill line: disabled component is typed NODATA");
}

void test_descriptor_and_canary() {
    const auto desc = cyber::frontier::frontier_planner_descriptor();
    check(desc.engine_id == "B292-A2A3",
          "descriptor engine_id matches B292-A2A3");
    check(cyber::frontier::frontier_planner_canary(), "frontier_planner_canary() returns true");
}

uint64_t sm64(uint64_t& s) noexcept {
    uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double sm64_unit(uint64_t& s) noexcept {
    return static_cast<double>(sm64(s) >> 11) * (1.0 / 9007199254740992.0);
}

double sm64_normal(uint64_t& s) noexcept {
    const double u1 = std::max(1e-12, sm64_unit(s));
    const double u2 = sm64_unit(s);
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.28318530717958647692 * u2);
}

// A4: Lyndon-basis level-2 log-signature order sensitivity + AVX2/scalar parity.
void test_logsig_lyndon_order_and_dispatch() {
    using cyber::frontier::kLogSigDim;
    using cyber::frontier::kLogSigPaddedFloats;
    using cyber::frontier::LogSig9;
    using cyber::frontier::logsig_compute_path;
    using cyber::frontier::logsig_dispatch_counters;
    using cyber::frontier::logsig_pair_index;
    using cyber::frontier::logsig_reset_dispatch_counters;

    static_assert(sizeof(LogSig9) == 192, "LogSig9 must be 192 B");

    // Two increments in opposite orders: level-1 sums are identical, level-2 area flips sign!
    std::array<float, kLogSigDim> a{};
    std::array<float, kLogSigDim> b{};
    a[0] = 2.0f;
    b[1] = 3.0f;
    const std::vector<std::array<float, kLogSigDim>> ab{a, b};
    const std::vector<std::array<float, kLogSigDim>> ba{b, a};

    logsig_reset_dispatch_counters();
    const LogSig9 s_ab = logsig_compute_path(ab, /*force_scalar=*/false);
    const LogSig9 s_ba = logsig_compute_path(ba, /*force_scalar=*/false);
    const LogSig9 s_ab_scalar = logsig_compute_path(ab, /*force_scalar=*/true);
    const auto cnt = logsig_dispatch_counters();
    check(cnt.scalar_calls == 2, "A4: scalar oracle dispatch counter incremented");
    check((cnt.avx2_calls + cnt.scalar_calls) == 6, "A4: total BCH dispatch calls exact");

    // Level-1 matches identically.
    for (std::size_t i = 0; i < kLogSigDim; ++i) {
        check(std::fabs(s_ab.v[i] - s_ba.v[i]) <= 1e-6f, "A4: level-1 is order-invariant");
    }
    // Level-2 (0, 1) Lévy area is +3.0 for ab and -3.0 for ba.
    const std::size_t p01 = logsig_pair_index(0, 1);
    check(p01 == 9, "A4: pair index (0,1) == 9");
    check(std::fabs(s_ab.v[p01] - 3.0f) <= 1e-5f, "A4: ab Lévy area == +3.0");
    check(std::fabs(s_ba.v[p01] + 3.0f) <= 1e-5f, "A4: ba Lévy area == -3.0");
    // AVX2/dispatched matches scalar oracle bit-for-bit (within 1e-6).
    for (std::size_t i = 0; i < kLogSigPaddedFloats; ++i) {
        check(std::fabs(s_ab.v[i] - s_ab_scalar.v[i]) <= 1e-6f,
              "A4: dispatched BCH matches scalar oracle");
    }
    check(s_ab.v[45] == 0.0f && s_ab.v[46] == 0.0f && s_ab.v[47] == 0.0f,
          "A4: padding slots stay zero");
}

// A5: Spiked-BBP / Marchenko-Pastur denoiser + NODATA on heavy-tailed input.
void test_spiked_bbp_and_assumption_violation() {
    constexpr uint32_t p = 20;
    constexpr uint32_t n = 400; // gamma = 0.05
    uint64_t rng = 0xA5BB92026ULL;

    // 1. Valid spiked Gaussian Wishart sample covariance (1 strong spike along e_0).
    std::vector<double> cov_ok(static_cast<std::size_t>(p) * p, 0.0);
    for (uint32_t s = 0; s < n; ++s) {
        double x[p]{};
        for (uint32_t j = 0; j < p; ++j) x[j] = sm64_normal(rng);
        x[0] *= 2.5; // variance 6.25 vs bulk 1.0
        for (uint32_t i = 0; i < p; ++i) {
            for (uint32_t j = 0; j < p; ++j) {
                cov_ok[static_cast<std::size_t>(i) * p + j] += x[i] * x[j];
            }
        }
    }
    for (double& v : cov_ok) v /= static_cast<double>(n);

    const auto rok = cyber::frontier::spiked_bbp_denoise(cov_ok, p, n);
    check(rok.status == PlannerStatus::Ok, "A5: spiked Gaussian Wishart passes MP check");
    check(rok.num_spikes >= 1, "A5: detects planted spike above c_+");
    check(rok.denoised_eigenvalues.front() < rok.raw_eigenvalues.front(),
          "A5: BBP shrinks top spike downward");
    check(rok.denoised_cov.size() == cov_ok.size(), "A5: denoised covariance returned");

    // 2. Heavy-tailed / non-MP diagonal spectrum (power-law spread across bulk).
    std::vector<double> cov_heavy(static_cast<std::size_t>(p) * p, 0.0);
    for (uint32_t j = 0; j < p; ++j) {
        const double val = std::pow(1.35, static_cast<double>(j));
        cov_heavy[static_cast<std::size_t>(j) * p + j] = val;
    }
    const auto rbad = cyber::frontier::spiked_bbp_denoise(cov_heavy, p, n);
    check(rbad.status == PlannerStatus::Nodata, "A5: heavy-tailed spectrum returns Nodata");
    check(rbad.nodata_reason.rfind("NODATA:assumption-violated", 0) == 0,
          "A5: heavy-tailed spectrum returns NODATA:assumption-violated");
    check(rbad.bulk_deviation > 0.15, "A5: bulk deviation exceeds 15%");
}

// A7: Sequential-EDFL empirical-Bernstein e-process early stopping.
void test_sequential_edfl_early_stopping() {
    using cyber::frontier::SequentialEdfl;
    using cyber::frontier::SequentialEdflConfig;

    // Under strong alternative (mu = 0.85 > mu0 = 0.5), must stop early.
    SequentialEdflConfig cfg;
    cfg.mu0 = 0.5;
    cfg.alpha = 0.05;
    cfg.n_scale = 80.0;
    cfg.test_greater = true;
    SequentialEdfl edfl(cfg);

    uint64_t rng = 0xEDF12510ULL;
    for (int t = 0; t < 200 && !edfl.stopped(); ++t) {
        const double x = std::clamp(0.85 + 0.1 * sm64_normal(rng), 0.0, 1.0);
        edfl.observe(x);
    }
    check(edfl.stopped(), "A7: Sequential-EDFL rejects H0 early under strong signal");
    check(edfl.state().stop_time > 0 && edfl.state().stop_time < 200,
          "A7: stop_time recorded before horizon");
    check(edfl.state().e_value >= edfl.threshold(), "A7: e-value >= 1/alpha at stop");

    // Under null (mu = 0.4 <= mu0 = 0.5), must NOT stop.
    edfl.reset();
    for (int t = 0; t < 200; ++t) {
        const double x = std::clamp(0.4 + 0.1 * sm64_normal(rng), 0.0, 1.0);
        edfl.observe(x);
    }
    check(!edfl.stopped(), "A7: Sequential-EDFL does not falsely stop under null");

    // Out-of-range sample is rejected without advancing n.
    const uint64_t n_before = edfl.state().n;
    edfl.observe(1.5);
    check(edfl.state().n == n_before, "A7: out-of-range sample rejected");
}

// A7 provider seam (CW_37_07): absent logprobs are typed NODATA, invalid ones
// are all-or-nothing, valid ones advance the e-process.
void test_sequential_edfl_logprob_seam() {
    using cyber::frontier::sequential_edfl_feed_logprobs;
    using cyber::frontier::SequentialEdfl;
    using cyber::frontier::SequentialEdflConfig;

    SequentialEdflConfig cfg;
    cfg.mu0 = 0.5;
    cfg.alpha = 0.05;
    SequentialEdfl edfl(cfg);

    const std::vector<double> empty;
    const auto absent = sequential_edfl_feed_logprobs(edfl, empty);
    check(!absent.ok && absent.reason == "NODATA:logprobs-absent",
          "A7 seam: absent logprobs are NODATA:logprobs-absent");
    check(edfl.state().n == 0, "A7 seam: absence advances no state");

    const std::vector<double> invalid{std::log(0.9), 0.25};
    const auto bad = sequential_edfl_feed_logprobs(edfl, invalid);
    check(!bad.ok && bad.reason == "NODATA:logprob-out-of-domain",
          "A7 seam: positive logprob is out of domain");
    check(edfl.state().n == 0, "A7 seam: invalid span is all-or-nothing");

    std::vector<double> good(120, std::log(0.9));
    const auto fed = sequential_edfl_feed_logprobs(edfl, good);
    check(fed.ok && fed.observed == good.size(),
          "A7 seam: every valid logprob is observed");
    check(fed.stopped, "A7 seam: high token probability rejects H0");
}

// T1: Block-wise FWHT (B=128) zero-multiply involution.
void test_fwht_involution() {
    using cyber::frontier::kFwhtBlockSize;
    std::vector<float> buf(2 * kFwhtBlockSize, 0.0f);
    uint64_t rng = 0xF147128ULL;
    for (float& v : buf) v = static_cast<float>(2.0 * sm64_unit(rng) - 1.0);
    const std::vector<float> orig = buf;

    check(cyber::frontier::fwht_blocks(buf), "T1: fwht_blocks accepts 2*128 length");
    check(cyber::frontier::fwht_blocks(buf), "T1: second fwht_blocks succeeds");
    for (std::size_t i = 0; i < buf.size(); ++i) {
        check(std::fabs(buf[i] - 128.0f * orig[i]) <= 1e-3f,
              "T1: FWHT(FWHT(x)) == 128 * x");
    }

    // Misaligned length fails closed without modifying input.
    std::vector<float> bad(130, 3.0f);
    check(!cyber::frontier::fwht_blocks(bad), "T1: non-multiple of 128 returns false");
    check(bad[0] == 3.0f && bad[129] == 3.0f, "T1: failed call leaves input intact");
}

// M2: Fisher-Rao geodesic distance triangle inequality & OMD simplex/regret.
void test_fisher_rao_and_omd_bandit() {
    using cyber::frontier::fisher_rao_distance;
    using cyber::frontier::OmdRegularizer;
    using cyber::frontier::SimplexOmdBandit;

    const std::vector<double> p{0.7, 0.2, 0.1};
    const std::vector<double> q{0.2, 0.5, 0.3};
    const std::vector<double> r{0.1, 0.1, 0.8};
    const double d_pq = fisher_rao_distance(p, q);
    const double d_qr = fisher_rao_distance(q, r);
    const double d_pr = fisher_rao_distance(p, r);
    const double d_pp = fisher_rao_distance(p, p);
    check(std::fabs(d_pp) < 1e-12, "M2: d_FR(p, p) == 0");
    check(d_pq > 0.0 && std::fabs(d_pq - fisher_rao_distance(q, p)) < 1e-12,
          "M2: d_FR is symmetric and positive");
    check(d_pr <= d_pq + d_qr + 1e-12, "M2: d_FR satisfies triangle inequality");

    const std::vector<double> e0{1.0, 0.0, 0.0};
    const std::vector<double> e1{0.0, 1.0, 0.0};
    check(near(fisher_rao_distance(e0, e1), 3.14159265358979323846, 1e-10),
          "M2: orthogonal vertex Fisher-Rao distance == pi");

    // Negative probability input returns NaN.
    const std::vector<double> bad_p{-0.1, 0.6, 0.5};
    check(std::isnan(fisher_rao_distance(bad_p, q)), "M2: negative probability rejected");

    // Both Tsallis-1/2 and Entropic OMD conserve simplex exactly & beat uniform baseline.
    for (OmdRegularizer reg : {OmdRegularizer::TsallisHalf, OmdRegularizer::Entropic}) {
        SimplexOmdBandit bandit(4, reg, 0.8);
        double cum_loss = 0.0;
        double unif_loss = 0.0;
        const std::vector<double> losses{0.05, 0.6, 0.8, 0.9}; // arm 0 is clearly best
        for (int t = 0; t < 200; ++t) {
            const auto& pr = bandit.probs();
            double sum = 0.0;
            bool nonneg = true;
            for (std::size_t i = 0; i < 4; ++i) {
                sum += pr[i];
                if (pr[i] < 0.0 || !std::isfinite(pr[i])) nonneg = false;
                cum_loss += pr[i] * losses[i];
                unif_loss += 0.25 * losses[i];
            }
            check(nonneg && std::fabs(sum - 1.0) <= 1e-12,
                  "M2: OMD maintains exact simplex conservation and non-negativity");
            check(bandit.update_full_info(losses), "M2: OMD full-info update succeeds");
        }
        check(cum_loss < unif_loss * 0.5,
              "M2: OMD concentrates strongly on optimal arm (low regret)");
        check(bandit.probs()[0] > 0.85, "M2: OMD puts >85% mass on best arm");
    }

    // Bandit importance-weighted update handles huge loss/p without NaN or negative probs.
    SimplexOmdBandit b2(3, OmdRegularizer::TsallisHalf, 0.5);
    check(b2.update_bandit(1, 1.0), "M2: bandit update succeeds");
    double s = 0.0;
    for (double v : b2.probs()) {
        check(v >= 0.0 && std::isfinite(v), "M2: bandit update keeps probs finite and >= 0");
        s += v;
    }
    check(std::fabs(s - 1.0) <= 1e-12, "M2: bandit update conserves simplex sum == 1");
}

} // namespace

int main() {
    test_tropical_potentials_against_bruteforce();
    test_bethe_hessian_order();
    test_nb_plan_zero_backtrack_invariant();
    test_nbts_composite();
    test_nbts_ablation_kill_line();
    test_descriptor_and_canary();
    test_logsig_lyndon_order_and_dispatch();
    test_spiked_bbp_and_assumption_violation();
    test_sequential_edfl_early_stopping();
    test_sequential_edfl_logprob_seam();
    test_fwht_involution();
    test_fisher_rao_and_omd_bandit();

    std::cout << "frontier_planner: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
