#pragma once

// Plan 37 NBTS closure - full 4-component composite, 4 single-component
// ablations, and the pre-registered PUCT kill line with a two-sided cut-wire.
//
// Pre-registration (fixed before any measurement; changing it is a new trial):
//   * success@budget(instance) := reached the goal within `budget` expansions
//     AND realised path cost <= (1 + success_cost_slack) * exact shortest cost.
//     The exact cost comes from cyber::frontier::tropical_potentials (Dijkstra
//     for non-negative costs); an unreachable goal is not a success for anyone.
//   * whole-algorithm kill line (Plan 37 §3): NBTS is KEPT only when
//       effect = success_rate(NBTS) - success_rate(tuned PUCT) >= +0.10,
//       the paired-bootstrap 95% CI lower bound is > 0,
//     AND wall_ratio(NBTS / tuned PUCT) <= 1.30.
//     Otherwise it is RETIRED. Both sides are always recorded.
//   * component kill line (REQ-37-11): removing any single NBTS component must
//     drop success@budget by >= 0.03, else the component is flagged for
//     retirement (NODATA:ablation-below-3pct).
//   * cut-wires (two-sided):
//       CW_37_01 identity control - PUCT vs PUCT must yield effect exactly 0;
//       CW_37_03 backtrack trap  - NB mask on => 0 emitted backtracks, NB mask
//                                  off => at least one instance emits one.
//     A cut-wire that does not trip is a RED harness failure, not a pass.
//
// PUCT tuning is in-sample over a pre-registered grid and that limitation is
// recorded in the report (`puct_c_grid`, `puct_tuning` = "in-sample").
//
// Timings are single-host wall-clock medians and are marked noisy; they are
// never converted into a speedup claim.

#include "cyber/frontier_planner.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier {

struct NbtsKilllineConfig {
    uint32_t budget = 256;
    uint32_t num_instances = 24;
    uint64_t seed = 0x37A4B7E5ULL;
    double success_cost_slack = 0.10;
    double min_effect = 0.10;         // +10% success@budget
    double max_wall_ratio = 1.30;
    double min_ablation_drop = 0.03;
    uint32_t bootstrap_resamples = 2000;
    std::array<double, 4> puct_c_grid{0.5, 1.0, 1.4, 2.0};
    NbtsConfig nbts{};
};

struct NbtsKilllineInstance {
    uint32_t n = 0;
    std::vector<PlannerEdge> edges;
    uint32_t start = 0;
    uint32_t goal = 0;
    double optimal_cost = 0.0;  // exact shortest path cost (finite by construction)
};

struct NbtsKilllineReport {
    bool ok = false;
    std::string verdict = "NODATA:not-run";  // KEPT | RETIRED | NODATA:<reason>
    std::string detail;

    uint32_t instances = 0;
    uint32_t nbts_success = 0;
    uint32_t puct_success = 0;
    double nbts_success_rate = 0.0;
    double puct_success_rate = 0.0;
    double effect = 0.0;
    double ci_lo = 0.0;
    double ci_hi = 0.0;
    double wall_ratio = 1.0;  // NBTS median total / tuned PUCT median total
    double nbts_wall_ms = 0.0;
    double puct_wall_ms = 0.0;
    bool timings_noisy = true;

    double puct_c_used = 1.4;
    std::string puct_tuning = "in-sample";

    // Per-component ablation success drop (full - ablated), positive => helps.
    std::array<double, 4> ablation_drop{};
    std::array<std::string, 4> ablation_token{};
    bool all_components_degrade = false;

    // Cut-wire observations.
    bool identity_control_collapsed = false;  // CW_37_01
    bool nb_mask_zero_backtracks = false;      // CW_37_03, masked side
    bool nb_ablation_emits_backtrack = false;  // CW_37_03, trap side (bare)
    // Same trap with the exact A3 heuristic active: expected false because a
    // reverse edge never outranks a reachable goal under an exact h.
    bool nb_ablation_emits_backtrack_with_tropical = false;

    // Kill-line booleans (true => the line trips => retire).
    bool effect_killline_trips = true;
    bool ci_killline_trips = true;
    bool time_killline_trips = true;

    uint32_t sinkhorn_used_instances = 0;
    uint32_t sinkhorn_fallback_instances = 0;
    uint64_t seed_used = 0;
};

// Deterministic sparse directed suite: a guaranteed chain start -> goal plus
// random forward/reverse chords (the reverse chords are the backtracking trap).
std::vector<NbtsKilllineInstance> nbts_killline_suite(uint32_t count, uint64_t seed);

// Runs the full composite, the four ablations, tuned PUCT and the cut-wires.
NbtsKilllineReport nbts_killline_eval(const NbtsKilllineConfig& cfg = {});

} // namespace cyber::frontier
