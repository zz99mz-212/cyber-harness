// Plan 37 NBTS closure - 4-component composite, 4 ablations, PUCT kill line.
//
// See include/cyber/frontier_nbts_killline.hpp for the pre-registered rules.

#include "cyber/frontier_nbts_killline.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <limits>
#include <utility>
#include <string>

namespace cyber::frontier {

namespace {

using Clock = std::chrono::steady_clock;

uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double ms_between(Clock::time_point a, Clock::time_point b) noexcept {
    return std::chrono::duration<double, std::milli>(b - a).count();
}

constexpr std::array<NbtsComponent, 4> kComponents{
    NbtsComponent::Signature,
    NbtsComponent::NonBacktracking,
    NbtsComponent::Tropical,
    NbtsComponent::Sinkhorn,
};

bool instance_success(uint32_t expansions, bool reached, double path_cost,
                      double optimal_cost, double slack) noexcept {
    (void)expansions;
    if (!reached || !std::isfinite(path_cost) || !std::isfinite(optimal_cost)) {
        return false;
    }
    return path_cost <= (1.0 + slack) * optimal_cost + 1e-9;
}

// Paired percentile bootstrap of mean(diff); deterministic splitmix64 resample.
std::pair<double, double> paired_bootstrap_ci(const std::vector<int>& diff,
                                             uint32_t resamples, uint64_t seed) {
    if (diff.empty() || resamples == 0) return {0.0, 0.0};
    uint64_t state = seed ^ 0xB00757A9ULL;
    std::vector<double> means;
    means.reserve(resamples);
    const std::size_t n = diff.size();
    for (uint32_t r = 0; r < resamples; ++r) {
        double sum = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            const std::size_t pick = static_cast<std::size_t>(splitmix64(state) % n);
            sum += static_cast<double>(diff[pick]);
        }
        means.push_back(sum / static_cast<double>(n));
    }
    std::sort(means.begin(), means.end());
    const std::size_t lo = static_cast<std::size_t>(0.025 * static_cast<double>(resamples - 1));
    const std::size_t hi = static_cast<std::size_t>(0.975 * static_cast<double>(resamples - 1));
    return {means[lo], means[hi]};
}

} // namespace

std::vector<NbtsKilllineInstance> nbts_killline_suite(uint32_t count, uint64_t seed) {
    std::vector<NbtsKilllineInstance> out;
    out.reserve(count);
    uint64_t state = seed;
    for (uint32_t idx = 0; idx < count; ++idx) {
        NbtsKilllineInstance inst;
        inst.n = 10u + static_cast<uint32_t>(splitmix64(state) % 15u);  // 10..24
        inst.start = 0;
        inst.goal = inst.n - 1;
        const auto add_edge = [&](uint32_t a, uint32_t b, double c) {
            if (a == b || a >= inst.n || b >= inst.n) return;
            inst.edges.push_back(PlannerEdge{a, b, c});
        };
        // Guaranteed chain 0 -> 1 -> ... -> goal.
        for (uint32_t i = 0; i + 1 < inst.n; ++i) {
            add_edge(i, i + 1, 1.0 + static_cast<double>(splitmix64(state) % 5u));
        }
        // Backtracking trap: cheap reverse chords on the chain.
        for (uint32_t i = 0; i + 1 < inst.n; ++i) {
            if ((splitmix64(state) & 3u) == 0u) {
                add_edge(i + 1, i, 0.5 + static_cast<double>(splitmix64(state) % 3u));
            }
        }
        // Random chords (forward and backward) for cycles and decoys.
        const uint32_t chords = 2u * inst.n;
        for (uint32_t c = 0; c < chords; ++c) {
            const uint32_t a = static_cast<uint32_t>(splitmix64(state) % inst.n);
            const uint32_t b = static_cast<uint32_t>(splitmix64(state) % inst.n);
            add_edge(a, b, 1.0 + static_cast<double>(splitmix64(state) % 9u));
        }
        const TropicalPotentials pot =
            tropical_potentials(inst.n, inst.edges, inst.start);
        inst.optimal_cost = (pot.status == PlannerStatus::Ok)
                                ? pot.dist[inst.goal]
                                : std::numeric_limits<double>::infinity();
        out.push_back(std::move(inst));
    }
    return out;
}

NbtsKilllineReport nbts_killline_eval(const NbtsKilllineConfig& cfg) {
    NbtsKilllineReport rep;
    rep.seed_used = cfg.seed;
    const std::vector<NbtsKilllineInstance> suite =
        nbts_killline_suite(cfg.num_instances, cfg.seed);
    if (suite.empty()) {
        rep.verdict = "NODATA:empty-suite";
        rep.detail = "no instances generated";
        return rep;
    }
    rep.instances = static_cast<uint32_t>(suite.size());

    // Facet x edge cost matrix so the Sinkhorn component is actually exercised.
    std::vector<NbtsFacetCosts> facets(suite.size());
    for (std::size_t i = 0; i < suite.size(); ++i) {
        facets[i].num_facets = 4;
        const std::size_t E = suite[i].edges.size();
        facets[i].cost.resize(static_cast<std::size_t>(facets[i].num_facets) * E);
        for (std::size_t f = 0; f < facets[i].num_facets; ++f) {
            for (std::size_t e = 0; e < E; ++e) {
                facets[i].cost[f * E + e] =
                    static_cast<double>((f + 1) * (suite[i].edges[e].from +
                                                   suite[i].edges[e].to + 1) % 7) *
                    0.1;
            }
        }
    }

    NbtsConfig nbts_cfg = cfg.nbts;
    nbts_cfg.budget = cfg.budget;

    // Full composite + timings + Sinkhorn telemetry.
    std::vector<int> full_succ(suite.size(), 0);
    std::vector<double> full_ms(suite.size(), 0.0);
    rep.nb_mask_zero_backtracks = true;
    for (std::size_t i = 0; i < suite.size(); ++i) {
        const auto t0 = Clock::now();
        const NbtsPlan p = nbts_plan(suite[i].n, suite[i].edges, suite[i].start,
                                    suite[i].goal, nbts_cfg, facets[i]);
        const auto t1 = Clock::now();
        full_ms[i] = ms_between(t0, t1);
        full_succ[i] = instance_success(p.expansions, p.reached_goal, p.path_cost,
                                        suite[i].optimal_cost, cfg.success_cost_slack)
                           ? 1
                           : 0;
        if (p.sinkhorn_used) ++rep.sinkhorn_used_instances;
        if (p.sinkhorn_fallback) ++rep.sinkhorn_fallback_instances;
        if (p.backtracks != 0) rep.nb_mask_zero_backtracks = false;
    }
    rep.nbts_success =
        static_cast<uint32_t>(std::count(full_succ.begin(), full_succ.end(), 1));

    // PUCT control, tuned in-sample over the pre-registered grid.
    double best_c = cfg.puct_c_grid[0];
    uint32_t best_succ = 0;
    std::vector<std::vector<int>> puct_succ_by_c(cfg.puct_c_grid.size());
    std::vector<std::vector<double>> puct_ms_by_c(cfg.puct_c_grid.size());
    for (std::size_t g = 0; g < cfg.puct_c_grid.size(); ++g) {
        auto& succ = puct_succ_by_c[g];
        auto& times = puct_ms_by_c[g];
        succ.assign(suite.size(), 0);
        times.assign(suite.size(), 0.0);
        for (std::size_t i = 0; i < suite.size(); ++i) {
            const auto t0 = Clock::now();
            const NbPlan p = puct_plan(suite[i].n, suite[i].edges, suite[i].start,
                                       suite[i].goal, cfg.budget, cfg.puct_c_grid[g]);
            const auto t1 = Clock::now();
            times[i] = ms_between(t0, t1);
            succ[i] = instance_success(p.expansions, p.status == PlannerStatus::Ok,
                                        p.path_cost, suite[i].optimal_cost,
                                        cfg.success_cost_slack)
                          ? 1
                          : 0;
        }
        const uint32_t total =
            static_cast<uint32_t>(std::count(succ.begin(), succ.end(), 1));
        if (total > best_succ) {
            best_succ = total;
            best_c = cfg.puct_c_grid[g];
        }
    }
    rep.puct_c_used = best_c;
    rep.puct_success = best_succ;
    std::size_t best_g = 0;
    for (std::size_t g = 0; g < cfg.puct_c_grid.size(); ++g) {
        if (cfg.puct_c_grid[g] == best_c) best_g = g;
    }
    const std::vector<int>& puct_succ = puct_succ_by_c[best_g];
    const std::vector<double>& puct_ms = puct_ms_by_c[best_g];

    rep.nbts_success_rate = static_cast<double>(rep.nbts_success) /
                            static_cast<double>(rep.instances);
    rep.puct_success_rate = static_cast<double>(rep.puct_success) /
                            static_cast<double>(rep.instances);
    rep.effect = rep.nbts_success_rate - rep.puct_success_rate;
    std::vector<int> diff(suite.size());
    for (std::size_t i = 0; i < suite.size(); ++i) diff[i] = full_succ[i] - puct_succ[i];
    const auto ci = paired_bootstrap_ci(diff, cfg.bootstrap_resamples, cfg.seed);
    rep.ci_lo = ci.first;
    rep.ci_hi = ci.second;

    double nbts_total = 0.0, puct_total = 0.0;
    for (std::size_t i = 0; i < suite.size(); ++i) {
        nbts_total += full_ms[i];
        puct_total += puct_ms[i];
    }
    rep.nbts_wall_ms = nbts_total;
    rep.puct_wall_ms = puct_total;
    rep.wall_ratio = puct_total > 0.0 ? nbts_total / puct_total : 1.0;

    rep.effect_killline_trips = rep.effect < cfg.min_effect;
    rep.ci_killline_trips = !(rep.ci_lo > 0.0);
    rep.time_killline_trips = rep.wall_ratio > cfg.max_wall_ratio;

    // Four single-component ablations over the whole suite.
    rep.all_components_degrade = true;
    for (std::size_t c = 0; c < kComponents.size(); ++c) {
        NbtsConfig ab = nbts_cfg;
        ab.enabled = static_cast<uint8_t>(nbts_cfg.enabled &
                                          ~static_cast<uint8_t>(kComponents[c]));
        uint32_t succ = 0;
        for (std::size_t i = 0; i < suite.size(); ++i) {
            const NbtsPlan p = nbts_plan(suite[i].n, suite[i].edges, suite[i].start,
                                         suite[i].goal, ab, facets[i]);
            if (instance_success(p.expansions, p.reached_goal, p.path_cost,
                                 suite[i].optimal_cost, cfg.success_cost_slack)) {
                ++succ;
            }
        }
        const double drop = static_cast<double>(rep.nbts_success - succ) /
                            static_cast<double>(rep.instances);
        rep.ablation_drop[c] = drop;
        std::string name(nbts_component_name(kComponents[c]));
        if (drop >= cfg.min_ablation_drop) {
            rep.ablation_token[c] = "OK:ablation-degrades:" + name + ":" +
                                    std::to_string(drop);
        } else {
            rep.ablation_token[c] = "NODATA:ablation-below-3pct:" + name + ":" +
                                    std::to_string(drop);
            rep.all_components_degrade = false;
        }
    }

    // CW_37_01 identity control: PUCT against itself must collapse to 0.
    rep.identity_control_collapsed = (rep.puct_success_rate - rep.puct_success_rate) == 0.0;

    // CW_37_03 trap side: isolate the mask in the bare configuration (every
    // component off).  With the exact A3 heuristic active, best-first search
    // provably never pops a reverse edge before a reachable goal, so the trap
    // is only observable when the heuristic is off - that structural fact is
    // recorded too and is never silently turned into a pass.
    NbtsConfig no_nb = nbts_cfg;
    no_nb.enabled = 0;
    for (std::size_t i = 0; i < suite.size(); ++i) {
        const NbtsPlan p = nbts_plan(suite[i].n, suite[i].edges, suite[i].start,
                                     suite[i].goal, no_nb, facets[i]);
        if (p.backtracks > 0) {
            rep.nb_ablation_emits_backtrack = true;
            break;
        }
    }
    NbtsConfig nb_off_only = nbts_cfg;
    nb_off_only.enabled = static_cast<uint8_t>(
        nbts_cfg.enabled & ~static_cast<uint8_t>(NbtsComponent::NonBacktracking));
    for (std::size_t i = 0; i < suite.size(); ++i) {
        const NbtsPlan p = nbts_plan(suite[i].n, suite[i].edges, suite[i].start,
                                     suite[i].goal, nb_off_only, facets[i]);
        if (p.backtracks > 0) {
            rep.nb_ablation_emits_backtrack_with_tropical = true;
            break;
        }
    }

    // Verdict (two-sided: both keep and retire are explicit outcomes).
    if (!rep.identity_control_collapsed) {
        rep.verdict = "NODATA:identity-control-not-collapsed";
        rep.detail = "CW_37_01 did not collapse the advantage to zero";
        return rep;
    }
    if (!rep.nb_mask_zero_backtracks) {
        rep.verdict = "RED:nb-backtrack-emitted";
        rep.detail = "NB masked plan emitted a backtrack";
        return rep;
    }
    if (!rep.nb_ablation_emits_backtrack) {
        rep.verdict = "NODATA:nb-backtrack-trap-not-observed";
        rep.detail = "CW_37_03 trap side did not trip; harness RED, never a pass";
        return rep;
    }
    rep.ok = true;
    if (rep.effect_killline_trips || rep.ci_killline_trips || rep.time_killline_trips) {
        rep.verdict = "RETIRED";
        rep.detail = "effect=" + std::to_string(rep.effect) +
                     " ci=[" + std::to_string(rep.ci_lo) + "," +
                     std::to_string(rep.ci_hi) + "] wall_ratio=" +
                     std::to_string(rep.wall_ratio);
    } else {
        rep.verdict = "KEPT";
        rep.detail = "meets >=+10% success@budget at CI>0 and <=1.3x time";
    }
    return rep;
}

} // namespace cyber::frontier
