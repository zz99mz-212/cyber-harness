#include "cyber/sheaf_efe_forager.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace cyber::sheaf_efe {
namespace {

double clamp_prob(double p) noexcept {
    if (!std::isfinite(p)) return 0.5;
    if (p < 0.0) return 0.0;
    if (p > 1.0) return 1.0;
    return p;
}

double clamp_nonneg(double v) noexcept {
    if (!std::isfinite(v) || v <= 0.0) return 0.0;
    return v;
}

double finite_or_zero(double v) noexcept {
    return std::isfinite(v) ? v : 0.0;
}

double kl_bernoulli_bits(double p, double m) noexcept {
    double sum = 0.0;
    if (p > 0.0) sum += p * std::log2(p / m);
    const double np = 1.0 - p;
    const double nm = 1.0 - m;
    if (np > 0.0) sum += np * std::log2(np / nm);
    return sum;
}

struct NormalizedChunk {
    std::string                   id;
    uint64_t                      tokens    = 0;
    double                        epistemic = 0.0;
    double                        pragmatic = 0.0;
    std::set<std::string>         covered;
    std::map<std::string, double> beliefs;
};

std::map<std::string, double> extract_beliefs(const std::vector<LocalBelief>& raw) {
    std::map<std::string, double> out;
    for (const LocalBelief& b : raw) {
        if (b.variable.empty() || !std::isfinite(b.p)) continue;
        out[b.variable] = clamp_prob(b.p);
    }
    return out;
}

struct EdgeInfo {
    std::size_t to     = 0;
    double      weight = 0.0; // sum_{shared v} (p_to(v) - p_from(v))
};

// Computes JS disagreement and fundamental-cycle obstruction proxy on a list of
// nodes already sorted lexicographically by id.
SheafEfeReport evaluate_nodes(const std::vector<const NormalizedChunk*>& nodes,
                              double beta, double gamma) {
    SheafEfeReport report;
    report.beta   = clamp_nonneg(beta);
    report.gamma  = clamp_nonneg(gamma);
    report.active = (report.beta > 0.0 || report.gamma > 0.0);

    bool any_beliefs = false;
    for (const NormalizedChunk* nc : nodes) {
        if (!nc->beliefs.empty()) {
            any_beliefs = true;
            break;
        }
    }
    if (report.active && !any_beliefs) {
        report.nodata = "NODATA:sheaf-no-beliefs";
    }

    const std::size_t n = nodes.size();
    std::vector<std::vector<EdgeInfo>> adj(n);
    std::vector<std::pair<std::size_t, std::size_t>> edges;
    std::map<std::pair<std::size_t, std::size_t>, double> edge_weight;

    for (std::size_t i = 0; i < n; ++i) {
        const auto& bi = nodes[i]->beliefs;
        if (bi.empty()) continue;
        for (std::size_t j = i + 1; j < n; ++j) {
            const auto& bj = nodes[j]->beliefs;
            if (bj.empty()) continue;

            auto it1 = bi.begin();
            auto it2 = bj.begin();
            std::size_t shared = 0;
            double delta_sum   = 0.0;
            while (it1 != bi.end() && it2 != bj.end()) {
                if (it1->first < it2->first) {
                    ++it1;
                } else if (it2->first < it1->first) {
                    ++it2;
                } else {
                    ++shared;
                    report.raw_js += js_divergence_bernoulli(it1->second, it2->second);
                    delta_sum += (it2->second - it1->second);
                    ++it1;
                    ++it2;
                }
            }
            if (shared > 0) {
                ++report.overlap_pairs;
                report.overlap_variables += shared;
                adj[i].push_back(EdgeInfo{j, delta_sum});
                adj[j].push_back(EdgeInfo{i, -delta_sum});
                edges.emplace_back(i, j);
                edge_weight.emplace(std::make_pair(i, j), delta_sum);
                edge_weight.emplace(std::make_pair(j, i), -delta_sum);
            }
        }
    }

    // Deterministic spanning forest via BFS per component (nodes sorted by id,
    // adjacency lists constructed in ascending node-index order).
    const std::size_t kNoParent = n;
    std::vector<char> visited(n, 0);
    std::vector<std::size_t> parent(n, kNoParent);
    std::vector<std::size_t> depth(n, 0);
    std::set<std::pair<std::size_t, std::size_t>> tree_edges;

    for (std::size_t root = 0; root < n; ++root) {
        if (visited[root] != 0 || adj[root].empty()) continue;
        std::vector<std::size_t> queue;
        queue.push_back(root);
        visited[root] = 1;
        for (std::size_t qh = 0; qh < queue.size(); ++qh) {
            const std::size_t u = queue[qh];
            for (const EdgeInfo& e : adj[u]) {
                if (visited[e.to] != 0) continue;
                visited[e.to] = 1;
                parent[e.to]  = u;
                depth[e.to]   = depth[u] + 1;
                const std::size_t a = std::min(u, e.to);
                const std::size_t b = std::max(u, e.to);
                tree_edges.emplace(a, b);
                queue.push_back(e.to);
            }
        }
    }

    // One fundamental cycle per non-tree edge.
    for (const auto& [u, v] : edges) {
        if (tree_edges.count({u, v}) != 0) continue;
        std::vector<std::size_t> path_u;
        std::vector<std::size_t> path_v;
        std::size_t a = u;
        std::size_t b = v;
        while (depth[a] > depth[b]) {
            path_u.push_back(a);
            a = parent[a];
        }
        while (depth[b] > depth[a]) {
            path_v.push_back(b);
            b = parent[b];
        }
        while (a != b) {
            path_u.push_back(a);
            path_v.push_back(b);
            a = parent[a];
            b = parent[b];
        }
        // Simple cycle: lca -> ... -> u -> v -> ... -> (child of lca)
        std::vector<std::size_t> cyc;
        cyc.reserve(1 + path_u.size() + path_v.size());
        cyc.push_back(a);
        for (auto it = path_u.rbegin(); it != path_u.rend(); ++it) cyc.push_back(*it);
        for (std::size_t node : path_v) cyc.push_back(node);

        // Rotate so smallest node index (= lexicographically smallest id) is first.
        auto min_it = std::min_element(cyc.begin(), cyc.end());
        std::rotate(cyc.begin(), min_it, cyc.end());
        // Canonical direction: smaller neighbour comes second.
        if (cyc.size() >= 3 && cyc.back() < cyc[1]) {
            std::reverse(cyc.begin() + 1, cyc.end());
        }

        double signed_sum = 0.0;
        for (std::size_t k = 0; k < cyc.size(); ++k) {
            const std::size_t src = cyc[k];
            const std::size_t dst = cyc[(k + 1) % cyc.size()];
            const auto wit = edge_weight.find({src, dst});
            if (wit != edge_weight.end()) signed_sum += wit->second;
        }
        CycleObs obs;
        obs.nodes.reserve(cyc.size());
        for (std::size_t idx : cyc) obs.nodes.push_back(nodes[idx]->id);
        std::ostringstream nm;
        for (std::size_t k = 0; k < obs.nodes.size(); ++k) {
            nm << obs.nodes[k] << "->";
        }
        nm << obs.nodes.front();
        obs.name        = nm.str();
        obs.signed_sum  = signed_sum;
        obs.obstruction = std::fabs(signed_sum);
        report.cycles.push_back(std::move(obs));
    }

    std::sort(report.cycles.begin(), report.cycles.end(),
              [](const CycleObs& x, const CycleObs& y) { return x.name < y.name; });
    for (const CycleObs& c : report.cycles) {
        report.raw_obstruction += c.obstruction;
    }
    report.penalty = report.beta * report.raw_js + report.gamma * report.raw_obstruction;
    return report;
}

double variable_weight(const SheafEfeOptions& options, const std::string& var) noexcept {
    const auto it = options.variable_weights.find(var);
    if (it == options.variable_weights.end()) return 1.0;
    return clamp_nonneg(it->second);
}

double novelty_fraction(const NormalizedChunk& chunk,
                        const std::set<std::string>& already_covered,
                        const SheafEfeOptions& options) noexcept {
    if (chunk.covered.empty()) return 1.0;
    double total_w = 0.0;
    double new_w   = 0.0;
    for (const std::string& var : chunk.covered) {
        const double w = variable_weight(options, var);
        total_w += w;
        if (already_covered.count(var) == 0) new_w += w;
    }
    if (total_w <= 0.0) return 0.0;
    return new_w / total_w;
}

std::vector<NormalizedChunk> normalize_candidates(std::span<const SheafChunk> candidates) {
    std::vector<SheafChunk> sorted(candidates.begin(), candidates.end());
    std::sort(sorted.begin(), sorted.end(),
              [](const SheafChunk& a, const SheafChunk& b) { return a.id < b.id; });
    std::vector<NormalizedChunk> out;
    out.reserve(sorted.size());
    std::set<std::string> seen;
    for (const SheafChunk& c : sorted) {
        if (!c.available) continue;
        if (!seen.insert(c.id).second) continue;
        NormalizedChunk nc;
        nc.id        = c.id;
        nc.tokens    = c.tokens;
        nc.epistemic = finite_or_zero(c.epistemic);
        nc.pragmatic = finite_or_zero(c.pragmatic);
        for (const std::string& v : c.covered_variables) {
            if (!v.empty()) nc.covered.insert(v);
        }
        nc.beliefs = extract_beliefs(c.beliefs);
        out.push_back(std::move(nc));
    }
    return out;
}

} // namespace

double js_divergence_bernoulli(double p, double q) noexcept {
    p = clamp_prob(p);
    q = clamp_prob(q);
    if (p == q) return 0.0;
    if (p > q) std::swap(p, q); // bit-exact symmetry
    const double m  = 0.5 * (p + q);
    const double js = 0.5 * (kl_bernoulli_bits(p, m) + kl_bernoulli_bits(q, m));
    if (!std::isfinite(js) || js <= 0.0) return 0.0;
    if (js >= 1.0) return 1.0;
    return js;
}

double js_divergence_categorical(std::span<const double> a,
                                 std::span<const double> b) noexcept {
    const std::size_t n = std::max(a.size(), b.size());
    if (n == 0) return 0.0;
    double sum_a = 0.0;
    double sum_b = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        if (i < a.size()) sum_a += clamp_nonneg(a[i]);
        if (i < b.size()) sum_b += clamp_nonneg(b[i]);
    }
    if (sum_a <= 0.0 || sum_b <= 0.0) return 0.0;
    double js = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double pa = (i < a.size()) ? (clamp_nonneg(a[i]) / sum_a) : 0.0;
        const double pb = (i < b.size()) ? (clamp_nonneg(b[i]) / sum_b) : 0.0;
        const double m  = 0.5 * (pa + pb);
        if (pa > 0.0) js += 0.5 * pa * std::log2(pa / m);
        if (pb > 0.0) js += 0.5 * pb * std::log2(pb / m);
    }
    if (!std::isfinite(js) || js <= 0.0) return 0.0;
    if (js >= 1.0) return 1.0;
    return js;
}

SheafEfeReport evaluate_set(std::span<const SheafChunk> selected,
                            double beta, double gamma) {
    std::vector<NormalizedChunk> norm;
    norm.reserve(selected.size());
    std::map<std::string, std::size_t> by_id;
    for (const SheafChunk& c : selected) {
        NormalizedChunk nc;
        nc.id        = c.id;
        nc.tokens    = c.tokens;
        nc.epistemic = finite_or_zero(c.epistemic);
        nc.pragmatic = finite_or_zero(c.pragmatic);
        nc.beliefs   = extract_beliefs(c.beliefs);
        const auto it = by_id.find(nc.id);
        if (it == by_id.end()) {
            by_id.emplace(nc.id, norm.size());
            norm.push_back(std::move(nc));
        } else {
            norm[it->second] = std::move(nc);
        }
    }
    std::vector<const NormalizedChunk*> ptrs;
    ptrs.reserve(norm.size());
    for (const NormalizedChunk& nc : norm) ptrs.push_back(&nc);
    std::sort(ptrs.begin(), ptrs.end(),
              [](const NormalizedChunk* a, const NormalizedChunk* b) {
                  return a->id < b->id;
              });
    return evaluate_nodes(ptrs, beta, gamma);
}

std::string SheafEfeResult::serialize() const {
    std::ostringstream out;
    out << "SHEAF-EFE-RESULT v1\n";
    out << "nodata=" << (nodata.empty() ? "-" : nodata) << "\n";
    out << "stopped_priced=" << (stopped_priced ? 1 : 0) << "\n";
    out << "tokens_used=" << tokens_used << "\n";
    out << std::setprecision(17);
    out << "plain_value=" << plain_value << "\n";
    out << "sheaf_value=" << sheaf_value << "\n";
    out << "report_active=" << (report.active ? 1 : 0) << "\n";
    out << "report_beta=" << report.beta << "\n";
    out << "report_gamma=" << report.gamma << "\n";
    out << "report_raw_js=" << report.raw_js << "\n";
    out << "report_raw_obstruction=" << report.raw_obstruction << "\n";
    out << "report_penalty=" << report.penalty << "\n";
    out << "report_overlap_pairs=" << report.overlap_pairs << "\n";
    out << "report_overlap_variables=" << report.overlap_variables << "\n";
    out << "report_nodata=" << (report.nodata.empty() ? "-" : report.nodata) << "\n";

    std::vector<CycleObs> cycles = report.cycles;
    std::sort(cycles.begin(), cycles.end(),
              [](const CycleObs& a, const CycleObs& b) { return a.name < b.name; });
    out << "cycles=" << cycles.size() << "\n";
    for (const CycleObs& c : cycles) {
        out << "cycle=" << c.name << " signed_sum=" << c.signed_sum
            << " obstruction=" << c.obstruction << "\n";
    }
    out << "steps=" << steps.size() << "\n";
    for (const SelectionStep& s : steps) {
        out << "step=" << s.id
            << " gross_plain=" << s.gross_plain
            << " token_cost=" << s.token_cost
            << " js_delta=" << s.js_delta
            << " obstruction_delta=" << s.obstruction_delta
            << " marginal=" << s.marginal
            << " tokens_after=" << s.tokens_after << "\n";
    }
    return out.str();
}

SheafEfeResult select_plain(std::span<const SheafChunk> candidates,
                            const SheafEfeOptions& options) {
    SheafEfeResult result;
    result.report.active = false;
    result.report.beta   = 0.0;
    result.report.gamma  = 0.0;

    if (options.token_budget == 0) {
        result.nodata = "NODATA:zero-budget";
        return result;
    }
    const std::vector<NormalizedChunk> pool = normalize_candidates(candidates);
    if (pool.empty()) {
        result.nodata = "NODATA:no-context-source";
        return result;
    }

    const double token_price = clamp_nonneg(options.token_price);
    std::vector<char> used(pool.size(), 0);
    std::set<std::string> covered;

    while (true) {
        bool        have         = false;
        std::size_t best_idx     = pool.size();
        double      best_gross   = 0.0;
        double      best_tcost   = 0.0;
        double      best_marg    = 0.0;

        for (std::size_t i = 0; i < pool.size(); ++i) {
            if (used[i] != 0) continue;
            const NormalizedChunk& c = pool[i];
            if (c.tokens > options.token_budget - result.tokens_used) continue;

            const double nov   = novelty_fraction(c, covered, options);
            const double gross = (c.epistemic + c.pragmatic) * nov;
            const double tcost = token_price * static_cast<double>(c.tokens);
            const double marg  = gross - tcost;

            const bool better =
                !have ||
                marg > best_marg + 1e-12 ||
                (std::fabs(marg - best_marg) <= 1e-12 &&
                 (c.tokens < pool[best_idx].tokens ||
                  (c.tokens == pool[best_idx].tokens && c.id < pool[best_idx].id)));
            if (better) {
                have       = true;
                best_idx   = i;
                best_gross = gross;
                best_tcost = tcost;
                best_marg  = marg;
            }
        }

        if (!have) break;
        if (options.priced_stop && best_marg <= 0.0) {
            result.stopped_priced = true;
            break;
        }

        const NormalizedChunk& chosen = pool[best_idx];
        used[best_idx] = 1;
        result.tokens_used += chosen.tokens;
        result.plain_value += best_marg;
        result.sheaf_value  = result.plain_value;
        covered.insert(chosen.covered.begin(), chosen.covered.end());

        SelectionStep step;
        step.id                = chosen.id;
        step.gross_plain       = best_gross;
        step.token_cost        = best_tcost;
        step.js_delta          = 0.0;
        step.obstruction_delta = 0.0;
        step.marginal          = best_marg;
        step.tokens_after      = result.tokens_used;
        result.ids.push_back(chosen.id);
        result.steps.push_back(std::move(step));
    }

    if (result.ids.empty()) {
        result.nodata = result.stopped_priced ? "NODATA:no-positive-gain"
                                              : "NODATA:budget-exhausted";
    }
    return result;
}

SheafEfeResult select_sheaf(std::span<const SheafChunk> candidates,
                            const SheafEfeOptions& options) {
    const double eff_beta  = clamp_nonneg(options.beta);
    const double eff_gamma = clamp_nonneg(options.gamma);
    // Cut-wire / negative control: beta == gamma == 0 delegates identically.
    if (eff_beta == 0.0 && eff_gamma == 0.0) {
        return select_plain(candidates, options);
    }

    SheafEfeResult result;
    result.report.active = true;
    result.report.beta   = eff_beta;
    result.report.gamma  = eff_gamma;

    if (options.token_budget == 0) {
        result.nodata = "NODATA:zero-budget";
        return result;
    }
    const std::vector<NormalizedChunk> pool = normalize_candidates(candidates);
    if (pool.empty()) {
        result.nodata = "NODATA:no-context-source";
        return result;
    }

    bool any_beliefs = false;
    for (const NormalizedChunk& nc : pool) {
        if (!nc.beliefs.empty()) {
            any_beliefs = true;
            break;
        }
    }

    const double token_price = clamp_nonneg(options.token_price);
    std::vector<char> used(pool.size(), 0);
    std::set<std::string> covered;
    std::vector<const NormalizedChunk*> selected_ptrs;
    SheafEfeReport cur_report = evaluate_nodes(selected_ptrs, eff_beta, eff_gamma);

    while (true) {
        bool           have           = false;
        std::size_t    best_idx       = pool.size();
        double         best_gross     = 0.0;
        double         best_tcost     = 0.0;
        double         best_plain_m   = 0.0;
        double         best_js_delta  = 0.0;
        double         best_obs_delta = 0.0;
        double         best_marg      = 0.0;
        SheafEfeReport best_next_rep;

        for (std::size_t i = 0; i < pool.size(); ++i) {
            if (used[i] != 0) continue;
            const NormalizedChunk& c = pool[i];
            if (c.tokens > options.token_budget - result.tokens_used) continue;

            const double nov     = novelty_fraction(c, covered, options);
            const double gross   = (c.epistemic + c.pragmatic) * nov;
            const double tcost   = token_price * static_cast<double>(c.tokens);
            const double plain_m = gross - tcost;

            double js_delta  = 0.0;
            double obs_delta = 0.0;
            SheafEfeReport next_rep;
            if (any_beliefs) {
                std::vector<const NormalizedChunk*> trial = selected_ptrs;
                trial.push_back(&c);
                std::sort(trial.begin(), trial.end(),
                          [](const NormalizedChunk* a, const NormalizedChunk* b) {
                              return a->id < b->id;
                          });
                next_rep  = evaluate_nodes(trial, eff_beta, eff_gamma);
                js_delta  = next_rep.raw_js - cur_report.raw_js;
                obs_delta = next_rep.raw_obstruction - cur_report.raw_obstruction;
            }
            const double marg = plain_m - eff_beta * js_delta - eff_gamma * obs_delta;

            const bool better =
                !have ||
                marg > best_marg + 1e-12 ||
                (std::fabs(marg - best_marg) <= 1e-12 &&
                 (c.tokens < pool[best_idx].tokens ||
                  (c.tokens == pool[best_idx].tokens && c.id < pool[best_idx].id)));
            if (better) {
                have           = true;
                best_idx       = i;
                best_gross     = gross;
                best_tcost     = tcost;
                best_plain_m   = plain_m;
                best_js_delta  = js_delta;
                best_obs_delta = obs_delta;
                best_marg      = marg;
                best_next_rep  = std::move(next_rep);
            }
        }

        if (!have) break;
        if (options.priced_stop && best_marg <= 0.0) {
            result.stopped_priced = true;
            break;
        }

        const NormalizedChunk& chosen = pool[best_idx];
        used[best_idx] = 1;
        result.tokens_used += chosen.tokens;
        result.plain_value += best_plain_m;
        result.sheaf_value += best_marg;
        covered.insert(chosen.covered.begin(), chosen.covered.end());
        selected_ptrs.push_back(&chosen);
        if (any_beliefs) {
            cur_report = std::move(best_next_rep);
        }

        SelectionStep step;
        step.id                = chosen.id;
        step.gross_plain       = best_gross;
        step.token_cost        = best_tcost;
        step.js_delta          = best_js_delta;
        step.obstruction_delta = best_obs_delta;
        step.marginal          = best_marg;
        step.tokens_after      = result.tokens_used;
        result.ids.push_back(chosen.id);
        result.steps.push_back(std::move(step));
    }

    if (any_beliefs) {
        std::sort(selected_ptrs.begin(), selected_ptrs.end(),
                  [](const NormalizedChunk* a, const NormalizedChunk* b) {
                      return a->id < b->id;
                  });
        result.report = evaluate_nodes(selected_ptrs, eff_beta, eff_gamma);
    } else {
        result.report.active = true;
        result.report.beta   = eff_beta;
        result.report.gamma  = eff_gamma;
        result.report.nodata = "NODATA:sheaf-no-beliefs";
    }

    if (result.ids.empty()) {
        result.nodata = result.stopped_priced ? "NODATA:no-positive-gain"
                                              : "NODATA:budget-exhausted";
    }
    return result;
}

} // namespace cyber::sheaf_efe
