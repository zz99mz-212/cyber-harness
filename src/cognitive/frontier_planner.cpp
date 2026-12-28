// B292 - Plan 37 frontier planner: A2 non-backtracking ordering, A3 tropical
// exact potentials, A4 Lyndon log-signature, A1 Sinkhorn quotas, the NBTS
// composite + ablation, and a PUCT matched control. See
// include/cyber/frontier_planner.hpp.

#include "cyber/frontier_planner.hpp"

#include "cyber/core.hpp"
#include "cyber/frontier_sinkhorn_conformal.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <numeric>
#include <queue>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

namespace cyber::frontier {
namespace {

constexpr double kInf = std::numeric_limits<double>::infinity();

uint64_t splitmix64_next(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double splitmix64_unit(uint64_t& state) noexcept {
    return static_cast<double>(splitmix64_next(state) >> 11) *
           (1.0 / 9007199254740992.0);
}

// Deterministic edge order: (from, to, cost, original index).
std::vector<uint32_t> sorted_edge_order(std::span<const PlannerEdge> edges) {
    std::vector<uint32_t> idx(edges.size());
    std::iota(idx.begin(), idx.end(), 0u);
    std::sort(idx.begin(), idx.end(), [&](uint32_t a, uint32_t b) {
        const PlannerEdge& x = edges[a];
        const PlannerEdge& y = edges[b];
        if (x.from != y.from) return x.from < y.from;
        if (x.to != y.to) return x.to < y.to;
        if (x.cost != y.cost) return x.cost < y.cost;
        return a < b;
    });
    return idx;
}

bool edges_valid(uint32_t n, std::span<const PlannerEdge> edges) {
    for (const PlannerEdge& e : edges) {
        if (e.from >= n || e.to >= n || !std::isfinite(e.cost)) return false;
    }
    return true;
}

struct AdjEntry {
    uint32_t to;
    uint32_t edge_idx;  // original index
};

std::vector<std::vector<AdjEntry>> build_adj(
    uint32_t n, std::span<const PlannerEdge> edges,
    const std::vector<uint32_t>& order, bool reversed) {
    std::vector<std::vector<AdjEntry>> adj(n);
    for (uint32_t ei : order) {
        const PlannerEdge& e = edges[ei];
        const uint32_t u = reversed ? e.to : e.from;
        const uint32_t v = reversed ? e.from : e.to;
        adj[u].push_back({v, ei});
    }
    return adj;
}

} // namespace

std::string_view planner_status_label(PlannerStatus s) noexcept {
    switch (s) {
        case PlannerStatus::Ok: return "ok";
        case PlannerStatus::Nodata: return "NODATA";
        case PlannerStatus::InvalidInput: return "invalid-input";
        case PlannerStatus::NegativeCycle: return "negative-cycle";
        case PlannerStatus::Unreachable: return "unreachable";
        case PlannerStatus::BudgetExhausted: return "budget-exhausted";
    }
    return "unknown";
}

// ===========================================================================
// A3 - tropical exact potentials
// ===========================================================================

TropicalPotentials tropical_potentials(uint32_t n,
                                       std::span<const PlannerEdge> edges,
                                       uint32_t source) {
    TropicalPotentials out;
    if (n == 0 || source >= n) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:source-out-of-range";
        return out;
    }
    if (!edges_valid(n, edges)) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:invalid-edge";
        return out;
    }
    out.dist.assign(n, kInf);
    out.prev_edge.assign(n, kNoIndex);
    out.dist[source] = 0.0;
    out.status = PlannerStatus::Ok;

    const std::vector<uint32_t> order = sorted_edge_order(edges);
    bool all_nonneg = true;
    for (const PlannerEdge& e : edges) all_nonneg = all_nonneg && (e.cost >= 0.0);

    if (all_nonneg) {
        out.used_dijkstra = true;
        const auto adj = build_adj(n, edges, order, /*reversed=*/false);
        using NodeDist = std::pair<double, uint32_t>;
        std::priority_queue<NodeDist, std::vector<NodeDist>,
                            std::greater<NodeDist>>
            pq;
        pq.push({0.0, source});
        while (!pq.empty()) {
            const auto [d, u] = pq.top();
            pq.pop();
            if (d != out.dist[u]) continue;
            ++out.iterations;
            for (const AdjEntry& a : adj[u]) {
                const double nd = d + edges[a.edge_idx].cost;
                if (nd < out.dist[a.to]) {
                    out.dist[a.to] = nd;
                    out.prev_edge[a.to] = a.edge_idx;
                    pq.push({nd, a.to});
                }
            }
        }
        return out;
    }

    // Bellman-Ford min-plus value iteration: n-1 relaxation rounds over sorted
    // edges, followed by an n-th round to detect reachable negative cycles.
    std::vector<uint32_t> updated_on_last;
    bool changed = true;
    for (uint32_t round = 0; round + 1 < n; ++round) {
        ++out.iterations;
        changed = false;
        for (uint32_t ei : order) {
            const PlannerEdge& e = edges[ei];
            if (out.dist[e.from] == kInf) continue;
            const double nd = out.dist[e.from] + e.cost;
            if (nd < out.dist[e.to]) {
                out.dist[e.to] = nd;
                out.prev_edge[e.to] = ei;
                changed = true;
            }
        }
        if (!changed) break;
    }
    if (changed) {
        ++out.iterations;
        for (uint32_t ei : order) {
            const PlannerEdge& e = edges[ei];
            if (out.dist[e.from] == kInf) continue;
            const double nd = out.dist[e.from] + e.cost;
            if (nd < out.dist[e.to]) {
                out.dist[e.to] = nd;
                out.prev_edge[e.to] = ei;
                updated_on_last.push_back(e.to);
            }
        }
    }
    if (updated_on_last.empty()) return out;

    // Negative cycle reachable from the source: extract one certificate by
    // walking predecessors n steps from a node relaxed on the last round.
    uint32_t x = updated_on_last.front();
    for (uint32_t step = 0; step < n && out.prev_edge[x] != kNoIndex; ++step)
        x = edges[out.prev_edge[x]].from;
    std::vector<uint32_t> cyc_rev;
    for (uint32_t cur = x;;) {
        cyc_rev.push_back(cur);
        const uint32_t pe = out.prev_edge[cur];
        if (pe == kNoIndex) break;  // cannot happen on a true cycle; defensive
        cur = edges[pe].from;
        if (cur == x || cyc_rev.size() > n + 1) break;
    }
    // cyc_rev is the cycle walked backwards; forward order is its reverse.
    std::vector<uint32_t> cycle(cyc_rev.rbegin(), cyc_rev.rend());
    double cyc_cost = 0.0;
    bool chained = cycle.size() >= 1;
    for (size_t i = 0; chained && i < cycle.size(); ++i) {
        const uint32_t u = cycle[i];
        const uint32_t v = cycle[(i + 1) % cycle.size()];
        bool found = false;
        for (uint32_t ei : order) {
            if (edges[ei].from == u && edges[ei].to == v) {
                // Use the cheapest parallel edge: the cycle is a walk in
                // the graph either way, and the certificate sum must be
                // the cost of *some* concrete closed walk.
                if (!found || edges[ei].cost < cyc_cost - 0.0) {
                    // handled below by min scan
                }
                found = true;
            }
        }
        if (!found) { chained = false; break; }
        double best = kInf;
        for (uint32_t ei : order)
            if (edges[ei].from == u && edges[ei].to == v)
                best = std::min(best, edges[ei].cost);
        cyc_cost += best;
    }
    if (!chained || !(cyc_cost < 0.0)) {
        // Predecessor walk failed to certify (numerical/pathological):
        // typed absence rather than an unverifiable cycle claim.
        out.status = PlannerStatus::Nodata;
        out.nodata_reason = "NODATA:negative-cycle-uncertified";
        return out;
    }
    out.status = PlannerStatus::NegativeCycle;
    out.negative_cycle = cycle;
    out.negative_cycle_cost = cyc_cost;

    // Everything downstream of the cycle is unbounded below.
    const auto adj = build_adj(n, edges, order, /*reversed=*/false);
    std::vector<char> affected(n, 0);
    std::vector<uint32_t> stack = cycle;
    for (uint32_t v : cycle) affected[v] = 1;
    while (!stack.empty()) {
        const uint32_t u = stack.back();
        stack.pop_back();
        for (const AdjEntry& a : adj[u]) {
            if (!affected[a.to]) {
                affected[a.to] = 1;
                stack.push_back(a.to);
            }
        }
    }
    for (uint32_t v = 0; v < n; ++v) {
        if (affected[v]) {
            out.dist[v] = -kInf;
            out.prev_edge[v] = kNoIndex;
        }
    }
    return out;
}

std::vector<uint32_t> tropical_path(const TropicalPotentials& pot,
                                    std::span<const PlannerEdge> edges,
                                    uint32_t source, uint32_t target) {
    std::vector<uint32_t> path;
    if (target >= pot.dist.size() || source >= pot.dist.size()) return path;
    if (!std::isfinite(pot.dist[target])) return path;  // +inf or -inf
    std::vector<uint32_t> rev;
    uint32_t cur = target;
    while (cur != source) {
        rev.push_back(cur);
        const uint32_t pe = cur < pot.prev_edge.size() ? pot.prev_edge[cur]
                                                       : kNoIndex;
        if (pe == kNoIndex || pe >= edges.size()) return {};
        cur = edges[pe].from;
        if (rev.size() > pot.dist.size()) return {};  // defensive: no cycles
    }
    rev.push_back(source);
    path.assign(rev.rbegin(), rev.rend());
    return path;
}

// ===========================================================================
// A2 - Bethe-Hessian ordering
// ===========================================================================

namespace {

struct UndirectedClean {
    bool valid{false};
    std::string reason;
    std::vector<std::pair<uint32_t, uint32_t>> edges;  // deduped, u<v, sorted
    std::vector<std::vector<uint32_t>> adj;
    std::vector<uint32_t> degree;
};

UndirectedClean clean_undirected(
    uint32_t n, std::span<const std::pair<uint32_t, uint32_t>> in) {
    UndirectedClean c;
    if (n == 0) { c.reason = "NODATA:empty-graph"; return c; }
    std::set<std::pair<uint32_t, uint32_t>> seen;
    for (auto [u, v] : in) {
        if (u >= n || v >= n) { c.reason = "NODATA:invalid-edge"; return c; }
        if (u == v) continue;
        if (u > v) std::swap(u, v);
        seen.insert({u, v});
    }
    c.edges.assign(seen.begin(), seen.end());
    c.adj.assign(n, {});
    c.degree.assign(n, 0);
    for (const auto& [u, v] : c.edges) {
        c.adj[u].push_back(v);
        c.adj[v].push_back(u);
        ++c.degree[u];
        ++c.degree[v];
    }
    c.valid = true;
    return c;
}

double bethe_matvec_entry(uint32_t i, const std::vector<double>& v,
                          const UndirectedClean& c, double r, double diag0) {
    double s = (diag0 + static_cast<double>(c.degree[i])) * v[i];
    for (uint32_t j : c.adj[i]) s -= r * v[j];
    return s;
}

} // namespace

BetheOrder bethe_hessian_order(
    uint32_t n,
    std::span<const std::pair<uint32_t, uint32_t>> undirected_edges,
    uint32_t max_iterations) {
    BetheOrder out;
    const UndirectedClean c = clean_undirected(n, undirected_edges);
    if (!c.valid) {
        out.nodata_reason = c.reason;
        return out;
    }
    const double m = static_cast<double>(c.edges.size());
    if (c.edges.empty()) {
        out.nodata_reason = "NODATA:no-edges";
        return out;
    }
    out.avg_degree = 2.0 * m / static_cast<double>(n);
    const double density =
        n > 1 ? (2.0 * m) / (static_cast<double>(n) * static_cast<double>(n - 1)) : 1.0;
    if (out.avg_degree > kPlannerDenseAvgDegree || density > kPlannerDenseDensity) {
        out.nodata_reason = "NODATA:dense-graph";
        return out;
    }
    double sum_d2 = 0.0;
    double sum_d = 0.0;
    for (uint32_t d : c.degree) {
        sum_d2 += static_cast<double>(d) * static_cast<double>(d);
        sum_d += static_cast<double>(d);
    }
    const double excess = sum_d > 0.0 ? (sum_d2 / sum_d) - 1.0 : 0.0;
    const double r = std::sqrt(std::max(excess, 1.0));
    out.r = r;
    const double diag0 = r * r - 1.0;  // H_ii = diag0 + d_i

    // Gershgorin bound for lambda_max(H); M = alpha*I - H is PSD with
    // dominant eigenvalue alpha - lambda_min(H).
    double alpha = 0.0;
    for (uint32_t i = 0; i < n; ++i) {
        const double row = std::abs(diag0 + static_cast<double>(c.degree[i])) +
                           r * static_cast<double>(c.degree[i]);
        alpha = std::max(alpha, row);
    }

    uint64_t rng = 0xB292A2A3ULL;
    std::vector<double> v(n), w(n);
    double norm = 0.0;
    for (uint32_t i = 0; i < n; ++i) {
        v[i] = 2.0 * splitmix64_unit(rng) - 1.0;
        norm += v[i] * v[i];
    }
    norm = std::sqrt(norm);
    for (double& x : v) x /= norm;

    const uint32_t cap = max_iterations == 0 ? 10000u : max_iterations;
    double lambda = kInf;
    bool converged = false;
    for (uint32_t it = 1; it <= cap; ++it) {
        out.iterations = it;
        double wn = 0.0;
        for (uint32_t i = 0; i < n; ++i) {
            w[i] = alpha * v[i] - bethe_matvec_entry(i, v, c, r, diag0);
            wn += w[i] * w[i];
        }
        wn = std::sqrt(wn);
        if (!(wn > 0.0) || !std::isfinite(wn)) break;
        for (double& x : w) x /= wn;
        v = w;
        // Rayleigh quotient lambda = v^T H v (v is unit-norm).
        double lam = 0.0;
        for (uint32_t i = 0; i < n; ++i)
            lam += v[i] * bethe_matvec_entry(i, v, c, r, diag0);
        if (std::isfinite(lambda) && std::abs(lam - lambda) <= 1e-11 * (1.0 + std::abs(lam))) {
            lambda = lam;
            converged = true;
            break;
        }
        lambda = lam;
    }
    out.converged = converged;
    out.smallest_eigenvalue = lambda;
    if (!converged) {
        out.nodata_reason = "NODATA:bethe-not-converged";
        return out;
    }
    if (!(lambda < -1e-9)) {
        out.nodata_reason = "NODATA:no-negative-bethe-eigenvalue";
        return out;
    }
    // On a connected graph the smallest eigenpair (lambda, v) is the
    // all-positive Perron mode. Deflate it to extract the second-smallest
    // eigenpair (the Bethe-Hessian Fiedler community mode); use it whenever
    // lambda_2 < 0 (two or more communities above the detectability threshold).
    if (n >= 2) {
        const std::vector<double> v0 = v;
        std::vector<double> v1(n), w1(n);
        double norm1 = 0.0;
        for (uint32_t i = 0; i < n; ++i) {
            v1[i] = 2.0 * splitmix64_unit(rng) - 1.0;
        }
        double dot0 = 0.0;
        for (uint32_t i = 0; i < n; ++i) dot0 += v0[i] * v1[i];
        for (uint32_t i = 0; i < n; ++i) {
            v1[i] -= dot0 * v0[i];
            norm1 += v1[i] * v1[i];
        }
        norm1 = std::sqrt(norm1);
        if (norm1 > 1e-12 && std::isfinite(norm1)) {
            for (double& x : v1) x /= norm1;
            double lam1_prev = kInf;
            bool conv1 = false;
            for (uint32_t it = 1; it <= cap; ++it) {
                for (uint32_t i = 0; i < n; ++i) {
                    w1[i] = alpha * v1[i] - bethe_matvec_entry(i, v1, c, r, diag0);
                }
                double d0 = 0.0;
                for (uint32_t i = 0; i < n; ++i) d0 += v0[i] * w1[i];
                double wn1 = 0.0;
                for (uint32_t i = 0; i < n; ++i) {
                    w1[i] -= d0 * v0[i];
                    wn1 += w1[i] * w1[i];
                }
                wn1 = std::sqrt(wn1);
                if (!(wn1 > 1e-12) || !std::isfinite(wn1)) break;
                for (double& x : w1) x /= wn1;
                v1 = w1;
                double lam1 = 0.0;
                for (uint32_t i = 0; i < n; ++i)
                    lam1 += v1[i] * bethe_matvec_entry(i, v1, c, r, diag0);
                if (std::isfinite(lam1_prev) &&
                    std::abs(lam1 - lam1_prev) <= 1e-11 * (1.0 + std::abs(lam1))) {
                    lam1_prev = lam1;
                    conv1 = true;
                    break;
                }
                lam1_prev = lam1;
            }
            if (conv1 && lam1_prev < -1e-9) {
                v = std::move(v1);
            }
        }
    }
    // Canonical sign: largest-|component| positive.
    uint32_t kmax = 0;
    for (uint32_t i = 1; i < n; ++i)
        if (std::abs(v[i]) > std::abs(v[kmax])) kmax = i;
    if (v[kmax] < 0.0) for (double& x : v) x = -x;

    out.status = PlannerStatus::Ok;
    out.embedding = v;
    out.order.resize(n);
    std::iota(out.order.begin(), out.order.end(), 0u);
    std::sort(out.order.begin(), out.order.end(), [&](uint32_t a, uint32_t b) {
        if (v[a] != v[b]) return v[a] < v[b];
        return a < b;
    });
    return out;
}

double nb_spectral_radius_estimate(
    uint32_t n,
    std::span<const std::pair<uint32_t, uint32_t>> undirected_edges,
    uint32_t iterations) {
    const UndirectedClean c = clean_undirected(n, undirected_edges);
    if (!c.valid || c.edges.empty()) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    // Directed edges: index 2k = u->v, 2k+1 = v->u for edge k=(u,v), u<v.
    const uint32_t m2 = static_cast<uint32_t>(2 * c.edges.size());
    std::vector<uint32_t> head(m2), tail(m2);
    for (size_t k = 0; k < c.edges.size(); ++k) {
        tail[2 * k] = c.edges[k].first;
        head[2 * k] = c.edges[k].second;
        tail[2 * k + 1] = c.edges[k].second;
        head[2 * k + 1] = c.edges[k].first;
    }
    // Outgoing directed edges per node, for B*x: (Bx)[e=u->v] =
    // sum_{f=v->w, w!=u} x[f].
    std::vector<std::vector<uint32_t>> out_edges(n);
    for (uint32_t e = 0; e < m2; ++e) out_edges[tail[e]].push_back(e);

    std::vector<double> x(m2, 1.0 / std::sqrt(static_cast<double>(m2))), y(m2, 0.0);
    double ratio = 0.0;
    const uint32_t cap = iterations == 0 ? 300u : iterations;
    for (uint32_t it = 0; it < cap; ++it) {
        double yn = 0.0;
        for (uint32_t e = 0; e < m2; ++e) {
            double s = 0.0;
            for (uint32_t f : out_edges[head[e]])
                if (tail[f] != tail[e]) s += x[f];
            y[e] = s;
            yn += s * s;
        }
        yn = std::sqrt(yn);
        if (!(yn > 0.0)) return 0.0;
        ratio = yn;  // x is unit-norm each round
        for (uint32_t e = 0; e < m2; ++e) x[e] = y[e] / yn;
    }
    return ratio;
}

uint32_t count_backtracks(
    std::span<const std::pair<uint32_t, uint32_t>> directed_walk) {
    uint32_t bt = 0;
    for (size_t k = 1; k < directed_walk.size(); ++k) {
        const auto& prev = directed_walk[k - 1];
        const auto& cur = directed_walk[k];
        if (cur.first == prev.second && cur.second == prev.first) ++bt;
        if (cur.first != prev.second) ++bt;  // also not a walk; count as violation
    }
    return bt;
}

// ===========================================================================
// A2+A3 planner
// ===========================================================================

NbPlan nb_plan(uint32_t n, std::span<const PlannerEdge> edges,
               uint32_t start, uint32_t goal, uint32_t budget,
               std::span<const double> node_score) {
    NbPlan out;
    if (n == 0 || start >= n || goal >= n) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:endpoint-out-of-range";
        return out;
    }
    if (!node_score.empty() && node_score.size() != n) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:node-score-size";
        return out;
    }
    if (!edges_valid(n, edges)) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:invalid-edge";
        return out;
    }
    if (start == goal) {
        out.status = PlannerStatus::Ok;
        out.path = {start};
        out.path_cost = 0.0;
        return out;
    }

    // A3: exact potentials to the goal on the reversed graph.
    std::vector<PlannerEdge> redges;
    redges.reserve(edges.size());
    for (const PlannerEdge& e : edges) redges.push_back({e.to, e.from, e.cost});
    // tropical_potentials indexes prev_edge into `redges`; we only need
    // dist + the certificate here, so index translation is unnecessary.
    const TropicalPotentials pot = tropical_potentials(n, redges, goal);
    if (pot.status == PlannerStatus::InvalidInput) {
        out.status = pot.status;
        out.nodata_reason = pot.nodata_reason;
        return out;
    }
    if (pot.status == PlannerStatus::Nodata) {
        out.status = pot.status;
        out.nodata_reason = pot.nodata_reason;
        return out;
    }
    if (pot.status == PlannerStatus::NegativeCycle) {
        if (pot.dist[start] == -kInf) {
            out.status = PlannerStatus::NegativeCycle;
            out.negative_cycle = pot.negative_cycle;
            out.negative_cycle_cost = pot.negative_cycle_cost;
            out.nodata_reason = "NODATA:negative-cycle-to-goal";
            return out;
        }
        // Negative cycle exists but cannot reach the goal from start's
        // side: nodes with finite h are unaffected... however a walk may
        // still loop the cycle before heading to the goal only if the
        // cycle is on a start->goal walk, which would make h[start]==-inf.
        // So the finite potentials below remain exact for our purpose.
    }
    if (pot.dist[start] == kInf) {
        out.status = PlannerStatus::Unreachable;
        out.nodata_reason = "NODATA:goal-unreachable";
        return out;
    }

    const std::vector<uint32_t> order = sorted_edge_order(edges);
    const auto adj = build_adj(n, edges, order, /*reversed=*/false);
    const auto score_of = [&](uint32_t v) -> double {
        return node_score.empty() ? 0.0 : node_score[v];
    };

    // A* over directed-edge states. State id = original edge index;
    // best_g[state] = cheapest g known; parent[state] = previous edge state
    // (kNoIndex for edges out of start).
    const uint32_t E = static_cast<uint32_t>(edges.size());
    std::vector<double> best_g(E, kInf);
    std::vector<uint32_t> parent(E, kNoIndex);
    struct Item {
        double   f;
        double   neg_score;  // higher node score first
        uint32_t edge;
        double   g;
        bool operator<(Item const& o) const {
            // priority_queue pops the "largest"; invert for min-first.
            if (f != o.f) return f > o.f;
            if (g != o.g) return g < o.g; // prefer closer-to-goal on f-ties
            if (neg_score != o.neg_score) return neg_score > o.neg_score;
            return edge > o.edge;
        }
    };
    std::priority_queue<Item> pq;
    const auto push_state = [&](uint32_t ei, double g, uint32_t par) {
        if (g >= best_g[ei]) return;
        best_g[ei] = g;
        parent[ei] = par;
        const uint32_t head = edges[ei].to;
        const double h = pot.dist[head];
        if (!std::isfinite(h)) return;  // -inf/+inf heads cannot lead to goal finitely
        pq.push({g + h, -score_of(head), ei, g});
    };

    for (const AdjEntry& a : adj[start]) push_state(a.edge_idx, edges[a.edge_idx].cost, kNoIndex);

    uint32_t goal_edge = kNoIndex;
    while (!pq.empty()) {
        if (out.expansions >= budget) {
            out.status = PlannerStatus::BudgetExhausted;
            out.nodata_reason = "NODATA:budget-exhausted";
            return out;
        }
        const Item cur = pq.top();
        pq.pop();
        if (cur.g != best_g[cur.edge]) continue;  // stale entry
        ++out.expansions;
        const PlannerEdge& e = edges[cur.edge];
        out.expanded_nodes.push_back(e.to);
        if (e.to == goal) { goal_edge = cur.edge; break; }
        for (const AdjEntry& a : adj[e.to]) {
            const PlannerEdge& f = edges[a.edge_idx];
            if (f.from == e.to && f.to == e.from) {
                ++out.backtracks_skipped;  // structural exclusion of the reverse edge
                continue;
            }
            push_state(a.edge_idx, cur.g + f.cost, cur.edge);
        }
    }
    if (goal_edge == kNoIndex) {
        if (budget == 0 || out.expansions >= budget) {
            out.status = PlannerStatus::BudgetExhausted;
            out.nodata_reason = "NODATA:budget-exhausted";
        } else {
            out.status = PlannerStatus::Unreachable;
            out.nodata_reason = "NODATA:goal-unreachable";
        }
        return out;
    }

    // Reconstruct edge-state chain.
    std::vector<uint32_t> chain;
    for (uint32_t cur = goal_edge; cur != kNoIndex; cur = parent[cur])
        chain.push_back(cur);
    std::reverse(chain.begin(), chain.end());
    out.path.push_back(start);
    for (uint32_t ei : chain) {
        out.directed_walk.push_back({edges[ei].from, edges[ei].to});
        out.path.push_back(edges[ei].to);
    }
    double cost = 0.0;
    for (uint32_t ei : chain) cost += edges[ei].cost;
    out.path_cost = cost;
    out.backtracks = count_backtracks(out.directed_walk);
    out.status = PlannerStatus::Ok;
    return out;
}

// ===========================================================================
// Registration
// ===========================================================================

FrontierEngineDescriptor frontier_planner_descriptor() noexcept {
    return FrontierEngineDescriptor{
        "B292-A2A3",
        "B292 (NBTS A2+A3, spec lane B284)",
        "CW_B292_NB_BACKTRACK",
        "RED:nb-backtrack-or-potential-mismatch",
        "nbts_a2_a3_bruteforce_and_sbm",
    };
}

bool frontier_planner_canary() {
    // A3: hand-checked potentials; 0 -> 2 optimum is 2 via 1.
    const std::vector<PlannerEdge> e{
        {0, 1, 1.0}, {1, 2, 1.0}, {0, 2, 5.0}, {2, 0, 1.0}};
    const TropicalPotentials pot = tropical_potentials(3, e, 0);
    if (pot.status != PlannerStatus::Ok || std::abs(pot.dist[2] - 2.0) > 1e-12)
        return false;
    const std::vector<uint32_t> path = tropical_path(pot, e, 0, 2);
    if (path != std::vector<uint32_t>({0, 1, 2})) return false;

    // Negative cycle certificate verifies.
    const std::vector<PlannerEdge> neg{{0, 1, 1.0}, {1, 0, -3.0}};
    const TropicalPotentials np = tropical_potentials(2, neg, 0);
    if (np.status != PlannerStatus::NegativeCycle) return false;
    if (np.negative_cycle.size() != 2 || !(np.negative_cycle_cost < 0.0))
        return false;

    // A2+A3 plan: reaches goal, zero backtracks.
    const NbPlan plan = nb_plan(3, e, 0, 2, 100);
    if (plan.status != PlannerStatus::Ok || plan.backtracks != 0) return false;
    if (std::abs(plan.path_cost - 2.0) > 1e-12) return false;

    // Bethe: two sparse 10-node communities joined by a bridge partition by sign.
    std::vector<std::pair<uint32_t, uint32_t>> tri;
    for (uint32_t c = 0; c < 2; ++c) {
        const uint32_t base = c * 10;
        for (uint32_t i = 0; i < 10; ++i) {
            tri.push_back({base + i, base + (i + 1) % 10});
            tri.push_back({base + i, base + (i + 2) % 10});
        }
    }
    tri.push_back({0, 10});
    const BetheOrder bo = bethe_hessian_order(20, tri);
    if (bo.status != PlannerStatus::Ok || bo.embedding.size() != 20) return false;
    const bool signs_disagree =
        (bo.embedding[0] > 0.0) != (bo.embedding[10] > 0.0);
    if (!signs_disagree) return false;

    // Dense guard is typed absence, not an ordering.
    std::vector<std::pair<uint32_t, uint32_t>> dense;
    for (uint32_t i = 0; i < 40; ++i)
        for (uint32_t j = i + 1; j < 40; ++j) dense.push_back({i, j});
    const BetheOrder dn = bethe_hessian_order(40, dense);
    if (dn.status != PlannerStatus::Nodata ||
        dn.nodata_reason != "NODATA:dense-graph")
        return false;
    return true;
}

// ===========================================================================
// A4 - Lyndon-basis Level-2 Log-Signature (d=9 -> 45 dims, padded to 48 fp32)
// ===========================================================================

namespace {

constexpr double kPi = 3.14159265358979323846;

constexpr std::array<uint8_t, 36> make_pair_i() noexcept {
    std::array<uint8_t, 36> arr{};
    std::size_t idx = 0;
    for (std::size_t i = 0; i < kLogSigDim; ++i) {
        for (std::size_t j = i + 1; j < kLogSigDim; ++j) {
            arr[idx++] = static_cast<uint8_t>(i);
        }
    }
    return arr;
}

constexpr std::array<uint8_t, 36> make_pair_j() noexcept {
    std::array<uint8_t, 36> arr{};
    std::size_t idx = 0;
    for (std::size_t i = 0; i < kLogSigDim; ++i) {
        for (std::size_t j = i + 1; j < kLogSigDim; ++j) {
            arr[idx++] = static_cast<uint8_t>(j);
        }
    }
    return arr;
}

constexpr std::array<uint8_t, 36> kPairI = make_pair_i();
constexpr std::array<uint8_t, 36> kPairJ = make_pair_j();

std::atomic<uint64_t> g_logsig_avx2_calls{0};
std::atomic<uint64_t> g_logsig_scalar_calls{0};

bool logsig_cpu_has_avx2_fma() noexcept {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    static const bool ok =
        (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
    return ok;
#else
    return false;
#endif
}

void logsig_bch_update_scalar(LogSig9& state, const float delta[kLogSigDim]) noexcept {
    std::size_t idx = kLogSigDim;
    for (std::size_t i = 0; i < kLogSigDim; ++i) {
        const float li = state.v[i];
        const float di = delta[i];
        for (std::size_t j = i + 1; j < kLogSigDim; ++j) {
            state.v[idx++] += 0.5f * (li * delta[j] - state.v[j] * di);
        }
    }
    for (std::size_t i = 0; i < kLogSigDim; ++i) {
        state.v[i] += delta[i];
    }
    state.v[45] = 0.0f;
    state.v[46] = 0.0f;
    state.v[47] = 0.0f;
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
__attribute__((noinline, target("avx2,fma")))
void logsig_bch_update_avx2(LogSig9& state, const float delta[kLogSigDim]) noexcept {
    alignas(32) float li_buf[40]{};
    alignas(32) float lj_buf[40]{};
    alignas(32) float di_buf[40]{};
    alignas(32) float dj_buf[40]{};
    for (std::size_t p = 0; p < 36; ++p) {
        const std::size_t i = kPairI[p];
        const std::size_t j = kPairJ[p];
        li_buf[p] = state.v[i];
        lj_buf[p] = state.v[j];
        di_buf[p] = delta[i];
        dj_buf[p] = delta[j];
    }
    const __m256 v_half = _mm256_set1_ps(0.5f);
    float* l2 = state.v.data() + kLogSigDim;
    for (std::size_t p = 0; p < 32; p += 8) {
        const __m256 v_li = _mm256_load_ps(li_buf + p);
        const __m256 v_lj = _mm256_load_ps(lj_buf + p);
        const __m256 v_di = _mm256_load_ps(di_buf + p);
        const __m256 v_dj = _mm256_load_ps(dj_buf + p);
        const __m256 v_cross = _mm256_sub_ps(_mm256_mul_ps(v_li, v_dj),
                                             _mm256_mul_ps(v_lj, v_di));
        const __m256 v_cur = _mm256_loadu_ps(l2 + p);
        const __m256 v_next = _mm256_add_ps(v_cur, _mm256_mul_ps(v_half, v_cross));
        _mm256_storeu_ps(l2 + p, v_next);
    }
    for (std::size_t p = 32; p < 36; ++p) {
        l2[p] += 0.5f * (li_buf[p] * dj_buf[p] - lj_buf[p] * di_buf[p]);
    }
    for (std::size_t i = 0; i < kLogSigDim; ++i) {
        state.v[i] += delta[i];
    }
    state.v[45] = 0.0f;
    state.v[46] = 0.0f;
    state.v[47] = 0.0f;
}
#endif

} // namespace

std::size_t logsig_pair_index(std::size_t i, std::size_t j) noexcept {
    if (i >= j || j >= kLogSigDim) return kLogSigPaddedFloats;
    std::size_t offset = kLogSigDim;
    for (std::size_t a = 0; a < i; ++a) offset += (kLogSigDim - 1 - a);
    return offset + (j - i - 1);
}

LogSigDispatchCounters logsig_dispatch_counters() noexcept {
    return LogSigDispatchCounters{
        g_logsig_avx2_calls.load(std::memory_order_relaxed),
        g_logsig_scalar_calls.load(std::memory_order_relaxed),
    };
}

void logsig_reset_dispatch_counters() noexcept {
    g_logsig_avx2_calls.store(0, std::memory_order_relaxed);
    g_logsig_scalar_calls.store(0, std::memory_order_relaxed);
}

void logsig_bch_update(LogSig9& state, const float delta[kLogSigDim],
                       bool force_scalar) noexcept {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (!force_scalar && logsig_cpu_has_avx2_fma()) {
        logsig_bch_update_avx2(state, delta);
        g_logsig_avx2_calls.fetch_add(1, std::memory_order_relaxed);
        return;
    }
#else
    (void)force_scalar;
#endif
    logsig_bch_update_scalar(state, delta);
    g_logsig_scalar_calls.fetch_add(1, std::memory_order_relaxed);
}

LogSig9 logsig_compute_path(
    std::span<const std::array<float, kLogSigDim>> increments,
    bool force_scalar) noexcept {
    LogSig9 state{};
    for (const auto& inc : increments) {
        logsig_bch_update(state, inc.data(), force_scalar);
    }
    return state;
}

// ===========================================================================
// A5 - Spiked-BBP / Marchenko-Pastur spectral covariance denoiser
// ===========================================================================

namespace {

// Computes theoretical MP(gamma) quantile at q in (0, 1) via singularity-free
// trigonometric quadrature: x(theta) = mid - rad*cos(theta), theta in [0, pi].
double mp_quantile(double gamma, double q) noexcept {
    const double sg = std::sqrt(gamma);
    const double a = (1.0 - sg) * (1.0 - sg);
    const double b = (1.0 + sg) * (1.0 + sg);
    const double mid = 0.5 * (a + b);
    const double rad = 0.5 * (b - a);
    constexpr int kSteps = 512;
    const double dtheta = kPi / static_cast<double>(kSteps);
    double cdf = 0.0;
    double prev_x = a;
    for (int i = 0; i < kSteps; ++i) {
        const double th = (static_cast<double>(i) + 0.5) * dtheta;
        const double x = mid - rad * std::cos(th);
        const double s = std::sin(th);
        // sqrt((b-x)(x-a)) * dx/dtheta = rad^2 * sin^2(theta)
        const double mass = (rad * rad * s * s * dtheta) / (2.0 * kPi * gamma * x);
        if (cdf + mass >= q) {
            const double frac = (mass > 0.0) ? ((q - cdf) / mass) : 0.0;
            return prev_x + frac * (x - prev_x);
        }
        cdf += mass;
        prev_x = x;
    }
    return b;
}

double sorted_quantile(const std::vector<double>& asc, double q) noexcept {
    if (asc.empty()) return 0.0;
    const double pos = std::clamp(q, 0.0, 1.0) * static_cast<double>(asc.size() - 1);
    const std::size_t lo = static_cast<std::size_t>(std::floor(pos));
    const std::size_t hi = std::min(lo + 1, asc.size() - 1);
    const double t = pos - static_cast<double>(lo);
    return asc[lo] * (1.0 - t) + asc[hi] * t;
}

// Symmetric Jacobi eigendecomposition (returns eigenvalues ascending, V columns).
void symmetric_jacobi_eigen(std::vector<double> a, uint32_t n, uint32_t max_sweeps,
                            std::vector<double>& evals, std::vector<double>& evecs) {
    evecs.assign(static_cast<std::size_t>(n) * n, 0.0);
    for (uint32_t i = 0; i < n; ++i) evecs[static_cast<std::size_t>(i) * n + i] = 1.0;

    const auto at = [n](uint32_t r, uint32_t c) { return static_cast<std::size_t>(r) * n + c; };
    for (uint32_t sweep = 0; sweep < max_sweeps; ++sweep) {
        double max_off = 0.0;
        for (uint32_t p = 0; p < n; ++p) {
            for (uint32_t q = p + 1; q < n; ++q) {
                const double apq = a[at(p, q)];
                const double abs_apq = std::fabs(apq);
                if (abs_apq > max_off) max_off = abs_apq;
                if (abs_apq <= 1e-13) continue;
                const double app = a[at(p, p)];
                const double aqq = a[at(q, q)];
                const double tau = (aqq - app) / (2.0 * apq);
                const double t = (tau >= 0.0)
                                     ? (1.0 / (tau + std::sqrt(1.0 + tau * tau)))
                                     : (-1.0 / (-tau + std::sqrt(1.0 + tau * tau)));
                const double c = 1.0 / std::sqrt(1.0 + t * t);
                const double s = t * c;

                a[at(p, p)] = app - t * apq;
                a[at(q, q)] = aqq + t * apq;
                a[at(p, q)] = 0.0;
                a[at(q, p)] = 0.0;

                for (uint32_t k = 0; k < n; ++k) {
                    if (k == p || k == q) continue;
                    const double akp = a[at(k, p)];
                    const double akq = a[at(k, q)];
                    const double nkp = c * akp - s * akq;
                    const double nkq = s * akp + c * akq;
                    a[at(k, p)] = nkp;
                    a[at(p, k)] = nkp;
                    a[at(k, q)] = nkq;
                    a[at(q, k)] = nkq;
                }
                for (uint32_t k = 0; k < n; ++k) {
                    const double vkp = evecs[at(k, p)];
                    const double vkq = evecs[at(k, q)];
                    evecs[at(k, p)] = c * vkp - s * vkq;
                    evecs[at(k, q)] = s * vkp + c * vkq;
                }
            }
        }
        if (max_off <= 1e-12) break;
    }

    evals.resize(n);
    for (uint32_t i = 0; i < n; ++i) evals[i] = a[at(i, i)];
}

} // namespace

SpikedBbpResult spiked_bbp_denoise(
    std::span<const double> sample_cov_row_major,
    uint32_t p,
    uint32_t n_samples,
    const MarchenkoPasturConfig& cfg) {
    SpikedBbpResult out;
    if (p < 2 || p > 128) {
        out.nodata_reason = "NODATA:dimension-cap";
        return out;
    }
    if (n_samples <= p) {
        out.nodata_reason = "NODATA:invalid-aspect-ratio";
        return out;
    }
    if (sample_cov_row_major.size() != static_cast<std::size_t>(p) * p) {
        out.nodata_reason = "NODATA:cov-shape-mismatch";
        return out;
    }
    if (!(cfg.bulk_rel_tol > 0.0) || !std::isfinite(cfg.bulk_rel_tol)) {
        out.nodata_reason = "NODATA:invalid-mp-config";
        return out;
    }

    // Symmetrize and verify finite entries.
    std::vector<double> sym(static_cast<std::size_t>(p) * p, 0.0);
    for (uint32_t i = 0; i < p; ++i) {
        for (uint32_t j = 0; j < p; ++j) {
            const double a = sample_cov_row_major[static_cast<std::size_t>(i) * p + j];
            const double b = sample_cov_row_major[static_cast<std::size_t>(j) * p + i];
            if (!std::isfinite(a) || !std::isfinite(b)) {
                out.nodata_reason = "NODATA:nonfinite-covariance";
                return out;
            }
            sym[static_cast<std::size_t>(i) * p + j] = 0.5 * (a + b);
        }
    }

    std::vector<double> evals;
    std::vector<double> evecs;
    symmetric_jacobi_eigen(sym, p, cfg.jacobi_max_sweeps, evals, evecs);

    // Sort eigenpairs descending.
    std::vector<uint32_t> order(p);
    std::iota(order.begin(), order.end(), 0u);
    std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
        if (evals[a] != evals[b]) return evals[a] > evals[b];
        return a < b;
    });
    out.raw_eigenvalues.resize(p);
    std::vector<double> v_sorted(static_cast<std::size_t>(p) * p, 0.0);
    for (uint32_t j = 0; j < p; ++j) {
        out.raw_eigenvalues[j] = evals[order[j]];
        for (uint32_t i = 0; i < p; ++i) {
            v_sorted[static_cast<std::size_t>(i) * p + j] =
                evecs[static_cast<std::size_t>(i) * p + order[j]];
        }
    }

    const double gamma = static_cast<double>(p) / static_cast<double>(n_samples);
    const double sg = std::sqrt(gamma);
    out.aspect_ratio = gamma;

    std::vector<double> asc(out.raw_eigenvalues.rbegin(), out.raw_eigenvalues.rend());
    if (asc.front() < -1e-6) {
        out.nodata_reason = "NODATA:assumption-violated:negative-eigenvalue";
        return out;
    }

    const double q50_emp = sorted_quantile(asc, 0.50);
    const double q50_mp = mp_quantile(gamma, 0.50);
    if (!(q50_emp > 0.0) || !(q50_mp > 0.0)) {
        out.nodata_reason = "NODATA:assumption-violated:degenerate-bulk";
        return out;
    }

    const double sigma2 = q50_emp / q50_mp;
    out.sigma2_hat = sigma2;
    out.mp_lambda_minus = sigma2 * (1.0 - sg) * (1.0 - sg);
    out.mp_lambda_plus = sigma2 * (1.0 + sg) * (1.0 + sg);
    out.bbp_threshold = sigma2 * (1.0 + sg);

    // Check empirical bulk shape against Marchenko-Pastur quantiles (q10, q25, q75)
    // and lower bulk edge c_-. Heavy-tailed / non-MP inputs deviate > 15%.
    double max_dev = 0.0;
    for (const double q : {0.10, 0.25, 0.75}) {
        const double emp = sorted_quantile(asc, q);
        const double theo = sigma2 * mp_quantile(gamma, q);
        if (theo > 0.0) {
            max_dev = std::max(max_dev, std::fabs(emp - theo) / theo);
        }
    }
    if (out.mp_lambda_minus > 0.0 && asc.front() < out.mp_lambda_minus) {
        max_dev = std::max(max_dev, (out.mp_lambda_minus - asc.front()) / out.mp_lambda_minus);
    }
    out.bulk_deviation = max_dev;

    if (max_dev > cfg.bulk_rel_tol) {
        out.status = PlannerStatus::Nodata;
        out.nodata_reason = "NODATA:assumption-violated:mp-bulk-deviation";
        return out;
    }

    // Apply BBP spike shrinkage above c_+ and shrink bulk eigenvalues to sigma2.
    out.denoised_eigenvalues.resize(p);
    for (uint32_t j = 0; j < p; ++j) {
        const double lam = out.raw_eigenvalues[j];
        if (lam > out.mp_lambda_plus) {
            ++out.num_spikes;
            const double b = lam + sigma2 * (1.0 - gamma);
            const double disc = std::max(0.0, b * b - 4.0 * lam * sigma2);
            const double ell = 0.5 * (b + std::sqrt(disc));
            out.denoised_eigenvalues[j] = std::max(cfg.shrinkage_floor, ell);
        } else {
            out.denoised_eigenvalues[j] = std::max(cfg.shrinkage_floor, sigma2);
        }
    }

    // Reconstruct denoised covariance V * diag(denoised_eigenvalues) * V^T.
    out.denoised_cov.assign(static_cast<std::size_t>(p) * p, 0.0);
    for (uint32_t i = 0; i < p; ++i) {
        for (uint32_t j = i; j < p; ++j) {
            double s = 0.0;
            for (uint32_t k = 0; k < p; ++k) {
                s += v_sorted[static_cast<std::size_t>(i) * p + k] *
                     out.denoised_eigenvalues[k] *
                     v_sorted[static_cast<std::size_t>(j) * p + k];
            }
            out.denoised_cov[static_cast<std::size_t>(i) * p + j] = s;
            out.denoised_cov[static_cast<std::size_t>(j) * p + i] = s;
        }
    }
    out.status = PlannerStatus::Ok;
    return out;
}

// ===========================================================================
// A7 - Sequential-EDFL empirical-Bernstein e-process early stopping
// ===========================================================================

SequentialEdfl::SequentialEdfl(const SequentialEdflConfig& cfg) noexcept : cfg_(cfg) {
    cfg_.mu0 = std::clamp(cfg_.mu0, 1e-6, 1.0 - 1e-6);
    cfg_.alpha = std::clamp(cfg_.alpha, 1e-12, 0.5);
    cfg_.max_bet = std::clamp(cfg_.max_bet, 1e-4, 0.9);
    cfg_.n_scale = std::max(cfg_.n_scale, 1.0);
    reset();
}

void SequentialEdfl::reset() noexcept {
    state_ = SequentialEdflState{};
    state_.mean_hat = 0.5;
    state_.var_hat = 0.25;
    state_.e_value = 1.0;
    state_.log_e_value = 0.0;
    state_.edfl_bound = cfg_.test_greater ? 0.0 : 1.0;
    sum_sq_dev_ = 0.0;
}

double SequentialEdfl::threshold() const noexcept {
    return 1.0 / cfg_.alpha;
}

bool SequentialEdfl::observe(double x) noexcept {
    if (!std::isfinite(x) || x < 0.0 || x > 1.0) return state_.stopped;
    const double y = cfg_.test_greater ? x : (1.0 - x);
    const double y0 = cfg_.test_greater ? cfg_.mu0 : (1.0 - cfg_.mu0);

    // Predictable betting fraction lambda_t using ONLY past observations (t-1).
    const double log_inv_alpha = std::log(1.0 / cfg_.alpha);
    const double v_prev = std::max(1e-6, state_.var_hat);
    double lam = std::sqrt((2.0 * log_inv_alpha) / (cfg_.n_scale * v_prev));
    const double lam_cap = cfg_.max_bet / std::max(y0, 1e-6);
    lam = std::clamp(lam, 0.0, std::min(lam_cap, 0.95 / std::max(y0, 1e-6)));

    const double factor = 1.0 + lam * (y - y0);
    if (factor <= 0.0) {
        state_.log_e_value = -kInf;
        state_.e_value = 0.0;
    } else if (std::isfinite(state_.log_e_value)) {
        state_.log_e_value += std::log(factor);
        state_.e_value = (state_.log_e_value > 700.0) ? kInf : std::exp(state_.log_e_value);
    }

    // Update running predictable mean/variance AFTER computing bet.
    const double prev_mean = state_.mean_hat;
    ++state_.n;
    state_.sum_x += x;
    const double nf = static_cast<double>(state_.n);
    state_.mean_hat = (0.5 + state_.sum_x) / (1.0 + nf);
    const double dev = x - prev_mean;
    sum_sq_dev_ += dev * dev;
    state_.var_hat = (0.25 + sum_sq_dev_) / (1.0 + nf);

    const double emp_mean = state_.sum_x / nf;
    const double margin =
        std::sqrt((2.0 * state_.var_hat * log_inv_alpha) / nf) +
        (3.0 * log_inv_alpha) / nf;
    state_.edfl_bound = cfg_.test_greater ? std::max(0.0, emp_mean - margin)
                                          : std::min(1.0, emp_mean + margin);

    if (!state_.stopped && state_.log_e_value >= log_inv_alpha) {
        state_.stopped = true;
        state_.stop_time = state_.n;
    }
    return state_.stopped;
}

// ===========================================================================
// T1 - Block-wise Fast Walsh-Hadamard Transform (FWHT, B = 128, zero-multiply)
// ===========================================================================

void fwht_block_128(float data[kFwhtBlockSize]) noexcept {
    for (std::size_t h = 1; h < kFwhtBlockSize; h <<= 1u) {
        for (std::size_t i = 0; i < kFwhtBlockSize; i += (h << 1u)) {
            for (std::size_t j = i; j < i + h; ++j) {
                const float a = data[j];
                const float b = data[j + h];
                data[j] = a + b;
                data[j + h] = a - b;
            }
        }
    }
}

void fwht_block_128_double(double data[kFwhtBlockSize]) noexcept {
    for (std::size_t h = 1; h < kFwhtBlockSize; h <<= 1u) {
        for (std::size_t i = 0; i < kFwhtBlockSize; i += (h << 1u)) {
            for (std::size_t j = i; j < i + h; ++j) {
                const double a = data[j];
                const double b = data[j + h];
                data[j] = a + b;
                data[j + h] = a - b;
            }
        }
    }
}

bool fwht_blocks(std::span<float> data) noexcept {
    if (data.size() % kFwhtBlockSize != 0) return false;
    for (std::size_t off = 0; off < data.size(); off += kFwhtBlockSize) {
        fwht_block_128(data.data() + off);
    }
    return true;
}

// ===========================================================================
// M2 - Fisher-Rao geodesic distance & Tsallis-1/2 / Entropic OMD simplex bandit
// ===========================================================================

double fisher_rao_distance(std::span<const double> p,
                           std::span<const double> q) noexcept {
    if (p.empty() || p.size() != q.size()) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    double sum_p = 0.0;
    double sum_q = 0.0;
    double hellinger_sq = 0.0;
    for (std::size_t i = 0; i < p.size(); ++i) {
        if (!std::isfinite(p[i]) || !std::isfinite(q[i]) || p[i] < 0.0 || q[i] < 0.0) {
            return std::numeric_limits<double>::quiet_NaN();
        }
        sum_p += p[i];
        sum_q += q[i];
        const double d = std::sqrt(p[i]) - std::sqrt(q[i]);
        hellinger_sq += d * d;
    }
    if (std::fabs(sum_p - 1.0) > 1e-4 || std::fabs(sum_q - 1.0) > 1e-4) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    // Exact half-angle Hellinger form:
    //   2 * arccos(sum sqrt(p_i q_i)) == 2 * arcsin(sqrt(0.5 * sum (sqrt(p_i)-sqrt(q_i))^2))
    // Avoids arccos cancellation near p == q so d_FR(p, p) == 0.0 bit-for-bit.
    const double h = std::clamp(std::sqrt(0.5 * hellinger_sq), 0.0, 1.0);
    return 2.0 * std::asin(h);
}

SimplexOmdBandit::SimplexOmdBandit(uint32_t num_arms,
                                   OmdRegularizer regularizer,
                                   double base_eta)
    : regularizer_(regularizer),
      base_eta_(base_eta > 0.0 && std::isfinite(base_eta) ? base_eta : 0.5),
      probs_(num_arms > 0 ? num_arms : 1u, 1.0 / static_cast<double>(num_arms > 0 ? num_arms : 1u)) {
}

void SimplexOmdBandit::reset() {
    step_ = 0;
    const double u = 1.0 / static_cast<double>(probs_.size());
    std::fill(probs_.begin(), probs_.end(), u);
}

bool SimplexOmdBandit::update_full_info(std::span<const double> losses) {
    const std::size_t k = probs_.size();
    if (losses.size() != k) return false;
    for (double l : losses) {
        if (!std::isfinite(l)) return false;
    }

    ++step_;
    const double eta = base_eta_ / std::sqrt(static_cast<double>(step_));

    if (regularizer_ == OmdRegularizer::Entropic) {
        // Log-sum-exp stabilized multiplicative weights update.
        double max_log = -kInf;
        std::vector<double> logs(k, 0.0);
        for (std::size_t i = 0; i < k; ++i) {
            const double p_safe = std::max(probs_[i], 1e-300);
            logs[i] = std::log(p_safe) - eta * losses[i];
            max_log = std::max(max_log, logs[i]);
        }
        double z = 0.0;
        for (std::size_t i = 0; i < k; ++i) {
            probs_[i] = std::exp(logs[i] - max_log);
            z += probs_[i];
        }
        const double inv_z = 1.0 / z;
        for (double& p : probs_) p *= inv_z;
        return true;
    }

    // Tsallis-1/2 OMD: mirror map satisfies p_i(t) = (d_i + t)^{-2}
    // where d_i = c_i - c_min >= 0 (min d_i == 0), c_i = p_i^{-1/2} + eta * g_i.
    // Eliminates catastrophic cancellation even for huge importance-weighted losses.
    std::vector<double> c(k, 0.0);
    double c_min = kInf;
    for (std::size_t i = 0; i < k; ++i) {
        const double p_safe = std::max(probs_[i], 1e-30);
        c[i] = (1.0 / std::sqrt(p_safe)) + eta * losses[i];
        c_min = std::min(c_min, c[i]);
    }
    std::vector<double> d(k, 0.0);
    for (std::size_t i = 0; i < k; ++i) d[i] = c[i] - c_min;

    const auto sum_inv_sq = [&](double t) {
        double s = 0.0;
        for (double di : d) {
            const double denom = di + t;
            s += 1.0 / (denom * denom);
        }
        return s;
    };
    // Strictly decreasing in t: g(1.0) >= 1.0 and g(sqrt(k)) <= 1.0.
    double lo = 1.0;
    double hi = std::sqrt(static_cast<double>(k));
    if (k == 1) {
        probs_[0] = 1.0;
        return true;
    }
    for (int it = 0; it < 100; ++it) {
        const double mid = 0.5 * (lo + hi);
        if (sum_inv_sq(mid) > 1.0) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    const double t = 0.5 * (lo + hi);
    double z = 0.0;
    for (std::size_t i = 0; i < k; ++i) {
        const double denom = d[i] + t;
        probs_[i] = 1.0 / (denom * denom);
        z += probs_[i];
    }
    const double inv_z = 1.0 / z;
    for (double& p : probs_) p *= inv_z;
    return true;
}

bool SimplexOmdBandit::update_bandit(uint32_t arm, double loss) {
    if (arm >= probs_.size() || !std::isfinite(loss)) return false;
    std::vector<double> g(probs_.size(), 0.0);
    g[arm] = loss / std::max(probs_[arm], 1e-12);
    return update_full_info(g);
}

// ===========================================================================
// NBTS - Non-Backtracking + Tropical + Signature + Sinkhorn composite
// ===========================================================================

namespace {

constexpr uint8_t nbts_bit(NbtsComponent c) noexcept {
    return static_cast<uint8_t>(c);
}

bool nbts_has(uint8_t mask, NbtsComponent c) noexcept {
    return (mask & nbts_bit(c)) != 0;
}

double nbts_readout(const float* v48,
                    const std::array<float, kLogSigPaddedFloats>& w) noexcept {
    double r = 0.0;
    for (std::size_t i = 0; i < kLogSigPaddedFloats; ++i) {
        r += static_cast<double>(w[i]) * static_cast<double>(v48[i]);
    }
    return r;
}

struct NbtsQuotaOutcome {
    std::vector<double> quota;
    bool used{false};
    bool fallback{false};
    std::string nodata;
    double residual{0.0};
    uint32_t iterations{0};
};

// A1 step: unbalanced log-domain OT between edges (demand) and facets
// (supply) with C_{fe} = plan_value(e) + gamma * facet_cost(f, e). The row
// mass of the plan is the per-edge quota, mean-normalised to 1.
NbtsQuotaOutcome nbts_sinkhorn_quotas(const std::vector<double>& plan_value,
                                     const NbtsFacetCosts& facets,
                                     const NbtsConfig& cfg) {
    NbtsQuotaOutcome out;
    const std::size_t num_edges = plan_value.size();
    out.quota.assign(num_edges, 1.0);
    if (facets.num_facets == 0 ||
        facets.cost.size() != static_cast<std::size_t>(facets.num_facets) * num_edges) {
        out.fallback = true;
        out.nodata = "NODATA:sinkhorn-no-facets";
        return out;
    }
    if (num_edges > kMaxSinkhornTasks || facets.num_facets > kMaxSinkhornSlots) {
        out.fallback = true;
        out.nodata = "NODATA:sinkhorn-dimension-cap";
        return out;
    }
    SinkhornProblem pb;
    pb.n_tasks = static_cast<uint32_t>(num_edges);
    pb.m_slots = facets.num_facets;
    pb.cost.assign(num_edges * facets.num_facets, kInfiniteCost);
    for (std::size_t e = 0; e < num_edges; ++e) {
        for (uint32_t f = 0; f < facets.num_facets; ++f) {
            const double c =
                plan_value[e] +
                cfg.gamma * facets.cost[static_cast<std::size_t>(f) * num_edges + e];
            pb.cost[e * facets.num_facets + f] =
                std::isfinite(c) ? static_cast<float>(c) : kInfiniteCost;
        }
    }
    pb.demand.assign(num_edges, 1.0f / static_cast<float>(num_edges));
    pb.supply.assign(facets.num_facets, 1.0f / static_cast<float>(facets.num_facets));
    pb.cfg.eps = cfg.sinkhorn_eps;
    pb.cfg.tau = cfg.sinkhorn_tau;
    pb.cfg.max_iters = cfg.sinkhorn_iters;
    pb.cfg.tol = cfg.sinkhorn_tol;
    pb.cfg.use_avx2 = true;
    const SinkhornResult r = solve_unbalanced_sinkhorn(pb);
    out.iterations = r.iterations;
    out.residual = r.primal_dual_gap;
    if (!r.valid || !r.converged || !r.overflow_free ||
        !(r.primal_dual_gap <= cfg.sinkhorn_residual_max)) {
        out.fallback = true;
        out.nodata = "NODATA:sinkhorn-nonconverged";
        return out;
    }
    double mean = 0.0;
    for (std::size_t e = 0; e < num_edges; ++e) {
        double s = 0.0;
        for (uint32_t f = 0; f < facets.num_facets; ++f) {
            s += static_cast<double>(r.plan[e * facets.num_facets + f]);
        }
        out.quota[e] = s;
        mean += s;
    }
    mean /= static_cast<double>(num_edges);
    if (!(mean > 0.0) || !std::isfinite(mean)) {
        out.fallback = true;
        out.nodata = "NODATA:sinkhorn-degenerate-plan";
        return out;
    }
    for (double& q : out.quota) q /= mean;
    out.used = true;
    return out;
}

struct NbtsItem {
    double priority;
    double g;
    uint32_t edge;
    // priority_queue is a max-heap; invert every key for min-first.
    bool operator<(const NbtsItem& o) const {
        if (priority != o.priority) return priority > o.priority;
        if (g != o.g) return g < o.g;
        return edge > o.edge;
    }
};

struct NbtsCandidate {
    double priority;
    double g;
    uint32_t edge;
    LogSig9 sig;
};

struct PuctItem {
    double priority;
    double g;
    uint32_t edge;
    // PUCT selects the *maximum* score: plain max-heap with deterministic
    // tie-breaks (smaller g first, then smaller edge index).
    bool operator<(const PuctItem& o) const {
        if (priority != o.priority) return priority < o.priority;
        if (g != o.g) return g > o.g;
        return edge > o.edge;
    }
};

} // namespace

const char* nbts_component_name(NbtsComponent c) noexcept {
    switch (c) {
        case NbtsComponent::Signature: return "signature";
        case NbtsComponent::NonBacktracking: return "non_backtracking";
        case NbtsComponent::Tropical: return "tropical";
        case NbtsComponent::Sinkhorn: return "sinkhorn";
    }
    return "unknown";
}

std::array<float, kLogSigDim> nbts_edge_increment(const PlannerEdge& e) noexcept {
    std::array<float, kLogSigDim> delta{};
    delta[0] = 1.0f;  // time augmentation
    const std::size_t from_idx = 1 + (e.from % (kLogSigDim - 1));
    const std::size_t to_idx = 1 + (e.to % (kLogSigDim - 1));
    delta[from_idx] -= 1.0f;
    delta[to_idx] += 1.0f;
    return delta;
}

NbtsPlan nbts_plan(uint32_t n, std::span<const PlannerEdge> edges,
                   uint32_t start, uint32_t goal,
                   const NbtsConfig& cfg,
                   const NbtsFacetCosts& facets) {
    NbtsPlan out;
    constexpr std::array<NbtsComponent, 4> kComponents{
        NbtsComponent::Signature,
        NbtsComponent::NonBacktracking,
        NbtsComponent::Tropical,
        NbtsComponent::Sinkhorn,
    };
    for (std::size_t i = 0; i < kComponents.size(); ++i) {
        out.components[i].component = kComponents[i];
        out.components[i].enabled = nbts_has(cfg.enabled, kComponents[i]);
    }
    if (n == 0 || start >= n || goal >= n) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:endpoint-out-of-range";
        return out;
    }
    if (!edges_valid(n, edges)) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:invalid-edge";
        return out;
    }
    if (start == goal) {
        out.status = PlannerStatus::Ok;
        out.path = {start};
        out.path_cost = 0.0;
        out.proxy_score = 0.0;
        out.reached_goal = true;
        return out;
    }
    if (!(cfg.budget > 0)) {
        out.status = PlannerStatus::BudgetExhausted;
        out.nodata_reason = "NODATA:budget-exhausted";
        return out;
    }

    const bool sig_on = nbts_has(cfg.enabled, NbtsComponent::Signature);
    const bool nb_on = nbts_has(cfg.enabled, NbtsComponent::NonBacktracking);
    const bool trop_on = nbts_has(cfg.enabled, NbtsComponent::Tropical);
    const bool sink_on = nbts_has(cfg.enabled, NbtsComponent::Sinkhorn);

    // A3: exact potentials to the goal on the reversed graph.
    TropicalPotentials pot;
    if (trop_on) {
        std::vector<PlannerEdge> redges;
        redges.reserve(edges.size());
        for (const PlannerEdge& e : edges) redges.push_back({e.to, e.from, e.cost});
        pot = tropical_potentials(n, redges, goal);
        if (pot.status == PlannerStatus::InvalidInput ||
            pot.status == PlannerStatus::Nodata) {
            out.status = pot.status;
            out.nodata_reason = pot.nodata_reason;
            return out;
        }
        if (pot.status == PlannerStatus::NegativeCycle && pot.dist[start] == -kInf) {
            out.status = PlannerStatus::NegativeCycle;
            out.nodata_reason = "NODATA:negative-cycle-to-goal";
            out.negative_cycle = pot.negative_cycle;
            out.negative_cycle_cost = pot.negative_cycle_cost;
            return out;
        }
        if (pot.dist[start] == kInf) {
            out.status = PlannerStatus::Unreachable;
            out.nodata_reason = "NODATA:goal-unreachable";
            return out;
        }
    }
    const auto h_of = [&](uint32_t v) -> double {
        if (!trop_on) return 0.0;
        const double h = pot.dist[v];
        return std::isfinite(h) ? h : kInf;  // -inf or +inf => never expand
    };

    // A4 increments and edge-local readouts.
    const std::size_t E = edges.size();
    std::vector<LogSig9> increment(E);
    std::vector<double> local_readout(E, 0.0);
    for (std::size_t e = 0; e < E; ++e) {
        const std::array<float, kLogSigDim> inc = nbts_edge_increment(edges[e]);
        for (std::size_t i = 0; i < kLogSigDim; ++i) increment[e].v[i] = inc[i];
        if (sig_on) {
            local_readout[e] = nbts_readout(increment[e].v.data(), cfg.signature_weights);
        }
    }

    // A1: facet quotas from the edge-local proxy plan value.
    std::vector<double> plan_value(E, kInf);
    for (std::size_t e = 0; e < E; ++e) {
        double c = edges[e].cost;
        if (sig_on) c = std::max(0.0, c - cfg.beta * local_readout[e]);
        const double h = h_of(edges[e].to);
        plan_value[e] = std::isfinite(h) ? c + h : kInf;
    }
    NbtsQuotaOutcome quota;
    if (sink_on) {
        quota = nbts_sinkhorn_quotas(plan_value, facets, cfg);
        out.sinkhorn_used = quota.used;
        out.sinkhorn_fallback = quota.fallback;
        out.sinkhorn_nodata = quota.nodata;
        out.sinkhorn_residual = quota.residual;
        out.sinkhorn_iters = quota.iterations;
        out.edge_quota = quota.quota;
    }

    const std::vector<uint32_t> order = sorted_edge_order(edges);
    const auto adj = build_adj(n, edges, order, /*reversed=*/false);

    std::vector<double> best_g(E, kInf);
    std::vector<uint32_t> parent(E, kNoIndex);
    std::vector<LogSig9> state_sig(E);
    std::priority_queue<NbtsItem> pq;

    bool all_nonneg = true;
    for (const PlannerEdge& e : edges) all_nonneg = all_nonneg && (e.cost >= 0.0);

    double best_goal_cost = kInf;
    uint32_t best_goal_edge = kNoIndex;
    double best_goal_priority = kInf;
    // Snapshot of the winning edge chain at pop time: the distorted priority
    // may later improve parent[] for the same state, so reconstructing from
    // the live parent array could disagree with the recorded cost.
    std::vector<uint32_t> best_goal_chain;

    const auto push_candidates = [&](uint32_t node, double g, uint32_t par,
                                     const LogSig9& base_sig) {
        std::vector<NbtsCandidate> cands;
        for (const AdjEntry& a : adj[node]) {
            const uint32_t ei = a.edge_idx;
            if (nb_on && par != kNoIndex) {
                const PlannerEdge& pe = edges[par];
                const PlannerEdge& ce = edges[ei];
                if (ce.from == pe.to && ce.to == pe.from) {
                    ++out.backtracks_skipped;
                    continue;
                }
            }
            LogSig9 sig = base_sig;
            if (sig_on) logsig_bch_update(sig, increment[ei].v.data());
            const double c = edges[ei].cost;
            double proxy = c;
            if (sig_on) {
                proxy = std::max(0.0, c - cfg.beta * nbts_readout(sig.v.data(), cfg.signature_weights));
            }
            const double h = h_of(edges[ei].to);
            if (!std::isfinite(h)) continue;
            double pri = g + proxy + h;
            if (sink_on && !quota.quota.empty()) {
                pri -= cfg.quota_weight * std::log(std::max(quota.quota[ei], 1e-12));
            }
            const double ng = g + c;
            if (ng >= best_g[ei]) continue;
            cands.push_back({pri, ng, ei, sig});
        }
        std::sort(cands.begin(), cands.end(), [](const NbtsCandidate& a, const NbtsCandidate& b) {
            if (a.priority != b.priority) return a.priority < b.priority;
            if (a.g != b.g) return a.g < b.g;
            return a.edge < b.edge;
        });
        const std::size_t keep =
            cfg.top_p == 0 ? cands.size() : std::min<std::size_t>(cfg.top_p, cands.size());
        for (std::size_t i = 0; i < keep; ++i) {
            best_g[cands[i].edge] = cands[i].g;
            parent[cands[i].edge] = par;
            state_sig[cands[i].edge] = cands[i].sig;
            pq.push({cands[i].priority, cands[i].g, cands[i].edge});
        }
    };

    push_candidates(start, 0.0, kNoIndex, LogSig9{});

    while (!pq.empty()) {
        if (out.expansions >= cfg.budget) {
            out.budget_exhausted = true;
            break;
        }
        const NbtsItem cur = pq.top();
        pq.pop();
        if (cur.g != best_g[cur.edge]) continue;  // stale
        ++out.expansions;
        const PlannerEdge& e = edges[cur.edge];
        if (e.to == goal) {
            if (out.first_goal_expansion == 0) out.first_goal_expansion = out.expansions;
            if (cur.g < best_goal_cost) {
                best_goal_cost = cur.g;
                best_goal_edge = cur.edge;
                best_goal_priority = cur.priority;
                out.best_goal_expansion = out.expansions;
                best_goal_chain.clear();
                for (uint32_t c = cur.edge; c != kNoIndex; c = parent[c]) {
                    best_goal_chain.push_back(c);
                }
                std::reverse(best_goal_chain.begin(), best_goal_chain.end());
            }
            continue;  // never expand past a goal state
        }
        if (all_nonneg && cur.g >= best_goal_cost) continue;  // exact prune
        push_candidates(e.to, cur.g, cur.edge, state_sig[cur.edge]);
    }

    if (best_goal_edge == kNoIndex) {
        out.status = out.budget_exhausted ? PlannerStatus::BudgetExhausted
                                          : PlannerStatus::Unreachable;
        out.nodata_reason = out.budget_exhausted ? "NODATA:budget-exhausted"
                                                : "NODATA:goal-unreachable";
        return out;
    }

    out.path.push_back(start);
    for (uint32_t ei : best_goal_chain) {
        out.directed_walk.push_back({edges[ei].from, edges[ei].to});
        out.path.push_back(edges[ei].to);
    }
    out.path_cost = best_goal_cost;
    out.proxy_score = best_goal_priority;
    out.backtracks = count_backtracks(out.directed_walk);
    out.path_signature = state_sig[best_goal_edge];
    out.signature_readout =
        sig_on ? nbts_readout(out.path_signature.v.data(), cfg.signature_weights) : 0.0;
    out.reached_goal = true;
    out.status = PlannerStatus::Ok;
    return out;
}

NbtsPlan nbts_ablation_report(uint32_t n, std::span<const PlannerEdge> edges,
                              uint32_t start, uint32_t goal,
                              const NbtsConfig& cfg,
                              const NbtsFacetCosts& facets) {
    NbtsPlan full = nbts_plan(n, edges, start, goal, cfg, facets);
    constexpr std::array<NbtsComponent, 4> kComponents{
        NbtsComponent::Signature,
        NbtsComponent::NonBacktracking,
        NbtsComponent::Tropical,
        NbtsComponent::Sinkhorn,
    };
    full.num_components_flagged = 0;
    for (std::size_t i = 0; i < kComponents.size(); ++i) {
        NbtsConfig ab_cfg = cfg;
        ab_cfg.enabled = static_cast<uint8_t>(cfg.enabled & ~nbts_bit(kComponents[i]));
        const NbtsPlan ab = nbts_plan(n, edges, start, goal, ab_cfg, facets);
        NbtsComponentTelemetry& t = full.components[i];
        t.component = kComponents[i];
        t.enabled = nbts_has(cfg.enabled, kComponents[i]);
        t.ablated_ok = ab.status == PlannerStatus::Ok;
        t.ablated_reached_goal = ab.reached_goal;
        t.ablated_path_cost = ab.path_cost;
        t.ablated_expansions = ab.expansions;
        t.ablated_backtracks_skipped = ab.backtracks_skipped;
        // Positive delta => removing the component degraded the outcome.
        t.delta_reached_goal =
            (full.reached_goal ? 1.0 : 0.0) - (ab.reached_goal ? 1.0 : 0.0);
        if (full.reached_goal) {
            t.delta_path_cost = ab.reached_goal ? (ab.path_cost - full.path_cost) : kInf;
        }
        t.delta_expansions =
            static_cast<double>(ab.expansions) - static_cast<double>(full.expansions);
        t.delta_backtracks_skipped =
            static_cast<int64_t>(full.backtracks_skipped) -
            static_cast<int64_t>(ab.backtracks_skipped);
        t.measurable = t.delta_reached_goal != 0.0 || t.delta_path_cost != 0.0 ||
                       t.delta_expansions != 0.0 || t.delta_backtracks_skipped != 0;
        t.degrades = t.delta_reached_goal > 0.0 || t.delta_path_cost > 1e-12 ||
                     t.delta_expansions > 0.0 || t.delta_backtracks_skipped > 0;
        if (!t.enabled || !t.degrades) ++full.num_components_flagged;
    }
    return full;
}

NbPlan puct_plan(uint32_t n, std::span<const PlannerEdge> edges,
                 uint32_t start, uint32_t goal, uint32_t budget,
                 double c_puct) {
    NbPlan out;
    if (n == 0 || start >= n || goal >= n) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:endpoint-out-of-range";
        return out;
    }
    if (!edges_valid(n, edges)) {
        out.status = PlannerStatus::InvalidInput;
        out.nodata_reason = "NODATA:invalid-edge";
        return out;
    }
    if (start == goal) {
        out.status = PlannerStatus::Ok;
        out.path = {start};
        out.path_cost = 0.0;
        return out;
    }
    const double c = (std::isfinite(c_puct) && c_puct > 0.0) ? c_puct : 1.4;
    const std::vector<uint32_t> order = sorted_edge_order(edges);
    const auto adj = build_adj(n, edges, order, /*reversed=*/false);
    const std::size_t E = edges.size();
    std::vector<double> best_g(E, kInf);
    std::vector<uint32_t> parent(E, kNoIndex);
    std::vector<uint32_t> visits(E, 0);
    std::priority_queue<PuctItem> pq;

    const auto prior = [&](uint32_t ei) {
        return 1.0 / (1.0 + std::max(0.0, edges[ei].cost));
    };
    const auto push = [&](uint32_t ei, double g, uint32_t par) {
        if (g >= best_g[ei]) return;
        best_g[ei] = g;
        parent[ei] = par;
        const double total = static_cast<double>(out.expansions + pq.size() + 1);
        const double pri =
            -g + c * prior(ei) * std::sqrt(total) / (1.0 + static_cast<double>(visits[ei]));
        pq.push({pri, g, ei});
    };
    for (const AdjEntry& a : adj[start]) push(a.edge_idx, edges[a.edge_idx].cost, kNoIndex);

    uint32_t goal_edge = kNoIndex;
    while (!pq.empty()) {
        if (out.expansions >= budget) {
            out.status = PlannerStatus::BudgetExhausted;
            out.nodata_reason = "NODATA:budget-exhausted";
            return out;
        }
        const PuctItem cur = pq.top();
        pq.pop();
        if (cur.g != best_g[cur.edge]) continue;
        ++out.expansions;
        ++visits[cur.edge];
        const PlannerEdge& e = edges[cur.edge];
        out.expanded_nodes.push_back(e.to);
        if (e.to == goal) {
            goal_edge = cur.edge;
            break;
        }
        for (const AdjEntry& a : adj[e.to]) {
            push(a.edge_idx, cur.g + edges[a.edge_idx].cost, cur.edge);
        }
    }
    if (goal_edge == kNoIndex) {
        if (budget == 0 || out.expansions >= budget) {
            out.status = PlannerStatus::BudgetExhausted;
            out.nodata_reason = "NODATA:budget-exhausted";
        } else {
            out.status = PlannerStatus::Unreachable;
            out.nodata_reason = "NODATA:goal-unreachable";
        }
        return out;
    }
    std::vector<uint32_t> chain;
    for (uint32_t cur = goal_edge; cur != kNoIndex; cur = parent[cur]) chain.push_back(cur);
    std::reverse(chain.begin(), chain.end());
    out.path.push_back(start);
    for (uint32_t ei : chain) {
        out.directed_walk.push_back({edges[ei].from, edges[ei].to});
        out.path.push_back(edges[ei].to);
    }
    double cost = 0.0;
    for (uint32_t ei : chain) cost += edges[ei].cost;
    out.path_cost = cost;
    out.backtracks = count_backtracks(out.directed_walk);
    out.status = PlannerStatus::Ok;
    return out;
}

// ===========================================================================
// Math-lab receipts, retire ledger & A7 provider-logprob seam (Plan 37 §4)
// ===========================================================================

namespace {

std::string ml_json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char raw : in) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(raw);
                }
                break;
        }
    }
    return out;
}

std::string ml_json_str(std::string_view s) {
    return "\"" + ml_json_escape(s) + "\"";
}

// Shortest round-trip double; quiet NaN is JSON null (typed absence), and a
// non-finite value is quoted so the payload is always strict JSON.
std::string ml_json_number(double v) {
    if (std::isnan(v)) return "null";
    if (std::isinf(v)) return v > 0.0 ? "\"inf\"" : "\"-inf\"";
    char buf[40];
    const auto res = std::to_chars(buf, buf + sizeof buf, v);
    return std::string(buf, res.ptr);
}

std::string ml_json_bool(bool b) { return b ? "true" : "false"; }

} // namespace

std::string mathlab_trial_payload_json(const MathLabTrialReceipt& r) {
    std::string out;
    out.reserve(640);
    out += "{\"schema\":" + ml_json_str(kMathLabTrialSchema);
    out += ",\"algo_id\":" + ml_json_str(r.algo_id);
    out += ",\"algo_cli\":" + ml_json_str(r.algo_cli);
    out += ",\"ablation_removed\":" + ml_json_str(r.ablation_removed);
    out += ",\"control_id\":" + ml_json_str(r.control_id);
    out += ",\"small_case_exact_ok\":" + ml_json_bool(r.small_case_exact_ok);
    out += ",\"avx2_calls\":" + std::to_string(r.avx2_calls);
    out += ",\"scalar_calls\":" + std::to_string(r.scalar_calls);
    out += ",\"effect\":" + ml_json_number(r.effect);
    out += ",\"ci_lo\":" + ml_json_number(r.ci_lo);
    out += ",\"ci_hi\":" + ml_json_number(r.ci_hi);
    out += ",\"wall_ratio_vs_control\":" + ml_json_number(r.wall_ratio_vs_control);
    out += ",\"wall_ms\":" + ml_json_number(r.wall_ms);
    out += ",\"peak_rss_bytes\":" + ml_json_number(r.peak_rss_bytes);
    out += ",\"peak_rss_budget_bytes\":" + ml_json_number(kMathLabPeakRssBudgetBytes);
    out += ",\"peak_rss_budget_ok\":";
    out += std::isnan(r.peak_rss_bytes)
                ? "null"
                : ml_json_bool(r.peak_rss_bytes <= kMathLabPeakRssBudgetBytes);
    out += ",\"peak_rss_scope\":\"PROCESS_VmHWM\"";
    out += ",\"metric_name\":" + ml_json_str(r.metric_name);
    out += ",\"metric_value\":" + ml_json_number(r.metric_value);
    out += ",\"verdict\":" + ml_json_str(r.verdict);
    out += ",\"detail\":" + ml_json_str(r.detail);
    out += ",\"seed_set\":[";
    for (std::size_t i = 0; i < r.seed_set.size(); ++i) {
        if (i) out += ",";
        out += std::to_string(r.seed_set[i]);
    }
    out += "],\"seed_set_nodata\":" + ml_json_str(r.seed_set_nodata);
    out += ",\"sinkhorn_residual\":" + ml_json_number(r.sinkhorn_residual);
    out += "}";
    return out;
}

std::string mathlab_trial_payload_digest(const MathLabTrialReceipt& receipt) {
    return cyber::core::sha256_hex(mathlab_trial_payload_json(receipt));
}

std::string mathlab_trial_receipt_id(const MathLabTrialReceipt& receipt) {
    std::string id = receipt.algo_id.empty() ? "UNLABELLED" : receipt.algo_id;
    if (!receipt.ablation_removed.empty()) id += ":" + receipt.ablation_removed;
    id += ":" + mathlab_trial_payload_digest(receipt).substr(0, 12);
    return id;
}

MathLabAblationOutcome mathlab_nbts_ablation(const NbtsPlan& report,
                                             NbtsComponent component) {
    MathLabAblationOutcome out;
    const std::string name(nbts_component_name(component));
    const NbtsComponentTelemetry* t = nullptr;
    for (const NbtsComponentTelemetry& c : report.components) {
        if (c.component == component) t = &c;
    }
    if (t == nullptr || !t->enabled) {
        out.token = "NODATA:ablation-not-applicable:" + name;
        return out;
    }
    double effect = 0.0;
    if (t->delta_reached_goal > 0.0) {
        effect = 1.0;
    }
    if (std::isfinite(t->delta_path_cost) && std::isfinite(report.path_cost) &&
        std::isfinite(t->ablated_path_cost)) {
        effect = std::max(effect,
                          t->delta_path_cost / std::max(std::fabs(report.path_cost), 1e-12));
    }
    if (t->delta_expansions > 0.0) {
        effect = std::max(effect, t->delta_expansions /
                                      std::max(1.0, static_cast<double>(report.expansions)));
    }
    out.effect = effect;
    if (!t->measurable || !(effect > 0.0)) {
        out.retire = true;
        out.token = "RED:nbts-zero-drop-ablation:" + name;
        return out;
    }
    if (effect < 0.03) {
        out.retire = true;
        out.token = "NODATA:ablation-below-3pct:" + name + ":" + ml_json_number(effect);
        return out;
    }
    out.ok = true;
    out.token = "OK:ablation-degrades:" + name + ":" + ml_json_number(effect);
    return out;
}

MathLabRetireAppend mathlab_retire_ledger_append(std::string_view existing_ledger_json,
                                                 const MathLabRetireEntry& entry) {
    MathLabRetireAppend out;
    std::string entry_json = "{\"algo_id\":" + ml_json_str(entry.algo_id);
    entry_json += ",\"ablation_removed\":" + ml_json_str(entry.ablation_removed);
    entry_json += ",\"reason\":" + ml_json_str(entry.reason);
    entry_json += ",\"effect\":" + ml_json_number(entry.effect);
    entry_json += ",\"receipt_sha256\":" + ml_json_str(entry.receipt_sha256);
    entry_json += ",\"policy\":" + ml_json_str(entry.policy);
    entry_json += ",\"ts_ns\":" + std::to_string(entry.ts_ns) + "}";

    std::string trimmed(existing_ledger_json);
    const auto is_space = [](unsigned char c) {
        return std::isspace(c) != 0;
    };
    while (!trimmed.empty() && is_space(static_cast<unsigned char>(trimmed.front()))) {
        trimmed.erase(trimmed.begin());
    }
    while (!trimmed.empty() && is_space(static_cast<unsigned char>(trimmed.back()))) {
        trimmed.pop_back();
    }
    if (trimmed.empty() || trimmed == "null") {
        out.ok = true;
        out.ledger_json = "[" + entry_json + "]";
        return out;
    }
    if (trimmed.front() != '[' || trimmed.back() != ']') {
        out.error = "NODATA:retire-ledger-not-array";
        return out;
    }
    out.ok = true;
    if (trimmed.size() == 2) {
        out.ledger_json = "[" + entry_json + "]";
    } else {
        out.ledger_json = trimmed.substr(0, trimmed.size() - 1) + "," + entry_json + "]";
    }
    return out;
}

SequentialEdflLogprobFeed sequential_edfl_feed_logprobs(
    SequentialEdfl& edfl, std::span<const double> token_logprobs) noexcept {
    SequentialEdflLogprobFeed out;
    if (token_logprobs.empty()) {
        out.reason = "NODATA:logprobs-absent";
        return out;
    }
    for (const double lp : token_logprobs) {
        if (!std::isfinite(lp) || lp > 0.0) {
            out.reason = "NODATA:logprob-out-of-domain";
            return out;
        }
    }
    for (const double lp : token_logprobs) {
        edfl.observe(std::clamp(std::exp(lp), 0.0, 1.0));
        ++out.observed;
    }
    out.ok = true;
    out.reason = "OK";
    out.stopped = edfl.stopped();
    return out;
}

} // namespace cyber::frontier
