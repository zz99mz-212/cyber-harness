// E07 tropical max-plus spectral engine + F2 persistent cohomology TDA.
// See include/cyber/frontier_tropical_tda.hpp for the contract.

#include "cyber/frontier_tropical_tda.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <numeric>
#include <queue>
#include <stdexcept>
#include <utility>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_TROPICAL_X86_64 1
#endif

namespace cyber::frontier {
namespace {

constexpr double kNegInf = -std::numeric_limits<double>::infinity();
constexpr double kPosInf = std::numeric_limits<double>::infinity();
constexpr double kPolicyEps = 1e-12;

// ---------------------------------------------------------------------------
// Strongly connected components (iterative Kosaraju: no recursion depth risk).
// ---------------------------------------------------------------------------

struct SccDecomposition {
    std::vector<uint32_t> comp;              // component id per node
    std::vector<std::vector<uint32_t>> nodes; // nodes per component
    uint32_t count{0};
};

SccDecomposition strongly_connected(uint32_t n,
                                   const std::vector<std::vector<uint32_t>>& adj,
                                   const std::vector<std::vector<uint32_t>>& radj) {
    std::vector<uint8_t> seen(n, 0);
    std::vector<uint32_t> order;
    order.reserve(n);

    std::vector<std::pair<uint32_t, size_t>> stack;
    for (uint32_t s = 0; s < n; ++s) {
        if (seen[s]) continue;
        seen[s] = 1;
        stack.push_back({s, 0});
        while (!stack.empty()) {
            const uint32_t v = stack.back().first;
            const size_t idx = stack.back().second;
            if (idx < adj[v].size()) {
                stack.back().second = idx + 1;
                const uint32_t w = adj[v][idx];
                if (!seen[w]) {
                    seen[w] = 1;
                    stack.push_back({w, 0});
                }
            } else {
                order.push_back(v);
                stack.pop_back();
            }
        }
    }

    SccDecomposition out;
    out.comp.assign(n, kNoIndex);
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        const uint32_t s = *it;
        if (out.comp[s] != kNoIndex) continue;
        const uint32_t c = out.count++;
        out.nodes.emplace_back();
        std::vector<uint32_t> todo{s};
        out.comp[s] = c;
        while (!todo.empty()) {
            const uint32_t v = todo.back();
            todo.pop_back();
            out.nodes[c].push_back(v);
            for (uint32_t w : radj[v]) {
                if (out.comp[w] == kNoIndex) {
                    out.comp[w] = c;
                    todo.push_back(w);
                }
            }
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Tropical Howard policy iteration.
// ---------------------------------------------------------------------------

struct HowardOutcome {
    double lambda{kNegInf};
    bool converged{true};
    uint32_t iterations{0};
    std::vector<uint32_t> policy;         // global edge id per local node
    std::vector<uint32_t> critical_cycle; // global node ids
};

// Runs Howard on one cyclic SCC. `local` is a scratch map global node ->
// local index of this SCC (size n); it is filled by the caller and reset here.
HowardOutcome howard_component(const std::vector<uint32_t>& nodes,
                               const std::vector<uint32_t>& comp_edges,
                               std::span<const TropicalEdge> edges,
                               uint32_t max_iterations,
                               std::vector<uint32_t>& local) {
    HowardOutcome out;
    const uint32_t m = static_cast<uint32_t>(nodes.size());

    // Left-eigenvector convention, matching the tropical slack
    // x_j - (x_i + A_ij - lambda): policy[j] is the chosen incoming edge of j,
    // so the policy-graph arc is j -> source(policy[j]) and the tight equation
    // is x_j = x_source + w - mu.
    std::vector<std::vector<uint32_t>> in_edges(m);
    for (uint32_t e : comp_edges) {
        in_edges[local[edges[e].to]].push_back(e);
    }

    std::vector<double> x(m, 0.0);
    std::vector<double> mu_of(m, kNegInf);
    std::vector<uint32_t> policy(m, kNoIndex);
    std::vector<uint32_t> succ(m, 0);
    for (uint32_t k = 0; k < m; ++k) policy[k] = in_edges[k].front();

    auto refresh_succ = [&]() {
        for (uint32_t k = 0; k < m; ++k) succ[k] = local[edges[policy[k]].from];
    };
    refresh_succ();

    std::vector<uint8_t> state(m, 0);
    std::vector<std::vector<uint32_t>> pred(m);
    std::vector<uint32_t> path;
    std::vector<uint32_t> cycle_nodes;
    double lambda = kNegInf;
    std::vector<uint32_t> best_cycle;

    out.converged = false;
    for (uint32_t iter = 0; iter < max_iterations; ++iter) {
        out.iterations = iter + 1;
        for (uint32_t u = 0; u < m; ++u) pred[succ[u]].push_back(u);

        std::fill(state.begin(), state.end(), 0);
        std::fill(mu_of.begin(), mu_of.end(), kNegInf);
        cycle_nodes.clear();
        lambda = kNegInf;
        best_cycle.clear();

        // (a) Policy evaluation: one cycle per functional-graph component.
        // The potentials are x_head = x_tail + w - mu for every policy edge.
        for (uint32_t start = 0; start < m; ++start) {
            if (state[start] != 0) continue;
            path.clear();
            uint32_t u = start;
            while (state[u] == 0) {
                state[u] = 1;
                path.push_back(u);
                u = succ[u];
            }
            uint32_t cycle_begin = static_cast<uint32_t>(path.size());
            if (state[u] == 1) {
                for (uint32_t t = 0; t < path.size(); ++t) {
                    if (path[t] == u) {
                        cycle_begin = t;
                        break;
                    }
                }
            }
            if (cycle_begin < path.size()) {
                const uint32_t len = static_cast<uint32_t>(path.size()) - cycle_begin;
                double sum = 0.0;
                for (uint32_t t = cycle_begin; t < path.size(); ++t) {
                    sum += edges[policy[path[t]]].weight;
                }
                const double mu = sum / static_cast<double>(len);
                if (mu > lambda) {
                    lambda = mu;
                    best_cycle.assign(path.begin() + cycle_begin, path.end());
                    std::reverse(best_cycle.begin(), best_cycle.end());
                }
                x[path[cycle_begin]] = 0.0;
                for (uint32_t t = cycle_begin; t + 1 < path.size(); ++t) {
                    x[path[t + 1]] = x[path[t]] - edges[policy[path[t]]].weight + mu;
                }
                for (uint32_t t = cycle_begin; t < path.size(); ++t) {
                    mu_of[path[t]] = mu;
                    cycle_nodes.push_back(path[t]);
                }
            }
            for (uint32_t v : path) state[v] = 2;
        }

        // Propagate the cycle potentials through every in-tree. Seeding all
        // cycle nodes (not just one per cycle) is required to reach the whole
        // basin: pred lists are traversed through already-assigned nodes.
        std::queue<uint32_t> todo;
        for (uint32_t c : cycle_nodes) todo.push(c);
        while (!todo.empty()) {
            const uint32_t v = todo.front();
            todo.pop();
            for (uint32_t u : pred[v]) {
                if (mu_of[u] != kNegInf) continue;
                x[u] = x[v] + edges[policy[u]].weight - mu_of[v];
                mu_of[u] = mu_of[v];
                todo.push(u);
            }
        }
        for (uint32_t v = 0; v < m; ++v) pred[v].clear();

        // (b) Policy improvement. Edges from a component with a higher cycle
        // mean take priority, which keeps lambda non-decreasing; ties use the
        // usual max-plus value x_source + w.
        uint32_t changes = 0;
        for (uint32_t k = 0; k < m; ++k) {
            uint32_t best_e = policy[k];
            double best_v = edges[best_e].weight + x[local[edges[best_e].from]];
            double best_mu = mu_of[local[edges[best_e].from]];
            for (uint32_t e : in_edges[k]) {
                const double v = edges[e].weight + x[local[edges[e].from]];
                const double mu = mu_of[local[edges[e].from]];
                if (mu > best_mu + kPolicyEps ||
                    (std::abs(mu - best_mu) <= kPolicyEps && v > best_v + kPolicyEps)) {
                    best_v = v;
                    best_mu = mu;
                    best_e = e;
                }
            }
            if (best_e != policy[k]) {
                policy[k] = best_e;
                ++changes;
            }
        }
        if (changes == 0) {
            out.converged = true;
            break;
        }
        refresh_succ();
    }

    out.lambda = lambda;
    out.policy = policy;
    for (uint32_t v : best_cycle) out.critical_cycle.push_back(nodes[v]);

    for (uint32_t v : nodes) local[v] = kNoIndex;
    return out;
}

} // namespace

// ===========================================================================
// Tropical public surface
// ===========================================================================

TropicalResult tropical_eigenvalue(uint32_t n, std::span<const TropicalEdge> edges,
                                   uint32_t max_iterations) {
    TropicalResult res;
    res.x.assign(n, 0.0);
    res.policy.assign(n, kNoIndex);
    res.slack.assign(edges.size(), kPosInf);
    if (n == 0) {
        res.converged = true;
        return res;
    }

    std::vector<std::vector<uint32_t>> adj(n);
    std::vector<std::vector<uint32_t>> radj(n);
    for (const TropicalEdge& e : edges) {
        if (e.from >= n || e.to >= n || !std::isfinite(e.weight)) continue;
        adj[e.from].push_back(e.to);
        radj[e.to].push_back(e.from);
    }
    const SccDecomposition scc = strongly_connected(n, adj, radj);

    std::vector<std::vector<uint32_t>> comp_edges(scc.count);
    for (uint32_t e = 0; e < edges.size(); ++e) {
        const TropicalEdge& ed = edges[e];
        if (ed.from >= n || ed.to >= n || !std::isfinite(ed.weight)) continue;
        if (scc.comp[ed.from] == scc.comp[ed.to]) {
            comp_edges[scc.comp[ed.from]].push_back(e);
        }
    }

    const uint32_t cap = max_iterations != 0
                             ? max_iterations
                             : std::max<uint32_t>(1024, 8 * n + 64);
    std::vector<uint32_t> local(n, kNoIndex);
    double lambda = kNegInf;
    bool converged = true;
    uint32_t iterations = 0;
    std::vector<uint32_t> critical_cycle;

    for (uint32_t c = 0; c < scc.count; ++c) {
        const std::vector<uint32_t>& nodes = scc.nodes[c];
        bool cyclic = nodes.size() > 1;
        if (!cyclic) {
            for (uint32_t e : comp_edges[c]) {
                if (edges[e].from == nodes[0] && edges[e].to == nodes[0]) {
                    cyclic = true;
                    break;
                }
            }
        }
        if (!cyclic) continue;

        for (uint32_t k = 0; k < nodes.size(); ++k) local[nodes[k]] = k;
        const HowardOutcome h =
            howard_component(nodes, comp_edges[c], edges, cap, local);
        iterations += h.iterations;
        converged = converged && h.converged;
        if (h.lambda > lambda) {
            lambda = h.lambda;
            critical_cycle = h.critical_cycle;
        }
        for (uint32_t k = 0; k < nodes.size(); ++k) res.policy[nodes[k]] = h.policy[k];
    }

    res.lambda_trop = lambda;
    res.has_cycle = lambda > kNegInf;
    res.howard_iterations = iterations;
    res.converged = converged;
    res.critical_cycle = critical_cycle;
    if (!res.has_cycle) {
        res.converged = true;
        return res;
    }

    // Maximal subeigenvector: longest paths in A - lambda. lambda is the
    // maximum cycle mean, so this graph has no positive cycle and n rounds of
    // Bellman-Ford reach the fixed point.
    for (uint32_t round = 0; round < n; ++round) {
        bool changed = false;
        for (const TropicalEdge& e : edges) {
            if (e.from >= n || e.to >= n || !std::isfinite(e.weight)) continue;
            const double candidate = res.x[e.from] + e.weight - lambda;
            if (candidate > res.x[e.to] + 1e-12) {
                res.x[e.to] = candidate;
                changed = true;
            }
        }
        if (!changed) break;
    }

    for (uint32_t e = 0; e < edges.size(); ++e) {
        const TropicalEdge& ed = edges[e];
        if (ed.from >= n || ed.to >= n || !std::isfinite(ed.weight)) {
            res.slack[e] = kPosInf;
            continue;
        }
        res.slack[e] = res.x[ed.to] - (res.x[ed.from] + ed.weight - lambda);
    }
    return res;
}

double karp_max_cycle_mean(uint32_t n, std::span<const TropicalEdge> edges) {
    if (n == 0) return kNegInf;

    std::vector<std::vector<uint32_t>> adj(n);
    std::vector<std::vector<uint32_t>> radj(n);
    for (const TropicalEdge& e : edges) {
        if (e.from >= n || e.to >= n || !std::isfinite(e.weight)) continue;
        adj[e.from].push_back(e.to);
        radj[e.to].push_back(e.from);
    }
    const SccDecomposition scc = strongly_connected(n, adj, radj);

    std::vector<std::vector<uint32_t>> comp_edges(scc.count);
    for (uint32_t e = 0; e < edges.size(); ++e) {
        const TropicalEdge& ed = edges[e];
        if (ed.from >= n || ed.to >= n || !std::isfinite(ed.weight)) continue;
        if (scc.comp[ed.from] == scc.comp[ed.to]) {
            comp_edges[scc.comp[ed.from]].push_back(e);
        }
    }

    std::vector<uint32_t> local(n, kNoIndex);
    double best = kNegInf;

    for (uint32_t c = 0; c < scc.count; ++c) {
        const std::vector<uint32_t>& nodes = scc.nodes[c];
        bool cyclic = nodes.size() > 1;
        if (!cyclic) {
            for (uint32_t e : comp_edges[c]) {
                if (edges[e].from == nodes[0] && edges[e].to == nodes[0]) {
                    cyclic = true;
                    break;
                }
            }
        }
        if (!cyclic) continue;

        const uint32_t m = static_cast<uint32_t>(nodes.size());
        if (m > kKarpMaxNodes) return std::numeric_limits<double>::quiet_NaN();

        for (uint32_t k = 0; k < m; ++k) local[nodes[k]] = k;
        std::vector<std::vector<double>> f(m + 1, std::vector<double>(m, kNegInf));
        f[0][local[nodes[0]]] = 0.0;
        for (uint32_t k = 1; k <= m; ++k) {
            for (uint32_t e : comp_edges[c]) {
                const uint32_t u = local[edges[e].from];
                const uint32_t v = local[edges[e].to];
                if (f[k - 1][u] == kNegInf) continue;
                f[k][v] = std::max(f[k][v], f[k - 1][u] + edges[e].weight);
            }
        }
        for (uint32_t v = 0; v < m; ++v) {
            if (f[m][v] == kNegInf) continue;
            double min_ratio = kPosInf;
            for (uint32_t k = 0; k < m; ++k) {
                if (f[k][v] == kNegInf) continue;
                const double ratio =
                    (f[m][v] - f[k][v]) / static_cast<double>(m - k);
                min_ratio = std::min(min_ratio, ratio);
            }
            best = std::max(best, min_ratio);
        }
        for (uint32_t k = 0; k < m; ++k) local[nodes[k]] = kNoIndex;
    }
    return best;
}

void tropical_relax_scalar(uint32_t n, std::span<const TropicalEdge> edges,
                           const double* x, double* y) {
    for (uint32_t i = 0; i < n; ++i) y[i] = kNegInf;
    for (const TropicalEdge& e : edges) {
        y[e.from] = std::max(y[e.from], x[e.to] + e.weight);
    }
}

#if defined(CYBER_TROPICAL_X86_64)
namespace {

bool tropical_avx2_available() noexcept {
#if defined(__GNUC__) || defined(__clang__)
    static const bool ok =
        (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
    return ok;
#else
    return false;
#endif
}

__attribute__((noinline, target("avx2,fma")))
void tropical_relax_avx2_impl(std::span<const TropicalEdge> edges,
                              const double* x, double* y) noexcept {
    const TropicalEdge* e = edges.data();
    const size_t total = edges.size();
    size_t i = 0;
    alignas(32) double lanes[4];
    for (; i + 4 <= total; i += 4) {
        const __m128i idx = _mm_setr_epi32(static_cast<int>(e[i + 0].to),
                                          static_cast<int>(e[i + 1].to),
                                          static_cast<int>(e[i + 2].to),
                                          static_cast<int>(e[i + 3].to));
        const __m256d xv = _mm256_i32gather_pd(x, idx, 8);
        const __m256d wv = _mm256_setr_pd(e[i + 0].weight, e[i + 1].weight,
                                         e[i + 2].weight, e[i + 3].weight);
        const __m256d sum = _mm256_add_pd(xv, wv);
        _mm256_store_pd(lanes, sum);
        for (uint32_t k = 0; k < 4; ++k) {
            const uint32_t from = e[i + k].from;
            y[from] = std::max(y[from], lanes[k]);
        }
    }
    for (; i < total; ++i) {
        y[e[i].from] = std::max(y[e[i].from], x[e[i].to] + e[i].weight);
    }
}

__attribute__((noinline, target("avx2,fma")))
void f2_xor_avx2_impl(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept {
    size_t i = 0;
    for (; i + 4 <= nwords; i += 4) {
        const __m256i a =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        const __m256i b =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i),
                           _mm256_xor_si256(a, b));
    }
    for (; i < nwords; ++i) dst[i] ^= src[i];
}

} // namespace
#endif // CYBER_TROPICAL_X86_64

void tropical_relax_avx2(uint32_t n, std::span<const TropicalEdge> edges,
                         const double* x, double* y) {
#if defined(CYBER_TROPICAL_X86_64)
    if (tropical_avx2_available()) {
        for (uint32_t i = 0; i < n; ++i) y[i] = kNegInf;
        tropical_relax_avx2_impl(edges, x, y);
        return;
    }
#endif
    tropical_relax_scalar(n, edges, x, y);
}

std::vector<double> tropical_slack(uint32_t n, std::span<const TropicalEdge> edges,
                                   std::span<const double> x, double lambda) {
    std::vector<double> slack(edges.size(), kPosInf);
    if (x.size() < n) return slack;
    for (uint32_t e = 0; e < edges.size(); ++e) {
        const TropicalEdge& ed = edges[e];
        if (ed.from >= n || ed.to >= n || !std::isfinite(ed.weight)) {
            slack[e] = kPosInf;
            continue;
        }
        slack[e] = x[ed.to] - (x[ed.from] + ed.weight - lambda);
    }
    return slack;
}

// ===========================================================================
// F2 primitives
// ===========================================================================

void f2_xor_scalar(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept {
    for (size_t i = 0; i < nwords; ++i) dst[i] ^= src[i];
}

void f2_xor_avx2(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept {
#if defined(CYBER_TROPICAL_X86_64)
    if (tropical_avx2_available()) {
        f2_xor_avx2_impl(dst, src, nwords);
        return;
    }
#endif
    f2_xor_scalar(dst, src, nwords);
}

uint32_t f2_pivot_lzcnt(const uint64_t* words, size_t nwords) noexcept {
    for (size_t i = nwords; i-- > 0;) {
        const uint64_t w = words[i];
        if (w != 0) {
            return static_cast<uint32_t>(i * 64 +
                                         (63 - static_cast<size_t>(__builtin_clzll(w))));
        }
    }
    return kNoIndex;
}

namespace {

size_t padded_words(size_t bits) {
    const size_t words = (bits + 63) / 64;
    return (words + 3) & ~size_t(3);
}

} // namespace

F2Reduction f2_reduce(std::span<const F2BitColumn> columns, bool use_avx2) {
    F2Reduction out;
    const size_t ncols = columns.size();
    size_t words = 0;
    for (const F2BitColumn& c : columns) words = std::max(words, c.words.size());
    words = (words + 3) & ~size_t(3);

    const uint32_t rows = static_cast<uint32_t>(words * 64);
    out.pivot_column.assign(rows, kNoIndex);
    out.column_pivot.assign(ncols, kNoIndex);

    std::vector<std::vector<uint64_t>> stored(rows);
    for (size_t j = 0; j < ncols; ++j) {
        std::vector<uint64_t> col = columns[j].words;
        col.resize(words, 0);
        uint32_t pivot = columns[j].low_bit;
        if (pivot == kNoIndex) pivot = f2_pivot_lzcnt(col.data(), words);
        while (pivot != kNoIndex && out.pivot_column[pivot] != kNoIndex) {
            const std::vector<uint64_t>& other = stored[pivot];
            if (use_avx2) {
                f2_xor_avx2(col.data(), other.data(), words);
            } else {
                f2_xor_scalar(col.data(), other.data(), words);
            }
            pivot = f2_pivot_lzcnt(col.data(), words);
        }
        if (pivot == kNoIndex) {
            ++out.zero_columns;
            continue;
        }
        out.pivot_column[pivot] = static_cast<uint32_t>(j);
        out.column_pivot[j] = pivot;
        stored[pivot] = std::move(col);
        ++out.rank;
    }
    return out;
}

// ===========================================================================
// Filtered clique complex constructor
// ===========================================================================

std::vector<Simplex> build_clique_complex(
    uint32_t n, std::span<const std::pair<uint32_t, uint32_t>> edges,
    std::span<const double> vertex_filtration,
    std::span<const double> edge_filtration) {
    if (!vertex_filtration.empty() && vertex_filtration.size() != n) {
        throw std::invalid_argument(
            "build_clique_complex: vertex_filtration must be empty or size n");
    }
    if (!edge_filtration.empty() && edge_filtration.size() != edges.size()) {
        throw std::invalid_argument(
            "build_clique_complex: edge_filtration must be empty or parallel to edges");
    }

    std::vector<Simplex> out;
    if (n == 0) return out;

    std::vector<double> vf(vertex_filtration.begin(), vertex_filtration.end());
    if (vf.empty()) vf.assign(n, 0.0);

    struct EdgeRec {
        uint32_t u;
        uint32_t v;
        double f;
    };
    std::vector<EdgeRec> recs;
    recs.reserve(edges.size());
    for (size_t e = 0; e < edges.size(); ++e) {
        uint32_t u = edges[e].first;
        uint32_t v = edges[e].second;
        if (u >= n || v >= n) {
            throw std::invalid_argument("build_clique_complex: edge endpoint out of range");
        }
        if (u == v) continue; // a self-loop is not a 1-simplex of the clique complex
        if (u > v) std::swap(u, v);
        double f = edge_filtration.empty() ? 0.0 : edge_filtration[e];
        f = std::max(f, std::max(vf[u], vf[v]));
        recs.push_back({u, v, f});
    }
    std::sort(recs.begin(), recs.end(), [](const EdgeRec& a, const EdgeRec& b) {
        if (a.u != b.u) return a.u < b.u;
        return a.v < b.v;
    });
    std::vector<EdgeRec> uniq;
    for (const EdgeRec& r : recs) {
        if (!uniq.empty() && uniq.back().u == r.u && uniq.back().v == r.v) {
            uniq.back().f = std::min(uniq.back().f, r.f);
        } else {
            uniq.push_back(r);
        }
    }

    std::vector<std::vector<std::pair<uint32_t, double>>> adj(n);
    for (const EdgeRec& r : uniq) {
        adj[r.u].push_back({r.v, r.f});
        adj[r.v].push_back({r.u, r.f});
    }
    for (auto& row : adj) std::sort(row.begin(), row.end());

    auto edge_filtration_of = [&](uint32_t u, uint32_t v) -> double {
        if (u > v) std::swap(u, v);
        const auto& row = adj[u];
        const auto it =
            std::lower_bound(row.begin(), row.end(),
                             std::make_pair(v, -std::numeric_limits<double>::infinity()));
        if (it == row.end() || it->first != v) return kNegInf;
        return it->second;
    };

    for (uint32_t v = 0; v < n; ++v) {
        out.push_back(Simplex{0, {v, 0, 0, 0}, vf[v]});
    }
    for (const EdgeRec& r : uniq) {
        out.push_back(Simplex{1, {r.u, r.v, 0, 0}, r.f});
    }
    for (uint32_t u = 0; u < n; ++u) {
        for (const auto& [v, fuv] : adj[u]) {
            if (v <= u) continue;
            for (const auto& [w, fuw] : adj[u]) {
                if (w <= v) continue;
                const double fvw = edge_filtration_of(v, w);
                if (fvw == kNegInf) continue;
                const double ftri = std::max({fuv, fuw, fvw});
                out.push_back(Simplex{2, {u, v, w, 0}, ftri});
                for (const auto& [z, fuz] : adj[u]) {
                    if (z <= w) continue;
                    const double fvz = edge_filtration_of(v, z);
                    if (fvz == kNegInf) continue;
                    const double fwz = edge_filtration_of(w, z);
                    if (fwz == kNegInf) continue;
                    out.push_back(
                        Simplex{3, {u, v, w, z}, std::max({ftri, fuz, fvz, fwz})});
                }
            }
        }
    }
    return out;
}

// ===========================================================================
// Streaming union-find beta_0
// ===========================================================================

namespace {

uint32_t streaming_beta0(std::span<const Simplex> simplices,
                         const std::vector<uint32_t>& order) {
    std::map<uint32_t, uint32_t> index;
    std::vector<uint32_t> parent;
    std::vector<uint32_t> rank;

    auto find = [&](uint32_t a) {
        while (parent[a] != a) {
            parent[a] = parent[parent[a]];
            a = parent[a];
        }
        return a;
    };
    auto add_vertex = [&](uint32_t label) {
        if (index.find(label) != index.end()) return;
        const uint32_t id = static_cast<uint32_t>(parent.size());
        index.emplace(label, id);
        parent.push_back(id);
        rank.push_back(0);
    };

    uint32_t components = 0;
    for (uint32_t r : order) {
        const Simplex& s = simplices[r];
        if (s.dim == 0) {
            add_vertex(s.verts[0]);
            ++components;
        } else if (s.dim == 1) {
            add_vertex(s.verts[0]);
            add_vertex(s.verts[1]);
            uint32_t a = find(index[s.verts[0]]);
            uint32_t b = find(index[s.verts[1]]);
            if (a != b) {
                if (rank[a] < rank[b]) std::swap(a, b);
                parent[b] = a;
                if (rank[a] == rank[b]) ++rank[a];
                --components;
            }
        }
    }
    return components;
}

} // namespace

// ===========================================================================
// Persistent cohomology
// ===========================================================================

TropicalTdaReport persistent_cohomology(std::span<const Simplex> simplices,
                                        bool use_avx2) {
    TropicalTdaReport rep;
    rep.diagrams.assign(4, {});
    rep.simplex_count = static_cast<uint32_t>(simplices.size());
    if (simplices.empty()) {
        rep.valid_filtration = true;
        rep.betti0_agrees = true;
        rep.euler_consistent = true;
        return rep;
    }

    const uint32_t n = static_cast<uint32_t>(simplices.size());

    // --- structural validation of the simplex records -----------------------
    for (const Simplex& s : simplices) {
        if (s.dim > 3) {
            rep.nodata_reason = "NODATA:simplex-dim>3";
            return rep;
        }
        for (uint32_t k = 0; k < s.dim; ++k) {
            if (s.verts[k] >= s.verts[k + 1]) {
                rep.nodata_reason = "NODATA:vertices-not-strictly-ascending";
                return rep;
            }
        }
    }

    // --- filtration order: filtration, then dimension, then vertices --------
    std::vector<uint32_t> order(n);
    std::iota(order.begin(), order.end(), 0u);
    auto simplex_less = [&](uint32_t a, uint32_t b) {
        const Simplex& sa = simplices[a];
        const Simplex& sb = simplices[b];
        if (sa.filtration != sb.filtration) return sa.filtration < sb.filtration;
        if (sa.dim != sb.dim) return sa.dim < sb.dim;
        for (uint32_t k = 0; k <= sa.dim; ++k) {
            if (sa.verts[k] != sb.verts[k]) return sa.verts[k] < sb.verts[k];
        }
        return false;
    };
    std::sort(order.begin(), order.end(), simplex_less);
    rep.filtration_order = order;

    auto key_of = [](const Simplex& s) {
        std::array<uint32_t, 5> key{};
        key[0] = s.dim;
        for (uint32_t k = 0; k <= s.dim; ++k) key[1 + k] = s.verts[k];
        return key;
    };
    auto face_key = [](const Simplex& s, uint32_t drop) {
        std::array<uint32_t, 5> key{};
        key[0] = s.dim - 1;
        uint32_t k = 1;
        for (uint32_t t = 0; t <= s.dim; ++t) {
            if (t != drop) key[k++] = s.verts[t];
        }
        return key;
    };

    std::map<std::array<uint32_t, 5>, uint32_t> position;
    for (uint32_t r = 0; r < n; ++r) {
        const auto inserted = position.emplace(key_of(simplices[order[r]]), r);
        if (!inserted.second) {
            rep.nodata_reason = "NODATA:duplicate-simplex";
            return rep;
        }
    }

    // --- filtration validity: every face precedes its coface -----------------
    constexpr double kFiltrationTol = 1e-12;
    for (uint32_t r = 0; r < n; ++r) {
        const Simplex& s = simplices[order[r]];
        for (uint32_t drop = 0; drop <= s.dim && s.dim > 0; ++drop) {
            const auto it = position.find(face_key(s, drop));
            if (it == position.end() || it->second >= r) {
                rep.nodata_reason = "NODATA:missing-or-late-face";
                return rep;
            }
            if (simplices[order[it->second]].filtration > s.filtration + kFiltrationTol) {
                rep.nodata_reason = "NODATA:filtration-inversion";
                return rep;
            }
        }
    }
    rep.valid_filtration = true;

    // --- combinatorial counts and the exact Euler characteristic ------------
    std::array<uint32_t, 4> counts{};
    std::array<std::vector<uint32_t>, 4> ranks_by_dim;
    for (uint32_t r = 0; r < n; ++r) {
        const Simplex& s = simplices[order[r]];
        ++counts[s.dim];
        ranks_by_dim[s.dim].push_back(r);
    }
    rep.euler_complex = static_cast<int64_t>(counts[0]) - static_cast<int64_t>(counts[1]) +
                        static_cast<int64_t>(counts[2]) - static_cast<int64_t>(counts[3]);

    // --- F2 boundary reduction, dimensions 1..3 ------------------------------
    const size_t words = padded_words(n);
    std::array<F2Reduction, 4> reductions;
    std::array<uint32_t, 4> creators{};
    std::array<uint32_t, 4> deaths{};
    creators[0] = counts[0];

    for (uint32_t d = 1; d <= 3; ++d) {
        std::vector<F2BitColumn> columns;
        columns.reserve(ranks_by_dim[d].size());
        for (uint32_t r : ranks_by_dim[d]) {
            const Simplex& s = simplices[order[r]];
            F2BitColumn col;
            col.words.assign(words, 0);
            for (uint32_t drop = 0; drop <= d; ++drop) {
                const uint32_t fr = position.at(face_key(s, drop));
                col.words[fr >> 6] |= uint64_t{1} << (fr & 63);
            }
            col.low_bit = f2_pivot_lzcnt(col.words.data(), col.words.size());
            columns.push_back(std::move(col));
        }
        reductions[d] = f2_reduce(columns, use_avx2);
        creators[d] = reductions[d].zero_columns;

        for (size_t j = 0; j < reductions[d].column_pivot.size(); ++j) {
            const uint32_t pivot = reductions[d].column_pivot[j];
            if (pivot == kNoIndex) continue;
            PersistencePair pair;
            pair.dim = static_cast<uint8_t>(d - 1);
            pair.birth_simplex = pivot;
            pair.death_simplex = ranks_by_dim[d][j];
            pair.birth = simplices[order[pivot]].filtration;
            pair.death = simplices[order[ranks_by_dim[d][j]]].filtration;
            rep.pairs.push_back(pair);
            ++deaths[pair.dim];
        }
    }

    for (uint32_t d = 0; d < 4; ++d) {
        const int64_t value =
            static_cast<int64_t>(creators[d]) - static_cast<int64_t>(deaths[d]);
        rep.betti[d] = value > 0 ? static_cast<uint32_t>(value) : 0;
    }

    // --- essential classes ---------------------------------------------------
    for (uint32_t d = 0; d < 4; ++d) {
        std::vector<uint8_t> paired_row(n, 0);
        if (d + 1 <= 3) {
            for (uint32_t row : reductions[d + 1].pivot_column) {
                if (row != kNoIndex) paired_row[row] = 1;
            }
        }
        if (d == 0) {
            for (uint32_t r = 0; r < n; ++r) {
                if (simplices[order[r]].dim != 0 || paired_row[r]) continue;
                rep.pairs.push_back(PersistencePair{0, r, kNoIndex,
                                                   simplices[order[r]].filtration,
                                                   kPosInf});
            }
        } else {
            for (size_t j = 0; j < reductions[d].column_pivot.size(); ++j) {
                if (reductions[d].column_pivot[j] != kNoIndex) continue;
                const uint32_t r = ranks_by_dim[d][j];
                if (paired_row[r]) continue;
                rep.pairs.push_back(PersistencePair{
                    static_cast<uint8_t>(d), r, kNoIndex,
                    simplices[order[r]].filtration, kPosInf});
            }
        }
    }

    // --- diagrams and persistence entropy ------------------------------------
    for (const PersistencePair& p : rep.pairs) {
        if (p.death == kPosInf || p.death > p.birth) {
            rep.diagrams[p.dim].push_back({p.birth, p.death});
        }
    }
    {
        double total = 0.0;
        for (const PersistencePair& p : rep.pairs) {
            if (p.dim != 1 || p.death == kPosInf) continue;
            total += p.death - p.birth;
        }
        if (total > 0.0) {
            double entropy = 0.0;
            for (const PersistencePair& p : rep.pairs) {
                if (p.dim != 1 || p.death == kPosInf) continue;
                const double share = (p.death - p.birth) / total;
                if (share > 0.0) entropy -= share * std::log(share);
            }
            rep.persistence_entropy_h1 = entropy;
        }
    }

    // --- independent streaming union-find judge for beta_0 ------------------
    rep.betti0_union_find = streaming_beta0(simplices, order);
    rep.betti0_agrees = rep.betti[0] == rep.betti0_union_find;

    rep.euler_betti = static_cast<int64_t>(rep.betti[0]) - static_cast<int64_t>(rep.betti[1]) +
                      static_cast<int64_t>(rep.betti[2]) - static_cast<int64_t>(rep.betti[3]);
    rep.euler_consistent = rep.euler_complex == rep.euler_betti;
    return rep;
}

TropicalTdaReport analyze_tropical_tda(uint32_t n, std::span<const TropicalEdge> edges,
                                       std::span<const Simplex> simplices,
                                       bool use_avx2) {
    TropicalTdaReport rep = persistent_cohomology(simplices, use_avx2);
    rep.tropical = tropical_eigenvalue(n, edges);
    return rep;
}

// ===========================================================================
// Registration hook
// ===========================================================================

FrontierEngineDescriptor e07_descriptor() noexcept {
    return FrontierEngineDescriptor{
        "E07",
        "P31-L12.1",
        "CW_31_27",
        "RED:tda-euler-mismatch",
        "e07_euler_and_howard_karp",
    };
}

bool e07_canary() {
    // 2-cycle with weights 1 and 3: maximum cycle mean is exactly 2.
    std::vector<TropicalEdge> te{{0, 1, 1.0}, {1, 0, 3.0}};
    const TropicalResult tr = tropical_eigenvalue(2, te);
    if (!(std::abs(tr.lambda_trop - 2.0) <= 1e-12)) return false;

    // Hollow tetrahedron shell: beta_2 == 1 and the Euler identity must hold.
    std::vector<Simplex> shell;
    for (uint32_t v = 0; v < 4; ++v) shell.push_back(Simplex{0, {v, 0, 0, 0}, 0.0});
    for (uint32_t u = 0; u < 4; ++u) {
        for (uint32_t v = u + 1; v < 4; ++v) {
            shell.push_back(Simplex{1, {u, v, 0, 0}, 0.0});
        }
    }
    for (uint32_t u = 0; u < 4; ++u) {
        for (uint32_t v = u + 1; v < 4; ++v) {
            for (uint32_t w = v + 1; w < 4; ++w) {
                shell.push_back(Simplex{2, {u, v, w, 0}, 0.0});
            }
        }
    }
    const TropicalTdaReport rep = persistent_cohomology(shell);
    return rep.valid_filtration && rep.euler_consistent && rep.betti[2] == 1;
}

} // namespace cyber::frontier
