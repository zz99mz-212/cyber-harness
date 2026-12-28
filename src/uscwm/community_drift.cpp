// P5 - Sparse Louvain local-move modularity pass, temporal community drift and
// misplaced-file detection (Plan 31 §4.3 P5, Appendix J.3, REQ-31-21).
//
// The local move is the classic Louvain phase-1 gain,
//     Delta Q(c) ~ k_i_in(c) - gamma * k_i * Sigma_tot(c) / (2m),
// evaluated only over communities touched by node i (sparse: O(|E|) per pass).
// The previous generation's community ids are compared exactly, which is the
// real migration count the plan asks for (the empty-dict bug in
// repo-awareness/arch_drift_detector.py returned 0 drift unconditionally).

#include "cyber/community_drift.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <numeric>

namespace cyber::uscwm {
namespace {

constexpr uint32_t kNone = 0xFFFFFFFFu;

} // namespace

bool WeightedCsr::valid() const noexcept {
    if (row_ptr.size() != static_cast<size_t>(n) + 1) return false;
    if (row_ptr.empty() || row_ptr.front() != 0) return false;
    if (col_idx.size() != weights.size()) return false;
    if (row_ptr.back() != col_idx.size()) return false;
    for (uint32_t u = 0; u < n; ++u) {
        if (row_ptr[u] > row_ptr[u + 1]) return false;
    }
    for (uint32_t v : col_idx) {
        if (v >= n) return false;
    }
    return true;
}

WeightedCsr WeightedCsr::from_undirected_edges(
    uint32_t n, const std::vector<std::pair<uint32_t, uint32_t>>& edges,
    float weight) {
    WeightedCsr g;
    g.n = n;
    g.row_ptr.assign(static_cast<size_t>(n) + 1, 0);
    for (const auto& [u, v] : edges) {
        if (u >= n || v >= n || u == v) continue; // self loops have no meaning here
        ++g.row_ptr[u + 1];
        ++g.row_ptr[v + 1];
    }
    for (uint32_t u = 0; u < n; ++u) g.row_ptr[u + 1] += g.row_ptr[u];
    g.col_idx.assign(g.row_ptr.back(), 0);
    g.weights.assign(g.row_ptr.back(), 0.0f);
    std::vector<uint32_t> cursor(g.row_ptr.begin(), g.row_ptr.end() - 1);
    for (const auto& [u, v] : edges) {
        if (u >= n || v >= n || u == v) continue;
        g.col_idx[cursor[u]] = v;
        g.weights[cursor[u]] = weight;
        ++cursor[u];
        g.col_idx[cursor[v]] = u;
        g.weights[cursor[v]] = weight;
        ++cursor[v];
    }
    // Deterministic adjacency order inside every row.
    for (uint32_t u = 0; u < n; ++u) {
        const uint32_t begin = g.row_ptr[u];
        const uint32_t end = g.row_ptr[u + 1];
        std::vector<uint32_t> order(end - begin);
        std::iota(order.begin(), order.end(), begin);
        std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
            if (g.col_idx[a] != g.col_idx[b]) return g.col_idx[a] < g.col_idx[b];
            return a < b;
        });
        std::vector<uint32_t> cols(end - begin);
        std::vector<float> ws(end - begin);
        for (uint32_t i = 0; i < order.size(); ++i) {
            cols[i] = g.col_idx[order[i]];
            ws[i] = g.weights[order[i]];
        }
        std::copy(cols.begin(), cols.end(), g.col_idx.begin() + begin);
        std::copy(ws.begin(), ws.end(), g.weights.begin() + begin);
    }
    return g;
}

double modularity_q(uint32_t n, const std::vector<uint32_t>& row_ptr,
                    const std::vector<uint32_t>& col_idx,
                    const std::vector<float>& weights,
                    const std::vector<uint32_t>& community_id, double gamma) {
    if (n == 0 || community_id.size() != n || row_ptr.size() != n + 1 ||
        col_idx.size() != weights.size()) {
        return 0.0;
    }
    std::vector<double> degree(n, 0.0);
    double two_m = 0.0;
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t e = row_ptr[u]; e < row_ptr[u + 1]; ++e) {
            degree[u] += static_cast<double>(weights[e]);
        }
        two_m += degree[u];
    }
    if (two_m <= 1e-12) return 0.0;

    std::vector<double> tot(n, 0.0);
    for (uint32_t u = 0; u < n; ++u) tot[community_id[u]] += degree[u];

    // Directed internal weight sum; each undirected internal edge appears in
    // both directions, exactly matching sum_{i,j in c} A_ij.
    std::vector<double> internal(n, 0.0);
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t e = row_ptr[u]; e < row_ptr[u + 1]; ++e) {
            if (community_id[col_idx[e]] == community_id[u]) {
                internal[community_id[u]] += static_cast<double>(weights[e]);
            }
        }
    }

    double q = 0.0;
    for (uint32_t c = 0; c < n; ++c) {
        if (tot[c] <= 0.0) continue;
        const double frac = tot[c] / two_m;
        q += internal[c] / two_m - gamma * frac * frac; // in_c/m == internal/(2m)
    }
    return q;
}

DriftReport run_louvain_and_drift(uint32_t n,
                                  const std::vector<uint32_t>& row_ptr,
                                  const std::vector<uint32_t>& col_idx,
                                  const std::vector<float>& weights,
                                  const std::vector<uint32_t>& prev_community_id,
                                  double gamma) {
    DriftReport rep{};
    if (n == 0 || row_ptr.size() != n + 1 || col_idx.size() != weights.size()) {
        return rep; // NODATA: malformed input, empty community_id
    }
    rep.community_id.resize(n);
    std::iota(rep.community_id.begin(), rep.community_id.end(), 0u);

    std::vector<double> degree(n, 0.0);
    std::vector<double> comm_tot(n, 0.0);
    double two_m = 0.0;
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t e = row_ptr[u]; e < row_ptr[u + 1]; ++e) {
            degree[u] += static_cast<double>(weights[e]);
        }
        comm_tot[u] = degree[u];
        two_m += degree[u];
    }
    if (two_m <= 1e-12) {
        rep.modularity_q = 0.0;
        return rep;
    }

    constexpr int kMaxPasses = 32;
    std::vector<double>   k_in(n, 0.0);
    std::vector<uint32_t> stamp(n, kNone);
    std::vector<uint32_t> touched;
    touched.reserve(32);
    uint32_t stamp_counter = 0;

    for (int pass = 0; pass < kMaxPasses; ++pass) {
        bool moved = false;
        for (uint32_t u = 0; u < n; ++u) {
            if (degree[u] <= 0.0) continue;
            const uint32_t cur = rep.community_id[u];
            touched.clear();
            for (uint32_t e = row_ptr[u]; e < row_ptr[u + 1]; ++e) {
                const uint32_t c = rep.community_id[col_idx[e]];
                if (stamp[c] != stamp_counter) {
                    stamp[c] = stamp_counter;
                    k_in[c] = 0.0;
                    touched.push_back(c);
                }
                k_in[c] += static_cast<double>(weights[e]);
            }
            comm_tot[cur] -= degree[u];

            // Gain of staying put after removing u from its community.
            uint32_t best_c = cur;
            double best_gain =
                k_in[cur] - gamma * degree[u] * comm_tot[cur] / two_m;
            for (uint32_t c : touched) {
                if (c == cur) continue;
                const double gain =
                    k_in[c] - gamma * degree[u] * comm_tot[c] / two_m;
                // Deterministic tie-break to the smaller community id.
                if (gain > best_gain + 1e-12 ||
                    (std::fabs(gain - best_gain) <= 1e-12 && c < best_c)) {
                    best_gain = gain;
                    best_c = c;
                }
            }
            rep.community_id[u] = best_c;
            comm_tot[best_c] += degree[u];
            if (best_c != cur) moved = true;
            ++stamp_counter;
        }
        if (!moved) break;
    }

    // Aggregation phase (Louvain phase 2, lite): greedily merge community pairs
    // while the exact modularity delta is positive,
    //     Delta Q = 2 (w_ab - gamma * tot_a * tot_b / 2m) / 2m.
    // This escapes the local-move traps that a single phase-1 sweep can fall
    // into on small graphs with ties (e.g. a two-clique barbell).
    for (uint32_t iter = 0; iter < n; ++iter) {
        std::vector<double> tot(n, 0.0);
        for (uint32_t u = 0; u < n; ++u) tot[rep.community_id[u]] += degree[u];

        std::unordered_map<uint64_t, double> between;
        for (uint32_t u = 0; u < n; ++u) {
            for (uint32_t e = row_ptr[u]; e < row_ptr[u + 1]; ++e) {
                const uint32_t v = col_idx[e];
                if (u >= v) continue; // count every undirected edge once
                const uint32_t a = std::min(rep.community_id[u], rep.community_id[v]);
                const uint32_t b = std::max(rep.community_id[u], rep.community_id[v]);
                if (a == b) continue;
                between[(static_cast<uint64_t>(a) << 32) | b] +=
                    static_cast<double>(weights[e]);
            }
        }

        constexpr double kEps = 1e-12;
        double best_delta = kEps;
        uint64_t best_key = 0;
        bool have_best = false;
        for (const auto& [key, w] : between) {
            const uint32_t a = static_cast<uint32_t>(key >> 32);
            const uint32_t b = static_cast<uint32_t>(key & 0xFFFFFFFFu);
            const double delta =
                2.0 * (w - gamma * tot[a] * tot[b] / two_m) / two_m;
            if (delta > best_delta + kEps ||
                (std::fabs(delta - best_delta) <= kEps &&
                 (!have_best || key < best_key))) {
                best_delta = delta;
                best_key = key;
                have_best = true;
            }
        }
        if (!have_best) break;
        const uint32_t target = static_cast<uint32_t>(best_key >> 32);
        const uint32_t source = static_cast<uint32_t>(best_key & 0xFFFFFFFFu);
        for (uint32_t u = 0; u < n; ++u) {
            if (rep.community_id[u] == source) rep.community_id[u] = target;
        }
    }

    rep.modularity_q = modularity_q(n, row_ptr, col_idx, weights,
                                    rep.community_id, gamma);

    // Real temporal migration count: only when the previous generation is a
    // complete, aligned vector. Otherwise migrated_nodes stays 0 as a typed
    // absence (prev.size() != n) rather than a claim of no drift.
    if (prev_community_id.size() == n) {
        for (uint32_t u = 0; u < n; ++u) {
            if (rep.community_id[u] != prev_community_id[u]) ++rep.migrated_nodes;
        }
    }
    return rep;
}

std::vector<uint32_t> detect_misplaced_files(
    const std::vector<uint32_t>& community_id,
    const std::vector<uint32_t>& file_of_node, uint32_t file_count,
    double split_fraction) {
    std::vector<uint32_t> misplaced;
    if (file_count == 0 || file_of_node.size() != community_id.size() ||
        file_of_node.empty()) {
        return misplaced;
    }
    const double fraction = std::min(1.0, std::max(0.0, split_fraction));

    // Sort (file, community) pairs: runs of one file are contiguous and, inside
    // a run, runs of one community are contiguous.
    std::vector<std::pair<uint32_t, uint32_t>> pairs;
    pairs.reserve(file_of_node.size());
    for (size_t i = 0; i < file_of_node.size(); ++i) {
        if (file_of_node[i] >= file_count) continue;
        pairs.emplace_back(file_of_node[i], community_id[i]);
    }
    std::sort(pairs.begin(), pairs.end());

    size_t i = 0;
    while (i < pairs.size()) {
        const uint32_t file = pairs[i].first;
        uint32_t total = 0;
        uint32_t dominant = 0;
        while (i < pairs.size() && pairs[i].first == file) {
            const uint32_t community = pairs[i].second;
            uint32_t run = 0;
            while (i < pairs.size() && pairs[i].first == file &&
                   pairs[i].second == community) {
                ++run;
                ++i;
            }
            total += run;
            dominant = std::max(dominant, run);
        }
        if (total >= 2 &&
            static_cast<double>(dominant) <= fraction * static_cast<double>(total) + 1e-12) {
            misplaced.push_back(file);
        }
    }
    return misplaced;
}

} // namespace cyber::uscwm
