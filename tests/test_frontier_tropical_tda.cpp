// E07 / lane P31-L12.1: tropical Howard vs Karp, F2 AVX2 vs scalar reduction,
// exact Euler identity, planted cycle / hollow shell, and the
// degree-preserving-rewiring null that must destroy the planted beta_2.
//
// Everything is deterministic (SplitMix64 with fixed seeds). The AVX2 kernels
// are judged by their scalar oracles, never by themselves.

#include "cyber/frontier_tropical_tda.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

struct Rng {
    uint64_t state;
    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
    }
};

using cyber::frontier::F2BitColumn;
using cyber::frontier::F2Reduction;
using cyber::frontier::PersistencePair;
using cyber::frontier::Simplex;
using cyber::frontier::TropicalEdge;
using cyber::frontier::TropicalResult;
using cyber::frontier::TropicalTdaReport;
using cyber::frontier::kNoIndex;

constexpr double kNegInf = -std::numeric_limits<double>::infinity();
constexpr double kPosInf = std::numeric_limits<double>::infinity();

std::vector<Simplex> tetrahedron_shell() {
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
    return shell;
}

std::vector<std::pair<uint32_t, uint32_t>> icosahedron_edges() {
    const double phi = (1.0 + std::sqrt(5.0)) / 2.0;
    std::vector<std::array<double, 3>> p;
    for (const double s1 : {1.0, -1.0}) {
        for (const double s2 : {1.0, -1.0}) {
            p.push_back({0.0, s1, s2 * phi});
            p.push_back({s1, s2 * phi, 0.0});
            p.push_back({s2 * phi, 0.0, s1});
        }
    }
    std::vector<std::pair<uint32_t, uint32_t>> out;
    for (uint32_t i = 0; i < p.size(); ++i) {
        for (uint32_t j = i + 1; j < p.size(); ++j) {
            const double dx = p[i][0] - p[j][0];
            const double dy = p[i][1] - p[j][1];
            const double dz = p[i][2] - p[j][2];
            if (std::abs(dx * dx + dy * dy + dz * dz - 4.0) < 1e-9) {
                out.push_back({i, j});
            }
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// 1. Howard's tropical eigenvalue must equal the independent Karp oracle.
// ---------------------------------------------------------------------------
void test_howard_matches_karp() {
    Rng rng{0xE07A11CEULL};
    uint32_t compared = 0;
    uint32_t cyclic = 0;
    for (uint32_t trial = 0; trial < 300; ++trial) {
        const uint32_t n = 2 + static_cast<uint32_t>(rng.next_u64() % 31); // 2..32
        std::vector<TropicalEdge> edges;
        const double p = 0.15 + 0.6 * rng.uniform();
        for (uint32_t i = 0; i < n; ++i) {
            for (uint32_t j = 0; j < n; ++j) {
                if (rng.uniform() < p) edges.push_back({i, j, rng.uniform() * 16.0 - 8.0});
            }
        }
        const TropicalResult h = cyber::frontier::tropical_eigenvalue(n, edges);
        const double k = cyber::frontier::karp_max_cycle_mean(n, edges);

        const bool karp_acyclic = !std::isfinite(k) && k < 0.0;
        if (!h.has_cycle && karp_acyclic) {
            ++compared;
            continue;
        }
        check(std::isfinite(k), "Karp produced a non-finite value on a cyclic graph");
        check(h.has_cycle, "Howard missed a cycle that Karp found");
        check(h.converged, "Howard did not converge");
        check(std::abs(h.lambda_trop - k) <= 1e-9,
              "Howard lambda differs from Karp by more than 1e-9");
        if (h.has_cycle) {
            ++cyclic;
            for (double s : h.slack) check(s >= -1e-9, "tropical slack is negative");
            for (const TropicalEdge& e : edges) {
                check(h.x[e.to] >= h.x[e.from] + e.weight - h.lambda_trop - 1e-9,
                      "eigenvector inequality violated");
            }
            if (!h.critical_cycle.empty()) {
                double sum = 0.0;
                const uint32_t len = static_cast<uint32_t>(h.critical_cycle.size());
                bool chained = true;
                for (uint32_t t = 0; t < len; ++t) {
                    const uint32_t from = h.critical_cycle[t];
                    const uint32_t to = h.critical_cycle[(t + 1) % len];
                    const uint32_t e = h.policy[to]; // incoming edge of `to`
                    chained = chained && e != kNoIndex && edges[e].from == from &&
                              edges[e].to == to;
                    if (e != kNoIndex) sum += edges[e].weight;
                }
                check(chained, "critical cycle is not a policy cycle");
                check(std::abs(sum / static_cast<double>(len) - h.lambda_trop) <= 1e-9,
                      "critical cycle mean differs from lambda");
            }
        }
        ++compared;
    }
    check(compared >= 250, "too few random digraphs were compared");
    check(cyclic >= 200, "too few random digraphs had cycles");
}

// ---------------------------------------------------------------------------
// 2. Structured tropical cases.
// ---------------------------------------------------------------------------
void test_tropical_structured() {
    {
        const std::vector<TropicalEdge> e{{0, 0, 3.5}};
        const TropicalResult r = cyber::frontier::tropical_eigenvalue(1, e);
        check(std::abs(r.lambda_trop - 3.5) <= 1e-12, "self-loop lambda");
        check(r.has_cycle && r.converged, "self-loop cycle/convergence");
        check(std::abs(r.x[0] - 0.0) <= 1e-12, "self-loop eigenvector");
        check(std::abs(r.slack[0]) <= 1e-12, "self-loop slack tight");
    }
    {
        const std::vector<TropicalEdge> e{{0, 1, 1.0}, {1, 0, 3.0}};
        const TropicalResult r = cyber::frontier::tropical_eigenvalue(2, e);
        check(std::abs(r.lambda_trop - 2.0) <= 1e-12, "2-cycle lambda is the mean");
        check(std::abs(cyber::frontier::karp_max_cycle_mean(2, e) - 2.0) <= 1e-12,
              "2-cycle Karp");
    }
    {
        // Two disconnected cycles: the maximum mean wins.
        const std::vector<TropicalEdge> e{{0, 1, 1.0}, {1, 0, 1.0}, {2, 3, 9.0}, {3, 2, 1.0}};
        const TropicalResult r = cyber::frontier::tropical_eigenvalue(4, e);
        check(std::abs(r.lambda_trop - 5.0) <= 1e-12, "disconnected: max cycle mean");
        check(std::abs(cyber::frontier::karp_max_cycle_mean(4, e) - 5.0) <= 1e-12,
              "disconnected: Karp");
    }
    {
        // All-negative cycle.
        const std::vector<TropicalEdge> e{{0, 1, -2.0}, {1, 2, -3.0}, {2, 0, -4.0}};
        const TropicalResult r = cyber::frontier::tropical_eigenvalue(3, e);
        check(std::abs(r.lambda_trop + 3.0) <= 1e-12, "negative cycle lambda");
        check(std::abs(cyber::frontier::karp_max_cycle_mean(3, e) + 3.0) <= 1e-12,
              "negative cycle Karp");
    }
    {
        // Acyclic: typed absence of a tropical eigenvalue.
        const std::vector<TropicalEdge> e{{0, 1, 1.0}, {1, 2, 2.0}};
        const TropicalResult r = cyber::frontier::tropical_eigenvalue(3, e);
        check(!r.has_cycle, "DAG has no cycle");
        check(r.lambda_trop == kNegInf, "DAG lambda is -inf");
    }
    {
        // The free tropical_slack() agrees with the report's per-edge slack.
        const std::vector<TropicalEdge> e{{0, 1, 1.0}, {1, 0, 3.0}};
        const TropicalResult r = cyber::frontier::tropical_eigenvalue(2, e);
        const std::vector<double> s =
            cyber::frontier::tropical_slack(2, e, r.x, r.lambda_trop);
        bool same = s.size() == r.slack.size();
        for (size_t i = 0; same && i < s.size(); ++i) same = (s[i] == r.slack[i]);
        check(same, "tropical_slack agrees with the report");
    }
}

// ---------------------------------------------------------------------------
// 2b. Combined seam report: both engines in one call.
// ---------------------------------------------------------------------------
void test_combined_report() {
    const std::vector<TropicalEdge> e{{0, 1, 1.0}, {1, 0, 3.0}};
    const TropicalTdaReport rep =
        cyber::frontier::analyze_tropical_tda(2, e, tetrahedron_shell());
    check(std::abs(rep.tropical.lambda_trop - 2.0) <= 1e-12,
          "combined report: tropical lambda");
    check(rep.betti[2] == 1 && rep.euler_consistent, "combined report: TDA");
}

// ---------------------------------------------------------------------------
// 3. AVX2 tropical relaxation == scalar oracle, bit for bit.
// ---------------------------------------------------------------------------
void test_tropical_relax_parity() {
    Rng rng{0x5CA1A4ULL};
    for (uint32_t trial = 0; trial < 300; ++trial) {
        const uint32_t n = 1 + static_cast<uint32_t>(rng.next_u64() % 64);
        const uint32_t m = static_cast<uint32_t>(rng.next_u64() % 40);
        std::vector<TropicalEdge> edges;
        for (uint32_t e = 0; e < m; ++e) {
            edges.push_back({static_cast<uint32_t>(rng.next_u64() % n),
                             static_cast<uint32_t>(rng.next_u64() % n),
                             rng.uniform() * 20.0 - 10.0});
        }
        std::vector<double> x(n);
        for (double& v : x) v = rng.uniform() * 10.0 - 5.0;
        std::vector<double> ya(n), ys(n);
        cyber::frontier::tropical_relax_avx2(n, edges, x.data(), ya.data());
        cyber::frontier::tropical_relax_scalar(n, edges, x.data(), ys.data());
        bool equal = true;
        for (uint32_t i = 0; i < n; ++i) equal = equal && (ya[i] == ys[i]);
        check(equal, "AVX2 tropical relaxation differs from the scalar oracle");
    }
}

// ---------------------------------------------------------------------------
// 4. 256-bit F2 XOR and the full column reduction: AVX2 == scalar.
// ---------------------------------------------------------------------------
void test_f2_reduction_parity() {
    Rng rng{0xF2F2F2ULL};
    for (uint32_t trial = 0; trial < 200; ++trial) {
        const size_t nwords = rng.next_u64() % 21;
        std::vector<uint64_t> a(nwords), b(nwords), c(nwords), d(nwords);
        for (size_t i = 0; i < nwords; ++i) {
            a[i] = rng.next_u64();
            b[i] = rng.next_u64();
        }
        c = a;
        d = a;
        cyber::frontier::f2_xor_avx2(c.data(), b.data(), nwords);
        cyber::frontier::f2_xor_scalar(d.data(), b.data(), nwords);
        check(c == d, "AVX2 XOR differs from scalar XOR");
        check(cyber::frontier::f2_pivot_lzcnt(c.data(), nwords) ==
                  cyber::frontier::f2_pivot_lzcnt(d.data(), nwords),
              "pivot differs between AVX2 and scalar columns");
    }

    for (uint32_t trial = 0; trial < 120; ++trial) {
        const size_t ncols = 1 + rng.next_u64() % 60;
        const size_t nwords = 4 * (1 + rng.next_u64() % 8);
        std::vector<F2BitColumn> columns(ncols);
        for (F2BitColumn& col : columns) {
            col.words.assign(nwords, 0);
            for (size_t w = 0; w < nwords; ++w) {
                // Keep columns sparse-ish, like real boundary columns.
                uint64_t bits = 0;
                for (int b = 0; b < 3; ++b) bits |= uint64_t{1} << (rng.next_u64() % 64);
                col.words[w] = (rng.next_u64() % 3 == 0) ? bits : 0;
            }
            col.low_bit =
                cyber::frontier::f2_pivot_lzcnt(col.words.data(), col.words.size());
        }
        const F2Reduction va = cyber::frontier::f2_reduce(columns, true);
        const F2Reduction vs = cyber::frontier::f2_reduce(columns, false);
        check(va.rank == vs.rank, "AVX2 reduction rank differs from scalar");
        check(va.zero_columns == vs.zero_columns,
              "AVX2 reduction zero-column count differs from scalar");
        check(va.pivot_column == vs.pivot_column, "AVX2 pivot table differs from scalar");
        check(va.column_pivot == vs.column_pivot, "AVX2 column pivots differ from scalar");
    }
}

// ---------------------------------------------------------------------------
// 5. Euler identity on random filtered clique complexes (100% of runs).
// ---------------------------------------------------------------------------
void test_euler_identity_random() {
    Rng rng{0xE0E0E0ULL};
    for (uint32_t trial = 0; trial < 200; ++trial) {
        const uint32_t n = 4 + static_cast<uint32_t>(rng.next_u64() % 9); // 4..12
        std::vector<std::pair<uint32_t, uint32_t>> edges;
        const double p = 0.2 + 0.55 * rng.uniform();
        for (uint32_t u = 0; u < n; ++u) {
            for (uint32_t v = u + 1; v < n; ++v) {
                if (rng.uniform() < p) edges.push_back({u, v});
            }
        }
        std::vector<double> vf(n);
        for (double& v : vf) v = rng.uniform();
        std::vector<double> ef(edges.size());
        for (double& f : ef) f = rng.uniform() * 2.0;

        const std::vector<Simplex> complex =
            cyber::frontier::build_clique_complex(n, edges, vf, ef);
        const TropicalTdaReport rep = cyber::frontier::persistent_cohomology(complex);
        check(rep.valid_filtration, "random clique complex is a valid filtration");
        check(rep.euler_complex == rep.euler_betti,
              "Euler characteristic chi(K) != sum (-1)^p beta_p");
        check(rep.euler_consistent, "Euler consistency flag");
        check(rep.betti0_agrees, "streaming union-find beta_0 disagrees with reduction");

        int64_t expected = 0;
        {
            int64_t counts[4] = {0, 0, 0, 0};
            for (const Simplex& s : complex) ++counts[s.dim];
            expected = counts[0] - counts[1] + counts[2] - counts[3];
        }
        check(rep.euler_complex == expected, "V - E + F - T count mismatch");

        const TropicalTdaReport scalar =
            cyber::frontier::persistent_cohomology(complex, false);
        check(rep.betti == scalar.betti, "AVX2 vs scalar Betti parity");
        check(rep.pairs.size() == scalar.pairs.size(), "AVX2 vs scalar pair count parity");
    }

    // Must-fail control: a complex with a missing face is typed absence, not a
    // silent zero.
    std::vector<Simplex> broken = tetrahedron_shell();
    broken.erase(broken.begin()); // drop vertex 0, keep edges/triangles using it
    const TropicalTdaReport rep = cyber::frontier::persistent_cohomology(broken);
    check(!rep.valid_filtration, "missing face must invalidate the filtration");
    check(rep.nodata_reason.rfind("NODATA:", 0) == 0, "invalid input is typed NODATA");
}

// ---------------------------------------------------------------------------
// 6. Planted cycle: the clique complex of C_7 has beta_1 == 1.
// ---------------------------------------------------------------------------
void test_planted_cycle() {
    const uint32_t n = 7;
    std::vector<std::pair<uint32_t, uint32_t>> edges;
    for (uint32_t i = 0; i < n; ++i) edges.push_back({i, (i + 1) % n});
    const TropicalTdaReport rep = cyber::frontier::persistent_cohomology(
        cyber::frontier::build_clique_complex(n, edges));
    check(rep.valid_filtration, "cycle complex valid");
    check(rep.betti[0] == 1, "C_7 is connected");
    check(rep.betti[1] == 1, "C_7 has one independent cycle");
    check(rep.betti[2] == 0, "C_7 has no 2-cycle");
    check(rep.euler_consistent, "C_7 Euler identity");
    check(rep.euler_complex == 0, "C_7: V - E == 0");
}

// ---------------------------------------------------------------------------
// 7. Hollow shell: the boundary of a tetrahedron has beta_2 == 1.
// ---------------------------------------------------------------------------
void test_hollow_shell() {
    const TropicalTdaReport rep =
        cyber::frontier::persistent_cohomology(tetrahedron_shell());
    check(rep.valid_filtration, "tetrahedron shell valid");
    check(rep.betti[0] == 1, "shell connected");
    check(rep.betti[1] == 0, "shell has no 1-cycle");
    check(rep.betti[2] == 1, "shell has a hollow 2-sphere");
    check(rep.betti[3] == 0, "shell has no 3-cycle");
    check(rep.euler_consistent, "shell Euler identity");
    check(rep.euler_complex == 2, "shell chi == 2");
    check(rep.persistence_entropy_h1 >= 0.0, "entropy is non-negative");
}

// ---------------------------------------------------------------------------
// 8. Non-vacuity: a degree-preserving rewiring destroys the planted beta_2.
// ---------------------------------------------------------------------------
void test_rewiring_destroys_shell() {
    const uint32_t n = 12;
    std::vector<std::pair<uint32_t, uint32_t>> edges = icosahedron_edges();
    check(edges.size() == 30, "icosahedron has 30 edges");

    auto degree_sequence = [&](const std::vector<std::pair<uint32_t, uint32_t>>& es) {
        std::vector<uint32_t> deg(n, 0);
        for (const auto& e : es) {
            ++deg[e.first];
            ++deg[e.second];
        }
        std::sort(deg.begin(), deg.end());
        return deg;
    };
    const std::vector<uint32_t> before = degree_sequence(edges);
    check(before == std::vector<uint32_t>(n, 5), "icosahedron is 5-regular");

    const TropicalTdaReport original = cyber::frontier::persistent_cohomology(
        cyber::frontier::build_clique_complex(n, edges));
    check(original.betti[2] >= 1, "icosahedron plant: beta_2 >= 1");
    check(original.betti[0] == 1 && original.betti[1] == 0,
          "icosahedron plant: connected sphere");

    // Deterministic double-edge swaps (configuration-model null).
    auto key = [](uint32_t a, uint32_t b) {
        if (a > b) std::swap(a, b);
        return std::make_pair(a, b);
    };
    std::set<std::pair<uint32_t, uint32_t>> present;
    for (const auto& e : edges) present.insert(key(e.first, e.second));

    Rng rng{0x5EED07ULL};
    uint32_t swaps = 0;
    for (uint32_t attempt = 0; attempt < 8000 && swaps < 8; ++attempt) {
        const size_t a = rng.next_u64() % edges.size();
        const size_t b = rng.next_u64() % edges.size();
        if (a == b) continue;
        const uint32_t u = edges[a].first, v = edges[a].second;
        const uint32_t s = edges[b].first, t = edges[b].second;
        if (u == s || u == t || v == s || v == t) continue;
        const auto k1 = key(u, s);
        const auto k2 = key(v, t);
        if (present.count(k1) || present.count(k2)) continue;
        present.erase(key(u, v));
        present.erase(key(s, t));
        present.insert(k1);
        present.insert(k2);
        edges[a] = {u, s};
        edges[b] = {v, t};
        ++swaps;
    }
    check(swaps == 8, "performed the planned number of degree-preserving swaps");
    check(degree_sequence(edges) == before, "rewiring preserves the degree sequence");

    const TropicalTdaReport rewired = cyber::frontier::persistent_cohomology(
        cyber::frontier::build_clique_complex(n, edges));
    check(rewired.valid_filtration, "rewired complex valid");
    check(rewired.betti[2] == 0, "degree-preserving rewiring destroys the beta_2 signature");
    check(rewired.euler_consistent, "rewired Euler identity");
}

// ---------------------------------------------------------------------------
// 9. Registration hook / canary.
// ---------------------------------------------------------------------------
void test_registration_hook() {
    const auto d = cyber::frontier::e07_descriptor();
    check(d.engine_id == "E07", "engine id");
    check(d.lane == "P31-L12.1", "lane id");
    check(d.cut_wire == "CW_31_27", "cut-wire id");
    check(d.red_verdict == "RED:tda-euler-mismatch", "red verdict");
    check(d.oracle_case == "e07_euler_and_howard_karp", "oracle case");
    check(cyber::frontier::e07_canary(), "E07 canary must be green");
}

} // namespace

int main() {
    test_tropical_structured();
    test_combined_report();
    test_tropical_relax_parity();
    test_f2_reduction_parity();
    test_howard_matches_karp();
    test_euler_identity_random();
    test_planted_cycle();
    test_hollow_shell();
    test_rewiring_destroys_shell();
    test_registration_hook();

    std::printf("E07 frontier_tropical_tda: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
