/* Plan 30 P4 / REQ-30-09: MetaGNN AVX2 <-> scalar parity, float ULP envelope,
 * deterministic segmented reduction, and honest unattested dispatch.
 *
 * Lane W2-GNN owns this file. It is registered through the generic
 * $(BUILD_DIR)/test_% rule; it is not (yet) listed in TEST_BINS.
 */
#include "cyber/cognitive.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <numeric>
#include <random>
#include <string>
#include <vector>

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                                     \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << "\n"; \
            ++g_failed;                                                                      \
            return false;                                                                    \
        }                                                                                    \
    } while (0)

using cyber::cognitive::CsrGraphView;
using cyber::cognitive::MetaGNN;
using cyber::cognitive::kLatentDim;
using cyber::cognitive::kNumFamilies;

CsrGraphView make_graph(const std::vector<std::vector<uint32_t>>& adj,
                        const std::vector<std::vector<uint8_t>>& fam,
                        const std::vector<std::vector<uint8_t>>& dir) {
    CsrGraphView g;
    g.num_nodes = static_cast<uint32_t>(adj.size());
    g.row_offsets.assign(adj.size() + 1, 0);
    for (uint32_t u = 0; u < adj.size(); ++u) {
        g.row_offsets[u + 1] = g.row_offsets[u] + static_cast<uint32_t>(adj[u].size());
        for (size_t k = 0; k < adj[u].size(); ++k) {
            g.col_indices.push_back(adj[u][k]);
            g.edge_family.push_back(fam.empty() ? 0 : fam[u][k]);
            g.edge_dir.push_back(dir.empty() ? 0 : dir[u][k]);
        }
    }
    return g;
}

CsrGraphView random_graph(std::mt19937& rng, uint32_t n, uint32_t max_deg) {
    std::vector<std::vector<uint32_t>> adj(n);
    std::vector<std::vector<uint8_t>> fam(n), dir(n);
    for (uint32_t u = 0; u < n; ++u) {
        const uint32_t deg = rng() % (max_deg + 1);
        for (uint32_t k = 0; k < deg; ++k) {
            adj[u].push_back(rng() % n);
            fam[u].push_back(static_cast<uint8_t>(rng() % kNumFamilies));
            dir[u].push_back(static_cast<uint8_t>(rng() & 1u));
        }
    }
    return make_graph(adj, fam, dir);
}

/* Rebuild the CSR with the incident edges of every node shuffled. Different
 * worker partitions produce exactly this kind of reordering, so equality under
 * it is equality across worker counts. */
CsrGraphView permuted_edges(const CsrGraphView& g, std::mt19937& rng) {
    CsrGraphView out;
    out.num_nodes = g.num_nodes;
    out.row_offsets.assign(g.num_nodes + 1, 0);
    for (uint32_t u = 0; u < g.num_nodes; ++u) {
        std::vector<uint32_t> edges;
        for (uint32_t e = g.row_offsets[u]; e < g.row_offsets[u + 1]; ++e) edges.push_back(e);
        std::shuffle(edges.begin(), edges.end(), rng);
        out.row_offsets[u] = static_cast<uint32_t>(out.col_indices.size());
        for (uint32_t e : edges) {
            out.col_indices.push_back(g.col_indices[e]);
            out.edge_family.push_back(e < g.edge_family.size() ? g.edge_family[e] : 0);
            out.edge_dir.push_back(e < g.edge_dir.size() ? g.edge_dir[e] : 0);
        }
    }
    out.row_offsets[g.num_nodes] = static_cast<uint32_t>(out.col_indices.size());
    return out;
}

std::vector<std::array<int32_t, kLatentDim>> random_int_features(std::mt19937& rng, uint32_t n) {
    std::uniform_int_distribution<int32_t> d(-20000, 20000);
    std::vector<std::array<int32_t, kLatentDim>> f(n);
    for (auto& row : f)
        for (auto& v : row) v = d(rng);
    return f;
}

std::vector<std::array<float, kLatentDim>> random_float_features(std::mt19937& rng, uint32_t n) {
    std::uniform_real_distribution<float> d(-4.0f, 4.0f);
    std::vector<std::array<float, kLatentDim>> f(n);
    for (auto& row : f)
        for (auto& v : row) v = d(rng);
    return f;
}

uint32_t monotonic_key(float f) {
    uint32_t u = 0;
    std::memcpy(&u, &f, sizeof(u));
    return (u & 0x80000000u) ? (~u + 1u) : (u | 0x80000000u);
}

uint32_t ulp_distance(float a, float b) {
    if (!std::isfinite(a) || !std::isfinite(b)) return 0xFFFFFFFFu;
    const uint32_t ka = monotonic_key(a);
    const uint32_t kb = monotonic_key(b);
    return ka > kb ? ka - kb : kb - ka;
}

/* ULP distance measured at the magnitude of the operands (with a 1e-3
 * absolute floor). Raw ULP is meaningless across zero, where the spacing
 * collapses; this keeps the tolerance an ULP statement for every value that
 * carries signal and an absolute epsilon below the floor. */
uint32_t scaled_ulp_distance(float a, float ref) {
    if (!std::isfinite(a) || !std::isfinite(ref)) return 0xFFFFFFFFu;
    const float scale = std::max({std::fabs(a), std::fabs(ref), 1.0e-3f});
    const float ulp = std::nextafter(scale, std::numeric_limits<float>::infinity()) - scale;
    const double n = static_cast<double>(std::fabs(a - ref)) / static_cast<double>(ulp);
    if (n >= 4.0e9) return 0xFFFFFFFFu;
    return static_cast<uint32_t>(n);
}

/* Independent long-double oracle for the float 3-hop propagation. Reads the
 * same learned Q16 weights but accumulates in 80-bit long double with the
 * canonical (sorted) neighbour order. */
std::vector<std::array<long double, kLatentDim>> oracle_float_forward(
    const MetaGNN& m, const CsrGraphView& graph,
    const std::vector<std::array<float, kLatentDim>>& feats) {
    const uint32_t n = graph.num_nodes;
    const auto& ws16 = m.w_self();
    const auto& wc16 = m.w_chan();
    std::vector<std::array<long double, kLatentDim>> emb(n, std::array<long double, kLatentDim>{});
    for (uint32_t u = 0; u < n; ++u)
        if (u < feats.size())
            for (uint32_t d = 0; d < kLatentDim; ++d) emb[u][d] = feats[u][d];

    std::vector<std::vector<uint32_t>> order(n);
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) order[u].push_back(e);
        std::sort(order[u].begin(), order[u].end(), [&](uint32_t a, uint32_t b) {
            if (graph.col_indices[a] != graph.col_indices[b]) return graph.col_indices[a] < graph.col_indices[b];
            const uint32_t fa = a < graph.edge_family.size() ? graph.edge_family[a] : 0;
            const uint32_t fb = b < graph.edge_family.size() ? graph.edge_family[b] : 0;
            if (fa != fb) return fa < fb;
            const uint32_t da = a < graph.edge_dir.size() ? graph.edge_dir[a] : 0;
            const uint32_t db = b < graph.edge_dir.size() ? graph.edge_dir[b] : 0;
            return da < db;
        });
    }

    constexpr long double kInv = 1.0L / 65536.0L;
    std::vector<std::array<long double, kLatentDim>> next(n);
    for (int hop = 0; hop < 3; ++hop) {
        for (uint32_t u = 0; u < n; ++u) {
            std::array<long double, kLatentDim> msg{};
            const uint32_t deg = graph.row_offsets[u + 1] - graph.row_offsets[u];
            for (uint32_t e : order[u]) {
                const uint32_t v = graph.col_indices[e];
                const uint32_t fam = e < graph.edge_family.size() ? graph.edge_family[e] % kNumFamilies : 0;
                const uint32_t dir = e < graph.edge_dir.size() ? graph.edge_dir[e] & 1u : 0;
                const uint32_t ch = fam * 2u + dir;
                for (uint32_t d = 0; d < kLatentDim; ++d)
                    msg[d] += emb[v][d] * (static_cast<long double>(wc16[ch * kLatentDim + d]) * kInv);
            }
            for (uint32_t d = 0; d < kLatentDim; ++d) {
                long double self = 0.0L;
                for (uint32_t j = 0; j < kLatentDim; ++j)
                    self += emb[u][j] * (static_cast<long double>(ws16[d * kLatentDim + j]) * kInv);
                const long double m = deg > 0 ? msg[d] / static_cast<long double>(deg) : 0.0L;
                long double x = self + m;
                if (x > 16.0L) x = 16.0L;
                if (x < -16.0L) x = -16.0L;
                next[u][d] = x > 0.0L ? x : x * 0.125L;
            }
        }
        // The kernel stores float32 between hops; the oracle mirrors that
        // storage contract so the comparison isolates accumulation error.
        for (uint32_t u = 0; u < n; ++u)
            for (uint32_t d = 0; d < kLatentDim; ++d)
                emb[u][d] = static_cast<float>(next[u][d]);
    }
    return emb;
}

/* Run first: the rung decision is cached per process, so the forced-scalar
 * child must fork before the parent exercises any GNN kernel. */
bool test_forced_unattested_falls_back() {
    const pid_t pid = fork();
    CHECK(pid >= 0, "fork failed");
    if (pid == 0) {
        setenv("CYBER_ISA_RUNG", "scalar", 1);
        const bool attested = cyber::cognitive::avx2_attested();
        cyber::cognitive::reset_dispatch_counters();
        MetaGNN m(7);
        CsrGraphView g;
        g.num_nodes = 2;
        g.row_offsets = {0, 1, 2};
        g.col_indices = {1, 0};
        g.edge_family = {0, 0};
        g.edge_dir = {0, 0};
        std::vector<std::array<int32_t, kLatentDim>> feats(2);
        for (auto& row : feats)
            for (auto& v : row) v = 1024;
        (void)m.forward_avx2(g, feats);
        const auto c = cyber::cognitive::dispatch_counters();
        const bool ok = !attested && c.avx2_calls == 0 && c.avx2_fallback_calls == 1 && c.scalar_calls == 1;
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    (void)waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "forced-unattested dispatch must fall back to scalar and count it");
    return true;
}

bool test_q16_integer_parity_10k() {
    using namespace cyber::cognitive;
    const bool attested = avx2_attested();
    reset_dispatch_counters();

    MetaGNN m(0xC0FFEEULL);
    std::mt19937 rng(0x5716u);
    std::uniform_int_distribution<int32_t> dist(-300000, 300000);
    const std::array<uint32_t, 5> widths = {1, 2, 4, 8, 16};

    uint64_t diffs = 0;
    uint64_t oracle_diffs = 0;
    uint64_t cases = 0;
    for (int it = 0; it < 10000; ++it) {
        const uint32_t W = widths[rng() % widths.size()];
        const uint32_t rows = 1 + rng() % 8;
        std::vector<int32_t> x(rows * W), wt(rows * W), ya(rows), ys(rows);
        for (auto& v : x) v = dist(rng);
        for (auto& v : wt) v = dist(rng);

        m.propagate_width_avx2(x.data(), wt.data(), ya.data(), rows, W);
        m.propagate_width_scalar(x.data(), wt.data(), ys.data(), rows, W);

        for (uint32_t r = 0; r < rows; ++r) {
            if (ya[r] != ys[r]) ++diffs;
            int64_t acc = 0;
            for (uint32_t j = 0; j < W; ++j)
                acc += (static_cast<int64_t>(x[r * W + j]) * static_cast<int64_t>(wt[r * W + j])) >> 16;
            if (acc > 16LL * 65536) acc = 16LL * 65536;
            if (acc < -16LL * 65536) acc = -16LL * 65536;
            if (static_cast<int32_t>(acc) != ys[r]) ++oracle_diffs;
        }
        ++cases;
    }

    const auto c = dispatch_counters();
    CHECK(diffs == 0, "AVX2 Q16 path differed from scalar on " + std::to_string(diffs) + " lanes");
    CHECK(oracle_diffs == 0, "scalar Q16 path differed from the exact int64 oracle");
    CHECK(c.avx2_calls == (attested ? 10000u : 0u), "AVX2 dispatch count mismatch");
    CHECK(c.avx2_fallback_calls == (attested ? 0u : 10000u), "fallback dispatch count mismatch");
    std::cout << "Q16 parity: " << cases << " random cases, " << diffs << " AVX2-vs-scalar differences, "
              << oracle_diffs << " scalar-vs-oracle differences (attested=" << attested << ")\n";
    if (!attested) std::cout << "  NODATA:avx2-unattested (parity ran on the scalar reference only)\n";
    return true;
}

bool test_forward_parity_random_graphs() {
    using namespace cyber::cognitive;
    MetaGNN m(0xABCDEFULL);
    std::mt19937 rng(0x12345u);
    uint64_t embed_diffs = 0;
    uint64_t head_diffs = 0;
    for (int it = 0; it < 200; ++it) {
        const uint32_t n = 1 + rng() % 20;
        CsrGraphView g = random_graph(rng, n, 5);
        auto feats = random_int_features(rng, n);
        auto avx = m.forward_avx2(g, feats);
        auto sca = m.forward_scalar(g, feats);
        for (uint32_t u = 0; u < n; ++u) {
            for (uint32_t d = 0; d < kLatentDim; ++d)
                if (avx.embeddings[u][d] != sca.embeddings[u][d]) ++embed_diffs;
            if (avx.heads[u].p_seal_q16 != sca.heads[u].p_seal_q16) ++head_diffs;
            if (avx.heads[u].root_cause_rank_q16 != sca.heads[u].root_cause_rank_q16) ++head_diffs;
        }
    }
    CHECK(embed_diffs == 0, "integer forward embedding drift");
    CHECK(head_diffs == 0, "integer forward head drift");
    std::cout << "Forward parity: 200 random graphs, " << embed_diffs << " embedding differences, "
              << head_diffs << " head differences\n";
    return true;
}

bool test_float_ulp_envelope() {
    using namespace cyber::cognitive;
    const bool attested = avx2_attested();
    constexpr uint32_t kMaxUlp = 8;
    MetaGNN m(0xFEEDFACEULL);
    std::mt19937 rng(0x999u);

    uint32_t max_avx_ulp = 0;
    uint32_t max_sca_ulp = 0;
    uint32_t max_avx_sca_ulp = 0;
    uint32_t max_avx_sulp = 0;
    uint32_t max_sca_sulp = 0;
    uint64_t samples = 0;
    for (int it = 0; it < 500; ++it) {
        const uint32_t n = 1 + rng() % 16;
        CsrGraphView g = random_graph(rng, n, 4);
        auto feats = random_float_features(rng, n);
        auto oracle = oracle_float_forward(m, g, feats);
        auto sca = m.forward_float_scalar(g, feats);
        auto avx = m.forward_float_avx2(g, feats);
        for (uint32_t u = 0; u < n; ++u) {
            for (uint32_t d = 0; d < kLatentDim; ++d) {
                const float ref = static_cast<float>(oracle[u][d]);
                max_sca_ulp = std::max(max_sca_ulp, ulp_distance(sca.embeddings[u][d], ref));
                max_avx_ulp = std::max(max_avx_ulp, ulp_distance(avx.embeddings[u][d], ref));
                max_avx_sca_ulp =
                    std::max(max_avx_sca_ulp, ulp_distance(avx.embeddings[u][d], sca.embeddings[u][d]));
                max_sca_sulp = std::max(max_sca_sulp, scaled_ulp_distance(sca.embeddings[u][d], ref));
                max_avx_sulp = std::max(max_avx_sulp, scaled_ulp_distance(avx.embeddings[u][d], ref));
                ++samples;
            }
        }
    }
    std::cout << "Float ULP: " << samples << " samples, max AVX2-vs-oracle=" << max_avx_sulp
              << " ULP (raw " << max_avx_ulp << "), scalar-vs-oracle=" << max_sca_sulp << " ULP (raw "
              << max_sca_ulp << "), AVX2-vs-scalar raw=" << max_avx_sca_ulp << " (tolerance " << kMaxUlp
              << ", attested=" << attested << ")\n";
    CHECK(max_avx_sulp <= kMaxUlp, "AVX2 float path exceeded the stated ULP tolerance");
    CHECK(max_sca_sulp <= kMaxUlp, "scalar float path exceeded the stated ULP tolerance");
    if (!attested) std::cout << "  NODATA:avx2-unattested (float AVX2 path not exercised)\n";
    return true;
}

bool test_determinism_across_permutations() {
    using namespace cyber::cognitive;
    MetaGNN m(0x01020304ULL);
    std::mt19937 rng(0xDEADBEEFu);
    const uint32_t n = 24;
    CsrGraphView base = random_graph(rng, n, 6);
    auto int_feats = random_int_features(rng, n);
    auto float_feats = random_float_features(rng, n);

    const auto i0s = m.forward_scalar(base, int_feats);
    const auto i0a = m.forward_avx2(base, int_feats);
    const auto f0s = m.forward_float_scalar(base, float_feats);
    const auto f0a = m.forward_float_avx2(base, float_feats);

    uint64_t runs = 0;
    for (int it = 0; it < 40; ++it) {
        CsrGraphView g = (it % 2 == 0) ? base : permuted_edges(base, rng);
        const auto is = m.forward_scalar(g, int_feats);
        const auto ia = m.forward_avx2(g, int_feats);
        const auto fs = m.forward_float_scalar(g, float_feats);
        const auto fa = m.forward_float_avx2(g, float_feats);
        for (uint32_t u = 0; u < n; ++u) {
            CHECK(is.embeddings[u] == i0s.embeddings[u], "integer scalar changed with edge order");
            CHECK(ia.embeddings[u] == i0a.embeddings[u], "integer AVX2 changed with edge order");
            CHECK(fs.embeddings[u] == f0s.embeddings[u], "float scalar changed with edge order");
            CHECK(fa.embeddings[u] == f0a.embeddings[u], "float AVX2 changed with edge order");
        }
        ++runs;
    }
    std::cout << "Determinism: " << runs << " runs (half with shuffled CSR edge order), all embeddings identical\n";
    return true;
}

} // namespace

int main() {
    auto run = [](const char* name, auto fn) {
        if (fn()) {
            std::cout << "[PASS] " << name << "\n";
        } else {
            std::cerr << "[FAIL] " << name << "\n";
        }
    };
    // Must be first: it forks before the per-process AVX2 rung decision is cached.
    run("forced_unattested_falls_back", test_forced_unattested_falls_back);
    run("q16_integer_parity_10k", test_q16_integer_parity_10k);
    run("forward_parity_random_graphs", test_forward_parity_random_graphs);
    run("float_ulp_envelope", test_float_ulp_envelope);
    run("determinism_across_permutations", test_determinism_across_permutations);
    return g_failed == 0 ? 0 : 1;
}
