// Plan 31 · Wave 11 · Lane L11.6 · E06 · CW_31_26
// O(|t|) reverse-post-order BPHZ forest antipode with 256-bit AVX2 Rota-Baxter projection.
//
// See include/cyber/frontier_hopf.hpp for the exact algebra and the Birkhoff invariant.

#include "cyber/frontier_hopf.hpp"

#include <algorithm>
#include <bit>

#if defined(__x86_64__)
#include <immintrin.h>
#endif

namespace cyber::frontier {
namespace {

constexpr uint32_t kNoParent = UINT32_MAX;

inline uint64_t popcount_node(const uint64_t* p) noexcept {
    return static_cast<uint64_t>(std::popcount(p[0]) + std::popcount(p[1]) +
                                std::popcount(p[2]) + std::popcount(p[3]));
}

inline bool node_is_zero(const uint64_t* p) noexcept {
    return (p[0] | p[1] | p[2] | p[3]) == 0;
}

inline bool node_equal(const uint64_t* a, const uint64_t* b) noexcept {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

// Length of the phi / counterterm / renorm arrays (4 words per vertex).
inline std::size_t words_for(uint32_t n) noexcept { return static_cast<std::size_t>(n) * kHopfWords; }

} // namespace

const char* hopf_status_name(HopfStatus s) noexcept {
    switch (s) {
        case HopfStatus::Ok: return "Ok";
        case HopfStatus::Empty: return "Empty";
        case HopfStatus::InvalidLayout: return "InvalidLayout";
        case HopfStatus::Avx2Unavailable: return "Avx2Unavailable";
        case HopfStatus::LossyReconstruction: return "LossyReconstruction";
        case HopfStatus::OracleLimit: return "OracleLimit";
    }
    return "Unknown";
}

bool hopf_validate(const HopfContextTree& t) noexcept {
    const std::size_t n = t.num_nodes;
    if (t.parent.size() != n || t.pinned.size() != n) return false;
    if (t.phi_bits.size() != words_for(t.num_nodes)) return false;
    if (!t.counterterm.empty() && t.counterterm.size() != words_for(t.num_nodes)) return false;
    if (!t.renorm_bits.empty() && t.renorm_bits.size() != words_for(t.num_nodes)) return false;
    if (!t.token_count.empty() && t.token_count.size() != n) return false;

    // Post-order topological layout: every non-root edge points forward.
    for (uint32_t u = 0; u < t.num_nodes; ++u) {
        const uint32_t p = t.parent[u];
        if (p != kNoParent && p <= u) return false;
    }

    if (!t.child_ptr.empty()) {
        if (t.child_ptr.size() != n + 1) return false;
        if (t.child_ptr[0] != 0) return false;
        for (std::size_t i = 0; i < n; ++i) {
            if (t.child_ptr[i] > t.child_ptr[i + 1]) return false;
        }
        if (t.child_ptr[n] != t.child_idx.size()) return false;
        std::vector<uint8_t> seen(n, 0);
        for (uint32_t p = 0; p < t.num_nodes; ++p) {
            for (uint32_t j = t.child_ptr[p]; j < t.child_ptr[p + 1]; ++j) {
                const uint32_t c = t.child_idx[j];
                if (c >= n || seen[c] != 0) return false;
                seen[c] = 1;
                if (t.parent[c] != p) return false;
            }
        }
        for (uint32_t u = 0; u < t.num_nodes; ++u) {
            if (t.parent[u] != kNoParent && seen[u] == 0) return false;
        }
    }
    return true;
}

bool hopf_build_csr(HopfContextTree& t) noexcept {
    const std::size_t n = t.num_nodes;
    if (t.parent.size() != n) return false;
    for (uint32_t u = 0; u < t.num_nodes; ++u) {
        const uint32_t p = t.parent[u];
        if (p != kNoParent && p >= n) return false;
    }
    t.child_ptr.assign(n + 1, 0);
    for (uint32_t u = 0; u < t.num_nodes; ++u) {
        const uint32_t p = t.parent[u];
        if (p != kNoParent) ++t.child_ptr[p + 1];
    }
    for (std::size_t i = 1; i <= n; ++i) t.child_ptr[i] += t.child_ptr[i - 1];
    t.child_idx.assign(t.child_ptr[n], 0);
    std::vector<uint32_t> cursor(t.child_ptr.begin(), t.child_ptr.end() - 1);
    for (uint32_t u = 0; u < t.num_nodes; ++u) {
        const uint32_t p = t.parent[u];
        if (p != kNoParent) t.child_idx[cursor[p]++] = u;
    }
    return true;
}

bool hopf_avx2_available() noexcept {
#if defined(__x86_64__)
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}

void rota_baxter_project_256_scalar(const uint64_t* phi, const uint64_t* known,
                                    uint64_t* out_ct, uint64_t* out_ren) noexcept {
    for (std::size_t w = 0; w < kHopfWords; ++w) {
        out_ct[w] = phi[w] & known[w];    // R(x) = x & known
        out_ren[w] = phi[w] & ~known[w];  // (1 - R)(x) = x & ~known
    }
}

#if defined(__x86_64__)
namespace {
// One 256-bit cycle: AND for the redundant subspace, ANDNOT for the residual.
__attribute__((target("avx2"))) void rota_baxter_avx2_kernel(const uint64_t* phi,
                                                            const uint64_t* known,
                                                            uint64_t* out_ct,
                                                            uint64_t* out_ren) noexcept {
    const __m256i vp = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(phi));
    const __m256i vk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(known));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_ct), _mm256_and_si256(vp, vk));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out_ren), _mm256_andnot_si256(vk, vp));
}
} // namespace
#endif

bool rota_baxter_project_256_avx2(const uint64_t* phi, const uint64_t* known,
                                  uint64_t* out_ct, uint64_t* out_ren) noexcept {
#if defined(__x86_64__)
    if (!hopf_avx2_available()) return false;
    rota_baxter_avx2_kernel(phi, known, out_ct, out_ren);
    return true;
#else
    (void)phi;
    (void)known;
    (void)out_ct;
    (void)out_ren;
    return false;
#endif
}

bool renormalize_hopf_tree(HopfContextTree& t, bool use_avx2) noexcept {
    if (!hopf_validate(t)) return false;
    const uint32_t n = t.num_nodes;
    t.counterterm.assign(words_for(n), 0);
    t.renorm_bits.assign(words_for(n), 0);
    if (n == 0) return true;

    const bool avx = use_avx2 && hopf_avx2_available();
    std::vector<uint64_t> known(words_for(n), 0);

    // Reverse post-order == topological pre-order: parent strictly precedes child.
    for (uint32_t idx = n; idx-- > 0;) {
        const std::size_t u = idx;
        const std::size_t base = u * kHopfWords;
        const uint32_t p = t.parent[u];
        if (p != kNoParent) {
            const std::size_t pbase = static_cast<std::size_t>(p) * kHopfWords;
            for (std::size_t w = 0; w < kHopfWords; ++w) {
                known[base + w] = known[pbase + w] | t.renorm_bits[pbase + w];
            }
        }
        if (t.pinned[u] != 0) {
            // Pinned invariants are never subtracted: R(v) = 0.
            for (std::size_t w = 0; w < kHopfWords; ++w) {
                t.counterterm[base + w] = 0;
                t.renorm_bits[base + w] = t.phi_bits[base + w];
            }
            continue;
        }
        if (avx && rota_baxter_project_256_avx2(&t.phi_bits[base], &known[base],
                                               &t.counterterm[base], &t.renorm_bits[base])) {
            continue;
        }
        rota_baxter_project_256_scalar(&t.phi_bits[base], &known[base], &t.counterterm[base],
                                       &t.renorm_bits[base]);
    }
    return hopf_birkhoff_exact(t);
}

bool hopf_birkhoff_exact(const HopfContextTree& t) noexcept {
    if (t.phi_bits.size() != words_for(t.num_nodes)) return false;
    if (t.counterterm.size() != words_for(t.num_nodes)) return false;
    if (t.renorm_bits.size() != words_for(t.num_nodes)) return false;
    for (uint32_t u = 0; u < t.num_nodes; ++u) {
        const std::size_t b = static_cast<std::size_t>(u) * kHopfWords;
        for (std::size_t w = 0; w < kHopfWords; ++w) {
            if ((t.counterterm[b + w] | t.renorm_bits[b + w]) != t.phi_bits[b + w]) return false;
            if ((t.counterterm[b + w] & t.renorm_bits[b + w]) != 0) return false;
        }
    }
    return true;
}

HopfOracleResult hopf_cut_oracle(const HopfContextTree& t, std::vector<uint64_t>& out_ct,
                                 std::vector<uint64_t>& out_ren) noexcept {
    HopfOracleResult res{};
    if (!hopf_validate(t)) {
        res.status = HopfStatus::InvalidLayout;
        return res;
    }
    const uint32_t n = t.num_nodes;
    out_ct.assign(words_for(n), 0);
    out_ren.assign(words_for(n), 0);
    if (n == 0) {
        res.status = HopfStatus::Empty;
        return res;
    }

    // One edge per non-root vertex, indexed in vertex order.
    std::vector<uint32_t> edge_node;
    edge_node.reserve(n);
    for (uint32_t u = 0; u < n; ++u) {
        if (t.parent[u] != kNoParent) edge_node.push_back(u);
    }
    const uint32_t edges = static_cast<uint32_t>(edge_node.size());
    if (edges > 20) {
        res.status = HopfStatus::OracleLimit;
        return res;
    }
    const uint64_t subsets = uint64_t{1} << edges;
    res.enumerated_subsets = subsets;

    std::vector<uint64_t> known(words_for(n), 0);
    std::vector<uint8_t> cut_flag(n, 0);
    std::vector<uint8_t> in_trunk(n, 0);

    for (uint64_t mask = 0; mask < subsets; ++mask) {
        for (uint32_t e = 0; e < edges; ++e) {
            cut_flag[edge_node[e]] = static_cast<uint8_t>((mask >> e) & 1u);
        }
        // Admissible: at most one cut edge on any root-to-leaf path.
        bool admissible = true;
        for (uint32_t e = 0; e < edges && admissible; ++e) {
            const uint32_t u = edge_node[e];
            if (cut_flag[u] == 0) continue;
            for (uint32_t a = t.parent[u]; a != kNoParent; a = t.parent[a]) {
                if (cut_flag[a] != 0) {
                    admissible = false;
                    break;
                }
            }
        }
        if (!admissible) continue;
        ++res.admissible_cuts;

        // Trunk R^c: roots plus everything reachable downward without crossing a cut edge.
        for (uint32_t idx = n; idx-- > 0;) {
            const uint32_t p = t.parent[idx];
            if (p == kNoParent) {
                in_trunk[idx] = 1;
            } else {
                in_trunk[idx] = (cut_flag[idx] == 0 && in_trunk[p] != 0) ? 1 : 0;
            }
        }
        // For every pruned vertex u in P^c, accumulate the trunk content on its lineage.
        for (uint32_t u = 0; u < n; ++u) {
            if (in_trunk[u] != 0) continue;
            for (uint32_t a = t.parent[u]; a != kNoParent; a = t.parent[a]) {
                if (in_trunk[a] == 0) continue;
                const std::size_t ub = static_cast<std::size_t>(u) * kHopfWords;
                const std::size_t ab = static_cast<std::size_t>(a) * kHopfWords;
                for (std::size_t w = 0; w < kHopfWords; ++w) known[ub + w] |= t.phi_bits[ab + w];
            }
        }
    }

    for (uint32_t u = 0; u < n; ++u) {
        const std::size_t b = static_cast<std::size_t>(u) * kHopfWords;
        if (t.pinned[u] != 0) {
            for (std::size_t w = 0; w < kHopfWords; ++w) {
                out_ct[b + w] = 0;
                out_ren[b + w] = t.phi_bits[b + w];
            }
            continue;
        }
        for (std::size_t w = 0; w < kHopfWords; ++w) {
            out_ct[b + w] = t.phi_bits[b + w] & known[b + w];
            out_ren[b + w] = t.phi_bits[b + w] & ~known[b + w];
        }
    }
    res.status = HopfStatus::Ok;
    return res;
}

HopfDifferential hopf_differential(const HopfContextTree& t, bool use_avx2) noexcept {
    HopfDifferential d{};
    if (!hopf_validate(t)) {
        d.status = HopfStatus::InvalidLayout;
        return d;
    }
    HopfContextTree dp = t;
    if (!renormalize_hopf_tree(dp, use_avx2)) {
        d.status = HopfStatus::LossyReconstruction;
        return d;
    }
    std::vector<uint64_t> oracle_ct;
    std::vector<uint64_t> oracle_ren;
    const HopfOracleResult o = hopf_cut_oracle(t, oracle_ct, oracle_ren);
    d.enumerated_subsets = o.enumerated_subsets;
    d.admissible_cuts = o.admissible_cuts;
    if (o.status != HopfStatus::Ok) {
        d.status = o.status;
        return d;
    }
    const std::size_t words = words_for(t.num_nodes);
    d.compared_words = words;
    for (std::size_t i = 0; i < words; ++i) {
        const bool ct_diff = dp.counterterm[i] != oracle_ct[i];
        const bool rn_diff = dp.renorm_bits[i] != oracle_ren[i];
        if (ct_diff) ++d.counterterm_diffs;
        if (rn_diff) ++d.renorm_diffs;
        if (ct_diff || rn_diff) ++d.differing_positions;
    }
    d.status = HopfStatus::Ok;
    return d;
}

HopfRenormStats hopf_stats(const HopfContextTree& t) noexcept {
    HopfRenormStats s{};
    if (!hopf_validate(t)) {
        s.status = HopfStatus::InvalidLayout;
        return s;
    }
    s.num_nodes = t.num_nodes;
    for (uint32_t u = 0; u < t.num_nodes; ++u) {
        if (t.parent[u] == kNoParent) ++s.roots;
        if (t.pinned[u] != 0) ++s.pinned_nodes;
        s.phi_bits += popcount_node(&t.phi_bits[static_cast<std::size_t>(u) * kHopfWords]);
    }
    if (t.counterterm.size() == words_for(t.num_nodes) &&
        t.renorm_bits.size() == words_for(t.num_nodes)) {
        s.birkhoff_exact = hopf_birkhoff_exact(t);
        for (uint32_t u = 0; u < t.num_nodes; ++u) {
            const std::size_t b = static_cast<std::size_t>(u) * kHopfWords;
            s.counterterm_bits += popcount_node(&t.counterterm[b]);
            s.renorm_bits += popcount_node(&t.renorm_bits[b]);
            if (t.pinned[u] != 0 && node_is_zero(&t.counterterm[b]) &&
                node_equal(&t.renorm_bits[b], &t.phi_bits[b])) {
                ++s.pinned_preserved;
            }
        }
    }
    s.status = HopfStatus::Ok;
    return s;
}

} // namespace cyber::frontier
