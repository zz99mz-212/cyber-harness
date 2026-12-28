// Plan 31 · Wave 11 · Lane L11.6 · E06 · CW_31_26
// Differential tests for the linear-time Connes-Kreimer Hopf context renormalization.
//
// Required evidence:
//   1. linear-time DP == naive admissible-cut enumeration oracle on 100 random small
//      trees (<= 12 nodes) with 0 bit diffs;
//   2. exact Birkhoff reconstruction (counterterm | renorm == phi, disjoint) for every
//      vertex, so a cold WAL counterterm + hot context rehydrates phi exactly;
//   3. flattening a nested tree to a chain loses dedup: the flattened context retains
//      strictly more duplicate (counterterm) bits and strictly fewer unique bits;
//   4. pinned invariants survive 100% of the time (never subtracted);
//   5. AVX2 256-bit projection == scalar oracle.

#include "cyber/frontier_hopf.hpp"

#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>

using cyber::frontier::HopfContextTree;
using cyber::frontier::HopfDifferential;
using cyber::frontier::HopfRenormStats;
using cyber::frontier::HopfStatus;

namespace {

int g_checks = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    ++g_checks;
    if (!cond) {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg.c_str());
    }
}

constexpr std::size_t kW = cyber::frontier::kHopfWords;

uint64_t total_bits(const std::vector<uint64_t>& words) {
    uint64_t n = 0;
    for (uint64_t w : words) n += static_cast<uint64_t>(std::popcount(w));
    return n;
}

bool node_is_zero(const std::vector<uint64_t>& words, uint32_t u) {
    for (std::size_t w = 0; w < kW; ++w) {
        if (words[static_cast<std::size_t>(u) * kW + w] != 0) return false;
    }
    return true;
}

bool node_equals(const std::vector<uint64_t>& a, const std::vector<uint64_t>& b, uint32_t u) {
    for (std::size_t w = 0; w < kW; ++w) {
        if (a[static_cast<std::size_t>(u) * kW + w] != b[static_cast<std::size_t>(u) * kW + w]) {
            return false;
        }
    }
    return true;
}

// Random post-order forest: parent[i] in (i, n-1], root at n-1.  Every parent chain
// strictly increases, so the layout is a valid post-order topological order.
HopfContextTree make_random_tree(std::mt19937_64& rng, uint32_t n) {
    HopfContextTree t;
    t.num_nodes = n;
    t.parent.assign(n, UINT32_MAX);
    for (uint32_t i = 0; i + 1 < n; ++i) {
        std::uniform_int_distribution<uint32_t> dist(i + 1, n - 1);
        t.parent[i] = dist(rng);
    }
    t.pinned.assign(n, 0);
    t.phi_bits.assign(static_cast<std::size_t>(n) * kW, 0);
    t.token_count.assign(n, 0);
    for (uint32_t i = 0; i < n; ++i) {
        t.pinned[i] = (rng() % 7 == 0) ? 1 : 0;
        t.token_count[i] = 1 + (rng() % 64);
        const bool sparse = (rng() & 1) != 0;
        for (std::size_t w = 0; w < kW; ++w) {
            if (sparse) {
                uint64_t v = rng() & rng() & rng();
                if ((rng() & 3) == 0) v = 0;
                t.phi_bits[static_cast<std::size_t>(i) * kW + w] = v;
            } else {
                t.phi_bits[static_cast<std::size_t>(i) * kW + w] = rng();
            }
        }
    }
    (void)cyber::frontier::hopf_build_csr(t);
    return t;
}

// Keep the same per-index fingerprints, reparent every node to a linear chain.  This
// destroys the tree hierarchy exactly as the CW_31_26 flattening ablation requires.
HopfContextTree flatten_to_chain(const HopfContextTree& t) {
    HopfContextTree c;
    c.num_nodes = t.num_nodes;
    c.parent.assign(t.num_nodes, UINT32_MAX);
    for (uint32_t i = 0; i + 1 < t.num_nodes; ++i) c.parent[i] = i + 1;
    c.pinned.assign(t.num_nodes, 0);
    c.phi_bits = t.phi_bits;
    c.token_count.assign(t.num_nodes, 1);
    (void)cyber::frontier::hopf_build_csr(c);
    return c;
}

// Nested tree (post-order): 0 -> 1 -> 3, 2 -> 3, root 3.
// phi0={B,C}, phi1={A}, phi2={A,B}, phi3={C}.
HopfContextTree make_nested_overlap_tree() {
    HopfContextTree t;
    t.num_nodes = 4;
    t.parent = {1, 3, 3, UINT32_MAX};
    t.pinned.assign(4, 0);
    t.phi_bits.assign(4 * kW, 0);
    t.phi_bits[0 * kW] = 0b110;  // {B, C}
    t.phi_bits[1 * kW] = 0b001;  // {A}
    t.phi_bits[2 * kW] = 0b011;  // {A, B}
    t.phi_bits[3 * kW] = 0b100;  // {C}
    t.token_count.assign(4, 1);
    (void)cyber::frontier::hopf_build_csr(t);
    return t;
}

bool run_birkhoff_case() {
    std::mt19937_64 rng(0xE06B17);
    for (int trial = 0; trial < 100; ++trial) {
        const uint32_t n = 1 + static_cast<uint32_t>(trial % 12);
        HopfContextTree t = make_random_tree(rng, n);
        if (!cyber::frontier::renormalize_hopf_tree(t, (trial & 1) == 0)) return false;
        if (!cyber::frontier::hopf_birkhoff_exact(t)) return false;
    }
    return true;
}

void test_linear_dp_matches_cut_oracle() {
    std::mt19937_64 rng(0x5EED31);
    uint64_t counterterm_bits = 0;
    int nonempty = 0;
    uint64_t cuts = 0;
    int trees = 0;
    for (int trial = 0; trial < 100; ++trial) {
        const uint32_t n = 1 + static_cast<uint32_t>(trial % 12);  // 1..12 nodes
        const HopfContextTree t = make_random_tree(rng, n);
        const bool use_avx2 = (trial & 1) == 0;
        const HopfDifferential d = cyber::frontier::hopf_differential(t, use_avx2);
        check(d.status == HopfStatus::Ok,
              "trial " + std::to_string(trial) + ": differential status " +
                  cyber::frontier::hopf_status_name(d.status));
        check(d.differing_positions == 0,
              "trial " + std::to_string(trial) + ": DP != cut oracle (" +
                  std::to_string(d.differing_positions) + " differing positions, ct=" +
                  std::to_string(d.counterterm_diffs) + ", rn=" + std::to_string(d.renorm_diffs) +
                  ")");
        check(d.compared_words == static_cast<uint64_t>(n) * kW,
              "trial " + std::to_string(trial) + ": compared word count");
        cuts += d.admissible_cuts;
        ++trees;

        HopfContextTree copy = t;
        check(cyber::frontier::renormalize_hopf_tree(copy, use_avx2),
              "trial " + std::to_string(trial) + ": renormalize returned false");
        const HopfRenormStats s = cyber::frontier::hopf_stats(copy);
        check(s.birkhoff_exact, "trial " + std::to_string(trial) + ": Birkhoff not exact");
        check(s.pinned_preserved == s.pinned_nodes,
              "trial " + std::to_string(trial) + ": pinned not preserved");
        counterterm_bits += s.counterterm_bits;
        if (s.counterterm_bits != 0) ++nonempty;
    }
    // Non-vacuity: the differential ran on real trees, the oracle saw cuts, and the
    // counterterm archive is non-empty on at least one tree.
    check(trees == 100, "100 random trees exercised");
    check(cuts > 0, "cut oracle enumerated admissible cuts");
    check(counterterm_bits > 0, "counterterm archive is non-empty");
    check(nonempty > 0, "at least one tree had redundant bits to subtract");
    std::printf("  [linear-vs-oracle] trees=%d admissible_cuts=%llu counterterm_bits=%llu "
                "trees_with_subtraction=%d diffs=0\n",
                trees, static_cast<unsigned long long>(cuts),
                static_cast<unsigned long long>(counterterm_bits), nonempty);
}

void test_birkhoff_reconstruction_exact() {
    // Explicit nested tree: cold counterterm + hot context must rehydrate phi exactly.
    HopfContextTree t = make_nested_overlap_tree();
    check(cyber::frontier::renormalize_hopf_tree(t, false), "nested tree renorm");
    check(cyber::frontier::hopf_birkhoff_exact(t), "nested tree Birkhoff exact");
    for (uint32_t u = 0; u < t.num_nodes; ++u) {
        for (std::size_t w = 0; w < kW; ++w) {
            const std::size_t b = static_cast<std::size_t>(u) * kW + w;
            check((t.counterterm[b] | t.renorm_bits[b]) == t.phi_bits[b],
                  "nested reconstruction vertex " + std::to_string(u));
            check((t.counterterm[b] & t.renorm_bits[b]) == 0,
                  "nested counterterm/renorm disjoint vertex " + std::to_string(u));
        }
    }
    // A corrupted hot context must be detected (must-fail control).
    HopfContextTree bad = t;
    bad.renorm_bits[0] ^= 1ull;
    check(!cyber::frontier::hopf_birkhoff_exact(bad), "corrupted hot context is rejected");
    std::printf("  [birkhoff] nested tree exact, corrupted control rejected\n");
}

void test_flatten_loses_dedup() {
    HopfContextTree tree = make_nested_overlap_tree();
    HopfContextTree chain = flatten_to_chain(tree);
    check(cyber::frontier::renormalize_hopf_tree(tree, false), "tree renorm");
    check(cyber::frontier::renormalize_hopf_tree(chain, false), "chain renorm");

    const uint64_t tree_ct = total_bits(tree.counterterm);
    const uint64_t tree_rn = total_bits(tree.renorm_bits);
    const uint64_t chain_ct = total_bits(chain.counterterm);
    const uint64_t chain_rn = total_bits(chain.renorm_bits);

    // Non-vacuity: the hierarchy actually deduplicates.  Flattening erases it.
    check(tree_ct > 0, "tree has duplicate bits");
    check(chain_ct > tree_ct,
          "flattening retains more duplicate bits (" + std::to_string(chain_ct) + " vs " +
              std::to_string(tree_ct) + ")");
    check(tree_rn > chain_rn,
          "tree keeps more unique bits (" + std::to_string(tree_rn) + " vs " +
              std::to_string(chain_rn) + ")");
    std::printf("  [flatten] tree ct=%llu rn=%llu | chain ct=%llu rn=%llu\n",
                static_cast<unsigned long long>(tree_ct),
                static_cast<unsigned long long>(tree_rn),
                static_cast<unsigned long long>(chain_ct),
                static_cast<unsigned long long>(chain_rn));
}

void test_pinned_never_subtracted() {
    std::mt19937_64 rng(0xD1CED);
    uint32_t pinned = 0;
    uint32_t preserved = 0;
    for (int trial = 0; trial < 100; ++trial) {
        const uint32_t n = 1 + static_cast<uint32_t>(trial % 12);
        HopfContextTree t = make_random_tree(rng, n);
        check(cyber::frontier::renormalize_hopf_tree(t, (trial & 1) == 0),
              "pinned trial renorm");
        const HopfRenormStats s = cyber::frontier::hopf_stats(t);
        pinned += s.pinned_nodes;
        preserved += s.pinned_preserved;
        for (uint32_t u = 0; u < n; ++u) {
            if (t.pinned[u] == 0) continue;
            check(node_is_zero(t.counterterm, u),
                  "pinned vertex " + std::to_string(u) + " was subtracted");
            check(node_equals(t.renorm_bits, t.phi_bits, u),
                  "pinned vertex " + std::to_string(u) + " lost invariant bits");
        }
    }
    check(pinned > 0, "pinned nodes were exercised");
    check(pinned == preserved, "pinned preservation is 100%");

    // Adversarial: a pinned child duplicating an all-ones ancestor is still untouched.
    HopfContextTree t;
    t.num_nodes = 2;
    t.parent = {1, UINT32_MAX};
    t.pinned = {1, 0};
    t.phi_bits.assign(2 * kW, ~0ull);
    (void)cyber::frontier::hopf_build_csr(t);
    check(cyber::frontier::renormalize_hopf_tree(t, false), "adversarial pinned renorm");
    check(node_is_zero(t.counterterm, 0), "pinned all-ones child not subtracted");
    check(node_equals(t.renorm_bits, t.phi_bits, 0), "pinned all-ones child fully retained");
    std::printf("  [pinned] %u/%u preserved (100%%)\n", preserved, pinned);
}

void test_avx2_matches_scalar() {
    if (!cyber::frontier::hopf_avx2_available()) {
        std::printf("  [avx2] NODATA:avx2-unavailable\n");
        return;
    }
    std::mt19937_64 rng(0xA725);
    for (int trial = 0; trial < 1000; ++trial) {
        uint64_t phi[kW];
        uint64_t known[kW];
        for (std::size_t w = 0; w < kW; ++w) {
            phi[w] = rng();
            known[w] = (trial % 3 == 0) ? ~0ull : rng();
        }
        uint64_t ct_s[kW];
        uint64_t rn_s[kW];
        uint64_t ct_a[kW];
        uint64_t rn_a[kW];
        cyber::frontier::rota_baxter_project_256_scalar(phi, known, ct_s, rn_s);
        const bool used = cyber::frontier::rota_baxter_project_256_avx2(phi, known, ct_a, rn_a);
        check(used, "AVX2 kernel reported unavailable at runtime");
        for (std::size_t w = 0; w < kW; ++w) {
            check(ct_s[w] == ct_a[w], "AVX2 counterterm word mismatch");
            check(rn_s[w] == rn_a[w], "AVX2 renorm word mismatch");
            check((ct_s[w] & rn_s[w]) == 0, "R and (1-R) disjoint");
        }
        // Idempotence R(R(x)) == R(x).
        uint64_t ct2[kW];
        uint64_t rn2[kW];
        cyber::frontier::rota_baxter_project_256_scalar(ct_s, known, ct2, rn2);
        for (std::size_t w = 0; w < kW; ++w) check(ct2[w] == ct_s[w], "R is idempotent");
    }

    // Full DP: AVX2 lane == scalar lane on random trees.
    std::mt19937_64 tree_rng(0xA2D);
    for (int trial = 0; trial < 100; ++trial) {
        const uint32_t n = 1 + static_cast<uint32_t>(trial % 12);
        const HopfContextTree base = make_random_tree(tree_rng, n);
        HopfContextTree scalar = base;
        HopfContextTree avx = base;
        check(cyber::frontier::renormalize_hopf_tree(scalar, false), "scalar DP");
        check(cyber::frontier::renormalize_hopf_tree(avx, true), "AVX2 DP");
        check(scalar.counterterm == avx.counterterm, "DP counterterm AVX2 == scalar");
        check(scalar.renorm_bits == avx.renorm_bits, "DP renorm AVX2 == scalar");
    }
    std::printf("  [avx2] 1000 projections + 100 trees identical to scalar\n");
}

void test_layout_and_csr() {
    std::mt19937_64 rng(0xC5);
    for (int trial = 0; trial < 50; ++trial) {
        const uint32_t n = 2 + static_cast<uint32_t>(trial % 11);
        HopfContextTree t = make_random_tree(rng, n);
        check(cyber::frontier::hopf_validate(t), "valid random tree rejected");
        check(t.child_ptr.size() == n + 1, "CSR child_ptr size");
        check(t.child_idx.size() == n - 1, "CSR child_idx size (single root)");

        HopfContextTree bad_order = t;
        bad_order.parent[0] = 0;  // self-parent violates parent[v] > v
        check(!cyber::frontier::hopf_validate(bad_order), "non-post-order layout accepted");

        HopfContextTree bad_csr = t;
        bad_csr.child_ptr[n] += 1;
        check(!cyber::frontier::hopf_validate(bad_csr), "corrupt CSR accepted");
    }
    std::printf("  [layout] CSR and post-order validation enforced\n");
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--case") == 0 && i + 1 < argc) case_name = argv[++i];
    }
    if (!case_name.empty()) {
        if (case_name == "e06_birkhoff_exact_recon") {
            if (!run_birkhoff_case()) {
                std::fprintf(stderr, "RED:hopf-lossy-recon\n");
                return 1;
            }
            std::printf("PASS e06_birkhoff_exact_recon\n");
            return 0;
        }
        std::fprintf(stderr, "unknown case %s\n", case_name.c_str());
        return 2;
    }

    test_layout_and_csr();
    test_linear_dp_matches_cut_oracle();
    test_birkhoff_reconstruction_exact();
    test_flatten_loses_dedup();
    test_pinned_never_subtracted();
    test_avx2_matches_scalar();

    if (g_failed != 0) {
        std::fprintf(stderr, "test_frontier_hopf: %d/%d checks failed\n", g_failed, g_checks);
        return 1;
    }
    std::printf("test_frontier_hopf: %d checks passed\n", g_checks);
    return 0;
}
