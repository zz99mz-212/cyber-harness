// Plan 31 · Wave 11 · Lane L11.6 · E06 · CW_31_26
// Linear-time Connes-Kreimer Hopf-algebraic context renormalization (BPHZ forest antipode).
//
// Classical combinatorial Hopf algebra only: no QFT physics and no quantum speedup is
// claimed.  A session/sub-agent trace is a decorated rooted forest in H_CK; every vertex v
// carries a 256-bit semantic fingerprint phi(v) (4 x uint64: MinHash / bloom / bit-VSA) and
// a `pinned` bit (a root invariant that must survive every budget cut).
//
// Rota-Baxter minimal-subtraction projector (set / idempotent form):
//     R(x)      = x & KnownMask(v)          -- redundant subspace
//     (1 - R)(x) = x & ~KnownMask(v)         -- surviving subspace
//     R(R(x))   = R(x)                       -- idempotent (exact for a set projector)
// KnownMask(v) is the content already contributed by the strict ancestors of v.
//
// BPHZ twisted antipode / Birkhoff factorization, exact and reversible per vertex:
//     phi_-(v) = counterterm(v) = R(phi(v))          -> cold WAL archive
//     phi_+(v) = renorm_bits(v) = (1 - R)(phi(v))    -> minimal hot context
//     phi_-(v) | phi_+(v) == phi(v)   and   phi_-(v) & phi_+(v) == 0
// Pinned invariants are never subtracted: R is the zero map on a pinned vertex, so
// phi_-(v) == 0 and phi_+(v) == phi(v).
//
// The naive coproduct expansion over admissible cuts c in Adm(t) is O(2^|t|).  The shipped
// DP is one reverse-post-order pass, O(|t|):
//     KnownMask(child) = KnownMask(parent) | renorm_bits(parent)
// because KnownMask(parent) | phi_+(parent) == KnownMask(parent) | phi(parent).
//
// Layout: post-order forest, so parent[v] > v (UINT32_MAX marks a root).  Reverse index
// order is therefore root-before-child, and children are strictly before their parent.

#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber::frontier {

// 256-bit semantic fingerprint: 4 x uint64 per vertex.
inline constexpr std::size_t kHopfWords = 4;
inline constexpr std::size_t kHopfBits = kHopfWords * 64;

struct alignas(64) HopfContextTree {
    uint32_t num_nodes = 0;
    // Post-order forest topology: parent[v] > v for non-roots, UINT32_MAX for a root.
    std::vector<uint32_t> parent;
    // CSR child ranges (child_ptr has num_nodes + 1 entries; child_idx has num_edges).
    std::vector<uint32_t> child_ptr;
    std::vector<uint32_t> child_idx;
    // Optional per-node token weight (context budget accounting).
    std::vector<uint64_t> token_count;
    // 1 => protected invariant; R(v) = 0 for this vertex.
    std::vector<uint8_t> pinned;
    // 4 * num_nodes each.
    std::vector<uint64_t> phi_bits;      // semantic fingerprint phi(v)
    std::vector<uint64_t> counterterm;   // phi_-(v) : cold WAL archive
    std::vector<uint64_t> renorm_bits;   // phi_+(v) : minimal hot context
};

enum class HopfStatus : uint8_t {
    Ok = 0,
    Empty,
    InvalidLayout,
    Avx2Unavailable,
    LossyReconstruction,
    OracleLimit,
};

const char* hopf_status_name(HopfStatus s) noexcept;

// Structural validation: sizes, post-order topological order (parent[v] > v or root),
// and (when present) CSR agreement with `parent`.
bool hopf_validate(const HopfContextTree& t) noexcept;

// Rebuild child_ptr / child_idx from `parent`.  Children of a parent are emitted in
// increasing node index order.
bool hopf_build_csr(HopfContextTree& t) noexcept;

// Runtime AVX2 attestation (false on non-x86 hosts / unsupported CPUs).
bool hopf_avx2_available() noexcept;

// Rota-Baxter projection R(x) = x & known, (1-R)(x) = x & ~known for one 256-bit node.
// The scalar oracle is always available.  The AVX2 kernel returns false (and leaves the
// outputs untouched) when AVX2 is not available at runtime.
void rota_baxter_project_256_scalar(const uint64_t* phi, const uint64_t* known,
                                    uint64_t* out_ct, uint64_t* out_ren) noexcept;
bool rota_baxter_project_256_avx2(const uint64_t* phi, const uint64_t* known,
                                  uint64_t* out_ct, uint64_t* out_ren) noexcept;

// O(|t|) reverse-post-order BPHZ pass.  Fills counterterm / renorm_bits and returns true
// iff the exact Birkhoff reconstruction invariant holds for every vertex.
bool renormalize_hopf_tree(HopfContextTree& t, bool use_avx2) noexcept;

// Exact Birkhoff invariant: (counterterm | renorm_bits) == phi_bits for every vertex.
bool hopf_birkhoff_exact(const HopfContextTree& t) noexcept;

// Naive O(2^|t|) admissible-cut enumeration oracle.  Enumerates every edge subset with at
// most one cut edge per root-to-leaf path, forms the trunk R^c and pruned forest P^c, and
// accumulates the trunk content along each pruned vertex's lineage.  The union over all
// admissible cuts equals the ancestor known-mask, so the result must equal the linear DP
// bit for bit.  Bounded to <= 20 edges; returns OracleLimit beyond that.
struct HopfOracleResult {
    HopfStatus status = HopfStatus::Ok;
    uint64_t enumerated_subsets = 0;
    uint64_t admissible_cuts = 0;
};

HopfOracleResult hopf_cut_oracle(const HopfContextTree& t, std::vector<uint64_t>& out_ct,
                                 std::vector<uint64_t>& out_ren) noexcept;

// Differential: linear DP (on a private copy) vs the naive cut oracle.
struct HopfDifferential {
    HopfStatus status = HopfStatus::Ok;
    uint64_t enumerated_subsets = 0;
    uint64_t admissible_cuts = 0;
    uint64_t compared_words = 0;
    uint64_t differing_positions = 0;  // (vertex, word) positions where ct or rn differs
    uint64_t counterterm_diffs = 0;
    uint64_t renorm_diffs = 0;
};

HopfDifferential hopf_differential(const HopfContextTree& t, bool use_avx2) noexcept;

// Post-renormalization accounting: bit budgets, pinned preservation and Birkhoff status.
struct HopfRenormStats {
    HopfStatus status = HopfStatus::Ok;
    uint32_t num_nodes = 0;
    uint32_t roots = 0;
    uint32_t pinned_nodes = 0;
    uint32_t pinned_preserved = 0;  // pinned vertices with ct == 0 and rn == phi
    uint64_t phi_bits = 0;
    uint64_t counterterm_bits = 0;
    uint64_t renorm_bits = 0;
    bool birkhoff_exact = false;
};

HopfRenormStats hopf_stats(const HopfContextTree& t) noexcept;

} // namespace cyber::frontier
