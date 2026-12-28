#pragma once

// E07 - Tropical max-plus spectral engine + F2 persistent cohomology TDA.
//
// Lane P31-L12.1 (Plan 31, Wave 12). Cut-wire CW_31_27
// (Appendix D also names it CW_31_07_EULER_MISMATCH). Classical CPU
// implementation only: tropical linear algebra and F2 algebraic topology.
// No quantum speedup is claimed.
//
// ---------------------------------------------------------------------------
// Part 1 - Tropical (max-plus) eigenvalue
// ---------------------------------------------------------------------------
// Over the max-plus semiring (R u {-inf}, max, +) the maximum cycle mean of a
// weighted digraph is the tropical eigenvalue lambda_trop satisfying
// A (x) x = lambda_trop (x) x. Howard's policy iteration alternates
//
//   (a) policy evaluation: every node keeps one outgoing policy edge, so the
//       policy graph is a functional graph and every component has exactly one
//       cycle. The component's lambda_c is that cycle's mean; potentials solve
//       x_succ = x_i + w_i - lambda_c on the cycle and are propagated backwards
//       through the in-trees.
//   (b) policy improvement: sigma(i) <- argmax_j (A_ij + x_j).
//
// One pass is O(|E|); Howard converges in I ~ 6..15 passes on the instances
// exercised here. Howard runs per strongly connected component, so an acyclic
// graph is honest about having no tropical eigenvalue (lambda = -inf).
// Karp's O(n|E|) min-max formula is kept as an independent scalar oracle for
// n <= kKarpMaxNodes.
//
// Tropical slack is slack_ij = x_j - (x_i + A_ij - lambda_trop). The returned
// x is the maximal subeigenvector (longest paths in A - lambda_trop, which has
// no positive cycle): slack >= 0 for every edge and slack == 0 on every edge of
// the critical cycle.
//
// ---------------------------------------------------------------------------
// Part 2 - F2 persistent cohomology
// ---------------------------------------------------------------------------
// For a filtered simplicial complex K_0 <= ... <= K_m the boundary columns are
// reduced over F2 by column XOR with the lowest-one pivot (LZCNT). Over a field
// persistent homology and persistent cohomology have identical barcodes; the
// cohomology algorithm is the dual reduction of the same coboundary columns,
// so the diagrams emitted here are the persistent cohomology diagrams. beta_0
// is additionally computed by streaming union-find over the filtration, as an
// independent judge of the reduction.
//
// The Euler characteristic chi = V - E + F - T must equal
// beta_0 - beta_1 + beta_2 - beta_3 exactly; a mismatch is the CW_31_27 red
// verdict ("RED:tda-euler-mismatch"). The complex is materialised up to
// dimension 3 (the 3-skeleton); a clique complex with larger cliques is
// truncated, which is still a valid filtered complex and is documented in
// build_clique_complex().
//
// AVX2: 256-bit XOR (_mm256_xor_si256) for F2 columns and max/add tropical
// relaxation (_mm256_max_pd / _mm256_add_pd around _mm256_i32gather_pd). Every
// AVX2 kernel has a scalar oracle that must agree bit-for-bit (see tests).

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::frontier {

// Sentinel for "no simplex / no pivot / no policy edge".
inline constexpr uint32_t kNoIndex = 0xFFFFFFFFu;

// Karp's reference is O(n|E|) time and O(n^2) memory, intended as the scalar
// oracle for n <= 128. Above kKarpMaxNodes it returns quiet NaN (typed
// NODATA) rather than exhausting memory.
inline constexpr uint32_t kKarpMaxNodes = 1024;

// ===========================================================================
// Tropical (max-plus) spectral engine
// ===========================================================================

// One arc i -> j of weight w. In max-plus a missing arc is -inf, so only
// finite-weight arcs are materialised.
struct TropicalEdge {
    uint32_t from{0};
    uint32_t to{0};
    double   weight{0.0};
};

struct TropicalResult {
    // Maximum cycle mean; -inf when the digraph is acyclic.
    double lambda_trop{-std::numeric_limits<double>::infinity()};
    // Tropical eigenvector (maximal subeigenvector of A - lambda_trop).
    std::vector<double> x;
    // Per input edge: x_to - (x_from + w - lambda_trop). +inf for an absent
    // (non-finite weight or out-of-range) edge, which imposes no constraint.
    std::vector<double> slack;
    // Final Howard policy in the left-eigenvector convention: policy[j] is the
    // chosen incoming edge of j (its source is the next node of the policy
    // graph), kNoIndex for acyclic nodes.
    std::vector<uint32_t> policy;
    // One forward cycle realising lambda_trop (node sequence), empty if
    // acyclic: consecutive (a, b) satisfy policy[b] == the edge a -> b.
    std::vector<uint32_t> critical_cycle;
    uint32_t howard_iterations{0};
    bool     has_cycle{false};
    bool     converged{false};
};

// Howard policy iteration + O(n|E|) eigenvector longest-path pass.
// max_iterations == 0 selects the internal cap (8n + 64, at least 1024).
TropicalResult tropical_eigenvalue(uint32_t n, std::span<const TropicalEdge> edges,
                                   uint32_t max_iterations = 0);

// Independent scalar oracle: Karp's min-max formula, run per SCC so that a
// graph which is not strongly connected is handled exactly. O(n|E|) time,
// O(n^2) memory. Returns -inf for an acyclic graph and quiet NaN when an SCC
// exceeds kKarpMaxNodes (NODATA).
double karp_max_cycle_mean(uint32_t n, std::span<const TropicalEdge> edges);

// Tropical matrix-vector relaxation y_i = max over i->j of (x_j + A_ij).
// AVX2 path: 4 arcs per _mm256_add_pd/_mm256_max_pd with gathered x_j and a
// scalar scatter-max; the scalar oracle performs the identical max/add
// sequence, so the two agree bit-for-bit. Requires from/to < n.
void tropical_relax_avx2(uint32_t n, std::span<const TropicalEdge> edges,
                         const double* x, double* y);
void tropical_relax_scalar(uint32_t n, std::span<const TropicalEdge> edges,
                           const double* x, double* y);

// slack_ij = x_j - (x_i + A_ij - lambda) for every finite edge.
std::vector<double> tropical_slack(uint32_t n, std::span<const TropicalEdge> edges,
                                   std::span<const double> x, double lambda);

// ===========================================================================
// F2 persistent cohomology
// ===========================================================================

// A bit-packed F2 column. words is padded to a multiple of four 64-bit words
// so a whole 256-bit block can be XORed with one _mm256_xor_si256.
// low_bit caches the lowest-one pivot (kNoIndex when unknown or empty).
struct alignas(64) F2BitColumn {
    uint32_t              low_bit{kNoIndex};
    std::vector<uint64_t> words;
};

// A simplex of dimension <= 3. verts[0..dim] are strictly ascending labels.
struct Simplex {
    uint8_t                dim{0};
    std::array<uint32_t, 4> verts{};
    double                 filtration{0.0};
};

// One persistence pair. birth_simplex and death_simplex are positions in the
// report's filtration_order (ranks), not input indices. An essential class has
// death_simplex == kNoIndex and death == +inf.
struct PersistencePair {
    uint8_t  dim{0};                  // homological dimension of the class
    uint32_t birth_simplex{kNoIndex};
    uint32_t death_simplex{kNoIndex};
    double   birth{0.0};
    double   death{std::numeric_limits<double>::infinity()};
};

// Result of the F2 column reduction over one boundary matrix.
struct F2Reduction {
    // pivot_column[row] = column index stored with that pivot, or kNoIndex.
    std::vector<uint32_t> pivot_column;
    // column_pivot[column] = pivot row, or kNoIndex for a zero column.
    std::vector<uint32_t> column_pivot;
    uint32_t rank{0};
    uint32_t zero_columns{0};
};

// Reduces boundary columns over F2. use_avx2 selects the 256-bit XOR kernel;
// the scalar kernel must produce an identical reduction.
F2Reduction f2_reduce(std::span<const F2BitColumn> columns, bool use_avx2);

struct TropicalTdaReport {
    TropicalResult tropical;                  // filled by analyze_tropical_tda
    std::vector<uint32_t> filtration_order;    // rank -> input simplex index
    std::array<uint32_t, 4> betti{};            // beta_0..beta_3
    uint32_t betti0_union_find{0};              // independent streaming judge
    bool     betti0_agrees{false};
    int64_t  euler_complex{0};                  // V - E + F - T
    int64_t  euler_betti{0};                    // b0 - b1 + b2 - b3
    bool     euler_consistent{false};
    bool     valid_filtration{false};
    std::string nodata_reason;                 // "NODATA:<reason>" when typed absent
    std::vector<PersistencePair> pairs;
    // [dim] -> (birth, death) bars; essential bars use +inf. Zero-length bars
    // are omitted (they are still present in pairs).
    std::vector<std::vector<std::pair<double, double>>> diagrams;
    double   persistence_entropy_h1{0.0};
    uint32_t simplex_count{0};
};

// Builds the filtered clique complex (3-skeleton) of an undirected graph.
//   - vertices 0..n-1 are always present; vertex_filtration defaults to 0;
//   - edge_filtration is parallel to edges and defaults to 0;
//   - a simplex enters at the maximum filtration of its vertices and edges, so
//     the result is always a valid filtration;
//   - duplicate edges keep the minimum filtration, self-loops are ignored;
//   - cliques of size > 4 exceed the 3-skeleton and are truncated. The emitted
//     complex is still closed under faces, so the Euler identity holds for it.
// Throws std::invalid_argument on a malformed filtration span.
std::vector<Simplex> build_clique_complex(
    uint32_t n, std::span<const std::pair<uint32_t, uint32_t>> edges,
    std::span<const double> vertex_filtration = {},
    std::span<const double> edge_filtration = {});

// Persistent cohomology of a filtered complex: streaming union-find beta_0,
// 256-bit AVX2 XOR column reduction with LZCNT pivot, persistence pairs and
// diagrams, and the exact Euler identity check. Invalid input (unsorted
// vertices, a missing face, a filtration inversion or a duplicate simplex) is
// typed absence: valid_filtration == false with nodata_reason set.
TropicalTdaReport persistent_cohomology(std::span<const Simplex> simplices,
                                        bool use_avx2 = true);

// Convenience seam for the scheduler / entropy ratchet integration: runs both
// engines and returns them in one report.
TropicalTdaReport analyze_tropical_tda(uint32_t n, std::span<const TropicalEdge> edges,
                                       std::span<const Simplex> simplices,
                                       bool use_avx2 = true);

// ===========================================================================
// AVX2 primitives exposed for the scalar-oracle parity tests
// ===========================================================================

// dst ^= src over nwords (256-bit blocks + scalar tail).
void f2_xor_avx2(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept;
void f2_xor_scalar(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept;

// Lowest-one pivot: index of the lowest set bit, or kNoIndex for all-zero.
uint32_t f2_pivot_lzcnt(const uint64_t* words, size_t nwords) noexcept;

// ===========================================================================
// Registration hook
// ===========================================================================

struct FrontierEngineDescriptor {
    std::string_view engine_id;
    std::string_view lane;
    std::string_view cut_wire;
    std::string_view red_verdict;
    std::string_view oracle_case;
};

FrontierEngineDescriptor e07_descriptor() noexcept;

// Deterministic in-process canary. Returns false on any internal invariant
// violation (the CW_31_27 red condition). The shared build-system
// registration is owned by the parent lane.
bool e07_canary();

} // namespace cyber::frontier
