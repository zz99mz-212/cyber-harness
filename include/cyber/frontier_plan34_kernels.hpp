#pragma once

/* ============================================================================
 * Plan 34 physics-grounded CPU kernels (Q4 / PSL / K3).
 *
 * CLASSICAL CPU KERNELS ONLY.  No quantum state, quantum hardware, or quantum
 * speedup is claimed.  Deterministic double-precision arithmetic with finite
 * guards; every invalid input fails closed with a typed NODATA:<reason>.
 *
 *   Q4  TT-MPS with explicit EinSort site ordering (REQ-34-19, CW_34_13).
 *       Missing site ordering is forbidden: NODATA:ordering-unstated.
 *       The bond contraction has a runtime-dispatched AVX2 twin
 *       (REQ-34-07, CW_34_09) with documented bit-exact parity.
 *   PSL Persistent Sheaf Laplacian advisory filtration (REQ-34-15/20,
 *       CW_34_14).  Advisory risk score only; never overrides exact H^1.
 *   K3  Wilsonian RG Kron-Schur compactor (REQ-34-20): exact Schur
 *       complement S = A_BB - A_BI A_II^-1 A_IB; uninvertible interior fails
 *       closed with NODATA:uninvertible-interior.
 *   MV  exact Mayer-Vietoris seam bookkeeping over an integer cellular
 *       sheaf (REQ-34-02/11): h1(X) == h1(A)+h1(B)-h1(I)+rank(connecting)
 *       with an incremental accept/revert round-trip checked against a full
 *       exact re-rank (0 drift, CW_34_01 identity-transport control).
 *   M1  unified report (REQ-34-20): exact H^1 decides; incremental MV, SO(8)
 *       Wilson curvature, advisory PSL and advisory Sheaf-ADMM consensus are
 *       attached as diagnostics and can never override the exact verdict
 *       (CW_34_14).
 *
 * The SO(8) Wilson-loop curvature kernel lives in frontier_wilson.hpp (M1
 * calls it, it is not duplicated here); the exact sparse sheaf H^1 gate lives
 * in cellular_sheaf.hpp.  This header does not duplicate either and never
 * claims their receipts.
 * ========================================================================== */

#include "cyber/frontier_wilson.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier {

/* ---------------------------------------------------------------------------
 * Q4: explicitly ordered TT-MPS (EinSort)
 * ------------------------------------------------------------------------- */
inline constexpr uint32_t kTtMpsMaxRank = 32u;

/* TT/MPS core tensor stored [rank_left][physical][rank_right]. */
struct TtMpsTensor {
  uint32_t rank_left{1};
  uint32_t rank_right{1};
  uint32_t physical{1};
  std::vector<double> data;
};

struct TtMpsModel {
  std::vector<TtMpsTensor> sites;
  /* Explicit EinSort site ordering (a permutation of 0..sites.size()-1).
   * Empty means unstated and MUST fail closed: NODATA:ordering-unstated. */
  std::vector<uint32_t> einsort_order;
};

struct TtMpsResult {
  bool ok{false};
  std::string reason; /* "OK" or NODATA:<reason> */
  /* Dense state vector indexed with digits in einsort_order order,
   * most significant digit = einsort_order[0]. */
  std::vector<double> dense;
  uint32_t num_sites{0};
  uint32_t rank_max{0};
  std::string order_receipt_sha256;
};

/* Contract the TT-MPS to its dense state vector using the explicit ordering.
 * Fails closed with NODATA:ordering-unstated (CW_34_13) when the ordering is
 * missing; other typed failures: ordering-invalid, empty-model,
 * rank-exceeds-32, bond-mismatch, data-size-mismatch, nonfinite-tensor,
 * dim-overflow.
 *
 * AVX2 dispatch (REQ-34-07 / CW_34_09): the bond contraction vectorizes over
 * the right bond index r.  Every output element accumulates over the left
 * bond a in strictly increasing order in both paths, with separate
 * _mm256_mul_pd + _mm256_add_pd (no FMA contraction), so the AVX2 and scalar
 * results are bit-identical by construction.  use_avx2=false forces the
 * scalar oracle; the runtime CPUID check is never a compile-time #ifdef. */
TtMpsResult tt_mps_einsort_contract(const TtMpsModel& model, bool use_avx2 = true);

bool tt_mps_avx2_available() noexcept;
std::uint64_t tt_mps_avx2_calls() noexcept;
std::uint64_t tt_mps_scalar_calls() noexcept;
void tt_mps_reset_dispatch_counters() noexcept;

/* ---------------------------------------------------------------------------
 * PSL: Persistent Sheaf Laplacian advisory score
 * ------------------------------------------------------------------------- */
/* Scalar-stalk restriction edge: contributes w * ||rho_u x_u - rho_v x_v||^2
 * to the sheaf Laplacian coboundary energy. */
struct PslEdge {
  uint32_t u{0};
  uint32_t v{0};
  double weight{1.0};
  double rho_u{1.0};
  double rho_v{1.0};
};

struct PslResult {
  bool ok{false};
  std::string reason; /* "OK" or NODATA:<reason> */
  uint32_t num_nodes{0};
  std::vector<double> gaps_pre;
  std::vector<double> gaps_post;
  /* Advisory risk in [0,1]: largest relative spectral-gap drop over the
   * filtration thresholds.  Advisory only; never an H^1 decision. */
  double advisory_risk{0.0};
  std::string advisory_label{"ADVISORY_ONLY"};
};

/* Multiscale filtration over edge-weight thresholds comparing pre-patch and
 * post-patch sheaf-Laplacian spectral gaps.  Thresholds select edges with
 * weight >= threshold. */
PslResult psl_advisory_score(uint32_t num_nodes,
                             const std::vector<PslEdge>& pre_edges,
                             const std::vector<PslEdge>& post_edges,
                             const std::vector<double>& thresholds);

/* Exact integer H^1 certificate (Plan 34 §2 exact sparse pipeline). */
struct Plan34ExactH1 {
  bool present{false};
  std::int64_t dim_h1{0};
  std::string cert_sha256;
};

struct PslGateResult {
  bool ok{false};
  std::string reason;
  bool refused{false};
  std::int64_t exact_dim_h1{0};
  double advisory_risk{0.0};
};

/* Exact H^1 decides; PSL advisory risk can never override it (CW_34_14).
 *   !exact.present -> ok=false, NODATA:exact-h1-missing
 *   dim_h1 < 0     -> ok=false, NODATA:invalid-exact-h1
 *   dim_h1 > 0     -> ok=true, refused=true, REFUSE:sheaf-h1
 *   dim_h1 == 0    -> ok=true, refused=false, OK:exact-h1-zero
 *                    (and NODATA:psl-unavailable if psl.ok is false) */
PslGateResult psl_subordinate_to_exact(const PslResult& psl,
                                       const Plan34ExactH1& exact);

/* ---------------------------------------------------------------------------
 * K3: Wilsonian RG Kron-Schur compactor (exact Schur complement)
 * ------------------------------------------------------------------------- */
struct KronSchurResult {
  bool ok{false};
  std::string reason; /* "OK" or NODATA:<reason> */
  uint32_t boundary_n{0};
  uint32_t interior_n{0};
  /* Boundary effective operator, boundary_n x boundary_n row-major. */
  std::vector<double> schur;
  uint32_t pivots_used{0};
};

/* A is n x n row-major; boundary nodes are indices [0, boundary_n), interior
 * nodes [boundary_n, n).  Returns S = A_BB - A_BI A_II^-1 A_IB.
 * Typed failures: invalid-shape, nonfinite-matrix, uninvertible-interior,
 * nonfinite-schur. */
KronSchurResult kron_schur_complement(const std::vector<double>& matrix,
                                      uint32_t n,
                                      uint32_t boundary_n);

/* ---------------------------------------------------------------------------
 * MV: exact Mayer-Vietoris seam bookkeeping
 * ------------------------------------------------------------------------- */
/* Scalar-stalk cellular sheaf over a graph: vertex stalk Q (dim 1), edge
 * stalk Q (dim 1), restriction rho_{e<-v} in Z.  The coboundary is
 *     (delta_0 x)_e = rho_u x_u - rho_v x_v .
 * H^0 = ker delta_0, H^1 = coker delta_0 (graph, no 2-cells), and the Euler
 * audit h0 - h1 == num_vertices - num_edges must hold for every result. */
struct MvEdge {
  uint32_t u{0};
  uint32_t v{0};
  std::int64_t rho_u{1};
  std::int64_t rho_v{1};
};

struct MvComplex {
  uint32_t num_vertices{0};
  std::vector<MvEdge> edges;
};

struct MvCohomology {
  bool ok{false};
  std::string reason; /* "OK" or NODATA:<reason> */
  uint32_t num_vertices{0};
  uint32_t num_edges{0};
  uint32_t rank_delta0{0};
  uint32_t dim_h0{0};
  uint32_t dim_h1{0};
  std::int64_t euler_h0_minus_h1{0};
  bool euler_verified{false};
  std::string cert_sha256;
};

/* Exact rank over Q by fraction-free Bareiss elimination (__int128
 * intermediates; overflow fails closed).  Typed failures: invalid-edge,
 * dimension-overflow, exceeds-budget, rank-overflow. */
MvCohomology mv_exact_cohomology(const MvComplex& complex);

struct MvSplitReport {
  bool ok{false};
  std::string reason; /* "OK:mv-exact" or NODATA:<reason> */
  MvCohomology part_a;
  MvCohomology part_b;
  MvCohomology intersection;
  MvCohomology unioned;
  uint32_t seam_edges{0};
  /* rank of the connecting map H1(X) -> H0(I):
   *   h0(I) - h0(A) - h0(B) + h0(X) */
  std::int64_t connecting_rank{0};
  /* h1(A) + h1(B) - h1(I) + connecting_rank */
  std::int64_t predicted_h1{0};
  std::int64_t exact_h1{0};
  /* predicted_h1 - exact_h1; MUST be 0 (seam drift is a hard failure). */
  std::int64_t drift{0};
};

/* X = A union B, I = A intersection B as multisets of edge cells (same vertex
 * set and stalk).  Each of A, B, I, X is re-ranked independently; the MV
 * relation is then checked against the exact X rank. */
MvSplitReport mv_split_report(const MvComplex& a, const MvComplex& b);

struct MvGoodCoverPrediction {
  bool ok{false};
  std::string reason;
  bool good_cover{false};
  std::int64_t h1_a{0};
  std::int64_t h1_b{0};
  std::int64_t h1_intersection{0};
  std::int64_t predicted_h1{0};
};

/* Good-cover fast path: when H0(A), H0(B) and H0(I) are all 1-dimensional the
 * connecting map vanishes and Mayer-Vietoris predicts
 *     h1(A union B) = h1(A) + h1(B) - h1(I)
 * WITHOUT ranking the union.  Not a good cover -> NODATA:not-a-good-cover
 * (never an unqualified guess). */
MvGoodCoverPrediction mv_predict_good_cover(const MvComplex& a,
                                            const MvComplex& b);

/* O(1) form for cached callers: A and B cohomology are reused across seam
 * updates, so only the intersection has to be re-ranked per patch. */
MvGoodCoverPrediction mv_predict_good_cover_from_parts(
    const MvCohomology& part_a, const MvCohomology& part_b,
    const MvCohomology& intersection);

struct MvSeamReport {
  bool ok{false};
  std::string reason;
  MvCohomology before;
  MvCohomology after;
  MvSplitReport split;
  std::int64_t drift{0};
  bool round_trip_exact{false};
  uint32_t added_edges{0};
  uint32_t removed_edges{0};
};

/* Incremental seam update: remove then add a patch, predict h1(X) from the
 * cached local pieces, and verify the accept/revert round trip returns the
 * original complex exactly.  Typed failures: remove-not-present,
 * patch-invalid, seam-drift, round-trip-mismatch. */
MvSeamReport mv_incremental_seam(const MvComplex& base,
                                 const std::vector<MvEdge>& add,
                                 const std::vector<MvEdge>& remove);

struct MvIdentityBaseline {
  bool ok{false};
  std::string reason;
  /* h1 of the constant sheaf: m - n + components (union-find). */
  uint32_t constant_sheaf_h1{0};
  uint32_t sheaf_h1{0};
  bool matches_identity{false};
};

/* CW_34_01 identity-transport control: the sheaf H^1 equals the constant
 * sheaf (identity restriction) baseline iff the restrictions are untwisted. */
MvIdentityBaseline mv_identity_baseline(const MvComplex& complex);

bool mv_avx2_available() noexcept;
std::uint64_t mv_avx2_calls() noexcept;
std::uint64_t mv_scalar_calls() noexcept;
void mv_reset_dispatch_counters() noexcept;

struct MvApplyResult {
  bool ok{false};
  std::string reason;
  std::vector<double> y; /* one entry per edge: rho_u x_u - rho_v x_v */
  bool used_avx2{false};
};

/* Continuous coboundary apply with the same AVX2 runtime dispatch contract
 * as the TT-MPS twin.  Each edge is independent, so AVX2 and scalar are
 * bit-identical (no reduction reordering). */
MvApplyResult mv_delta0_apply(const MvComplex& complex,
                              const std::vector<double>& x,
                              bool use_avx2 = true);

/* ---------------------------------------------------------------------------
 * M1: unified exact-H1 + MV + SO(8) Wilson + advisory PSL / Sheaf-ADMM
 * ------------------------------------------------------------------------- */
struct M1Options {
  Plan34ExactH1 exact_h1;
  MvComplex mv_base;
  std::vector<MvEdge> mv_add;
  std::vector<MvEdge> mv_remove;
  bool run_mv{true};
  std::vector<LinkMatrixSO8> wilson_cycle;
  bool run_wilson{true};
  std::vector<PslEdge> psl_pre;
  std::vector<PslEdge> psl_post;
  std::vector<double> psl_thresholds;
  bool run_psl{true};
  std::vector<double> admm_observed;
  double admm_lambda{0.1};
  double admm_rho{1.0};
  uint32_t admm_iterations{64};
  bool run_admm{true};
};

struct M1Report {
  bool ok{false};
  /* Exact verdict only:
   *   "REFUSE:sheaf-h1" | "OK:exact-h1-zero" | "NODATA:<reason>" */
  std::string decision;
  bool refused{false};
  bool advisory_complete{false};
  std::int64_t exact_dim_h1{0};
  bool mv_ok{false};
  std::int64_t mv_drift{0};
  bool mv_round_trip_exact{false};
  bool wilson_ok{false};
  double wilson_s_w{0.0};
  bool wilson_used_avx2{false};
  bool psl_ok{false};
  double psl_advisory_risk{0.0};
  bool admm_ok{false};
  double admm_objective{0.0};
  double admm_primal_residual{0.0};
  double admm_dual_residual{0.0};
  uint32_t admm_iterations_used{0};
  std::string component_status; /* deterministic per-component summary */
};

/* Exact H^1 decides.  Missing/invalid certificate is typed NODATA; H^1 > 0
 * refuses regardless of every advisory value; H^1 == 0 may only be allowed
 * when the requested exact MV bookkeeping is ok with zero drift.  Wilson,
 * PSL and ADMM are advisory diagnostics recorded in the report, never inputs
 * to the verdict (CW_34_14). */
M1Report m1_unified_report(const M1Options& options);

struct AdmmConsensusResult {
  bool ok{false};
  std::string reason;
  std::vector<double> x;
  double objective{0.0};
  double primal_residual{0.0};
  double dual_residual{0.0};
  uint32_t iterations{0};
};

/* Advisory consensus ADMM for
 *   min_x 1/2 x^T L x + lambda/2 ||x - observed||^2
 * with L the sheaf Laplacian of the edges.  ADVISORY ONLY: this continuous
 * relaxation is never an H^1 decision.  Typed failures: invalid-graph,
 * observed-size-mismatch, invalid-parameter, nonfinite-observed,
 * factorization-failed, nonfinite-iterate. */
AdmmConsensusResult admm_consensus_advisory(uint32_t num_nodes,
                                            const std::vector<PslEdge>& edges,
                                            const std::vector<double>& observed,
                                            double lambda,
                                            double rho,
                                            uint32_t iterations);

} // namespace cyber::frontier
