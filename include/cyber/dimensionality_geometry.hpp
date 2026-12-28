#pragma once

/*
 * cyber::geometry - deterministic classical numerical geometry for state spaces
 * (Plan 47 / R58).  Standard library only; CPU scalar double precision; no
 * randomness, no clocks, no global state, no physical claims.
 *
 * This module measures real degrees of freedom of concrete arrays (activations,
 * layer subspaces, attention/operator couplings):
 *
 *   1. spectral / effective dimension (covariance eigen-spectrum, rank,
 *      stable rank, participation ratio, spectral entropy effective rank)
 *   2. intrinsic dimension estimators (TwoNN, Levina-Bickel k-NN MLE)
 *   3. principal angles / Grassmann distance between orthonormal bases
 *   4. exterior / bivector coupling of an operator: skew part 0.5*(A-A^T),
 *      pairwise plane energies, symmetric part norm
 *   5. layer transport / orthogonal Procrustes holonomy and subspace drift
 *   6. causal cone / transitive reachability from seed node(s)
 *   7. DOF budget: active (row-space of readout W) vs gauge/read-null energy
 *   8. forensic top-k direction lens (default k=12 -> C(12,2)=66 planes)
 *   9. aggregated hidden-state probe and per-layer stack analyzer (the
 *      production-facing seam: one call consumes an n x d activation matrix or
 *      a layers x n x d stack and returns every real-DOF estimator above)
 *
 * Honesty note on k=12: 12 is a *mathematical forensic lens*, not physical
 * spacetime.  `kForensicLensK == 12` selects at most 12 top principal
 * directions and reports the projection residual; the ambient dimension and
 * model DOF count are whatever the caller's arrays actually have.  The general
 * API accepts any k in [1, min(d, 512)].
 *
 * Matrix layout convention: all matrices are row-major.  A basis of dimension
 * `d` with `k` vectors is a d x k row-major array where column j is vector j:
 * element (row i, vector j) is at q[i*k + j].
 *
 * Fail-closed discipline: empty/null/non-finite inputs, out-of-range bounds or
 * rank-deficient bases where full rank is required return `valid == false`
 * with a typed `nodata` string beginning `NODATA:`; numeric outputs are left
 * at their zero/default values (or cleared).  Zero-variance data is valid but
 * reports rank 0 so callers cannot mistake it for a positive dimension.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::geometry {

inline constexpr uint32_t kForensicLensK = 12;
inline constexpr uint32_t kDefaultMaxPoints = 1024;
inline constexpr size_t kMaxJacobiDim = 512;
inline constexpr size_t kMaxIntrinsicPoints = 2048;
inline constexpr uint32_t kMaxIntrinsicK = 64;
inline constexpr size_t kMaxCausalNodes = 4096;
inline constexpr uint32_t kMaxTopKDirections = 512;
inline constexpr uint64_t kMaxWorkEntries = 64ull * 1024ull * 1024ull;

/* ============================================================================
 * 1. Spectral / effective dimension.
 * ========================================================================== */

struct SpectralOptions {
    /* Subtract per-column means before forming the covariance/Gram matrix. */
    bool center = true;
    /* Eigenvalues <= max_eigenvalue * rank_rel_tol count as zero rank. */
    double rank_rel_tol = 1e-10;
    /* Jacobi sweep cap (deterministic cyclic sweeps). */
    uint32_t max_sweeps = 100;
    /* Include the descending covariance spectrum in the result. */
    bool include_spectrum = true;
};

struct SpectralSummary {
    bool valid = false;
    std::string nodata;
    size_t rows = 0;   // n samples
    size_t cols = 0;   // d dimensions
    size_t rank = 0;   // count of eigenvalues above relative tol
    double stable_rank = 0.0;            // sum(lambda) / max(lambda)
    double participation_ratio = 0.0;    // (sum lambda)^2 / sum(lambda^2)
    double effective_rank = 0.0;         // exp(-sum p_i log p_i)
    double total_variance = 0.0;         // sum(lambda), population covariance
    /* Fraction of total variance captured by the first max_dirs spectrum
     * entries; equals sum(top_energy_fractions). */
    double explained_energy = 0.0;
    /* Length = min(max_dirs, spectrum.size()); descending fractions. */
    std::vector<double> top_energy_fractions;
    /* Descending non-negative eigenvalues of the (centered) covariance
     * X^T X / n, length = min(n, d) (or the smaller Gram dimension). */
    std::vector<double> spectrum;
};

/* `x` is n x d row-major (n samples, d dimensions).  `max_dirs == 0` yields an
 * empty top_energy_fractions vector and explained_energy == 0.  If min(n,d) >
 * kMaxJacobiDim or n*d exceeds kMaxWorkEntries the call fails closed. */
SpectralSummary compute_spectral_summary(const double* x, size_t n, size_t d,
                                         uint32_t max_dirs,
                                         const SpectralOptions* opts = nullptr);

/* ============================================================================
 * 2. Intrinsic dimension estimators.
 * ========================================================================== */

struct IntrinsicDimensionResult {
    bool valid = false;
    std::string nodata;
    double estimate = 0.0;
    double std_error = 0.0;
    size_t points_used = 0;
    size_t k = 0;
};

/* TwoNN (Facco et al.): for each point find the two nearest neighbors (ties
 * broken deterministically by index), r1 < r2, and estimate
 *     d = 1 / mean_i log(r2_i / r1_i).
 * Points with duplicate/non-positive nearest distances are excluded; if fewer
 * than 3 valid points remain the call fails closed with NODATA:degenerate.
 * If n > max_points the first max_points uniformly strided samples are used
 * (max_points is clamped to kMaxIntrinsicPoints). */
IntrinsicDimensionResult intrinsic_dimension_twonn(const double* x, size_t n,
                                                   size_t d,
                                                   size_t max_points = kDefaultMaxPoints);

/* Levina-Bickel k-NN MLE: for each point sort distances to the k nearest
 * neighbors r1 <= ... <= rk, compute
 *     m_i = (1/(k-1)) * sum_{j=1..k-1} log(rk / r_j),
 *     d_i = 1 / m_i,
 * and average d_i over valid points (std_error = sample std / sqrt(valid)).
 * Requires 2 <= k <= kMaxIntrinsicK and k < points used; otherwise fails closed.
 * Deterministic tie-break by index. */
IntrinsicDimensionResult intrinsic_dimension_mle(const double* x, size_t n,
                                                 size_t d, uint32_t k = 10,
                                                 size_t max_points = kDefaultMaxPoints);

/* Correlation dimension (Grassberger-Procaccia): from the empirical CDF of
 * pairwise Euclidean distances, C(r) = #pairs with distance <= r / #pairs, fit
 * the least-squares slope of log C(r) against log r over 16 deterministic
 * log-spaced radii spanning the [0.1%, 10%] quantiles of the sorted pairwise
 * distances (radii with C <= 0 or C >= 1 are dropped).  Requires >= 4 usable
 * radii, a positive slope and a positive radius spread; otherwise fails closed
 * with NODATA:degenerate / NODATA:insufficient-samples.  `k` is 0 (the
 * estimator has no neighborhood parameter) and points_used is the subsampled
 * point count.  Classical estimator only: no physical-dimension claim. */
IntrinsicDimensionResult intrinsic_dimension_correlation(
    const double* x, size_t n, size_t d,
    size_t max_points = kDefaultMaxPoints);

/* PCA-threshold dimension: components needed for a target explained-energy
 * fraction of the centered covariance spectrum, plus the participation and
 * spectral-entropy dimensions.  Deterministic and classical. */
struct PcaDimensionResult {
    bool valid = false;
    std::string nodata;
    size_t samples = 0;
    size_t ambient_dim = 0;
    double target_energy = 0.95;
    /* Smallest r such that the top-r variance fraction >= target_energy. */
    size_t components = 0;
    double explained_energy = 0.0;    // variance fraction at `components`
    double projection_residual = 0.0;  // 1 - explained_energy
    double participation_dimension = 0.0;  // (sum lambda)^2 / sum lambda^2
    double entropy_dimension = 0.0;        // exp(spectral entropy)
    /* Cumulative explained-energy fractions over the descending spectrum. */
    std::vector<double> cumulative_energy;
};

/* `target_energy` must be finite and in (0, 1] (else NODATA:invalid-options).
 * Zero-variance data is reported as a 0-dimensional point cloud: valid, with
 * components == 0 and explained_energy == 0 (never a fabricated dimension). */
PcaDimensionResult intrinsic_dimension_pca(const double* x, size_t n, size_t d,
                                           double target_energy = 0.95);

/* ============================================================================
 * 3. Subspace principal angles and Grassmann distance.
 * ========================================================================== */

struct PrincipalAngles {
    bool valid = false;
    std::string nodata;
    size_t dim = 0;       // ambient dimension d
    size_t k1 = 0, k2 = 0;
    size_t k = 0;         // min(k1, k2)
    /* Length k; cosines descending in [0, 1]. */
    std::vector<double> cosines;
    /* Length k; angles ascending in [0, pi/2] radians. */
    std::vector<double> angles;
    double grassmann_distance = 0.0;    // sqrt(sum_i theta_i^2)
    double max_principal_angle = 0.0;   // largest angle (smallest cosine)
    double chordal_distance = 0.0;      // sqrt(sum_i sin^2 theta_i)
};

/* Modified Gram-Schmidt with reorthogonalization on the k columns of a d x k
 * row-major matrix.  q_out is d x k row-major with orthonormal columns.
 * Fails (false, error = "NODATA:...") on empty/non-finite/dependent input. */
bool orthonormalize_columns(const double* a, size_t d, size_t k,
                            std::vector<double>& q_out,
                            std::string* error = nullptr);

/* Principal angles between the column spaces of Q1 (d x k1 row-major) and Q2
 * (d x k2 row-major), via singular values of Q1^T Q2.  If assume_orthonormal
 * is false the inputs are first orthonormalized with orthonormalize_columns.
 * k = min(k1, k2) angles are reported. */
PrincipalAngles principal_angles(const double* q1, size_t d, size_t k1,
                                 const double* q2, size_t k2,
                                 bool assume_orthonormal = true);

/* ============================================================================
 * 4. Exterior / bivector coupling.
 * ========================================================================== */

struct BivectorCoupling {
    bool valid = false;
    std::string nodata;
    size_t k = 0;
    /* Full k x k row-major skew part S = 0.5*(A - A^T), exactly antisymmetric
     * up to floating point: S_ij = -S_ji and S_ii = 0. */
    std::vector<double> skew;
    /* C(k,2) upper-triangle plane energies in order i=0..k-1, j=i+1..k-1
     * (index = bivector_plane_index(k, i, j)).  For plane (i,j):
     *     energy = 2 * S_ij^2
     * so sum(pairwise_plane_energy) == ||S||_F^2 == skew_frobenius^2. */
    std::vector<double> pairwise_plane_energy;
    double skew_frobenius = 0.0;       // ||0.5*(A - A^T)||_F
    double symmetric_frobenius = 0.0;  // ||0.5*(A + A^T)||_F
    double total_frobenius = 0.0;      // ||A||_F
    double skew_fraction = 0.0;        // ||S||_F / ||A||_F (0 if A == 0)
    double projection_residual = 0.0;  // set by bivector_for_top_k, else 0
};

/* Index of plane (i,j) with 0 <= i < j < k in upper-triangle ordering. */
constexpr size_t bivector_plane_index(size_t k, size_t i, size_t j) noexcept {
    return i * (2 * k - i - 1) / 2 + (j - i - 1);
}

/* `a` is k x k row-major. Fails closed on null/empty/non-finite input. */
BivectorCoupling bivector_coupling(const double* a, size_t k);

/* ============================================================================
 * 5. Layer transport (orthogonal Procrustes), holonomy, subspace drift.
 * ========================================================================== */

/* Optimal orthogonal Procrustes rotation R (k x k row-major) minimizing
 * ||to - from * R||_F for d x k row-major bases:
 *     M = from^T * to = U * Sigma * V^T,   R = U * V^T.
 * Uses deterministic symmetric-Jacobi SVD with orthonormal completion for
 * zero singular values.  No determinant sign correction is applied. */
bool procrustes_rotation(const double* from_basis, const double* to_basis,
                         size_t d, size_t k, std::vector<double>& r_out,
                         std::string* error = nullptr);

struct LayerTransportResult {
    bool valid = false;
    std::string nodata;
    size_t layers = 0;
    size_t dim = 0, k = 0;
    bool closed_loop = true;
    /* Composite transport product R_0 * R_1 * ... in layer order (k x k). */
    std::vector<double> composite_rotation;
    /* Per-step rotations (num_steps x k*k row-major) and their collective
     * rotation angles. */
    std::vector<double> step_rotations;
    std::vector<double> step_angles;
    /* Collective rotation angle of the composite orthogonal transport:
     * for k >= 2, acos((trace(P) - (k-2)) / 2) clamped to [-1,1] (exact
     * single-plane rotation angle); for k == 1, acos(P[0,0]). */
    double holonomy_angle = 0.0;
    double holonomy_frobenius = 0.0;    // ||P - I||_F
    /* Max / mean Grassmann distance between consecutive layer subspaces
     * (including the closing leg when closed_loop is true). */
    double subspace_drift = 0.0;
    double mean_subspace_drift = 0.0;
    /* Max over steps of ||to - from * R||_F / sqrt(k). */
    double procrustes_residual = 0.0;
};

/* `bases` is contiguous L blocks, each a d x k row-major orthonormal basis:
 * element (layer l, row i, col j) at bases[(l*d + i)*k + j].
 * closed_loop adds the closing transition from layer L-1 back to layer 0; the
 * composite around the loop is then R_0 R_1 ... R_{L-1}.  For open paths the
 * product runs over the L-1 consecutive transitions. */
LayerTransportResult layer_transport_holonomy(const double* bases, size_t layers,
                                              size_t d, size_t k,
                                              bool closed_loop = true);

/* ============================================================================
 * 6. Causal cone / transitive reachability.
 * ========================================================================== */

/* `adj` is n x n row-major.  A directed edge i -> j exists when
 * adj[i*n + j] > 0.0 (positive coupling; zero/negative entries are non-edges,
 * non-finite entries fail closed).  out_reachable is assigned n bytes, 1 for
 * every node reachable from any seed including the seed(s) themselves.
 * `seed >= n` / `seed_count == 0` / n > kMaxCausalNodes fail closed (returns
 * false and clears out_reachable). */
bool causal_cone(const double* adj, size_t n, size_t seed,
                 std::vector<uint8_t>& out_reachable);
bool causal_cone(const double* adj, size_t n, const size_t* seeds,
                 size_t seed_count, std::vector<uint8_t>& out_reachable);
inline bool causal_cone(const double* adj, size_t n,
                        const std::vector<size_t>& seeds,
                        std::vector<uint8_t>& out_reachable) {
    return causal_cone(adj, n, seeds.data(), seeds.size(), out_reachable);
}

/* ============================================================================
 * 7. DOF budget: active vs gauge/read-null energy.
 * ========================================================================== */

struct DofBudget {
    bool valid = false;
    std::string nodata;
    size_t samples = 0;
    size_t ambient_dim = 0;
    size_t readout_dim = 0;
    size_t active_dim = 0;       // rank of row-space(W)
    double total_variance = 0.0; // trace of centered X covariance
    double active_variance = 0.0;   // energy of X in row-space(W)
    double gauge_variance = 0.0;    // energy of X in orthogonal complement
    double active_fraction = 0.0;
    double gauge_fraction = 0.0;
    double effective_rank = 0.0; // spectral entropy effective rank of X
    /* Descending eigenvalues of centered X covariance (population, 1/n). */
    std::vector<double> covariance_eigenvalues;
};

/* `x` is n x d_act row-major; `w` is d_out x d_act row-major (each row is a
 * readout / unembedding direction).  X is column-centered.  row-space(W) is
 * built by deterministic modified Gram-Schmidt of W's rows (dependent and
 * zero rows are skipped, so d_out may exceed d_act).  Active energy is
 * ||Xc * Q||_F^2 / n for an orthonormal column basis Q of row-space(W);
 * gauge energy is total - active. */
DofBudget compute_dof_budget(const double* x, size_t n, size_t d_act,
                             const double* w, size_t d_out);

/* ============================================================================
 * 8. Forensic top-k direction / plane lens.
 * ========================================================================== */

struct TopKGeometry {
    bool valid = false;
    std::string nodata;
    size_t k = 0;             // directions returned (k <= min(requested, d))
    size_t ambient_dim = 0;
    double total_variance = 0.0;
    double explained_energy = 0.0;    // top-k variance fraction
    double projection_residual = 0.0; // 1 - explained_energy (0 if no variance)
    /* d x k row-major orthonormal principal directions as columns, ordered by
     * decreasing covariance eigenvalue. */
    std::vector<double> directions;
    /* k descending covariance eigenvalues; zero-padded past the data rank. */
    std::vector<double> eigenvalues;
};

/* Select top-k principal directions (k default 12; k must be in [1, d] and
 * <= kMaxTopKDirections; ambient d > kMaxJacobiDim requires n <=
 * kMaxJacobiDim).  k=12 is a mathematical forensic lens, not spacetime. */
TopKGeometry select_top_k_directions(const double* x, size_t n, size_t d,
                                     uint32_t k = kForensicLensK,
                                     bool center = true);

struct TopKBivector {
    bool valid = false;
    std::string nodata;
    size_t k = 0;
    size_t ambient_dim = 0;
    std::vector<double> directions;           // d x k row-major
    std::vector<double> pairwise_plane_energy; // C(k,2), order as bivector
    BivectorCoupling coupling;                // coupling of Q^T A Q
    double explained_energy = 0.0;            // data top-k variance fraction
    double projection_residual = 0.0;         // data residual 1 - explained
    /* ||A - Q (Q^T A Q) Q^T||_F / ||A||_F (0 if ||A||_F == 0). */
    double operator_residual = 0.0;
};

/* Project a d x d operator A onto the top-k principal directions of X
 * (n x d), then compute the bivector coupling of the projected k x k operator
 * Q^T A Q.  The pairwise plane energies correspond one-to-one with the
 * upper-triangle pairs of the selected directions.  `op_dim` must equal d.
 * k=12 (default) yields C(12,2)=66 planes as a mathematical lens; arbitrary
 * k is supported.  Fails closed on non-finite inputs or dimension mismatch. */
TopKBivector bivector_for_top_k(const double* x, size_t n, size_t d,
                                const double* op, size_t op_dim,
                                uint32_t k = kForensicLensK,
                                bool center = true);

/* ============================================================================
 * 9. Aggregated hidden-state probe and per-layer stack analyzer.
 * ========================================================================== */

/* One deterministic call over an n x d hidden-state / activation matrix that
 * runs every real-DOF estimator in this module and preserves each estimator's
 * typed absence independently.  knobs:
 *   - forensic_k: top-k lens size (default 12, a labeled forensic lens only)
 *   - intrinsic_k: k-NN parameter for the MLE estimator
 *   - max_intrinsic_points: deterministic stride cap for point-cloud estimators
 *   - pca_target_energy: PCA-threshold target
 *   - center / include_spectrum / rank_rel_tol / max_sweeps: spectral options
 *   - closed_loop: whether the layer-stack transport closes the cycle
 * No external dependency and no model-specific type: any caller that owns a
 * row-major activation block can hand it over. */
struct GeometryProbeConfig {
    uint32_t forensic_k = kForensicLensK;
    uint32_t intrinsic_k = 10;
    size_t max_intrinsic_points = kDefaultMaxPoints;
    double pca_target_energy = 0.95;
    bool center = true;
    bool include_spectrum = true;
    double rank_rel_tol = 1e-10;
    uint32_t max_sweeps = 100;
    bool closed_loop = true;
};

struct GeometryProbe {
    bool valid = false;
    std::string nodata;          // set only when the probe itself cannot run
    size_t samples = 0;
    size_t ambient_dim = 0;
    /* Spectral / effective dimension (core: probe.valid follows this). */
    SpectralSummary spectral;
    /* Intrinsic-dimension estimators; each keeps its own valid/nodata. */
    IntrinsicDimensionResult twonn;
    IntrinsicDimensionResult mle;
    IntrinsicDimensionResult correlation;
    PcaDimensionResult pca;
    /* Forensic top-k lens.  Requires 1 <= forensic_k <= ambient_dim and
     * forensic_k <= kMaxTopKDirections; otherwise this stays invalid with
     * NODATA:k-out-of-range (the probe itself remains valid). */
    TopKGeometry forensic;
    /* Deterministic reducer over the valid intrinsic estimates (median);
     * intrinsic_nodata is set and the value stays 0 when none are valid. */
    double effective_dim = 0.0;  // spectral effective rank
    double intrinsic_dim = 0.0;  // median of valid intrinsic estimates
    size_t intrinsic_estimators_used = 0;
    std::string intrinsic_nodata;
};

GeometryProbe probe_hidden_states(const double* x, size_t n, size_t d,
                                  const GeometryProbeConfig* cfg = nullptr);

/* Float32 convenience overload for model / benchmark hidden states: converts
 * to double (bounds-checked) and calls the double probe.  Fails closed with
 * NODATA:non-finite-input / NODATA:input-too-large on the conversion. */
GeometryProbe probe_hidden_states_f32(const float* x, size_t n, size_t d,
                                      const GeometryProbeConfig* cfg = nullptr);

struct LayerGeometryProbe {
    size_t layer = 0;
    GeometryProbe probe;
    /* Subspace drift against the previous layer's forensic subspace.  Layer 0
     * has no predecessor: drift_valid == false, NODATA:no-previous-layer. */
    bool drift_valid = false;
    std::string drift_nodata;
    double grassmann_drift = 0.0;
    double max_principal_angle = 0.0;
};

struct HiddenStackGeometry {
    bool valid = false;
    std::string nodata;
    size_t layers = 0;
    size_t samples = 0;
    size_t ambient_dim = 0;
    std::vector<LayerGeometryProbe> per_layer;
    /* Closed-loop Procrustes transport holonomy over the per-layer forensic
     * bases (has its own valid/nodata; k == forensic_k). */
    LayerTransportResult holonomy;
    /* Open-chain consecutive-layer drift (layers - 1 steps, no closing leg). */
    double mean_layer_drift = 0.0;
    double max_layer_drift = 0.0;
};

/* `hidden` is `layers` contiguous n x d row-major blocks (layer l block starts
 * at hidden + l*n*d).  The stack is valid only when every layer probe is valid;
 * `holonomy` is filled independently and fails closed when the forensic lens is
 * unavailable (for example forensic_k > ambient_dim).  A single layer is a
 * valid stack with a one-step closed loop (holonomy is the identity). */
HiddenStackGeometry analyze_hidden_layer_stack(const double* hidden,
                                              size_t layers, size_t n, size_t d,
                                              const GeometryProbeConfig* cfg = nullptr);

/* Float32 convenience overload of the stack analyzer (same fail-closed rules). */
HiddenStackGeometry analyze_hidden_layer_stack_f32(const float* hidden,
                                                  size_t layers, size_t n, size_t d,
                                                  const GeometryProbeConfig* cfg = nullptr);

} // namespace cyber::geometry
