#pragma once

/* ============================================================================
 * E08 - Information-geometric Fisher-Rao natural gradient + active-inference
 *       Control Barrier Function (CBF) quadratic-program self-tuner.
 *
 * Plan 31 Wave 12, lane P31-L12.2 (CW_31_28, Appendix D.3).
 *
 * Classical CPU mathematics only: a Riemannian natural gradient on a
 * finite-dimensional statistical manifold plus a convex QP safety filter.
 * NO quantum speedup is claimed.
 *
 * The safety filter solves
 *
 *   u* = argmin_{u in R^p}  1/2 (u - u_nat)^T F (u - u_nat)
 *        subject to        grad h_k^T u + gamma_k h_k >= 0   (k = 1..M)
 *                          u^T F u <= delta^2               (KL trust region)
 *
 *   u_nat = -eta F^{-1} grad G
 *
 * where F = (1/N) sum_t J_t J_t^T + lambda I is the damped empirical Fisher
 * metric (symmetric positive definite by construction) and G is the
 * active-inference Expected Free Energy.  Working in the whitened coordinates
 * v = L^T u (F = L L^T) turns the Fisher metric into the identity, so the QP is
 * an Euclidean projection onto the intersection of halfspaces and a ball.
 *
 * Every honesty / hardware floor of Plan 31 is h_k(theta) >= 0.  For affine
 * (or concave) floors the CBF row is exact, so the forward-invariance theorem
 *
 *   h_k(theta + u*) >= (1 - gamma_k) h_k(theta) >= 0
 *
 * holds by construction even under adversarial gradients.  For non-affine
 * barriers the caller's true h is re-checked at theta + u* and the step is
 * backtracked; if no scale satisfies the invariant the step fails closed to
 * exactly u = 0.
 *
 * Everything here is a mathematical index / invariant / control structure.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <limits>

namespace cyber::frontier {

/* Plan 31 E08 dimensions: p <= 64 tunables, M <= 32 continuous floors. */
inline constexpr uint32_t kMaxTunables       = 64;
inline constexpr uint32_t kMaxCbfConstraints = 32;
inline constexpr uint32_t kInvalidIndex      = std::numeric_limits<uint32_t>::max();

/* ----------------------------------------------------------------------------
 * Tuner state (Plan 31 Appendix D.3 layout, extended with per-floor gammas).
 *
 * `theta` is the current value of the non-floor tunables, `grad_efe` is
 * grad_theta G, `fisher` is the damped empirical Fisher metric F (row-major,
 * p x p), `chol_L` caches its lower Cholesky factor, `cbf_h[k]` is h_k(theta),
 * `cbf_grad[k*p + i]` is d h_k / d theta_i and `cbf_gamma[k]` is gamma_k in
 * (0, 1].  The trust region is u^T F u <= kl_trust_radius^2.
 * -------------------------------------------------------------------------- */
struct alignas(64) FisherCbfState {
    uint32_t p             = 0;
    uint32_t m_constraints = 0;

    alignas(32) double theta[kMaxTunables]{};
    alignas(32) double grad_efe[kMaxTunables]{};
    alignas(32) double fisher[kMaxTunables * kMaxTunables]{};  /* SPD metric (32 KB) */
    alignas(32) double chol_L[kMaxTunables * kMaxTunables]{};  /* Cholesky factor  */
    alignas(32) double cbf_h[kMaxCbfConstraints]{};            /* h_k(theta) >= 0  */
    alignas(32) double cbf_grad[kMaxCbfConstraints * kMaxTunables]{}; /* Jacobian  */
    alignas(32) double cbf_gamma[kMaxCbfConstraints]{};        /* gamma_k in (0,1] */

    double kl_trust_radius = 0.05;
};

/* ----------------------------------------------------------------------------
 * Damped empirical Fisher metric
 *   F = (1/N) sum_{t=1..N} J_t J_t^T + lambda I,   J_t = grad log p_theta(o_t).
 * `jacobian_samples` is N x p row-major, `fisher_out` is p x p row-major.
 * Returns false for null pointers, p outside (0, kMaxTunables] or lambda <= 0.
 * -------------------------------------------------------------------------- */
bool build_damped_fisher(const double* jacobian_samples, uint32_t n_samples, uint32_t p,
                         double lambda, double* fisher_out) noexcept;

/* ----------------------------------------------------------------------------
 * Active-inference Expected Free Energy and its gradient.
 *
 * Gaussian surrogate used by the tuner:
 *   pragmatic risk  = 1/2 (theta - mu_pref)^T P (theta - mu_pref)
 *   epistemic value = kappa * 1/2 log(1 + ||theta||^2 / s0^2)
 *   G(theta)        = pragmatic risk + epistemic value
 * `precision` P is the p x p row-major inverse covariance, `epistemic_scale`
 * is s0 > 0.  The epistemic term is the differential entropy of a Gaussian
 * belief with a bounded, log-det state-dependent covariance; it is a smooth
 * surrogate for E_q[H(p(o|s))], not a claim about a particular generative model.
 * -------------------------------------------------------------------------- */
struct EfeValue {
    double value = 0.0;                        /* G(theta)      */
    alignas(32) double grad[kMaxTunables]{};   /* grad_theta G  */
};

EfeValue expected_free_energy_gradient(const double* theta, const double* mu_pref,
                                       const double* precision, double epistemic_weight,
                                       double epistemic_scale, uint32_t p) noexcept;

/* ----------------------------------------------------------------------------
 * Lower Cholesky factorisation A = L L^T (A symmetric positive definite,
 * row-major n x n, L lower-triangular row-major).
 *
 * cholesky_avx2 is the blocked AVX2 hot path: four rows are updated at once
 * with _mm256_fmadd_pd over contiguous k-blocks.  cholesky_scalar is the
 * independent long-double oracle.  Both return false when A is not SPD.
 * -------------------------------------------------------------------------- */
bool cholesky_scalar(const double* a, uint32_t n, double* l_out) noexcept;
bool cholesky_avx2(const double* a, uint32_t n, double* l_out) noexcept;

/* ----------------------------------------------------------------------------
 * Fisher-metric CBF-QP result.
 * -------------------------------------------------------------------------- */
struct CbfQpResult {
    alignas(32) double u[kMaxTunables]{};     /* safe step u*                  */
    alignas(32) double v[kMaxTunables]{};     /* whitened step L^T u*          */
    alignas(32) double u_nat[kMaxTunables]{}; /* unfiltered natural gradient   */
    alignas(32) double mu[kMaxCbfConstraints]{}; /* halfspace duals (>= 0)     */
    double nu          = 0.0;                 /* trust-region dual (>= 0)      */
    double objective   = 0.0;                 /* 1/2 (u-u_nat)^T F (u-u_nat)    */
    double trust_metric = 0.0;                /* u^T F u                       */
    double kkt_residual = 0.0;                /* long-double KKT residual      */
    double step_scale   = 1.0;                /* backtracking scale applied    */
    uint32_t iterations = 0;
    bool feasible      = false;              /* halfspaces + trust satisfied  */
    bool trust_active  = false;
    bool fail_closed   = false;              /* returned exactly u = 0        */
    bool backtracked   = false;              /* forward-invariance backtrack  */
};

/* ----------------------------------------------------------------------------
 * Solve the Fisher-metric CBF-QP above.  Requires state.p in (0, kMaxTunables],
 * state.m_constraints <= kMaxCbfConstraints and a positive-definite F.  On
 * infeasibility (empty halfspace / trust intersection or a singular metric)
 * the result is exactly u = 0 with fail_closed = true.
 * -------------------------------------------------------------------------- */
CbfQpResult solve_fisher_cbf_qp(const FisherCbfState& state, double eta) noexcept;

/* ----------------------------------------------------------------------------
 * Independent long-double KKT residual verifier for the QP:
 *   primal feasibility        grad h_k^T u + gamma_k h_k >= 0, h_k >= 0,
 *                             u^T F u <= delta^2
 *   dual feasibility          mu_k >= 0, nu >= 0
 *   complementary slackness   mu_k (grad h_k^T u + gamma_k h_k) = 0,
 *                             nu (u^T F u - delta^2) = 0
 *   stationarity              F(u - u_nat) - sum_k mu_k grad h_k + nu F u = 0
 * `total` is the max of all four component residuals.
 * -------------------------------------------------------------------------- */
struct KktResiduals {
    double stationarity    = 0.0;
    double primal          = 0.0;
    double dual            = 0.0;
    double complementarity = 0.0;
    double total           = 0.0;
};

KktResiduals kkt_residuals_ld(const FisherCbfState& state, const CbfQpResult& result) noexcept;

/* ----------------------------------------------------------------------------
 * True barrier h_k(theta), supplied by the caller (k in [0, m_constraints)).
 * Affine floors h_k(theta) = offset_k + a_k^T theta are exact; anything else is
 * re-checked numerically.
 * -------------------------------------------------------------------------- */
using BarrierFn = double (*)(void* ctx, const double* theta, uint32_t p, uint32_t k);

struct ForwardInvarianceReport {
    bool holds                = false;
    uint32_t violations       = 0;
    uint32_t first_violation  = kInvalidIndex;
    double min_h_now          = 0.0;
    double min_h_next         = 0.0;
    double worst_margin       = 0.0; /* min_k h_k(theta+u) - (1-gamma_k) h_k(theta) */
};

/* Verifies h_k(theta + u) >= (1 - gamma_k) h_k(theta) >= 0 for every k using
 * the caller's true barrier function (not the CBF linearisation). */
ForwardInvarianceReport check_forward_invariance(const double* theta, const double* u,
                                                 uint32_t p, const FisherCbfState& state,
                                                 BarrierFn h_fn, void* ctx) noexcept;

/* Solves the QP, then verifies the true barriers at theta + u* and backtracks
 * the step (halving) until forward invariance holds.  If no positive scale
 * satisfies the invariant the result is exactly u = 0 with fail_closed = true. */
CbfQpResult safe_fisher_step(const FisherCbfState& state, double eta,
                             BarrierFn h_fn, void* ctx) noexcept;

} // namespace cyber::frontier
