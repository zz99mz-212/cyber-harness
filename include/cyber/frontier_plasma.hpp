#pragma once

/* ============================================================================
 * E04 - Vlasov-Debye plasma-screened context field, Landau echo damper,
 *       Boris-pusher trajectory step and Tokamak q(r) swarm confinement.
 *
 * Plan 31 §6 (E04), Appendix C.4, cut-wire CW_31_24. Lane P31-L11.5.
 *
 * All four mechanisms are deterministic classical CPU algorithms:
 *
 * 1. Debye-screened context potential.  The context graph Laplacian L_ctx is
 *    screened by the Debye wavenumber kappa_D and solved for the potential
 *    Phi against a source density rho:
 *
 *        (L_ctx + kappa_D^2 I) Phi = rho
 *
 *    with a bounded AVX2 conjugate-gradient iteration (k_cg <= 16).  The
 *    operator is symmetric positive definite for kappa_D > 0, so CG is
 *    admissible; convergence is checked against ||r|| <= tol * ||b||, never
 *    assumed.  The scalar path is a double-accumulating oracle.
 *
 * 2. Landau damping of echo / compaction waves.  Velocity-resonant segments
 *    are damped with
 *
 *        w_damp(u) = exp(gamma_L(k_u) * dt)
 *        gamma_L(k) = -sqrt(pi/8) * omega_p / (k lambda_D)^3
 *                     * exp(-1/(2 (k lambda_D)^2) - 3/2)
 *
 *    gamma_L is negative for k > 0, so w_damp < 1 for dt > 0: oscillating
 *    re-injected context decays while fresh tool output (never fed through
 *    this path) is untouched.
 *
 * 3. Boris pusher.  The classic volume-preserving split
 *
 *        v- = v + (q/m) E dt/2
 *        t  = (q/m) B dt/2,  s = 2t / (1 + |t|^2)
 *        v' = v- + v- x t
 *        v+ = v- + v' x s
 *        v  = v+ + (q/m) E dt/2,   x = x + v dt
 *
 *    The magnetic sub-step is an exact rotation, so the velocity map has unit
 *    Jacobian determinant (phase-space volume is preserved).
 *
 * 4. Tokamak safety factor and admission gate.  Kruskal-Shafranov confinement
 *    with minor radius r, major radius R0 and toroidal / poloidal fields:
 *
 *        q(r) = r B_phi / (R0 B_theta) > 1.25
 *        B_phi   = seals_per_min * mem_headroom / target_bytes
 *        B_theta = |E_wait| / L_max + alpha_psi PSI_some + alpha_429 r_429
 *
 *    The gate fails closed with NODATA:memory-unmeasured when /proc memory
 *    inputs are absent - an unmeasured machine is never admitted.
 *
 * No physical plasma is simulated and no quantum claim is made; these are
 * classical invariants used as context / admission controls.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier {

/* Hard CG budget from Plan 31 E04: k_cg <= 16. */
inline constexpr uint32_t kMaxCgIterations = 16;

/* Kruskal-Shafranov admission margin from Plan 31 E04. */
inline constexpr double kTokamakSafetyMargin = 1.25;

/* Runtime AVX2+FMA attestation (CPUID + OS YMM state).  Every AVX2 entry
 * point is only legal when this is true; callers fall back to the scalar
 * oracle otherwise. */
bool plasma_avx2_available() noexcept;

/* ------------------------------------------------------------------------- */
/* 1. Debye-screened context potential: (L + kappa_D^2 I) Phi = rho          */
/* ------------------------------------------------------------------------- */

/* One undirected context-graph edge with a non-negative coupling weight. */
struct DebyeEdge {
    uint32_t i{0};
    uint32_t j{0};
    float    weight{1.0f};
};

/* Sparse symmetric operator A = L + kappa_D^2 I in CSR form.  `values` holds
 * the off-diagonal Laplacian entries (-w_ij); `diag` holds
 * kappa_D^2 + sum_j w_ij. */
struct DebyeOperator {
    uint32_t              n{0};
    float                 kappa_sq{0.0f};
    std::vector<uint32_t> row_ptr; // n + 1
    std::vector<int32_t>  col_idx; // nnz
    std::vector<float>    values;  // nnz
    std::vector<float>    diag;    // n

    uint32_t nnz() const noexcept { return static_cast<uint32_t>(values.size()); }

    /* Structural + symmetry validation.  Symmetric up to 1e-6 relative. */
    bool valid() const noexcept;

    void apply_scalar(const float* x, float* y) const noexcept;
    void apply_avx2(const float* x, float* y) const noexcept;
    void apply(const float* x, float* y, bool use_avx2) const noexcept;

    /* Dense row-major double copy for an independent Cholesky oracle. */
    std::vector<double> dense_double() const;
};

struct DebyeBuild {
    DebyeOperator op;
    bool          ok{false};
    std::string   reason; // "OK" | "NODATA:<reason>"
};

/* Build (L + kappa_D^2 I) from an undirected edge list.  Duplicate edges are
 * summed; self edges contribute to the diagonal only.  kappa_D must be finite
 * and > 0, otherwise NODATA:kappa-unmeasured. */
DebyeBuild make_debye_operator(uint32_t n, double kappa_D,
                               const std::vector<DebyeEdge>& edges);

struct DebyeCgConfig {
    uint32_t max_iterations{kMaxCgIterations}; // clamped to kMaxCgIterations
    double   tolerance{1e-6};                  // relative residual
    bool     use_avx2{true};                   // honoured only if attested
};

struct DebyeCgResult {
    std::vector<float> phi;
    uint32_t           iterations{0};
    double             residual_l2{0.0};
    double             relative_residual{0.0};
    bool               converged{false};
    bool               used_avx2{false};
    std::string        reason; // "CONVERGED" | "NODATA:<reason>"
};

/* Bounded AVX2 CG solve.  Never reports convergence it did not measure. */
DebyeCgResult debye_cg_solve(const DebyeOperator&          op,
                             const std::vector<float>&     rho,
                             const DebyeCgConfig&          cfg = {});

/* ------------------------------------------------------------------------- */
/* 2. Landau echo damping                                                     */
/* ------------------------------------------------------------------------- */

struct LandauDamping {
    double      gamma_L{0.0};
    double      weight{0.0}; // exp(gamma_L * dt)
    bool        ok{false};
    std::string reason; // "OK" | "NODATA:<reason>"
};

/* gamma_L(k) and w = exp(gamma_L dt).  Requires k > 0, lambda_D > 0,
 * omega_p > 0, dt >= 0 (all finite). */
LandauDamping landau_echo_damping(double k, double lambda_D, double omega_p,
                                  double dt);

/* ------------------------------------------------------------------------- */
/* 3. Boris pusher                                                           */
/* ------------------------------------------------------------------------- */

struct BorisState {
    double x[3]{0.0, 0.0, 0.0};
    double v[3]{0.0, 0.0, 0.0};
};

/* One volume-preserving Boris step.  Returns false on non-finite input or
 * dt <= 0 (state untouched). */
bool boris_push(BorisState& state, double q_over_m, const double E[3],
                const double B[3], double dt) noexcept;

/* ------------------------------------------------------------------------- */
/* 4. Tokamak q(r) confinement                                               */
/* ------------------------------------------------------------------------- */

struct TokamakInputs {
    bool   mem_measured{false};             // /proc RSS + MemAvailable present?
    double active_lanes{0.0};
    double max_lanes{24.0};
    double seals_per_min{0.0};
    double mem_headroom_bytes{0.0};
    double mem_target_bytes{2147483648.0};  // 2 GiB
    double wait_edges{0.0};
    double psi_some{0.0};
    double err_429_rate{0.0};
    double alpha_psi{2.0};
    double alpha_429{3.0};
    double major_radius_R0{1.0};
};

struct TokamakSafetyFactor {
    double      q{0.0};
    bool        ok{false};
    std::string reason; // "OK" | "NODATA:<reason>"
};

/* q(r) = r B_phi / (R0 B_theta).  Requires r >= 0, R0 > 0, B_phi >= 0,
 * B_theta >= 0 (all finite).  B_theta == 0 gives q = +inf (no perturbation). */
TokamakSafetyFactor tokamak_safety_factor(double r, double B_phi,
                                          double B_theta, double R0);

struct TokamakVerdict {
    double      q_safety{0.0};
    bool        admit_allowed{false};
    std::string reason; // "CONFINED" | "THROTTLE:..." | "NODATA:<reason>"
};

/* Fail-closed admission gate: q > kTokamakSafetyMargin. */
TokamakVerdict evaluate_tokamak_confinement(const TokamakInputs& in);

} // namespace cyber::frontier
