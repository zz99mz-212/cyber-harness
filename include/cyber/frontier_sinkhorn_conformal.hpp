#pragma once

/* ============================================================================
 * E10 - Entropic optimal transport with distribution-free conformal risk
 *       control.  Plan 31 §6 E10, Appendix D.3, lane P31-L12.4 (CW_31_30).
 *
 * Classical CPU mathematics only: log-domain Sinkhorn-Knopp matrix scaling
 * plus split / adaptive conformal prediction.  NO quantum speedup is claimed.
 *
 * ----------------------------------------------------------------------------
 * 1. Adaptive Conformal Inference (ACI)
 * ----------------------------------------------------------------------------
 * One-sided upper prediction interval for a nonconformity score
 *
 *     s_t = max(0, y_t - y_hat_t).
 *
 * With a sliding calibration window of n residuals the conformal quantile is
 * the order statistic at rank ceil((n+1)(1-alpha)) (0 while the window is
 * empty):
 *
 *     q_hat(alpha) = s_(ceil((n+1)(1-alpha))).
 *
 * Finite-sample statement: for exchangeable calibration+test scores,
 *
 *     P(y_obs > y_hat + q_hat) <= alpha
 *
 * for ANY data distribution and ANY window size n (split conformal, Vovk et
 * al.; the ceiling rank is what makes the bound one-sided and non-asymptotic).
 * Under arbitrary non-stationarity the level is adapted by
 *
 *   alpha_{t+1} = clip(alpha_t + eta (alpha_target - 1{viol_t}), a_min, a_max)
 *
 * which controls the long-run violation rate,
 *
 *   |(1/T) sum_{t<=T} viol_t - alpha_target| <= O(1/(eta T)) + O(a_min)
 *
 * (Gibbs & Candes 2021, Adaptive Conformal Inference).  These are statements
 * about the algorithm; coverage on real dispatch data is NODATA until a
 * receipt measures it.
 *
 * ----------------------------------------------------------------------------
 * 2. Log-domain unbalanced Sinkhorn-Knopp
 * ----------------------------------------------------------------------------
 * Cost matrix C in (R+ u {+inf})^{n x m}:
 *
 *   C_ij = w_L (L_ij + q^L_ij) + w_V (V_ij + q^V_ij) + w_T dTheta_ij
 *        + w_C c^tok_ij + w_P 1{prefix_miss_ij},
 *   C_ij = +inf   on a hard-floor violation (context over budget, AST lock,
 *                 VRAM floor, ...).
 *
 * Solve the KL-unbalanced entropic OT problem
 *
 *   min_{P>=0} <C,P> + eps KL(P||1) + tau KL(P1||a) + tau KL(P^T1||b),
 *   KL(x||y) = sum x log(x/y) - x + y,
 *
 * with unbalanced relaxation rho = tau/(tau+eps) in (0,1] (rho -> 1 as
 * tau -> inf, the balanced limit).  The dual is
 *
 *   D(f,g) = -eps sum_ij (e^{(f_i+g_j-C_ij)/eps} - 1)
 *            - tau sum_i a_i (e^{-f_i/tau} - 1)
 *            - tau sum_j b_j (e^{-g_j/tau} - 1),
 *
 * maximised by the overflow-free log-domain updates
 *
 *   f_i <- rho (eps log a_i - eps lse_j((g_j - C_ij)/eps))
 *   g_j <- rho (eps log b_j - eps lse_i((f_i - C_ij)/eps))
 *
 * where lse is max-shifted, so +inf costs and huge magnitudes never overflow.
 * Deterministic Birkhoff-style rounding then extracts an integral dispatch
 * plan (each task at most one slot, each slot at most its capacity, +inf
 * slots never assigned, overload shed as NODATA:capacity-shed).  The returned
 * primal-dual gap
 *
 *   Delta_PD = F(P) - D(f,g) >= 0,    F = primal objective at P,
 *
 * certifies convergence: Delta_PD -> 0 at the fixed point and is >= 0 for
 * every iterate (weak duality).
 *
 * Everything here is a mathematical index / invariant / control structure.
 * ========================================================================== */

#include <cstdint>
#include <limits>
#include <vector>

namespace cyber::frontier {

/* Plan 31 E10 dimensions: n <= 64 tasks, m <= 32 resource slots. */
inline constexpr uint32_t kMaxSinkhornTasks = 64;
inline constexpr uint32_t kMaxSinkhornSlots = 32;
inline constexpr int32_t  kShedSlot         = -1;
inline constexpr float    kInfiniteCost     = std::numeric_limits<float>::infinity();

/* ==========================================================================
 * Adaptive Conformal Inference
 * ======================================================================== */

struct AciConfig {
    double   alpha_target = 0.05;
    double   eta          = 0.01;  /* ACI step size */
    double   alpha_min    = 1e-3;
    double   alpha_max    = 0.5;
    uint32_t window       = 200;   /* calibration window n */
    /* Ablation only (CW_31_10 cut-wire): force q_hat = 0, i.e. remove the
     * conformal cushion and keep only the point prediction. */
    bool     force_q_zero = false;
};

struct AciState {
    AciConfig          cfg{};
    std::vector<double> residuals{}; /* ring buffer, capacity cfg.window */
    uint32_t           head  = 0;
    uint32_t           count = 0;
    double             alpha = 0.05; /* current working level alpha_t */
    double             q_hat = 0.0;  /* last reported quantile */
    uint64_t           steps = 0;
    uint64_t           violations = 0;
};

/* One ACI step: q_hat and alpha used for the decision, then alpha_{t+1}. */
struct AciStep {
    double q_hat      = 0.0;
    double alpha_used = 0.05;
    double alpha_next = 0.05;
    bool   violation  = false;
};

/* Initialises the state: alpha = alpha_target, empty window. */
void aci_init(AciState& state, const AciConfig& cfg);

/* Conformal quantile of the current window at state.alpha (0 if the window is
 * empty; +inf if the required rank exceeds the window, which is the honest
 * conservative value when alpha < 1/(n+1)).  force_q_zero returns 0. */
double aci_quantile(const AciState& state) noexcept;

/* Observe one prediction/outcome pair: q_hat from the pre-update window,
 * violation = y_obs > y_hat + q_hat, window push, alpha update. */
AciStep aci_step(AciState& state, double y_hat, double y_obs) noexcept;

/* Fraction of violations over all observed steps (0 when no step). */
double aci_violation_rate(const AciState& state) noexcept;

/* ==========================================================================
 * Conformalized cost matrix
 * ======================================================================== */

/* Optional per-entry components, all n_tasks x m_slots row-major.  A null
 * pointer disables that component.  `hard_floor` is a uint8 mask: any non-zero
 * entry makes C_ij = +inf. */
struct ConformalCostSpec {
    uint32_t n_tasks = 0;
    uint32_t m_slots = 0;

    const float* latency     = nullptr; /* L_ij  predicted latency          */
    const float* latency_q   = nullptr; /* q^L_ij ACI quantile (optional)    */
    const float* vram        = nullptr; /* V_ij  VRAM pressure              */
    const float* vram_q      = nullptr; /* q^V_ij ACI quantile (optional)    */
    const float* thermal     = nullptr; /* dTheta_ij thermal delta          */
    const float* token_cost  = nullptr; /* c^tok_ij token cost              */
    const float* prefix_miss = nullptr; /* 0/1 prefix-cache miss indicator  */
    const uint8_t* hard_floor = nullptr; /* non-zero => C_ij = +inf         */

    float w_latency = 1.0f;
    float w_vram    = 1.0f;
    float w_thermal = 1.0f;
    float w_token   = 1.0f;
    float w_prefix  = 1.0f;
};

/* C_ij = weighted sum above; +inf on hard floors.  Returns false (and leaves
 * cost_out untouched) for null cost_out, zero dimensions or n*m overflow. */
bool build_conformal_cost(const ConformalCostSpec& spec, float* cost_out) noexcept;

/* ==========================================================================
 * Unbalanced Sinkhorn-Knopp
 * ======================================================================== */

struct SinkhornConfig {
    float    eps       = 0.05f; /* entropic regularisation */
    float    tau       = 2.0f;  /* KL-unbalanced relaxation scale */
    uint32_t max_iters = 100;
    double   tol       = 1e-6;  /* max dual-potential change to stop */
    bool     use_avx2  = true;
};

struct SinkhornProblem {
    uint32_t n_tasks = 0;
    uint32_t m_slots = 0;
    std::vector<float>    cost{};   /* n*m row-major, finite or +inf */
    std::vector<float>    demand{}; /* a_i > 0 */
    std::vector<float>    supply{}; /* b_j > 0 */
    /* Optional slot capacities for rounding.  Empty => max(1, lround(b_j))
     * for b_j > 0 and 0 otherwise. */
    std::vector<uint32_t> slot_capacity{};
    SinkhornConfig        cfg{};
};

struct SinkhornResult {
    std::vector<int32_t> assigned{}; /* n entries; kShedSlot => shed */
    std::vector<float>   f{};        /* task dual potentials */
    std::vector<float>   g{};        /* slot dual potentials */
    std::vector<float>   plan{};     /* P = e^{(f+g-C)/eps}, 0 at +inf */
    double  transport_cost   = 0.0;  /* <C, rounded assignment> */
    double  primal           = 0.0;  /* F(P) */
    double  dual             = 0.0;  /* D(f,g) */
    double  primal_dual_gap  = 0.0;  /* F - D >= 0 */
    double  max_potential_delta = 0.0;
    uint32_t iterations = 0;
    uint32_t assigned_count = 0;
    uint32_t shed_count     = 0;
    bool     converged      = false;
    bool     overflow_free  = true;  /* no NaN/Inf leaked into f,g,plan */
    bool     valid          = false; /* problem accepted */
};

/* Solves the problem, rounds to an integral plan and returns the
 * primal-dual gap certificate.  On an invalid problem (zero dimensions,
 * mismatched buffers) returns a result with valid = false. */
SinkhornResult solve_unbalanced_sinkhorn(const SinkhornProblem& problem);

/* Primal-dual gap Delta_PD = F(P) - D(f,g) for arbitrary dual potentials.
 * Writes the primal and dual values when the pointers are non-null.  The
 * result is >= 0 up to floating-point round-off (weak duality). */
double sinkhorn_primal_dual_gap(const SinkhornProblem& problem, const float* f,
                                const float* g, double* primal_out,
                                double* dual_out) noexcept;

/* ==========================================================================
 * AVX2 Estrin exp / lse with independent scalar oracle
 * ======================================================================== */

/* Scalar degree-5 Estrin evaluation of e^x (same polynomial as the AVX2
 * path, range-reduced by x = k ln2 + r). */
float exp_estrin_scalar(float x) noexcept;

/* 8-lane AVX2 Estrin e^x.  Falls back to exp_estrin_scalar when the TU is not
 * compiled for AVX2+FMA. */
void exp_estrin_avx2(const float* x, float* out, uint32_t n) noexcept;

/* Max-shifted log-sum-exp.  Handles -inf entries and returns +inf if any
 * entry is +inf.  The oracle accumulates in double with std::exp/std::log. */
float lse_row_scalar_oracle(const float* x, uint32_t n) noexcept;
float lse_row_avx2(const float* x, uint32_t n) noexcept;

} // namespace cyber::frontier
