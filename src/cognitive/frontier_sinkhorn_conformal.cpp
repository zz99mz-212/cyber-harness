/* E10 - Entropic optimal transport with distribution-free conformal risk
 * control.  Plan 31 §6 E10, Appendix D.3, lane P31-L12.4 (CW_31_30).
 *
 * Classical CPU mathematics: log-domain unbalanced Sinkhorn-Knopp matrix
 * scaling + split/adaptive conformal prediction.  No quantum speedup is
 * claimed. */

#include "cyber/frontier_sinkhorn_conformal.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <limits>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_SINKHORN_X86_64 1
#endif

namespace cyber::frontier {
namespace {

using u32 = std::uint32_t;
using u64 = std::uint64_t;

constexpr float  kNegInf   = -std::numeric_limits<float>::infinity();
constexpr float  kPosInf   = std::numeric_limits<float>::infinity();
constexpr float  kPotClamp = 1e18f;
constexpr double kExpClampLo = -745.0; /* < log(DBL_MIN) */
constexpr double kExpClampHi = 700.0;  /* < log(DBL_MAX) */

/* Degree-5 Estrin exp kernel shared by the scalar and AVX2 paths.
 * x = k ln2 + r, |r| <= ln2/2,
 * e^r = 1 + r + r^2/2 + r^3/6 + r^4/24 + r^5/120
 * (relative truncation error <= (ln2/2)^6 / 720 ~ 2.4e-6, float-accurate).
 * x is clamped to [-87, 87] so the 2^k exponent field stays in [1, 253] and
 * the power-of-two scaling is exact and overflow-free. */
constexpr float kLn2    = 0.69314718055994530942f;
constexpr float kInvLn2 = 1.44269504088896340736f;
constexpr float kExpLo  = -87.0f;
constexpr float kExpHi  = 87.0f;

inline float exp_estrin_impl(float x) noexcept {
    x = std::min(kExpHi, std::max(kExpLo, x));
    const float k = std::nearbyint(x * kInvLn2);
    const float r = std::fma(-k, kLn2, x);
    const float r2 = r * r;
    const float r4 = r2 * r2;
    const float p01 = std::fma(1.0f, r, 1.0f);                  /* 1 + r        */
    const float p23 = std::fma(1.0f / 6.0f, r, 0.5f);           /* 1/2 + r/6    */
    const float p45 = std::fma(1.0f / 120.0f, r, 1.0f / 24.0f); /* 1/24 + r/120 */
    const float p = std::fma(r4, p45, std::fma(r2, p23, p01));
    return std::ldexp(p, static_cast<int>(k));
}

inline float lse_oracle_impl(const float* x, u32 n) noexcept {
    if (x == nullptr || n == 0) return kNegInf;
    double mx = -std::numeric_limits<double>::infinity();
    for (u32 i = 0; i < n; ++i) {
        const double v = static_cast<double>(x[i]);
        if (v > mx) mx = v;
    }
    if (!std::isfinite(mx)) return static_cast<float>(mx); /* +inf or all -inf */
    double sum = 0.0;
    for (u32 i = 0; i < n; ++i) {
        const double v = static_cast<double>(x[i]);
        if (v == -std::numeric_limits<double>::infinity()) continue;
        sum += std::exp(v - mx);
    }
    if (!(sum > 0.0)) return static_cast<float>(mx);
    return static_cast<float>(mx + std::log(sum));
}

bool sinkhorn_avx2_available() noexcept {
#if defined(CYBER_SINKHORN_X86_64) && (defined(__GNUC__) || defined(__clang__))
    static const bool ok =
        (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
    return ok;
#else
    return false;
#endif
}

#if defined(CYBER_SINKHORN_X86_64)

__attribute__((always_inline, target("avx2,fma")))
inline __m256 exp8(__m256 x) noexcept {
    x = _mm256_max_ps(_mm256_set1_ps(kExpLo), _mm256_min_ps(_mm256_set1_ps(kExpHi), x));
    const __m256 k = _mm256_round_ps(_mm256_mul_ps(x, _mm256_set1_ps(kInvLn2)),
                                    _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC);
    const __m256 r  = _mm256_fnmadd_ps(k, _mm256_set1_ps(kLn2), x);
    const __m256 r2 = _mm256_mul_ps(r, r);
    const __m256 r4 = _mm256_mul_ps(r2, r2);
    const __m256 p01 = _mm256_fmadd_ps(_mm256_set1_ps(1.0f), r, _mm256_set1_ps(1.0f));
    const __m256 p23 = _mm256_fmadd_ps(_mm256_set1_ps(1.0f / 6.0f), r, _mm256_set1_ps(0.5f));
    const __m256 p45 = _mm256_fmadd_ps(_mm256_set1_ps(1.0f / 120.0f), r,
                                      _mm256_set1_ps(1.0f / 24.0f));
    const __m256 p = _mm256_fmadd_ps(r4, p45, _mm256_fmadd_ps(r2, p23, p01));
    const __m256i ki = _mm256_cvtps_epi32(_mm256_add_ps(k, _mm256_set1_ps(127.0f)));
    const __m256 scale = _mm256_castsi256_ps(_mm256_slli_epi32(ki, 23));
    return _mm256_mul_ps(p, scale);
}

__attribute__((always_inline, target("avx2,fma")))
inline float hmax8(__m256 v) noexcept {
    __m128 lo = _mm256_castps256_ps128(v);
    __m128 hi = _mm256_extractf128_ps(v, 1);
    __m128 m = _mm_max_ps(lo, hi);
    m = _mm_max_ps(m, _mm_movehl_ps(m, m));
    m = _mm_max_ss(m, _mm_shuffle_ps(m, m, 1));
    return _mm_cvtss_f32(m);
}

__attribute__((always_inline, target("avx2,fma")))
inline float hsum8(__m256 v) noexcept {
    __m128 lo = _mm256_castps256_ps128(v);
    __m128 hi = _mm256_extractf128_ps(v, 1);
    __m128 s = _mm_add_ps(lo, hi);
    s = _mm_add_ps(s, _mm_movehl_ps(s, s));
    s = _mm_add_ss(s, _mm_shuffle_ps(s, s, 1));
    return _mm_cvtss_f32(s);
}

__attribute__((noinline, target("avx2,fma")))
void exp_estrin_avx2_impl(const float* x, float* out, u32 n) noexcept {
    u32 i = 0;
    for (; i + 8 <= n; i += 8) {
        _mm256_storeu_ps(out + i, exp8(_mm256_loadu_ps(x + i)));
    }
    for (; i < n; ++i) out[i] = exp_estrin_impl(x[i]);
}

__attribute__((noinline, target("avx2,fma")))
float lse_avx2_impl(const float* x, u32 n) noexcept {
    if (x == nullptr || n == 0) return kNegInf;
    __m256 vmax = _mm256_set1_ps(kNegInf);
    u32 i = 0;
    for (; i + 8 <= n; i += 8) {
        vmax = _mm256_max_ps(vmax, _mm256_loadu_ps(x + i));
    }
    float m = hmax8(vmax);
    for (; i < n; ++i) m = std::max(m, x[i]);
    if (!std::isfinite(m)) return m; /* +inf or all -inf */
    const __m256 vm = _mm256_set1_ps(m);
    __m256 vsum = _mm256_setzero_ps();
    i = 0;
    for (; i + 8 <= n; i += 8) {
        vsum = _mm256_add_ps(vsum, exp8(_mm256_sub_ps(_mm256_loadu_ps(x + i), vm)));
    }
    float sum = hsum8(vsum);
    for (; i < n; ++i) sum += exp_estrin_impl(x[i] - m);
    if (!(sum > 0.0f)) return m;
    return m + std::log(sum);
}

#endif /* CYBER_SINKHORN_X86_64 */

inline float lse_dispatch(const float* x, u32 n, bool use_avx2) noexcept {
    if (use_avx2) return lse_row_avx2(x, n);
    return lse_oracle_impl(x, n);
}

inline double clamp_exp_arg(double v) noexcept {
    return std::min(kExpClampHi, std::max(kExpClampLo, v));
}

inline float sanitize_cost(float c) noexcept {
    /* Finite costs pass through; +inf stays infeasible; NaN and -inf are
     * invalid costs and fail safe to infeasible. */
    if (std::isnan(c) || c == kNegInf) return kPosInf;
    return c;
}

inline float clamp_potential(double v) noexcept {
    if (std::isnan(v)) return 0.0f;
    return static_cast<float>(std::min<double>(kPotClamp, std::max<double>(-kPotClamp, v)));
}

} // namespace

/* ==========================================================================
 * AVX2 / scalar kernels
 * ======================================================================== */

float exp_estrin_scalar(float x) noexcept { return exp_estrin_impl(x); }

void exp_estrin_avx2(const float* x, float* out, u32 n) noexcept {
    if (x == nullptr || out == nullptr) return;
#if defined(CYBER_SINKHORN_X86_64)
    if (sinkhorn_avx2_available()) {
        exp_estrin_avx2_impl(x, out, n);
        return;
    }
#endif
    for (u32 i = 0; i < n; ++i) out[i] = exp_estrin_impl(x[i]);
}

float lse_row_scalar_oracle(const float* x, u32 n) noexcept { return lse_oracle_impl(x, n); }

float lse_row_avx2(const float* x, u32 n) noexcept {
#if defined(CYBER_SINKHORN_X86_64)
    if (sinkhorn_avx2_available()) {
        return lse_avx2_impl(x, n);
    }
#endif
    return lse_oracle_impl(x, n);
}

/* ==========================================================================
 * Adaptive Conformal Inference
 * ======================================================================== */

void aci_init(AciState& state, const AciConfig& cfg) {
    state.cfg = cfg;
    state.cfg.window = std::max<u32>(1, cfg.window);
    state.residuals.assign(state.cfg.window, 0.0);
    state.head = 0;
    state.count = 0;
    state.alpha = std::min(state.cfg.alpha_max, std::max(state.cfg.alpha_min, cfg.alpha_target));
    state.q_hat = 0.0;
    state.steps = 0;
    state.violations = 0;
}

double aci_quantile(const AciState& state) noexcept {
    if (state.cfg.force_q_zero) return 0.0;
    const u32 n = state.count;
    if (n == 0) return 0.0;
    std::vector<double> sorted(n);
    const u32 cap = static_cast<u32>(state.residuals.size());
    for (u32 i = 0; i < n; ++i) {
        /* Oldest first: the ring is ordered by insertion age. */
        const u32 idx = (state.head + cap - n + i) % cap;
        sorted[i] = state.residuals[idx];
    }
    std::sort(sorted.begin(), sorted.end());
    const double alpha = std::min(1.0, std::max(0.0, state.alpha));
    const double rank = std::ceil((static_cast<double>(n) + 1.0) * (1.0 - alpha));
    if (!(rank >= 1.0)) return sorted[0];
    if (rank > static_cast<double>(n)) return std::numeric_limits<double>::infinity();
    return sorted[static_cast<size_t>(rank) - 1];
}

AciStep aci_step(AciState& state, double y_hat, double y_obs) noexcept {
    AciStep step;
    step.alpha_used = state.alpha;
    step.q_hat = aci_quantile(state);
    step.violation = y_obs > y_hat + step.q_hat;

    /* Push the nonconformity residual into the sliding window. */
    const double residual = std::max(0.0, y_obs - y_hat);
    const u32 cap = static_cast<u32>(state.residuals.size());
    state.residuals[state.head] = residual;
    state.head = (state.head + 1) % cap;
    if (state.count < cap) ++state.count;

    /* alpha_{t+1} = clip(alpha_t + eta (alpha_target - 1{viol_t})). */
    const double err = step.violation ? 1.0 : 0.0;
    double next = state.alpha + state.cfg.eta * (state.cfg.alpha_target - err);
    next = std::min(state.cfg.alpha_max, std::max(state.cfg.alpha_min, next));
    state.alpha = next;
    step.alpha_next = next;

    ++state.steps;
    if (step.violation) ++state.violations;
    state.q_hat = aci_quantile(state);
    return step;
}

double aci_violation_rate(const AciState& state) noexcept {
    if (state.steps == 0) return 0.0;
    return static_cast<double>(state.violations) / static_cast<double>(state.steps);
}

/* ==========================================================================
 * Conformalized cost matrix
 * ======================================================================== */

bool build_conformal_cost(const ConformalCostSpec& spec, float* cost_out) noexcept {
    const u32 n = spec.n_tasks, m = spec.m_slots;
    if (cost_out == nullptr || n == 0 || m == 0) return false;
    if (static_cast<u64>(n) * m > (1u << 20)) return false;
    for (u32 i = 0; i < n; ++i) {
        for (u32 j = 0; j < m; ++j) {
            const size_t k = static_cast<size_t>(i) * m + j;
            if (spec.hard_floor != nullptr && spec.hard_floor[k] != 0) {
                cost_out[k] = kInfiniteCost;
                continue;
            }
            double c = 0.0;
            if (spec.latency != nullptr) {
                double v = spec.latency[k];
                if (spec.latency_q != nullptr) v += spec.latency_q[k];
                c += static_cast<double>(spec.w_latency) * v;
            }
            if (spec.vram != nullptr) {
                double v = spec.vram[k];
                if (spec.vram_q != nullptr) v += spec.vram_q[k];
                c += static_cast<double>(spec.w_vram) * v;
            }
            if (spec.thermal != nullptr) c += static_cast<double>(spec.w_thermal) * spec.thermal[k];
            if (spec.token_cost != nullptr) c += static_cast<double>(spec.w_token) * spec.token_cost[k];
            if (spec.prefix_miss != nullptr) c += static_cast<double>(spec.w_prefix) * spec.prefix_miss[k];
            const double cap = static_cast<double>(std::numeric_limits<float>::max());
            cost_out[k] = static_cast<float>(std::min(cap, std::max(-cap, c)));
        }
    }
    return true;
}

/* ==========================================================================
 * Unbalanced Sinkhorn-Knopp
 * ======================================================================== */

double sinkhorn_primal_dual_gap(const SinkhornProblem& problem, const float* f,
                                const float* g, double* primal_out,
                                double* dual_out) noexcept {
    const u32 n = problem.n_tasks, m = problem.m_slots;
    if (primal_out != nullptr) *primal_out = 0.0;
    if (dual_out != nullptr) *dual_out = 0.0;
    if (f == nullptr || g == nullptr || n == 0 || m == 0) return 0.0;
    if (problem.cost.size() < static_cast<size_t>(n) * m) return 0.0;

    const double eps = problem.cfg.eps > 0.0f ? static_cast<double>(problem.cfg.eps) : 0.05;
    const double tau = problem.cfg.tau > 0.0f ? static_cast<double>(problem.cfg.tau) : 2.0;

    /* Accumulated in long double: at extreme cost scales (|C| ~ 1e30,
     * eps ~ 1e-3) individual primal/dual terms exceed the double range even
     * though the log-domain iteration itself is bounded. */
    std::vector<long double> r(n, 0.0L), c(m, 0.0L);
    long double sum_plogp = 0.0L, sum_cp = 0.0L, sum_plan = 0.0L;
    long double dual = 0.0L;

    for (u32 i = 0; i < n; ++i) {
        for (u32 j = 0; j < m; ++j) {
            const size_t k = static_cast<size_t>(i) * m + j;
            const double C = static_cast<double>(problem.cost[k]);
            long double P = 0.0L;
            if (std::isfinite(C)) {
                const double x = (static_cast<double>(f[i]) + static_cast<double>(g[j]) - C) / eps;
                P = static_cast<long double>(std::exp(clamp_exp_arg(x)));
                if (P > 0.0L) sum_plogp += P * std::log(P);
                sum_cp += static_cast<long double>(C) * P;
                r[i] += P;
                c[j] += P;
                sum_plan += P;
            }
            dual -= static_cast<long double>(eps) * (P - 1.0L);
        }
    }
    for (u32 i = 0; i < n; ++i) {
        const long double a =
            static_cast<long double>(problem.demand.empty() ? 1.0f : problem.demand[i]);
        const long double e =
            std::exp(static_cast<long double>(clamp_exp_arg(-static_cast<double>(f[i]) / tau)));
        dual -= static_cast<long double>(tau) * (a * e - a);
    }
    for (u32 j = 0; j < m; ++j) {
        const long double b =
            static_cast<long double>(problem.supply.empty() ? 1.0f : problem.supply[j]);
        const long double e =
            std::exp(static_cast<long double>(clamp_exp_arg(-static_cast<double>(g[j]) / tau)));
        dual -= static_cast<long double>(tau) * (b * e - b);
    }

    long double primal =
        static_cast<long double>(eps) * static_cast<long double>(n) * static_cast<long double>(m) +
        sum_cp;
    /* F = eps sum(P log P - P + 1) + <C,P> + tau KL(r||a) + tau KL(c||b);
     * sum_ij P = sum_i r_i = sum_j c_j, so the mass is subtracted once. */
    primal += static_cast<long double>(eps) * (sum_plogp - sum_plan);
    for (u32 i = 0; i < n; ++i) {
        const long double a =
            static_cast<long double>(problem.demand.empty() ? 1.0f : problem.demand[i]);
        if (r[i] > 0.0L) {
            primal += static_cast<long double>(tau) * (r[i] * std::log(r[i] / a) - r[i] + a);
        } else {
            primal += static_cast<long double>(tau) * a;
        }
    }
    for (u32 j = 0; j < m; ++j) {
        const long double b =
            static_cast<long double>(problem.supply.empty() ? 1.0f : problem.supply[j]);
        if (c[j] > 0.0L) {
            primal += static_cast<long double>(tau) * (c[j] * std::log(c[j] / b) - c[j] + b);
        } else {
            primal += static_cast<long double>(tau) * b;
        }
    }

    const long double gap = primal - dual;
    const long double kMax = static_cast<long double>(std::numeric_limits<double>::max());
    const auto saturate = [kMax](long double v) {
        if (v > kMax) return std::numeric_limits<double>::infinity();
        if (v < -kMax) return -std::numeric_limits<double>::infinity();
        return static_cast<double>(v);
    };
    if (primal_out != nullptr) *primal_out = saturate(primal);
    if (dual_out != nullptr) *dual_out = saturate(dual);
    return saturate(gap);
}

SinkhornResult solve_unbalanced_sinkhorn(const SinkhornProblem& problem) {
    SinkhornResult out;
    const u32 n = problem.n_tasks, m = problem.m_slots;
    if (n == 0 || m == 0 || n > kMaxSinkhornTasks || m > kMaxSinkhornSlots) return out;
    if (problem.cost.size() < static_cast<size_t>(n) * m) return out;
    if (!problem.demand.empty() && problem.demand.size() < n) return out;
    if (!problem.supply.empty() && problem.supply.size() < m) return out;

    out.valid = true;
    const float eps = problem.cfg.eps > 0.0f ? problem.cfg.eps : 0.05f;
    const float tau = problem.cfg.tau > 0.0f ? problem.cfg.tau : 2.0f;
    const float rho = tau / (tau + eps);
    const bool use_avx2 = problem.cfg.use_avx2;
    const u32 max_iters = std::max<u32>(1, problem.cfg.max_iters);
    const double tol = problem.cfg.tol > 0.0 ? problem.cfg.tol : 1e-6;

    /* Sanitized cost copy and its transpose (contiguous column LSE). */
    std::vector<float> C(static_cast<size_t>(n) * m);
    std::vector<float> CT(static_cast<size_t>(n) * m);
    for (u32 i = 0; i < n; ++i) {
        for (u32 j = 0; j < m; ++j) {
            const float v = sanitize_cost(problem.cost[static_cast<size_t>(i) * m + j]);
            C[static_cast<size_t>(i) * m + j] = v;
            CT[static_cast<size_t>(j) * n + i] = v;
        }
    }

    std::vector<float> log_a(n, 0.0f), log_b(m, 0.0f);
    for (u32 i = 0; i < n; ++i) {
        const float a = problem.demand.empty() ? 1.0f : problem.demand[i];
        log_a[i] = a > 0.0f ? std::log(a) : kNegInf;
    }
    for (u32 j = 0; j < m; ++j) {
        const float b = problem.supply.empty() ? 1.0f : problem.supply[j];
        log_b[j] = b > 0.0f ? std::log(b) : kNegInf;
    }

    std::vector<float> f(n, 0.0f), g(m, 0.0f);
    std::vector<float> x(std::max(n, m), 0.0f);
    bool overflow_free = true;

    for (u32 it = 0; it < max_iters; ++it) {
        float max_chg = 0.0f;
        for (u32 i = 0; i < n; ++i) {
            const float* row = C.data() + static_cast<size_t>(i) * m;
            for (u32 j = 0; j < m; ++j) {
                if (g[j] == kNegInf || row[j] == kPosInf) {
                    x[j] = kNegInf;
                } else {
                    x[j] = (g[j] - row[j]) / eps;
                }
            }
            const float lse = lse_dispatch(x.data(), m, use_avx2);
            const double val = static_cast<double>(eps) *
                               (static_cast<double>(log_a[i]) - static_cast<double>(lse));
            const float nf = clamp_potential(static_cast<double>(rho) * val);
            if (!std::isfinite(nf)) overflow_free = false;
            max_chg = std::max(max_chg, std::fabs(nf - f[i]));
            f[i] = nf;
        }
        for (u32 j = 0; j < m; ++j) {
            const float* col = CT.data() + static_cast<size_t>(j) * n;
            for (u32 i = 0; i < n; ++i) {
                if (f[i] == kNegInf || col[i] == kPosInf) {
                    x[i] = kNegInf;
                } else {
                    x[i] = (f[i] - col[i]) / eps;
                }
            }
            const float lse = lse_dispatch(x.data(), n, use_avx2);
            const double val = static_cast<double>(eps) *
                               (static_cast<double>(log_b[j]) - static_cast<double>(lse));
            const float ng = clamp_potential(static_cast<double>(rho) * val);
            if (!std::isfinite(ng)) overflow_free = false;
            max_chg = std::max(max_chg, std::fabs(ng - g[j]));
            g[j] = ng;
        }
        out.iterations = it + 1;
        out.max_potential_delta = max_chg;
        if (static_cast<double>(max_chg) < tol) {
            out.converged = true;
            break;
        }
    }

    out.f = f;
    out.g = g;

    /* Plan P = e^{(f+g-C)/eps}; +inf costs carry zero mass. */
    out.plan.assign(static_cast<size_t>(n) * m, 0.0f);
    std::vector<double> mass(static_cast<size_t>(n) * m, 0.0);
    for (u32 i = 0; i < n; ++i) {
        for (u32 j = 0; j < m; ++j) {
            const size_t k = static_cast<size_t>(i) * m + j;
            if (!std::isfinite(C[k])) continue;
            const double v = (static_cast<double>(f[i]) + static_cast<double>(g[j]) -
                              static_cast<double>(C[k])) / eps;
            const double p = std::exp(clamp_exp_arg(v));
            mass[k] = p;
            out.plan[k] = static_cast<float>(std::min(p, 3.0e38));
            if (!std::isfinite(p)) overflow_free = false;
        }
    }

    out.primal_dual_gap =
        sinkhorn_primal_dual_gap(problem, f.data(), g.data(), &out.primal, &out.dual);
    if (std::isnan(out.primal_dual_gap)) {
        out.primal_dual_gap = 0.0;
        overflow_free = false;
    }

    /* Deterministic Birkhoff-style rounding: sort finite-cost pairs by
     * descending transport mass (ties: lower cost, then task, then slot),
     * then greedily extract an integral plan under task/slot capacities. */
    std::vector<uint32_t> capacity(m, 0);
    for (u32 j = 0; j < m; ++j) {
        if (!problem.slot_capacity.empty()) {
            capacity[j] = problem.slot_capacity[j];
        } else {
            const float b = problem.supply.empty() ? 1.0f : problem.supply[j];
            capacity[j] = b > 0.0f ? static_cast<uint32_t>(std::lround(b)) : 0u;
        }
    }
    struct Pair {
        double mass;
        float cost;
        u32 task;
        u32 slot;
    };
    std::vector<Pair> pairs;
    pairs.reserve(static_cast<size_t>(n) * m);
    for (u32 i = 0; i < n; ++i) {
        for (u32 j = 0; j < m; ++j) {
            const size_t k = static_cast<size_t>(i) * m + j;
            if (!std::isfinite(C[k])) continue;
            pairs.push_back(Pair{mass[k], C[k], i, j});
        }
    }
    std::sort(pairs.begin(), pairs.end(), [](const Pair& a, const Pair& b) {
        if (a.mass != b.mass) return a.mass > b.mass;
        if (a.cost != b.cost) return a.cost < b.cost;
        if (a.task != b.task) return a.task < b.task;
        return a.slot < b.slot;
    });
    out.assigned.assign(n, kShedSlot);
    for (const Pair& p : pairs) {
        if (out.assigned[p.task] != kShedSlot) continue;
        if (capacity[p.slot] == 0) continue;
        out.assigned[p.task] = static_cast<int32_t>(p.slot);
        --capacity[p.slot];
        out.transport_cost += static_cast<double>(p.cost);
    }
    for (u32 i = 0; i < n; ++i) {
        if (out.assigned[i] == kShedSlot) ++out.shed_count; else ++out.assigned_count;
    }
    out.overflow_free = overflow_free;
    return out;
}

} // namespace cyber::frontier
