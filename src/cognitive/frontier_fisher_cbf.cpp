/* E08 - Fisher-Rao natural gradient + active-inference CBF-QP self-tuner.
 * Plan 31 Wave 12, lane P31-L12.2 (CW_31_28, Appendix D.3).
 * Classical CPU mathematics: Riemannian natural gradient + convex QP safety
 * filter.  No quantum speedup is claimed. */

#include "cyber/frontier_fisher_cbf.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_FISHER_X86_64 1
#endif

namespace cyber::frontier {
namespace {

using u32 = std::uint32_t;

constexpr double kResultTol = 1e-9;   /* final result feasibility tolerance */
constexpr u32    kKMax      = kMaxTunables;
constexpr u32    kMMax      = kMaxCbfConstraints;

inline double dot_scalar(const double* a, const double* b, u32 n) noexcept {
    double s = 0.0;
    for (u32 i = 0; i < n; ++i) s += a[i] * b[i];
    return s;
}

inline long double dot_ld(const double* a, const double* b, u32 n) noexcept {
    long double s = 0.0L;
    for (u32 i = 0; i < n; ++i) {
        s += static_cast<long double>(a[i]) * static_cast<long double>(b[i]);
    }
    return s;
}

/* Solve an n x n dense system A x = b in long double (partial pivoting).
 * A and b are destroyed.  Returns false when A is numerically singular. */
bool solve_ld(u32 n, long double* a, long double* b, long double* x) noexcept {
    for (u32 col = 0; col < n; ++col) {
        u32 piv = col;
        long double best = std::fabs(a[col * n + col]);
        for (u32 r = col + 1; r < n; ++r) {
            const long double v = std::fabs(a[r * n + col]);
            if (v > best) { best = v; piv = r; }
        }
        if (!(best > 1e-30L)) return false;
        if (piv != col) {
            for (u32 c = 0; c < n; ++c) std::swap(a[piv * n + c], a[col * n + c]);
            std::swap(b[piv], b[col]);
        }
        const long double d = a[col * n + col];
        for (u32 r = col + 1; r < n; ++r) {
            const long double f = a[r * n + col] / d;
            if (f == 0.0L) continue;
            for (u32 c = col; c < n; ++c) a[r * n + c] -= f * a[col * n + c];
            b[r] -= f * b[col];
        }
    }
    for (int r = static_cast<int>(n) - 1; r >= 0; --r) {
        const u32 ri = static_cast<u32>(r);
        long double s = b[ri];
        for (u32 c = ri + 1; c < n; ++c) s -= a[ri * n + c] * x[c];
        x[ri] = s / a[ri * n + ri];
    }
    return true;
}

/* Forward substitution: solve L x = b, L lower triangular row-major. */
void forward_subst(const double* l, u32 n, const double* b, double* x) noexcept {
    for (u32 i = 0; i < n; ++i) {
        double s = b[i];
        for (u32 k = 0; k < i; ++k) s -= l[i * n + k] * x[k];
        x[i] = s / l[i * n + i];
    }
}

/* Back substitution: solve L^T x = b. */
void back_subst(const double* l, u32 n, const double* b, double* x) noexcept {
    for (int ii = static_cast<int>(n) - 1; ii >= 0; --ii) {
        const u32 i = static_cast<u32>(ii);
        double s = b[i];
        for (u32 k = i + 1; k < n; ++k) s -= l[k * n + i] * x[k];
        x[i] = s / l[i * n + i];
    }
}

struct PolyProj {
    double v[kKMax]{};
    double mu[kMMax]{};
    bool converged = false;
    u32 iterations = 0;
};

/* Project t onto { v : b_k^T v + c_k >= 0 }.

The projection is the solution of the bound-constrained dual QP
    min_{mu >= 0} 1/2 mu^T (B B^T) mu + (B t + c)^T mu,   v = t + B^T mu,
solved by a primal-dual interior-point iteration.  There is no active-set
combinatorics, so linearly dependent halfspaces cannot cycle.  A feasible
primal is required for a bounded dual; an unbounded dual (empty halfspace
intersection) is detected by mu diverging and reported as failure. */
bool project_halfspaces(const double* t, const double* b, const double* c, u32 m, u32 p,
                        PolyProj& out) noexcept {
    for (u32 k = 0; k < m; ++k) out.mu[k] = 0.0;
    out.iterations = 0;

    if (m == 0) {
        for (u32 i = 0; i < p; ++i) out.v[i] = t[i];
        out.converged = true;
        return true;
    }

    long double g[kMMax * kMMax];
    long double d[kMMax];
    for (u32 a = 0; a < m; ++a) {
        for (u32 bb = 0; bb < m; ++bb) g[a * m + bb] = dot_ld(b + a * p, b + bb * p, p);
        d[a] = dot_ld(b + a * p, t, p) + static_cast<long double>(c[a]);
    }
    long double dnorm = 0.0L;
    for (u32 a = 0; a < m; ++a) dnorm = std::max(dnorm, std::fabs(d[a]));

    long double mu[kMMax];
    long double s[kMMax];
    for (u32 a = 0; a < m; ++a) { mu[a] = 1.0L; s[a] = 1.0L; }

    bool converged = false;
    for (u32 it = 0; it < 300; ++it) {
        out.iterations = it;
        long double r[kMMax];
        long double rmax = 0.0L;
        long double mumax = 0.0L;
        long double cmax = 0.0L;
        for (u32 a = 0; a < m; ++a) {
            long double ra = d[a] - s[a];
            for (u32 bb = 0; bb < m; ++bb) ra += g[a * m + bb] * mu[bb];
            r[a] = ra;
            rmax = std::max(rmax, std::fabs(ra));
            mumax = std::max(mumax, mu[a]);
            cmax = std::max(cmax, mu[a] * s[a]);
        }
        if (cmax < 1e-13L * (1.0L + mumax) && rmax < 1e-12L * (1.0L + dnorm)) {
            converged = true;
            break;
        }
        long double gap = 0.0L;
        for (u32 a = 0; a < m; ++a) gap += mu[a] * s[a];
        const long double tau = 0.1L * gap / static_cast<long double>(m);

        long double h[kMMax * kMMax];
        long double rhs[kMMax];
        long double dmu[kMMax];
        for (u32 a = 0; a < m; ++a) {
            for (u32 bb = 0; bb < m; ++bb) h[a * m + bb] = g[a * m + bb];
            h[a * m + a] += s[a] / mu[a];
            rhs[a] = -r[a] - (mu[a] * s[a] - tau) / mu[a];
        }
        if (!solve_ld(m, h, rhs, dmu)) break;

        long double ds[kMMax];
        for (u32 a = 0; a < m; ++a) {
            ds[a] = -(mu[a] * s[a] - tau + s[a] * dmu[a]) / mu[a];
        }
        long double alpha = 1.0L;
        for (u32 a = 0; a < m; ++a) {
            if (dmu[a] < 0.0L) alpha = std::min(alpha, -0.99L * mu[a] / dmu[a]);
            if (ds[a] < 0.0L) alpha = std::min(alpha, -0.99L * s[a] / ds[a]);
        }
        if (!(alpha > 0.0L)) break;
        for (u32 a = 0; a < m; ++a) {
            mu[a] += alpha * dmu[a];
            s[a] += alpha * ds[a];
            if (!std::isfinite(static_cast<double>(mu[a])) || mu[a] > 1e14L) return false;
            if (!std::isfinite(static_cast<double>(s[a]))) return false;
        }
    }
    if (!converged) return false;

    for (u32 i = 0; i < p; ++i) {
        long double vi = static_cast<long double>(t[i]);
        for (u32 a = 0; a < m; ++a) vi += mu[a] * static_cast<long double>(b[a * p + i]);
        out.v[i] = static_cast<double>(vi);
    }
    for (u32 a = 0; a < m; ++a) out.mu[a] = static_cast<double>(mu[a]);
    out.converged = true;
    return true;
}

bool fisher_avx2_available() noexcept {
#if defined(CYBER_FISHER_X86_64) && (defined(__GNUC__) || defined(__clang__))
    static const bool ok =
        (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
    return ok;
#else
    return false;
#endif
}

#if defined(CYBER_FISHER_X86_64)
__attribute__((always_inline, target("avx2,fma")))
inline double hsum256(__m256d x) noexcept {
    alignas(32) double t[4];
    _mm256_store_pd(t, x);
    return (t[0] + t[1]) + (t[2] + t[3]);
}

__attribute__((always_inline, target("avx2,fma")))
inline double dot_avx(const double* a, const double* b, u32 n) noexcept {
    __m256d acc = _mm256_setzero_pd();
    u32 i = 0;
    for (; i + 4 <= n; i += 4) {
        acc = _mm256_fmadd_pd(_mm256_loadu_pd(a + i), _mm256_loadu_pd(b + i), acc);
    }
    double s = hsum256(acc);
    for (; i < n; ++i) s += a[i] * b[i];
    return s;
}

__attribute__((noinline, target("avx2,fma")))
void accumulate_fisher_avx2(const double* jacobian_samples, u32 n_samples, u32 p,
                            double inv_n, double* fisher_out) noexcept {
    for (u32 t = 0; t < n_samples; ++t) {
        const double* jt = jacobian_samples + static_cast<std::size_t>(t) * p;
        for (u32 i = 0; i < p; ++i) {
            double* row = fisher_out + i * p;
            const __m256d ai = _mm256_set1_pd(jt[i] * inv_n);
            u32 j = 0;
            for (; j + 4 <= p; j += 4) {
                const __m256d f = _mm256_loadu_pd(row + j);
                const __m256d x = _mm256_loadu_pd(jt + j);
                _mm256_storeu_pd(row + j, _mm256_fmadd_pd(ai, x, f));
            }
            for (; j < p; ++j) row[j] += jt[i] * inv_n * jt[j];
        }
    }
}

__attribute__((noinline, target("avx2,fma")))
bool cholesky_avx2_impl(const double* a, u32 n, double* l_out) noexcept {
    std::memset(l_out, 0, sizeof(double) * static_cast<std::size_t>(n) * n);
    for (u32 j = 0; j < n; ++j) {
        double* lj = l_out + static_cast<std::size_t>(j) * n;
        const double s = a[j * n + j] - dot_avx(lj, lj, j);
        if (!(s > 0.0)) return false;
        const double d = std::sqrt(s);
        lj[j] = d;

        /* Four rows at a time: each lane accumulates one row's dot product
         * while k stays contiguous, so the inner loop is pure FMA. */
        u32 i = j + 1;
        for (; i + 4 <= n; i += 4) {
            __m256d a0 = _mm256_setzero_pd();
            __m256d a1 = _mm256_setzero_pd();
            __m256d a2 = _mm256_setzero_pd();
            __m256d a3 = _mm256_setzero_pd();
            u32 k = 0;
            for (; k + 4 <= j; k += 4) {
                const __m256d ljk = _mm256_loadu_pd(lj + k);
                a0 = _mm256_fmadd_pd(_mm256_loadu_pd(l_out + (i + 0) * n + k), ljk, a0);
                a1 = _mm256_fmadd_pd(_mm256_loadu_pd(l_out + (i + 1) * n + k), ljk, a1);
                a2 = _mm256_fmadd_pd(_mm256_loadu_pd(l_out + (i + 2) * n + k), ljk, a2);
                a3 = _mm256_fmadd_pd(_mm256_loadu_pd(l_out + (i + 3) * n + k), ljk, a3);
            }
            double s0 = hsum256(a0);
            double s1 = hsum256(a1);
            double s2 = hsum256(a2);
            double s3 = hsum256(a3);
            for (; k < j; ++k) {
                const double ljk = lj[k];
                s0 += l_out[(i + 0) * n + k] * ljk;
                s1 += l_out[(i + 1) * n + k] * ljk;
                s2 += l_out[(i + 2) * n + k] * ljk;
                s3 += l_out[(i + 3) * n + k] * ljk;
            }
            l_out[(i + 0) * n + j] = (a[(i + 0) * n + j] - s0) / d;
            l_out[(i + 1) * n + j] = (a[(i + 1) * n + j] - s1) / d;
            l_out[(i + 2) * n + j] = (a[(i + 2) * n + j] - s2) / d;
            l_out[(i + 3) * n + j] = (a[(i + 3) * n + j] - s3) / d;
        }
        for (; i < n; ++i) {
            const double s = dot_avx(l_out + i * n, lj, j);
            l_out[i * n + j] = (a[i * n + j] - s) / d;
        }
    }
    return true;
}
#endif

} // namespace

/* ========================================================================== */
/* Damped empirical Fisher metric                                             */
/* ========================================================================== */
bool build_damped_fisher(const double* jacobian_samples, u32 n_samples, u32 p,
                         double lambda, double* fisher_out) noexcept {
    if (fisher_out == nullptr || p == 0 || p > kMaxTunables || !(lambda > 0.0)) return false;
    if (n_samples > 0 && jacobian_samples == nullptr) return false;
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = 0; j < p; ++j) fisher_out[i * p + j] = (i == j) ? lambda : 0.0;
    }
    if (n_samples == 0) return true;

    const double inv_n = 1.0 / static_cast<double>(n_samples);
#if defined(CYBER_FISHER_X86_64)
    if (fisher_avx2_available()) {
        accumulate_fisher_avx2(jacobian_samples, n_samples, p, inv_n, fisher_out);
    } else
#endif
    {
        for (u32 t = 0; t < n_samples; ++t) {
            const double* jt = jacobian_samples + static_cast<std::size_t>(t) * p;
            for (u32 i = 0; i < p; ++i) {
                double* row = fisher_out + i * p;
                const double ai = jt[i] * inv_n;
                for (u32 j = 0; j < p; ++j) row[j] += ai * jt[j];
            }
        }
    }
    /* F is symmetric by construction; remove accumulation asymmetry. */
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = i + 1; j < p; ++j) fisher_out[j * p + i] = fisher_out[i * p + j];
    }
    return true;
}

/* ========================================================================== */
/* Active-inference Expected Free Energy                                      */
/* ========================================================================== */
EfeValue expected_free_energy_gradient(const double* theta, const double* mu_pref,
                                       const double* precision, double epistemic_weight,
                                       double epistemic_scale, u32 p) noexcept {
    EfeValue r;
    if (theta == nullptr || mu_pref == nullptr || precision == nullptr || p == 0 ||
        p > kMaxTunables || !(epistemic_scale > 0.0)) {
        return r;
    }
    double d[kKMax];
    double pd[kKMax];
    for (u32 i = 0; i < p; ++i) d[i] = theta[i] - mu_pref[i];
    for (u32 i = 0; i < p; ++i) {
        double s = 0.0;
        for (u32 j = 0; j < p; ++j) s += precision[i * p + j] * d[j];
        pd[i] = s;
    }
    double prag = 0.0;
    for (u32 i = 0; i < p; ++i) prag += d[i] * pd[i];
    r.value = 0.5 * prag;

    double n2 = 0.0;
    for (u32 i = 0; i < p; ++i) n2 += theta[i] * theta[i];
    const double s0sq = epistemic_scale * epistemic_scale;
    r.value += 0.5 * epistemic_weight * std::log1p(n2 / s0sq);
    const double denom = s0sq + n2;
    for (u32 i = 0; i < p; ++i) {
        r.grad[i] = pd[i] + epistemic_weight * theta[i] / denom;
    }
    return r;
}

/* ========================================================================== */
/* Cholesky                                                                   */
/* ========================================================================== */
bool cholesky_scalar(const double* a, u32 n, double* l_out) noexcept {
    if (a == nullptr || l_out == nullptr || n == 0 || n > kMaxTunables) return false;
    std::memset(l_out, 0, sizeof(double) * static_cast<std::size_t>(n) * n);
    for (u32 j = 0; j < n; ++j) {
        long double s = static_cast<long double>(a[j * n + j]);
        for (u32 k = 0; k < j; ++k) {
            const long double ljk = static_cast<long double>(l_out[j * n + k]);
            s -= ljk * ljk;
        }
        if (!(s > 0.0L)) return false;
        const long double d = std::sqrt(s);
        l_out[j * n + j] = static_cast<double>(d);
        for (u32 i = j + 1; i < n; ++i) {
            long double t = static_cast<long double>(a[i * n + j]);
            for (u32 k = 0; k < j; ++k) {
                t -= static_cast<long double>(l_out[i * n + k]) *
                     static_cast<long double>(l_out[j * n + k]);
            }
            l_out[i * n + j] = static_cast<double>(t / d);
        }
    }
    return true;
}

bool cholesky_avx2(const double* a, u32 n, double* l_out) noexcept {
    if (a == nullptr || l_out == nullptr || n == 0 || n > kMaxTunables) return false;
#if defined(CYBER_FISHER_X86_64)
    if (fisher_avx2_available()) {
        return cholesky_avx2_impl(a, n, l_out);
    }
#endif
    return cholesky_scalar(a, n, l_out);
}

/* ========================================================================== */
/* Fisher-metric CBF-QP                                                       */
/* ========================================================================== */
CbfQpResult solve_fisher_cbf_qp(const FisherCbfState& state, double eta) noexcept {
    CbfQpResult r;
    const u32 p = state.p;
    const u32 m = state.m_constraints;
    if (p == 0 || p > kMaxTunables || m > kMaxCbfConstraints) {
        r.fail_closed = true;
        return r;
    }

    double l[kKMax * kKMax];
    if (!cholesky_avx2(state.fisher, p, l)) {
        r.fail_closed = true;
        return r;
    }

    /* u_nat = -eta F^{-1} g = -eta L^{-T} L^{-1} g */
    double y[kKMax];
    double w[kKMax];
    forward_subst(l, p, state.grad_efe, y);
    back_subst(l, p, y, w);
    for (u32 i = 0; i < p; ++i) r.u_nat[i] = -eta * w[i];

    /* Whitened natural gradient v_nat = L^T u_nat = -eta y. */
    double v_nat[kKMax];
    for (u32 i = 0; i < p; ++i) v_nat[i] = -eta * y[i];

    /* Whitened halfspaces: b_k = L^{-1} a_k, c_k = gamma_k h_k. */
    double b[kMMax * kKMax];
    double c[kMMax];
    for (u32 k = 0; k < m; ++k) {
        forward_subst(l, p, state.cbf_grad + k * p, b + k * p);
        c[k] = state.cbf_gamma[k] * state.cbf_h[k];
    }

    double delta = state.kl_trust_radius;
    if (!(delta > 0.0)) delta = 0.0;
    const double delta_sq = delta * delta;

    PolyProj pp;
    if (!project_halfspaces(v_nat, b, c, m, p, pp)) {
        r.fail_closed = true;
        return r;
    }

    double nu = 0.0;
    if (dot_scalar(pp.v, pp.v, p) > delta_sq) {
        /* The min-norm point of the halfspace intersection must lie inside
         * the ball, otherwise the intersection is empty. */
        double zero[kKMax];
        for (u32 i = 0; i < p; ++i) zero[i] = 0.0;
        PolyProj z;
        if (!project_halfspaces(zero, b, c, m, p, z) ||
            dot_scalar(z.v, z.v, p) > delta_sq) {
            r.fail_closed = true;
            return r;
        }
        double lo = 0.0;
        double hi = 1.0;
        double t[kKMax];
        PolyProj ph;
        for (;;) {
            for (u32 i = 0; i < p; ++i) t[i] = v_nat[i] / (1.0 + hi);
            if (!project_halfspaces(t, b, c, m, p, ph)) {
                r.fail_closed = true;
                return r;
            }
            if (dot_scalar(ph.v, ph.v, p) <= delta_sq) break;
            hi *= 2.0;
            if (!(hi < 1e12)) {
                r.fail_closed = true;
                return r;
            }
        }
        for (u32 it = 0; it < 120; ++it) {
            const double mid = 0.5 * (lo + hi);
            for (u32 i = 0; i < p; ++i) t[i] = v_nat[i] / (1.0 + mid);
            if (!project_halfspaces(t, b, c, m, p, ph)) {
                r.fail_closed = true;
                return r;
            }
            if (dot_scalar(ph.v, ph.v, p) <= delta_sq) hi = mid;
            else lo = mid;
        }
        nu = hi;
        for (u32 i = 0; i < p; ++i) t[i] = v_nat[i] / (1.0 + nu);
        if (!project_halfspaces(t, b, c, m, p, pp)) {
            r.fail_closed = true;
            return r;
        }
        for (u32 k = 0; k < m; ++k) r.mu[k] = (1.0 + nu) * pp.mu[k];
        r.trust_active = true;
    } else {
        for (u32 k = 0; k < m; ++k) r.mu[k] = pp.mu[k];
    }

    for (u32 i = 0; i < p; ++i) r.v[i] = pp.v[i];
    back_subst(l, p, r.v, r.u); /* u = L^{-T} v */

    r.nu = nu;
    r.trust_metric = dot_scalar(r.v, r.v, p);

    double diff[kKMax];
    for (u32 i = 0; i < p; ++i) diff[i] = r.v[i] - v_nat[i];
    r.objective = 0.5 * dot_scalar(diff, diff, p);

    r.feasible = true;
    for (u32 k = 0; k < m; ++k) {
        const double slack = dot_scalar(b + k * p, r.v, p) + c[k];
        if (slack < -kResultTol) { r.feasible = false; break; }
    }
    if (r.trust_metric > delta_sq + kResultTol) r.feasible = false;

    const KktResiduals kk = kkt_residuals_ld(state, r);
    r.kkt_residual = kk.total;
    return r;
}

/* ========================================================================== */
/* Long-double KKT residual verifier                                          */
/* ========================================================================== */
KktResiduals kkt_residuals_ld(const FisherCbfState& state, const CbfQpResult& result) noexcept {
    KktResiduals out;
    const u32 p = state.p;
    const u32 m = state.m_constraints;
    if (p == 0 || p > kMaxTunables || m > kMaxCbfConstraints) return out;

    /* Stationarity: F(u - u_nat) - sum mu_k grad h_k + nu F u = 0. */
    long double stat = 0.0L;
    for (u32 i = 0; i < p; ++i) {
        long double ri = 0.0L;
        for (u32 j = 0; j < p; ++j) {
            const long double fij = static_cast<long double>(state.fisher[i * p + j]);
            ri += fij * (static_cast<long double>(result.u[j]) -
                         static_cast<long double>(result.u_nat[j]));
            ri += static_cast<long double>(result.nu) * fij *
                  static_cast<long double>(result.u[j]);
        }
        for (u32 k = 0; k < m; ++k) {
            ri -= static_cast<long double>(result.mu[k]) *
                  static_cast<long double>(state.cbf_grad[k * p + i]);
        }
        const long double ar = std::fabs(ri);
        if (ar > stat) stat = ar;
    }

    long double prim = 0.0L;
    long double dual = 0.0L;
    long double comp = 0.0L;
    for (u32 k = 0; k < m; ++k) {
        long double slack = static_cast<long double>(state.cbf_gamma[k]) *
                            static_cast<long double>(state.cbf_h[k]);
        for (u32 i = 0; i < p; ++i) {
            slack += static_cast<long double>(state.cbf_grad[k * p + i]) *
                     static_cast<long double>(result.u[i]);
        }
        const long double ps = -slack;
        if (ps > prim) prim = ps;
        const long double ph = -static_cast<long double>(state.cbf_h[k]);
        if (ph > prim) prim = ph;
        const long double dk = -static_cast<long double>(result.mu[k]);
        if (dk > dual) dual = dk;
        const long double ck = std::fabs(static_cast<long double>(result.mu[k]) * slack);
        if (ck > comp) comp = ck;
    }
    const long double dn = -static_cast<long double>(result.nu);
    if (dn > dual) dual = dn;

    long double metric = 0.0L;
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = 0; j < p; ++j) {
            metric += static_cast<long double>(result.u[i]) *
                      static_cast<long double>(state.fisher[i * p + j]) *
                      static_cast<long double>(result.u[j]);
        }
    }
    const long double delta = static_cast<long double>(state.kl_trust_radius);
    const long double trust = metric - delta * delta;
    if (trust > prim) prim = trust;
    const long double ctrust = std::fabs(static_cast<long double>(result.nu) * trust);
    if (ctrust > comp) comp = ctrust;

    out.stationarity = static_cast<double>(stat);
    out.primal = static_cast<double>(prim);
    out.dual = static_cast<double>(dual);
    out.complementarity = static_cast<double>(comp);
    out.total = std::max(std::max(out.stationarity, out.primal),
                        std::max(out.dual, out.complementarity));
    return out;
}

/* ========================================================================== */
/* Forward invariance and fail-closed safe step                               */
/* ========================================================================== */
ForwardInvarianceReport check_forward_invariance(const double* theta, const double* u,
                                                 u32 p, const FisherCbfState& state,
                                                 BarrierFn h_fn, void* ctx) noexcept {
    ForwardInvarianceReport rep;
    rep.holds = false;
    if (theta == nullptr || u == nullptr || h_fn == nullptr || p == 0 || p > kMaxTunables) {
        return rep;
    }
    const u32 m = state.m_constraints;
    if (m > kMaxCbfConstraints) return rep;

    double next[kKMax];
    for (u32 i = 0; i < p; ++i) next[i] = theta[i] + u[i];

    rep.min_h_now = std::numeric_limits<double>::infinity();
    rep.min_h_next = std::numeric_limits<double>::infinity();
    rep.worst_margin = std::numeric_limits<double>::infinity();
    for (u32 k = 0; k < m; ++k) {
        const double h0 = h_fn(ctx, theta, p, k);
        const double h1 = h_fn(ctx, next, p, k);
        const double need = (1.0 - state.cbf_gamma[k]) * h0;
        if (h0 < rep.min_h_now) rep.min_h_now = h0;
        if (h1 < rep.min_h_next) rep.min_h_next = h1;
        const double margin = h1 - need;
        if (margin < rep.worst_margin) rep.worst_margin = margin;
        if (!(h1 >= need && need >= 0.0)) {
            ++rep.violations;
            if (rep.first_violation == kInvalidIndex) rep.first_violation = k;
        }
    }
    rep.holds = (rep.violations == 0);
    return rep;
}

CbfQpResult safe_fisher_step(const FisherCbfState& state, double eta,
                             BarrierFn h_fn, void* ctx) noexcept {
    CbfQpResult r = solve_fisher_cbf_qp(state, eta);
    if (h_fn == nullptr || r.fail_closed) return r;

    double scale = 1.0;
    for (u32 bt = 0; bt < 50; ++bt) {
        double scaled[kKMax];
        for (u32 i = 0; i < state.p; ++i) scaled[i] = scale * r.u[i];
        const ForwardInvarianceReport rep =
            check_forward_invariance(state.theta, scaled, state.p, state, h_fn, ctx);
        if (rep.holds) {
            if (scale != 1.0) {
                for (u32 i = 0; i < state.p; ++i) r.u[i] = scaled[i];
                r.backtracked = true;
                r.step_scale = scale;
                r.trust_metric *= scale * scale;
            }
            return r;
        }
        scale *= 0.5;
    }

    /* Fail closed: exactly u = 0. */
    for (u32 i = 0; i < kMaxTunables; ++i) r.u[i] = 0.0;
    r.fail_closed = true;
    r.feasible = false;
    r.backtracked = true;
    r.step_scale = 0.0;
    r.trust_metric = 0.0;
    return r;
}

} // namespace cyber::frontier
