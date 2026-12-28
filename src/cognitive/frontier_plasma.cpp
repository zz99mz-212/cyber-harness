/* E04 - Vlasov-Debye context field, Landau echo damper, Boris pusher and
 * Tokamak q(r) confinement.  Plan 31 §6 (E04), Appendix C.4, CW_31_24.
 * Lane P31-L11.5.  Deterministic classical CPU code only. */

#include "cyber/frontier_plasma.hpp"
#include "cyber/frontier_dm_vne.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <numbers>
#include <utility>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_FRONTIER_X86 1
#endif

namespace cyber::frontier {

bool plasma_avx2_available() noexcept {
#if defined(CYBER_FRONTIER_X86) && (defined(__GNUC__) || defined(__clang__))
    return __builtin_cpu_supports("avx2") != 0 && __builtin_cpu_supports("fma") != 0;
#else
    return false;
#endif
}

/* ========================================================================== */
/* Debye-screened context potential                                           */
/* ========================================================================== */

namespace {

double dot_scalar(const float* a, const float* b, uint32_t n) noexcept {
    double s = 0.0;
    for (uint32_t i = 0; i < n; ++i) {
        s += static_cast<double>(a[i]) * static_cast<double>(b[i]);
    }
    return s;
}

void axpy_scalar(float alpha, const float* x, float* y, uint32_t n) noexcept {
    for (uint32_t i = 0; i < n; ++i) {
        y[i] = static_cast<float>(static_cast<double>(y[i]) +
                                  static_cast<double>(alpha) * static_cast<double>(x[i]));
    }
}

#if defined(CYBER_FRONTIER_X86)

__attribute__((target("avx2,fma")))
double dot_avx2(const float* a, const float* b, uint32_t n) noexcept {
    __m256d acc0 = _mm256_setzero_pd();
    __m256d acc1 = _mm256_setzero_pd();
    uint32_t i = 0;
    for (; i + 8 <= n; i += 8) {
        const __m256 prod = _mm256_mul_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i));
        acc0 = _mm256_add_pd(acc0, _mm256_cvtps_pd(_mm256_castps256_ps128(prod)));
        acc1 = _mm256_add_pd(acc1, _mm256_cvtps_pd(_mm256_extractf128_ps(prod, 1)));
    }
    alignas(32) double lanes[8];
    _mm256_store_pd(lanes, acc0);
    _mm256_store_pd(lanes + 4, acc1);
    double s = 0.0;
    for (int k = 0; k < 8; ++k) s += lanes[k];
    for (; i < n; ++i) s += static_cast<double>(a[i]) * static_cast<double>(b[i]);
    return s;
}

__attribute__((target("avx2,fma")))
void axpy_avx2(float alpha, const float* x, float* y, uint32_t n) noexcept {
    const __m256 va = _mm256_set1_ps(alpha);
    uint32_t i = 0;
    for (; i + 8 <= n; i += 8) {
        const __m256 vx = _mm256_loadu_ps(x + i);
        const __m256 vy = _mm256_loadu_ps(y + i);
        _mm256_storeu_ps(y + i, _mm256_fmadd_ps(va, vx, vy));
    }
    for (; i < n; ++i) y[i] += alpha * x[i];
}

__attribute__((target("avx2,fma")))
void apply_operator_avx2(const DebyeOperator& op, const float* x, float* y) noexcept {
    for (uint32_t i = 0; i < op.n; ++i) {
        const uint32_t begin = op.row_ptr[i];
        const uint32_t end   = op.row_ptr[i + 1];
        __m256 acc = _mm256_setzero_ps();
        uint32_t k = begin;
        for (; k + 8 <= end; k += 8) {
            const __m256i idx =
                _mm256_loadu_si256(reinterpret_cast<const __m256i*>(op.col_idx.data() + k));
            const __m256 w  = _mm256_loadu_ps(op.values.data() + k);
            const __m256 xv = _mm256_i32gather_ps(x, idx, 4);
            acc = _mm256_fmadd_ps(w, xv, acc);
        }
        alignas(32) float lanes[8];
        _mm256_store_ps(lanes, acc);
        float off = 0.0f;
        for (int q = 0; q < 8; ++q) off += lanes[q];
        for (; k < end; ++k) off += op.values[k] * x[op.col_idx[k]];
        y[i] = op.diag[i] * x[i] - off;
    }
}

#endif // CYBER_FRONTIER_X86

} // namespace

bool DebyeOperator::valid() const noexcept {
    if (n == 0) return false;
    if (row_ptr.size() != static_cast<std::size_t>(n) + 1u) return false;
    if (diag.size() != n) return false;
    if (col_idx.size() != values.size()) return false;
    if (row_ptr.front() != 0u) return false;
    if (row_ptr.back() != values.size()) return false;
    if (!std::isfinite(kappa_sq) || kappa_sq < 0.0f) return false;
    for (uint32_t i = 0; i < n; ++i) {
        if (row_ptr[i] > row_ptr[i + 1]) return false;
        if (!std::isfinite(diag[i])) return false;
        for (uint32_t k = row_ptr[i]; k < row_ptr[i + 1]; ++k) {
            const int32_t j = col_idx[k];
            if (j < 0 || static_cast<uint32_t>(j) >= n) return false;
            if (!std::isfinite(values[k]) || values[k] < 0.0f) return false;
        }
    }
    /* Symmetry: every (i,j,w) has a matching (j,i,w). */
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t k = row_ptr[i]; k < row_ptr[i + 1]; ++k) {
            const uint32_t j = static_cast<uint32_t>(col_idx[k]);
            const float    w = values[k];
            bool found = false;
            for (uint32_t kk = row_ptr[j]; kk < row_ptr[j + 1]; ++kk) {
                if (col_idx[kk] == static_cast<int32_t>(i) &&
                    std::abs(values[kk] - w) <= 1e-6f * std::max(1.0f, std::abs(w))) {
                    found = true;
                    break;
                }
            }
            if (!found) return false;
        }
    }
    return true;
}

void DebyeOperator::apply_scalar(const float* x, float* y) const noexcept {
    for (uint32_t i = 0; i < n; ++i) {
        double off = 0.0;
        for (uint32_t k = row_ptr[i]; k < row_ptr[i + 1]; ++k) {
            off += static_cast<double>(values[k]) * static_cast<double>(x[col_idx[k]]);
        }
        y[i] = static_cast<float>(static_cast<double>(diag[i]) *
                                      static_cast<double>(x[i]) - off);
    }
}

void DebyeOperator::apply_avx2(const float* x, float* y) const noexcept {
#if defined(CYBER_FRONTIER_X86)
    apply_operator_avx2(*this, x, y);
#else
    apply_scalar(x, y);
#endif
}

void DebyeOperator::apply(const float* x, float* y, bool use_avx2) const noexcept {
    if (use_avx2 && plasma_avx2_available()) {
        apply_avx2(x, y);
    } else {
        apply_scalar(x, y);
    }
}

std::vector<double> DebyeOperator::dense_double() const {
    std::vector<double> a(static_cast<std::size_t>(n) * n, 0.0);
    for (uint32_t i = 0; i < n; ++i) {
        a[static_cast<std::size_t>(i) * n + i] = static_cast<double>(diag[i]);
        for (uint32_t k = row_ptr[i]; k < row_ptr[i + 1]; ++k) {
            a[static_cast<std::size_t>(i) * n + static_cast<std::size_t>(col_idx[k])] -=
                static_cast<double>(values[k]);
        }
    }
    return a;
}

DebyeBuild make_debye_operator(uint32_t n, double kappa_D,
                               const std::vector<DebyeEdge>& edges) {
    DebyeBuild out{};
    if (n == 0) {
        out.reason = "NODATA:segments-unmeasured";
        return out;
    }
    if (!(kappa_D > 0.0) || !std::isfinite(kappa_D)) {
        out.reason = "NODATA:kappa-unmeasured";
        return out;
    }
    const double kappa_sq = kappa_D * kappa_D;
    if (!std::isfinite(kappa_sq) || kappa_sq > static_cast<double>(std::numeric_limits<float>::max())) {
        out.reason = "NODATA:kappa-overflow";
        return out;
    }

    struct Entry {
        uint32_t i;
        uint32_t j;
        double   w;
    };
    std::vector<Entry> tri;
    tri.reserve(edges.size() * 2u);
    std::vector<double> self_weight(n, 0.0);
    for (const DebyeEdge& e : edges) {
        if (e.i >= n || e.j >= n) {
            out.reason = "NODATA:edge-out-of-range";
            return out;
        }
        if (!std::isfinite(static_cast<double>(e.weight)) || e.weight < 0.0f) {
            out.reason = "NODATA:edge-weight-unmeasured";
            return out;
        }
        if (e.weight == 0.0f) continue;
        if (e.i == e.j) {
            self_weight[e.i] += static_cast<double>(e.weight);
            continue;
        }
        tri.push_back(Entry{e.i, e.j, static_cast<double>(e.weight)});
        tri.push_back(Entry{e.j, e.i, static_cast<double>(e.weight)});
    }
    std::sort(tri.begin(), tri.end(), [](const Entry& a, const Entry& b) {
        return a.i != b.i ? a.i < b.i : a.j < b.j;
    });
    std::vector<Entry> merged;
    merged.reserve(tri.size());
    for (const Entry& e : tri) {
        if (!merged.empty() && merged.back().i == e.i && merged.back().j == e.j) {
            merged.back().w += e.w;
        } else {
            merged.push_back(e);
        }
    }

    DebyeOperator& op = out.op;
    op.n = n;
    op.kappa_sq = static_cast<float>(kappa_sq);
    op.row_ptr.assign(static_cast<std::size_t>(n) + 1u, 0u);
    for (const Entry& e : merged) ++op.row_ptr[e.i + 1u];
    for (uint32_t i = 0; i < n; ++i) op.row_ptr[i + 1u] += op.row_ptr[i];

    const std::size_t nnz = merged.size();
    op.col_idx.resize(nnz);
    op.values.resize(nnz);
    std::vector<uint32_t> cursor(op.row_ptr.begin(), op.row_ptr.end() - 1);
    for (const Entry& e : merged) {
        const uint32_t pos = cursor[e.i]++;
        op.col_idx[pos] = static_cast<int32_t>(e.j);
        op.values[pos]  = static_cast<float>(e.w);
    }

    op.diag.assign(n, 0.0f);
    for (uint32_t i = 0; i < n; ++i) {
        double degree = self_weight[i];
        for (uint32_t k = op.row_ptr[i]; k < op.row_ptr[i + 1]; ++k) {
            degree += static_cast<double>(op.values[k]);
        }
        const double d = kappa_sq + degree;
        if (!std::isfinite(d) || d > static_cast<double>(std::numeric_limits<float>::max())) {
            out.reason = "NODATA:diagonal-overflow";
            return out;
        }
        op.diag[i] = static_cast<float>(d);
    }

    if (!op.valid()) {
        out.reason = "NODATA:invalid-operator";
        return out;
    }
    out.ok = true;
    out.reason = "OK";
    return out;
}

DebyeCgResult debye_cg_solve(const DebyeOperator&      op,
                             const std::vector<float>& rho,
                             const DebyeCgConfig&      cfg) {
    DebyeCgResult res{};
    if (!op.valid()) {
        res.reason = "NODATA:invalid-operator";
        return res;
    }
    if (rho.size() != op.n) {
        res.reason = "NODATA:rhs-shape-mismatch";
        return res;
    }
    if (!(cfg.tolerance > 0.0) || !std::isfinite(cfg.tolerance)) {
        res.reason = "NODATA:tolerance-unmeasured";
        return res;
    }
    if (cfg.max_iterations == 0) {
        res.reason = "NODATA:cg-budget-zero";
        return res;
    }
    const uint32_t cap = std::min(cfg.max_iterations, kMaxCgIterations);
    res.used_avx2 = cfg.use_avx2 && plasma_avx2_available();

    const uint32_t n = op.n;
    res.phi.assign(n, 0.0f);
    std::vector<float> r(rho.begin(), rho.end());
    std::vector<float> p(r);
    std::vector<float> ap(n, 0.0f);

    const auto dotv = [&](const float* a, const float* b) -> double {
#if defined(CYBER_FRONTIER_X86)
        if (res.used_avx2) return dot_avx2(a, b, n);
#endif
        return dot_scalar(a, b, n);
    };
    const auto axpyv = [&](float alpha, const float* x, float* y) {
#if defined(CYBER_FRONTIER_X86)
        if (res.used_avx2) {
            axpy_avx2(alpha, x, y, n);
            return;
        }
#endif
        axpy_scalar(alpha, x, y, n);
    };

    const double b_norm = std::sqrt(dotv(rho.data(), rho.data()));
    if (b_norm == 0.0) {
        res.converged = true;
        res.reason    = "CONVERGED";
        return res;
    }

    double rr = dotv(r.data(), r.data());
    for (uint32_t it = 1; it <= cap; ++it) {
        op.apply(p.data(), ap.data(), res.used_avx2);
        const double p_ap = dotv(p.data(), ap.data());
        if (!(p_ap > 0.0) || !std::isfinite(p_ap)) {
            res.iterations = it;
            res.reason     = "NODATA:operator-not-spd";
            break;
        }
        const double alpha = rr / p_ap;
        axpyv(static_cast<float>(alpha), p.data(), res.phi.data());
        axpyv(static_cast<float>(-alpha), ap.data(), r.data());

        const double rr_new  = dotv(r.data(), r.data());
        const double resid   = std::sqrt(std::max(0.0, rr_new));
        res.iterations       = it;
        res.residual_l2      = resid;
        res.relative_residual = resid / b_norm;
        if (res.relative_residual <= cfg.tolerance) {
            res.converged = true;
            res.reason    = "CONVERGED";
            break;
        }
        const double beta = rr_new / rr;
        for (uint32_t i = 0; i < n; ++i) {
            p[i] = r[i] + static_cast<float>(beta) * p[i];
        }
        rr = rr_new;
    }
    if (!res.converged && res.reason.empty()) res.reason = "NODATA:cg-not-converged";
    return res;
}

/* ========================================================================== */
/* Landau echo damping                                                        */
/* ========================================================================== */

LandauDamping landau_echo_damping(double k, double lambda_D, double omega_p,
                                  double dt) {
    LandauDamping out{};
    if (!(k > 0.0) || !std::isfinite(k)) {
        out.reason = "NODATA:wavenumber-unmeasured";
        return out;
    }
    if (!(lambda_D > 0.0) || !std::isfinite(lambda_D)) {
        out.reason = "NODATA:debye-length-unmeasured";
        return out;
    }
    if (!(omega_p > 0.0) || !std::isfinite(omega_p)) {
        out.reason = "NODATA:plasma-frequency-unmeasured";
        return out;
    }
    if (!(dt >= 0.0) || !std::isfinite(dt)) {
        out.reason = "NODATA:dt-unmeasured";
        return out;
    }
    const double kld    = k * lambda_D;
    const double gamma  = -std::sqrt(std::numbers::pi / 8.0) * omega_p /
                         (kld * kld * kld) * std::exp(-0.5 / (kld * kld) - 1.5);
    out.gamma_L = gamma;
    out.weight  = std::exp(gamma * dt);
    out.ok      = true;
    out.reason  = "OK";
    return out;
}

/* ========================================================================== */
/* Boris pusher                                                               */
/* ========================================================================== */

namespace {

inline void cross3(const double a[3], const double b[3], double out[3]) noexcept {
    out[0] = a[1] * b[2] - a[2] * b[1];
    out[1] = a[2] * b[0] - a[0] * b[2];
    out[2] = a[0] * b[1] - a[1] * b[0];
}

} // namespace

bool boris_push(BorisState& state, double q_over_m, const double E[3],
                const double B[3], double dt) noexcept {
    if (!(dt > 0.0) || !std::isfinite(dt) || !std::isfinite(q_over_m)) return false;
    for (int a = 0; a < 3; ++a) {
        if (!std::isfinite(state.x[a]) || !std::isfinite(state.v[a]) ||
            !std::isfinite(E[a]) || !std::isfinite(B[a])) {
            return false;
        }
    }
    const double half = 0.5 * q_over_m * dt;
    double v_minus[3];
    for (int a = 0; a < 3; ++a) v_minus[a] = state.v[a] + half * E[a];

    double t[3];
    for (int a = 0; a < 3; ++a) t[a] = half * B[a];
    const double t2 = t[0] * t[0] + t[1] * t[1] + t[2] * t[2];
    const double s  = 2.0 / (1.0 + t2);

    double v_prime[3];
    cross3(v_minus, t, v_prime);
    for (int a = 0; a < 3; ++a) v_prime[a] += v_minus[a];

    double v_plus[3];
    cross3(v_prime, t, v_plus);
    for (int a = 0; a < 3; ++a) v_plus[a] = v_minus[a] + s * v_plus[a];

    for (int a = 0; a < 3; ++a) {
        state.v[a] = v_plus[a] + half * E[a];
        state.x[a] += state.v[a] * dt;
    }
    return true;
}

/* ========================================================================== */
/* Tokamak q(r) confinement                                                   */
/* ========================================================================== */

TokamakSafetyFactor tokamak_safety_factor(double r, double B_phi,
                                          double B_theta, double R0) {
    TokamakSafetyFactor out{};
    if (!(r >= 0.0) || !std::isfinite(r)) {
        out.reason = "NODATA:minor-radius-unmeasured";
        return out;
    }
    if (!(R0 > 0.0) || !std::isfinite(R0)) {
        out.reason = "NODATA:major-radius-unmeasured";
        return out;
    }
    if (!(B_phi >= 0.0) || !std::isfinite(B_phi)) {
        out.reason = "NODATA:toroidal-field-unmeasured";
        return out;
    }
    if (!(B_theta >= 0.0) || !std::isfinite(B_theta)) {
        out.reason = "NODATA:poloidal-field-unmeasured";
        return out;
    }
    if (B_theta == 0.0) {
        out.q = std::numeric_limits<double>::infinity();
    } else {
        out.q = (r * B_phi) / (R0 * B_theta);
    }
    out.ok     = true;
    out.reason = "OK";
    return out;
}

TokamakVerdict evaluate_tokamak_confinement(const TokamakInputs& in) {
    TokamakVerdict out{};
    if (!in.mem_measured || !(in.mem_target_bytes > 0.0) ||
        !std::isfinite(in.mem_target_bytes) || !std::isfinite(in.mem_headroom_bytes)) {
        out.reason = "NODATA:memory-unmeasured";
        return out;
    }
    if (!(in.max_lanes > 0.0) || !std::isfinite(in.max_lanes)) {
        out.reason = "NODATA:lanes-unmeasured";
        return out;
    }
    if (!(in.major_radius_R0 > 0.0) || !std::isfinite(in.major_radius_R0)) {
        out.reason = "NODATA:geometry-unmeasured";
        return out;
    }

    const double r = std::max(0.05, in.active_lanes / in.max_lanes);
    const double headroom_frac = in.mem_headroom_bytes / in.mem_target_bytes;
    const double b_phi = std::max(0.1, in.seals_per_min) * headroom_frac;
    const double b_theta = std::abs(in.wait_edges) / in.max_lanes +
                           in.alpha_psi * std::max(0.0, in.psi_some) +
                           in.alpha_429 * std::max(0.0, in.err_429_rate) + 1e-4;

    const TokamakSafetyFactor sf =
        tokamak_safety_factor(r, b_phi, b_theta, in.major_radius_R0);
    if (!sf.ok) {
        out.reason = sf.reason;
        return out;
    }
    out.q_safety      = sf.q;
    out.admit_allowed = sf.q > kTokamakSafetyMargin;
    out.reason        = out.admit_allowed ? "CONFINED" : "THROTTLE:kruskal-shafranov-margin";
    return out;
}

/* ========================================================================== */
/* Collisional Lenard-Bernstein Landau (z, v) phase-mixing kernel (K2)        */
/* ========================================================================== */

namespace {

void phase_shear_scalar(double* re, double* im,
                        const double* cos_kv, const double* sin_kv,
                        std::uint32_t bins) noexcept {
    for (std::uint32_t j = 0; j < bins; ++j) {
        const double r = re[j];
        const double m = im[j];
        const double c = cos_kv[j];
        const double s = sin_kv[j];
        /* (r + i m) * (c - i s) = (r*c + m*s) + i*(m*c - r*s) */
        re[j] = r * c + m * s;
        im[j] = m * c - r * s;
    }
}

#if defined(CYBER_FRONTIER_X86)
__attribute__((noinline, target("avx2,fma")))
void phase_shear_avx2(double* re, double* im,
                      const double* cos_kv, const double* sin_kv,
                      std::uint32_t bins) noexcept {
    std::uint32_t j = 0;
    for (; j + 4u <= bins; j += 4u) {
        const __m256d vr = _mm256_loadu_pd(re + j);
        const __m256d vm = _mm256_loadu_pd(im + j);
        const __m256d vc = _mm256_loadu_pd(cos_kv + j);
        const __m256d vs = _mm256_loadu_pd(sin_kv + j);
        const __m256d nr = _mm256_fmadd_pd(vr, vc, _mm256_mul_pd(vm, vs));
        const __m256d nm = _mm256_fnmadd_pd(vr, vs, _mm256_mul_pd(vm, vc));
        _mm256_storeu_pd(re + j, nr);
        _mm256_storeu_pd(im + j, nm);
    }
    for (; j < bins; ++j) {
        const double r = re[j];
        const double m = im[j];
        re[j] = r * cos_kv[j] + m * sin_kv[j];
        im[j] = m * cos_kv[j] - r * sin_kv[j];
    }
}
#endif

/* Unconditionally stable zero-flux Backward-Euler velocity diffusion via the
 * Thomas tridiagonal solver: (I - alpha * L_diff) x = rhs. */
void thomas_diffuse_solve(double* rhs, double alpha, std::uint32_t n) noexcept {
    if (!(alpha > 0.0) || n < 2u) return;
    double c_prime[kLandauVelocityBins];
    double d_prime[kLandauVelocityBins];

    const double b0 = 1.0 + alpha;
    const double c0 = -alpha;
    c_prime[0] = c0 / b0;
    d_prime[0] = rhs[0] / b0;

    for (std::uint32_t j = 1u; j < n; ++j) {
        const double aj = -alpha;
        const double bj = (j + 1u == n) ? (1.0 + alpha) : (1.0 + 2.0 * alpha);
        const double cj = (j + 1u == n) ? 0.0 : -alpha;
        const double denom = bj - aj * c_prime[j - 1u];
        c_prime[j] = cj / denom;
        d_prime[j] = (rhs[j] - aj * d_prime[j - 1u]) / denom;
    }

    rhs[n - 1u] = d_prime[n - 1u];
    for (std::uint32_t j = n - 1u; j-- > 0u;) {
        rhs[j] = d_prime[j] - c_prime[j] * rhs[j + 1u];
    }
}

void build_velocity_grid(std::array<double, kLandauVelocityBins>& v_grid,
                         double v_max, double& dv) noexcept {
    dv = (2.0 * v_max) / static_cast<double>(kLandauVelocityBins);
    for (std::uint32_t j = 0; j < kLandauVelocityBins; ++j) {
        v_grid[j] = -v_max + (static_cast<double>(j) + 0.5) * dv;
    }
}

} // namespace

LandauPhaseMixResult landau_phase_mix_step(
    const std::array<double, kLandauVelocityBins>& g0_re,
    const std::array<double, kLandauVelocityBins>& g0_im,
    const LandauPhaseMixConfig& cfg) {
    LandauPhaseMixResult res{};
    constexpr std::uint32_t B = kLandauVelocityBins;

    if (!(cfg.k > 0.0) || !std::isfinite(cfg.k)) {
        res.reason = "NODATA:wavenumber-unmeasured";
        return res;
    }
    if (!(cfg.dt > 0.0) || !std::isfinite(cfg.dt)) {
        res.reason = "NODATA:dt-unmeasured";
        return res;
    }
    if (!(cfg.nu >= 0.0) || !std::isfinite(cfg.nu)) {
        res.reason = "NODATA:collision-freq-unmeasured";
        return res;
    }
    if (!(cfg.v_th > 0.0) || !std::isfinite(cfg.v_th) ||
        !(cfg.v_max > 0.0) || !std::isfinite(cfg.v_max)) {
        res.reason = "NODATA:velocity-grid-invalid";
        return res;
    }
    if (cfg.steps == 0u) {
        res.reason = "NODATA:steps-zero";
        return res;
    }
    if (!(cfg.recurrence_threshold > 0.0) || !std::isfinite(cfg.recurrence_threshold)) {
        res.reason = "NODATA:recurrence-threshold-invalid";
        return res;
    }
    for (std::uint32_t j = 0; j < B; ++j) {
        if (!std::isfinite(g0_re[j]) || !std::isfinite(g0_im[j])) {
            res.reason = "NODATA:non-finite-initial-state";
            return res;
        }
    }

    build_velocity_grid(res.v_grid, cfg.v_max, res.dv);
    res.recurrence_time_est = (2.0 * std::numbers::pi) / (cfg.k * res.dv);
    res.used_avx2 = cfg.use_avx2 && plasma_avx2_available();

    std::array<double, B> cos_kv{};
    std::array<double, B> sin_kv{};
    for (std::uint32_t j = 0; j < B; ++j) {
        const double ang = cfg.k * res.v_grid[j] * cfg.dt;
        cos_kv[j] = std::cos(ang);
        sin_kv[j] = std::sin(ang);
    }

    double rho0_re = 0.0;
    double rho0_im = 0.0;
    for (std::uint32_t j = 0; j < B; ++j) {
        rho0_re += g0_re[j] * res.dv;
        rho0_im += g0_im[j] * res.dv;
    }
    res.rho0_abs = std::hypot(rho0_re, rho0_im);
    if (!(res.rho0_abs > 1e-15)) {
        res.reason = "NODATA:zero-initial-density";
        return res;
    }

    const double alpha = (cfg.nu * cfg.v_th * cfg.v_th * cfg.dt) / (res.dv * res.dv);
    const std::uint32_t h_factor = std::max(2u, cfg.horizon_factor);
    const std::uint32_t check_steps = cfg.steps * h_factor;

    std::array<double, B> re = g0_re;
    std::array<double, B> im = g0_im;
    double min_ratio = 1.0;
    double max_dist = 0.0;
    double max_rebound = 0.0;
    res.steps_checked = check_steps;

    for (std::uint32_t s = 1u; s <= check_steps; ++s) {
#if defined(CYBER_FRONTIER_X86)
        if (res.used_avx2) {
            phase_shear_avx2(re.data(), im.data(), cos_kv.data(), sin_kv.data(), B);
        } else {
            phase_shear_scalar(re.data(), im.data(), cos_kv.data(), sin_kv.data(), B);
        }
#else
        phase_shear_scalar(re.data(), im.data(), cos_kv.data(), sin_kv.data(), B);
#endif
        if (alpha > 0.0) {
            thomas_diffuse_solve(re.data(), alpha, B);
            thomas_diffuse_solve(im.data(), alpha, B);
        }

        double rr = 0.0;
        double ri = 0.0;
        for (std::uint32_t j = 0; j < B; ++j) {
            rr += re[j] * res.dv;
            ri += im[j] * res.dv;
        }
        const double rho_abs = std::hypot(rr, ri);
        const double ratio = rho_abs / res.rho0_abs;
        const double dist = std::hypot(rr - rho0_re, ri - rho0_im) / res.rho0_abs;

        if (s == cfg.steps) {
            res.g_re = re;
            res.g_im = im;
            res.rho_final_abs = rho_abs;
        }

        if (ratio < min_ratio) min_ratio = ratio;
        if (dist > max_dist) max_dist = dist;

        const double rho_rebound = ratio - min_ratio;
        const double dist_rebound = max_dist - dist;
        const double rebound = std::max(rho_rebound, dist_rebound);
        if (rebound > max_rebound) max_rebound = rebound;
    }

    res.min_rho_ratio = min_ratio;
    res.max_dist_from_rho0 = max_dist;
    res.recurrence_rebound = max_rebound;
    res.recurrence_detected = max_rebound > cfg.recurrence_threshold;

    if (res.recurrence_detected) {
        res.ok = false;
        res.reason = "NODATA:recurrence-time";
        return res;
    }
    res.ok = std::isfinite(res.rho_final_abs) && std::isfinite(res.recurrence_rebound);
    res.reason = res.ok ? "OK" : "NODATA:non-finite-landau";
    return res;
}

LandauPhaseMixResult landau_phase_mix_step(double rho0,
                                           const LandauPhaseMixConfig& cfg) {
    LandauPhaseMixResult fail{};
    if (!std::isfinite(rho0) || !(cfg.v_th > 0.0) || !(cfg.v_max > 0.0)) {
        fail.reason = "NODATA:invalid-initial-amplitude";
        return fail;
    }
    std::array<double, kLandauVelocityBins> v_grid{};
    double dv = 0.0;
    build_velocity_grid(v_grid, cfg.v_max, dv);
    std::array<double, kLandauVelocityBins> g0_re{};
    std::array<double, kLandauVelocityBins> g0_im{};
    double norm = 0.0;
    const double inv_2vt2 = 0.5 / (cfg.v_th * cfg.v_th);
    for (std::uint32_t j = 0; j < kLandauVelocityBins; ++j) {
        g0_re[j] = std::exp(-v_grid[j] * v_grid[j] * inv_2vt2);
        norm += g0_re[j] * dv;
    }
    if (!(norm > 0.0)) {
        fail.reason = "NODATA:zero-maxwellian";
        return fail;
    }
    const double scale = rho0 / norm;
    for (double& v : g0_re) v *= scale;
    return landau_phase_mix_step(g0_re, g0_im, cfg);
}

} // namespace cyber::frontier
