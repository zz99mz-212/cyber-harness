/* E05 - SO(8) non-Abelian Wilson-loop curvature detector.
 * Plan 31 §6 (E05), Appendix C.4, CW_31_25.  Lane P31-L11.5.
 * Deterministic classical CPU code only. */

#include "cyber/frontier_wilson.hpp"

#include <algorithm>
#include <cmath>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_FRONTIER_X86 1
#endif

namespace cyber::frontier {

LinkMatrixSO8 LinkMatrixSO8::identity() noexcept {
    LinkMatrixSO8 id{};
    for (uint32_t i = 0; i < kSo8Dim; ++i) id.m[i][i] = 1.0f;
    return id;
}

So8Double So8Double::identity() noexcept {
    So8Double id{};
    for (uint32_t i = 0; i < kSo8Dim; ++i) id.m[i][i] = 1.0;
    return id;
}

bool wilson_avx2_available() noexcept {
#if defined(CYBER_FRONTIER_X86) && (defined(__GNUC__) || defined(__clang__))
    return __builtin_cpu_supports("avx2") != 0 && __builtin_cpu_supports("fma") != 0;
#else
    return false;
#endif
}

/* ========================================================================== */
/* 8x8 products                                                               */
/* ========================================================================== */

namespace {

#if defined(CYBER_FRONTIER_X86)

__attribute__((noinline, noipa, target("avx2,fma")))
void mul_so8_avx2_impl(const float* a, const float* b, float* c) noexcept {
    /* All eight rows of B live in ymm0..ymm7 (plus b0..b7 temporaries) for the
     * whole product: 256 B = 4 cache lines, no reloads.
     * Raw float* parameters ensure GCC emits vmovups (never vmovaps) even when
     * a non-AVX2 caller passes an NRVO stack slot. */
    const __m256 b0 = _mm256_loadu_ps(b + 0 * 8);
    const __m256 b1 = _mm256_loadu_ps(b + 1 * 8);
    const __m256 b2 = _mm256_loadu_ps(b + 2 * 8);
    const __m256 b3 = _mm256_loadu_ps(b + 3 * 8);
    const __m256 b4 = _mm256_loadu_ps(b + 4 * 8);
    const __m256 b5 = _mm256_loadu_ps(b + 5 * 8);
    const __m256 b6 = _mm256_loadu_ps(b + 6 * 8);
    const __m256 b7 = _mm256_loadu_ps(b + 7 * 8);
    for (int i = 0; i < 8; ++i) {
        const float* ai = a + i * 8;
        __m256 acc = _mm256_mul_ps(_mm256_broadcast_ss(ai + 0), b0);
        acc = _mm256_fmadd_ps(_mm256_broadcast_ss(ai + 1), b1, acc);
        acc = _mm256_fmadd_ps(_mm256_broadcast_ss(ai + 2), b2, acc);
        acc = _mm256_fmadd_ps(_mm256_broadcast_ss(ai + 3), b3, acc);
        acc = _mm256_fmadd_ps(_mm256_broadcast_ss(ai + 4), b4, acc);
        acc = _mm256_fmadd_ps(_mm256_broadcast_ss(ai + 5), b5, acc);
        acc = _mm256_fmadd_ps(_mm256_broadcast_ss(ai + 6), b6, acc);
        acc = _mm256_fmadd_ps(_mm256_broadcast_ss(ai + 7), b7, acc);
        _mm256_storeu_ps(c + i * 8, acc);
    }
}

#endif // CYBER_FRONTIER_X86

} // namespace

LinkMatrixSO8 mul_so8_avx2(const LinkMatrixSO8& a, const LinkMatrixSO8& b) noexcept {
#if defined(CYBER_FRONTIER_X86)
    LinkMatrixSO8 c{};
    mul_so8_avx2_impl(&a.m[0][0], &b.m[0][0], &c.m[0][0]);
    return c;
#else
    return mul_so8_scalar(a, b);
#endif
}

LinkMatrixSO8 mul_so8_scalar(const LinkMatrixSO8& a, const LinkMatrixSO8& b) noexcept {
    LinkMatrixSO8 c{};
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) {
            double s = 0.0;
            for (uint32_t k = 0; k < kSo8Dim; ++k) {
                s += static_cast<double>(a.m[i][k]) * static_cast<double>(b.m[k][j]);
            }
            c.m[i][j] = static_cast<float>(s);
        }
    }
    return c;
}

LinkMatrixSO8 mul_so8(const LinkMatrixSO8& a, const LinkMatrixSO8& b,
                      bool use_avx2) noexcept {
    if (use_avx2 && wilson_avx2_available()) return mul_so8_avx2(a, b);
    return mul_so8_scalar(a, b);
}

So8Double mul_so8_double(const So8Double& a, const So8Double& b) noexcept {
    So8Double c{};
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) {
            double s = 0.0;
            for (uint32_t k = 0; k < kSo8Dim; ++k) s += a.m[i][k] * b.m[k][j];
            c.m[i][j] = s;
        }
    }
    return c;
}

/* ========================================================================== */
/* Conversions, transposes, orthogonality                                      */
/* ========================================================================== */

LinkMatrixSO8 so8_transpose(const LinkMatrixSO8& a) noexcept {
    LinkMatrixSO8 t{};
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) t.m[i][j] = a.m[j][i];
    }
    return t;
}

So8Double so8_transpose_double(const So8Double& a) noexcept {
    So8Double t{};
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) t.m[i][j] = a.m[j][i];
    }
    return t;
}

So8Double so8_to_double(const LinkMatrixSO8& a) noexcept {
    So8Double d{};
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) d.m[i][j] = static_cast<double>(a.m[i][j]);
    }
    return d;
}

LinkMatrixSO8 so8_to_float(const So8Double& a) noexcept {
    LinkMatrixSO8 f{};
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) f.m[i][j] = static_cast<float>(a.m[i][j]);
    }
    return f;
}

double so8_orthogonality_error(const LinkMatrixSO8& a) noexcept {
    return so8_orthogonality_error(so8_to_double(a));
}

double so8_orthogonality_error(const So8Double& a) noexcept {
    double worst = 0.0;
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) {
            double s = 0.0;
            for (uint32_t k = 0; k < kSo8Dim; ++k) s += a.m[k][i] * a.m[k][j];
            const double target = (i == j) ? 1.0 : 0.0;
            worst = std::max(worst, std::abs(s - target));
        }
    }
    return worst;
}

/* ========================================================================== */
/* Cayley transform                                                           */
/* ========================================================================== */

namespace {

/* Solve (I - A/2) U = (I + A/2) by Gauss-Jordan with partial pivoting. */
bool cayley_core(const double gen[kSo8Dim][kSo8Dim], double out[kSo8Dim][kSo8Dim],
                 std::string& reason) {
    double a[kSo8Dim][kSo8Dim];
    double scale = 0.0;
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) {
            if (!std::isfinite(gen[i][j])) {
                reason = "NODATA:generator-unmeasured";
                return false;
            }
            a[i][j] = gen[i][j];
            scale = std::max(scale, std::abs(gen[i][j]));
        }
    }
    const double tol = 1e-9 * std::max(1.0, scale);
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = i + 1; j < kSo8Dim; ++j) {
            if (std::abs(a[i][j] + a[j][i]) > tol) {
                reason = "NODATA:generator-not-antisymmetric";
                return false;
            }
        }
    }
    /* Use the exactly antisymmetric part so the Cayley image is orthogonal. */
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        a[i][i] = 0.0;
        for (uint32_t j = i + 1; j < kSo8Dim; ++j) {
            const double s = 0.5 * (a[i][j] - a[j][i]);
            a[i][j] = s;
            a[j][i] = -s;
        }
    }

    double aug[kSo8Dim][2 * kSo8Dim];
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) {
            const double id = (i == j) ? 1.0 : 0.0;
            aug[i][j]           = id - 0.5 * a[i][j]; // (I - A/2)
            aug[i][kSo8Dim + j] = id + 0.5 * a[i][j]; // (I + A/2)
        }
    }

    for (uint32_t col = 0; col < kSo8Dim; ++col) {
        uint32_t pivot = col;
        double best = std::abs(aug[col][col]);
        for (uint32_t r = col + 1; r < kSo8Dim; ++r) {
            const double v = std::abs(aug[r][col]);
            if (v > best) {
                best  = v;
                pivot = r;
            }
        }
        if (!(best > 1e-12)) {
            reason = "NODATA:cayley-singular";
            return false;
        }
        if (pivot != col) {
            for (uint32_t j = 0; j < 2 * kSo8Dim; ++j) std::swap(aug[col][j], aug[pivot][j]);
        }
        const double inv = 1.0 / aug[col][col];
        for (uint32_t j = 0; j < 2 * kSo8Dim; ++j) aug[col][j] *= inv;
        for (uint32_t r = 0; r < kSo8Dim; ++r) {
            if (r == col) continue;
            const double f = aug[r][col];
            if (f == 0.0) continue;
            for (uint32_t j = 0; j < 2 * kSo8Dim; ++j) aug[r][j] -= f * aug[col][j];
        }
    }

    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) out[i][j] = aug[i][kSo8Dim + j];
    }
    reason = "OK";
    return true;
}

} // namespace

So8LinkResult cayley_so8(const double generator[kSo8Dim][kSo8Dim]) {
    So8LinkResult out{};
    double u[kSo8Dim][kSo8Dim];
    if (!cayley_core(generator, u, out.reason)) return out;
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) out.link.m[i][j] = static_cast<float>(u[i][j]);
    }
    out.ok = true;
    return out;
}

So8DoubleResult cayley_so8_double(const double generator[kSo8Dim][kSo8Dim]) {
    So8DoubleResult out{};
    if (!cayley_core(generator, out.link.m, out.reason)) return out;
    out.ok = true;
    return out;
}

/* ========================================================================== */
/* Wilson action                                                              */
/* ========================================================================== */

namespace {

WilsonAction pack_action(const So8Double& h) {
    WilsonAction out{};
    out.trace = 0.0;
    double frob = 0.0;
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        out.trace += h.m[i][i];
        for (uint32_t j = 0; j < kSo8Dim; ++j) {
            const double d = h.m[i][j] - ((i == j) ? 1.0 : 0.0);
            frob += d * d;
        }
    }
    out.s_w               = 1.0 - out.trace / static_cast<double>(kSo8Dim);
    out.s_w_frobenius     = frob / 16.0;
    out.holonomy_orthogonality_error = so8_orthogonality_error(h);
    out.ok                = true;
    out.reason            = "OK";
    return out;
}

} // namespace

WilsonAction wilson_action_avx2(const std::vector<LinkMatrixSO8>& cycle_links) {
    if (!wilson_avx2_available()) {
        WilsonAction out = wilson_action_scalar(cycle_links);
        out.used_avx2    = false;
        out.reason       = "OK:scalar-fallback";
        return out;
    }
    LinkMatrixSO8 h = LinkMatrixSO8::identity();
    for (const LinkMatrixSO8& u : cycle_links) h = mul_so8_avx2(u, h);
    WilsonAction out = pack_action(so8_to_double(h));
    out.used_avx2    = true;
    out.reason       = "OK";
    return out;
}

WilsonAction wilson_action_scalar(const std::vector<LinkMatrixSO8>& cycle_links) {
    LinkMatrixSO8 h = LinkMatrixSO8::identity();
    for (const LinkMatrixSO8& u : cycle_links) h = mul_so8_scalar(u, h);
    WilsonAction out = pack_action(so8_to_double(h));
    out.used_avx2    = false;
    out.reason       = "OK";
    return out;
}

WilsonAction wilson_action_double(const std::vector<So8Double>& cycle_links) {
    So8Double h = So8Double::identity();
    for (const So8Double& u : cycle_links) h = mul_so8_double(u, h);
    return pack_action(h);
}

} // namespace cyber::frontier
