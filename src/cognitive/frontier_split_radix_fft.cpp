// Plan 37 T1 - split-radix SoA complex FFT, scalar / AVX2 twins.
//
// See include/cyber/frontier_split_radix_fft.hpp for the operator, the
// L-butterfly formulas and the bit-exactness argument between the twins.

#include "cyber/frontier_split_radix_fft.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <limits>
#include <utility>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

namespace cyber::frontier {

namespace {

constexpr double kTwoPi = 6.283185307179586476925286766559;

std::atomic<std::uint64_t> g_sr_avx2_calls{0};
std::atomic<std::uint64_t> g_sr_scalar_calls{0};

bool sr_cpu_has_avx2() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}

void sr_bit_reverse(float* re, float* im, std::size_t n) noexcept {
    for (std::size_t i = 1, j = 0; i < n; ++i) {
        std::size_t bit = n >> 1;
        for (; (j & bit) != 0; bit >>= 1) j ^= bit;
        j |= bit;
        if (i < j) {
            std::swap(re[i], re[j]);
            std::swap(im[i], im[j]);
        }
    }
}

// Scalar recursive split-radix DIT on a contiguous bit-reversed block.
void sr_rec_scalar(float* re, float* im, std::size_t n,
                   const float* w1r, const float* w1i,
                   const float* w3r, const float* w3i,
                   std::size_t n_total, bool inverse) noexcept {
    if (n <= 1) return;
    if (n == 2) {
        const float ar = re[0], ai = im[0];
        const float br = re[1], bi = im[1];
        re[0] = ar + br;
        im[0] = ai + bi;
        re[1] = ar - br;
        im[1] = ai - bi;
        return;
    }
    const std::size_t m4 = n / 4;
    sr_rec_scalar(re, im, n / 2, w1r, w1i, w3r, w3i, n_total, inverse);
    sr_rec_scalar(re + n / 2, im + n / 2, m4, w1r, w1i, w3r, w3i, n_total, inverse);
    sr_rec_scalar(re + 3 * m4, im + 3 * m4, m4, w1r, w1i, w3r, w3i, n_total, inverse);
    // This level's twiddle table: offset(n_total, n) = n_total/2 - n/2.
    const std::size_t lvl = n_total / 2 - n / 2;
    for (std::size_t k = 0; k < m4; ++k) {
        const float e0r = re[k], e0i = im[k];
        const float e1r = re[k + m4], e1i = im[k + m4];
        const float o1r = re[k + 2 * m4], o1i = im[k + 2 * m4];
        const float o3r = re[k + 3 * m4], o3i = im[k + 3 * m4];
        const float a1r = w1r[lvl + k], a1i = w1i[lvl + k];
        const float a3r = w3r[lvl + k], a3i = w3i[lvl + k];
        const float t1r = o1r * a1r - o1i * a1i;
        const float t1i = o1r * a1i + o1i * a1r;
        const float t2r = o3r * a3r - o3i * a3i;
        const float t2i = o3r * a3i + o3i * a3r;
        re[k] = (e0r + t1r) + t2r;
        im[k] = (e0i + t1i) + t2i;
        re[k + 2 * m4] = (e0r - t1r) - t2r;
        im[k + 2 * m4] = (e0i - t1i) - t2i;
        const float dr = t1r - t2r;
        const float di = t1i - t2i;
        if (inverse) {
            re[k + m4] = e1r - di;
            im[k + m4] = e1i + dr;
            re[k + 3 * m4] = e1r + di;
            im[k + 3 * m4] = e1i - dr;
        } else {
            re[k + m4] = e1r + di;
            im[k + m4] = e1i - dr;
            re[k + 3 * m4] = e1r - di;
            im[k + 3 * m4] = e1i + dr;
        }
    }
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2")))
void sr_rec_avx2(float* re, float* im, std::size_t n,
                 const float* w1r, const float* w1i,
                 const float* w3r, const float* w3i,
                 std::size_t n_total, bool inverse) noexcept {
    if (n <= 1) return;
    if (n == 2) {
        const float ar = re[0], ai = im[0];
        const float br = re[1], bi = im[1];
        re[0] = ar + br;
        im[0] = ai + bi;
        re[1] = ar - br;
        im[1] = ai - bi;
        return;
    }
    const std::size_t m4 = n / 4;
    sr_rec_avx2(re, im, n / 2, w1r, w1i, w3r, w3i, n_total, inverse);
    sr_rec_avx2(re + n / 2, im + n / 2, m4, w1r, w1i, w3r, w3i, n_total, inverse);
    sr_rec_avx2(re + 3 * m4, im + 3 * m4, m4, w1r, w1i, w3r, w3i, n_total, inverse);
    const std::size_t lvl = n_total / 2 - n / 2;

    std::size_t k = 0;
    for (; k + 8 <= m4; k += 8) {
        const __m256 e0r = _mm256_loadu_ps(re + k);
        const __m256 e0i = _mm256_loadu_ps(im + k);
        const __m256 e1r = _mm256_loadu_ps(re + k + m4);
        const __m256 e1i = _mm256_loadu_ps(im + k + m4);
        const __m256 o1r = _mm256_loadu_ps(re + k + 2 * m4);
        const __m256 o1i = _mm256_loadu_ps(im + k + 2 * m4);
        const __m256 o3r = _mm256_loadu_ps(re + k + 3 * m4);
        const __m256 o3i = _mm256_loadu_ps(im + k + 3 * m4);
        const __m256 a1r = _mm256_loadu_ps(w1r + lvl + k);
        const __m256 a1i = _mm256_loadu_ps(w1i + lvl + k);
        const __m256 a3r = _mm256_loadu_ps(w3r + lvl + k);
        const __m256 a3i = _mm256_loadu_ps(w3i + lvl + k);
        const __m256 t1r = _mm256_sub_ps(_mm256_mul_ps(o1r, a1r), _mm256_mul_ps(o1i, a1i));
        const __m256 t1i = _mm256_add_ps(_mm256_mul_ps(o1r, a1i), _mm256_mul_ps(o1i, a1r));
        const __m256 t2r = _mm256_sub_ps(_mm256_mul_ps(o3r, a3r), _mm256_mul_ps(o3i, a3i));
        const __m256 t2i = _mm256_add_ps(_mm256_mul_ps(o3r, a3i), _mm256_mul_ps(o3i, a3r));
        _mm256_storeu_ps(re + k, _mm256_add_ps(_mm256_add_ps(e0r, t1r), t2r));
        _mm256_storeu_ps(im + k, _mm256_add_ps(_mm256_add_ps(e0i, t1i), t2i));
        _mm256_storeu_ps(re + k + 2 * m4, _mm256_sub_ps(_mm256_sub_ps(e0r, t1r), t2r));
        _mm256_storeu_ps(im + k + 2 * m4, _mm256_sub_ps(_mm256_sub_ps(e0i, t1i), t2i));
        const __m256 dr = _mm256_sub_ps(t1r, t2r);
        const __m256 di = _mm256_sub_ps(t1i, t2i);
        if (inverse) {
            _mm256_storeu_ps(re + k + m4, _mm256_sub_ps(e1r, di));
            _mm256_storeu_ps(im + k + m4, _mm256_add_ps(e1i, dr));
            _mm256_storeu_ps(re + k + 3 * m4, _mm256_add_ps(e1r, di));
            _mm256_storeu_ps(im + k + 3 * m4, _mm256_sub_ps(e1i, dr));
        } else {
            _mm256_storeu_ps(re + k + m4, _mm256_add_ps(e1r, di));
            _mm256_storeu_ps(im + k + m4, _mm256_sub_ps(e1i, dr));
            _mm256_storeu_ps(re + k + 3 * m4, _mm256_sub_ps(e1r, di));
            _mm256_storeu_ps(im + k + 3 * m4, _mm256_add_ps(e1i, dr));
        }
    }
    // Scalar tail: identical arithmetic order to the vector body.
    for (; k < m4; ++k) {
        const float e0r = re[k], e0i = im[k];
        const float e1r = re[k + m4], e1i = im[k + m4];
        const float o1r = re[k + 2 * m4], o1i = im[k + 2 * m4];
        const float o3r = re[k + 3 * m4], o3i = im[k + 3 * m4];
        const float a1r = w1r[lvl + k], a1i = w1i[lvl + k];
        const float a3r = w3r[lvl + k], a3i = w3i[lvl + k];
        const float t1r = o1r * a1r - o1i * a1i;
        const float t1i = o1r * a1i + o1i * a1r;
        const float t2r = o3r * a3r - o3i * a3i;
        const float t2i = o3r * a3i + o3i * a3r;
        re[k] = (e0r + t1r) + t2r;
        im[k] = (e0i + t1i) + t2i;
        re[k + 2 * m4] = (e0r - t1r) - t2r;
        im[k + 2 * m4] = (e0i - t1i) - t2i;
        const float dr = t1r - t2r;
        const float di = t1i - t2i;
        if (inverse) {
            re[k + m4] = e1r - di;
            im[k + m4] = e1i + dr;
            re[k + 3 * m4] = e1r + di;
            im[k + 3 * m4] = e1i - dr;
        } else {
            re[k + m4] = e1r + di;
            im[k + m4] = e1i - dr;
            re[k + 3 * m4] = e1r - di;
            im[k + 3 * m4] = e1i + dr;
        }
    }
}
#endif // x86

bool sr_is_pow2(std::size_t n) noexcept { return n != 0 && (n & (n - 1)) == 0; }

} // namespace

SplitRadixDispatchCounters split_radix_dispatch_counters() noexcept {
    return SplitRadixDispatchCounters{
        g_sr_avx2_calls.load(std::memory_order_relaxed),
        g_sr_scalar_calls.load(std::memory_order_relaxed),
    };
}

void split_radix_reset_dispatch_counters() noexcept {
    g_sr_avx2_calls.store(0, std::memory_order_relaxed);
    g_sr_scalar_calls.store(0, std::memory_order_relaxed);
}

bool split_radix_avx2_available() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    return sr_cpu_has_avx2();
#else
    return false;
#endif
}

std::uint64_t split_radix_real_mul_count(std::size_t n) noexcept {
    if (n < 4 || !sr_is_pow2(n)) return 0;
    std::uint64_t m1 = 0;  // M(1)
    std::uint64_t m2 = 0;  // M(2)
    for (std::size_t m = 4; m <= n; m *= 2) {
        const std::uint64_t cur = m2 + 2 * m1 + 2 * static_cast<std::uint64_t>(m);
        m1 = m2;
        m2 = cur;
    }
    return m2;
}

std::uint64_t radix2_real_mul_count(std::size_t n) noexcept {
    if (n < 2 || !sr_is_pow2(n)) return 0;
    std::uint64_t logn = 0;
    for (std::size_t t = n; t > 1; t >>= 1) ++logn;
    return 2 * static_cast<std::uint64_t>(n) * logn;
}

SplitRadixPlan::SplitRadixPlan(std::size_t n, bool inverse)
    : n_(n), inverse_(inverse), valid_(sr_is_pow2(n)) {
    if (!valid_ || n_ < 4) return;
    const std::size_t total = n_ / 2 - 1;  // sum over levels m=n..4 of m/4
    w1r_.resize(total);
    w1i_.resize(total);
    w3r_.resize(total);
    w3i_.resize(total);
    const double sign = inverse_ ? 1.0 : -1.0;
    for (std::size_t m = n; m >= 4; m /= 2) {
        const std::size_t off = n_ / 2 - m / 2;
        const std::size_t len = m / 4;
        const double dm = static_cast<double>(m);
        for (std::size_t j = 0; j < len; ++j) {
            const double a1 = sign * kTwoPi * static_cast<double>(j) / dm;
            const double a3 = 3.0 * a1;
            w1r_[off + j] = static_cast<float>(std::cos(a1));
            w1i_[off + j] = static_cast<float>(std::sin(a1));
            w3r_[off + j] = static_cast<float>(std::cos(a3));
            w3i_[off + j] = static_cast<float>(std::sin(a3));
        }
        if (m == 4) break;
    }
}

bool SplitRadixPlan::run_scalar(float* re, float* im) const noexcept {
    if (!valid_ || !re || !im) return false;
    if (n_ > 1) sr_bit_reverse(re, im, n_);
    if (n_ >= 2) {
        sr_rec_scalar(re, im, n_, w1r_.data(), w1i_.data(), w3r_.data(), w3i_.data(),
                      n_, inverse_);
    }
    if (n_ > 1) g_sr_scalar_calls.fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool SplitRadixPlan::run_avx2(float* re, float* im) const noexcept {
#if defined(__x86_64__) || defined(__i386__)
    if (!valid_ || !re || !im || !sr_cpu_has_avx2()) return false;
    if (n_ > 1) sr_bit_reverse(re, im, n_);
    if (n_ >= 2) {
        sr_rec_avx2(re, im, n_, w1r_.data(), w1i_.data(), w3r_.data(), w3i_.data(),
                    n_, inverse_);
    }
    if (n_ > 1) g_sr_avx2_calls.fetch_add(1, std::memory_order_relaxed);
    return true;
#else
    (void)re;
    (void)im;
    return false;
#endif
}

bool SplitRadixPlan::run(float* re, float* im) const noexcept {
    if (!valid_ || !re || !im) return false;
#if defined(__x86_64__) || defined(__i386__)
    if (n_ >= 16 && sr_cpu_has_avx2()) return run_avx2(re, im);
#endif
    return run_scalar(re, im);
}

double split_radix_max_abs_error_vs_dft(const float* re, const float* im,
                                       std::size_t n) noexcept {
    if (n == 0) return 0.0;
    if (!re || !im || !sr_is_pow2(n)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    std::vector<float> fr(re, re + n);
    std::vector<float> fi(im, im + n);
    SplitRadixPlan plan(n, /*inverse=*/false);
    if (!plan.run_scalar(fr.data(), fi.data())) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    double worst = 0.0;
    for (std::size_t k = 0; k < n; ++k) {
        double sr = 0.0;
        double si = 0.0;
        for (std::size_t j = 0; j < n; ++j) {
            const double ang = -kTwoPi * static_cast<double>(j) *
                               static_cast<double>(k) / static_cast<double>(n);
            const double c = std::cos(ang);
            const double s = std::sin(ang);
            const double xr = static_cast<double>(re[j]);
            const double xi = static_cast<double>(im[j]);
            sr += xr * c - xi * s;
            si += xr * s + xi * c;
        }
        const double er = sr - static_cast<double>(fr[k]);
        const double ei = si - static_cast<double>(fi[k]);
        worst = std::max(worst, std::sqrt(er * er + ei * ei));
    }
    return worst;
}

double split_radix_roundtrip_error(const float* re, const float* im,
                                  std::size_t n) noexcept {
    if (!re || !im || !sr_is_pow2(n)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    if (n <= 1) return 0.0;
    std::vector<float> fr(re, re + n);
    std::vector<float> fi(im, im + n);
    SplitRadixPlan fwd(n, /*inverse=*/false);
    SplitRadixPlan inv(n, /*inverse=*/true);
    if (!fwd.run_scalar(fr.data(), fi.data()) || !inv.run_scalar(fr.data(), fi.data())) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    const double scale = 1.0 / static_cast<double>(n);
    double worst = 0.0;
    for (std::size_t k = 0; k < n; ++k) {
        const double dr = static_cast<double>(fr[k]) * scale - static_cast<double>(re[k]);
        const double di = static_cast<double>(fi[k]) * scale - static_cast<double>(im[k]);
        worst = std::max(worst, std::sqrt(dr * dr + di * di));
    }
    return worst;
}

} // namespace cyber::frontier
