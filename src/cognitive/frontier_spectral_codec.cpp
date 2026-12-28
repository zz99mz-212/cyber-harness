/* E12 - spectral/lattice codec primitives: KulischI128 Q32.32 exact
 * accumulation, wire-strict CodecByteReceipt, AVX2 FWHT with a scalar twin and
 * deterministic byte-rANS.
 * Plan 31 Wave 12, lane P31-L12.5 (CW_31_32, Appendix D.3 / O.3).
 * Classical CPU arithmetic only; no quantum speedup is claimed. */

#include "cyber/frontier_spectral_codec.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <vector>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <sys/uio.h>
#include <unistd.h>
#if defined(__linux__)
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#endif
#endif

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

/* ThreadSanitizer does not support std::atomic_thread_fence (GCC rejects it
 * with -Werror=tsan). Under TSan the ring fences below are expressed with the
 * documented acquire/release annotations instead; every other build keeps the
 * real fences unchanged. */
#if defined(__SANITIZE_THREAD__)
#define CYBER_TSAN_ACTIVE 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define CYBER_TSAN_ACTIVE 1
#endif
#endif

#if defined(CYBER_TSAN_ACTIVE)
#include <sanitizer/tsan_interface.h>
#endif

namespace cyber::frontier {
namespace {

using u32 = std::uint32_t;
using u64 = std::uint64_t;

/* |v| < 2^46 keeps integer_part * 65536 inside int64. */
constexpr double kQ16_16Range = 70368744177664.0; /* 2^46 */

bool quantize_q16_16(double v, std::int64_t* out) noexcept {
    if (!std::isfinite(v) || std::fabs(v) >= kQ16_16Range) return false;
    double integer_part = 0.0;
    const double fraction = std::modf(v, &integer_part);
    const std::int64_t q = static_cast<std::int64_t>(integer_part) * 65536 +
                          std::llround(fraction * 65536.0);
    *out = q;
    return true;
}

constexpr u32 kRansByteL = 1u << 23;
constexpr std::uint8_t kRansMagic[4] = {'C', 'R', 'N', 'S'};
constexpr std::uint8_t kRansVersion = 1;

void put_u16(std::vector<std::uint8_t>& out, u32 v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFF));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
}

void put_u32(std::vector<std::uint8_t>& out, u32 v) {
    for (int b = 0; b < 4; ++b) {
        out.push_back(static_cast<std::uint8_t>((v >> (8 * b)) & 0xFF));
    }
}

void put_u64(std::vector<std::uint8_t>& out, u64 v) {
    for (int b = 0; b < 8; ++b) {
        out.push_back(static_cast<std::uint8_t>((v >> (8 * b)) & 0xFF));
    }
}

u32 get_u16(const std::uint8_t* p) noexcept {
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8);
}

u32 get_u32(const std::uint8_t* p) noexcept {
    u32 v = 0;
    for (int b = 3; b >= 0; --b) v = (v << 8) | p[b];
    return v;
}

u64 get_u64(const std::uint8_t* p) noexcept {
    u64 v = 0;
    for (int b = 7; b >= 0; --b) v = (v << 8) | p[b];
    return v;
}

} // namespace

/* ------------------------------------------------------------------------ */
/* KulischI128                                                              */
/* ------------------------------------------------------------------------ */

bool KulischI128::add_q32_32(double x) noexcept {
    if (!std::isfinite(x) || std::fabs(x) >= 4.0e18) return false;
    double integer_part = 0.0;
    const double fraction = std::modf(x, &integer_part);
    I128 fixed = static_cast<I128>(integer_part) * (static_cast<I128>(1) << 32);
    fixed += static_cast<I128>(std::llround(fraction * kQ32_32Scale));
    I128 next = 0;
    if (__builtin_add_overflow(acc_, fixed, &next)) return false;
    acc_ = next;
    return true;
}

bool KulischI128::add_product_q16_16(double a, double b) noexcept {
    std::int64_t qa = 0;
    std::int64_t qb = 0;
    if (!quantize_q16_16(a, &qa) || !quantize_q16_16(b, &qb)) return false;
    const I128 product = static_cast<I128>(qa) * static_cast<I128>(qb);
    I128 next = 0;
    if (__builtin_add_overflow(acc_, product, &next)) return false;
    acc_ = next;
    return true;
}

bool KulischI128::add(const KulischI128& other) noexcept {
    I128 next = 0;
    if (__builtin_add_overflow(acc_, other.acc_, &next)) return false;
    acc_ = next;
    return true;
}

std::uint64_t KulischI128::abs_ulp_distance(const KulischI128& other) const noexcept {
    /* Unsigned modular subtraction: the exact magnitude fits in 128 bits even
     * for the extreme pair (max - min = 2^128 - 1), and no signed overflow is
     * ever formed. */
    U128 diff = static_cast<U128>(acc_) - static_cast<U128>(other.acc_);
    if (acc_ < other.acc_) diff = static_cast<U128>(0) - diff;
    const U128 max_u64 = static_cast<U128>(std::numeric_limits<std::uint64_t>::max());
    if (diff > max_u64) return std::numeric_limits<std::uint64_t>::max();
    return static_cast<std::uint64_t>(diff);
}

KulischI128 kulisch_dot_q16_16(const double* a, const double* b, std::size_t n) noexcept {
    KulischI128 acc;
    if (!a || !b) return acc;
    for (std::size_t i = 0; i < n; ++i) {
        if (!acc.add_product_q16_16(a[i], b[i])) break;
    }
    return acc;
}

/* ------------------------------------------------------------------------ */
/* FWHT                                                                     */
/* ------------------------------------------------------------------------ */

bool fwht_is_power_of_two(std::size_t n) noexcept {
    return n > 0 && (n & (n - 1)) == 0;
}

bool fwht_avx2_available() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}

void fwht_scalar(float* x, std::size_t n) noexcept {
    if (!x || n < 2) return;
    for (std::size_t half = 1; half < n; half <<= 1) {
        const std::size_t stride = half << 1;
        for (std::size_t i = 0; i < n; i += stride) {
            for (std::size_t j = 0; j < half; ++j) {
                const float a = x[i + j];
                const float b = x[i + j + half];
                x[i + j] = a + b;
                x[i + j + half] = a - b;
            }
        }
    }
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2,fma")))
void fwht_avx2_kernel(float* x, std::size_t n) noexcept {
    for (std::size_t half = 1; half < n; half <<= 1) {
        const std::size_t stride = half << 1;
        if (half < 8) {
            /* Small butterflies are scalar in both twins: identical rounding. */
            for (std::size_t i = 0; i < n; i += stride) {
                for (std::size_t j = 0; j < half; ++j) {
                    const float a = x[i + j];
                    const float b = x[i + j + half];
                    x[i + j] = a + b;
                    x[i + j + half] = a - b;
                }
            }
        } else {
            for (std::size_t i = 0; i < n; i += stride) {
                for (std::size_t j = 0; j < half; j += 8) {
                    const __m256 a = _mm256_loadu_ps(x + i + j);
                    const __m256 b = _mm256_loadu_ps(x + i + j + half);
                    _mm256_storeu_ps(x + i + j, _mm256_add_ps(a, b));
                    _mm256_storeu_ps(x + i + j + half, _mm256_sub_ps(a, b));
                }
            }
        }
    }
}
#endif

bool fwht_avx2(float* x, std::size_t n) noexcept {
    if (!x || n < 8 || !fwht_is_power_of_two(n) || (n % 8) != 0) return false;
#if defined(__x86_64__) || defined(__i386__)
    if (!fwht_avx2_available()) return false;
    fwht_avx2_kernel(x, n);
    return true;
#else
    (void)n;
    return false;
#endif
}

void fwht_inplace(float* x, std::size_t n, bool use_avx2) noexcept {
    if (use_avx2 && fwht_avx2(x, n)) return;
    fwht_scalar(x, n);
}

double fwht_max_abs_diff(const float* a, const float* b, std::size_t n) noexcept {
    if (!a || !b) return 0.0;
    double worst = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        worst = std::max(worst, std::fabs(static_cast<double>(a[i]) - static_cast<double>(b[i])));
    }
    return worst;
}

/* ------------------------------------------------------------------------ */
/* FFT - mixed-radix radix-4/2 SoA complex transform                         */
/* ------------------------------------------------------------------------ */

namespace {

constexpr double kFftTwoPi = 6.283185307179586476925286766559;

std::atomic<std::uint64_t> g_fft_avx2_calls{0};
std::atomic<std::uint64_t> g_fft_scalar_calls{0};

bool fft_cpu_has_avx2() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}

/* Binary bit-reversal permutation (in place). */
void fft_bit_reverse(float* re, float* im, std::size_t n) noexcept {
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

struct FftTwiddles {
    std::vector<float> w1r, w1i; /* W_m^j      */
    std::vector<float> w2r, w2i; /* W_{2m}^j   */
    std::vector<float> w3r, w3i; /* W_{2m}^{j+h}, h = m/2 */
};

/* Twiddles for the fused pair (span m, span 2m) with h = m/2 entries. */
void fft_fill_twiddles(FftTwiddles& tw, std::size_t h, std::size_t m, bool inverse) {
    const double sign = inverse ? 1.0 : -1.0;
    tw.w1r.resize(h);
    tw.w1i.resize(h);
    tw.w2r.resize(h);
    tw.w2i.resize(h);
    tw.w3r.resize(h);
    tw.w3i.resize(h);
    const double dm = static_cast<double>(m);
    for (std::size_t j = 0; j < h; ++j) {
        const double dj = static_cast<double>(j);
        const double a1 = sign * kFftTwoPi * dj / dm;
        const double a2 = 0.5 * a1;
        const double w1r = std::cos(a1);
        const double w1i = std::sin(a1);
        const double w2r = std::cos(a2);
        const double w2i = std::sin(a2);
        tw.w1r[j] = static_cast<float>(w1r);
        tw.w1i[j] = static_cast<float>(w1i);
        tw.w2r[j] = static_cast<float>(w2r);
        tw.w2i[j] = static_cast<float>(w2i);
        /* w3 = w2 * (inverse ? +i : -i). */
        tw.w3r[j] = static_cast<float>(inverse ? -w2i : w2i);
        tw.w3i[j] = static_cast<float>(inverse ? w2r : -w2r);
    }
}

/* One radix-2 stage of span 2 (twiddle == 1): the leftover stage when
 * log2(n) is odd. */
void fft_radix2_stage1(float* re, float* im, std::size_t n) noexcept {
    for (std::size_t i = 0; i + 1 < n; i += 2) {
        const float ar = re[i], ai = im[i];
        const float br = re[i + 1], bi = im[i + 1];
        re[i] = ar + br;
        im[i] = ai + bi;
        re[i + 1] = ar - br;
        im[i + 1] = ai - bi;
    }
}

void fft_radix4_stage_scalar(float* re, float* im, std::size_t n, std::size_t h,
                            const FftTwiddles& tw) noexcept {
    const std::size_t group = 4 * h;
    for (std::size_t base = 0; base < n; base += group) {
        for (std::size_t j = 0; j < h; ++j) {
            const std::size_t i0 = base + j;
            const std::size_t i1 = i0 + h;
            const std::size_t i2 = i1 + h;
            const std::size_t i3 = i2 + h;
            const float w1r = tw.w1r[j], w1i = tw.w1i[j];
            const float w2r = tw.w2r[j], w2i = tw.w2i[j];
            const float w3r = tw.w3r[j], w3i = tw.w3i[j];
            const float bpr = re[i1] * w1r - im[i1] * w1i;
            const float bpi = re[i1] * w1i + im[i1] * w1r;
            const float dpr = re[i3] * w1r - im[i3] * w1i;
            const float dpi = re[i3] * w1i + im[i3] * w1r;
            const float ar = re[i0], ai = im[i0];
            const float cr = re[i2], ci = im[i2];
            const float apr = ar + bpr, api = ai + bpi;
            const float amr = ar - bpr, ami = ai - bpi;
            const float cpr = cr + dpr, cpi = ci + dpi;
            const float cmr = cr - dpr, cmi = ci - dpi;
            const float x2r = cpr * w2r - cpi * w2i;
            const float x2i = cpr * w2i + cpi * w2r;
            re[i0] = apr + x2r;
            im[i0] = api + x2i;
            re[i2] = apr - x2r;
            im[i2] = api - x2i;
            const float x3r = cmr * w3r - cmi * w3i;
            const float x3i = cmr * w3i + cmi * w3r;
            re[i1] = amr + x3r;
            im[i1] = ami + x3i;
            re[i3] = amr - x3r;
            im[i3] = ami - x3i;
        }
    }
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2")))
void fft_radix4_stage_avx2(float* re, float* im, std::size_t n, std::size_t h,
                          const FftTwiddles& tw) noexcept {
    const std::size_t group = 4 * h;
    for (std::size_t base = 0; base < n; base += group) {
        std::size_t j = 0;
        for (; j + 8 <= h; j += 8) {
            const std::size_t i0 = base + j;
            const std::size_t i1 = i0 + h;
            const std::size_t i2 = i1 + h;
            const std::size_t i3 = i2 + h;
            const __m256 w1r = _mm256_loadu_ps(tw.w1r.data() + j);
            const __m256 w1i = _mm256_loadu_ps(tw.w1i.data() + j);
            const __m256 w2r = _mm256_loadu_ps(tw.w2r.data() + j);
            const __m256 w2i = _mm256_loadu_ps(tw.w2i.data() + j);
            const __m256 w3r = _mm256_loadu_ps(tw.w3r.data() + j);
            const __m256 w3i = _mm256_loadu_ps(tw.w3i.data() + j);

            const __m256 br = _mm256_loadu_ps(re + i1);
            const __m256 bi = _mm256_loadu_ps(im + i1);
            const __m256 dr = _mm256_loadu_ps(re + i3);
            const __m256 di = _mm256_loadu_ps(im + i3);
            const __m256 bpr = _mm256_sub_ps(_mm256_mul_ps(br, w1r), _mm256_mul_ps(bi, w1i));
            const __m256 bpi = _mm256_add_ps(_mm256_mul_ps(br, w1i), _mm256_mul_ps(bi, w1r));
            const __m256 dpr = _mm256_sub_ps(_mm256_mul_ps(dr, w1r), _mm256_mul_ps(di, w1i));
            const __m256 dpi = _mm256_add_ps(_mm256_mul_ps(dr, w1i), _mm256_mul_ps(di, w1r));

            const __m256 ar = _mm256_loadu_ps(re + i0);
            const __m256 ai = _mm256_loadu_ps(im + i0);
            const __m256 cr = _mm256_loadu_ps(re + i2);
            const __m256 ci = _mm256_loadu_ps(im + i2);
            const __m256 apr = _mm256_add_ps(ar, bpr), api = _mm256_add_ps(ai, bpi);
            const __m256 amr = _mm256_sub_ps(ar, bpr), ami = _mm256_sub_ps(ai, bpi);
            const __m256 cpr = _mm256_add_ps(cr, dpr), cpi = _mm256_add_ps(ci, dpi);
            const __m256 cmr = _mm256_sub_ps(cr, dpr), cmi = _mm256_sub_ps(ci, dpi);

            const __m256 x2r = _mm256_sub_ps(_mm256_mul_ps(cpr, w2r), _mm256_mul_ps(cpi, w2i));
            const __m256 x2i = _mm256_add_ps(_mm256_mul_ps(cpr, w2i), _mm256_mul_ps(cpi, w2r));
            _mm256_storeu_ps(re + i0, _mm256_add_ps(apr, x2r));
            _mm256_storeu_ps(im + i0, _mm256_add_ps(api, x2i));
            _mm256_storeu_ps(re + i2, _mm256_sub_ps(apr, x2r));
            _mm256_storeu_ps(im + i2, _mm256_sub_ps(api, x2i));

            const __m256 x3r = _mm256_sub_ps(_mm256_mul_ps(cmr, w3r), _mm256_mul_ps(cmi, w3i));
            const __m256 x3i = _mm256_add_ps(_mm256_mul_ps(cmr, w3i), _mm256_mul_ps(cmi, w3r));
            _mm256_storeu_ps(re + i1, _mm256_add_ps(amr, x3r));
            _mm256_storeu_ps(im + i1, _mm256_add_ps(ami, x3i));
            _mm256_storeu_ps(re + i3, _mm256_sub_ps(amr, x3r));
            _mm256_storeu_ps(im + i3, _mm256_sub_ps(ami, x3i));
        }
        /* Scalar tail: same arithmetic order as the vector body. */
        for (; j < h; ++j) {
            const std::size_t i0 = base + j;
            const std::size_t i1 = i0 + h;
            const std::size_t i2 = i1 + h;
            const std::size_t i3 = i2 + h;
            const float w1r = tw.w1r[j], w1i = tw.w1i[j];
            const float w2r = tw.w2r[j], w2i = tw.w2i[j];
            const float w3r = tw.w3r[j], w3i = tw.w3i[j];
            const float bpr = re[i1] * w1r - im[i1] * w1i;
            const float bpi = re[i1] * w1i + im[i1] * w1r;
            const float dpr = re[i3] * w1r - im[i3] * w1i;
            const float dpi = re[i3] * w1i + im[i3] * w1r;
            const float ar = re[i0], ai = im[i0];
            const float cr = re[i2], ci = im[i2];
            const float apr = ar + bpr, api = ai + bpi;
            const float amr = ar - bpr, ami = ai - bpi;
            const float cpr = cr + dpr, cpi = ci + dpi;
            const float cmr = cr - dpr, cmi = ci - dpi;
            const float x2r = cpr * w2r - cpi * w2i;
            const float x2i = cpr * w2i + cpi * w2r;
            re[i0] = apr + x2r;
            im[i0] = api + x2i;
            re[i2] = apr - x2r;
            im[i2] = api - x2i;
            const float x3r = cmr * w3r - cmi * w3i;
            const float x3i = cmr * w3i + cmi * w3r;
            re[i1] = amr + x3r;
            im[i1] = ami + x3i;
            re[i3] = amr - x3r;
            im[i3] = ami - x3i;
        }
    }
}
#endif

/* Shared body. Returns false on invalid shape; reports whether any AVX2 stage
 * actually ran through `used_avx2` (nullptr allowed). */
bool fft_soa_impl(float* re, float* im, std::size_t n, bool inverse,
                 bool force_scalar, bool* used_avx2) noexcept {
    if (used_avx2) *used_avx2 = false;
    if (!re || !im) return false;
    if (n == 0 || (n & (n - 1)) != 0) return false;
    if (n == 1) return true;

    std::size_t logn = 0;
    for (std::size_t t = n; t > 1; t >>= 1) ++logn;

    fft_bit_reverse(re, im, n);

    std::size_t done = 1;
    if ((logn & 1u) != 0) {
        fft_radix2_stage1(re, im, n);
        done = 2;
    }

    const bool avx = !force_scalar && fft_cpu_has_avx2();
    FftTwiddles tw;
    for (; done < n; done *= 4) {
        const std::size_t h = done;
        const std::size_t m = 2 * done;
        fft_fill_twiddles(tw, h, m, inverse);
#if defined(__x86_64__) || defined(__i386__)
        if (avx && h >= 8) {
            fft_radix4_stage_avx2(re, im, n, h, tw);
            if (used_avx2) *used_avx2 = true;
            continue;
        }
#endif
        fft_radix4_stage_scalar(re, im, n, h, tw);
    }
    return true;
}

} // namespace

FftDispatchCounters fft_dispatch_counters() noexcept {
    return FftDispatchCounters{
        g_fft_avx2_calls.load(std::memory_order_relaxed),
        g_fft_scalar_calls.load(std::memory_order_relaxed),
    };
}

void fft_reset_dispatch_counters() noexcept {
    g_fft_avx2_calls.store(0, std::memory_order_relaxed);
    g_fft_scalar_calls.store(0, std::memory_order_relaxed);
}

bool fft_soa(float* re, float* im, std::size_t n, bool inverse) noexcept {
    bool used_avx2 = false;
    const bool ok = fft_soa_impl(re, im, n, inverse, /*force_scalar=*/false, &used_avx2);
    if (ok && n > 1) {
        if (used_avx2) {
            g_fft_avx2_calls.fetch_add(1, std::memory_order_relaxed);
        } else {
            g_fft_scalar_calls.fetch_add(1, std::memory_order_relaxed);
        }
    }
    return ok;
}

bool fft_soa_scalar(float* re, float* im, std::size_t n, bool inverse) noexcept {
    const bool ok = fft_soa_impl(re, im, n, inverse, /*force_scalar=*/true, nullptr);
    if (ok && n > 1) g_fft_scalar_calls.fetch_add(1, std::memory_order_relaxed);
    return ok;
}

double fft_max_abs_error_vs_dft(const float* re, const float* im, std::size_t n) noexcept {
    if (n == 0) return 0.0;
    if (!re || !im || (n & (n - 1)) != 0) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    std::vector<float> fr(re, re + n);
    std::vector<float> fi(im, im + n);
    if (!fft_soa_impl(fr.data(), fi.data(), n, /*inverse=*/false,
                      /*force_scalar=*/true, nullptr)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    double worst = 0.0;
    for (std::size_t k = 0; k < n; ++k) {
        double sr = 0.0;
        double si = 0.0;
        for (std::size_t j = 0; j < n; ++j) {
            const double ang =
                -kFftTwoPi * static_cast<double>(j) * static_cast<double>(k) /
                static_cast<double>(n);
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

/* ------------------------------------------------------------------------ */
/* rANS model                                                               */
/* ------------------------------------------------------------------------ */

bool RansModel::rebuild_cumulative() noexcept {
    u32 sum = 0;
    for (u32 s = 0; s < 256; ++s) {
        cumulative[s] = sum;
        sum += freq[s];
    }
    return sum == kTotal;
}

bool RansModel::valid() const noexcept {
    u32 sum = 0;
    for (u32 s = 0; s < 256; ++s) sum += freq[s];
    if (sum != kTotal) return false;
    u32 expected = 0;
    for (u32 s = 0; s < 256; ++s) {
        if (cumulative[s] != expected) return false;
        expected += freq[s];
    }
    return true;
}

RansModel build_rans_model(const std::uint8_t* data, std::size_t n) noexcept {
    RansModel model;
    if (!data || n == 0) {
        for (u32 s = 0; s < 256; ++s) {
            model.freq[s] = static_cast<std::uint16_t>(RansModel::kTotal / 256);
        }
        model.rebuild_cumulative();
        return model;
    }

    u64 counts[256] = {0};
    for (std::size_t i = 0; i < n; ++i) ++counts[data[i]];

    u32 sum = 0;
    for (u32 s = 0; s < 256; ++s) {
        if (counts[s] == 0) continue;
        const u64 scaled = (counts[s] * RansModel::kTotal) / n;
        u32 f = scaled == 0 ? 1u : static_cast<u32>(scaled);
        if (f > RansModel::kTotal) f = RansModel::kTotal;
        model.freq[s] = static_cast<std::uint16_t>(f);
        sum += f;
    }
    while (sum < RansModel::kTotal) {
        u32 best = 0;
        u64 best_count = 0;
        for (u32 s = 0; s < 256; ++s) {
            if (counts[s] > best_count) {
                best_count = counts[s];
                best = s;
            }
        }
        ++model.freq[best];
        ++sum;
    }
    while (sum > RansModel::kTotal) {
        u32 best = 0;
        std::uint16_t best_freq = 0;
        for (u32 s = 0; s < 256; ++s) {
            if (model.freq[s] > best_freq) {
                best_freq = model.freq[s];
                best = s;
            }
        }
        if (best_freq <= 1) break;
        --model.freq[best];
        --sum;
    }
    model.rebuild_cumulative();
    return model;
}

std::uint32_t fnv1a32(const std::uint8_t* data, std::size_t n) noexcept {
    u32 h = 2166136261u;
    if (!data) return h;
    for (std::size_t i = 0; i < n; ++i) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

/* ------------------------------------------------------------------------ */
/* rANS codec                                                               */
/* ------------------------------------------------------------------------ */

RansEncoded rans_encode(const std::uint8_t* data, std::size_t n,
                        const RansModel& model) {
    RansEncoded out;
    if ((!data && n != 0) || !model.valid()) return out;

    std::vector<std::uint8_t> payload;
    payload.reserve(n / 2 + 8);
    u32 x = kRansByteL;
    for (std::size_t i = n; i-- > 0;) {
        const u32 f = model.freq[data[i]];
        const u32 c = model.cumulative[data[i]];
        if (f == 0) return out;
        const u32 x_max = ((kRansByteL >> RansModel::kScaleBits) << 8) * f;
        while (x >= x_max) {
            payload.push_back(static_cast<std::uint8_t>(x & 0xFF));
            x >>= 8;
        }
        x = ((x / f) << RansModel::kScaleBits) + (x % f) + c;
    }
    for (int b = 0; b < 4; ++b) {
        payload.push_back(static_cast<std::uint8_t>((x >> (8 * b)) & 0xFF));
    }

    out.wire.reserve(kRansHeaderBytes + payload.size());
    for (int b = 0; b < 4; ++b) out.wire.push_back(kRansMagic[b]);
    out.wire.push_back(kRansVersion);
    out.wire.push_back(static_cast<std::uint8_t>(RansModel::kScaleBits));
    put_u64(out.wire, static_cast<u64>(n));
    for (u32 s = 0; s < 256; ++s) put_u16(out.wire, model.freq[s]);
    put_u32(out.wire, fnv1a32(data, n));
    out.wire.insert(out.wire.end(), payload.begin(), payload.end());

    out.receipt.raw_input_bytes = n;
    out.receipt.header_bytes = kRansHeaderBytes;
    out.receipt.payload_bytes = payload.size();
    out.receipt.trailer_bytes = 0;
    out.receipt.exact_wire_bytes = out.wire.size();
    out.ok = true;
    return out;
}

bool rans_decode(const std::uint8_t* wire, std::size_t wire_size,
                 std::uint8_t* out, std::size_t raw_size,
                 const RansModel& model) {
    if (!wire || wire_size < kRansHeaderBytes || !model.valid()) return false;
    if (!out && raw_size != 0) return false;

    for (int b = 0; b < 4; ++b) {
        if (wire[b] != kRansMagic[b]) return false;
    }
    if (wire[4] != kRansVersion) return false;
    if (wire[5] != RansModel::kScaleBits) return false;
    if (get_u64(wire + 6) != static_cast<u64>(raw_size)) return false;
    for (u32 s = 0; s < 256; ++s) {
        if (get_u16(wire + 14 + 2 * s) != model.freq[s]) return false;
    }
    const u32 stored_checksum = get_u32(wire + 14 + 512);

    const std::uint8_t* payload = wire + kRansHeaderBytes;
    std::size_t pos = wire_size - kRansHeaderBytes;
    if (pos < 4) return false;

    u32 x = static_cast<u32>(payload[pos - 4]) |
            (static_cast<u32>(payload[pos - 3]) << 8) |
            (static_cast<u32>(payload[pos - 2]) << 16) |
            (static_cast<u32>(payload[pos - 1]) << 24);
    pos -= 4;

    std::array<std::uint8_t, RansModel::kTotal> table{};
    for (u32 s = 0; s < 256; ++s) {
        for (u32 k = 0; k < model.freq[s]; ++k) {
            table[model.cumulative[s] + k] = static_cast<std::uint8_t>(s);
        }
    }

    for (std::size_t i = 0; i < raw_size; ++i) {
        const u32 slot = x & (RansModel::kTotal - 1);
        const std::uint8_t s = table[slot];
        const u32 f = model.freq[s];
        if (f == 0) return false;
        out[i] = s;
        x = f * (x >> RansModel::kScaleBits) + slot - model.cumulative[s];
        while (x < kRansByteL) {
            if (pos == 0) return false;
            x = (x << 8) | payload[--pos];
        }
    }
    if (pos != 0) return false;
    if (x != kRansByteL) return false;
    return stored_checksum == fnv1a32(out, raw_size);
}

/* ------------------------------------------------------------------------ */
/* Leech-24 lattice vector quantizer                                        */
/* ------------------------------------------------------------------------ */

namespace {

constexpr double kSqrt8 = 2.8284271247461900976033774484193961571393437507539;
constexpr double kLeechTargetLimit = 2.0e8;

/* Bordered icosahedral parity matrix for G_24 = [I_12 | B]. Every row of
 * [I_12 | B] has weight 8 or 12, so the code is doubly even with d_min = 8. */
constexpr std::array<std::uint16_t, 12> kGolayParityRows = {
    0x07FFu, 0x0EE2u, 0x0DC5u, 0x0B8Bu, 0x0F16u, 0x0E2Du,
    0x0C5Bu, 0x08B7u, 0x096Eu, 0x0ADCu, 0x0DB8u, 0x0B71u};

int mod2(std::int64_t v) noexcept { return static_cast<int>(((v % 2) + 2) % 2); }

std::uint32_t golay_parity12(std::uint32_t message12) noexcept {
    std::uint32_t parity = 0;
    for (int bit = 0; bit < 12; ++bit) {
        if ((message12 >> bit) & 1u) parity ^= kGolayParityRows[static_cast<std::size_t>(bit)];
    }
    return parity & 0xFFFu;
}

/* [8,4,4] extended Hamming code, generator rows [I_4 | P]. */
std::uint32_t hamming8_encode(std::uint32_t message4) noexcept {
    constexpr std::array<std::uint8_t, 4> kRows = {0xE1u, 0xD2u, 0xB4u, 0x78u};
    std::uint32_t codeword = 0;
    for (int bit = 0; bit < 4; ++bit) {
        if ((message4 >> bit) & 1u) codeword ^= kRows[static_cast<std::size_t>(bit)];
    }
    return codeword;
}

struct AnalogNearest {
    bool ok = false;
    int m = 0;
    std::uint32_t code_index = 0;
    std::array<std::int32_t, 24> z{};
    std::array<std::int32_t, 24> point{};
    double squared_error = std::numeric_limits<double>::infinity();
};

/*
 * Exact nearest point in the integer analog
 *   { m + 2c + 4z : c in code, sum(z) = m (mod 2) }
 * for a doubly-even code and a dimension multiple of 8. For each (m, c) the
 * best z is the independent integer rounding; the parity condition then costs
 * exactly one +-1 adjustment, chosen by exact cost with a deterministic
 * (coordinate, +1 before -1) tie-break.
 */
template <typename CodeFn>
AnalogNearest nearest_analog(const double* target, std::size_t dim,
                             std::uint32_t code_count, double max_radius,
                             CodeFn code_fn) noexcept {
    AnalogNearest best;
    double t[24] = {};
    for (std::size_t i = 0; i < dim; ++i) t[i] = target[i] * kSqrt8;

    for (int m = 0; m < 2; ++m) {
        for (std::uint32_t idx = 0; idx < code_count; ++idx) {
            const std::uint32_t cw = code_fn(idx);
            std::int32_t z[24] = {};
            double r[24] = {};
            std::int64_t sum_z = 0;
            for (std::size_t i = 0; i < dim; ++i) {
                const double base =
                    static_cast<double>(m + 2 * static_cast<int>((cw >> i) & 1u));
                const double v = (t[i] - base) / 4.0;
                z[i] = static_cast<std::int32_t>(std::llround(v));
                r[i] = t[i] - (base + 4.0 * static_cast<double>(z[i]));
                sum_z += z[i];
            }
            if (static_cast<int>(sum_z & 1) != m) {
                double best_cost = std::numeric_limits<double>::infinity();
                std::size_t best_i = 0;
                int best_delta = 1;
                for (std::size_t i = 0; i < dim; ++i) {
                    for (const int delta : {1, -1}) {
                        const double shifted = r[i] - 4.0 * static_cast<double>(delta);
                        const double cost = shifted * shifted - r[i] * r[i];
                        if (cost < best_cost) {
                            best_cost = cost;
                            best_i = i;
                            best_delta = delta;
                        }
                    }
                }
                z[best_i] += best_delta;
            }
            double err = 0.0;
            for (std::size_t i = 0; i < dim; ++i) {
                const double x =
                    static_cast<double>(m + 2 * static_cast<int>((cw >> i) & 1u)) +
                    4.0 * static_cast<double>(z[i]);
                const double d = t[i] - x;
                err += d * d;
            }
            err /= 8.0;
            bool better = err < best.squared_error;
            if (!better && err == best.squared_error) {
                better = (m < best.m) || (m == best.m && idx < best.code_index);
            }
            if (better) {
                best.squared_error = err;
                best.m = m;
                best.code_index = idx;
                for (std::size_t i = 0; i < dim; ++i) {
                    best.z[i] = z[i];
                    best.point[i] = m + 2 * static_cast<int>((cw >> i) & 1u) + 4 * z[i];
                }
            }
        }
    }
    best.ok = best.squared_error <= max_radius * max_radius;
    return best;
}

/* Minimum squared norm in one (m, c) class of the integer analog. */
std::uint64_t class_min_squared_norm(int m, std::uint32_t cw,
                                    std::size_t dim) noexcept {
    std::int32_t z[24] = {};
    std::int64_t sum_z = 0;
    for (std::size_t i = 0; i < dim; ++i) {
        const int base = m + 2 * static_cast<int>((cw >> i) & 1u);
        z[i] = static_cast<std::int32_t>(
            std::llround(-static_cast<double>(base) / 4.0));
        sum_z += z[i];
    }
    if (static_cast<int>(sum_z & 1) != m) {
        std::int64_t best_cost = std::numeric_limits<std::int64_t>::max();
        std::size_t best_i = 0;
        int best_delta = 1;
        for (std::size_t i = 0; i < dim; ++i) {
            const std::int64_t base =
                m + 2 * static_cast<std::int64_t>((cw >> i) & 1u);
            const std::int64_t cur = base + 4 * static_cast<std::int64_t>(z[i]);
            for (const int delta : {1, -1}) {
                const std::int64_t next =
                    cur + 4 * static_cast<std::int64_t>(delta);
                const std::int64_t cost = next * next - cur * cur;
                if (cost < best_cost) {
                    best_cost = cost;
                    best_i = i;
                    best_delta = delta;
                }
            }
        }
        z[best_i] += best_delta;
    }
    std::uint64_t norm = 0;
    for (std::size_t i = 0; i < dim; ++i) {
        const std::int64_t v =
            m + 2 * static_cast<std::int64_t>((cw >> i) & 1u) +
            4 * static_cast<std::int64_t>(z[i]);
        norm += static_cast<std::uint64_t>(v * v);
    }
    return norm;
}

} // namespace

std::uint32_t golay24_encode(std::uint32_t message12) noexcept {
    const std::uint32_t message = message12 & 0xFFFu;
    return message | (golay_parity12(message) << 12);
}

bool golay24_is_codeword(std::uint32_t codeword24) noexcept {
    return codeword24 < 0x1000000u && golay24_encode(codeword24) == codeword24;
}

bool leech24_is_lattice_point(const std::int32_t x[24],
                              std::uint8_t* m_out,
                              std::uint16_t* golay_index_out) noexcept {
    if (!x) return false;
    const int m = mod2(x[0]);
    std::uint32_t cw = 0;
    std::int64_t sum = 0;
    for (std::size_t i = 0; i < kLeech24Dim; ++i) {
        if (mod2(x[i]) != m) return false;
        const std::int64_t half = (static_cast<std::int64_t>(x[i]) - m) / 2;
        cw |= static_cast<std::uint32_t>(mod2(half)) << i;
        sum += x[i];
    }
    if (!golay24_is_codeword(cw)) return false;
    if (((sum % 8) + 8) % 8 != (4 * m) % 8) return false;
    if (m_out) *m_out = static_cast<std::uint8_t>(m);
    if (golay_index_out) {
        *golay_index_out = static_cast<std::uint16_t>(cw & 0xFFFu);
    }
    return true;
}

std::uint32_t leech24_minimum_squared_norm() noexcept {
    std::uint64_t best = std::numeric_limits<std::uint64_t>::max();
    for (int m = 0; m < 2; ++m) {
        for (std::uint32_t idx = 0; idx < kGolay24Codewords; ++idx) {
            std::uint64_t norm =
                class_min_squared_norm(m, golay24_encode(idx), kLeech24Dim);
            /* The zero vector is not a witness of the minimum norm. */
            if (m == 0 && idx == 0 && norm == 0) norm = 32;
            if (norm < best) best = norm;
        }
    }
    return static_cast<std::uint32_t>(best);
}

Leech24Quantized leech24_quantize(const double target[24],
                                  double max_radius) noexcept {
    Leech24Quantized out;
    if (!target) {
        out.nodata = "NODATA:null-target";
        return out;
    }
    if (!(max_radius >= 0.0) || !std::isfinite(max_radius)) {
        out.nodata = "NODATA:invalid-radius";
        return out;
    }
    for (std::size_t i = 0; i < kLeech24Dim; ++i) {
        if (!std::isfinite(target[i])) {
            out.nodata = "NODATA:non-finite-target";
            return out;
        }
        if (std::fabs(target[i]) > kLeechTargetLimit) {
            out.nodata = "NODATA:target-out-of-range";
            return out;
        }
    }
    const AnalogNearest nearest =
        nearest_analog(target, kLeech24Dim, kGolay24Codewords, max_radius,
                       [](std::uint32_t idx) noexcept { return golay24_encode(idx); });
    if (!nearest.ok) {
        out.nodata = "NODATA:outside-search-radius";
        return out;
    }
    out.ok = true;
    out.m = static_cast<std::uint8_t>(nearest.m);
    out.golay_index = static_cast<std::uint16_t>(nearest.code_index);
    out.squared_error = nearest.squared_error;
    for (std::size_t i = 0; i < kLeech24Dim; ++i) {
        out.z[i] = nearest.z[i];
        out.point[i] = nearest.point[i];
        out.reconstructed[i] = static_cast<double>(nearest.point[i]) / kSqrt8;
    }
    return out;
}

Leech8OracleReport leech8_bruteforce_oracle(const double target[8],
                                            double max_radius) noexcept {
    Leech8OracleReport report;
    if (!target) {
        report.nodata = "NODATA:null-target";
        return report;
    }
    if (!(max_radius >= 0.0) || !std::isfinite(max_radius)) {
        report.nodata = "NODATA:invalid-radius";
        return report;
    }
    double t[8] = {};
    double max_abs_t = 0.0;
    for (std::size_t i = 0; i < 8; ++i) {
        if (!std::isfinite(target[i])) {
            report.nodata = "NODATA:non-finite-target";
            return report;
        }
        if (std::fabs(target[i]) > kLeechTargetLimit) {
            report.nodata = "NODATA:target-out-of-range";
            return report;
        }
        t[i] = target[i] * kSqrt8;
        max_abs_t = std::max(max_abs_t, std::fabs(t[i]));
    }

    const AnalogNearest structured =
        nearest_analog(target, 8, 16, max_radius,
                       [](std::uint32_t idx) noexcept { return hamming8_encode(idx); });
    report.structured_squared_error = structured.squared_error;

    const double radius_i = max_radius * kSqrt8;
    const double required_k = std::ceil((max_abs_t + 2.0 + radius_i) / 4.0) + 1.0;
    if (!(required_k <= 8.0)) {
        report.nodata = "NODATA:oracle-box-too-large";
        return report;
    }
    const int k = static_cast<int>(required_k);

    constexpr std::uint64_t kBudget = 50'000'000;
    std::uint64_t nodes = 0;
    std::uint64_t candidates = 0;
    bool aborted = false;

    double best_raw =
        structured.ok ? structured.squared_error * 8.0 : radius_i * radius_i + 1.0;
    bool found_better = false;

    std::int32_t z[8] = {};
    for (int m = 0; m < 2 && !aborted; ++m) {
        for (std::uint32_t idx = 0; idx < 16 && !aborted; ++idx) {
            const std::uint32_t cw = hamming8_encode(idx);
            auto recurse = [&](auto&& self, int i, double partial,
                               std::int64_t sum_z) -> void {
                if (aborted) return;
                ++nodes;
                if (nodes > kBudget) {
                    aborted = true;
                    return;
                }
                if (partial > best_raw + 1e-12) return;
                if (i == 8) {
                    if (static_cast<int>(sum_z & 1) != m) return;
                    ++candidates;
                    if (partial < best_raw - 1e-9) {
                        best_raw = partial;
                        found_better = true;
                    }
                    return;
                }
                for (int zi = -k; zi <= k; ++zi) {
                    z[i] = zi;
                    const double x =
                        static_cast<double>(m +
                                            2 * static_cast<int>((cw >> i) & 1u)) +
                        4.0 * static_cast<double>(zi);
                    const double d = t[i] - x;
                    self(self, i + 1, partial + d * d, sum_z + zi);
                }
            };
            recurse(recurse, 0, 0.0, 0);
        }
    }
    report.bruteforce_candidates = candidates;
    if (aborted) {
        report.nodata = "NODATA:oracle-budget";
        return report;
    }
    report.bruteforce_squared_error = best_raw / 8.0;
    report.structured_matches_bruteforce = !found_better;
    report.ok = true;
    return report;
}

/* ------------------------------------------------------------------------ */
/* Contractive Cayley RevDEQ codec                                          */
/* ------------------------------------------------------------------------ */

bool revdeq_cayley_multipliers(double omega, const double* d, std::size_t n,
                              double* m_out) noexcept {
    if (!d || !m_out || n == 0) return false;
    if (!std::isfinite(omega) || !(omega > 0.0)) return false;
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(d[i]) || !(d[i] > 0.0)) return false;
        const double wd = omega * d[i];
        if (!std::isfinite(wd)) return false;
        m_out[i] = (1.0 - wd) / (1.0 + wd);
    }
    return true;
}

RevDeqCertificate revdeq_certify_contractive(const double* m, std::size_t n,
                                             double tolerance) noexcept {
    RevDeqCertificate certificate;
    if (!m || n == 0) {
        certificate.nodata = "NODATA:empty-map";
        return certificate;
    }
    if (!(tolerance >= 0.0) || !std::isfinite(tolerance)) {
        certificate.nodata = "NODATA:invalid-tolerance";
        return certificate;
    }
    double rho = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(m[i])) {
            certificate.nodata = "NODATA:non-finite-multiplier";
            return certificate;
        }
        rho = std::max(rho, std::fabs(m[i]));
    }
    certificate.spectral_radius = rho;
    certificate.contraction_margin = 1.0 - rho;
    if (!(rho < 1.0) || !(certificate.contraction_margin > tolerance)) {
        certificate.nodata = "NODATA:non-contractive-spectral-radius";
        return certificate;
    }
    certificate.passed = true;
    return certificate;
}

RevDeqSolution revdeq_fixed_point(const double* m, const double* b,
                                  const double* x0, std::size_t n,
                                  std::uint32_t max_iterations,
                                  double tolerance) noexcept {
    RevDeqSolution solution;
    solution.certificate = revdeq_certify_contractive(m, n, 0.0);
    if (!b) {
        solution.certificate.passed = false;
        solution.certificate.nodata = "NODATA:null-bias";
        return solution;
    }
    if (!(tolerance > 0.0) || !std::isfinite(tolerance)) {
        solution.certificate.passed = false;
        solution.certificate.nodata = "NODATA:invalid-tolerance";
        return solution;
    }
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(b[i])) {
            solution.certificate.passed = false;
            solution.certificate.nodata = "NODATA:non-finite-bias";
            return solution;
        }
    }
    solution.x.assign(n, 0.0);
    if (x0) {
        for (std::size_t i = 0; i < n; ++i) solution.x[i] = x0[i];
    }
    if (!solution.certificate.passed) return solution;

    const double rho = solution.certificate.spectral_radius;
    std::vector<double> next(n, 0.0);
    double first_delta = 0.0;
    for (std::uint32_t k = 0; k < max_iterations; ++k) {
        double delta = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            next[i] = m[i] * solution.x[i] + b[i];
            delta = std::max(delta, std::fabs(next[i] - solution.x[i]));
        }
        solution.x.swap(next);
        if (k == 0) first_delta = delta;
        solution.certificate.iterations = k + 1;
        solution.certificate.residual = delta;
        if (delta <= tolerance) {
            const double rho_k = std::pow(rho, static_cast<double>(k + 1));
            solution.certificate.a_priori_error =
                (rho_k / std::max(1.0 - rho, 1e-300)) * first_delta;
            solution.certificate.passed = true;
            return solution;
        }
    }
    solution.certificate.passed = false;
    solution.certificate.nodata = "NODATA:fixed-point-not-converged";
    return solution;
}

bool revdeq_inverse_on_fixed_point(const double* m, const double* b,
                                  const double* y, double* x_out,
                                  std::size_t n) noexcept {
    if (!m || !b || !y || !x_out || n == 0) return false;
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(m[i]) || m[i] == 0.0 || !std::isfinite(b[i]) ||
            !std::isfinite(y[i])) {
            return false;
        }
        x_out[i] = (y[i] - b[i]) / m[i];
    }
    return true;
}

/* ------------------------------------------------------------------------ */
/* Raw SYS_io_uring_* NVMe slab reader                                       */
/* ------------------------------------------------------------------------ */

namespace {

std::string errno_tag(int e) {
#if defined(__linux__)
    switch (e) {
        case EPERM: return "EPERM";
        case EACCES: return "EACCES";
        case ENOSYS: return "ENOSYS";
        case EINVAL: return "EINVAL";
        case ENOMEM: return "ENOMEM";
        case EMFILE: return "EMFILE";
        case EBADF: return "EBADF";
        case EIO: return "EIO";
        case ESPIPE: return "ESPIPE";
        case EAGAIN: return "EAGAIN";
        case ENODEV: return "ENODEV";
        default: break;
    }
#endif
    return "errno-" + std::to_string(e);
}

std::int64_t slab_preadv(int fd, void* dst, std::size_t bytes,
                        std::uint64_t offset) noexcept {
#if defined(_WIN32)
    if (_lseeki64(fd, static_cast<__int64>(offset), SEEK_SET) < 0) return -1;
    return static_cast<std::int64_t>(_read(fd, dst, static_cast<unsigned>(bytes)));
#else
    struct iovec iov{dst, bytes};
    return static_cast<std::int64_t>(
        ::preadv(fd, &iov, 1, static_cast<off_t>(offset)));
#endif
}

} // namespace

struct NvmeSlabReader::Impl {
    int fd = -1;
    std::string uring_nodata;
#if defined(__linux__)
    int ring_fd = -1;
    void* sq_ring = nullptr;
    void* cq_ring = nullptr;
    struct io_uring_sqe* sqes = nullptr;
    std::size_t sq_ring_sz = 0;
    std::size_t cq_ring_sz = 0;
    std::size_t sqes_sz = 0;
    unsigned* sq_tail = nullptr;
    unsigned* sq_mask = nullptr;
    unsigned* sq_array = nullptr;
    unsigned* cq_head = nullptr;
    unsigned* cq_tail = nullptr;
    unsigned* cq_mask = nullptr;
    struct io_uring_cqe* cqes = nullptr;
    bool ring_live = false;
    bool single_mmap = false;
#endif

    explicit Impl(int f) noexcept : fd(f) { setup(); }
    ~Impl() { teardown(); }

    bool ring_is_live() const noexcept {
#if defined(__linux__)
        return ring_live;
#else
        return false;
#endif
    }

    void teardown() noexcept {
#if defined(__linux__)
        if (sqes) {
            ::munmap(sqes, sqes_sz);
            sqes = nullptr;
        }
        if (cq_ring && !single_mmap) ::munmap(cq_ring, cq_ring_sz);
        cq_ring = nullptr;
        if (sq_ring) {
            ::munmap(sq_ring, sq_ring_sz);
            sq_ring = nullptr;
        }
        if (ring_fd >= 0) {
            ::close(ring_fd);
            ring_fd = -1;
        }
        sq_tail = nullptr;
        sq_mask = nullptr;
        sq_array = nullptr;
        cq_head = nullptr;
        cq_tail = nullptr;
        cq_mask = nullptr;
        cqes = nullptr;
        ring_live = false;
        single_mmap = false;
        sq_ring_sz = 0;
        cq_ring_sz = 0;
        sqes_sz = 0;
#endif
    }

    void setup() noexcept {
#if defined(__linux__)
        if (fd < 0) {
            uring_nodata = "NODATA:invalid-fd";
            return;
        }
        struct io_uring_params params {};
        const long rfd = ::syscall(__NR_io_uring_setup, 8u, &params);
        if (rfd < 0) {
            uring_nodata = "NODATA:io_uring-unavailable:" + errno_tag(errno);
            return;
        }
        ring_fd = static_cast<int>(rfd);
        single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
        sq_ring_sz = static_cast<std::size_t>(params.sq_off.array) +
                     static_cast<std::size_t>(params.sq_entries) * sizeof(unsigned);
        cq_ring_sz = static_cast<std::size_t>(params.cq_off.cqes) +
                     static_cast<std::size_t>(params.cq_entries) *
                         sizeof(struct io_uring_cqe);
        if (single_mmap && cq_ring_sz > sq_ring_sz) sq_ring_sz = cq_ring_sz;

        void* sq = ::mmap(nullptr, sq_ring_sz, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQ_RING);
        if (sq == MAP_FAILED) {
            uring_nodata = "NODATA:io_uring-mmap:" + errno_tag(errno);
            teardown();
            return;
        }
        sq_ring = sq;
        if (single_mmap) {
            cq_ring = sq;
        } else {
            void* cq = ::mmap(nullptr, cq_ring_sz, PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_POPULATE, ring_fd,
                              IORING_OFF_CQ_RING);
            if (cq == MAP_FAILED) {
                uring_nodata = "NODATA:io_uring-mmap:" + errno_tag(errno);
                teardown();
                return;
            }
            cq_ring = cq;
        }
        sqes_sz = static_cast<std::size_t>(params.sq_entries) *
                  sizeof(struct io_uring_sqe);
        void* se = ::mmap(nullptr, sqes_sz, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQES);
        if (se == MAP_FAILED) {
            uring_nodata = "NODATA:io_uring-mmap:" + errno_tag(errno);
            teardown();
            return;
        }
        sqes = static_cast<struct io_uring_sqe*>(se);

        auto* sqb = static_cast<unsigned char*>(sq_ring);
        sq_tail = reinterpret_cast<unsigned*>(sqb + params.sq_off.tail);
        sq_mask = reinterpret_cast<unsigned*>(sqb + params.sq_off.ring_mask);
        sq_array = reinterpret_cast<unsigned*>(sqb + params.sq_off.array);
        auto* cqb = static_cast<unsigned char*>(cq_ring);
        cq_head = reinterpret_cast<unsigned*>(cqb + params.cq_off.head);
        cq_tail = reinterpret_cast<unsigned*>(cqb + params.cq_off.tail);
        cq_mask = reinterpret_cast<unsigned*>(cqb + params.cq_off.ring_mask);
        cqes = reinterpret_cast<struct io_uring_cqe*>(cqb + params.cq_off.cqes);
        ring_live = true;
#else
        uring_nodata = "NODATA:platform-feature-absent:io_uring";
#endif
    }

    SlabReadResult read(std::uint64_t offset, void* dst,
                        std::size_t bytes) noexcept {
        SlabReadResult result;
        if (fd < 0 || (dst == nullptr && bytes != 0)) {
            result.nodata = "NODATA:invalid-argument";
            return result;
        }
        if (bytes == 0) {
            result.ok = true;
            result.backend = ring_is_live() ? SlabReadBackend::IoUring
                                           : SlabReadBackend::Preadv;
            return result;
        }
#if defined(__linux__)
        if (ring_live) {
            struct iovec iov {dst, bytes};
            const unsigned tail = *sq_tail;
            const unsigned index = tail & *sq_mask;
            struct io_uring_sqe* sqe = &sqes[index];
            std::memset(sqe, 0, sizeof(*sqe));
            sqe->opcode = IORING_OP_READV;
            sqe->fd = fd;
            sqe->off = offset;
            sqe->addr = reinterpret_cast<std::uint64_t>(&iov);
            sqe->len = 1;
            sqe->user_data = 0x534C4142u; /* "SLAB" */
            sq_array[index] = index;
#if defined(CYBER_TSAN_ACTIVE)
            /* Release the SQE + sq_array writes through the tail index, the
             * same edge the release fence below establishes. */
            __tsan_release(sq_tail);
#else
            std::atomic_thread_fence(std::memory_order_release);
#endif
            *sq_tail = tail + 1;

            const int entered = static_cast<int>(
                ::syscall(__NR_io_uring_enter, ring_fd, 1u, 1u,
                          IORING_ENTER_GETEVENTS, nullptr, 0u));
            if (entered < 0) {
                /* The request may be in flight: never race a preadv fallback
                 * against it. Retire the ring and report the typed absence. */
                ring_live = false;
                uring_nodata = "NODATA:io_uring-enter:" + errno_tag(errno);
                result.nodata = uring_nodata;
                return result;
            }
            for (int spin = 0; spin < 1024 && *cq_head == *cq_tail; ++spin) {
                const int e = static_cast<int>(
                    ::syscall(__NR_io_uring_enter, ring_fd, 0u, 1u,
                              IORING_ENTER_GETEVENTS, nullptr, 0u));
                if (e < 0) break;
            }
            if (*cq_head == *cq_tail) {
                ring_live = false;
                uring_nodata = "NODATA:io_uring-cqe-missing";
                result.nodata = uring_nodata;
                return result;
            }
            struct io_uring_cqe* cqe = &cqes[*cq_head & *cq_mask];
            const int res = cqe->res;
#if defined(CYBER_TSAN_ACTIVE)
            /* Acquire the completion published through cq_tail; the opaque
             * call also keeps the head store below the CQE reads. */
            __tsan_acquire(cq_tail);
#else
            std::atomic_thread_fence(std::memory_order_acquire);
#endif
            *cq_head = *cq_head + 1;
            if (res < 0) {
                uring_nodata = "NODATA:io_uring-read:" + errno_tag(-res);
                result.nodata = uring_nodata;
                return result;
            }
            result.bytes_read = static_cast<std::size_t>(res);
            result.ok = result.bytes_read == bytes;
            result.backend = SlabReadBackend::IoUring;
            if (!result.ok) result.nodata = "NODATA:short-read";
            return result;
        }
#endif
        const std::int64_t r = slab_preadv(fd, dst, bytes, offset);
        result.backend = SlabReadBackend::Preadv;
        if (r < 0) {
            result.nodata = "NODATA:preadv-failed:" + errno_tag(errno);
            return result;
        }
        result.bytes_read = static_cast<std::size_t>(r);
        result.ok = result.bytes_read == bytes;
        if (!result.ok) result.nodata = "NODATA:short-read";
        return result;
    }
};

NvmeSlabReader::NvmeSlabReader(int fd) noexcept
    : impl_(new (std::nothrow) Impl(fd)) {}

NvmeSlabReader::~NvmeSlabReader() { delete impl_; }

NvmeSlabReader::NvmeSlabReader(NvmeSlabReader&& other) noexcept
    : impl_(other.impl_) {
    other.impl_ = nullptr;
}

NvmeSlabReader& NvmeSlabReader::operator=(NvmeSlabReader&& other) noexcept {
    if (this != &other) {
        delete impl_;
        impl_ = other.impl_;
        other.impl_ = nullptr;
    }
    return *this;
}

bool NvmeSlabReader::valid() const noexcept {
    return impl_ != nullptr && impl_->fd >= 0;
}

int NvmeSlabReader::fd() const noexcept { return impl_ ? impl_->fd : -1; }

SlabReadBackend NvmeSlabReader::backend() const noexcept {
    if (!impl_) return SlabReadBackend::None;
    if (impl_->ring_is_live()) return SlabReadBackend::IoUring;
    return impl_->fd >= 0 ? SlabReadBackend::Preadv : SlabReadBackend::None;
}

std::string NvmeSlabReader::io_uring_nodata() const {
    if (!impl_) return "NODATA:no-reader";
    if (impl_->ring_is_live()) return {};
    return impl_->uring_nodata.empty() ? "NODATA:io_uring-not-initialized"
                                      : impl_->uring_nodata;
}

SlabReadResult NvmeSlabReader::read(std::uint64_t offset, void* dst,
                                    std::size_t bytes) noexcept {
    if (!impl_) {
        SlabReadResult result;
        result.nodata = "NODATA:no-reader";
        return result;
    }
    return impl_->read(offset, dst, bytes);
}

/* ------------------------------------------------------------------------ */
/* Self-check                                                               */
/* ------------------------------------------------------------------------ */

bool spectral_codec_self_check(double* fwht_abs_diff) noexcept {
    constexpr std::size_t n = 64;
    float a[n];
    float b[n];
    for (std::size_t i = 0; i < n; ++i) {
        a[i] = static_cast<float>(static_cast<int>(i * 37 % 101) - 50);
        b[i] = a[i];
    }
    fwht_scalar(a, n);
    const bool avx = fwht_avx2(b, n);
    const double diff = avx ? fwht_max_abs_diff(a, b, n) : 0.0;
    if (fwht_abs_diff) *fwht_abs_diff = diff;

    static const std::uint8_t data[64] = {
        't', 'h', 'e', ' ', 'w', 'i', 'r', 'e', '-', 's', 't', 'r', 'i', 'c', 't', ' ',
        'c', 'o', 'd', 'e', 'c', ' ', 'c', 'o', 'u', 'n', 't', 's', ' ', 'e', 'v', 'e',
        'r', 'y', ' ', 'h', 'e', 'a', 'd', 'e', 'r', ' ', 'b', 'y', 't', 'e', '!', '!',
        ' ',
        'r', 'a', 'n', 's', ' ', 'r', 'o', 'u', 'n', 'd', ' ', 't', 'r', 'i', 'p'};

    const RansModel model = build_rans_model(data, sizeof(data));
    const RansEncoded enc = rans_encode(data, sizeof(data), model);
    std::uint8_t decoded[sizeof(data)] = {};
    const bool round_trip =
        enc.ok && enc.receipt.wire_strict() &&
        rans_decode(enc.wire.data(), enc.wire.size(), decoded, sizeof(data), model) &&
        std::memcmp(data, decoded, sizeof(data)) == 0;

    /* Mixed-radix FFT: parity against the naive DFT oracle and an inverse
     * round-trip at n = 64. */
    float fr[n];
    float fi[n];
    for (std::size_t i = 0; i < n; ++i) {
        fr[i] = static_cast<float>(static_cast<int>(i * 53 % 97) - 48) * 0.125f;
        fi[i] = static_cast<float>(static_cast<int>(i * 29 % 89) - 44) * 0.0625f;
    }
    const double fft_err = fft_max_abs_error_vs_dft(fr, fi, n);
    float gr[n];
    float gi[n];
    for (std::size_t i = 0; i < n; ++i) {
        gr[i] = fr[i];
        gi[i] = fi[i];
    }
    const bool fft_ok = fft_soa(gr, gi, n, /*inverse=*/false) &&
                        fft_soa(gr, gi, n, /*inverse=*/true);
    double roundtrip_err = 0.0;
    if (fft_ok) {
        for (std::size_t i = 0; i < n; ++i) {
            roundtrip_err = std::max(roundtrip_err,
                                    std::fabs(static_cast<double>(gr[i]) / static_cast<double>(n) -
                                              static_cast<double>(fr[i])));
            roundtrip_err = std::max(roundtrip_err,
                                    std::fabs(static_cast<double>(gi[i]) / static_cast<double>(n) -
                                              static_cast<double>(fi[i])));
        }
    }

    return avx && diff == 0.0 && round_trip && fft_err < 1e-5 && fft_ok &&
           roundtrip_err < 1e-5;
}

} // namespace cyber::frontier
