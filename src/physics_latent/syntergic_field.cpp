#include "cyber/physics_latent/syntergic_field.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_SYNFIELD_X86 1
#endif

namespace {

constexpr float kJacobiWeight = 0.5f;
constexpr float kMgSmoothWeight = 2.0f / 3.0f;

struct SplitMix64 {
    uint64_t state;
    explicit SplitMix64(uint64_t seed) noexcept : state(seed) {}

    uint64_t next() noexcept {
        uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

    float sym_f32() noexcept {
        const uint32_t u = static_cast<uint32_t>(next() >> 40);
        return static_cast<float>(static_cast<double>(u) * (2.0 / 16777216.0) - 1.0);
    }

    double sym_f64() noexcept {
        const uint64_t u = next() >> 11;
        return static_cast<double>(u) * (2.0 / 9007199254740992.0) - 1.0;
    }

    std::size_t below(std::size_t n) noexcept {
        return static_cast<std::size_t>(next() % static_cast<uint64_t>(n));
    }
};

uint64_t fnv1a_64(std::string_view sv) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : sv) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

inline bool byte_ranges_overlap(const void* a, std::size_t a_bytes,
                                const void* b, std::size_t b_bytes) noexcept {
    if (a == nullptr || b == nullptr || a_bytes == 0 || b_bytes == 0) return false;
    const auto aa = reinterpret_cast<uintptr_t>(a);
    const auto bb = reinterpret_cast<uintptr_t>(b);
    if (aa <= bb) return (bb - aa) < a_bytes;
    return (aa - bb) < b_bytes;
}

inline std::size_t wrap_add(std::size_t i, std::size_t t, std::size_t n) noexcept {
    const std::size_t s = i + t;
    return (s >= n) ? (s - n) : s;
}

inline std::size_t wrap_sub(std::size_t i, std::size_t t, std::size_t n) noexcept {
    return (i >= t) ? (i - t) : (i + n - t);
}

void laplacian_range_scalar(const float* x, std::size_t n, uint32_t r,
                            std::size_t lo, std::size_t hi, float* L) noexcept {
    const float diag = static_cast<float>(2u * r);
    for (std::size_t i = lo; i < hi; ++i) {
        float acc = 0.0f;
        for (uint32_t t = 1; t <= r; ++t) {
            const std::size_t l = wrap_sub(i, t, n);
            const std::size_t h = wrap_add(i, t, n);
            acc += x[l];
            acc += x[h];
        }
        L[i - lo] = diag * x[i] - acc;
    }
}

void apply_pins_range(const int32_t* pin_idx, const float* pin_val,
                      uint32_t n_pins, std::size_t lo, std::size_t hi,
                      float* out) noexcept {
    if (pin_idx == nullptr || pin_val == nullptr) return;
    for (uint32_t k = 0; k < n_pins; ++k) {
        if (pin_idx[k] < 0) continue;
        const std::size_t i = static_cast<std::size_t>(pin_idx[k]);
        if (i >= lo && i < hi) out[i - lo] = pin_val[k];
    }
}

bool inputs_finite(const float* s, const float* u, std::size_t n) noexcept {
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(s[i])) return false;
        if (u != nullptr && !std::isfinite(u[i])) return false;
    }
    return true;
}

bool pins_valid(const int32_t* pin_idx, const float* pin_val,
                uint32_t n_pins, std::size_t n) noexcept {
    if (n_pins == 0) return true;
    if (pin_idx == nullptr || pin_val == nullptr) return false;
    for (uint32_t k = 0; k < n_pins; ++k) {
        if (pin_idx[k] < 0 || static_cast<std::size_t>(pin_idx[k]) >= n) return false;
        if (!std::isfinite(pin_val[k])) return false;
    }
    return true;
}

int check_field_cfg(const cyber::synfield::FieldConfig& cfg) noexcept {
    const std::size_t n = cfg.n;
    if (n == 0 || cfg.deg == 0 || (cfg.deg & 1u) != 0u) return 2;
    if (static_cast<std::size_t>(cfg.deg / 2u) >= n) return 2;
    if (!std::isfinite(cfg.a) || !(cfg.a > 0.0f) || cfg.iters == 0) return 2;
    if (!std::isfinite(cfg.mu) || cfg.mu < 0.0f || cfg.mu > 1.0f) return 2;
    if (!std::isfinite(cfg.c)) return 2;
    if (cfg.n_pins > n) return 2;
    return 0;
}

inline float inv_diag_of(const cyber::synfield::FieldConfig& cfg) noexcept {
    const double diag = 1.0 + static_cast<double>(cfg.a) *
                                  static_cast<double>(2u * (cfg.deg / 2u));
    return static_cast<float>(1.0 / diag);
}

inline double dot_f32_scalar(const float* a, const float* b, std::size_t n) noexcept {
    double acc0 = 0.0, acc1 = 0.0, acc2 = 0.0, acc3 = 0.0;
    std::size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        acc0 += static_cast<double>(a[i + 0]) * static_cast<double>(b[i + 0]);
        acc1 += static_cast<double>(a[i + 1]) * static_cast<double>(b[i + 1]);
        acc2 += static_cast<double>(a[i + 2]) * static_cast<double>(b[i + 2]);
        acc3 += static_cast<double>(a[i + 3]) * static_cast<double>(b[i + 3]);
    }
    double sum = (acc0 + acc1) + (acc2 + acc3);
    for (; i < n; ++i) sum += static_cast<double>(a[i]) * static_cast<double>(b[i]);
    return sum;
}

}  // namespace

namespace cyber::synfield::detail {

#if defined(CYBER_SYNFIELD_X86)

__attribute__((noinline, noipa, target("avx2,fma")))
double dot_f32_avx2_impl(const float* a, const float* b, std::size_t n) noexcept {
    __m256d acc0 = _mm256_setzero_pd();
    __m256d acc1 = _mm256_setzero_pd();
    std::size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        const __m256 fa = _mm256_loadu_ps(a + i);
        const __m256 fb = _mm256_loadu_ps(b + i);
        const __m256d a_lo = _mm256_cvtps_pd(_mm256_castps256_ps128(fa));
        const __m256d b_lo = _mm256_cvtps_pd(_mm256_castps256_ps128(fb));
        const __m256d a_hi = _mm256_cvtps_pd(_mm256_extractf128_ps(fa, 1));
        const __m256d b_hi = _mm256_cvtps_pd(_mm256_extractf128_ps(fb, 1));
        acc0 = _mm256_add_pd(acc0, _mm256_mul_pd(a_lo, b_lo));
        acc1 = _mm256_add_pd(acc1, _mm256_mul_pd(a_hi, b_hi));
    }
    const __m256d s = _mm256_add_pd(acc0, acc1);
    alignas(32) double lane[4];
    _mm256_store_pd(lane, s);
    double sum = (lane[0] + lane[1]) + (lane[2] + lane[3]);
    for (; i < n; ++i) sum += static_cast<double>(a[i]) * static_cast<double>(b[i]);
    return sum;
}

__attribute__((noinline, noipa, target("avx2,fma")))
void init_range_avx2_impl(float a, const float* s, const float* u,
                          const float* L, float* rhs, float* y,
                          std::size_t n) noexcept {
    const __m256 av = _mm256_set1_ps(a);
    std::size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        const __m256 sv = _mm256_loadu_ps(s + i);
        const __m256 lv = _mm256_loadu_ps(L + i);
        const __m256 uv = (u != nullptr) ? _mm256_loadu_ps(u + i) : _mm256_setzero_ps();
        const __m256 rv = _mm256_add_ps(_mm256_sub_ps(sv, _mm256_mul_ps(av, lv)),
                                        _mm256_mul_ps(av, uv));
        _mm256_storeu_ps(rhs + i, rv);
        _mm256_storeu_ps(y + i, rv);
    }
    for (; i < n; ++i) {
        const float ui = (u != nullptr) ? u[i] : 0.0f;
        const float r = s[i] - a * L[i] + a * ui;
        rhs[i] = r;
        y[i] = r;
    }
}

__attribute__((noinline, noipa, target("avx2,fma")))
void sweep_range_avx2_impl(float a, float w, float inv_diag,
                           const float* rhs, const float* yin, const float* L,
                           float* yout, std::size_t n) noexcept {
    const __m256 av = _mm256_set1_ps(a);
    const __m256 wv = _mm256_set1_ps(w);
    const __m256 iv = _mm256_set1_ps(inv_diag);
    std::size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        const __m256 yv = _mm256_loadu_ps(yin + i);
        const __m256 rv = _mm256_loadu_ps(rhs + i);
        const __m256 lv = _mm256_loadu_ps(L + i);
        const __m256 t = _mm256_sub_ps(rv, _mm256_add_ps(yv, _mm256_mul_ps(av, lv)));
        _mm256_storeu_ps(yout + i,
                         _mm256_add_ps(yv, _mm256_mul_ps(_mm256_mul_ps(wv, t), iv)));
    }
    for (; i < n; ++i) {
        yout[i] = yin[i] + w * (rhs[i] - (yin[i] + a * L[i])) * inv_diag;
    }
}

__attribute__((noinline, noipa, target("avx2,fma")))
void finish_range_avx2_impl(float om, float sc, const float* y,
                            float* out, std::size_t n) noexcept {
    const __m256 omv = _mm256_set1_ps(om);
    const __m256 scv = _mm256_set1_ps(sc);
    std::size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        const __m256 yv = _mm256_loadu_ps(y + i);
        _mm256_storeu_ps(out + i,
                         _mm256_add_ps(_mm256_mul_ps(omv, yv), _mm256_mul_ps(scv, yv)));
    }
    for (; i < n; ++i) out[i] = om * y[i] + sc * y[i];
}

__attribute__((noinline, noipa, target("avx2,fma")))
void matmul4c_avx2_impl(const float* a_re, const float* a_im,
                        const float* b_re, const float* b_im,
                        float* c_re, float* c_im) noexcept {
    /* Process 2 output rows per iteration using 256-bit YMM registers:
     * lower 128-bit lane computes row i, upper 128-bit lane computes row i+1. */
    for (int i = 0; i < 4; i += 2) {
        __m256 cr = _mm256_setzero_ps();
        __m256 ci = _mm256_setzero_ps();
        for (int k = 0; k < 4; ++k) {
            const __m256 ar = _mm256_insertf128_ps(
                _mm256_castps128_ps256(_mm_set1_ps(a_re[i * 4 + k])),
                _mm_set1_ps(a_re[(i + 1) * 4 + k]), 1);
            const __m256 ai = _mm256_insertf128_ps(
                _mm256_castps128_ps256(_mm_set1_ps(a_im[i * 4 + k])),
                _mm_set1_ps(a_im[(i + 1) * 4 + k]), 1);
            const __m128 br128 = _mm_loadu_ps(b_re + k * 4);
            const __m128 bi128 = _mm_loadu_ps(b_im + k * 4);
            const __m256 br = _mm256_insertf128_ps(_mm256_castps128_ps256(br128), br128, 1);
            const __m256 bi = _mm256_insertf128_ps(_mm256_castps128_ps256(bi128), bi128, 1);
            cr = _mm256_add_ps(cr, _mm256_sub_ps(_mm256_mul_ps(ar, br), _mm256_mul_ps(ai, bi)));
            ci = _mm256_add_ps(ci, _mm256_add_ps(_mm256_mul_ps(ar, bi), _mm256_mul_ps(ai, br)));
        }
        _mm256_storeu_ps(c_re + i * 4, cr);
        _mm256_storeu_ps(c_im + i * 4, ci);
    }
}

__attribute__((noinline, noipa, target("avx2,fma")))
double trace_real_inner_avx2_impl(const float* a_re, const float* a_im,
                                  const float* b_re, const float* b_im,
                                  std::size_t n) noexcept {
    __m256d acc0 = _mm256_setzero_pd();
    __m256d acc1 = _mm256_setzero_pd();
    std::size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        const __m256 ar = _mm256_loadu_ps(a_re + i);
        const __m256 ai = _mm256_loadu_ps(a_im + i);
        const __m256 br = _mm256_loadu_ps(b_re + i);
        const __m256 bi = _mm256_loadu_ps(b_im + i);
        const __m256 p = _mm256_add_ps(_mm256_mul_ps(ar, br), _mm256_mul_ps(ai, bi));
        acc0 = _mm256_add_pd(acc0, _mm256_cvtps_pd(_mm256_castps256_ps128(p)));
        acc1 = _mm256_add_pd(acc1, _mm256_cvtps_pd(_mm256_extractf128_ps(p, 1)));
    }
    const __m256d s = _mm256_add_pd(acc0, acc1);
    alignas(32) double lane[4];
    _mm256_store_pd(lane, s);
    double sum = (lane[0] + lane[1]) + (lane[2] + lane[3]);
    for (; i < n; ++i) {
        sum += static_cast<double>(a_re[i]) * static_cast<double>(b_re[i]) +
               static_cast<double>(a_im[i]) * static_cast<double>(b_im[i]);
    }
    return sum;
}

#endif  // CYBER_SYNFIELD_X86

}  // namespace cyber::synfield::detail

namespace {

#if defined(CYBER_SYNFIELD_X86)
using cyber::synfield::detail::dot_f32_avx2_impl;
using cyber::synfield::detail::finish_range_avx2_impl;
using cyber::synfield::detail::init_range_avx2_impl;
using cyber::synfield::detail::matmul4c_avx2_impl;
using cyber::synfield::detail::sweep_range_avx2_impl;
using cyber::synfield::detail::trace_real_inner_avx2_impl;
#endif

inline double dot_f32(const float* a, const float* b, std::size_t n) noexcept {
#if defined(CYBER_SYNFIELD_X86)
    if (cyber::synfield::avx2_available()) {
        return dot_f32_avx2_impl(a, b, n);
    }
#endif
    return dot_f32_scalar(a, b, n);
}

template <bool kUseAvx2>
int step_whole(const cyber::synfield::FieldConfig& cfg, const float* s,
               const float* u, const int32_t* pin_idx, const float* pin_val,
               float* out, float* scratch,
               cyber::synfield::FieldMetrics* metrics) noexcept {
    if (check_field_cfg(cfg) != 0 || s == nullptr || out == nullptr || scratch == nullptr) {
        return 2;
    }
    const std::size_t n = cfg.n;
    if (!pins_valid(pin_idx, pin_val, cfg.n_pins, n)) return 2;
    if (!inputs_finite(s, u, n)) {
        if (metrics != nullptr) metrics->nan_seen += 1u;
        return 1;
    }

    float* rhs = scratch;
    float* y = scratch + n;
    float* ytmp = scratch + 2u * n;
    float* L = scratch + 3u * n;

    const float a = cfg.a;
    const uint32_t r = cfg.deg / 2u;
    const float inv = inv_diag_of(cfg);

    laplacian_range_scalar(s, n, r, 0, n, L);
#if defined(CYBER_SYNFIELD_X86)
    if constexpr (kUseAvx2) {
        if (cyber::synfield::avx2_available()) {
            init_range_avx2_impl(a, s, u, L, rhs, y, n);
            if (metrics != nullptr) metrics->avx2_calls += 1u;
        } else {
            for (std::size_t i = 0; i < n; ++i) {
                const float ui = (u != nullptr) ? u[i] : 0.0f;
                const float rv = s[i] - a * L[i] + a * ui;
                rhs[i] = rv;
                y[i] = rv;
            }
            if (metrics != nullptr) metrics->scalar_calls += 1u;
        }
    } else
#endif
    {
        for (std::size_t i = 0; i < n; ++i) {
            const float ui = (u != nullptr) ? u[i] : 0.0f;
            const float rv = s[i] - a * L[i] + a * ui;
            rhs[i] = rv;
            y[i] = rv;
        }
        if (metrics != nullptr) metrics->scalar_calls += 1u;
    }

    for (uint32_t it = 0; it < cfg.iters; ++it) {
        if (!inputs_finite(y, nullptr, n)) {
            if (metrics != nullptr) metrics->nan_seen += 1u;
            return 1;
        }
        laplacian_range_scalar(y, n, r, 0, n, L);
#if defined(CYBER_SYNFIELD_X86)
        if constexpr (kUseAvx2) {
            if (cyber::synfield::avx2_available()) {
                sweep_range_avx2_impl(a, kJacobiWeight, inv, rhs, y, L, ytmp, n);
            } else {
                for (std::size_t i = 0; i < n; ++i) {
                    ytmp[i] = y[i] + kJacobiWeight * (rhs[i] - (y[i] + a * L[i])) * inv;
                }
            }
        } else
#endif
        {
            for (std::size_t i = 0; i < n; ++i) {
                ytmp[i] = y[i] + kJacobiWeight * (rhs[i] - (y[i] + a * L[i])) * inv;
            }
        }
        apply_pins_range(pin_idx, pin_val, cfg.n_pins, 0, n, ytmp);
        std::swap(y, ytmp);
    }

    double sumsq = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double v = static_cast<double>(y[i]);
        sumsq += v * v;
    }
    const double rms = std::sqrt(sumsq / static_cast<double>(n));
    const float om = 1.0f - cfg.mu;
    const float sc = (rms > 0.0)
                         ? static_cast<float>(static_cast<double>(cfg.mu) *
                                              static_cast<double>(cfg.c) / rms)
                         : 0.0f;
#if defined(CYBER_SYNFIELD_X86)
    if constexpr (kUseAvx2) {
        if (cyber::synfield::avx2_available()) {
            finish_range_avx2_impl(om, sc, y, out, n);
        } else {
            for (std::size_t i = 0; i < n; ++i) out[i] = om * y[i] + sc * y[i];
        }
    } else
#endif
    {
        for (std::size_t i = 0; i < n; ++i) out[i] = om * y[i] + sc * y[i];
    }
    if (rms == 0.0 && metrics != nullptr) metrics->rms_zero += 1u;
    apply_pins_range(pin_idx, pin_val, cfg.n_pins, 0, n, out);
    if (metrics != nullptr) metrics->sweeps += cfg.iters;
    return 0;
}

// FAS-AMR multigrid internal helpers.
struct MgLevelPin {
    std::vector<int32_t> idx;
    std::vector<float> val;
    std::vector<uint8_t> is_pinned;
};

void build_pin_mask(std::size_t n, const int32_t* pin_idx, const float* pin_val,
                    uint32_t n_pins, MgLevelPin& out) {
    out.idx.clear();
    out.val.clear();
    out.is_pinned.assign(n, 0);
    if (n_pins == 0 || pin_idx == nullptr || pin_val == nullptr) return;
    for (uint32_t k = 0; k < n_pins; ++k) {
        if (pin_idx[k] < 0) continue;
        const std::size_t i = static_cast<std::size_t>(pin_idx[k]);
        if (i >= n) continue;
        if (!out.is_pinned[i]) {
            out.is_pinned[i] = 1;
            out.idx.push_back(pin_idx[k]);
            out.val.push_back(pin_val[k]);
        }
    }
}

void apply_operator_ring(const float* y, std::size_t n, uint32_t r, float a,
                         const MgLevelPin& pins, float* out) noexcept {
    const float diag = static_cast<float>(2u * r);
    for (std::size_t i = 0; i < n; ++i) {
        if (pins.is_pinned[i]) {
            out[i] = y[i];
            continue;
        }
        float acc = 0.0f;
        for (uint32_t t = 1; t <= r; ++t) {
            acc += y[wrap_sub(i, t, n)] + y[wrap_add(i, t, n)];
        }
        out[i] = y[i] + a * (diag * y[i] - acc);
    }
}

void compute_residual_ring(const float* rhs, const float* y, std::size_t n,
                           uint32_t r, float a, const MgLevelPin& pins,
                           float* res) noexcept {
    const float diag = static_cast<float>(2u * r);
    for (std::size_t i = 0; i < n; ++i) {
        if (pins.is_pinned[i]) {
            res[i] = 0.0f;
            continue;
        }
        float acc = 0.0f;
        for (uint32_t t = 1; t <= r; ++t) {
            acc += y[wrap_sub(i, t, n)] + y[wrap_add(i, t, n)];
        }
        res[i] = rhs[i] - (y[i] + a * (diag * y[i] - acc));
    }
}

double rms_norm_unpinned(const float* v, std::size_t n, const MgLevelPin& pins) noexcept {
    double acc = 0.0;
    std::size_t count = 0;
    for (std::size_t i = 0; i < n; ++i) {
        if (pins.is_pinned[i]) continue;
        const double x = static_cast<double>(v[i]);
        acc += x * x;
        ++count;
    }
    return (count > 0) ? std::sqrt(acc / static_cast<double>(count)) : 0.0;
}

void smooth_jacobi(const float* rhs, float* y, float* ytmp, float* L,
                   std::size_t n, uint32_t r, float a, float w,
                   const MgLevelPin& pins, uint32_t sweeps) noexcept {
    const float inv = static_cast<float>(1.0 / (1.0 + static_cast<double>(a) *
                                                          static_cast<double>(2u * r)));
    for (uint32_t it = 0; it < sweeps; ++it) {
        laplacian_range_scalar(y, n, r, 0, n, L);
#if defined(CYBER_SYNFIELD_X86)
        if (cyber::synfield::avx2_available()) {
            sweep_range_avx2_impl(a, w, inv, rhs, y, L, ytmp, n);
        } else
#endif
        {
            for (std::size_t i = 0; i < n; ++i) {
                ytmp[i] = y[i] + w * (rhs[i] - (y[i] + a * L[i])) * inv;
            }
        }
        for (std::size_t k = 0; k < pins.idx.size(); ++k) {
            ytmp[static_cast<std::size_t>(pins.idx[k])] = pins.val[k];
        }
        std::memcpy(y, ytmp, n * sizeof(float));
    }
}

// Full-weighting restriction on periodic ring: n -> n/2.
void restrict_fw(const float* fine, std::size_t nf, float* coarse, std::size_t nc) noexcept {
    for (std::size_t i = 0; i < nc; ++i) {
        const std::size_t f = 2u * i;
        const std::size_t fl = (f == 0) ? (nf - 1u) : (f - 1u);
        const std::size_t fr = (f + 1u >= nf) ? 0u : (f + 1u);
        coarse[i] = 0.25f * fine[fl] + 0.5f * fine[f] + 0.25f * fine[fr];
    }
}

// Linear prolongation on periodic ring: n/2 -> n.
void prolong_add(const float* coarse, std::size_t nc, float* fine, std::size_t nf) noexcept {
    for (std::size_t i = 0; i < nc; ++i) {
        const std::size_t f0 = 2u * i;
        const std::size_t in = (i + 1u >= nc) ? 0u : (i + 1u);
        fine[f0] += coarse[i];
        if (f0 + 1u < nf) {
            fine[f0 + 1u] += 0.5f * (coarse[i] + coarse[in]);
        }
    }
}

void fas_vcycle(std::size_t n, uint32_t r, float a, const float* rhs, float* y,
                const MgLevelPin& pins, uint32_t pre_smooth, uint32_t post_smooth,
                uint32_t depth, uint32_t max_depth, uint64_t& work_nodes,
                uint32_t& levels_seen) {
    if (depth + 1u > levels_seen) levels_seen = depth + 1u;

    std::vector<float> ytmp(n), L(n), res(n);
    const std::size_t nc = n / 2u;
    const bool can_coarsen = (depth < max_depth) && (nc >= 16u) &&
                             ((n & 1u) == 0u) && (static_cast<std::size_t>(r) < nc);

    if (!can_coarsen) {
        const uint32_t coarse_sweeps = std::max<uint32_t>(32u, static_cast<uint32_t>(n));
        smooth_jacobi(rhs, y, ytmp.data(), L.data(), n, r, a, kMgSmoothWeight,
                      pins, coarse_sweeps);
        work_nodes += static_cast<uint64_t>(coarse_sweeps) * static_cast<uint64_t>(n);
        return;
    }

    smooth_jacobi(rhs, y, ytmp.data(), L.data(), n, r, a, kMgSmoothWeight, pins, pre_smooth);
    work_nodes += static_cast<uint64_t>(pre_smooth) * static_cast<uint64_t>(n);

    compute_residual_ring(rhs, y, n, r, a, pins, res.data());
    work_nodes += static_cast<uint64_t>(n);

    // FAS restriction: restrict state y_c = R(y) and residual r_c = R(r).
    std::vector<float> y_c(nc), y_c_init(nc), r_c(nc), ay_c(nc), rhs_c(nc);
    restrict_fw(y, n, y_c.data(), nc);
    restrict_fw(res.data(), n, r_c.data(), nc);
    std::copy(y_c.begin(), y_c.end(), y_c_init.begin());

    // Coarse pins: project fine pins onto even-halved index.
    MgLevelPin pins_c;
    pins_c.is_pinned.assign(nc, 0);
    for (std::size_t k = 0; k < pins.idx.size(); ++k) {
        const std::size_t fi = static_cast<std::size_t>(pins.idx[k]);
        const std::size_t ci = fi / 2u;
        if (ci < nc && !pins_c.is_pinned[ci]) {
            pins_c.is_pinned[ci] = 1;
            pins_c.idx.push_back(static_cast<int32_t>(ci));
            pins_c.val.push_back(y_c[ci]);
        }
    }

    // Effective ring coupling under coarsening stride 2: a_c = a / 4.
    const float a_c = a * 0.25f;
    apply_operator_ring(y_c.data(), nc, r, a_c, pins_c, ay_c.data());
    for (std::size_t i = 0; i < nc; ++i) {
        rhs_c[i] = pins_c.is_pinned[i] ? y_c[i] : (r_c[i] + ay_c[i]);
    }

    fas_vcycle(nc, r, a_c, rhs_c.data(), y_c.data(), pins_c,
               pre_smooth, post_smooth, depth + 1u, max_depth, work_nodes, levels_seen);

    // Coarse correction e_c = y_c - R(y), prolongated to fine grid.
    std::vector<float> e_c(nc);
    for (std::size_t i = 0; i < nc; ++i) {
        e_c[i] = y_c[i] - y_c_init[i];
    }
    prolong_add(e_c.data(), nc, y, n);
    for (std::size_t k = 0; k < pins.idx.size(); ++k) {
        y[static_cast<std::size_t>(pins.idx[k])] = pins.val[k];
    }

    smooth_jacobi(rhs, y, ytmp.data(), L.data(), n, r, a, kMgSmoothWeight, pins, post_smooth);
    work_nodes += static_cast<uint64_t>(post_smooth) * static_cast<uint64_t>(n);
}

// GHRR 4x4 complex matrix helpers.
constexpr std::size_t kM = cyber::ghrr::kGhrrM;
constexpr std::size_t kB = cyber::ghrr::kGhrrBlock;

inline void slot_dagger(const float* a_re, const float* a_im,
                        float* out_re, float* out_im) noexcept {
    for (std::size_t i = 0; i < kM; ++i) {
        for (std::size_t j = 0; j < kM; ++j) {
            out_re[i * kM + j] = a_re[j * kM + i];
            out_im[i * kM + j] = -a_im[j * kM + i];
        }
    }
}

inline void slot_matmul_dispatch(const float* a_re, const float* a_im,
                                 const float* b_re, const float* b_im,
                                 float* c_re, float* c_im) noexcept {
#if defined(CYBER_SYNFIELD_X86)
    if (cyber::synfield::avx2_available()) {
        matmul4c_avx2_impl(a_re, a_im, b_re, b_im, c_re, c_im);
        return;
    }
#endif
    cyber::ghrr::matmul4c_scalar(a_re, a_im, b_re, b_im, c_re, c_im);
}

// Modified Gram-Schmidt orthonormalization of 4 complex columns in U(4).
void mgs_unitarize_4x4(float* re, float* im, bool real_only) noexcept {
    for (int pass = 0; pass < 2; ++pass) {
        for (std::size_t j = 0; j < kM; ++j) {
            for (std::size_t k = 0; k < j; ++k) {
                double dot_r = 0.0, dot_i = 0.0;
                for (std::size_t i = 0; i < kM; ++i) {
                    const double kr = static_cast<double>(re[i * kM + k]);
                    const double ki = static_cast<double>(im[i * kM + k]);
                    const double jr = static_cast<double>(re[i * kM + j]);
                    const double ji = static_cast<double>(im[i * kM + j]);
                    dot_r += kr * jr + ki * ji;
                    dot_i += kr * ji - ki * jr;
                }
                if (real_only) dot_i = 0.0;
                for (std::size_t i = 0; i < kM; ++i) {
                    const double kr = static_cast<double>(re[i * kM + k]);
                    const double ki = static_cast<double>(im[i * kM + k]);
                    re[i * kM + j] = static_cast<float>(
                        static_cast<double>(re[i * kM + j]) - (kr * dot_r - ki * dot_i));
                    im[i * kM + j] = real_only ? 0.0f : static_cast<float>(
                        static_cast<double>(im[i * kM + j]) - (kr * dot_i + ki * dot_r));
                }
            }
            double n2 = 0.0;
            for (std::size_t i = 0; i < kM; ++i) {
                const double jr = static_cast<double>(re[i * kM + j]);
                const double ji = static_cast<double>(im[i * kM + j]);
                n2 += jr * jr + ji * ji;
            }
            if (!(n2 > 1e-18)) {
                for (std::size_t i = 0; i < kM; ++i) {
                    re[i * kM + j] = (i == j) ? 1.0f : 0.0f;
                    im[i * kM + j] = 0.0f;
                }
            } else {
                const double inv = 1.0 / std::sqrt(n2);
                for (std::size_t i = 0; i < kM; ++i) {
                    re[i * kM + j] = static_cast<float>(static_cast<double>(re[i * kM + j]) * inv);
                    im[i * kM + j] = real_only ? 0.0f : static_cast<float>(
                        static_cast<double>(im[i * kM + j]) * inv);
                }
            }
        }
    }
}

// Newton-Schulz polar projection of a 4x4 complex matrix onto U(4).
// Preserves symmetry of weighted superpositions.
void polar_project_4x4(float* re, float* im, bool real_only) noexcept {
    if (real_only) {
        std::fill(im, im + kB, 0.0f);
    }
    double f2 = 0.0;
    for (std::size_t i = 0; i < kB; ++i) {
        f2 += static_cast<double>(re[i]) * static_cast<double>(re[i]) +
              static_cast<double>(im[i]) * static_cast<double>(im[i]);
    }
    if (!std::isfinite(f2) || f2 < 1e-16) {
        std::fill(re, re + kB, 0.0f);
        std::fill(im, im + kB, 0.0f);
        for (std::size_t i = 0; i < kM; ++i) re[i * kM + i] = 1.0f;
        return;
    }
    // Scaling by Frobenius norm ensures all singular values lie in (0, 1] < sqrt(3).
    const double scale = std::sqrt(f2);
    double ur[kB], ui[kB];
    for (std::size_t i = 0; i < kB; ++i) {
        ur[i] = static_cast<double>(re[i]) / scale;
        ui[i] = real_only ? 0.0 : static_cast<double>(im[i]) / scale;
    }

    for (int it = 0; it < 12; ++it) {
        // Compute G = 3*I - U^H * U
        double gr[kB], gi[kB];
        for (std::size_t i = 0; i < kM; ++i) {
            for (std::size_t j = 0; j < kM; ++j) {
                double sr = 0.0, si = 0.0;
                for (std::size_t k = 0; k < kM; ++k) {
                    const double ar = ur[k * kM + i];
                    const double ai = -ui[k * kM + i];
                    const double br = ur[k * kM + j];
                    const double bi = ui[k * kM + j];
                    sr += ar * br - ai * bi;
                    si += ar * bi + ai * br;
                }
                gr[i * kM + j] = (i == j ? 3.0 : 0.0) - sr;
                gi[i * kM + j] = real_only ? 0.0 : -si;
            }
        }
        // U_next = 0.5 * U * G
        double nr[kB], ni[kB];
        double max_err = 0.0;
        for (std::size_t i = 0; i < kM; ++i) {
            for (std::size_t j = 0; j < kM; ++j) {
                double sr = 0.0, si = 0.0;
                for (std::size_t k = 0; k < kM; ++k) {
                    const double ar = ur[i * kM + k];
                    const double ai = ui[i * kM + k];
                    const double br = gr[k * kM + j];
                    const double bi = gi[k * kM + j];
                    sr += ar * br - ai * bi;
                    si += ar * bi + ai * br;
                }
                nr[i * kM + j] = 0.5 * sr;
                ni[i * kM + j] = real_only ? 0.0 : 0.5 * si;
                const double dr = nr[i * kM + j] - ur[i * kM + j];
                const double di = ni[i * kM + j] - ui[i * kM + j];
                max_err = std::max(max_err, dr * dr + di * di);
            }
        }
        std::copy(nr, nr + kB, ur);
        std::copy(ni, ni + kB, ui);
        if (max_err < 1e-14) break;
    }

    for (std::size_t i = 0; i < kB; ++i) {
        re[i] = static_cast<float>(ur[i]);
        im[i] = real_only ? 0.0f : static_cast<float>(ui[i]);
    }
    // Check unitarity in case matrix was rank-deficient; fallback to MGS if needed.
    double err2 = 0.0;
    for (std::size_t i = 0; i < kM; ++i) {
        for (std::size_t j = 0; j < kM; ++j) {
            double sr = 0.0, si = 0.0;
            for (std::size_t k = 0; k < kM; ++k) {
                const double ar = static_cast<double>(re[k * kM + i]);
                const double ai = -static_cast<double>(im[k * kM + i]);
                const double br = static_cast<double>(re[k * kM + j]);
                const double bi = static_cast<double>(im[k * kM + j]);
                sr += ar * br - ai * bi;
                si += ar * bi + ai * br;
            }
            const double dr = sr - (i == j ? 1.0 : 0.0);
            err2 += dr * dr + si * si;
        }
    }
    if (!std::isfinite(err2) || err2 > 1e-4) {
        mgs_unitarize_4x4(re, im, real_only);
    }
}

void fwht_inplace(std::vector<double>& a) noexcept {
    const std::size_t n = a.size();
    for (std::size_t len = 1; len < n; len <<= 1) {
        for (std::size_t i = 0; i < n; i += len << 1) {
            for (std::size_t j = 0; j < len; ++j) {
                const double u = a[i + j];
                const double v = a[i + j + len];
                a[i + j] = u + v;
                a[i + j + len] = u - v;
            }
        }
    }
}

}  // namespace

// ============================================================================
// Module A: cyber::synfield
// ============================================================================

namespace cyber::synfield {

bool avx2_available() noexcept {
#if defined(CYBER_SYNFIELD_X86) && (defined(__GNUC__) || defined(__clang__))
    static const bool avail = (__builtin_cpu_supports("avx2") != 0) &&
                              (__builtin_cpu_supports("fma") != 0);
    return avail;
#else
    return false;
#endif
}

double field_gain(double a, double lambda) noexcept {
    const double d = 1.0 + a * lambda;
    if (d == 0.0) return std::numeric_limits<double>::quiet_NaN();
    return (1.0 - a * lambda) / d;
}

double field_lambda_max(uint32_t deg) noexcept {
    return 2.0 * static_cast<double>(deg);
}

std::size_t field_scratch_floats(uint32_t n) noexcept {
    return static_cast<std::size_t>(n) * 5u;
}

double field_rms(const float* x, std::size_t n) noexcept {
    if (x == nullptr || n == 0) return std::numeric_limits<double>::quiet_NaN();
    double acc = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double v = static_cast<double>(x[i]);
        acc += v * v;
    }
    return std::sqrt(acc / static_cast<double>(n));
}

double field_cosine(const float* a, const float* b, std::size_t n) noexcept {
    if (a == nullptr || b == nullptr || n == 0) return std::numeric_limits<double>::quiet_NaN();
    const double ab = dot_f32(a, b, n);
    const double aa = dot_f32(a, a, n);
    const double bb = dot_f32(b, b, n);
    const double d = std::sqrt(aa) * std::sqrt(bb);
    return (d > 0.0) ? (ab / d) : std::numeric_limits<double>::quiet_NaN();
}

int field_step_scalar(const FieldConfig& cfg, const float* s, const float* u,
                      const int32_t* pin_idx, const float* pin_val,
                      float* out, float* scratch, FieldMetrics* metrics) noexcept {
    return step_whole<false>(cfg, s, u, pin_idx, pin_val, out, scratch, metrics);
}

int field_step_avx2(const FieldConfig& cfg, const float* s, const float* u,
                    const int32_t* pin_idx, const float* pin_val,
                    float* out, float* scratch, FieldMetrics* metrics) noexcept {
    return step_whole<true>(cfg, s, u, pin_idx, pin_val, out, scratch, metrics);
}

int field_step(const FieldConfig& cfg, const float* s, const float* u,
               const int32_t* pin_idx, const float* pin_val,
               float* out, float* scratch, FieldMetrics* metrics) noexcept {
    if (avx2_available()) {
        return field_step_avx2(cfg, s, u, pin_idx, pin_val, out, scratch, metrics);
    }
    return field_step_scalar(cfg, s, u, pin_idx, pin_val, out, scratch, metrics);
}

int field_settle(const FieldConfig& cfg, const float* s0, const float* u,
                 const int32_t* pin_idx, const float* pin_val,
                 int mode, float* out, float* scratch, FieldMetrics* metrics) noexcept {
    if (s0 == nullptr || out == nullptr || scratch == nullptr || metrics == nullptr) return 2;
    if (check_field_cfg(cfg) != 0) return 2;
    const std::size_t n = cfg.n;
    float* tmp = scratch + 4u * n;

    FieldConfig c = cfg;
    int rc = 0;
    if (mode == 0) {
        rc = field_step(c, s0, u, pin_idx, pin_val, out, scratch, metrics);
        if (rc != 0) return rc;
    } else if (mode == 1) {
        c.iters = 1u;
        const float* src = s0;
        float* dst = out;
        for (uint32_t k = 0; k < cfg.iters; ++k) {
            rc = field_step(c, src, u, pin_idx, pin_val, dst, scratch, metrics);
            if (rc != 0) return rc;
            if (dst == out) {
                src = out;
                dst = tmp;
            } else {
                src = tmp;
                dst = out;
            }
        }
        if (src == tmp) std::memcpy(out, tmp, n * sizeof(float));
    } else {
        return 2;
    }

    // Compute fixed-point residual using one extra step (without skewing sweep metrics).
    FieldConfig check_c = cfg;
    check_c.iters = 1u;
    rc = field_step(check_c, out, u, pin_idx, pin_val, tmp, scratch, nullptr);
    if (rc != 0) return rc;
    double acc = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double d = static_cast<double>(tmp[i]) - static_cast<double>(out[i]);
        acc += d * d;
    }
    metrics->residual = std::sqrt(acc / static_cast<double>(n));
    populate_field_metrics(cfg, out, *metrics);
    return 0;
}

MultigridResult field_multigrid_settle(
    const FieldConfig& cfg, const float* s0, const float* u,
    const int32_t* pin_idx, const float* pin_val,
    float* out, double tol, uint32_t max_vcycles,
    uint32_t pre_smooth, uint32_t post_smooth,
    bool benchmark_single_level, uint32_t max_single_sweeps) {
    MultigridResult mr;
    mr.rc = 2;
    if (s0 == nullptr || out == nullptr || check_field_cfg(cfg) != 0) return mr;
    if (!std::isfinite(tol) || !(tol > 0.0) || max_vcycles == 0) return mr;
    const std::size_t n = cfg.n;
    if (!pins_valid(pin_idx, pin_val, cfg.n_pins, n)) return mr;
    if (!inputs_finite(s0, u, n)) {
        mr.rc = 1;
        mr.metrics.nan_seen = 1u;
        return mr;
    }

    const uint32_t r = cfg.deg / 2u;
    const float a = cfg.a;
    MgLevelPin pins;
    build_pin_mask(n, pin_idx, pin_val, cfg.n_pins, pins);

    // Build RHS matching the pinned Laplacian equation (I + a L) y = rhs.
    std::vector<float> L0(n), rhs(n), y(n), res(n);
    laplacian_range_scalar(s0, n, r, 0, n, L0.data());
    for (std::size_t i = 0; i < n; ++i) {
        const float ui = (u != nullptr) ? u[i] : 0.0f;
        rhs[i] = s0[i] - a * L0[i] + a * ui;
        y[i] = s0[i];
    }
    for (std::size_t k = 0; k < pins.idx.size(); ++k) {
        const auto pi = static_cast<std::size_t>(pins.idx[k]);
        rhs[pi] = pins.val[k];
        y[pi] = pins.val[k];
    }

    const auto t0 = std::chrono::steady_clock::now();
    uint64_t mg_work = 0;
    uint32_t levels_seen = 1;
    uint32_t vcycles_used = 0;
    double final_res = 0.0;

    for (uint32_t vc = 0; vc < max_vcycles; ++vc) {
        fas_vcycle(n, r, a, rhs.data(), y.data(), pins, pre_smooth, post_smooth,
                   0, 12, mg_work, levels_seen);
        vcycles_used = vc + 1u;
        compute_residual_ring(rhs.data(), y.data(), n, r, a, pins, res.data());
        final_res = rms_norm_unpinned(res.data(), n, pins);
        if (final_res <= tol) break;
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double mg_ms =
        std::chrono::duration<double, std::milli>(t1 - t0).count();

    std::memcpy(out, y.data(), n * sizeof(float));

    mr.rc = 0;
    mr.levels = levels_seen;
    mr.vcycles = vcycles_used;
    mr.mg_work_nodes = mg_work;
    mr.mg_time_ms = mg_ms;
    mr.metrics.residual = final_res;
    mr.metrics.sweeps = vcycles_used * (pre_smooth + post_smooth);
    if (avx2_available()) {
        mr.metrics.avx2_calls = vcycles_used;
    } else {
        mr.metrics.scalar_calls = vcycles_used;
    }
    populate_field_metrics(cfg, out, mr.metrics);

    if (benchmark_single_level) {
        std::vector<float> ys(s0, s0 + n), ytmp(n), Ls(n), rs(n);
        for (std::size_t k = 0; k < pins.idx.size(); ++k) {
            ys[static_cast<std::size_t>(pins.idx[k])] = pins.val[k];
        }
        const double target = std::max(final_res, tol);
        uint64_t single_work = 0;
        double s_res = 0.0;
        const auto s0_t = std::chrono::steady_clock::now();
        for (uint32_t it = 0; it < max_single_sweeps; ++it) {
            smooth_jacobi(rhs.data(), ys.data(), ytmp.data(), Ls.data(),
                          n, r, a, kMgSmoothWeight, pins, 1u);
            single_work += static_cast<uint64_t>(n);
            if ((it & 3u) == 3u || it + 1u == max_single_sweeps) {
                compute_residual_ring(rhs.data(), ys.data(), n, r, a, pins, rs.data());
                s_res = rms_norm_unpinned(rs.data(), n, pins);
                if (s_res <= target) break;
            }
        }
        const auto s1_t = std::chrono::steady_clock::now();
        const double s_ms =
            std::chrono::duration<double, std::milli>(s1_t - s0_t).count();

        mr.single_work_nodes = single_work;
        mr.single_time_ms = s_ms;
        mr.single_residual = s_res;
        mr.work_speedup = (mg_work > 0)
                              ? (static_cast<double>(single_work) / static_cast<double>(mg_work))
                              : 1.0;
        mr.wall_speedup = (mg_ms > 1e-9) ? (s_ms / mg_ms) : 1.0;
    }

    return mr;
}

double compute_ipr(const float* x, std::size_t n) noexcept {
    if (x == nullptr || n == 0) return std::numeric_limits<double>::quiet_NaN();
    double sum2 = 0.0, sum4 = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double v = static_cast<double>(x[i]);
        if (!std::isfinite(v)) return std::numeric_limits<double>::quiet_NaN();
        const double p = v * v;
        sum2 += p;
        sum4 += p * p;
    }
    if (!(sum2 > 0.0)) return std::numeric_limits<double>::quiet_NaN();
    return sum4 / (sum2 * sum2);
}

double compute_rhat_wh(const float* x, std::size_t n, bool drop_dc) noexcept {
    if (x == nullptr || n == 0) return std::numeric_limits<double>::quiet_NaN();
    std::size_t m = 1;
    while (m < n) m <<= 1;
    std::vector<double> buf(m, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(x[i])) return std::numeric_limits<double>::quiet_NaN();
        buf[i] = static_cast<double>(x[i]);
    }
    fwht_inplace(buf);
    const std::size_t start = (drop_dc && m > 1) ? 1u : 0u;
    double max_p = 0.0;
    double sum_p = 0.0;
    for (std::size_t k = start; k < m; ++k) {
        const double p = buf[k] * buf[k];
        if (p > max_p) max_p = p;
        sum_p += p;
    }
    if (!(sum_p > 0.0)) return 0.0;
    return max_p / sum_p;
}

double compute_dirichlet_energy(const float* x, std::size_t n, uint32_t deg) noexcept {
    if (x == nullptr || n == 0 || deg == 0 || (deg & 1u) != 0u) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    const uint32_t r = deg / 2u;
    if (static_cast<std::size_t>(r) >= n) return std::numeric_limits<double>::quiet_NaN();
    double e = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double xi = static_cast<double>(x[i]);
        if (!std::isfinite(xi)) return std::numeric_limits<double>::quiet_NaN();
        for (uint32_t t = 1; t <= r; ++t) {
            const double diff = xi - static_cast<double>(x[wrap_add(i, t, n)]);
            e += diff * diff;
        }
    }
    return e;
}

double compute_curvature_kappa(const float* x, std::size_t n, uint32_t deg) noexcept {
    const double e = compute_dirichlet_energy(x, n, deg);
    if (!std::isfinite(e)) return e;
    double n2 = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double xi = static_cast<double>(x[i]);
        n2 += xi * xi;
    }
    if (!(n2 > 0.0)) return std::numeric_limits<double>::quiet_NaN();
    return e / n2;
}

void populate_field_metrics(const FieldConfig& cfg, const float* x,
                            FieldMetrics& metrics) noexcept {
    if (x == nullptr || cfg.n == 0) return;
    metrics.dirichlet_energy = compute_dirichlet_energy(x, cfg.n, cfg.deg);
    metrics.ipr = compute_ipr(x, cfg.n);
    metrics.rhat_wh = compute_rhat_wh(x, cfg.n, true);
    metrics.curvature_kappa = compute_curvature_kappa(x, cfg.n, cfg.deg);
}

CapacityPrediction predict_holographic_capacity(uint32_t m_items, uint32_t d) noexcept {
    const double m = (m_items == 0) ? 1.0 : static_cast<double>(m_items);
    const double dd = (d == 0) ? 1.0 : static_cast<double>(d);
    CapacityPrediction out;
    out.var = m / dd;
    out.snr = 1.0 / m;
    out.m_knee = 0.30 * dd;
    out.bits = 0.5 * dd;
    return out;
}

// ============================================================================
// Module D: SparseReservoirProjector
// ============================================================================

bool SparseReservoirProjector::init(const ReservoirConfig& cfg, std::string* err) {
    ok_ = false;
    measured_rho_ = 0.0;
    rls_updates_ = 0;

    if (cfg.in_dim == 0 || cfg.res_dim == 0 || cfg.out_dim == 0) {
        if (err) *err = "reservoir: dimensions must be > 0";
        return false;
    }
    if (!std::isfinite(cfg.spectral_radius) ||
        !(cfg.spectral_radius > 0.0f && cfg.spectral_radius < 1.0f)) {
        if (err) *err = "reservoir: spectral_radius must be in (0, 1)";
        return false;
    }
    if (!std::isfinite(cfg.leak_rate) || !(cfg.leak_rate > 0.0f && cfg.leak_rate <= 1.0f)) {
        if (err) *err = "reservoir: leak_rate must be in (0, 1]";
        return false;
    }
    if (!std::isfinite(cfg.input_scale) || !(cfg.input_scale > 0.0f)) {
        if (err) *err = "reservoir: input_scale must be > 0";
        return false;
    }
    if (!std::isfinite(cfg.ridge_lambda) || !(cfg.ridge_lambda > 0.0f)) {
        if (err) *err = "reservoir: ridge_lambda must be > 0";
        return false;
    }
    if (!std::isfinite(cfg.rls_forgetting) ||
        !(cfg.rls_forgetting > 0.0f && cfg.rls_forgetting <= 1.0f)) {
        if (err) *err = "reservoir: rls_forgetting must be in (0, 1]";
        return false;
    }

    cfg_ = cfg;
    const std::size_t in_d = cfg.in_dim;
    const std::size_t res_d = cfg.res_dim;
    const std::size_t out_d = cfg.out_dim;
    const std::size_t p_dim = res_d + 1u;  // +1 bias column
    const std::size_t fan = std::max<std::size_t>(1u, std::min<std::size_t>(cfg.fan_in, res_d));

    // Dense input projection W_in [res_dim, in_dim]
    SplitMix64 sm_in(cfg.seed ^ 0xA24BAED4963EE407ULL);
    w_in_.resize(res_d * in_d);
    const float in_gain = cfg.input_scale / std::sqrt(static_cast<float>(in_d));
    for (float& w : w_in_) w = in_gain * sm_in.sym_f32();

    // Sparse recurrent matrix W_res in CSR format
    SplitMix64 sm_res(cfg.seed ^ 0x9FB21C651E98DF25ULL);
    row_ptr_.assign(res_d + 1u, 0);
    col_idx_.clear();
    val_.clear();
    col_idx_.reserve(res_d * fan);
    val_.reserve(res_d * fan);

    std::vector<uint32_t> chosen;
    chosen.reserve(fan);
    for (std::size_t i = 0; i < res_d; ++i) {
        row_ptr_[i] = col_idx_.size();
        chosen.clear();
        while (chosen.size() < fan) {
            const auto c = static_cast<uint32_t>(sm_res.below(res_d));
            if (std::find(chosen.begin(), chosen.end(), c) == chosen.end()) {
                chosen.push_back(c);
            }
        }
        std::sort(chosen.begin(), chosen.end());
        for (uint32_t c : chosen) {
            col_idx_.push_back(c);
            val_.push_back(sm_res.sym_f32());
        }
    }
    row_ptr_[res_d] = col_idx_.size();

    // Estimate spectral radius via power iteration (60 steps) on W_res and rescale.
    std::vector<double> v(res_d), w(res_d);
    for (std::size_t i = 0; i < res_d; ++i) {
        v[i] = sm_res.sym_f64();
    }
    double vnorm = 0.0;
    for (double x : v) vnorm += x * x;
    vnorm = std::sqrt(vnorm);
    if (vnorm > 0.0) {
        for (double& x : v) x /= vnorm;
    }

    double est_rho = 0.0;
    for (int it = 0; it < 60; ++it) {
        double wn2 = 0.0;
        for (std::size_t i = 0; i < res_d; ++i) {
            double acc = 0.0;
            for (std::size_t p = row_ptr_[i]; p < row_ptr_[i + 1]; ++p) {
                acc += static_cast<double>(val_[p]) * v[col_idx_[p]];
            }
            w[i] = acc;
            wn2 += acc * acc;
        }
        const double wn = std::sqrt(wn2);
        if (!(wn > 1e-12)) {
            est_rho = 0.0;
            break;
        }
        est_rho = wn;
        for (std::size_t i = 0; i < res_d; ++i) v[i] = w[i] / wn;
    }

    if (est_rho > 1e-9) {
        const float scale = static_cast<float>(static_cast<double>(cfg.spectral_radius) / est_rho);
        for (float& x : val_) x *= scale;
        measured_rho_ = static_cast<double>(cfg.spectral_radius);
    } else {
        measured_rho_ = 0.0;
    }

    state_.assign(res_d, 0.0f);
    w_out_.assign(out_d * p_dim, 0.0f);
    p_inv_.assign(p_dim * p_dim, 0.0);
    const double p0 = 1.0 / static_cast<double>(cfg.ridge_lambda);
    for (std::size_t i = 0; i < p_dim; ++i) {
        p_inv_[i * p_dim + i] = p0;
    }

    ok_ = true;
    return true;
}

void SparseReservoirProjector::reset_state() noexcept {
    std::fill(state_.begin(), state_.end(), 0.0f);
}

void SparseReservoirProjector::compute_features(const float* x, const float* h_prev,
                                                float* h_out) const noexcept {
    const std::size_t in_d = cfg_.in_dim;
    const std::size_t res_d = cfg_.res_dim;
    const float leak = cfg_.leak_rate;
    const float om = 1.0f - leak;

    for (std::size_t i = 0; i < res_d; ++i) {
        const double in_acc = dot_f32(w_in_.data() + i * in_d, x, in_d);
        double rec_acc = 0.0;
        if (h_prev != nullptr) {
            for (std::size_t p = row_ptr_[i]; p < row_ptr_[i + 1]; ++p) {
                rec_acc += static_cast<double>(val_[p]) *
                           static_cast<double>(h_prev[col_idx_[p]]);
            }
        }
        const float act = std::tanh(static_cast<float>(in_acc + rec_acc));
        const float hp = (h_prev != nullptr) ? h_prev[i] : 0.0f;
        h_out[i] = om * hp + leak * act;
    }
}

void SparseReservoirProjector::readout_matmul(const float* h_bias, float* y_out) const noexcept {
    const std::size_t p_dim = cfg_.res_dim + 1u;
    const std::size_t out_d = cfg_.out_dim;
    for (std::size_t o = 0; o < out_d; ++o) {
        y_out[o] = static_cast<float>(dot_f32(w_out_.data() + o * p_dim, h_bias, p_dim));
    }
}

bool SparseReservoirProjector::encode_reservoir(const float* x, float* h_out,
                                                bool stateless) const noexcept {
    if (!ok_ || x == nullptr || h_out == nullptr) return false;
    compute_features(x, stateless ? nullptr : state_.data(), h_out);
    return true;
}

bool SparseReservoirProjector::encode_reservoir_step(const float* x, float* h_out) noexcept {
    if (!ok_ || x == nullptr || h_out == nullptr) return false;
    std::vector<float> next_h(cfg_.res_dim);
    compute_features(x, state_.data(), next_h.data());
    std::copy(next_h.begin(), next_h.end(), state_.begin());
    std::copy(next_h.begin(), next_h.end(), h_out);
    return true;
}

bool SparseReservoirProjector::fit_rls_batch(const float* X, const float* Y,
                                             std::size_t n_samples,
                                             bool stateless,
                                             double* mse_before,
                                             double* mse_after) {
    if (!ok_ || X == nullptr || Y == nullptr || n_samples == 0) return false;
    const std::size_t in_d = cfg_.in_dim;
    const std::size_t res_d = cfg_.res_dim;
    const std::size_t out_d = cfg_.out_dim;
    const std::size_t p_dim = res_d + 1u;
    const double lam = static_cast<double>(cfg_.rls_forgetting);

    // Precompute reservoir features for the batch so before/after MSE compare identically.
    std::vector<float> H(n_samples * p_dim, 0.0f);
    std::vector<float> saved_state = state_;
    for (std::size_t s = 0; s < n_samples; ++s) {
        float* h_row = H.data() + s * p_dim;
        const float* x_row = X + s * in_d;
        compute_features(x_row, stateless ? nullptr : state_.data(), h_row);
        if (!stateless) {
            std::copy(h_row, h_row + res_d, state_.begin());
        }
        h_row[res_d] = 1.0f;  // bias term
    }

    auto compute_mse = [&]() -> double {
        double sse = 0.0;
        std::vector<float> pred(out_d);
        for (std::size_t s = 0; s < n_samples; ++s) {
            readout_matmul(H.data() + s * p_dim, pred.data());
            const float* y_row = Y + s * out_d;
            for (std::size_t o = 0; o < out_d; ++o) {
                const double e = static_cast<double>(pred[o]) - static_cast<double>(y_row[o]);
                sse += e * e;
            }
        }
        return sse / static_cast<double>(n_samples * out_d);
    };

    if (mse_before != nullptr) *mse_before = compute_mse();

    // Online Sherman-Morrison RLS update (shared P matrix across all output dims).
    std::vector<double> h_d(p_dim), ph(p_dim), gain(p_dim);
    std::vector<float> pred(out_d);
    for (std::size_t s = 0; s < n_samples; ++s) {
        const float* h_row = H.data() + s * p_dim;
        const float* y_row = Y + s * out_d;
        for (std::size_t i = 0; i < p_dim; ++i) h_d[i] = static_cast<double>(h_row[i]);

        // ph = P * h
        double hph = 0.0;
        for (std::size_t i = 0; i < p_dim; ++i) {
            const double* p_row = p_inv_.data() + i * p_dim;
            double acc = 0.0;
            for (std::size_t j = 0; j < p_dim; ++j) acc += p_row[j] * h_d[j];
            ph[i] = acc;
            hph += h_d[i] * acc;
        }
        const double denom = lam + hph;
        if (!std::isfinite(denom) || denom <= 1e-18) return false;
        const double inv_denom = 1.0 / denom;
        for (std::size_t i = 0; i < p_dim; ++i) gain[i] = ph[i] * inv_denom;

        // Predict and update W_out: W[o] += (y[o] - pred[o]) * gain^T
        readout_matmul(h_row, pred.data());
        for (std::size_t o = 0; o < out_d; ++o) {
            const double err = static_cast<double>(y_row[o]) - static_cast<double>(pred[o]);
            float* w_row = w_out_.data() + o * p_dim;
            for (std::size_t j = 0; j < p_dim; ++j) {
                w_row[j] = static_cast<float>(static_cast<double>(w_row[j]) + err * gain[j]);
            }
        }

        // Update P = (P - gain * ph^T) / lam
        const double inv_lam = 1.0 / lam;
        for (std::size_t i = 0; i < p_dim; ++i) {
            double* p_row = p_inv_.data() + i * p_dim;
            const double gi = gain[i];
            for (std::size_t j = 0; j < p_dim; ++j) {
                p_row[j] = (p_row[j] - gi * ph[j]) * inv_lam;
            }
        }
        rls_updates_ += 1u;
    }

    if (mse_after != nullptr) *mse_after = compute_mse();
    if (stateless) state_ = std::move(saved_state);
    return true;
}

bool SparseReservoirProjector::project_raw(const float* x, float* y_out,
                                           bool stateless) const noexcept {
    if (!ok_ || x == nullptr || y_out == nullptr) return false;
    std::vector<float> h_bias(cfg_.res_dim + 1u);
    compute_features(x, stateless ? nullptr : state_.data(), h_bias.data());
    h_bias[cfg_.res_dim] = 1.0f;
    readout_matmul(h_bias.data(), y_out);
    return true;
}

bool SparseReservoirProjector::project(const float* x, float* y_out,
                                       bool stateless) const noexcept {
    if (!project_raw(x, y_out, stateless)) return false;
    if (cfg_.preserve_l2_norm) {
        const double xn2 = dot_f32(x, x, cfg_.in_dim);
        const double yn2 = dot_f32(y_out, y_out, cfg_.out_dim);
        if (xn2 > 0.0 && yn2 > 0.0) {
            const float scale = static_cast<float>(std::sqrt(xn2 / yn2));
            for (std::size_t i = 0; i < cfg_.out_dim; ++i) y_out[i] *= scale;
        }
    }
    return true;
}

bool SparseReservoirProjector::project_step(const float* x, float* y_out) noexcept {
    if (!ok_ || x == nullptr || y_out == nullptr) return false;
    std::vector<float> h_bias(cfg_.res_dim + 1u);
    compute_features(x, state_.data(), h_bias.data());
    std::copy(h_bias.begin(), h_bias.begin() + static_cast<std::ptrdiff_t>(cfg_.res_dim),
              state_.begin());
    h_bias[cfg_.res_dim] = 1.0f;
    readout_matmul(h_bias.data(), y_out);
    if (cfg_.preserve_l2_norm) {
        const double xn2 = dot_f32(x, x, cfg_.in_dim);
        const double yn2 = dot_f32(y_out, y_out, cfg_.out_dim);
        if (xn2 > 0.0 && yn2 > 0.0) {
            const float scale = static_cast<float>(std::sqrt(xn2 / yn2));
            for (std::size_t i = 0; i < cfg_.out_dim; ++i) y_out[i] *= scale;
        }
    }
    return true;
}

}  // namespace cyber::synfield

// ============================================================================
// Module B: cyber::ghrr
// ============================================================================

namespace cyber::ghrr {

GhrrHypervector GhrrHypervector::identity(std::size_t d) {
    GhrrHypervector h;
    h.d = d;
    h.m = kGhrrM;
    h.re.assign(d * kGhrrBlock, 0.0f);
    h.im.assign(d * kGhrrBlock, 0.0f);
    for (std::size_t s = 0; s < d; ++s) {
        for (std::size_t i = 0; i < kGhrrM; ++i) {
            h.re[s * kGhrrBlock + i * kGhrrM + i] = 1.0f;
        }
    }
    return h;
}

double GhrrHypervector::max_unitarity_error() const noexcept {
    if (!valid()) return std::numeric_limits<double>::quiet_NaN();
    double max_err = 0.0;
    for (std::size_t s = 0; s < d; ++s) {
        const float* ar = re.data() + s * kGhrrBlock;
        const float* ai = im.data() + s * kGhrrBlock;
        double err2 = 0.0;
        for (std::size_t i = 0; i < kGhrrM; ++i) {
            for (std::size_t j = 0; j < kGhrrM; ++j) {
                double sr = 0.0, si = 0.0;
                for (std::size_t k = 0; k < kGhrrM; ++k) {
                    const double xr = static_cast<double>(ar[k * kGhrrM + i]);
                    const double xi = -static_cast<double>(ai[k * kGhrrM + i]);
                    const double yr = static_cast<double>(ar[k * kGhrrM + j]);
                    const double yi = static_cast<double>(ai[k * kGhrrM + j]);
                    sr += xr * yr - xi * yi;
                    si += xr * yi + xi * yr;
                }
                const double dr = sr - (i == j ? 1.0 : 0.0);
                err2 += dr * dr + si * si;
            }
        }
        max_err = std::max(max_err, std::sqrt(err2));
    }
    return max_err;
}

void matmul4c_scalar(const float* a_re, const float* a_im,
                     const float* b_re, const float* b_im,
                     float* c_re, float* c_im) noexcept {
    for (std::size_t i = 0; i < kGhrrM; ++i) {
        for (std::size_t j = 0; j < kGhrrM; ++j) {
            float sr = 0.0f;
            float si = 0.0f;
            for (std::size_t k = 0; k < kGhrrM; ++k) {
                const float ar = a_re[i * kGhrrM + k];
                const float ai = a_im[i * kGhrrM + k];
                const float br = b_re[k * kGhrrM + j];
                const float bi = b_im[k * kGhrrM + j];
                sr += ar * br - ai * bi;
                si += ar * bi + ai * br;
            }
            c_re[i * kGhrrM + j] = sr;
            c_im[i * kGhrrM + j] = si;
        }
    }
}

void matmul4c_avx2(const float* a_re, const float* a_im,
                   const float* b_re, const float* b_im,
                   float* c_re, float* c_im) noexcept {
#if defined(CYBER_SYNFIELD_X86)
    if (synfield::avx2_available()) {
        matmul4c_avx2_impl(a_re, a_im, b_re, b_im, c_re, c_im);
        return;
    }
#endif
    matmul4c_scalar(a_re, a_im, b_re, b_im, c_re, c_im);
}

GhrrHypervector encode_symbol_id(uint64_t seed, std::size_t d,
                                 const AblationFlags& ablate) {
    GhrrHypervector h;
    if (d == 0) return h;
    h.d = d;
    h.m = kGhrrM;
    h.re.assign(d * kGhrrBlock, 0.0f);
    h.im.assign(d * kGhrrBlock, 0.0f);

    SplitMix64 sm(seed ^ 0xD1B54A32D192ED03ULL);
    for (std::size_t s = 0; s < d; ++s) {
        float* sr = h.re.data() + s * kGhrrBlock;
        float* si = h.im.data() + s * kGhrrBlock;
        if (ablate.disable_ghrr) {
            // Commutative diagonal phase matrix.
            for (std::size_t i = 0; i < kGhrrM; ++i) {
                const double theta = 3.14159265358979323846 * sm.sym_f64();
                if (ablate.disable_fhrr_phase) {
                    sr[i * kGhrrM + i] = (theta >= 0.0) ? 1.0f : -1.0f;
                    si[i * kGhrrM + i] = 0.0f;
                } else {
                    sr[i * kGhrrM + i] = static_cast<float>(std::cos(theta));
                    si[i * kGhrrM + i] = static_cast<float>(std::sin(theta));
                }
            }
        } else {
            for (std::size_t i = 0; i < kGhrrBlock; ++i) {
                sr[i] = sm.sym_f32();
                si[i] = ablate.disable_fhrr_phase ? 0.0f : sm.sym_f32();
            }
            mgs_unitarize_4x4(sr, si, ablate.disable_fhrr_phase);
        }
    }
    return h;
}

GhrrHypervector encode_symbol(std::string_view symbol, std::size_t d,
                              const AblationFlags& ablate) {
    return encode_symbol_id(fnv1a_64(symbol), d, ablate);
}

GhrrHypervector dagger(const GhrrHypervector& a) {
    GhrrHypervector out;
    if (!a.valid()) return out;
    out.d = a.d;
    out.m = kGhrrM;
    out.re.resize(a.d * kGhrrBlock);
    out.im.resize(a.d * kGhrrBlock);
    for (std::size_t s = 0; s < a.d; ++s) {
        slot_dagger(a.re.data() + s * kGhrrBlock, a.im.data() + s * kGhrrBlock,
                    out.re.data() + s * kGhrrBlock, out.im.data() + s * kGhrrBlock);
    }
    return out;
}

GhrrHypervector bind(const GhrrHypervector& a, const GhrrHypervector& b,
                     const AblationFlags& ablate) {
    GhrrHypervector out;
    if (!a.valid() || !b.valid() || a.d != b.d) return out;
    out.d = a.d;
    out.m = kGhrrM;
    out.re.assign(a.d * kGhrrBlock, 0.0f);
    out.im.assign(a.d * kGhrrBlock, 0.0f);

    if (ablate.disable_ghrr) {
        // Strictly commutative diagonal complex binding: diag(a) * diag(b) == diag(b) * diag(a).
        for (std::size_t s = 0; s < a.d; ++s) {
            const float* ar = a.re.data() + s * kGhrrBlock;
            const float* ai = a.im.data() + s * kGhrrBlock;
            const float* br = b.re.data() + s * kGhrrBlock;
            const float* bi = b.im.data() + s * kGhrrBlock;
            float* cr = out.re.data() + s * kGhrrBlock;
            float* ci = out.im.data() + s * kGhrrBlock;
            for (std::size_t i = 0; i < kGhrrM; ++i) {
                const std::size_t diag = i * kGhrrM + i;
                const float x_r = ar[diag];
                const float x_i = ablate.disable_fhrr_phase ? 0.0f : ai[diag];
                const float y_r = br[diag];
                const float y_i = ablate.disable_fhrr_phase ? 0.0f : bi[diag];
                float pr = x_r * y_r - x_i * y_i;
                float pi = ablate.disable_fhrr_phase ? 0.0f : (x_r * y_i + x_i * y_r);
                const float n = std::sqrt(pr * pr + pi * pi);
                if (n > 1e-8f) {
                    pr /= n;
                    pi /= n;
                } else {
                    pr = 1.0f;
                    pi = 0.0f;
                }
                cr[diag] = pr;
                ci[diag] = pi;
            }
        }
        return out;
    }

    for (std::size_t s = 0; s < a.d; ++s) {
        const std::size_t off = s * kGhrrBlock;
        if (ablate.disable_fhrr_phase) {
            float ar0[kGhrrBlock], br0[kGhrrBlock], z[kGhrrBlock]{};
            std::memcpy(ar0, a.re.data() + off, kGhrrBlock * sizeof(float));
            std::memcpy(br0, b.re.data() + off, kGhrrBlock * sizeof(float));
            slot_matmul_dispatch(ar0, z, br0, z,
                                 out.re.data() + off, out.im.data() + off);
        } else {
            slot_matmul_dispatch(a.re.data() + off, a.im.data() + off,
                                 b.re.data() + off, b.im.data() + off,
                                 out.re.data() + off, out.im.data() + off);
        }
    }
    return out;
}

GhrrHypervector unbind(const GhrrHypervector& ab, const GhrrHypervector& a,
                       const AblationFlags& ablate) {
    return bind(dagger(a), ab, ablate);
}

GhrrHypervector unbind_right(const GhrrHypervector& ab, const GhrrHypervector& b,
                             const AblationFlags& ablate) {
    return bind(ab, dagger(b), ablate);
}

GhrrHypervector bundle_superpose(const std::vector<GhrrHypervector>& items,
                                 const std::vector<float>& weights,
                                 const AblationFlags& ablate) {
    GhrrHypervector out;
    if (items.empty() || !items[0].valid()) return out;
    const std::size_t d = items[0].d;
    for (const auto& it : items) {
        if (!it.valid() || it.d != d) return out;
    }
    if (!weights.empty() && weights.size() != items.size()) return out;

    out.d = d;
    out.m = kGhrrM;
    out.re.assign(d * kGhrrBlock, 0.0f);
    out.im.assign(d * kGhrrBlock, 0.0f);

    for (std::size_t k = 0; k < items.size(); ++k) {
        const float w = weights.empty() ? 1.0f : weights[k];
        const auto& it = items[k];
        for (std::size_t i = 0; i < d * kGhrrBlock; ++i) {
            out.re[i] += w * it.re[i];
            if (!ablate.disable_fhrr_phase) {
                out.im[i] += w * it.im[i];
            }
        }
    }

    for (std::size_t s = 0; s < d; ++s) {
        float* sr = out.re.data() + s * kGhrrBlock;
        float* si = out.im.data() + s * kGhrrBlock;
        if (ablate.disable_ghrr) {
            for (std::size_t i = 0; i < kGhrrBlock; ++i) {
                if (i % (kGhrrM + 1u) != 0) {
                    sr[i] = 0.0f;
                    si[i] = 0.0f;
                }
            }
            for (std::size_t i = 0; i < kGhrrM; ++i) {
                const std::size_t diag = i * kGhrrM + i;
                const float n = std::sqrt(sr[diag] * sr[diag] + si[diag] * si[diag]);
                if (n > 1e-8f) {
                    sr[diag] /= n;
                    si[diag] = ablate.disable_fhrr_phase ? 0.0f : (si[diag] / n);
                } else {
                    sr[diag] = 1.0f;
                    si[diag] = 0.0f;
                }
            }
        } else {
            polar_project_4x4(sr, si, ablate.disable_fhrr_phase);
        }
    }
    return out;
}

GhrrHypervector permute_role(const GhrrHypervector& h, int64_t shift,
                             const AblationFlags& ablate) {
    if (!h.valid()) return GhrrHypervector{};
    if (ablate.disable_permute) return h;

    GhrrHypervector out;
    out.d = h.d;
    out.m = kGhrrM;
    out.re.resize(h.d * kGhrrBlock);
    out.im.resize(h.d * kGhrrBlock);

    const auto di = static_cast<int64_t>(h.d);
    int64_t sft = shift % di;
    if (sft < 0) sft += di;

    const int64_t rshift = ((shift % static_cast<int64_t>(kGhrrM)) +
                            static_cast<int64_t>(kGhrrM)) %
                           static_cast<int64_t>(kGhrrM);

    for (std::size_t s = 0; s < h.d; ++s) {
        const std::size_t dst_s = (s + static_cast<std::size_t>(sft)) % h.d;
        const float* src_r = h.re.data() + s * kGhrrBlock;
        const float* src_i = h.im.data() + s * kGhrrBlock;
        float* dst_r = out.re.data() + dst_s * kGhrrBlock;
        float* dst_i = out.im.data() + dst_s * kGhrrBlock;
        for (std::size_t i = 0; i < kGhrrM; ++i) {
            const std::size_t di_r = (i + static_cast<std::size_t>(rshift)) % kGhrrM;
            for (std::size_t j = 0; j < kGhrrM; ++j) {
                const std::size_t dj_c = (j + static_cast<std::size_t>(rshift)) % kGhrrM;
                dst_r[di_r * kGhrrM + dj_c] = src_r[i * kGhrrM + j];
                dst_i[di_r * kGhrrM + dj_c] = src_i[i * kGhrrM + j];
            }
        }
    }
    return out;
}

GhrrHypervector residual_mix(const GhrrHypervector& base,
                             const GhrrHypervector& delta,
                             float alpha,
                             const AblationFlags& ablate) {
    if (!base.valid() || !delta.valid() || base.d != delta.d) return GhrrHypervector{};
    if (ablate.disable_residual) return delta;
    const float w_base = std::clamp(alpha, 0.0f, 1.0f);
    const float w_delta = 1.0f - w_base;
    return bundle_superpose({base, delta}, {w_base, w_delta}, ablate);
}

double similarity(const GhrrHypervector& a, const GhrrHypervector& b) noexcept {
    if (!a.valid() || !b.valid() || a.d != b.d) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    const std::size_t n = a.d * kGhrrBlock;
    double sum = 0.0;
#if defined(CYBER_SYNFIELD_X86)
    if (synfield::avx2_available()) {
        sum = trace_real_inner_avx2_impl(a.re.data(), a.im.data(),
                                         b.re.data(), b.im.data(), n);
    } else
#endif
    {
        for (std::size_t i = 0; i < n; ++i) {
            sum += static_cast<double>(a.re[i]) * static_cast<double>(b.re[i]) +
                   static_cast<double>(a.im[i]) * static_cast<double>(b.im[i]);
        }
    }
    return sum / static_cast<double>(kGhrrM * a.d);
}

GhrrHypervector bind_triple_with_scope(const GhrrHypervector& subj,
                                       const GhrrHypervector& rel,
                                       const GhrrHypervector& obj,
                                       uint64_t t_bucket,
                                       uint64_t file_id,
                                       const AblationFlags& ablate) {
    if (!subj.valid() || !rel.valid() || !obj.valid()) return GhrrHypervector{};
    if (subj.d != rel.d || subj.d != obj.d) return GhrrHypervector{};
    const std::size_t d = subj.d;

    const GhrrHypervector t_hv =
        encode_symbol_id(0x74696D655F626B74ULL ^ (t_bucket * 0x9e3779b97f4a7c15ULL), d, ablate);
    const GhrrHypervector f_hv =
        encode_symbol_id(0x66696C655F736370ULL ^ (file_id * 0xbf58476d1ce4e5b9ULL), d, ablate);

    GhrrHypervector acc = bind(subj, permute_role(rel, 1, ablate), ablate);
    acc = bind(acc, permute_role(obj, 2, ablate), ablate);
    acc = bind(acc, permute_role(t_hv, 3, ablate), ablate);
    acc = bind(acc, permute_role(f_hv, 4, ablate), ablate);

    if (!ablate.disable_residual) {
        acc = residual_mix(subj, acc, 0.20f, ablate);
    }
    return acc;
}

PlaquetteReport compute_plaquette_holonomy(const GhrrHypervector& u_ab,
                                           const GhrrHypervector& u_bc,
                                           const GhrrHypervector& u_ca,
                                           double consistency_tol) noexcept {
    PlaquetteReport rep;
    if (!u_ab.valid() || !u_bc.valid() || !u_ca.valid() ||
        u_ab.d != u_bc.d || u_ab.d != u_ca.d) {
        rep.frobenius_error = std::numeric_limits<double>::quiet_NaN();
        rep.max_slot_error = std::numeric_limits<double>::quiet_NaN();
        rep.normalized_curvature = std::numeric_limits<double>::quiet_NaN();
        rep.consistent = false;
        return rep;
    }

    double sum_err = 0.0;
    double max_err = 0.0;
    float tmp_r[kGhrrBlock], tmp_i[kGhrrBlock];
    float w_r[kGhrrBlock], w_i[kGhrrBlock];

    for (std::size_t s = 0; s < u_ab.d; ++s) {
        const std::size_t off = s * kGhrrBlock;
        slot_matmul_dispatch(u_ab.re.data() + off, u_ab.im.data() + off,
                             u_bc.re.data() + off, u_bc.im.data() + off,
                             tmp_r, tmp_i);
        slot_matmul_dispatch(tmp_r, tmp_i,
                             u_ca.re.data() + off, u_ca.im.data() + off,
                             w_r, w_i);
        double err2 = 0.0;
        for (std::size_t i = 0; i < kGhrrM; ++i) {
            for (std::size_t j = 0; j < kGhrrM; ++j) {
                const double dr = static_cast<double>(w_r[i * kGhrrM + j]) - (i == j ? 1.0 : 0.0);
                const double di = static_cast<double>(w_i[i * kGhrrM + j]);
                err2 += dr * dr + di * di;
            }
        }
        const double err = std::sqrt(err2);
        sum_err += err;
        max_err = std::max(max_err, err);
    }

    rep.frobenius_error = sum_err / static_cast<double>(u_ab.d);
    rep.max_slot_error = max_err;
    rep.normalized_curvature = rep.frobenius_error / (2.0 * std::sqrt(static_cast<double>(kGhrrM)));
    rep.consistent = std::isfinite(rep.frobenius_error) && (rep.frobenius_error < consistency_tol);
    return rep;
}

}  // namespace cyber::ghrr

// ============================================================================
// Module C: cyber::settle
// ============================================================================

namespace cyber::settle {

namespace {

SettleStatus eval_energy_and_grad(const float* z, std::size_t n,
                                  const EnergyWeights& weights,
                                  const SettleConfig& cfg,
                                  const SettleInputs& inputs,
                                  SettleEnergy* energy_out,
                                  float* grad_out) noexcept {
    if (z == nullptr || n == 0 || energy_out == nullptr) return SettleStatus::BadArg;
    if (!std::isfinite(weights.lambda_head) || !std::isfinite(weights.lambda_bind) ||
        !std::isfinite(weights.lambda_plaq) ||
        weights.lambda_head < 0.0 || weights.lambda_bind < 0.0 || weights.lambda_plaq < 0.0) {
        return SettleStatus::BadArg;
    }
    if (!std::isfinite(cfg.fep_alpha) || cfg.fep_alpha < 0.0f ||
        !std::isfinite(cfg.hopfield_beta) || !(cfg.hopfield_beta > 0.0f)) {
        return SettleStatus::BadArg;
    }

    uint64_t bad = 0;
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(z[i])) ++bad;
        if (inputs.prior != nullptr && !std::isfinite(inputs.prior[i])) ++bad;
        if (inputs.bind_target != nullptr && !std::isfinite(inputs.bind_target[i])) ++bad;
    }
    if (bad > 0) {
        energy_out->nan_seen = bad;
        return SettleStatus::NonFinite;
    }

    if (grad_out != nullptr) std::fill(grad_out, grad_out + n, 0.0f);

    // 1) E_FEP(z) = 0.5 * fep_alpha * ||z - prior||^2
    double e_fep = 0.0;
    const double fa = static_cast<double>(cfg.fep_alpha);
    for (std::size_t i = 0; i < n; ++i) {
        const double p = (inputs.prior != nullptr) ? static_cast<double>(inputs.prior[i]) : 0.0;
        const double diff = static_cast<double>(z[i]) - p;
        e_fep += diff * diff;
        if (grad_out != nullptr) grad_out[i] += static_cast<float>(fa * diff);
    }
    e_fep *= 0.5 * fa;

    // 2) E_Hopfield(z) = -(1/beta) * logsumexp(beta * <m_k, z>) + 0.5 * ||z||^2
    double e_hop = 0.0;
    if (inputs.hopfield_memories != nullptr && inputs.num_memories > 0 && weights.lambda_head > 0.0) {
        const std::size_t K = inputs.num_memories;
        const double beta = static_cast<double>(cfg.hopfield_beta);
        std::vector<double> logits(K);
        double max_logit = -std::numeric_limits<double>::infinity();
        for (std::size_t k = 0; k < K; ++k) {
            const float* mk = inputs.hopfield_memories + k * n;
            const double d = dot_f32(mk, z, n);
            if (!std::isfinite(d)) {
                energy_out->nan_seen += 1u;
                return SettleStatus::NonFinite;
            }
            logits[k] = beta * d;
            if (logits[k] > max_logit) max_logit = logits[k];
        }
        double sum_exp = 0.0;
        for (std::size_t k = 0; k < K; ++k) {
            logits[k] = std::exp(logits[k] - max_logit);
            sum_exp += logits[k];
        }
        const double lse = max_logit + std::log(sum_exp);
        double zn2 = 0.0;
        for (std::size_t i = 0; i < n; ++i) zn2 += static_cast<double>(z[i]) * static_cast<double>(z[i]);
        e_hop = -(lse / beta) + 0.5 * zn2;

        if (grad_out != nullptr) {
            const double lh = weights.lambda_head;
            const double inv_sum = 1.0 / sum_exp;
            for (std::size_t i = 0; i < n; ++i) {
                double m_bar = 0.0;
                for (std::size_t k = 0; k < K; ++k) {
                    m_bar += (logits[k] * inv_sum) *
                             static_cast<double>(inputs.hopfield_memories[k * n + i]);
                }
                grad_out[i] += static_cast<float>(lh * (static_cast<double>(z[i]) - m_bar));
            }
        }
    }

    // 3) E_GHRR_Unbind(z) = 0.5 * ||z - bind_target||^2
    double e_unbind = 0.0;
    if (inputs.bind_target != nullptr && weights.lambda_bind > 0.0) {
        const double lb = weights.lambda_bind;
        for (std::size_t i = 0; i < n; ++i) {
            const double diff = static_cast<double>(z[i]) - static_cast<double>(inputs.bind_target[i]);
            e_unbind += diff * diff;
            if (grad_out != nullptr) grad_out[i] += static_cast<float>(lb * diff);
        }
        e_unbind *= 0.5;
    }

    // 4) E_Wilson_Plaquette(z) = 0.5 * sum_s ||U_ab[s] * U_bc[s] * U_ca(z)[s] - I||_F^2
    double e_plaq = 0.0;
    if (inputs.plaq_u_ab != nullptr && inputs.plaq_u_bc != nullptr && weights.lambda_plaq > 0.0) {
        if (!inputs.plaq_u_ab->valid() || !inputs.plaq_u_bc->valid() ||
            inputs.plaq_u_ab->d != inputs.plaq_u_bc->d) {
            return SettleStatus::BadArg;
        }
        const std::size_t d = inputs.plaq_u_ab->d;
        if (n != d * ghrr::kGhrrBlock * 2u) {
            return SettleStatus::BadArg;
        }
        const double lp = weights.lambda_plaq;
        float pr[ghrr::kGhrrBlock], pi[ghrr::kGhrrBlock];
        float ph_r[ghrr::kGhrrBlock], ph_i[ghrr::kGhrrBlock];
        float wr[ghrr::kGhrrBlock], wi[ghrr::kGhrrBlock];
        float er[ghrr::kGhrrBlock], ei[ghrr::kGhrrBlock];
        float gr[ghrr::kGhrrBlock], gi[ghrr::kGhrrBlock];

        for (std::size_t s = 0; s < d; ++s) {
            const std::size_t off = s * ghrr::kGhrrBlock;
            const std::size_t zoff = s * ghrr::kGhrrBlock * 2u;
            const float* u_re = z + zoff;
            const float* u_im = z + zoff + ghrr::kGhrrBlock;

            slot_matmul_dispatch(inputs.plaq_u_ab->re.data() + off,
                                 inputs.plaq_u_ab->im.data() + off,
                                 inputs.plaq_u_bc->re.data() + off,
                                 inputs.plaq_u_bc->im.data() + off,
                                 pr, pi);
            slot_matmul_dispatch(pr, pi, u_re, u_im, wr, wi);
            double slot_e2 = 0.0;
            for (std::size_t i = 0; i < ghrr::kGhrrM; ++i) {
                for (std::size_t j = 0; j < ghrr::kGhrrM; ++j) {
                    const std::size_t idx = i * ghrr::kGhrrM + j;
                    er[idx] = wr[idx] - (i == j ? 1.0f : 0.0f);
                    ei[idx] = wi[idx];
                    slot_e2 += static_cast<double>(er[idx]) * static_cast<double>(er[idx]) +
                               static_cast<double>(ei[idx]) * static_cast<double>(ei[idx]);
                }
            }
            e_plaq += 0.5 * slot_e2;

            if (grad_out != nullptr) {
                slot_dagger(pr, pi, ph_r, ph_i);
                slot_matmul_dispatch(ph_r, ph_i, er, ei, gr, gi);
                for (std::size_t idx = 0; idx < ghrr::kGhrrBlock; ++idx) {
                    grad_out[zoff + idx] += static_cast<float>(lp * static_cast<double>(gr[idx]));
                    grad_out[zoff + ghrr::kGhrrBlock + idx] +=
                        static_cast<float>(lp * static_cast<double>(gi[idx]));
                }
            }
        }
    }

    energy_out->e_fep = e_fep;
    energy_out->e_hopfield = e_hop;
    energy_out->e_unbind = e_unbind;
    energy_out->e_plaq = e_plaq;
    energy_out->total = e_fep + weights.lambda_head * e_hop +
                        weights.lambda_bind * e_unbind + weights.lambda_plaq * e_plaq;
    energy_out->nan_seen = 0;
    if (!std::isfinite(energy_out->total)) return SettleStatus::NonFinite;
    return SettleStatus::Ok;
}

}  // namespace

int certify_contraction(float gamma, bool spectrum_known, float mu, float* rho_out) noexcept {
    if (rho_out == nullptr) return 1;
    if (!std::isfinite(gamma) || !(gamma > 0.0f && gamma <= 1.0f)) return 1;
    if (!spectrum_known) return 2;
    if (!std::isfinite(mu) || mu < 0.0f) return 1;

    const double rho = (1.0 - static_cast<double>(gamma)) +
                       static_cast<double>(gamma) * static_cast<double>(mu);
    if (!std::isfinite(rho)) return 1;
    *rho_out = static_cast<float>(rho);
    return (*rho_out < 1.0f) ? 0 : 3;
}

SettleStatus evaluate_four_energy(const float* z, std::size_t n,
                                  const EnergyWeights& weights,
                                  const SettleConfig& cfg,
                                  const SettleInputs& inputs,
                                  SettleEnergy* out) noexcept {
    return eval_energy_and_grad(z, n, weights, cfg, inputs, out, nullptr);
}

SettleStatus settle_four_energy(float* z, float* scratch, std::size_t n,
                                const EnergyWeights& weights,
                                const SettleConfig& cfg,
                                const SettleInputs& inputs,
                                SettleReport* report) noexcept {
    SettleReport rep;
    if (n == 0 || n > std::numeric_limits<std::size_t>::max() / (4u * sizeof(float))) {
        if (report != nullptr) *report = rep;
        return SettleStatus::BadArg;
    }

    const std::size_t z_bytes = n * sizeof(float);
    const std::size_t scratch_bytes = 4u * z_bytes;
    if (report != nullptr &&
        (byte_ranges_overlap(report, sizeof(*report), z, z_bytes) ||
         byte_ranges_overlap(report, sizeof(*report), scratch, scratch_bytes))) {
        return SettleStatus::BadArg;
    }
    if (z == nullptr || scratch == nullptr) {
        if (report != nullptr) *report = rep;
        return SettleStatus::BadArg;
    }
    if (byte_ranges_overlap(z, z_bytes, scratch, scratch_bytes) ||
        byte_ranges_overlap(inputs.prior, z_bytes, z, z_bytes) ||
        byte_ranges_overlap(inputs.prior, z_bytes, scratch, scratch_bytes) ||
        byte_ranges_overlap(inputs.bind_target, z_bytes, z, z_bytes) ||
        byte_ranges_overlap(inputs.bind_target, z_bytes, scratch, scratch_bytes)) {
        if (report != nullptr) *report = rep;
        return SettleStatus::BadArg;
    }
    if (cfg.k_max < 1 || !std::isfinite(cfg.gamma) || !(cfg.gamma > 0.0f && cfg.gamma <= 1.0f) ||
        !std::isfinite(cfg.tol) || !(cfg.tol > 0.0f) ||
        !std::isfinite(cfg.step_size) || !(cfg.step_size > 0.0f)) {
        if (report != nullptr) *report = rep;
        return SettleStatus::BadArg;
    }

    // Seed finiteness check.
    uint64_t seed_bad = 0;
    double seed_ss = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(z[i])) {
            ++seed_bad;
        } else {
            const double v = static_cast<double>(z[i]);
            seed_ss += v * v;
        }
    }
    if (seed_bad > 0 || !std::isfinite(seed_ss)) {
        rep.status = SettleStatus::NonFinite;
        rep.nan_seen = seed_bad;
        if (report != nullptr) *report = rep;
        return rep.status;
    }

    // Fail-closed Banach contraction certification.
    float rho = 0.0f;
    const int crc = certify_contraction(cfg.gamma, inputs.spectrum_known,
                                        inputs.mu_lipschitz, &rho);
    if (crc == 0 || crc == 3) {
        rep.rho = rho;
        rep.rho_valid = true;
    }
    if (crc != 0) {
        if (crc == 2) rep.status = SettleStatus::NoDataSpectrum;
        else if (crc == 3) rep.status = SettleStatus::NotContractive;
        else rep.status = SettleStatus::BadArg;
        if (report != nullptr) *report = rep;
        return rep.status;
    }

    if (!(seed_ss > 0.0)) {
        rep.status = SettleStatus::UndefinedResidual;
        if (report != nullptr) *report = rep;
        return rep.status;
    }

    float* fz = scratch;
    float* z_next = scratch + n;
    float* z0 = scratch + 2u * n;
    float* grad = scratch + 3u * n;
    std::memcpy(z0, z, z_bytes);

    SettleEnergy e0;
    const SettleStatus e0_st = eval_energy_and_grad(z, n, weights, cfg, inputs, &e0, grad);
    if (e0_st != SettleStatus::Ok) {
        rep.status = e0_st;
        rep.nan_seen = e0.nan_seen;
        if (report != nullptr) *report = rep;
        return rep.status;
    }
    rep.energy_init = e0.total;
    rep.energy_final = e0.total;
    rep.e_fep = e0.e_fep;
    rep.e_hopfield = e0.e_hopfield;
    rep.e_unbind = e0.e_unbind;
    rep.e_plaq = e0.e_plaq;

    bool converged = false;
    SettleStatus fail = SettleStatus::Ok;
    SettleEnergy ec = e0;

    for (int32_t k = 1; k <= cfg.k_max; ++k) {
        if (k > 1) {
            const SettleStatus es = eval_energy_and_grad(z, n, weights, cfg, inputs, &ec, grad);
            if (es != SettleStatus::Ok) {
                fail = es;
                rep.nan_seen += ec.nan_seen;
                break;
            }
        }

        // Fixed-point map T(z) = z - eta * grad E(z), then damped update.
        uint64_t bad = 0;
        const float eta = cfg.step_size;
        const float gam = cfg.gamma;
        for (std::size_t i = 0; i < n; ++i) {
            if (!std::isfinite(grad[i])) {
                ++bad;
                continue;
            }
            fz[i] = z[i] - eta * grad[i];
            const float cand = (gam == 1.0f) ? fz[i] : std::fmaf(gam, fz[i] - z[i], z[i]);
            if (!std::isfinite(cand)) {
                ++bad;
                continue;
            }
            z_next[i] = cand;
        }
        if (bad > 0) {
            rep.nan_seen += bad;
            fail = SettleStatus::NonFinite;
            break;
        }

        double diff_ss = 0.0;
        double base_ss = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            const double d = static_cast<double>(z_next[i]) - static_cast<double>(z[i]);
            const double b = static_cast<double>(z[i]);
            diff_ss += d * d;
            base_ss += b * b;
        }
        if (!std::isfinite(diff_ss) || !std::isfinite(base_ss)) {
            fail = SettleStatus::NonFinite;
            break;
        }
        if (!(base_ss > 0.0)) {
            fail = SettleStatus::UndefinedResidual;
            break;
        }
        const float rel = static_cast<float>(std::sqrt(diff_ss) / std::sqrt(base_ss));
        if (!std::isfinite(rel)) {
            fail = SettleStatus::NonFinite;
            break;
        }

        std::memcpy(z, z_next, z_bytes);
        rep.k_used = k;
        rep.res_valid = true;
        if (k == 1) rep.res_init = rel;
        rep.res_final = rel;

        if (rel < cfg.tol) {
            converged = true;
            break;
        }
    }

    if (fail != SettleStatus::Ok) {
        std::memcpy(z, z0, z_bytes);
        rep.status = fail;
    } else {
        SettleEnergy ef;
        const SettleStatus ef_st = eval_energy_and_grad(z, n, weights, cfg, inputs, &ef, nullptr);
        if (ef_st != SettleStatus::Ok) {
            std::memcpy(z, z0, z_bytes);
            rep.status = ef_st;
            rep.nan_seen += ef.nan_seen;
        } else {
            rep.energy_final = ef.total;
            rep.e_fep = ef.e_fep;
            rep.e_hopfield = ef.e_hopfield;
            rep.e_unbind = ef.e_unbind;
            rep.e_plaq = ef.e_plaq;
            rep.status = converged ? SettleStatus::Ok : SettleStatus::MaxIters;
        }
    }

    if (report != nullptr) *report = rep;
    return rep.status;
}

}  // namespace cyber::settle
