/* Plan 30 L7.5a: the TU baseline is the scalar reference. The standard library
 * headers are parsed with the AVX baseline switched off so their
 * `always_inline` members are legal callees for baseline-target functions (a
 * lower-ISA callee may inline into a higher-ISA caller, never the reverse).
 * <immintrin.h> and the project headers follow the pop: their declarations must
 * keep the command-line ISA so the AVX2-target definitions still match.
 * CYBER_SUB_BASE then pins every scalar function explicitly; the global
 * -mavx2 -mfma flags stay in the Makefile until the fleet drains. */
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC push_options
#pragma GCC target("no-avx,no-avx2,no-fma")
#endif
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <utility>
#include <vector>

namespace {
/* ODR-use the libstdc++ `always_inline` members of the types the project
 * headers instantiate under -mavx2, while the AVX baseline is off, so their
 * single instantiation keeps baseline options. */
[[maybe_unused]] void ymm_audit_baseline_instantiations(
    std::array<int64_t, 66>& curvature, std::array<double, 128>& quantiles,
    std::vector<double>& samples) noexcept {
    (void)curvature.data();
    (void)quantiles.data();
    (void)samples.data();
}
} // namespace
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif

#include "cyber/substrate12d.hpp"

#include "cyber/hardware.hpp"

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

/* Plan 30 L7.5: per-function ISA dispatch. Each AVX2 kernel carries its own
 * target attribute, so this TU stays baseline-safe when the global -mavx2 flag
 * is removed from the build. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_SUB_AVX2 __attribute__((target("avx2,fma")))
#if defined(__GNUC__) && !defined(__clang__)
#define CYBER_SUB_BASE __attribute__((target("no-avx,no-avx2,no-fma")))
#else
#define CYBER_SUB_BASE
#endif
#else
#define CYBER_SUB_AVX2
#define CYBER_SUB_BASE
#endif

namespace cyber::substrate {

namespace {

/* The ISA rung is selected exactly once per process from the attested
 * hardware (std::call_once + hardware::select_dispatch_rung). The
 * CYBER_ISA_RUNG=scalar override exists only so tests can exercise the scalar
 * fallback on a machine that has AVX2; it can never force a rung *up*. */
CYBER_SUB_BASE bool avx2_rung_enabled() noexcept {
    static std::once_flag once;
    static bool enabled = false;
    std::call_once(once, [] {
        const char* forced = std::getenv("CYBER_ISA_RUNG");
        if (forced != nullptr && std::strcmp(forced, "scalar") == 0) {
            enabled = false;
            return;
        }
        const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
        enabled = cyber::hardware::select_dispatch_rung(caps) >= cyber::hardware::IsaRung::Avx2;
    });
    return enabled;
}

/* ---- exact Q16 multiply (scalar) ---------------------------------------- */
CYBER_SUB_BASE inline int32_t mul_q16(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>((static_cast<int64_t>(a) * static_cast<int64_t>(b)) >> 16);
}

/* ---- AVX2 helpers, matching gnn_avx2.cpp Q16 conventions ---------------- */

/* Exact arithmetic right shift by 16 on 4x int64 lanes (== C++ int64_t >> 16). */
CYBER_SUB_AVX2 inline __m256i srai64_16_avx2(__m256i v) noexcept {
    const __m256i zero = _mm256_setzero_si256();
    const __m256i neg  = _mm256_cmpgt_epi64(zero, v);
    const __m256i lo   = _mm256_srli_epi64(v, 16);
    const __m256i hi   = _mm256_slli_epi64(neg, 48);
    return _mm256_or_si256(lo, hi);
}

/* 8-lane Q16 multiply: lane result == (int32_t)((int64_t)a*b >> 16). */
CYBER_SUB_AVX2 inline __m256i mul_q16_avx2_8(__m256i va, __m256i vb) noexcept {
    const __m256i even = srai64_16_avx2(_mm256_mul_epi32(va, vb));
    const __m256i odd  = srai64_16_avx2(_mm256_mul_epi32(_mm256_srli_epi64(va, 32),
                                                        _mm256_srli_epi64(vb, 32)));
    return _mm256_blend_epi32(even, _mm256_slli_epi64(odd, 32), 0xAA);
}

/* ---- 8-lane FWHT stages of stride 1, 2, 4 (in-register) ----------------- */
CYBER_SUB_AVX2 inline __m256i fwht_stage8(__m256i v) noexcept {
    /* stride 1 */
    __m256i s = _mm256_shuffle_epi32(v, _MM_SHUFFLE(2, 3, 0, 1));
    v = _mm256_blend_epi32(_mm256_add_epi32(v, s), _mm256_sub_epi32(s, v), 0b10101010);
    /* stride 2 */
    s = _mm256_shuffle_epi32(v, _MM_SHUFFLE(1, 0, 3, 2));
    v = _mm256_blend_epi32(_mm256_add_epi32(v, s), _mm256_sub_epi32(s, v), 0b11001100);
    /* stride 4 */
    s = _mm256_permute2x128_si256(v, v, 0x01);
    v = _mm256_blend_epi32(_mm256_add_epi32(v, s), _mm256_sub_epi32(s, v), 0b11110000);
    return v;
}

/* The Hilbert index is manipulated as one interleaved integer: index bit
 * (b*n + i) is bit b of coordinate i. The transforms are Skilling's
 * exchange/invert ("undo excess work") plus a Gray encode/decode. */
CYBER_SUB_BASE void hilbert_to_coords(uint64_t h, uint32_t X[kAxes]) noexcept {
    constexpr int n = static_cast<int>(kAxes);
    constexpr int p = static_cast<int>(kBitsPerAxis);

    /* Gray decode: h = h ^ (h>>1) ^ (h>>2) ^ ... */
    for (uint64_t t = h >> 1; t != 0; t >>= 1) h ^= t;

    /* Undo excess work. */
    for (uint32_t q = 2; q != (1u << p); q <<= 1) {
        const uint32_t P = q - 1;
        for (int i = n - 1; i >= 0; --i) {
            if (h & q) {
                h ^= P;
            } else {
                const uint64_t u = (h ^ (h >> n)) & P;
                h ^= u;
                h ^= (u << n);
            }
        }
    }

    for (int i = 0; i < n; ++i) {
        X[i] = 0;
        for (int b = 0; b < p; ++b) X[i] |= static_cast<uint32_t>((h >> (b * n + i)) & 1ull) << b;
    }
}

CYBER_SUB_BASE uint64_t coords_to_hilbert(const uint32_t X[kAxes]) noexcept {
    constexpr int n = static_cast<int>(kAxes);
    constexpr int p = static_cast<int>(kBitsPerAxis);

    uint64_t h = 0;
    for (int b = 0; b < p; ++b) {
        for (int i = 0; i < n; ++i) {
            h |= static_cast<uint64_t>((X[i] >> b) & 1u) << (b * n + i);
        }
    }

    /* Inverse undo excess work (reverse q and i order). */
    for (uint32_t q = (1u << (p - 1)); q >= 2; q >>= 1) {
        const uint32_t P = q - 1;
        for (int i = 0; i < n; ++i) {
            if (h & q) {
                h ^= P;
            } else {
                const uint64_t u = (h ^ (h >> n)) & P;
                h ^= u;
                h ^= (u << n);
            }
        }
    }

    /* Gray encode: h = h ^ (h >> 1). */
    h ^= (h >> 1);
    return h;
}

} // namespace

/* ============================================================================
 * 12-D index encoders
 * ========================================================================== */

CYBER_SUB_BASE uint64_t pack_12d(const uint8_t coords[kAxes]) noexcept {
    uint64_t key = 0;
    for (uint32_t i = 0; i < kAxes; ++i) {
        key |= static_cast<uint64_t>(coords[i] & 31u) << (kBitsPerAxis * i);
    }
    return key;
}

CYBER_SUB_BASE void unpack_12d(uint64_t key, uint8_t coords[kAxes]) noexcept {
    for (uint32_t i = 0; i < kAxes; ++i) {
        coords[i] = static_cast<uint8_t>((key >> (kBitsPerAxis * i)) & 31u);
    }
}

CYBER_SUB_BASE uint64_t morton_encode(const uint8_t coords[kAxes]) noexcept {
    uint64_t key = 0;
    for (uint32_t b = 0; b < kBitsPerAxis; ++b) {
        for (uint32_t i = 0; i < kAxes; ++i) {
            key |= static_cast<uint64_t>((coords[i] >> b) & 1u) << (b * kAxes + i);
        }
    }
    return key;
}

CYBER_SUB_BASE void morton_decode(uint64_t key, uint8_t coords[kAxes]) noexcept {
    for (uint32_t i = 0; i < kAxes; ++i) coords[i] = 0;
    for (uint32_t b = 0; b < kBitsPerAxis; ++b) {
        for (uint32_t i = 0; i < kAxes; ++i) {
            coords[i] = static_cast<uint8_t>(coords[i] |
                static_cast<uint8_t>(((key >> (b * kAxes + i)) & 1u) << b));
        }
    }
}

CYBER_SUB_BASE uint64_t hilbert_encode(const uint8_t coords[kAxes]) noexcept {
    uint32_t X[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) X[i] = coords[i] & 31u;
    return coords_to_hilbert(X);
}

CYBER_SUB_BASE void hilbert_decode(uint64_t index, uint8_t coords[kAxes]) noexcept {
    uint32_t X[kAxes];
    hilbert_to_coords(index, X);
    for (uint32_t i = 0; i < kAxes; ++i) coords[i] = static_cast<uint8_t>(X[i]);
}

/* ============================================================================
 * Bivector apply (scalar + AVX2 twin)
 * ========================================================================== */

CYBER_SUB_BASE void apply_bivector_scalar(const Bivector12& B, const int32_t v[kAxes], int32_t out[kAxes]) noexcept {
    for (uint32_t i = 0; i < kAxes; ++i) {
        uint32_t acc = 0; // modular int32 accumulation, matches AVX2 wrapping
        for (uint32_t j = 0; j < kAxes; ++j) {
            acc += static_cast<uint32_t>(mul_q16(B.at(i, j), v[j]));
        }
        out[i] = static_cast<int32_t>(acc);
    }
}

CYBER_SUB_AVX2 void apply_bivector_avx2(const Bivector12& B, const int32_t v[kAxes], int32_t out[kAxes]) noexcept {
    /* Column-major view of the antisymmetric 12x12 matrix: col[j][i] = B.at(i, j).
     * Every off-diagonal entry is written exactly once by the 66-plane loop and
     * the diagonal is zero, so the 12x12 live region is fully initialised with
     * 144 scalar writes (no separate zeroing pass). The 4 lane columns 12..15
     * are never read: the upper half is consumed with a 4-lane mask load.
     *
     * The 12-vector is processed as 8 full lanes + 4 masked lanes, and the
     * 12-wide result is written as 8 full lanes + 4 masked lanes. There is no
     * scalar tail loop in the arithmetic: the only scalar work is building the
     * aligned matrix from the 66 planes and broadcasting v[j]. 32-bit modular
     * addition is associative, so the lane order cannot change the result and
     * the output is bit-identical to apply_bivector(). */
    alignas(32) int32_t col[kAxes][16];
    for (uint32_t i = 0; i < kAxes; ++i) col[i][i] = 0;
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = i + 1; j < kAxes; ++j) {
            const int32_t w = B.w[plane_index(i, j)];
            col[j][i] = w;                                                   // M[i][j]
            col[i][j] = static_cast<int32_t>(0u - static_cast<uint32_t>(w)); // M[j][i] = -M[i][j]
        }
    }

    const __m256i mask4 = _mm256_setr_epi32(-1, -1, -1, -1, 0, 0, 0, 0);
    __m256i acc_lo = _mm256_setzero_si256(); // output rows 0..7
    __m256i acc_hi = _mm256_setzero_si256(); // output rows 8..11 (masked)

    for (uint32_t j = 0; j < kAxes; ++j) {
        const __m256i vj = _mm256_set1_epi32(v[j]);
        const __m256i c_lo = _mm256_load_si256(reinterpret_cast<const __m256i*>(col[j]));
        const __m256i c_hi = _mm256_maskload_epi32(col[j] + 8, mask4);
        acc_lo = _mm256_add_epi32(acc_lo, mul_q16_avx2_8(c_lo, vj));
        acc_hi = _mm256_add_epi32(acc_hi, mul_q16_avx2_8(c_hi, vj));
    }

    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out), acc_lo);
    _mm256_maskstore_epi32(out + 8, mask4, acc_hi);
}

/* ============================================================================
 * Runtime dispatch: measure once, cache, then never pay for the slower kernel.
 * ========================================================================== */

namespace {

volatile int32_t g_dispatch_sink = 0;

CYBER_SUB_BASE double cpu_seconds_now() noexcept {
    return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
}

/* Minimum-of-trials CPU time for one call of each twin on identical inputs.
 * The data dependency (v ^= out) prevents the compiler from collapsing the
 * loop, and the volatile sink keeps the final state observable. */
CYBER_SUB_BASE ApplyBackend measure_apply_backend() noexcept {
    if (!avx2_rung_enabled()) return ApplyBackend::Scalar;
    Bivector12 B;
    uint32_t seed = 0x9E3779B9u;
    for (uint32_t p = 0; p < kPlaneCount; ++p) {
        seed = seed * 1664525u + 1013904223u;
        B.w[p] = static_cast<int32_t>(seed >> 8) - (1 << 23);
    }
    int32_t v0[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) {
        seed = seed * 1664525u + 1013904223u;
        v0[i] = static_cast<int32_t>(seed >> 8) - (1 << 23);
    }

    constexpr int kIters = 100000;
    constexpr int kTrials = 5;

    int32_t vs[kAxes];
    std::copy(v0, v0 + kAxes, vs);
    double best_s = 1e300;
    for (int t = 0; t < kTrials; ++t) {
        const double t0 = cpu_seconds_now();
        for (int it = 0; it < kIters; ++it) {
            int32_t o[kAxes];
            apply_bivector_scalar(B, vs, o);
            vs[static_cast<uint32_t>(it) % kAxes] ^= o[(static_cast<uint32_t>(it) + 5u) % kAxes];
        }
        const double dt = cpu_seconds_now() - t0;
        if (dt < best_s) best_s = dt;
    }
    g_dispatch_sink = vs[0];

    int32_t vv[kAxes];
    std::copy(v0, v0 + kAxes, vv);
    double best_v = 1e300;
    for (int t = 0; t < kTrials; ++t) {
        const double t0 = cpu_seconds_now();
        for (int it = 0; it < kIters; ++it) {
            int32_t o[kAxes];
            apply_bivector_avx2(B, vv, o);
            vv[static_cast<uint32_t>(it) % kAxes] ^= o[(static_cast<uint32_t>(it) + 5u) % kAxes];
        }
        const double dt = cpu_seconds_now() - t0;
        if (dt < best_v) best_v = dt;
    }
    g_dispatch_sink = vv[0];

    /* Require a clear (>=5%) AVX2 win; ties and noise stay on scalar. */
    return (best_v * 1.05 < best_s) ? ApplyBackend::Avx2 : ApplyBackend::Scalar;
}

} // namespace

CYBER_SUB_BASE ApplyBackend apply_bivector_backend() noexcept {
    /* Function-local static: initialised once, thread-safe under C++11+. */
    if (!avx2_rung_enabled()) return ApplyBackend::Scalar;
    static const ApplyBackend chosen = measure_apply_backend();
    return chosen;
}

CYBER_SUB_BASE const char* apply_backend_name(ApplyBackend backend) noexcept {
    switch (backend) {
        case ApplyBackend::Scalar: return "scalar";
        case ApplyBackend::Avx2:   return "avx2";
    }
    return "unknown";
}

CYBER_SUB_BASE void apply_bivector(const Bivector12& B, const int32_t v[kAxes], int32_t out[kAxes]) noexcept {
bool v_zero = true;
    for (uint32_t i = 0; i < kAxes; ++i) {
        v_zero = v_zero && (v[i] == 0);
    }
    if (v_zero) {
        for (uint32_t i = 0; i < kAxes; ++i) out[i] = 0;
        return;
    }

    const ApplyBackend backend = apply_bivector_backend();

    if (out == v) {
        int32_t v_copy[kAxes];
        std::copy(v, v + kAxes, v_copy);
        if (backend == ApplyBackend::Avx2) {
            apply_bivector_avx2(B, v_copy, out);
        } else {
            apply_bivector_scalar(B, v_copy, out);
        }
        return;
    }

    switch (backend) {
        case ApplyBackend::Avx2:
            apply_bivector_avx2(B, v, out);
            break;
        case ApplyBackend::Scalar:
            apply_bivector_scalar(B, v, out);
            break;
    }
}

/* ============================================================================
 * Tensor slots
 * ========================================================================== */

CYBER_SUB_BASE Sym2 pack_sym2(const int32_t full[kGen2Slots]) noexcept {
    Sym2 s;
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = i; j < kAxes; ++j) {
            s.c[Sym2::slot(i, j)] = full[i * kAxes + j];
        }
    }
    return s;
}

CYBER_SUB_BASE void unpack_sym2(const Sym2& s, int32_t full[kGen2Slots]) noexcept {
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = i; j < kAxes; ++j) {
            const int32_t val = s.c[Sym2::slot(i, j)];
            full[i * kAxes + j] = val;
            full[j * kAxes + i] = val;
        }
    }
}

CYBER_SUB_BASE bool is_symmetric(const int32_t full[kGen2Slots]) noexcept {
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = i + 1; j < kAxes; ++j) {
            if (full[i * kAxes + j] != full[j * kAxes + i]) return false;
        }
    }
    return true;
}

CYBER_SUB_BASE Gen2 pack_gen2(const int32_t full[kGen2Slots]) noexcept {
    Gen2 g;
    for (uint32_t p = 0; p < kGen2Slots; ++p) g.c[p] = full[p];
    return g;
}

CYBER_SUB_BASE void unpack_gen2(const Gen2& g, int32_t full[kGen2Slots]) noexcept {
    for (uint32_t p = 0; p < kGen2Slots; ++p) full[p] = g.c[p];
}

CYBER_SUB_BASE bool sym2_matches_gen2(const Sym2& s, const Gen2& g) noexcept {
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            const uint32_t a = (i < j) ? i : j;
            const uint32_t b = (i < j) ? j : i;
            if (g.c[Gen2::slot(i, j)] != s.c[Sym2::slot(a, b)]) return false;
        }
    }
    return true;
}

/* ============================================================================
 * Subspace selectors (combinadic rank / unrank)
 * ========================================================================== */

CYBER_SUB_BASE uint32_t subspace_index(uint16_t mask) noexcept {
    uint32_t rank = 0;
    uint32_t t = 0;
    for (uint32_t c = 0; c < kAxes; ++c) {
        if ((mask >> c) & 1u) {
            rank += static_cast<uint32_t>(binom(c, t + 1));
            ++t;
        }
    }
    return rank;
}

CYBER_SUB_BASE uint16_t subspace_mask(uint32_t index, uint32_t k) noexcept {
    uint32_t rem = index;
    int32_t c = static_cast<int32_t>(kAxes) - 1;
    uint16_t mask = 0;
    for (int32_t t = static_cast<int32_t>(k); t >= 1; --t) {
        while (c >= 0 && binom(static_cast<uint32_t>(c), static_cast<uint32_t>(t)) > rem) --c;
        if (c < 0) break; // out-of-range index: leave remaining axes unset
        mask = static_cast<uint16_t>(mask | (1u << c));
        rem -= static_cast<uint32_t>(binom(static_cast<uint32_t>(c), static_cast<uint32_t>(t)));
        --c;
    }
    return mask;
}

/* ============================================================================
 * Exact integer transforms over the 12-cube
 * ========================================================================== */

CYBER_SUB_BASE void fwht4096_scalar(int32_t* data) noexcept {
    for (uint32_t len = 1; len < kCubeSize; len <<= 1) {
        for (uint32_t i = 0; i < kCubeSize; i += (len << 1)) {
            for (uint32_t j = 0; j < len; ++j) {
                const uint32_t u = static_cast<uint32_t>(data[i + j]);
                const uint32_t v = static_cast<uint32_t>(data[i + j + len]);
                data[i + j]       = static_cast<int32_t>(u + v);
                data[i + j + len] = static_cast<int32_t>(u - v);
            }
        }
    }
}

CYBER_SUB_AVX2 void fwht4096_avx2(int32_t* data) noexcept {
    /* Stages 1,2,4 inside each 8-lane register. */
    for (uint32_t i = 0; i < kCubeSize; i += 8) {
        __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i));
        v = fwht_stage8(v);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(data + i), v);
    }
    /* Stages 8 .. 2048 as full-vector butterflies. */
    for (uint32_t len = 8; len < kCubeSize; len <<= 1) {
        for (uint32_t i = 0; i < kCubeSize; i += (len << 1)) {
            for (uint32_t j = 0; j < len; j += 8) {
                __m256i vu = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i + j));
                __m256i vv = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i + j + len));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(data + i + j),
                                   _mm256_add_epi32(vu, vv));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(data + i + j + len),
                                   _mm256_sub_epi32(vu, vv));
            }
        }
    }
}

CYBER_SUB_BASE void zeta4096_scalar(int32_t* data) noexcept {
    for (uint32_t b = 0; b < kAxes; ++b) {
        const uint32_t bit = 1u << b;
        for (uint32_t mask = 0; mask < kCubeSize; ++mask) {
            if (mask & bit) {
                data[mask] = static_cast<int32_t>(
                    static_cast<uint32_t>(data[mask]) + static_cast<uint32_t>(data[mask ^ bit]));
            }
        }
    }
}

CYBER_SUB_BASE void mobius4096_scalar(int32_t* data) noexcept {
    for (uint32_t b = 0; b < kAxes; ++b) {
        const uint32_t bit = 1u << b;
        for (uint32_t mask = 0; mask < kCubeSize; ++mask) {
            if (mask & bit) {
                data[mask] = static_cast<int32_t>(
                    static_cast<uint32_t>(data[mask]) - static_cast<uint32_t>(data[mask ^ bit]));
            }
        }
    }
}

CYBER_SUB_AVX2 void mobius4096_avx2(int32_t* data) noexcept {
    for (uint32_t b = 0; b < kAxes; ++b) {
        const uint32_t off = 1u << b;
        if (off < 8) {
            /* Sub-block stages (stride 1, 2, 4) are butterflies *inside* each
             * 8-lane register: bring the partner lane (mask ^ off) into place
             * with an in-register shuffle, subtract, and blend the difference
             * onto the lanes whose bit is set. This is the vector twin of the
             * scalar `if (mask & off) data[mask] -= data[mask ^ off];`. */
            for (uint32_t i = 0; i < kCubeSize; i += 8) {
                __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i));
                /* Blend masks must be compile-time immediates, so each stride
                 * keeps its own constant branch. */
                if (off == 1) {
                    const __m256i partner = _mm256_shuffle_epi32(v, _MM_SHUFFLE(2, 3, 0, 1));
                    v = _mm256_blend_epi32(v, _mm256_sub_epi32(v, partner), 0b10101010);
                } else if (off == 2) {
                    const __m256i partner = _mm256_shuffle_epi32(v, _MM_SHUFFLE(1, 0, 3, 2));
                    v = _mm256_blend_epi32(v, _mm256_sub_epi32(v, partner), 0b11001100);
                } else { // off == 4
                    const __m256i partner = _mm256_permute2x128_si256(v, v, 0x01);
                    v = _mm256_blend_epi32(v, _mm256_sub_epi32(v, partner), 0b11110000);
                }
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(data + i), v);
            }
        } else {
            /* Stride >= 8: the two operands live in distinct 8-lane vectors. */
            for (uint32_t base = 0; base < kCubeSize; base += (off << 1)) {
                int32_t* lo = data + base;
                int32_t* hi = data + base + off;
                for (uint32_t t = 0; t < off; t += 8) {
                    const __m256i vl = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(lo + t));
                    const __m256i vh = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(hi + t));
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(hi + t),
                                       _mm256_sub_epi32(vh, vl));
                }
            }
        }
    }
}

/* ============================================================================
 * Curvature diagnostic (graph connection; NOT gravity)
 * ========================================================================== */

CYBER_SUB_BASE int64_t plane_holonomy(const Bivector12& A, int i, int j) noexcept {
    int64_t acc = 0;
    for (int k = 0; k < static_cast<int>(kAxes); ++k) {
        acc += static_cast<int64_t>(A.at(static_cast<uint32_t>(i), static_cast<uint32_t>(k))) *
               static_cast<int64_t>(A.at(static_cast<uint32_t>(k), static_cast<uint32_t>(j)));
    }
    return acc;
}

CYBER_SUB_BASE CurvatureReport curvature_report(const std::vector<Bivector12>& connections) {
    CurvatureReport rep;
    const size_t n = connections.size();
    if (n < 2) return rep;

    Bivector12 mean;
    mean.clear();
    for (uint32_t p = 0; p < kPlaneCount; ++p) {
        int64_t sum = 0;
        for (const Bivector12& e : connections) sum += static_cast<int64_t>(e.w[p]);
        mean.w[p] = static_cast<int32_t>(sum / static_cast<int64_t>(n)); // truncating toward zero
    }

    for (const Bivector12& e : connections) {
        Bivector12 d;
        d.clear();
        bool nonzero = false;
        for (uint32_t p = 0; p < kPlaneCount; ++p) {
            const int64_t diff = static_cast<int64_t>(e.w[p]) - static_cast<int64_t>(mean.w[p]);
            d.w[p] = static_cast<int32_t>(diff);
            if (diff != 0) nonzero = true;
        }
        if (!nonzero) continue;
        ++rep.offending_elements;

        for (uint32_t i = 0; i < kAxes; ++i) {
            const int64_t di = plane_holonomy(d, static_cast<int>(i), static_cast<int>(i));
            for (uint32_t j = i + 1; j < kAxes; ++j) {
                const int64_t off = plane_holonomy(d, static_cast<int>(i), static_cast<int>(j));
                const int64_t dj  = plane_holonomy(d, static_cast<int>(j), static_cast<int>(j));
                rep.plane_curvature[plane_index(i, j)] +=
                    (off < 0 ? -off : off) + (di < 0 ? -di : di) + (dj < 0 ? -dj : dj);
            }
        }
    }

    int64_t max_curv = -1;
    for (uint32_t p = 0; p < kPlaneCount; ++p) {
        rep.total_curvature += rep.plane_curvature[p];
        if (rep.plane_curvature[p] > max_curv) {
            max_curv = rep.plane_curvature[p];
            rep.defect_plane = static_cast<int32_t>(p);
        }
    }
    rep.defect_detected = rep.total_curvature > 0;
    if (!rep.defect_detected) rep.defect_plane = -1;
    return rep;
}

CYBER_SUB_BASE const char* substrate_kernel_name(SubstrateKernel k) noexcept {
    switch (k) {
        case SubstrateKernel::BivectorApply: return "apply_bivector";
        case SubstrateKernel::Fwht4096:      return "fwht4096";
        case SubstrateKernel::Mobius4096:    return "mobius4096";
    }
    return "unknown";
}

/* ============================================================================
 * Plan 30 L7.3 · production wiring of the exact cube kernels, the 66-plane
 * Givens rotor (L1d-blocked) and the 5-estimator Effective-Dimension
 * Metrology with 128-quantile W2/KL falsification.
 *
 * The public header for this lane is frozen (it belongs to the shared
 * substrate surface), so these entry points are declared here in
 * `cyber::substrate::detail` with external linkage. The parent promotes them
 * into substrate12d.hpp when it wires cyberd / W6.
 *
 * Nothing below makes a physical claim: the 12 axes are independent state
 * variables and every kernel is a classical integer / floating-point
 * computation (plans/recon/DIMENSIONALITY.md).
 * ========================================================================== */

namespace detail {

/* ---- exact cube-kernel dispatch with a parity receipt -------------------- */

enum class CubeBackend : uint8_t { Scalar = 0, Avx2 = 1 };

/* A receipt is never an assertion: it is the checksum of both twins on the
 * same deterministic input plus the observed Hilbert bijection probes. */
struct CubeKernelReceipt {
    bool     avx2_attested{false};
    bool     fwht_bit_identical{false};
    bool     mobius_bit_identical{false};
    uint64_t fwht_checksum{0};
    uint64_t mobius_checksum{0};
    uint64_t hilbert_checksum{0};
    uint32_t hilbert_probes{0};
    bool     hilbert_bijective{false};
};

namespace {

CYBER_SUB_BASE uint64_t fnv1a64_i32(const int32_t* data, size_t n) noexcept {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) {
        uint32_t w = static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 4; ++b) {
            h ^= static_cast<uint64_t>(w & 0xFFu);
            h *= 1099511628211ull;
            w >>= 8;
        }
    }
    return h;
}

/* Deterministic input: splitmix64, independent of any RNG state elsewhere. */
CYBER_SUB_BASE uint32_t splitmix32(uint64_t& state) noexcept {
    state += 0x9E3779B97F4A7C15ull;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return static_cast<uint32_t>(z ^ (z >> 31));
}

CYBER_SUB_BASE bool cpu_has_avx2() noexcept {
    return avx2_rung_enabled();
}

CYBER_SUB_BASE CubeKernelReceipt compute_cube_receipt() noexcept {
    CubeKernelReceipt r;
    r.avx2_attested = cpu_has_avx2();

    alignas(32) int32_t base[kCubeSize];
    uint64_t seed = 0xC0FFEE1234ull;
    for (uint32_t i = 0; i < kCubeSize; ++i) {
        /* Unsigned wrap keeps the deterministic spread free of signed overflow. */
        base[i] = static_cast<int32_t>(splitmix32(seed) - (1u << 23));
    }

    alignas(32) int32_t fwht_s[kCubeSize];
    alignas(32) int32_t fwht_v[kCubeSize];
    std::copy(base, base + kCubeSize, fwht_s);
    std::copy(base, base + kCubeSize, fwht_v);
    fwht4096_scalar(fwht_s);
    if (r.avx2_attested) {
        fwht4096_avx2(fwht_v);
        r.fwht_bit_identical = std::memcmp(fwht_s, fwht_v, sizeof(fwht_s)) == 0;
    }
    r.fwht_checksum      = fnv1a64_i32(fwht_s, kCubeSize);

    alignas(32) int32_t mob_s[kCubeSize];
    alignas(32) int32_t mob_v[kCubeSize];
    std::copy(base, base + kCubeSize, mob_s);
    std::copy(base, base + kCubeSize, mob_v);
    mobius4096_scalar(mob_s);
    if (r.avx2_attested) {
        mobius4096_avx2(mob_v);
        r.mobius_bit_identical = std::memcmp(mob_s, mob_v, sizeof(mob_s)) == 0;
    }
    r.mobius_checksum      = fnv1a64_i32(mob_s, kCubeSize);

    /* Hilbert bijection: encode(decode(k)) == k and coords round-trip. */
    uint64_t hsum = 1469598103934665603ull;
    uint64_t hseed = 0xDECAFBADull;
    bool bijective = true;
    uint32_t probes = 0;
    for (uint32_t t = 0; t < 4096; ++t) {
        /* 12 axes x 5 bits = 60 live bits; the Skilling index is in [0, 2^60). */
        const uint64_t key = (static_cast<uint64_t>(splitmix32(hseed)) |
                              (static_cast<uint64_t>(splitmix32(hseed)) << 32)) &
                             ((1ull << (kAxes * kBitsPerAxis)) - 1ull);
        uint8_t coords[kAxes];
        hilbert_decode(key, coords);
        const uint64_t back = hilbert_encode(coords);
        if (back != key) bijective = false;
        uint8_t coords2[kAxes];
        unpack_12d(back, coords2);
        for (uint32_t i = 0; i < kAxes; ++i) {
            hsum ^= static_cast<uint64_t>(coords2[i]);
            hsum *= 1099511628211ull;
        }
        ++probes;
    }
    r.hilbert_checksum  = hsum;
    r.hilbert_probes    = probes;
    r.hilbert_bijective = bijective;
    return r;
}

} // namespace

CYBER_SUB_BASE CubeKernelReceipt cube_kernel_receipt() noexcept {
    static const CubeKernelReceipt receipt = compute_cube_receipt();
    return receipt;
}

CYBER_SUB_BASE CubeBackend cube_backend() noexcept {
    const CubeKernelReceipt r = cube_kernel_receipt();
    if (!r.avx2_attested) return CubeBackend::Scalar;
    if (!r.fwht_bit_identical || !r.mobius_bit_identical) return CubeBackend::Scalar;
    return CubeBackend::Avx2;
}

CYBER_SUB_BASE void fwht4096(int32_t* data) noexcept {
    if (cube_backend() == CubeBackend::Avx2) fwht4096_avx2(data);
    else fwht4096_scalar(data);
}

CYBER_SUB_BASE void mobius4096(int32_t* data) noexcept {
    if (cube_backend() == CubeBackend::Avx2) mobius4096_avx2(data);
    else mobius4096_scalar(data);
}

/* Hilbert index in the production path: the 12 coordinates are 5-bit digits
 * and the result is the 60-bit Skilling index. */
CYBER_SUB_BASE uint64_t hilbert_key(const uint8_t coords[kAxes]) noexcept {
    return hilbert_encode(coords);
}

/* ---- 66-plane Givens rotor in 4,092-element L1d blocks ------------------- */

/* 341 vectors x 12 axes = 4,092 int32 = 16,368 B, plus the 1,056 B (cos,sin)
 * table = 17,424 B, comfortably inside the 32 KiB L1d of the target Zen+ core.
 * A dense 2^12 = 4,096-element tensor is never allocated. */
inline constexpr uint32_t kRotorBlockVectors  = 341;
inline constexpr uint32_t kRotorBlockElements = kRotorBlockVectors * kAxes; // 4092
inline constexpr uint32_t kRotorTableBytes    = kPlaneCount * 2u * sizeof(double); // 1056

struct Rotor12Table {
    double cos_sin[kPlaneCount][2]; // [p][0] = cos(theta_p), [p][1] = sin(theta_p)
};
static_assert(sizeof(Rotor12Table) == kRotorTableBytes, "Rotor12 table must be exactly 1,056 B");

struct Rotor12Stats {
    uint32_t planes{0};
    uint32_t within_tile{0};
    uint32_t cross_tile{0};
    uint32_t block_elements{0};
    uint32_t table_bytes{0};
};

/* Plane order: the 12 axes are tiled as 3 tiles of 4 axes. Within-tile planes
 * (3 * C(4,2) = 18) run first, then cross-tile planes (C(3,2) * 4 * 4 = 48),
 * for 66 total. The order is fixed, so the integer result is bit-reproducible. */
struct PlaneOrder {
    std::array<std::pair<uint32_t, uint32_t>, kPlaneCount> planes{};
    uint32_t within_tile{0};
    uint32_t cross_tile{0};
};

CYBER_SUB_BASE const PlaneOrder& plane_order() noexcept {
    static const PlaneOrder order = [] {
        PlaneOrder o;
        uint32_t n = 0;
        // Within-tile: axes of the same tile of four.
        for (uint32_t tile = 0; tile < 3; ++tile) {
            const uint32_t base = tile * 4;
            for (uint32_t i = 0; i < 4; ++i) {
                for (uint32_t j = i + 1; j < 4; ++j) {
                    o.planes[n++] = {base + i, base + j};
                }
            }
        }
        o.within_tile = n; // 18
        // Cross-tile: every axis of tile a against every axis of tile b > a.
        for (uint32_t a = 0; a < 3; ++a) {
            for (uint32_t b = a + 1; b < 3; ++b) {
                for (uint32_t i = 0; i < 4; ++i) {
                    for (uint32_t j = 0; j < 4; ++j) {
                        o.planes[n++] = {a * 4 + i, b * 4 + j};
                    }
                }
            }
        }
        o.cross_tile = n - o.within_tile; // 48
        return o;
    }();
    return order;
}

CYBER_SUB_BASE Rotor12Stats rotor12_stats() noexcept {
    const PlaneOrder& o = plane_order();
    Rotor12Stats s;
    s.planes         = static_cast<uint32_t>(o.within_tile + o.cross_tile);
    s.within_tile    = o.within_tile;
    s.cross_tile     = o.cross_tile;
    s.block_elements = kRotorBlockElements;
    s.table_bytes    = kRotorTableBytes;
    return s;
}

CYBER_SUB_BASE Rotor12Table make_rotor12_table(const Bivector12& angles_q16) noexcept {
    /* One Q16 unit is one full turn (2*pi), so 16384 is a quarter turn. */
    constexpr double kTau = 6.283185307179586476925286766559;
    Rotor12Table t{};
    for (uint32_t p = 0; p < kPlaneCount; ++p) {
        const double theta = (static_cast<double>(angles_q16.w[p]) / 65536.0) * kTau;
        t.cos_sin[p][0] = std::cos(theta);
        t.cos_sin[p][1] = std::sin(theta);
    }
    return t;
}

/* One 12-vector: 66 chained Givens rotations, fixed plane order, Q16 in/out. */
CYBER_SUB_BASE inline void rotor12_apply_one(const Rotor12Table& t, const int32_t* in, int32_t* out) noexcept {
    const PlaneOrder& order = plane_order();
    double v[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) v[i] = static_cast<double>(in[i]);
    for (uint32_t p = 0; p < kPlaneCount; ++p) {
        const uint32_t i = order.planes[p].first;
        const uint32_t j = order.planes[p].second;
        const double c = t.cos_sin[p][0];
        const double s = t.cos_sin[p][1];
        const double x = v[i];
        const double y = v[j];
        v[i] = x * c - y * s;
        v[j] = x * s + y * c;
    }
    for (uint32_t i = 0; i < kAxes; ++i) {
        out[i] = static_cast<int32_t>(std::llround(v[i]));
    }
}

/* Blocked entry point: n_vectors independent 12-vectors are processed in
 * 341-vector (4,092-element) blocks so the working set stays L1d-resident. */
CYBER_SUB_BASE void rotor12_apply_blocked(const Bivector12& angles_q16, const int32_t* in, int32_t* out,
                           size_t n_vectors) noexcept {
    const Rotor12Table table = make_rotor12_table(angles_q16);
    for (size_t base = 0; base < n_vectors; base += kRotorBlockVectors) {
        const size_t n = std::min<size_t>(kRotorBlockVectors, n_vectors - base);
        for (size_t v = 0; v < n; ++v) {
            rotor12_apply_one(table, in + (base + v) * kAxes, out + (base + v) * kAxes);
        }
    }
}

/* ---- 5-estimator Effective-Dimension Metrology -------------------------- */

struct EffectiveDimReport {
    double   participation_ratio{0.0};  // (sum lambda)^2 / sum lambda^2
    double   stable_rank{0.0};           // ||Sigma||_F^2 / ||Sigma||_2^2
    uint32_t pca_95_dims{0};
    uint32_t pca_99_dims{0};
    double   levina_bickel_mle{0.0};
    double   grassberger_procaccia{0.0};
    double   neg_ctrl_2d_pr{0.0};        // mandatory 2-D control, must read 2.0 +/- 0.25
    double   neg_ctrl_3d_pr{0.0};        // mandatory 3-D control, must read 3.0 +/- 0.25
    double   neg_ctrl_12d_pr{0.0};       // mandatory isotropic 12-D control, must read 12.0 +/- 0.25
    double   max_vif_collinearity{0.0};
    bool     passed_negative_controls{false};
};

namespace {

/* Cyclic Jacobi eigensolver for a symmetric n x n matrix (n <= 12).
 * Eigenvalues land on the diagonal (descending after sort), eigenvectors are
 * the columns of `v`. Deterministic: fixed (p,q) sweep order, fixed cap. */
CYBER_SUB_BASE void jacobi_eigen(double a[kAxes][kAxes], double v[kAxes][kAxes], uint32_t n) noexcept {
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = 0; j < n; ++j) v[i][j] = (i == j) ? 1.0 : 0.0;
    }
    for (uint32_t sweep = 0; sweep < 60; ++sweep) {
        double off = 0.0;
        for (uint32_t p = 0; p < n; ++p) {
            for (uint32_t q = p + 1; q < n; ++q) off += a[p][q] * a[p][q];
        }
        if (off <= 1e-30) break;
        for (uint32_t p = 0; p < n; ++p) {
            for (uint32_t q = p + 1; q < n; ++q) {
                if (std::fabs(a[p][q]) <= 1e-300) continue;
                const double theta = (a[q][q] - a[p][p]) / (2.0 * a[p][q]);
                const double sign  = (theta >= 0.0) ? 1.0 : -1.0;
                const double t     = sign / (std::fabs(theta) + std::sqrt(theta * theta + 1.0));
                const double c     = 1.0 / std::sqrt(t * t + 1.0);
                const double s     = t * c;
                for (uint32_t k = 0; k < n; ++k) {
                    const double akp = a[k][p];
                    const double akq = a[k][q];
                    a[k][p] = c * akp - s * akq;
                    a[k][q] = s * akp + c * akq;
                }
                for (uint32_t k = 0; k < n; ++k) {
                    const double apk = a[p][k];
                    const double aqk = a[q][k];
                    a[p][k] = c * apk - s * aqk;
                    a[q][k] = s * apk + c * aqk;
                }
                for (uint32_t k = 0; k < n; ++k) {
                    const double vkp = v[k][p];
                    const double vkq = v[k][q];
                    v[k][p] = c * vkp - s * vkq;
                    v[k][q] = s * vkp + c * vkq;
                }
            }
        }
    }
    /* Sort eigenvalues descending; keep the matching eigenvector columns. */
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t best = i;
        for (uint32_t j = i + 1; j < n; ++j) {
            if (a[j][j] > a[best][best]) best = j;
        }
        if (best != i) {
            std::swap(a[i][i], a[best][best]);
            for (uint32_t k = 0; k < n; ++k) std::swap(v[k][i], v[k][best]);
        }
    }
}

/* Symmetric covariance of n d-dimensional samples (population normalisation). */
CYBER_SUB_BASE void covariance(const double* samples, size_t n, uint32_t d, double cov[kAxes][kAxes]) noexcept {
    double mean[kAxes] = {};
    for (size_t i = 0; i < n; ++i) {
        for (uint32_t j = 0; j < d; ++j) mean[j] += samples[i * d + j];
    }
    for (uint32_t j = 0; j < d; ++j) mean[j] /= static_cast<double>(n);
    for (uint32_t a = 0; a < d; ++a) {
        for (uint32_t b = a; b < d; ++b) {
            double acc = 0.0;
            for (size_t i = 0; i < n; ++i) {
                acc += (samples[i * d + a] - mean[a]) * (samples[i * d + b] - mean[b]);
            }
            acc /= static_cast<double>(n);
            cov[a][b] = acc;
            cov[b][a] = acc;
        }
    }
}

CYBER_SUB_BASE double participation_ratio_of(const double* samples, size_t n, uint32_t d) noexcept {
    if (n < 2 || d == 0 || d > kAxes) return 0.0;
    double cov[kAxes][kAxes] = {};
    double vec[kAxes][kAxes] = {};
    covariance(samples, n, d, cov);
    jacobi_eigen(cov, vec, d);
    double sum = 0.0;
    double sq  = 0.0;
    for (uint32_t i = 0; i < d; ++i) {
        const double l = std::max(0.0, cov[i][i]);
        sum += l;
        sq  += l * l;
    }
    return (sq > 0.0) ? (sum * sum) / sq : 0.0;
}

/* Deterministic splitmix64 stream for the mandatory negative controls. */
struct SplitMix {
    uint64_t state;
    CYBER_SUB_BASE uint64_t next() noexcept {
        state += 0x9E3779B97F4A7C15ull;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    CYBER_SUB_BASE double uniform() noexcept { // [-1, 1)
        return static_cast<double>(next() >> 11) / 4503599627370496.0 - 1.0;
    }
};

/* A d-dimensional uniform cube embedded isometrically in R^12 with isotropic
 * noise. The embedding columns are orthonormal (modified Gram-Schmidt), so the
 * population covariance has exactly d signal eigenvalues. */
CYBER_SUB_BASE std::vector<double> synthetic_control(size_t n, uint32_t d, uint64_t seed) noexcept {
    std::vector<double> out(n * kAxes, 0.0);
    SplitMix rng{seed};
    double basis[kAxes][kAxes] = {};
    for (uint32_t c = 0; c < d; ++c) {
        for (uint32_t r = 0; r < kAxes; ++r) basis[r][c] = rng.uniform();
        for (uint32_t prev = 0; prev < c; ++prev) {
            double dot = 0.0;
            for (uint32_t r = 0; r < kAxes; ++r) dot += basis[r][c] * basis[r][prev];
            for (uint32_t r = 0; r < kAxes; ++r) basis[r][c] -= dot * basis[r][prev];
        }
        double nrm = 0.0;
        for (uint32_t r = 0; r < kAxes; ++r) nrm += basis[r][c] * basis[r][c];
        nrm = std::sqrt(nrm);
        if (nrm > 0.0) {
            for (uint32_t r = 0; r < kAxes; ++r) basis[r][c] /= nrm;
        }
    }
    constexpr double kNoise = 0.005;
    for (size_t i = 0; i < n; ++i) {
        double latent[kAxes] = {};
        for (uint32_t c = 0; c < d; ++c) latent[c] = rng.uniform();
        for (uint32_t r = 0; r < kAxes; ++r) {
            double v = kNoise * rng.uniform();
            for (uint32_t c = 0; c < d; ++c) v += latent[c] * basis[r][c];
            out[i * kAxes + r] = v;
        }
    }
    return out;
}

/* Levina-Bickel MLE intrinsic dimension (k nearest neighbours). */
CYBER_SUB_BASE double levina_bickel(const double* samples, size_t n, uint32_t d) noexcept {
    if (n < 4) return 0.0;
    const size_t k = std::min<size_t>(10, n - 1);
    std::vector<double> dists(n - 1);
    double total = 0.0;
    size_t count = 0;
    for (size_t i = 0; i < n; ++i) {
        size_t m = 0;
        for (size_t j = 0; j < n; ++j) {
            if (j == i) continue;
            double acc = 0.0;
            for (uint32_t c = 0; c < d; ++c) {
                const double diff = samples[i * d + c] - samples[j * d + c];
                acc += diff * diff;
            }
            dists[m++] = std::sqrt(acc);
        }
        std::sort(dists.begin(), dists.end());
        const double dk = dists[k - 1];
        if (!(dk > 0.0)) continue;
        double acc = 0.0;
        bool ok = true;
        for (size_t t = 0; t + 1 < k; ++t) {
            if (!(dists[t] > 0.0)) { ok = false; break; }
            acc += std::log(dk / dists[t]);
        }
        if (!ok) continue;
        const double mle = acc / static_cast<double>(k - 1);
        if (mle > 1e-12) {
            total += 1.0 / mle;
            ++count;
        }
    }
    return (count > 0) ? total / static_cast<double>(count) : 0.0;
}

/* Grassberger-Procaccia correlation dimension: median local slope of
 * log C(r) against log r over a low-quantile radius band. */
CYBER_SUB_BASE double grassberger_procaccia(const double* samples, size_t n, uint32_t d) noexcept {
    if (n < 8) return 0.0;
    const size_t m = std::min<size_t>(n, 400);
    std::vector<double> pair;
    pair.reserve(m * (m - 1) / 2);
    for (size_t i = 0; i < m; ++i) {
        for (size_t j = i + 1; j < m; ++j) {
            double acc = 0.0;
            for (uint32_t c = 0; c < d; ++c) {
                const double diff = samples[i * d + c] - samples[j * d + c];
                acc += diff * diff;
            }
            pair.push_back(std::sqrt(acc));
        }
    }
    std::sort(pair.begin(), pair.end());
    if (pair.empty() || !(pair.back() > 0.0)) return 0.0;

    constexpr uint32_t kRadii = 24;
    double log_r[kRadii];
    double log_c[kRadii];
    const double denom = static_cast<double>(pair.size());
    for (uint32_t t = 0; t < kRadii; ++t) {
        const double q = 0.02 + (0.40 - 0.02) * static_cast<double>(t) /
                                    static_cast<double>(kRadii - 1);
        const size_t idx = static_cast<size_t>(q * (denom - 1.0));
        const double r = pair[idx];
        const size_t cnt = static_cast<size_t>(
            std::upper_bound(pair.begin(), pair.end(), r) - pair.begin());
        log_r[t] = std::log(std::max(r, 1e-300));
        log_c[t] = std::log(std::max(static_cast<double>(cnt) / denom, 1e-300));
    }
    std::vector<double> slopes;
    slopes.reserve(kRadii - 1);
    for (uint32_t t = 0; t + 1 < kRadii; ++t) {
        const double dr = log_r[t + 1] - log_r[t];
        if (dr > 1e-12) slopes.push_back((log_c[t + 1] - log_c[t]) / dr);
    }
    if (slopes.empty()) return 0.0;
    std::sort(slopes.begin(), slopes.end());
    return slopes[slopes.size() / 2];
}

/* Gauss-Jordan inverse with partial pivoting; false when numerically singular. */
CYBER_SUB_BASE bool invert_12(const double in[kAxes][kAxes], double out[kAxes][kAxes], uint32_t n) noexcept {
    double a[kAxes][2 * kAxes] = {};
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = 0; j < n; ++j) a[i][j] = in[i][j];
        a[i][n + i] = 1.0;
    }
    for (uint32_t col = 0; col < n; ++col) {
        uint32_t piv = col;
        for (uint32_t r = col + 1; r < n; ++r) {
            if (std::fabs(a[r][col]) > std::fabs(a[piv][col])) piv = r;
        }
        if (std::fabs(a[piv][col]) < 1e-300) return false;
        if (piv != col) {
            for (uint32_t k = 0; k < 2 * n; ++k) std::swap(a[piv][k], a[col][k]);
        }
        const double inv = 1.0 / a[col][col];
        for (uint32_t k = 0; k < 2 * n; ++k) a[col][k] *= inv;
        for (uint32_t r = 0; r < n; ++r) {
            if (r == col) continue;
            const double f = a[r][col];
            if (f == 0.0) continue;
            for (uint32_t k = 0; k < 2 * n; ++k) a[r][k] -= f * a[col][k];
        }
    }
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = 0; j < n; ++j) out[i][j] = a[i][n + j];
    }
    return true;
}

} // namespace

CYBER_SUB_BASE EffectiveDimReport effective_dimension_metrology(const double* samples, size_t n_samples,
                                                 uint32_t dim) noexcept {
    EffectiveDimReport rep;
    if (samples == nullptr || n_samples < 4 || dim == 0 || dim > kAxes) {
        return rep; // typed absence: every field stays zero, controls fail closed
    }

    double cov[kAxes][kAxes] = {};
    double vec[kAxes][kAxes] = {};
    covariance(samples, n_samples, dim, cov);
    jacobi_eigen(cov, vec, dim);

    double lambda[kAxes] = {};
    double sum = 0.0;
    for (uint32_t i = 0; i < dim; ++i) {
        lambda[i] = std::max(0.0, cov[i][i]);
        sum += lambda[i];
    }
    double sq = 0.0;
    for (uint32_t i = 0; i < dim; ++i) sq += lambda[i] * lambda[i];
    rep.participation_ratio = (sq > 0.0) ? (sum * sum) / sq : 0.0;
    rep.stable_rank = (lambda[0] > 0.0) ? sq / (lambda[0] * lambda[0]) : 0.0;

    if (sum > 0.0) {
        double cum = 0.0;
        for (uint32_t i = 0; i < dim; ++i) {
            cum += lambda[i];
            if (rep.pca_95_dims == 0 && cum / sum >= 0.95) rep.pca_95_dims = i + 1;
            if (rep.pca_99_dims == 0 && cum / sum >= 0.99) rep.pca_99_dims = i + 1;
        }
        if (rep.pca_95_dims == 0) rep.pca_95_dims = dim;
        if (rep.pca_99_dims == 0) rep.pca_99_dims = dim;
    }

    rep.levina_bickel_mle    = levina_bickel(samples, n_samples, dim);
    rep.grassberger_procaccia = grassberger_procaccia(samples, n_samples, dim);

    /* VIF_j = (Sigma^-1)_jj * Sigma_jj; infinite when the covariance is singular. */
    double inv[kAxes][kAxes] = {};
    if (invert_12(cov, inv, dim)) {
        double max_vif = 0.0;
        for (uint32_t j = 0; j < dim; ++j) {
            const double vif = inv[j][j] * cov[j][j];
            if (vif > max_vif) max_vif = vif;
        }
        rep.max_vif_collinearity = max_vif;
    } else {
        rep.max_vif_collinearity = std::numeric_limits<double>::infinity();
    }

    /* Mandatory negative controls: a 2-D and a 3-D manifold embedded in R^12
     * with isotropic noise, plus an isotropic 12-D cloud (2048 samples: the
     * finite-sample participation-ratio deficit is O(d^2/n), so 512 samples
     * would read ~11.74 and miss the 12.0 +/- 0.25 band). The report fails
     * closed if any control misses by more than 0.25. */
    const std::vector<double> c2 = synthetic_control(512, 2, 0x2D2D2D2Dull);
    const std::vector<double> c3 = synthetic_control(512, 3, 0x3D3D3D3Dull);
    const std::vector<double> c12 = synthetic_control(2048, 12, 0x12121212ull);
    rep.neg_ctrl_2d_pr = participation_ratio_of(c2.data(), 512, kAxes);
    rep.neg_ctrl_3d_pr = participation_ratio_of(c3.data(), 512, kAxes);
    rep.neg_ctrl_12d_pr = participation_ratio_of(c12.data(), 2048, kAxes);
    rep.passed_negative_controls =
        std::fabs(rep.neg_ctrl_2d_pr - 2.0) <= 0.25 &&
        std::fabs(rep.neg_ctrl_3d_pr - 3.0) <= 0.25 &&
        std::fabs(rep.neg_ctrl_12d_pr - 12.0) <= 0.25;
    return rep;
}

/* Fail-closed verdict: a report whose controls are out of band (or that was
 * never measured: typed absence leaves every field zero) can only produce the
 * RED string. There is no path from an unmeasured report to a pass. */
CYBER_SUB_BASE const char* effective_dim_control_verdict(const EffectiveDimReport& report) noexcept {
    if (report.passed_negative_controls) return "OK:effective-dim-controls-in-band";
    return "RED:effective-dim-control-failed";
}

/* ---- 128-quantile W2 / smoothed per-band KL falsification --------------- */

inline constexpr size_t kFalsificationQuantiles = 128;

struct FalsificationReport {
    double w2{0.0};
    double kl{0.0};
    std::array<double, kFalsificationQuantiles> quantiles_a{};
    std::array<double, kFalsificationQuantiles> quantiles_b{};
    bool   separated{false};
};

namespace {

CYBER_SUB_BASE double quantile_sorted(const std::vector<double>& v, double p) noexcept {
    if (v.empty()) return 0.0;
    if (v.size() == 1) return v[0];
    const double pos = p * static_cast<double>(v.size() - 1);
    const size_t lo = static_cast<size_t>(std::floor(pos));
    const size_t hi = std::min(v.size() - 1, lo + 1);
    const double frac = pos - static_cast<double>(lo);
    return v[lo] * (1.0 - frac) + v[hi] * frac;
}

} // namespace

CYBER_SUB_BASE FalsificationReport compare_128_quantiles(const double* a, size_t na,
                                         const double* b, size_t nb) noexcept {
    FalsificationReport rep;
    if (a == nullptr || b == nullptr || na == 0 || nb == 0) return rep;

    std::vector<double> va(a, a + na);
    std::vector<double> vb(b, b + nb);
    std::sort(va.begin(), va.end());
    std::sort(vb.begin(), vb.end());

    double w2_acc = 0.0;
    for (size_t k = 0; k < kFalsificationQuantiles; ++k) {
        const double p = (static_cast<double>(k) + 0.5) /
                         static_cast<double>(kFalsificationQuantiles);
        rep.quantiles_a[k] = quantile_sorted(va, p);
        rep.quantiles_b[k] = quantile_sorted(vb, p);
        const double diff = rep.quantiles_a[k] - rep.quantiles_b[k];
        w2_acc += diff * diff;
    }
    rep.w2 = std::sqrt(w2_acc / static_cast<double>(kFalsificationQuantiles));

    /* Smoothed per-band KL: 128 equal-width bands over the pooled range, one
     * Laplace pseudo-count per band so a zero bin is NODATA-free. */
    const double lo = std::min(va.front(), vb.front());
    const double hi = std::max(va.back(), vb.back());
    const double width = (hi > lo) ? (hi - lo) / static_cast<double>(kFalsificationQuantiles) : 0.0;
    std::array<double, kFalsificationQuantiles> ha{};
    std::array<double, kFalsificationQuantiles> hb{};
    auto band = [&](double x) -> size_t {
        if (width <= 0.0) return 0;
        const double t = (x - lo) / width;
        const size_t i = (t <= 0.0) ? 0 : static_cast<size_t>(t);
        return std::min(i, kFalsificationQuantiles - 1);
    };
    for (double x : va) ha[band(x)] += 1.0;
    for (double x : vb) hb[band(x)] += 1.0;
    const double la = static_cast<double>(kFalsificationQuantiles);
    double kl = 0.0;
    for (size_t k = 0; k < kFalsificationQuantiles; ++k) {
        const double p = (ha[k] + 1.0) / (static_cast<double>(na) + la);
        const double q = (hb[k] + 1.0) / (static_cast<double>(nb) + la);
        kl += p * std::log(p / q);
    }
    rep.kl = kl;

    /* kControlSeparationMargin = 0.02 from Plan 30 §7.8. */
    rep.separated = rep.w2 > 0.02;
    return rep;
}

} // namespace detail

} // namespace cyber::substrate
