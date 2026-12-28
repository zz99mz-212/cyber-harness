#pragma once

/* Plan 13 REQ-D13-12: integer SDM kernel twins with bit-exact AVX2 parity.
 *
 * Plan 13 §16 fixes the SDM counter path as exact integer arithmetic:
 * binary addresses, int16 saturating counters, and sign(sum) read.  The
 * production SDM in src/cognitive/model_lab.cpp is a scalar implementation
 * (its AVX2 integration would touch a sealed source binding), so this header
 * provides the independent AVX2 integer kernels and a scalar oracle for the
 * parity gate:
 *
 *   - Hamming distance over 64-bit address words (byte nibble-LUT popcount
 *     in AVX2, __builtin_popcountll in scalar);
 *   - int16 saturating counter update with a caller clamp, using AVX2
 *     saturating add followed by an explicit min/max clamp (the explicit
 *     clamp is required because -32768 saturates below the -32767 invariant);
 *   - int64 counter summation for the sign(sum) read path (AVX2 widens
 *     int16 -> int32 -> int64 and adds exact 64-bit lanes).
 *
 * Every wrapper dispatches through cyber::cognitive::avx2_attested() and
 * records whether the AVX2 rung or the scalar fallback ran.  A non-attested
 * host never executes an AVX2 instruction.  No floating point is used by the
 * counter path.  No quantum speedup is claimed.
 */

#include "cyber/cognitive.hpp"
#include "cyber/plan13_base60.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#define CYBER_P13_INT_AVX2 __attribute__((target("avx2")))
#else
#define CYBER_P13_INT_AVX2
#endif

namespace cyber::plan13::integer {

struct IntegerDispatchCounters {
    uint64_t avx2_calls = 0;
    uint64_t avx2_fallback_calls = 0;
};

inline IntegerDispatchCounters& dispatch_counters_ref() noexcept {
    static IntegerDispatchCounters counters;
    return counters;
}

inline IntegerDispatchCounters dispatch_counters() noexcept {
    return dispatch_counters_ref();
}

inline void reset_dispatch_counters() noexcept {
    dispatch_counters_ref() = IntegerDispatchCounters{};
}

/* ------------------------------------------------------------ Hamming --- */

inline uint32_t hamming_words_scalar(const uint64_t* a, const uint64_t* b,
                                     size_t n) noexcept {
    uint32_t total = 0;
    for (size_t i = 0; i < n; ++i) {
        total += static_cast<uint32_t>(
            __builtin_popcountll(a[i] ^ b[i]));
    }
    return total;
}

CYBER_P13_INT_AVX2 inline uint32_t hamming_words_avx2_kernel(
    const uint64_t* a, const uint64_t* b, size_t n) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    const __m256i lut = _mm256_setr_epi8(
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4);
    const __m256i low_mask = _mm256_set1_epi8(0x0f);
    const __m256i zero = _mm256_setzero_si256();
    __m256i acc = zero;
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        const __m256i va =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a + i));
        const __m256i vb =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b + i));
        const __m256i x = _mm256_xor_si256(va, vb);
        const __m256i lo = _mm256_and_si256(x, low_mask);
        const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(x, 4), low_mask);
        const __m256i pc = _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo),
                                           _mm256_shuffle_epi8(lut, hi));
        acc = _mm256_add_epi64(acc, _mm256_sad_epu8(pc, zero));
    }
    alignas(32) uint64_t lanes[4];
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), acc);
    uint32_t total = static_cast<uint32_t>(lanes[0] + lanes[1] + lanes[2] +
                                           lanes[3]);
    for (; i < n; ++i) {
        total += static_cast<uint32_t>(
            __builtin_popcountll(a[i] ^ b[i]));
    }
    return total;
#else
    return hamming_words_scalar(a, b, n);
#endif
}

inline uint32_t hamming_words(const uint64_t* a, const uint64_t* b,
                              size_t n) noexcept {
    if (cyber::cognitive::avx2_attested()) {
        dispatch_counters_ref().avx2_calls++;
        return hamming_words_avx2_kernel(a, b, n);
    }
    dispatch_counters_ref().avx2_fallback_calls++;
    return hamming_words_scalar(a, b, n);
}

/* ------------------------------------------- int16 saturating counters --- */

inline void counters_add_scalar(int16_t* counters, const int16_t* delta,
                                size_t n, int16_t clamp) noexcept {
    const int lo = clamp > 0 ? -static_cast<int>(clamp) : 0;
    const int hi = clamp > 0 ? static_cast<int>(clamp) : 0;
    for (size_t i = 0; i < n; ++i) {
        int v = static_cast<int>(counters[i]) + static_cast<int>(delta[i]);
        if (v > hi) v = hi;
        if (v < lo) v = lo;
        counters[i] = static_cast<int16_t>(v);
    }
}

CYBER_P13_INT_AVX2 inline void counters_add_avx2_kernel(
    int16_t* counters, const int16_t* delta, size_t n, int16_t clamp) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    const int c = clamp < 0 ? 0 : static_cast<int>(clamp);
    const __m256i vhi = _mm256_set1_epi16(static_cast<short>(c));
    const __m256i vlo = _mm256_set1_epi16(static_cast<short>(-c));
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        __m256i ctr = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(counters + i));
        const __m256i d = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(delta + i));
        ctr = _mm256_adds_epi16(ctr, d);
        ctr = _mm256_min_epi16(_mm256_max_epi16(ctr, vlo), vhi);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(counters + i), ctr);
    }
    if (i < n) {
        counters_add_scalar(counters + i, delta + i, n - i, clamp);
    }
#else
    counters_add_scalar(counters, delta, n, clamp);
#endif
}

inline void counters_add(int16_t* counters, const int16_t* delta, size_t n,
                         int16_t clamp) noexcept {
    if (cyber::cognitive::avx2_attested()) {
        dispatch_counters_ref().avx2_calls++;
        counters_add_avx2_kernel(counters, delta, n, clamp);
        return;
    }
    dispatch_counters_ref().avx2_fallback_calls++;
    counters_add_scalar(counters, delta, n, clamp);
}

/* ------------------------------------------- int64 read-path summation --- */

inline int64_t counters_sum_scalar(const int16_t* counters, size_t n) noexcept {
    int64_t sum = 0;
    for (size_t i = 0; i < n; ++i) sum += static_cast<int64_t>(counters[i]);
    return sum;
}

CYBER_P13_INT_AVX2 inline int64_t counters_sum_avx2_kernel(
    const int16_t* counters, size_t n) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __m256i acc0 = _mm256_setzero_si256();
    __m256i acc1 = _mm256_setzero_si256();
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        const __m256i v = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(counters + i));
        const __m256i lo32 =
            _mm256_cvtepi16_epi32(_mm256_castsi256_si128(v));
        const __m256i hi32 =
            _mm256_cvtepi16_epi32(_mm256_extracti128_si256(v, 1));
        acc0 = _mm256_add_epi64(
            acc0, _mm256_cvtepi32_epi64(_mm256_castsi256_si128(lo32)));
        acc1 = _mm256_add_epi64(
            acc1, _mm256_cvtepi32_epi64(_mm256_extracti128_si256(lo32, 1)));
        acc0 = _mm256_add_epi64(
            acc0, _mm256_cvtepi32_epi64(_mm256_castsi256_si128(hi32)));
        acc1 = _mm256_add_epi64(
            acc1, _mm256_cvtepi32_epi64(_mm256_extracti128_si256(hi32, 1)));
    }
    alignas(32) int64_t lanes0[4];
    alignas(32) int64_t lanes1[4];
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes0), acc0);
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes1), acc1);
    int64_t sum = lanes0[0] + lanes0[1] + lanes0[2] + lanes0[3] +
                  lanes1[0] + lanes1[1] + lanes1[2] + lanes1[3];
    for (; i < n; ++i) sum += static_cast<int64_t>(counters[i]);
    return sum;
#else
    return counters_sum_scalar(counters, n);
#endif
}

inline int64_t counters_sum(const int16_t* counters, size_t n) noexcept {
    if (cyber::cognitive::avx2_attested()) {
        dispatch_counters_ref().avx2_calls++;
        return counters_sum_avx2_kernel(counters, n);
    }
    dispatch_counters_ref().avx2_fallback_calls++;
    return counters_sum_scalar(counters, n);
}

/* Integer threshold read: bit is set iff the int64 sum is positive. */
inline uint8_t read_bit_from_sum(int64_t sum) noexcept {
    return sum > 0 ? static_cast<uint8_t>(1) : static_cast<uint8_t>(0);
}

} // namespace cyber::plan13::integer
