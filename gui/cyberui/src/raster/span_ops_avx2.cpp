// AVX2 span kernels. Compiled without a global -mavx2: each function carries
// its own target attribute so the rest of the library stays baseline-safe.
#include "cyberui/raster/span_ops.hpp"

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>

namespace cyberui {
namespace {

#define CYBERUI_AVX2 __attribute__((target("avx2")))

CYBERUI_AVX2 inline __m256i mul255_16(__m256i a, __m256i b) {
    const __m256i t = _mm256_add_epi16(_mm256_mullo_epi16(a, b), _mm256_set1_epi16(128));
    return _mm256_srli_epi16(_mm256_add_epi16(t, _mm256_srli_epi16(t, 8)), 8);
}

// Replicates the alpha 16-bit lane of every pixel across its four channels.
CYBERUI_AVX2 inline __m256i spread_alpha(__m256i v) {
    const __m256i mask = _mm256_setr_epi8(
        6, static_cast<char>(0x80), 6, static_cast<char>(0x80), 6, static_cast<char>(0x80), 6,
        static_cast<char>(0x80), 14, static_cast<char>(0x80), 14, static_cast<char>(0x80), 14,
        static_cast<char>(0x80), 14, static_cast<char>(0x80),
        6, static_cast<char>(0x80), 6, static_cast<char>(0x80), 6, static_cast<char>(0x80), 6,
        static_cast<char>(0x80), 14, static_cast<char>(0x80), 14, static_cast<char>(0x80), 14,
        static_cast<char>(0x80), 14, static_cast<char>(0x80));
    return _mm256_shuffle_epi8(v, mask);
}

CYBERUI_AVX2 inline __m128i pack16(__m256i v) {
    const __m128i lo = _mm256_castsi256_si128(v);
    const __m128i hi = _mm256_extracti128_si256(v, 1);
    return _mm_packus_epi16(lo, hi);
}

}  // namespace

CYBERUI_AVX2 void blend_span_avx2(std::uint8_t* dst, const std::uint8_t* src, int n) {
    int i = 0;
    for (; i + 4 <= n; i += 4) {
        const __m256i d = _mm256_cvtepu8_epi16(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(dst + static_cast<std::size_t>(i) * 4)));
        const __m256i s = _mm256_cvtepu8_epi16(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(src + static_cast<std::size_t>(i) * 4)));
        const __m256i inv = _mm256_sub_epi16(_mm256_set1_epi16(255), spread_alpha(s));
        const __m256i r = _mm256_add_epi16(s, mul255_16(d, inv));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + static_cast<std::size_t>(i) * 4),
                         pack16(r));
    }
    if (i < n) blend_span_scalar(dst + static_cast<std::size_t>(i) * 4, src + static_cast<std::size_t>(i) * 4, n - i);
}

CYBERUI_AVX2 void fill_span_avx2(std::uint8_t* dst, std::uint32_t color,
                                const std::uint8_t* coverage, int n) {
    int i = 0;
    for (; i + 4 <= n; i += 4) {
        const __m256i c = _mm256_cvtepu8_epi16(_mm_set1_epi32(static_cast<int>(color)));
        const __m256i cov = _mm256_setr_epi16(
            coverage[i], coverage[i], coverage[i], coverage[i],
            coverage[i + 1], coverage[i + 1], coverage[i + 1], coverage[i + 1],
            coverage[i + 2], coverage[i + 2], coverage[i + 2], coverage[i + 2],
            coverage[i + 3], coverage[i + 3], coverage[i + 3], coverage[i + 3]);
        const __m256i src = mul255_16(c, cov);
        const __m256i inv = _mm256_sub_epi16(_mm256_set1_epi16(255), spread_alpha(src));
        const __m256i d = _mm256_cvtepu8_epi16(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(dst + static_cast<std::size_t>(i) * 4)));
        const __m256i r = _mm256_add_epi16(src, mul255_16(d, inv));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + static_cast<std::size_t>(i) * 4),
                         pack16(r));
    }
    if (i < n) fill_span_scalar(dst + static_cast<std::size_t>(i) * 4, color, coverage + i, n - i);
}

CYBERUI_AVX2 void erase_span_avx2(std::uint8_t* dst, const std::uint8_t* coverage, int n) {
    int i = 0;
    for (; i + 4 <= n; i += 4) {
        const __m256i cov = _mm256_setr_epi16(
            coverage[i], coverage[i], coverage[i], coverage[i],
            coverage[i + 1], coverage[i + 1], coverage[i + 1], coverage[i + 1],
            coverage[i + 2], coverage[i + 2], coverage[i + 2], coverage[i + 2],
            coverage[i + 3], coverage[i + 3], coverage[i + 3], coverage[i + 3]);
        const __m256i inv = _mm256_sub_epi16(_mm256_set1_epi16(255), cov);
        const __m256i d = _mm256_cvtepu8_epi16(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(dst + static_cast<std::size_t>(i) * 4)));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + static_cast<std::size_t>(i) * 4),
                         pack16(mul255_16(d, inv)));
    }
    if (i < n) erase_span_scalar(dst + static_cast<std::size_t>(i) * 4, coverage + i, n - i);
}

}  // namespace cyberui

#else  // non-x86: dispatch never selects these, but keep the symbols.

namespace cyberui {
void blend_span_avx2(std::uint8_t* dst, const std::uint8_t* src, int n) {
    blend_span_scalar(dst, src, n);
}
void fill_span_avx2(std::uint8_t* dst, std::uint32_t color, const std::uint8_t* coverage, int n) {
    fill_span_scalar(dst, color, coverage, n);
}
void erase_span_avx2(std::uint8_t* dst, const std::uint8_t* coverage, int n) {
    erase_span_scalar(dst, coverage, n);
}
}  // namespace cyberui

#endif
