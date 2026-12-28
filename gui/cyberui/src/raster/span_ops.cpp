#include "cyberui/raster/span_ops.hpp"

#include <algorithm>

namespace cyberui {

namespace {

inline std::uint8_t mul255(std::uint32_t a, std::uint32_t b) {
    const std::uint32_t t = a * b + 128;
    return static_cast<std::uint8_t>((t + (t >> 8)) >> 8);
}

}  // namespace

void blend_span_scalar(std::uint8_t* dst, const std::uint8_t* src, int n) {
    for (int i = 0; i < n; ++i) {
        const std::uint32_t sa = src[i * 4 + 3];
        const std::uint32_t inv = 255 - sa;
        for (int c = 0; c < 4; ++c) {
            dst[i * 4 + c] = static_cast<std::uint8_t>(std::min<std::uint32_t>(
                255, src[i * 4 + c] + mul255(dst[i * 4 + c], inv)));
        }
    }
}

void fill_span_scalar(std::uint8_t* dst, std::uint32_t color, const std::uint8_t* coverage, int n) {
    const std::uint32_t cr = color & 0xFF;
    const std::uint32_t cg = (color >> 8) & 0xFF;
    const std::uint32_t cb = (color >> 16) & 0xFF;
    const std::uint32_t ca = (color >> 24) & 0xFF;
    for (int i = 0; i < n; ++i) {
        const std::uint32_t cov = coverage[i];
        const std::uint32_t sr = mul255(cr, cov);
        const std::uint32_t sg = mul255(cg, cov);
        const std::uint32_t sb = mul255(cb, cov);
        const std::uint32_t sa = mul255(ca, cov);
        const std::uint32_t inv = 255 - sa;
        dst[i * 4 + 0] = static_cast<std::uint8_t>(std::min<std::uint32_t>(255, sr + mul255(dst[i * 4 + 0], inv)));
        dst[i * 4 + 1] = static_cast<std::uint8_t>(std::min<std::uint32_t>(255, sg + mul255(dst[i * 4 + 1], inv)));
        dst[i * 4 + 2] = static_cast<std::uint8_t>(std::min<std::uint32_t>(255, sb + mul255(dst[i * 4 + 2], inv)));
        dst[i * 4 + 3] = static_cast<std::uint8_t>(std::min<std::uint32_t>(255, sa + mul255(dst[i * 4 + 3], inv)));
    }
}

void erase_span_scalar(std::uint8_t* dst, const std::uint8_t* coverage, int n) {
    for (int i = 0; i < n; ++i) {
        const std::uint32_t inv = 255 - coverage[i];
        for (int c = 0; c < 4; ++c)
            dst[i * 4 + c] = mul255(dst[i * 4 + c], inv);
    }
}

#if defined(__x86_64__) || defined(__i386__)
bool avx2_available() { return __builtin_cpu_supports("avx2") != 0; }
#else
bool avx2_available() { return false; }
#endif

void blend_span(std::uint8_t* dst, const std::uint8_t* src, int n) {
    if (avx2_available())
        blend_span_avx2(dst, src, n);
    else
        blend_span_scalar(dst, src, n);
}

void fill_span(std::uint8_t* dst, std::uint32_t color, const std::uint8_t* coverage, int n) {
    if (avx2_available())
        fill_span_avx2(dst, color, coverage, n);
    else
        fill_span_scalar(dst, color, coverage, n);
}

void erase_span(std::uint8_t* dst, const std::uint8_t* coverage, int n) {
    if (avx2_available())
        erase_span_avx2(dst, coverage, n);
    else
        erase_span_scalar(dst, coverage, n);
}

}  // namespace cyberui
