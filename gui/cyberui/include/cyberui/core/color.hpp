// cyberui - RGBA8 colour with linear-light interpolation.
#pragma once

#include <cstdint>

#include "cyberui/core/types.hpp"

namespace cyberui {

struct Color {
    std::uint8_t r = 0, g = 0, b = 0, a = 255;

    constexpr Color() = default;
    constexpr Color(std::uint8_t r_, std::uint8_t g_, std::uint8_t b_, std::uint8_t a_ = 255)
        : r(r_), g(g_), b(b_), a(a_) {}

    static constexpr Color from_hex(std::uint32_t rgb, std::uint8_t alpha = 255) {
        return Color{static_cast<std::uint8_t>((rgb >> 16) & 0xFF),
                     static_cast<std::uint8_t>((rgb >> 8) & 0xFF),
                     static_cast<std::uint8_t>(rgb & 0xFF), alpha};
    }
    static constexpr Color transparent() { return Color{0, 0, 0, 0}; }

    constexpr std::uint32_t packed() const {
        return (std::uint32_t{r} << 24) | (std::uint32_t{g} << 16) |
               (std::uint32_t{b} << 8) | std::uint32_t{a};
    }
    constexpr bool operator==(const Color& o) const {
        return r == o.r && g == o.g && b == o.b && a == o.a;
    }

    // Premultiplied 8-bit components (alpha applied).
    constexpr Color premultiplied() const {
        return Color{static_cast<std::uint8_t>((r * a + 127) / 255),
                     static_cast<std::uint8_t>((g * a + 127) / 255),
                     static_cast<std::uint8_t>((b * a + 127) / 255), a};
    }
    constexpr Color with_alpha(std::uint8_t alpha) const { return Color{r, g, b, alpha}; }
};

// sRGB transfer functions (IEC 61966-2-1).
f32 srgb_to_linear(f32 c);
f32 linear_to_srgb(f32 c);

// Perceptually correct blend: interpolates in linear light, returns sRGB.
Color lerp_linear(const Color& a, const Color& b, f32 t);

// Straight-alpha source-over in 8-bit sRGB (for small icon/UI work).
Color over(const Color& src, const Color& dst);

}  // namespace cyberui
