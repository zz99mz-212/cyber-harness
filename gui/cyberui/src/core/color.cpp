#include "cyberui/core/color.hpp"

#include <algorithm>
#include <cmath>

#include "cyberui/core/types.hpp"

namespace cyberui {

f32 srgb_to_linear(f32 c) {
    if (c <= 0.04045f) return c / 12.92f;
    return std::pow((c + 0.055f) / 1.055f, 2.4f);
}

f32 linear_to_srgb(f32 c) {
    if (c <= 0.0031308f) return c * 12.92f;
    return 1.055f * std::pow(c, 1.0f / 2.4f) - 0.055f;
}

namespace {
std::uint8_t to_u8(f32 v) {
    v = std::clamp(v, 0.0f, 1.0f);
    return static_cast<std::uint8_t>(std::lround(v * 255.0f));
}
f32 from_u8(std::uint8_t v) { return static_cast<f32>(v) / 255.0f; }
}  // namespace

Color lerp_linear(const Color& a, const Color& b, f32 t) {
    t = std::clamp(t, 0.0f, 1.0f);
    // Alpha is blended linearly (coverage-like), colour in linear light.
    const f32 ar = srgb_to_linear(from_u8(a.r));
    const f32 ag = srgb_to_linear(from_u8(a.g));
    const f32 ab = srgb_to_linear(from_u8(a.b));
    const f32 br = srgb_to_linear(from_u8(b.r));
    const f32 bg = srgb_to_linear(from_u8(b.g));
    const f32 bb = srgb_to_linear(from_u8(b.b));
    const f32 alpha = from_u8(a.a) + (from_u8(b.a) - from_u8(a.a)) * t;
    return Color{to_u8(linear_to_srgb(ar + (br - ar) * t)),
                 to_u8(linear_to_srgb(ag + (bg - ag) * t)),
                 to_u8(linear_to_srgb(ab + (bb - ab) * t)), to_u8(alpha)};
}

Color over(const Color& src, const Color& dst) {
    const int sa = src.a;
    const int inv = 255 - sa;
    const auto mix = [&](int s, int d) {
        return static_cast<std::uint8_t>((s * sa + d * inv + 127) / 255);
    };
    return Color{mix(src.r, dst.r), mix(src.g, dst.g), mix(src.b, dst.b),
                 static_cast<std::uint8_t>(sa + (dst.a * inv + 127) / 255)};
}

}  // namespace cyberui
