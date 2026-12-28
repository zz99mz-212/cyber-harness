// cyberui - RGBA8888 surface.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "cyberui/core/color.hpp"
#include "cyberui/core/types.hpp"

namespace cyberui {

// Premultiplied RGBA8888, tightly packed rows (stride == width * 4).
// Premultiplied storage makes source-over a single multiply-add per channel:
//   dst = src + dst * (255 - src.a) / 255
// Use `pixel()` to read straight-alpha colour, and `write_ppm()` to export
// (PPM has no alpha, so premultiplied channels are written as-is; over an
// opaque background they equal straight colour).
class Surface {
public:
    Surface() = default;
    Surface(int width, int height);

    void resize(int width, int height);
    void clear(Color c);

    int width() const { return width_; }
    int height() const { return height_; }
    int stride() const { return width_ * 4; }
    Rect bounds() const { return Rect{0.0f, 0.0f, static_cast<f32>(width_), static_cast<f32>(height_)}; }

    std::uint8_t* data() { return pixels_.data(); }
    const std::uint8_t* data() const { return pixels_.data(); }
    std::uint8_t* row(int y) { return pixels_.data() + static_cast<std::size_t>(y) * stride(); }
    const std::uint8_t* row(int y) const {
        return pixels_.data() + static_cast<std::size_t>(y) * stride();
    }
    std::uint8_t* at(int x, int y) { return row(y) + x * 4; }
    const std::uint8_t* at(int x, int y) const { return row(y) + x * 4; }

    bool contains(int x, int y) const { return x >= 0 && y >= 0 && x < width_ && y < height_; }
    // Straight-alpha colour readback.
    Color pixel(int x, int y) const;
    // Premultiplied colour readback (no unpremultiply).
    Color pixel_raw(int x, int y) const;

    bool write_ppm(const std::string& path) const;
    std::vector<std::uint8_t> to_ppm() const;

private:
    int width_ = 0;
    int height_ = 0;
    std::vector<std::uint8_t> pixels_;
};

}  // namespace cyberui
