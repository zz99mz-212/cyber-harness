#include "cyberui/raster/surface.hpp"

#include <cstdio>
#include <cstring>
#include <string>

namespace cyberui {

Surface::Surface(int width, int height) { resize(width, height); }

void Surface::resize(int width, int height) {
    width_ = std::max(width, 0);
    height_ = std::max(height, 0);
    pixels_.assign(static_cast<std::size_t>(width_) * static_cast<std::size_t>(height_) * 4, 0);
}

void Surface::clear(Color c) {
    const Color pm = c.premultiplied();
    const std::uint32_t word = std::uint32_t{pm.r} | (std::uint32_t{pm.g} << 8) |
                              (std::uint32_t{pm.b} << 16) | (std::uint32_t{pm.a} << 24);
    std::uint8_t* p = pixels_.data();
    const std::size_t px = static_cast<std::size_t>(width_) * static_cast<std::size_t>(height_);
    for (std::size_t i = 0; i < px; ++i) {
        p[0] = static_cast<std::uint8_t>(word & 0xFF);
        p[1] = static_cast<std::uint8_t>((word >> 8) & 0xFF);
        p[2] = static_cast<std::uint8_t>((word >> 16) & 0xFF);
        p[3] = static_cast<std::uint8_t>((word >> 24) & 0xFF);
        p += 4;
    }
}

Color Surface::pixel_raw(int x, int y) const {
    if (!contains(x, y)) return {};
    const std::uint8_t* p = at(x, y);
    return Color{p[0], p[1], p[2], p[3]};
}

Color Surface::pixel(int x, int y) const {
    const Color pm = pixel_raw(x, y);
    if (pm.a == 0) return Color{0, 0, 0, 0};
    const std::uint32_t a = pm.a;
    const auto un = [a](std::uint8_t c) {
        return static_cast<std::uint8_t>(std::min<std::uint32_t>(255, (c * 255u + a / 2) / a));
    };
    return Color{un(pm.r), un(pm.g), un(pm.b), pm.a};
}

std::vector<std::uint8_t> Surface::to_ppm() const {
    const std::string header = "P6\n" + std::to_string(width_) + " " + std::to_string(height_) + "\n255\n";
    std::vector<std::uint8_t> out(header.begin(), header.end());
    out.reserve(out.size() + static_cast<std::size_t>(width_) * height_ * 3);
    for (int y = 0; y < height_; ++y) {
        const std::uint8_t* row = this->row(y);
        for (int x = 0; x < width_; ++x) {
            out.push_back(row[x * 4 + 0]);
            out.push_back(row[x * 4 + 1]);
            out.push_back(row[x * 4 + 2]);
        }
    }
    return out;
}

bool Surface::write_ppm(const std::string& path) const {
    const std::vector<std::uint8_t> ppm = to_ppm();
    std::FILE* f = std::fopen(path.c_str(), "wb");
    if (f == nullptr) return false;
    const std::size_t written = std::fwrite(ppm.data(), 1, ppm.size(), f);
    std::fclose(f);
    return written == ppm.size();
}

}  // namespace cyberui
