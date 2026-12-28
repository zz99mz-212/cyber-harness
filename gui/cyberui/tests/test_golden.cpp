// Offscreen determinism + golden hash. The golden is a regression guard: the
// scene is fixed, so any change to geometry, coverage or blend math shows up.
#include <cmath>
#include <cstring>
#include <vector>

#include "cyberui/core/color.hpp"
#include "cyberui/core/path.hpp"
#include "cyberui/core/types.hpp"
#include "cyberui/raster/rasterizer.hpp"
#include "cyberui/raster/surface.hpp"
#include "cyberui/text/font.hpp"
#include "cyberui/util/sha256.hpp"
#include "test_util.hpp"

using namespace cyberui;

namespace {

constexpr const char* kGolden = "3d901192759c8168f6c8f2e436699adacfc551959aab767abcaaa8e929c6810c";

Color hex(std::uint32_t rgb, std::uint8_t a = 255) { return Color::from_hex(rgb, a); }

void render(Surface& s) {
    s.clear(hex(0x0A1016));
    Rasterizer r(s);
    r.fill_rect({0, 0, 200, 120}, Paint::linear({0, 0}, {200, 120}, hex(0x101C26), hex(0x040608)));
    r.fill_rounded_rect({10, 10, 180, 44}, 10, Paint::solid(hex(0x1B2C3A)));
    r.fill_rounded_rect({11, 11, 178, 42}, 9,
                        Paint::linear({11, 11}, {189, 53}, hex(0x14202A), hex(0x0C141B)));
    r.fill_circle({36, 32}, 14, Paint::radial({36, 32}, 14, hex(0x38E1C4), hex(0x082024)));
    r.fill_circle({36, 32}, 7, Paint::solid(hex(0x0A1016)));

    Path wave;
    for (int i = 0; i < 64; ++i) {
        const float t = static_cast<float>(i) / 63.0f;
        const float x = 14.0f + t * 172.0f;
        const float y = 74.0f + std::sin(t * 13.0f) * 10.0f;
        if (i == 0)
            wave.move_to({x, y});
        else
            wave.line_to({x, y});
    }
    r.stroke_path(wave, 2.0f, Paint::solid(hex(0x3A8FD8)));

    r.clip().push({10, 88, 180, 22});
    r.fill_rect({10, 88, 180, 22}, Paint::solid(hex(0x0E1A22)));
    for (int i = 0; i < 12; ++i)
        r.fill_rect({14.0f + i * 15.0f, 92, 8, 14},
                    Paint::solid(i % 3 == 0 ? hex(0x38E1C4) : hex(0x2A4A52)));
    r.clip().pop();

    Path text;
    StrokeFont::builtin().append_text(text, "CYBERUI 0.1", {14, 96}, 12);
    r.fill_path(text, Paint::solid(hex(0xDFFBFF)));
}

}  // namespace

void run() {
    Surface a(200, 120);
    Surface b(200, 120);
    render(a);
    render(b);
    const std::vector<std::uint8_t> pa = a.to_ppm();
    const std::vector<std::uint8_t> pb = b.to_ppm();
    CHECK(pa.size() == pb.size());
    CHECK(std::memcmp(pa.data(), pb.data(), pa.size()) == 0);
    const Sha256Digest digest = sha256(pa.data(), pa.size());
    std::printf("golden sha256: %s\n", digest.hex().c_str());
    CHECK(digest.hex() == kGolden);
}
TEST_MAIN()
