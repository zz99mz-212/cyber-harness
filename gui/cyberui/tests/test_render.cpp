#include <cmath>

#include "cyberui/core/color.hpp"
#include "cyberui/core/types.hpp"
#include "cyberui/raster/rasterizer.hpp"
#include "cyberui/raster/surface.hpp"
#include "test_util.hpp"

using namespace cyberui;

namespace {
constexpr Color kBlack{0, 0, 0, 255};
constexpr Color kWhite{255, 255, 255, 255};
}  // namespace

void run() {
    // --- clipping ---------------------------------------------------------
    {
        Surface s(10, 10);
        s.clear(kBlack);
        Rasterizer r(s);
        r.clip().push(Rect{2, 2, 3, 3});
        r.fill_rect({0, 0, 10, 10}, Paint::solid(kWhite));
        CHECK(s.pixel(2, 2) == kWhite);
        CHECK(s.pixel(4, 4) == kWhite);
        CHECK(s.pixel(1, 1) == kBlack);
        CHECK(s.pixel(5, 5) == kBlack);
    }
    {
        // Nested clips intersect.
        Surface s(10, 10);
        s.clear(kBlack);
        Rasterizer r(s);
        r.clip().push(Rect{0, 0, 6, 6});
        r.clip().push(Rect{4, 4, 6, 6});
        CHECK(r.clip().depth() == 3);
        r.fill_rect({0, 0, 10, 10}, Paint::solid(kWhite));
        CHECK(s.pixel(4, 4) == kWhite);
        CHECK(s.pixel(5, 5) == kWhite);
        CHECK(s.pixel(3, 3) == kBlack);
        CHECK(s.pixel(6, 6) == kBlack);
        r.clip().pop();
        CHECK(r.clip().depth() == 2);
    }

    // --- anti-aliasing ----------------------------------------------------
    {
        Surface s(10, 10);
        s.clear(kBlack);
        Rasterizer r(s);
        r.fill_rect({2.5f, 0, 4, 10}, Paint::solid(kWhite));
        // Interior fully covered.
        CHECK(s.pixel(4, 5).r == 255);
        // Edge pixel at x=2 gets ~50% coverage.
        const int edge = s.pixel(2, 5).r;
        CHECK(edge > 60 && edge < 200);
        // Outside untouched.
        CHECK(s.pixel(1, 5) == kBlack);
    }

    // --- rounded rect -----------------------------------------------------
    {
        Surface s(40, 40);
        s.clear(kBlack);
        Rasterizer r(s);
        r.fill_rounded_rect({0, 0, 40, 40}, 12, Paint::solid(kWhite));
        CHECK(s.pixel(20, 20) == kWhite);
        CHECK(s.pixel(0, 0) == kBlack);   // corner clipped by the radius
        CHECK(s.pixel(39, 0) == kBlack);
        CHECK(s.pixel(2, 20) == kWhite);  // mid-left inside
    }

    // --- gradients --------------------------------------------------------
    {
        Surface s(16, 8);
        s.clear(kBlack);
        Rasterizer r(s);
        r.fill_rect({0, 0, 16, 8},
                    Paint::linear({0, 0}, {16, 0}, Color{0, 0, 0, 255}, Color{255, 255, 255, 255}));
        const int left = s.pixel(0, 4).r;
        const int mid = s.pixel(8, 4).r;
        const int right = s.pixel(15, 4).r;
        CHECK(left < 60);
        CHECK(right > 245);
        CHECK(mid > left && mid < right);
    }
    {
        Surface s(32, 32);
        s.clear(kBlack);
        Rasterizer r(s);
        r.fill_circle({16, 16}, 16,
                      Paint::radial({16, 16}, 16, Color{255, 255, 255, 255}, Color{0, 0, 0, 255}));
        CHECK(s.pixel(16, 16).r > 230);
        CHECK(s.pixel(16, 31).r < 70);
    }

    // --- source-over blending --------------------------------------------
    {
        Surface s(2, 1);
        s.clear(Color{0, 0, 255, 255});
        Rasterizer r(s);
        r.fill_rect({0, 0, 2, 1}, Paint::solid(Color{255, 0, 0, 128}));
        const Color c = s.pixel(0, 0);
        CHECK(c.a == 255);
        CHECK(c.r > 100);
        CHECK(c.b > 100);
    }

    // --- stats ------------------------------------------------------------
    {
        Surface s(8, 8);
        s.clear(kBlack);
        Rasterizer r(s);
        r.fill_rect({0, 0, 8, 8}, Paint::solid(kWhite));
        CHECK(r.stats().pixels > 0);
        CHECK(r.stats().spans > 0);
    }
}
TEST_MAIN()
