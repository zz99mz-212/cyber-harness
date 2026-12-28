#include <cmath>

#include "cyberui/core/color.hpp"
#include "cyberui/core/types.hpp"
#include "test_util.hpp"

using namespace cyberui;

void run() {
    // Vec2
    const Vec2 a{3, 4};
    CHECK_NEAR(a.length(), 5.0, 1e-6);
    CHECK((a + Vec2{1, 1}) == (Vec2{4, 5}));
    CHECK((a * 2) == (Vec2{6, 8}));
    CHECK_NEAR(a.normalized().length(), 1.0, 1e-6);
    CHECK_NEAR(Vec2{}.dot(a), 0.0, 1e-6);

    // Rect: right/bottom are exclusive for contains.
    const Rect r{10, 20, 30, 40};
    CHECK(r.contains({10, 20}));
    CHECK(r.contains({39.9f, 59.9f}));
    CHECK(!r.contains({40, 30}));
    CHECK(!r.contains({30, 60}));
    CHECK_NEAR(r.right(), 40.0, 1e-6);
    CHECK_NEAR(r.bottom(), 60.0, 1e-6);
    CHECK(r.intersects(Rect{0, 0, 100, 100}));
    CHECK(!r.intersects(Rect{0, 0, 5, 5}));
    const Rect i = r.intersect(Rect{20, 0, 100, 100});
    CHECK(i == (Rect{20, 20, 20, 40}));
    CHECK(r.intersect(Rect{0, 0, 5, 5}).empty());
    CHECK(r.inset(2) == (Rect{12, 22, 26, 36}));

    // Affine composition: translate * scale applies scale first.
    const Affine m = Affine::translate({10, 20}) * Affine::scale({2, 3});
    const Vec2 p = m.apply({1, 1});
    CHECK_NEAR(p.x, 12.0, 1e-6);
    CHECK_NEAR(p.y, 23.0, 1e-6);
    const Vec2 back = m.inverse().apply(p);
    CHECK_NEAR(back.x, 1.0, 1e-6);
    CHECK_NEAR(back.y, 1.0, 1e-6);
    CHECK(m.invertible());
    CHECK(!Affine::scale({0, 1}).invertible());
    const Affine rot = Affine::rotate(1.57079632679f);
    const Vec2 rp = rot.apply({1, 0});
    CHECK_NEAR(rp.x, 0.0, 1e-5);
    CHECK_NEAR(rp.y, 1.0, 1e-5);

    // Colour: linear-light interpolation.
    const Color black{0, 0, 0, 255};
    const Color white{255, 255, 255, 255};
    CHECK(lerp_linear(black, white, 0.0f) == black);
    CHECK(lerp_linear(black, white, 1.0f) == white);
    const Color mid = lerp_linear(black, white, 0.5f);
    // sRGB of linear 0.5 is ~0.7354 -> 188.
    CHECK_NEAR(mid.r, 188, 1);
    CHECK_NEAR(srgb_to_linear(0.0f), 0.0, 1e-6);
    CHECK_NEAR(srgb_to_linear(1.0f), 1.0, 1e-6);
    CHECK_NEAR(linear_to_srgb(srgb_to_linear(0.42f)), 0.42, 1e-5);

    // Source-over.
    CHECK(over(white, black) == white);
    CHECK(over(Color{255, 0, 0, 0}, black) == black);
    const Color half = over(Color{255, 0, 0, 128}, Color{0, 0, 255, 255});
    CHECK(half.a == 255);
    CHECK(half.r > 100 && half.b > 100);
}
TEST_MAIN()
