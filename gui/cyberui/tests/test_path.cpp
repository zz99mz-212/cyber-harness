#include <algorithm>
#include <cmath>

#include "cyberui/core/path.hpp"
#include "cyberui/core/types.hpp"
#include "test_util.hpp"

using namespace cyberui;

void run() {
    // Rectangle: one closed contour with the closing vertex repeated.
    Path rect;
    rect.add_rect({0, 0, 10, 20});
    const auto rc = rect.flatten();
    CHECK(rc.size() == 1);
    CHECK(rc[0].closed);
    CHECK(rc[0].points.size() == 5);
    CHECK(rc[0].points.front() == rc[0].points.back());
    for (const Vec2& p : rc[0].points) {
        CHECK(p.x >= -1e-4f && p.x <= 10.0f + 1e-4f);
        CHECK(p.y >= -1e-4f && p.y <= 20.0f + 1e-4f);
    }

    // Quadratic: the flattened midpoint must lie on the curve.
    Path quad;
    quad.move_to({0, 0});
    quad.quad_to({50, 100}, {100, 0});
    const auto qc = quad.flatten(0.05f);
    CHECK(qc.size() == 1);
    CHECK(!qc[0].closed);
    Vec2 qmid;
    bool found = false;
    for (const Vec2& p : qc[0].points) {
        if (std::fabs(p.x - 50.0f) < 2.0f) {
            qmid = p;
            found = true;
        }
    }
    CHECK(found);
    CHECK_NEAR(qmid.y, 50.0, 1.0);  // exact curve midpoint

    // Circle: every flattened vertex is on the radius within tolerance.
    Path circle;
    circle.add_circle({100, 100}, 40);
    const auto circle_contours = circle.flatten(0.1f);
    CHECK(circle_contours.size() == 1);
    f32 max_dev = 0;
    for (const Vec2& p : circle_contours[0].points)
        max_dev = std::max(max_dev, std::fabs((p - Vec2{100, 100}).length() - 40.0f));
    CHECK(max_dev < 0.5f);

    // Finer tolerance never produces fewer vertices.
    const std::size_t coarse = circle.flattened_vertex_count(1.0f);
    const std::size_t fine = circle.flattened_vertex_count(0.01f);
    CHECK(fine >= coarse);
    CHECK(coarse > 8);

    // Degenerate curves do not crash and produce no contour.
    Path degenerate;
    degenerate.move_to({5, 5});
    degenerate.quad_to({5, 5}, {5, 5});
    degenerate.cubic_to({5, 5}, {5, 5}, {5, 5});
    CHECK(degenerate.flatten().empty());

    // Rounded rect stays within its bounds.
    Path rr;
    rr.add_rounded_rect({0, 0, 50, 30}, 8);
    const auto rr_contours = rr.flatten(0.05f);
    CHECK(rr_contours.size() == 1);
    for (const Vec2& p : rr_contours[0].points) {
        CHECK(p.x >= -1e-3f && p.x <= 50.0f + 1e-3f);
        CHECK(p.y >= -1e-3f && p.y <= 30.0f + 1e-3f);
    }

    // Two contours separated by a move.
    Path two;
    two.move_to({0, 0});
    two.line_to({1, 0});
    two.move_to({5, 5});
    two.line_to({6, 5});
    CHECK(two.flatten().size() == 2);
}
TEST_MAIN()
