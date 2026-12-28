#include "cyberui/core/path.hpp"

#include <algorithm>
#include <cmath>

namespace cyberui {

namespace {

constexpr f32 kKappa = 0.5522847498f;
constexpr int kMaxSubdivision = 24;

f32 dist_point_line(Vec2 p, Vec2 a, Vec2 b) {
    const Vec2 ab = b - a;
    const f32 len = ab.length();
    if (len < 1e-6f) return (p - a).length();
    // |cross(ab, ap)| / |ab|
    const Vec2 ap = p - a;
    return std::fabs(ab.x * ap.y - ab.y * ap.x) / len;
}

void append_unique(std::vector<Vec2>& pts, Vec2 p) {
    if (pts.empty() || !(pts.back() == p)) pts.push_back(p);
}

void flatten_quad(std::vector<Vec2>& out, Vec2 p0, Vec2 c, Vec2 p1, f32 tol, int depth) {
    if (depth >= kMaxSubdivision || dist_point_line(c, p0, p1) <= tol) {
        append_unique(out, p1);
        return;
    }
    const Vec2 p01 = (p0 + c) * 0.5f;
    const Vec2 p12 = (c + p1) * 0.5f;
    const Vec2 mid = (p01 + p12) * 0.5f;
    flatten_quad(out, p0, p01, mid, tol, depth + 1);
    flatten_quad(out, mid, p12, p1, tol, depth + 1);
}

void flatten_cubic(std::vector<Vec2>& out, Vec2 p0, Vec2 c1, Vec2 c2, Vec2 p1, f32 tol, int depth) {
    const f32 d = std::max(dist_point_line(c1, p0, p1), dist_point_line(c2, p0, p1));
    if (depth >= kMaxSubdivision || d <= tol) {
        append_unique(out, p1);
        return;
    }
    const Vec2 p01 = (p0 + c1) * 0.5f;
    const Vec2 p12 = (c1 + c2) * 0.5f;
    const Vec2 p23 = (c2 + p1) * 0.5f;
    const Vec2 p012 = (p01 + p12) * 0.5f;
    const Vec2 p123 = (p12 + p23) * 0.5f;
    const Vec2 mid = (p012 + p123) * 0.5f;
    flatten_cubic(out, p0, p01, p012, mid, tol, depth + 1);
    flatten_cubic(out, mid, p123, p23, p1, tol, depth + 1);
}

}  // namespace

Path& Path::move_to(Vec2 p) {
    commands_.push_back({Verb::Move, p, p, p});
    current_ = p;
    start_ = p;
    return *this;
}

Path& Path::line_to(Vec2 p) {
    commands_.push_back({Verb::Line, p, p, p});
    current_ = p;
    return *this;
}

Path& Path::quad_to(Vec2 c, Vec2 p) {
    commands_.push_back({Verb::Quad, c, p, p});
    current_ = p;
    return *this;
}

Path& Path::cubic_to(Vec2 c1, Vec2 c2, Vec2 p) {
    commands_.push_back({Verb::Cubic, c1, c2, p});
    current_ = p;
    return *this;
}

Path& Path::close() {
    commands_.push_back({Verb::Close, start_, start_, start_});
    current_ = start_;
    return *this;
}

Path& Path::add_rect(Rect r) {
    move_to({r.left(), r.top()});
    line_to({r.right(), r.top()});
    line_to({r.right(), r.bottom()});
    line_to({r.left(), r.bottom()});
    close();
    return *this;
}

Path& Path::add_rounded_rect(Rect r, f32 radius) {
    const f32 max_r = std::min(r.w, r.h) * 0.5f;
    const f32 rad = std::clamp(radius, 0.0f, max_r);
    if (rad <= 0.0f) return add_rect(r);
    const f32 k = rad * kKappa;
    const f32 l = r.left(), t = r.top(), rr = r.right(), b = r.bottom();

    move_to({l + rad, t});
    line_to({rr - rad, t});
    cubic_to({rr - rad + k, t}, {rr, t + rad - k}, {rr, t + rad});
    line_to({rr, b - rad});
    cubic_to({rr, b - rad + k}, {rr - rad + k, b}, {rr - rad, b});
    line_to({l + rad, b});
    cubic_to({l + rad - k, b}, {l, b - rad + k}, {l, b - rad});
    line_to({l, t + rad});
    cubic_to({l, t + rad - k}, {l + rad - k, t}, {l + rad, t});
    close();
    return *this;
}

Path& Path::add_circle(Vec2 center, f32 radius) {
    const f32 k = radius * kKappa;
    const Vec2 c = center;
    move_to({c.x, c.y - radius});
    cubic_to({c.x + k, c.y - radius}, {c.x + radius, c.y - k}, {c.x + radius, c.y});
    cubic_to({c.x + radius, c.y + k}, {c.x + k, c.y + radius}, {c.x, c.y + radius});
    cubic_to({c.x - k, c.y + radius}, {c.x - radius, c.y + k}, {c.x - radius, c.y});
    cubic_to({c.x - radius, c.y - k}, {c.x - k, c.y - radius}, {c.x, c.y - radius});
    close();
    return *this;
}

std::vector<Path::Polyline> Path::flatten(f32 tolerance) const {
    const f32 tol = std::max(tolerance, 1e-3f);
    std::vector<Polyline> result;
    Polyline contour;
    Vec2 cur {};
    Vec2 start {};

    auto flush = [&]() {
        if (contour.points.size() >= 2) result.push_back(std::move(contour));
        contour = Polyline{};
    };

    for (const Command& cmd : commands_) {
        switch (cmd.verb) {
            case Verb::Move:
                flush();
                contour.points.push_back(cmd.p0);
                cur = cmd.p0;
                start = cmd.p0;
                break;
            case Verb::Line:
                append_unique(contour.points, cmd.p0);
                cur = cmd.p0;
                break;
            case Verb::Quad:
                flatten_quad(contour.points, cur, cmd.p0, cmd.p1, tol, 0);
                cur = cmd.p1;
                break;
            case Verb::Cubic:
                flatten_cubic(contour.points, cur, cmd.p0, cmd.p1, cmd.p2, tol, 0);
                cur = cmd.p2;
                break;
            case Verb::Close:
                contour.closed = true;
                if (!contour.points.empty() && !(contour.points.front() == contour.points.back()))
                    contour.points.push_back(contour.points.front());
                flush();
                cur = start;
                break;
        }
    }
    flush();
    return result;
}

std::size_t Path::flattened_vertex_count(f32 tolerance) const {
    std::size_t n = 0;
    for (const Polyline& pl : flatten(tolerance)) n += pl.points.size();
    return n;
}

}  // namespace cyberui
