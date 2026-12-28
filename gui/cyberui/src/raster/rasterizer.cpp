#include "cyberui/raster/rasterizer.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>

#include "cyberui/raster/span_ops.hpp"

namespace cyberui {

namespace {

inline std::uint8_t mul255(std::uint32_t a, std::uint32_t b) {
    const std::uint32_t t = a * b + 128;
    return static_cast<std::uint8_t>((t + (t >> 8)) >> 8);
}

inline std::uint32_t pack_pm(const Color& c) {
    return std::uint32_t{c.r} | (std::uint32_t{c.g} << 8) | (std::uint32_t{c.b} << 16) |
           (std::uint32_t{c.a} << 24);
}

struct Edge {
    Vec2 a;
    Vec2 b;
};

struct Crossing {
    f32 x;
    int dir;
};

void add_span_coverage(std::vector<f32>& cov, f32 xs, f32 xe, f32 weight, int x0, int x1) {
    xs = std::max(xs, static_cast<f32>(x0));
    xe = std::min(xe, static_cast<f32>(x1));
    if (xe <= xs) return;
    const int ix0 = static_cast<int>(std::floor(xs));
    const int ix1 = static_cast<int>(std::ceil(xe));
    for (int ix = ix0; ix < ix1; ++ix) {
        const f32 l = std::max(xs, static_cast<f32>(ix));
        const f32 r = std::min(xe, static_cast<f32>(ix + 1));
        if (r > l) cov[static_cast<std::size_t>(ix)] += (r - l) * weight;
    }
}

}  // namespace

Paint Paint::linear(Vec2 from, Vec2 to, Color c0, Color c1) {
    Paint p;
    p.kind = Kind::LinearGradient;
    p.p0 = from;
    p.p1 = to;
    p.color0 = c0;
    p.color1 = c1;
    return p;
}

Paint Paint::radial(Vec2 center, f32 radius, Color c0, Color c1) {
    Paint p;
    p.kind = Kind::RadialGradient;
    p.p0 = center;
    p.radius = radius;
    p.color0 = c0;
    p.color1 = c1;
    return p;
}

template <typename Shade>
void Rasterizer::rasterize(const Path& path, FillRule rule, Shade&& shade) {
    const std::vector<Path::Polyline> contours = path.flatten();
    std::vector<Edge> edges;
    for (const Path::Polyline& pl : contours) {
        if (pl.points.size() < 2) continue;
        for (std::size_t i = 0; i + 1 < pl.points.size(); ++i)
            edges.push_back({pl.points[i], pl.points[i + 1]});
        if (!(pl.points.back() == pl.points.front()))
            edges.push_back({pl.points.back(), pl.points.front()});
    }
    if (edges.empty()) return;

    const Rect clip = clip_.current().intersect(surface_.bounds());
    const int x0 = std::clamp(static_cast<int>(std::floor(clip.left())), 0, surface_.width());
    const int x1 = std::clamp(static_cast<int>(std::ceil(clip.right())), 0, surface_.width());
    const int y0 = std::clamp(static_cast<int>(std::floor(clip.top())), 0, surface_.height());
    const int y1 = std::clamp(static_cast<int>(std::ceil(clip.bottom())), 0, surface_.height());
    if (x1 <= x0 || y1 <= y0) return;

    const int w = surface_.width();
    coverage_.assign(static_cast<std::size_t>(w), 0.0f);
    coverage8_.resize(static_cast<std::size_t>(w));
    std::vector<Crossing> crossings;
    crossings.reserve(edges.size());

    for (int y = y0; y < y1; ++y) {
        std::fill(coverage_.begin() + x0, coverage_.begin() + x1, 0.0f);
        for (int sub = 0; sub < 4; ++sub) {
            const f32 sy = static_cast<f32>(y) + (static_cast<f32>(sub) + 0.5f) * 0.25f;
            crossings.clear();
            for (const Edge& e : edges) {
                const bool down = e.a.y <= sy && sy < e.b.y;
                const bool up = e.b.y <= sy && sy < e.a.y;
                if (!down && !up) continue;
                const f32 t = (sy - e.a.y) / (e.b.y - e.a.y);
                crossings.push_back({e.a.x + t * (e.b.x - e.a.x), down ? 1 : -1});
            }
            if (crossings.size() < 2) continue;
            std::sort(crossings.begin(), crossings.end(), [](const Crossing& a, const Crossing& b) {
                if (a.x != b.x) return a.x < b.x;
                return a.dir < b.dir;
            });
            int winding = 0;
            f32 span_start = 0.0f;
            for (const Crossing& c : crossings) {
                const int prev = winding;
                if (rule == FillRule::NonZero)
                    winding += c.dir;
                else
                    winding ^= 1;
                if (prev == 0 && winding != 0) {
                    span_start = c.x;
                } else if (prev != 0 && winding == 0) {
                    add_span_coverage(coverage_, span_start, c.x, 0.25f, x0, x1);
                }
            }
        }

        for (int x = x0; x < x1; ++x) {
            const f32 c = std::clamp(coverage_[static_cast<std::size_t>(x)], 0.0f, 1.0f);
            coverage8_[static_cast<std::size_t>(x)] =
                static_cast<std::uint8_t>(std::lround(c * 255.0f));
        }
        int run = x0;
        while (run < x1) {
            while (run < x1 && coverage8_[static_cast<std::size_t>(run)] == 0) ++run;
            int end = run;
            while (end < x1 && coverage8_[static_cast<std::size_t>(end)] != 0) ++end;
            if (end > run) shade(y, run, end, coverage8_.data() + run);
            run = end;
        }
    }
}

void Rasterizer::shade_span(int y, int x0, int x1, const std::uint8_t* coverage, const Paint& paint,
                           const Rect& clip) {
    const int n = x1 - x0;
    if (n <= 0) return;
    const int cx0 = std::max(x0, static_cast<int>(std::floor(clip.left())));
    const int cx1 = std::min(x1, static_cast<int>(std::ceil(clip.right())));
    if (cx1 <= cx0) return;
    std::uint8_t* dst = surface_.row(y) + static_cast<std::size_t>(cx0) * 4;
    const std::uint8_t* cov = coverage + (cx0 - x0);
    const int count = cx1 - cx0;

    if (paint.kind == Paint::Kind::Solid) {
        fill_span(dst, pack_pm(paint.color.premultiplied()), cov, count);
    } else {
        for (int i = 0; i < count; ++i) {
            const std::uint32_t pm = gradient_lut_[static_cast<std::size_t>(cx0 + i)];
            const std::uint32_t cov8 = cov[i];
            const std::uint32_t sa = mul255((pm >> 24) & 0xFF, cov8);
            const std::uint32_t inv = 255 - sa;
            std::uint8_t* d = dst + static_cast<std::size_t>(i) * 4;
            d[0] = static_cast<std::uint8_t>(mul255(pm & 0xFF, cov8) + mul255(d[0], inv));
            d[1] = static_cast<std::uint8_t>(mul255((pm >> 8) & 0xFF, cov8) + mul255(d[1], inv));
            d[2] = static_cast<std::uint8_t>(mul255((pm >> 16) & 0xFF, cov8) + mul255(d[2], inv));
            d[3] = static_cast<std::uint8_t>(sa + mul255(d[3], inv));
        }
    }
    ++stats_.spans;
    stats_.pixels += count;
}

void Rasterizer::fill_path(const Path& path, const Paint& paint, FillRule rule) {
    if (paint.kind == Paint::Kind::Solid) {
        rasterize(path, rule, [this, &paint](int y, int x0, int x1, const std::uint8_t* cov) {
            shade_span(y, x0, x1, cov, paint, clip_.current());
        });
    } else {
        // Gradient path: eval per pixel, remembering the x coordinate.
        const Vec2 d = paint.p1 - paint.p0;
        const f32 len2 = std::max(d.length_sq(), 1e-12f);
        const f32 radius = std::max(paint.radius, 1e-6f);
        gradient_lut_.resize(static_cast<std::size_t>(surface_.width()));
        rasterize(path, rule, [this, &paint, d, len2, radius](int y, int x0, int x1,
                                                             const std::uint8_t* cov) {
            for (int x = x0; x < x1; ++x) {
                const Vec2 p{static_cast<f32>(x) + 0.5f, static_cast<f32>(y) + 0.5f};
                f32 t;
                if (paint.kind == Paint::Kind::LinearGradient)
                    t = (p - paint.p0).dot(d) / len2;
                else
                    t = (p - paint.p0).length() / radius;
                t = std::clamp(t, 0.0f, 1.0f);
                gradient_lut_[static_cast<std::size_t>(x)] =
                    pack_pm(lerp_linear(paint.color0, paint.color1, t).premultiplied());
            }
            shade_span(y, x0, x1, cov, paint, clip_.current());
        });
    }
}

void Rasterizer::fill_rect(Rect r, const Paint& paint) {
    Path p;
    p.add_rect(r);
    fill_path(p, paint);
}

void Rasterizer::fill_rounded_rect(Rect r, f32 radius, const Paint& paint) {
    Path p;
    p.add_rounded_rect(r, radius);
    fill_path(p, paint);
}

void Rasterizer::fill_circle(Vec2 center, f32 radius, const Paint& paint) {
    Path p;
    p.add_circle(center, radius);
    fill_path(p, paint);
}

void Rasterizer::stroke_path(const Path& path, f32 width, const Paint& paint) {
    const f32 half = std::max(width, 0.5f) * 0.5f;
    for (const Path::Polyline& pl : path.flatten()) {
        for (std::size_t i = 0; i + 1 < pl.points.size(); ++i) {
            const Vec2 a = pl.points[i];
            const Vec2 b = pl.points[i + 1];
            Vec2 n = (b - a).normalized();
            n = Vec2{-n.y, n.x} * half;
            Path quad;
            quad.move_to(a + n);
            quad.line_to(b + n);
            quad.line_to(b - n);
            quad.line_to(a - n);
            quad.close();
            fill_path(quad, paint);
        }
        for (const Vec2& v : pl.points) {
            Path dot;
            dot.add_rect(Rect{v.x - half, v.y - half, half * 2.0f, half * 2.0f});
            fill_path(dot, paint);
        }
    }
}

void Rasterizer::blend_pixel(int x, int y, Color color, std::uint8_t coverage) {
    if (!surface_.contains(x, y) || !clip_.current().contains(Vec2{static_cast<f32>(x) + 0.5f,
                                                                  static_cast<f32>(y) + 0.5f}))
        return;
    const std::uint32_t a = mul255(color.a, coverage);
    const std::uint32_t sr = mul255(color.r, a);
    const std::uint32_t sg = mul255(color.g, a);
    const std::uint32_t sb = mul255(color.b, a);
    const std::uint32_t inv = 255 - a;
    std::uint8_t* d = surface_.at(x, y);
    d[0] = static_cast<std::uint8_t>(sr + mul255(d[0], inv));
    d[1] = static_cast<std::uint8_t>(sg + mul255(d[1], inv));
    d[2] = static_cast<std::uint8_t>(sb + mul255(d[2], inv));
    d[3] = static_cast<std::uint8_t>(a + mul255(d[3], inv));
}

}  // namespace cyberui
