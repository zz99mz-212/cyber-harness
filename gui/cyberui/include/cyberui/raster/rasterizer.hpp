// cyberui - anti-aliased path rasterizer.
#pragma once

#include <cstdint>
#include <vector>

#include "cyberui/core/color.hpp"
#include "cyberui/core/path.hpp"
#include "cyberui/core/types.hpp"
#include "cyberui/raster/surface.hpp"

namespace cyberui {

// A paint source. Gradients are evaluated per pixel in sRGB space with the
// endpoint colours interpolated in linear light.
struct Paint {
    enum class Kind { Solid, LinearGradient, RadialGradient };
    Kind kind = Kind::Solid;
    Color color {};          // solid
    Color color0 {}, color1 {};  // gradients
    Vec2 p0 {}, p1 {};       // linear axis / radial centre in p1? see below
    f32 radius = 0.0f;       // radial radius

    static Paint solid(Color c) {
        Paint p;
        p.kind = Kind::Solid;
        p.color = c;
        return p;
    }
    static Paint linear(Vec2 from, Vec2 to, Color c0, Color c1);
    static Paint radial(Vec2 center, f32 radius, Color c0, Color c1);
};

// Stack of rectangular clips, intersected on push.
class ClipStack {
public:
    ClipStack() = default;
    void reset(const Rect& bounds) {
        stack_.clear();
        stack_.push_back(bounds);
    }
    void push(const Rect& r) { stack_.push_back(stack_.back().intersect(r)); }
    void pop() {
        if (stack_.size() > 1) stack_.pop_back();
    }
    const Rect& current() const { return stack_.back(); }
    std::size_t depth() const { return stack_.size(); }

private:
    std::vector<Rect> stack_{Rect{-1e9f, -1e9f, 2e9f, 2e9f}};
};

class Rasterizer {
public:
    explicit Rasterizer(Surface& surface) : surface_(surface), clip_() { clip_.reset(surface.bounds()); }

    Surface& surface() { return surface_; }
    ClipStack& clip() { return clip_; }
    const ClipStack& clip() const { return clip_; }

    void fill_path(const Path& path, const Paint& paint, FillRule rule = FillRule::NonZero);
    void fill_rect(Rect r, const Paint& paint);
    void fill_rounded_rect(Rect r, f32 radius, const Paint& paint);
    void fill_circle(Vec2 center, f32 radius, const Paint& paint);
    // Strokes a polyline with butt caps; joints get a filled square so the
    // result is gap-free. `width` is in pixels.
    void stroke_path(const Path& path, f32 width, const Paint& paint);
    // Draws a straight-alpha colour at (x, y) with coverage; used by tests.
    void blend_pixel(int x, int y, Color color, std::uint8_t coverage);

    // Last fill statistics (spans/pixels touched), handy for tests.
    struct Stats {
        long spans = 0;
        long pixels = 0;
    };
    const Stats& stats() const { return stats_; }
    void reset_stats() { stats_ = {}; }

private:
    // Builds 8-bit coverage for one path across the clip rectangle and calls
    // `shade(x, y, coverage)` for every covered pixel.
    template <typename Shade>
    void rasterize(const Path& path, FillRule rule, Shade&& shade);

    void shade_span(int y, int x0, int x1, const std::uint8_t* coverage,
                    const Paint& paint, const Rect& clip);

    Surface& surface_;
    ClipStack clip_;
    Stats stats_ {};
    std::vector<f32> coverage_;
    std::vector<std::uint8_t> coverage8_;
    // Per-row gradient colours, indexed by absolute x (sized to surface width).
    std::vector<std::uint32_t> gradient_lut_;
};

}  // namespace cyberui
