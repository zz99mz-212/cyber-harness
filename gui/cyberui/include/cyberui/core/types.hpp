// cyberui - core geometry types.
#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>

namespace cyberui {

using f32 = float;
using f64 = double;

struct Vec2 {
    f32 x = 0.0f;
    f32 y = 0.0f;

    constexpr Vec2() = default;
    constexpr Vec2(f32 x_, f32 y_) : x(x_), y(y_) {}

    constexpr Vec2 operator+(Vec2 o) const { return {x + o.x, y + o.y}; }
    constexpr Vec2 operator-(Vec2 o) const { return {x - o.x, y - o.y}; }
    constexpr Vec2 operator*(f32 s) const { return {x * s, y * s}; }
    constexpr Vec2 operator/(f32 s) const { return {x / s, y / s}; }
    constexpr bool operator==(Vec2 o) const { return x == o.x && y == o.y; }

    f32 dot(Vec2 o) const { return x * o.x + y * o.y; }
    f32 length_sq() const { return x * x + y * y; }
    f32 length() const { return std::sqrt(length_sq()); }
    Vec2 normalized() const {
        const f32 l = length();
        return l > 0.0f ? Vec2{x / l, y / l} : Vec2{};
    }
};

struct Size {
    f32 w = 0.0f;
    f32 h = 0.0f;
};

// Axis-aligned rectangle. `x,y` is the top-left corner.
struct Rect {
    f32 x = 0.0f;
    f32 y = 0.0f;
    f32 w = 0.0f;
    f32 h = 0.0f;

    constexpr Rect() = default;
    constexpr Rect(f32 x_, f32 y_, f32 w_, f32 h_) : x(x_), y(y_), w(w_), h(h_) {}
    static constexpr Rect from_ltrb(f32 l, f32 t, f32 r, f32 b) {
        return Rect{l, t, r - l, b - t};
    }

    constexpr f32 left() const { return x; }
    constexpr f32 top() const { return y; }
    constexpr f32 right() const { return x + w; }
    constexpr f32 bottom() const { return y + h; }
    constexpr Vec2 origin() const { return {x, y}; }
    constexpr Vec2 center() const { return {x + w * 0.5f, y + h * 0.5f}; }
    constexpr Size size() const { return {w, h}; }
    constexpr bool empty() const { return w <= 0.0f || h <= 0.0f; }

    constexpr bool contains(Vec2 p) const {
        return p.x >= x && p.y >= y && p.x < x + w && p.y < y + h;
    }
    constexpr bool intersects(const Rect& o) const {
        return x < o.right() && o.x < right() && y < o.bottom() && o.y < bottom();
    }
    Rect intersect(const Rect& o) const {
        const f32 l = std::max(x, o.x);
        const f32 t = std::max(y, o.y);
        const f32 r = std::min(right(), o.right());
        const f32 b = std::min(bottom(), o.bottom());
        if (r <= l || b <= t) return {};
        return Rect{l, t, r - l, b - t};
    }
    Rect inset(f32 d) const { return {x + d, y + d, w - 2 * d, h - 2 * d}; }
    Rect inset(f32 dl, f32 dt, f32 dr, f32 db) const {
        return {x + dl, y + dt, w - dl - dr, h - dt - db};
    }
    Rect translated(Vec2 d) const { return {x + d.x, y + d.y, w, h}; }
    bool operator==(const Rect& o) const {
        return x == o.x && y == o.y && w == o.w && h == o.h;
    }
};

// 2D affine transform:
//   x' = a*x + c*y + e
//   y' = b*x + d*y + f
struct Affine {
    f32 a = 1.0f, b = 0.0f, c = 0.0f, d = 1.0f, e = 0.0f, f = 0.0f;

    static constexpr Affine identity() { return {}; }
    static Affine translate(Vec2 t) {
        Affine m;
        m.e = t.x;
        m.f = t.y;
        return m;
    }
    static Affine scale(Vec2 s) {
        Affine m;
        m.a = s.x;
        m.d = s.y;
        return m;
    }
    static Affine rotate(f32 radians);

    Vec2 apply(Vec2 p) const { return {a * p.x + c * p.y + e, b * p.x + d * p.y + f}; }
    // this * o  (apply `o` first, then `this`)
    Affine operator*(const Affine& o) const {
        return Affine{
            a * o.a + c * o.b,
            b * o.a + d * o.b,
            a * o.c + c * o.d,
            b * o.c + d * o.d,
            a * o.e + c * o.f + e,
            b * o.e + d * o.f + f,
        };
    }
    f32 determinant() const { return a * d - b * c; }
    bool invertible() const { return std::fabs(determinant()) > 1e-12f; }
    Affine inverse() const;
};

// Clockwise-from-top inset distances for the box model.
struct Insets {
    f32 left = 0.0f, top = 0.0f, right = 0.0f, bottom = 0.0f;
    Insets() = default;
    Insets(f32 all) : left(all), top(all), right(all), bottom(all) {}
    Insets(f32 l, f32 t, f32 r, f32 b) : left(l), top(t), right(r), bottom(b) {}
    f32 horizontal() const { return left + right; }
    f32 vertical() const { return top + bottom; }
    Rect shrink(Rect r) const {
        return r.inset(left, top, right, bottom);
    }
};

}  // namespace cyberui
