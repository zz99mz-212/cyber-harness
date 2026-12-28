#include "cyberui/core/types.hpp"

namespace cyberui {

Affine Affine::rotate(f32 radians) {
    const f32 c = std::cos(radians);
    const f32 s = std::sin(radians);
    Affine m;
    m.a = c;
    m.b = s;
    m.c = -s;
    m.d = c;
    return m;
}

Affine Affine::inverse() const {
    const f32 det = determinant();
    if (std::fabs(det) <= 1e-12f) return Affine::identity();
    const f32 inv = 1.0f / det;
    Affine m;
    m.a = d * inv;
    m.b = -b * inv;
    m.c = -c * inv;
    m.d = a * inv;
    m.e = (c * f - d * e) * inv;
    m.f = (b * e - a * f) * inv;
    return m;
}

}  // namespace cyberui
