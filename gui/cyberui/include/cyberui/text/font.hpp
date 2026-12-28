// cyberui - built-in stroke font (zero external text dependency).
#pragma once

#include <string_view>
#include <vector>

#include "cyberui/core/path.hpp"
#include "cyberui/core/types.hpp"

namespace cyberui {

// A glyph is a set of open polylines in em units: x in [0, 4], y in [0, 6],
// y down, baseline at y = 6, cap height 6. Lowercase is mapped to uppercase
// until a real lowercase design lands.
struct Glyph {
    std::vector<std::vector<Vec2>> strokes;
    f32 advance = 6.0f;
};

// Classic single-stroke (Hershey-style) font, 4x6 grid, ASCII 32..126 with a
// curated punctuation set. Unknown characters fall back to '?'.
class StrokeFont {
public:
    static const StrokeFont& builtin();

    const Glyph* glyph(char c) const;
    f32 advance(char c) const;
    f32 measure(std::string_view text, f32 size) const;

    // Appends stroke quads for `text` into `out`. `size` is the cap height in
    // pixels; strokes are `size * stroke_ratio` wide (min 1 px).
    void append_text(Path& out, std::string_view text, Vec2 origin, f32 size,
                     f32 stroke_ratio = 0.09f) const;
    // Raw polylines in pixel space (origin = top-left of the first glyph box).
    std::vector<std::vector<Vec2>> glyph_strokes(char c, Vec2 origin, f32 size) const;

private:
    StrokeFont();
    struct Impl;
    Glyph glyphs_[96];
};

}  // namespace cyberui
