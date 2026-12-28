// cyberui - vector path with adaptive flattening.
#pragma once

#include <vector>

#include "cyberui/core/types.hpp"

namespace cyberui {

enum class FillRule { NonZero, EvenOdd };

// A path is a list of contours made of move/line/quad/cubic/close commands.
class Path {
public:
    enum class Verb { Move, Line, Quad, Cubic, Close };
    struct Command {
        Verb verb;
        Vec2 p0, p1, p2;  // p0 = first point; p1..p2 = controls / endpoint
    };

    Path& move_to(Vec2 p);
    Path& line_to(Vec2 p);
    Path& quad_to(Vec2 c, Vec2 p);
    Path& cubic_to(Vec2 c1, Vec2 c2, Vec2 p);
    Path& close();
    Path& add_rect(Rect r);
    Path& add_rounded_rect(Rect r, f32 radius);
    Path& add_circle(Vec2 center, f32 radius);

    void clear() { commands_.clear(); }
    bool empty() const { return commands_.empty(); }
    const std::vector<Command>& commands() const { return commands_; }
    Vec2 current_point() const { return current_; }

    // Flatten curves into polylines. Each contour is closed iff it ended with
    // `close()` or was implicitly closed by the next move.
    struct Polyline {
        std::vector<Vec2> points;
        bool closed = false;
    };
    std::vector<Polyline> flatten(f32 tolerance = 0.25f) const;

    // Convenience: total number of flattened vertices.
    std::size_t flattened_vertex_count(f32 tolerance = 0.25f) const;

private:
    std::vector<Command> commands_;
    Vec2 current_{};
    Vec2 start_{};
};

}  // namespace cyberui
