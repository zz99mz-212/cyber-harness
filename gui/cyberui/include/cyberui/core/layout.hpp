// cyberui - box-model layout engine.
#pragma once

#include "cyberui/core/scene.hpp"
#include "cyberui/core/types.hpp"

namespace cyberui {

// Lays out a scene tree inside `available` using a single-pass measure and a
// second arrange pass. Supports row/column flow, padding/margin/gap, px and
// percent sizing, min/max clamping and auto sizing from children.
class Layout {
public:
    // Lays out `root`; root.frame is set to `available` unless it has an
    // explicit size. Returns the border box actually used.
    static Rect solve(SceneNode& root, Rect available);

    // Measures the desired border-box size of a subtree for a given
    // available content box (used internally and by tests).
    static Size measure(SceneNode& node, Size available);

private:
    static Size measure_children(SceneNode& node, Size available);
    static void arrange(SceneNode& node, Rect border_box);
    static f32 resolve(const SceneNode::Dim& dim, f32 basis, f32 auto_value);
    static f32 clamp(f32 v, f32 lo, f32 hi);
};

}  // namespace cyberui
