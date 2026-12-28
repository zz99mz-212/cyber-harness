#include "cyberui/core/layout.hpp"

#include <algorithm>

namespace cyberui {

f32 Layout::resolve(const SceneNode::Dim& dim, f32 basis, f32 auto_value) {
    switch (dim.kind) {
        case SceneNode::DimKind::Px: return dim.value;
        case SceneNode::DimKind::Percent: return basis * dim.value;
        case SceneNode::DimKind::Auto: break;
    }
    return auto_value;
}

f32 Layout::clamp(f32 v, f32 lo, f32 hi) {
    v = std::max(v, 0.0f);
    if (hi < lo) hi = lo;
    return std::min(std::max(v, lo), hi);
}

Size Layout::measure(SceneNode& node, Size available) {
    const f32 avail_w = std::max(available.w, 0.0f);
    const f32 avail_h = std::max(available.h, 0.0f);
    const Size content_avail{std::max(avail_w - node.padding.horizontal(), 0.0f),
                            std::max(avail_h - node.padding.vertical(), 0.0f)};

    Size intrinsic{};
    if (!node.children().empty()) {
        intrinsic = measure_children(node, content_avail);
        intrinsic.w += node.padding.horizontal();
        intrinsic.h += node.padding.vertical();
    }

    const f32 w = clamp(resolve(node.width, avail_w, intrinsic.w), node.min_width, node.max_width);
    const f32 h = clamp(resolve(node.height, avail_h, intrinsic.h), node.min_height, node.max_height);
    return {w, h};
}

Size Layout::measure_children(SceneNode& node, Size available) {
    if (node.children().empty()) return {};
    const std::size_t n = node.children().size();
    f32 main = 0.0f;
    f32 cross = 0.0f;
    for (const auto& child : node.children()) {
        const Size s = measure(*child, available);
        const f32 outer_w = s.w + child->margin.horizontal();
        const f32 outer_h = s.h + child->margin.vertical();
        if (node.direction == SceneNode::Direction::Row) {
            main += outer_w;
            cross = std::max(cross, outer_h);
        } else {
            main += outer_h;
            cross = std::max(cross, outer_w);
        }
    }
    main += node.gap * static_cast<f32>(n - 1);
    if (node.direction == SceneNode::Direction::Row) return {main, cross};
    return {cross, main};
}

void Layout::arrange(SceneNode& node, Rect border_box) {
    node.frame = border_box;
    node.content = node.padding.shrink(border_box);
    node.laid_out = true;
    node.clear_dirty();

    const Size content_size{std::max(node.content.w, 0.0f), std::max(node.content.h, 0.0f)};
    const bool row = node.direction == SceneNode::Direction::Row;
    f32 cursor = row ? node.content.x : node.content.y;

    for (auto& child : node.children()) {
        const Size desired = measure(*child, content_size);
        f32 w = clamp(resolve(child->width, content_size.w, desired.w), child->min_width,
                      child->max_width);
        f32 h = clamp(resolve(child->height, content_size.h, desired.h), child->min_height,
                      child->max_height);

        Rect child_border;
        if (row) {
            child_border = {cursor + child->margin.left, node.content.y + child->margin.top, w, h};
            cursor += w + child->margin.horizontal() + node.gap;
        } else {
            child_border = {node.content.x + child->margin.left, cursor + child->margin.top, w, h};
            cursor += h + child->margin.vertical() + node.gap;
        }
        arrange(*child, child_border);
    }
}

Rect Layout::solve(SceneNode& root, Rect available) {
    const Size avail{std::max(available.w, 0.0f), std::max(available.h, 0.0f)};
    const Size desired = measure(root, avail);
    const f32 w = clamp(resolve(root.width, avail.w, desired.w), root.min_width, root.max_width);
    const f32 h = clamp(resolve(root.height, avail.h, desired.h), root.min_height, root.max_height);
    const Rect border{available.x, available.y, w, h};
    arrange(root, border);
    return border;
}

}  // namespace cyberui
