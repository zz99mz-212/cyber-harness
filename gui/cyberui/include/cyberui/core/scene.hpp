// cyberui - scene graph with dirty tracking.
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "cyberui/core/color.hpp"
#include "cyberui/core/path.hpp"
#include "cyberui/core/types.hpp"

namespace cyberui {

class SceneNode;
struct Event;

enum class Dirty : std::uint8_t { None = 0, Paint = 1, Layout = 2 };

struct PaintStyle {
    bool has_fill = false;
    Color fill {};
    f32 corner_radius = 0.0f;
    bool has_stroke = false;
    Color stroke {};
    f32 stroke_width = 1.0f;
};

// A node in the UI tree. Frames are stored in root (absolute) coordinates
// after layout, which keeps hit testing and painting simple.
class SceneNode {
public:
    SceneNode() = default;
    explicit SceneNode(std::string label) : label_(std::move(label)) {}
    SceneNode(const SceneNode&) = delete;
    SceneNode& operator=(const SceneNode&) = delete;

    SceneNode& add_child(std::unique_ptr<SceneNode> child);
    std::unique_ptr<SceneNode> take_child(SceneNode* child);
    const std::vector<std::unique_ptr<SceneNode>>& children() const { return children_; }
    std::vector<std::unique_ptr<SceneNode>>& children() { return children_; }

    SceneNode* parent() const { return parent_; }
    const std::string& label() const { return label_; }
    void set_label(std::string l) { label_ = std::move(l); }

    // --- layout inputs -------------------------------------------------
    enum class Direction { Row, Column };
    enum class DimKind { Auto, Px, Percent };
    struct Dim {
        DimKind kind = DimKind::Auto;
        f32 value = 0.0f;
        static Dim px(f32 v) { return {DimKind::Px, v}; }
        static Dim percent(f32 v) { return {DimKind::Percent, v}; }
        static Dim auto_size() { return {}; }
    };

    Direction direction = Direction::Column;
    Insets padding {};
    Insets margin {};
    f32 gap = 0.0f;
    Dim width {};
    Dim height {};
    f32 min_width = 0.0f, max_width = 1e9f;
    f32 min_height = 0.0f, max_height = 1e9f;

    // --- paint inputs --------------------------------------------------
    PaintStyle paint {};
    std::string text;      // optional label drawn by the demo painter
    f32 text_size = 14.0f;
    Color text_color {230, 236, 245, 255};
    bool clip_children = false;
    int z = 0;

    // --- interaction ---------------------------------------------------
    bool focusable = false;
    int tab_index = 0;
    bool hit_testable = true;
    std::function<void(Event&)> on_event;

    // --- computed state ------------------------------------------------
    Rect frame {};        // absolute border box (after layout)
    Rect content {};      // absolute content box (after layout)
    bool laid_out = false;

    // Dirty propagation: marks this node and every ancestor.
    void mark_dirty(Dirty d);
    Dirty dirty() const { return dirty_; }
    void clear_dirty() { dirty_ = Dirty::None; }
    bool subtree_has_dirty(Dirty at_least) const;

    // Depth-first helpers.
    SceneNode* find_by_label(const std::string& label);
    void visit(const std::function<void(SceneNode&)>& fn);

private:
    std::string label_;
    SceneNode* parent_ = nullptr;
    std::vector<std::unique_ptr<SceneNode>> children_;
    Dirty dirty_ = Dirty::Layout;
};

}  // namespace cyberui
