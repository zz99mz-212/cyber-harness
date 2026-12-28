#include "cyberui/core/events.hpp"

#include <algorithm>

namespace cyberui {

namespace {

SceneNode* hit_recursive(SceneNode& node, Vec2 p, const Rect& clip) {
    if (!clip.contains(p)) return nullptr;
    // Children may overflow the parent unless clipping is requested.
    const Rect child_clip = node.clip_children ? clip.intersect(node.frame) : clip;

    // Paint order is children in order, so test in reverse (topmost first).
    // Sort a copy of pointers by z (stable) so explicit z-order is honoured.
    std::vector<SceneNode*> ordered;
    ordered.reserve(node.children().size());
    for (const auto& c : node.children()) ordered.push_back(c.get());
    std::stable_sort(ordered.begin(), ordered.end(),
                     [](const SceneNode* a, const SceneNode* b) { return a->z < b->z; });
    for (auto it = ordered.rbegin(); it != ordered.rend(); ++it) {
        if (SceneNode* hit = hit_recursive(**it, p, child_clip)) return hit;
    }
    return node.hit_testable && node.frame.contains(p) ? &node : nullptr;
}

}  // namespace

SceneNode* hit_test(SceneNode& root, Vec2 p) {
    return hit_recursive(root, p, Rect{-1e9f, -1e9f, 2e9f, 2e9f});
}

std::vector<SceneNode*> ancestry(SceneNode* node) {
    std::vector<SceneNode*> chain;
    for (SceneNode* n = node; n != nullptr; n = n->parent()) chain.push_back(n);
    return chain;
}

// --- FocusChain -----------------------------------------------------------

void FocusChain::rebuild(SceneNode& root) {
    SceneNode* keep = focused_;
    nodes_.clear();
    root.visit([this](SceneNode& n) {
        if (n.focusable && n.tab_index >= 0) nodes_.push_back(&n);
    });
    std::stable_sort(nodes_.begin(), nodes_.end(),
                     [](const SceneNode* a, const SceneNode* b) { return a->tab_index < b->tab_index; });
    if (keep != nullptr) {
        const int idx = index_of(keep);
        if (idx >= 0) {
            focused_ = keep;
            focused_index_ = idx;
        } else {
            focused_ = nullptr;
            focused_index_ = -1;
        }
    } else {
        focused_index_ = -1;
    }
}

int FocusChain::index_of(const SceneNode* node) const {
    for (std::size_t i = 0; i < nodes_.size(); ++i)
        if (nodes_[i] == node) return static_cast<int>(i);
    return -1;
}

bool FocusChain::focus(SceneNode* node) {
    const int idx = index_of(node);
    if (idx < 0) return false;
    focused_ = node;
    focused_index_ = idx;
    return true;
}

bool FocusChain::focus_next() {
    if (nodes_.empty()) return false;
    focused_index_ = (focused_index_ + 1) % static_cast<int>(nodes_.size());
    if (focused_index_ < 0) focused_index_ = 0;
    focused_ = nodes_[static_cast<std::size_t>(focused_index_)];
    return true;
}

bool FocusChain::focus_prev() {
    if (nodes_.empty()) return false;
    const int n = static_cast<int>(nodes_.size());
    focused_index_ = focused_index_ <= 0 ? n - 1 : focused_index_ - 1;
    focused_ = nodes_[static_cast<std::size_t>(focused_index_)];
    return true;
}

void FocusChain::clear() {
    focused_ = nullptr;
    focused_index_ = -1;
}

// --- EventRouter ----------------------------------------------------------

void EventRouter::sync() {
    focus_.rebuild(root_);
    if (captured_ != nullptr && !captured_->laid_out) captured_ = nullptr;
    if (pointer_target_ != nullptr && !pointer_target_->laid_out) pointer_target_ = nullptr;
}

void EventRouter::dispatch(Event& event) {
    event.handled = false;
    event.target = nullptr;
    switch (event.type) {
        case EventType::PointerDown:
        case EventType::PointerUp:
        case EventType::PointerMove:
        case EventType::PointerEnter:
        case EventType::PointerLeave:
        case EventType::Wheel: route_pointer(event); break;
        case EventType::KeyDown:
        case EventType::KeyUp: {
            if (event.type == EventType::KeyDown && event.key == Key::Tab && !event.mods.ctrl &&
                !event.mods.alt) {
                SceneNode* old = focus_.focused();
                const bool moved = event.mods.shift ? focus_.focus_prev() : focus_.focus_next();
                if (moved && focus_.focused() != old) {
                    Event out;
                    out.type = EventType::FocusOut;
                    out.target = old;
                    dispatch_bubbling(out, old);
                    if (observer) observer(out);
                    Event in;
                    in.type = EventType::FocusIn;
                    in.target = focus_.focused();
                    dispatch_bubbling(in, focus_.focused());
                    if (observer) observer(in);
                    event.handled = true;
                    event.target = focus_.focused();
                }
                break;
            }
            dispatch_bubbling(event, focus_.focused());
            break;
        }
        case EventType::FocusIn:
        case EventType::FocusOut: dispatch_bubbling(event, event.target); break;
        case EventType::WindowExpose:
        case EventType::WindowResize:
        case EventType::WindowClose: break;  // window-level, handled by the backend host
    }
    if (observer) observer(event);
}

void EventRouter::route_pointer(Event& event) {
    if (event.type == EventType::PointerMove) {
        SceneNode* target = captured_ != nullptr ? captured_ : hit_test(root_, event.pos);
        if (target != pointer_target_) {
            if (pointer_target_ != nullptr) {
                Event leave;
                leave.type = EventType::PointerLeave;
                leave.pos = last_pointer_;
                dispatch_bubbling(leave, pointer_target_);
            }
            if (target != nullptr) {
                Event enter;
                enter.type = EventType::PointerEnter;
                enter.pos = event.pos;
                dispatch_bubbling(enter, target);
            }
            pointer_target_ = target;
        }
        dispatch_bubbling(event, target);
    } else if (event.type == EventType::PointerDown) {
        SceneNode* target = hit_test(root_, event.pos);
        pointer_target_ = target;
        captured_ = target;
        dispatch_bubbling(event, target);
    } else if (event.type == EventType::PointerUp) {
        SceneNode* target = captured_ != nullptr ? captured_ : hit_test(root_, event.pos);
        dispatch_bubbling(event, target);
        captured_ = nullptr;
    } else if (event.type == EventType::Wheel) {
        dispatch_bubbling(event, hit_test(root_, event.pos));
    }
    last_pointer_ = event.pos;
}

void EventRouter::dispatch_bubbling(Event& event, SceneNode* target) {
    if (target == nullptr) return;
    event.target = target;
    for (SceneNode* node : ancestry(target)) {
        if (node->on_event) {
            node->on_event(event);
            if (event.handled) break;
        }
    }
}

}  // namespace cyberui
