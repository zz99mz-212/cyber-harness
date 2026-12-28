// cyberui - input events, hit testing, focus chain and routing.
#pragma once

#include <cstdint>
#include <functional>
#include <vector>

#include "cyberui/core/scene.hpp"
#include "cyberui/core/types.hpp"

namespace cyberui {

enum class Key {
    Unknown = 0,
    Tab, Enter, Space, Escape, Backspace, Delete,
    Left, Right, Up, Down, Home, End, PageUp, PageDown,
    A, B, C, D, E, F, G, H, I, J, K, L, M,
    N, O, P, Q, R, S, T, U, V, W, X, Y, Z,
    Num0, Num1, Num2, Num3, Num4, Num5, Num6, Num7, Num8, Num9,
    F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12,
    Char,  // printable character carried in Event::codepoint
};

struct KeyMods {
    bool shift = false;
    bool ctrl = false;
    bool alt = false;
    bool super = false;
    bool operator==(const KeyMods&) const = default;
};

enum class EventType {
    PointerDown, PointerUp, PointerMove, PointerEnter, PointerLeave,
    Wheel, KeyDown, KeyUp, FocusIn, FocusOut,
    // Window-level events raised by backends. For WindowResize, `pos` carries
    // the new size; they are not routed to scene nodes.
    WindowExpose, WindowResize, WindowClose,
};

struct Event {
    EventType type = EventType::KeyDown;
    Vec2 pos {};           // pointer position, root coordinates
    Vec2 delta {};         // wheel delta
    Key key = Key::Unknown;
    std::uint32_t codepoint = 0;
    KeyMods mods {};
    int button = 0;
    bool handled = false;
    SceneNode* target = nullptr;  // set by the router before dispatch

    void consume() { handled = true; }
};

// Hit testing: returns the deepest hit-testable node containing `p`, honouring
// ancestor clipping when `clip_children` is set. Children are tested in
// reverse paint order (topmost first). Returns nullptr outside the root.
SceneNode* hit_test(SceneNode& root, Vec2 p);

// Collects the nodes from `node` up to (and including) the root.
std::vector<SceneNode*> ancestry(SceneNode* node);

// Keyboard focus order over the tree (depth-first, stable by tab_index,
// nodes with tab_index < 0 are skipped).
class FocusChain {
public:
    void rebuild(SceneNode& root);
    const std::vector<SceneNode*>& nodes() const { return nodes_; }
    SceneNode* focused() const { return focused_; }
    bool focus(SceneNode* node);          // false if not focusable/in chain
    bool focus_next();                   // Tab, wraps
    bool focus_prev();                   // Shift+Tab, wraps
    void clear();
    int index_of(const SceneNode* node) const;

private:
    std::vector<SceneNode*> nodes_;
    SceneNode* focused_ = nullptr;
    int focused_index_ = -1;
};

// Dispatches events: mouse targets resolved by hit testing with capture on
// press, keys routed to the focused node and bubbled through ancestors.
class EventRouter {
public:
    explicit EventRouter(SceneNode& root) : root_(root) {}

    FocusChain& focus_chain() { return focus_; }
    SceneNode* pointer_target() const { return pointer_target_; }
    SceneNode* captured() const { return captured_; }

    // Rebuilds the focus chain from the tree.
    void sync();
    // Routes one event; sets event.target and event.handled.
    void dispatch(Event& event);

    // Optional hook invoked for every event (used by tests / backends).
    std::function<void(Event&)> observer;

private:
    void dispatch_bubbling(Event& event, SceneNode* target);
    void route_pointer(Event& event);

    SceneNode& root_;
    FocusChain focus_;
    SceneNode* pointer_target_ = nullptr;
    SceneNode* captured_ = nullptr;
    Vec2 last_pointer_ {};
};

}  // namespace cyberui
