#include <memory>
#include <string>
#include <vector>

#include <X11/keysym.h>

#include "cyberui/backends/x11.hpp"
#include "cyberui/core/events.hpp"
#include "cyberui/core/scene.hpp"
#include "cyberui/core/types.hpp"
#include "test_util.hpp"

// GCC 13 emits a known false positive for std::function assignment when the
// callable is a stack lambda and everything is inlined at -O2.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Warray-bounds"
#endif

using namespace cyberui;

namespace {

std::unique_ptr<SceneNode> mk(const char* label, Rect frame) {
    auto n = std::make_unique<SceneNode>(label);
    n->frame = frame;
    n->laid_out = true;
    return n;
}

Event pointer(EventType type, Vec2 p) {
    Event e;
    e.type = type;
    e.pos = p;
    return e;
}

}  // namespace

void run() {
    auto root = mk("root", {0, 0, 200, 200});
    auto a = mk("a", {10, 10, 50, 50});
    a->focusable = true;
    a->tab_index = 2;
    auto b = mk("b", {100, 100, 20, 20});
    b->focusable = true;
    b->tab_index = 1;
    b->clip_children = true;
    auto b1 = mk("b1", {105, 105, 10, 10});
    auto b2 = mk("b2", {110, 110, 40, 40});  // overflows b, clipped
    b->add_child(std::move(b1));
    b->add_child(std::move(b2));
    auto hidden = mk("hidden", {150, 10, 20, 20});
    hidden->focusable = true;
    hidden->tab_index = -1;  // skipped by the focus chain
    root->add_child(std::move(a));
    root->add_child(std::move(b));
    SceneNode* bn = root->find_by_label("b");
    root->add_child(std::move(hidden));

    // --- hit testing ------------------------------------------------------
    CHECK(hit_test(*root, {107, 107})->label() == "b1");
    CHECK(hit_test(*root, {101, 101})->label() == "b");
    CHECK(hit_test(*root, {5, 5})->label() == "root");
    CHECK(hit_test(*root, {300, 300}) == nullptr);
    // b2 overflows b but b clips children -> not hit, falls through to root.
    CHECK(hit_test(*root, {140, 140})->label() == "root");
    bn->clip_children = false;
    CHECK(hit_test(*root, {140, 140})->label() == "b2");
    bn->clip_children = true;

    // Ancestry order: target first, root last.
    SceneNode* b1n = root->find_by_label("b1");
    const auto chain = ancestry(b1n);
    CHECK(chain.size() == 3);
    CHECK(chain.front() == b1n);
    CHECK(chain.back() == root.get());

    // --- focus chain ------------------------------------------------------
    FocusChain focus;
    focus.rebuild(*root);
    CHECK(focus.nodes().size() == 2);  // hidden has tab_index -1
    CHECK(focus.focused() == nullptr);
    CHECK(focus.focus_next());
    CHECK(focus.focused()->label() == "b");  // tab_index 1 first
    CHECK(focus.focus_next());
    CHECK(focus.focused()->label() == "a");
    CHECK(focus.focus_next());
    CHECK(focus.focused()->label() == "b");  // wraps
    CHECK(focus.focus_prev());
    CHECK(focus.focused()->label() == "a");  // wraps backwards
    CHECK(!focus.focus(root->find_by_label("hidden")));
    CHECK(focus.focus(root->find_by_label("a")));
    CHECK(focus.index_of(root->find_by_label("a")) == 1);

    // --- event routing ----------------------------------------------------
    EventRouter router(*root);
    router.sync();
    std::vector<std::string> log;
    bn->on_event = [&log](Event& e) {
        log.push_back("b:" + std::to_string(static_cast<int>(e.type)));
        e.consume();
    };
    root->on_event = [&log](Event& e) {
        log.push_back("root:" + std::to_string(static_cast<int>(e.type)));
    };

    Event down = pointer(EventType::PointerDown, {107, 107});
    router.dispatch(down);
    CHECK(down.target == b1n);
    CHECK(down.handled);
    CHECK(log.size() == 1);
    CHECK(log[0] == "b:" + std::to_string(static_cast<int>(EventType::PointerDown)));

    // Capture: a move outside still targets the pressed node.
    log.clear();
    Event move = pointer(EventType::PointerMove, {5, 5});
    router.dispatch(move);
    CHECK(move.target == b1n);
    CHECK(router.captured() == b1n);

    Event up = pointer(EventType::PointerUp, {5, 5});
    router.dispatch(up);
    CHECK(router.captured() == nullptr);
    Event after = pointer(EventType::PointerMove, {5, 5});
    router.dispatch(after);
    CHECK(after.target == root.get());

    // Key routing goes to the focused node and bubbles.
    CHECK(router.focus_chain().focus(bn));
    log.clear();
    Event key;
    key.type = EventType::KeyDown;
    key.key = Key::Char;
    key.codepoint = 'z';
    router.dispatch(key);
    CHECK(key.target == bn);
    CHECK(log.size() == 1);

    // Tab moves focus and emits FocusOut/FocusIn through the observer.
    std::vector<EventType> observed;
    router.observer = [&observed](Event& e) { observed.push_back(e.type); };
    Event tab;
    tab.type = EventType::KeyDown;
    tab.key = Key::Tab;
    router.dispatch(tab);
    CHECK(tab.handled);
    CHECK(router.focus_chain().focused()->label() == "a");
    bool saw_out = false, saw_in = false;
    for (EventType t : observed) {
        saw_out = saw_out || t == EventType::FocusOut;
        saw_in = saw_in || t == EventType::FocusIn;
    }
    CHECK(saw_out && saw_in);

    // Shift+Tab goes back.
    Event stab;
    stab.type = EventType::KeyDown;
    stab.key = Key::Tab;
    stab.mods.shift = true;
    router.dispatch(stab);
    CHECK(router.focus_chain().focused()->label() == "b");

    // --- X11 mapping ------------------------------------------------------
    std::uint32_t cp = 0;
    CHECK(key_from_keysym(XK_Tab) == Key::Tab);
    CHECK(key_from_keysym(XK_Return) == Key::Enter);
    CHECK(key_from_keysym(XK_Escape) == Key::Escape);
    CHECK(key_from_keysym(XK_F5) == Key::F5);
    CHECK(key_from_keysym(XK_Left) == Key::Left);
    CHECK(key_from_keysym(XK_a) == Key::A);
    CHECK(key_from_keysym(XK_Z) == Key::Z);
    CHECK(key_from_keysym(XK_3) == Key::Num3);
    CHECK(key_from_keysym(XK_exclam, &cp) == Key::Char);
    CHECK(cp == '!');
    CHECK(key_from_keysym(0x0, &cp) == Key::Unknown);
    CHECK(cp == 0);

    const KeyMods mods = keymods_from_x11(X11Mods::Shift | X11Mods::Control | X11Mods::Mod4);
    CHECK(mods.shift && mods.ctrl && mods.super && !mods.alt);
    CHECK(button_from_x11(1) == 1);
    CHECK(button_from_x11(3) == 3);
    CHECK(button_from_x11(9) == 0);
}
TEST_MAIN()
