// X11 event-seam proof: compiled with -DCYBERUI_X11_EVENT_BACKEND so the
// guarded XPending/XNextEvent poll in src/x11_wayland_loop.cpp is actually
// exercised against a live Display, never just compiled.
//
// Headless CI is honest here: with no DISPLAY the test prints a typed
// "NODATA:no-x11-display" and succeeds without pretending to have run.
#include <X11/Xlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "cyberui/cyberui.h"

namespace {

int g_failures = 0;

void check(bool ok, const char* what, int line) {
    if (!ok) {
        std::fprintf(stderr, "x11_seam:%d: CHECK failed: %s\n", line, what);
        ++g_failures;
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

alignas(16) unsigned char g_pool[64 * 1024];

}  // namespace

int main() {
    Display* display = XOpenDisplay(nullptr);
    if (display == nullptr) {
        std::printf("NODATA:no-x11-display\n");
        return 0;
    }

    const std::size_t need = cyberui_event_loop_storage_bytes();
    void* loop = cyberui_event_loop_init(g_pool + 1, need, nullptr);
    CHECK(loop != nullptr);
    if (loop == nullptr) {
        XCloseDisplay(display);
        return 1;
    }

    CHECK(cyberui_event_loop_set_backend(loop, CYBERUI_BACKEND_X11) == CYBERUI_OK);
    // Attached state is explicit: before the Display* is handed over the
    // backend says so instead of silently polling nothing.
    CHECK(std::strcmp(cyberui_event_loop_status(loop), "NODATA:backend-not-attached:x11") == 0);
    CHECK(cyberui_event_loop_drain(loop, 4) == 0u);  // NODATA poll returns immediately

    CHECK(cyberui_event_loop_set_backend_state(loop, display) == CYBERUI_OK);
    CHECK(std::strcmp(cyberui_event_loop_status(loop), "OK:x11-nonblocking") == 0);

    // Drive the real poll: a fresh connection has nothing queued, so XPending
    // returns 0 and the loop reports an idle poll instead of blocking.
    std::uint64_t before[8] = {};
    cyberui_event_loop_stats(loop, before);
    (void)cyberui_event_loop_drain(loop, 8);
    std::uint64_t after[8] = {};
    cyberui_event_loop_stats(loop, after);
    CHECK((after[5] - before[5]) + (after[1] - before[1]) >= 1u);  // poll was called

    // Injected events still route through the same drain.
    CHECK(cyberui_event_loop_inject(loop, CYBERUI_EVENT_KEY_DOWN, 'x', 0, 0, 0, 0, 0) ==
          CYBERUI_OK);
    CHECK(cyberui_event_loop_drain(loop, 1) == 1u);
    std::int64_t last[8] = {};
    cyberui_event_loop_last_event(loop, last);
    CHECK(last[0] == CYBERUI_EVENT_KEY_DOWN);
    CHECK(last[1] == 'x');

    CHECK(cyberui_event_loop_set_backend_state(loop, nullptr) == CYBERUI_OK);
    CHECK(std::strcmp(cyberui_event_loop_status(loop), "NODATA:backend-not-attached:x11") == 0);

    XCloseDisplay(display);
    if (g_failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("PASS\n");
    return 0;
}
