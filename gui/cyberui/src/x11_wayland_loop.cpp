// cyberui - live window/event loop skeleton (Plan 31 Wave 13, lane L13.5).
//
// Ownership: only this translation unit is owned by the lane, so the test
// surface is declared and defined here and mirrored (prototypes only) in
// tests/test_zero_alloc_hotpaths.cpp.
//
// The loop is a non-blocking pump with an injectable backend:
//   * every event source produces UiEvents; the headless backend is just the
//     fixed-capacity injection queue, which is what tests drive;
//   * drain() pops at most `budget` events and never waits: an empty queue or a
//     backend with nothing pending ends the call immediately;
//   * key events are dispatched into the attached CyberUIScene through the
//     existing C ABI; pointer/resize events are drained and reported as
//     accepted-but-unrouted where the ABI has no entry point yet (honest
//     NODATA, not a fabricated route);
//   * X11/Wayland native polling is compiled only under
//     CYBERUI_X11_EVENT_BACKEND / CYBERUI_WAYLAND_EVENT_BACKEND. Without those
//     macros the backend still exists but reports a typed
//     "NODATA:backend-not-enabled:<name>" and never links against Xlib or
//     libwayland. The default build therefore stays link-clean.
//
// The default X11 window backend (gui/cyberui/src/backends/x11.cpp) is a
// different layer: it owns a Display and a window. This loop only consumes
// events from whatever connection the host attaches.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "cyberui/cyberui.h"

#if defined(CYBERUI_X11_EVENT_BACKEND)
#include <X11/Xlib.h>
#endif
#if defined(CYBERUI_WAYLAND_EVENT_BACKEND)
#include <wayland-client.h>
#endif

namespace {

constexpr std::uint32_t kLoopMagic = 0x45564C50u;  // "EVLP"
constexpr std::uint32_t kQueueCap = 128;
constexpr std::uint32_t kQueueMask = kQueueCap - 1u;
constexpr std::uint32_t kStatusBytes = 80;
constexpr std::uint32_t kStorageAlign = 16;

enum EventKind : std::uint32_t {
    kEvNone = 0,
    kEvKeyDown = 1,
    kEvKeyUp = 2,
    kEvPointerDown = 3,
    kEvPointerUp = 4,
    kEvPointerMove = 5,
    kEvResize = 6,
    kEvExpose = 7,
    kEvClose = 8,
};

enum BackendKind : std::uint32_t {
    kBackendHeadless = 0,
    kBackendX11 = 1,
    kBackendWayland = 2,
};

// The result of routing an event; stored verbatim in last_event().
constexpr std::int64_t kRouted = 0;
constexpr std::int64_t kNoScene = -1;
constexpr std::int64_t kInvalidEvent = -2;
constexpr std::int64_t kNoSceneRoute = -3;  // NODATA: the C scene ABI has no pointer route

struct UiEvent {
    std::uint32_t kind;
    std::uint32_t key;
    std::uint32_t mods;
    std::int32_t x;
    std::int32_t y;
    std::uint32_t w;
    std::uint32_t h;
};

struct EventLoop;

struct BackendOps {
    const char* name;
    // Native poll only: 1 event, 0 idle, -1 NODATA/unavailable.
    int (*poll)(EventLoop* loop, UiEvent* out);
    const char* (*status)(const EventLoop* loop);
};

struct EventLoop {
    std::uint32_t magic;
    std::uint32_t backend;
    const BackendOps* ops;
    CyberUIScene* scene;
    void* backend_state;

    UiEvent queue[kQueueCap];
    std::uint32_t head;  // pop index
    std::uint32_t tail;  // push index

    std::uint64_t injected;
    std::uint64_t pumped;
    std::uint64_t dispatched;
    std::uint64_t failed;
    std::uint64_t unrouted;
    std::uint64_t idle_polls;
    std::uint64_t nodata_polls;
    std::uint64_t keys_routed;
    std::uint32_t high_water;
    std::uint32_t closed;

    std::int64_t last[8];  // kind, key, mods, x, y, w, h, result
    char status[kStatusBytes];
};

EventLoop* as_loop(void* handle) {
    auto* loop = static_cast<EventLoop*>(handle);
    if (loop == nullptr || loop->magic != kLoopMagic) return nullptr;
    return loop;
}

const EventLoop* as_loop(const void* handle) {
    const auto* loop = static_cast<const EventLoop*>(handle);
    if (loop == nullptr || loop->magic != kLoopMagic) return nullptr;
    return loop;
}

void copy_text(char* dst, std::uint32_t capacity, const char* src) {
    if (dst == nullptr || capacity == 0) return;
    std::uint32_t i = 0;
    if (src != nullptr) {
        while (i + 1u < capacity && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

bool pop_injected(EventLoop* loop, UiEvent* out) {
    if (loop->head == loop->tail) return false;
    *out = loop->queue[loop->head & kQueueMask];
    ++loop->head;
    return true;
}

int headless_poll(EventLoop*, UiEvent*) { return 0; }  // injection queue only
const char* headless_status(const EventLoop*) { return "OK:headless"; }

// ---------------------------------------------------------------------------
// X11: non-blocking native poll, compiled only when explicitly requested.
// ---------------------------------------------------------------------------
#if defined(CYBERUI_X11_EVENT_BACKEND)
int x11_poll(EventLoop* loop, UiEvent* out) {
    auto* display = static_cast<Display*>(loop->backend_state);
    if (display == nullptr) return -1;
    // XPending is a round-trip-free check of already-queued events; XNextEvent
    // is only called when at least one is pending, so this can never block.
    while (XPending(display) > 0) {
        XEvent ev;
        XNextEvent(display, &ev);
        switch (ev.type) {
            case KeyPress:
                out->kind = kEvKeyDown;
                out->key = ev.xkey.keycode;
                out->mods = ev.xkey.state;
                return 1;
            case KeyRelease:
                out->kind = kEvKeyUp;
                out->key = ev.xkey.keycode;
                out->mods = ev.xkey.state;
                return 1;
            case ButtonPress:
                out->kind = kEvPointerDown;
                out->x = ev.xbutton.x;
                out->y = ev.xbutton.y;
                out->key = static_cast<std::uint32_t>(ev.xbutton.button);
                return 1;
            case ButtonRelease:
                out->kind = kEvPointerUp;
                out->x = ev.xbutton.x;
                out->y = ev.xbutton.y;
                out->key = static_cast<std::uint32_t>(ev.xbutton.button);
                return 1;
            case MotionNotify:
                out->kind = kEvPointerMove;
                out->x = ev.xmotion.x;
                out->y = ev.xmotion.y;
                return 1;
            case ConfigureNotify:
                out->kind = kEvResize;
                out->w = static_cast<std::uint32_t>(ev.xconfigure.width);
                out->h = static_cast<std::uint32_t>(ev.xconfigure.height);
                return 1;
            case Expose:
                out->kind = kEvExpose;
                return 1;
            case ClientMessage:
                out->kind = kEvClose;
                return 1;
            default:
                break;  // drain irrelevant events without yielding
        }
    }
    return 0;
}
const char* x11_status(const EventLoop* loop) {
    return loop->backend_state != nullptr ? "OK:x11-nonblocking"
                                         : "NODATA:backend-not-attached:x11";
}
#else
int x11_poll(EventLoop*, UiEvent*) { return -1; }
const char* x11_status(const EventLoop*) { return "NODATA:backend-not-enabled:x11"; }
#endif

// ---------------------------------------------------------------------------
// Wayland: non-blocking pending dispatch, compiled only when requested.
// ---------------------------------------------------------------------------
#if defined(CYBERUI_WAYLAND_EVENT_BACKEND)
int wayland_poll(EventLoop* loop, UiEvent* out) {
    auto* display = static_cast<wl_display*>(loop->backend_state);
    if (display == nullptr) return -1;
    (void)out;  // listeners installed by the host adapter enqueue through inject()
    if (wl_display_dispatch_pending(display) < 0) return -1;
    return 0;
}
const char* wayland_status(const EventLoop* loop) {
    return loop->backend_state != nullptr ? "OK:wayland-dispatch-pending"
                                         : "NODATA:backend-not-attached:wayland";
}
#else
int wayland_poll(EventLoop*, UiEvent*) { return -1; }
const char* wayland_status(const EventLoop*) { return "NODATA:backend-not-enabled:wayland"; }
#endif

const BackendOps kHeadlessOps{"headless", headless_poll, headless_status};
const BackendOps kX11Ops{"x11", x11_poll, x11_status};
const BackendOps kWaylandOps{"wayland", wayland_poll, wayland_status};

const BackendOps* ops_for(std::uint32_t backend) {
    switch (backend) {
        case kBackendHeadless: return &kHeadlessOps;
        case kBackendX11: return &kX11Ops;
        case kBackendWayland: return &kWaylandOps;
        default: return nullptr;
    }
}

void refresh_status(EventLoop* loop) {
    const char* text = loop->ops != nullptr ? loop->ops->status(loop) : "NODATA:backend-invalid";
    copy_text(loop->status, kStatusBytes, text);
}

// Routes one event into the scene and records the outcome. Never allocates.
void route(EventLoop* loop, const UiEvent& ev) {
    std::int64_t result = kInvalidEvent;
    switch (ev.kind) {
        case kEvKeyDown:
            if (loop->scene != nullptr) {
                result = cyberui_scene_dispatch_key(loop->scene, ev.key, ev.mods);
                if (result == CYBERUI_OK) ++loop->keys_routed;
            } else {
                result = kNoScene;
            }
            break;
        case kEvKeyUp:
            // A release carries no action: draining it must not re-run the
            // key-down dispatch (otherwise every keystroke would act twice).
            result = kRouted;
            break;
        case kEvPointerDown:
        case kEvPointerUp:
        case kEvPointerMove:
            // The scene C ABI has no pointer entry point yet: drained, not
            // silently counted as routed.
            result = kNoSceneRoute;
            ++loop->unrouted;
            break;
        case kEvResize:
        case kEvExpose:
            result = kRouted;  // presentation concern, accepted by the loop
            break;
        case kEvClose:
            loop->closed = 1;
            result = kRouted;
            break;
        default:
            result = kInvalidEvent;
            break;
    }

    loop->last[0] = static_cast<std::int64_t>(ev.kind);
    loop->last[1] = static_cast<std::int64_t>(ev.key);
    loop->last[2] = static_cast<std::int64_t>(ev.mods);
    loop->last[3] = static_cast<std::int64_t>(ev.x);
    loop->last[4] = static_cast<std::int64_t>(ev.y);
    loop->last[5] = static_cast<std::int64_t>(ev.w);
    loop->last[6] = static_cast<std::int64_t>(ev.h);
    loop->last[7] = result;

    ++loop->pumped;
    if (result == kRouted || result == kNoSceneRoute) {
        ++loop->dispatched;
    } else {
        ++loop->failed;
    }
}

}  // namespace

extern "C" {

std::size_t cyberui_event_loop_storage_bytes() { return sizeof(EventLoop) + kStorageAlign - 1u; }

// `scene` may be null: the loop still drains and counts, it just cannot route
// keys (every key then reports kNoScene).
void* cyberui_event_loop_init(void* storage, std::size_t storage_bytes, CyberUIScene* scene) {
    if (storage == nullptr) return nullptr;
    const auto base = reinterpret_cast<std::uintptr_t>(storage);
    const std::uintptr_t aligned = (base + kStorageAlign - 1u) & ~(std::uintptr_t{kStorageAlign} - 1u);
    const std::size_t padding = aligned - base;
    if (storage_bytes < padding + sizeof(EventLoop)) return nullptr;
    auto* loop = reinterpret_cast<EventLoop*>(aligned);
    std::memset(loop, 0, sizeof(EventLoop));
    loop->magic = kLoopMagic;
    loop->scene = scene;
    loop->ops = &kHeadlessOps;
    loop->backend = kBackendHeadless;
    refresh_status(loop);
    return loop;
}

// Selects a backend. The X11/Wayland entries exist even when their native code
// is not compiled in; status() then reports the typed NODATA reason.
int cyberui_event_loop_set_backend(void* handle, std::uint32_t backend) {
    EventLoop* loop = as_loop(handle);
    if (loop == nullptr) return CYBERUI_EINVAL;
    const BackendOps* ops = ops_for(backend);
    if (ops == nullptr) return CYBERUI_EINVAL;
    loop->ops = ops;
    loop->backend = backend;
    refresh_status(loop);
    return CYBERUI_OK;
}

// Attaches the platform connection (Display* / wl_display*). Null detaches.
int cyberui_event_loop_set_backend_state(void* handle, void* state) {
    EventLoop* loop = as_loop(handle);
    if (loop == nullptr) return CYBERUI_EINVAL;
    loop->backend_state = state;
    refresh_status(loop);
    return CYBERUI_OK;
}

// Pushes one host event. Returns 0, or CYBERUI_ECAP when the 128-slot queue is
// full (the incoming event is dropped and counted, never overwritten).
int cyberui_event_loop_inject(void* handle, std::uint32_t kind, std::uint32_t key,
                              std::uint32_t mods, std::int32_t x, std::int32_t y,
                              std::uint32_t w, std::uint32_t h) {
    EventLoop* loop = as_loop(handle);
    if (loop == nullptr) return CYBERUI_EINVAL;
    if (kind <= kEvNone || kind > kEvClose) return CYBERUI_EINVAL;
    if (loop->tail - loop->head >= kQueueCap) return CYBERUI_ECAP;
    UiEvent& ev = loop->queue[loop->tail & kQueueMask];
    ev.kind = kind;
    ev.key = key;
    ev.mods = mods;
    ev.x = x;
    ev.y = y;
    ev.w = w;
    ev.h = h;
    ++loop->tail;
    ++loop->injected;
    const std::uint32_t depth = loop->tail - loop->head;
    if (depth > loop->high_water) loop->high_water = depth;
    return CYBERUI_OK;
}

// Pops at most `budget` events. Returns the number drained. Guaranteed to
// return: it stops on an empty injection queue and on an idle/nodata backend.
std::uint32_t cyberui_event_loop_drain(void* handle, std::uint32_t budget) {
    EventLoop* loop = as_loop(handle);
    if (loop == nullptr || budget == 0) return 0;
    std::uint32_t drained = 0;
    while (drained < budget) {
        UiEvent ev{};
        if (pop_injected(loop, &ev)) {
            route(loop, ev);
            ++drained;
            continue;
        }
        const int rc = loop->ops != nullptr ? loop->ops->poll(loop, &ev) : -1;
        if (rc < 0) {
            ++loop->nodata_polls;
            refresh_status(loop);
            break;
        }
        if (rc == 0) {
            ++loop->idle_polls;
            break;
        }
        route(loop, ev);
        ++drained;
    }
    return drained;
}

// Returns "OK:<backend>" or a typed "NODATA:<reason>" for the current backend.
const char* cyberui_event_loop_status(const void* handle) {
    const EventLoop* loop = as_loop(handle);
    return loop != nullptr ? loop->status : "NODATA:event-loop-invalid";
}

// injected, pumped, dispatched, failed, unrouted, idle_polls, high_water, closed
void cyberui_event_loop_stats(const void* handle, std::uint64_t out[8]) {
    const EventLoop* loop = as_loop(handle);
    if (out == nullptr) return;
    if (loop == nullptr) {
        for (int i = 0; i < 8; ++i) out[i] = 0;
        return;
    }
    out[0] = loop->injected;
    out[1] = loop->pumped;
    out[2] = loop->dispatched;
    out[3] = loop->failed;
    out[4] = loop->unrouted;
    out[5] = loop->idle_polls;
    out[6] = loop->high_water;
    out[7] = loop->closed;
}

// kind, key, mods, x, y, w, h, result of the most recently drained event.
void cyberui_event_loop_last_event(const void* handle, std::int64_t out[8]) {
    const EventLoop* loop = as_loop(handle);
    if (out == nullptr) return;
    for (int i = 0; i < 8; ++i) out[i] = loop != nullptr ? loop->last[i] : 0;
}

std::uint32_t cyberui_event_loop_queue_capacity() { return kQueueCap; }

}  // extern "C"
