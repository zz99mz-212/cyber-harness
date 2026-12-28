// cyberui - window backend interface.
#pragma once

#include <memory>
#include <string>
#include <vector>

#include "cyberui/core/events.hpp"
#include "cyberui/core/types.hpp"
#include "cyberui/raster/surface.hpp"

namespace cyberui {

// `Count` is a sentinel, not a backend: it lets the honesty test iterate the
// whole enum and fail when a new backend is added without a table row.
enum class BackendKind { Offscreen, X11, Wayland, Win32, MacOS, Count };

constexpr int kBackendKindCount = static_cast<int>(BackendKind::Count);

const char* backend_name(BackendKind kind);

// Honest capability status. `available == false` always carries a typed
// `detail` beginning with "NODATA:".
struct BackendStatus {
    BackendKind kind = BackendKind::Offscreen;
    bool available = false;
    std::string detail;
};

struct WindowDesc {
    std::string title = "cyberui";
    int width = 960;
    int height = 600;
    bool resizable = true;
};

// A platform window. Events are polled and presented in the backend's own
// coordinate space (root coordinates == window pixels).
class Window {
public:
    virtual ~Window() = default;
    virtual Size size() const = 0;
    virtual void present(const Surface& surface) = 0;
    virtual std::vector<Event> poll_events() = 0;
    virtual void set_title(const std::string& title) = 0;
    virtual void close() = 0;
    virtual bool closed() const = 0;
};

// A backend owns the platform connection and opens windows.
class Backend {
public:
    virtual ~Backend() = default;
    virtual BackendStatus status() const = 0;
    virtual std::unique_ptr<Window> open(const WindowDesc& desc) = 0;
};

// The typed "not on this platform / not built yet" reason.
std::string nodata_backend(BackendKind kind);

// Backend that honestly reports NODATA for platforms not built yet
// (Wayland, Win32, macOS). open() returns nullptr.
std::unique_ptr<Backend> make_unavailable_backend(BackendKind kind);

}  // namespace cyberui
