#include "cyberui/backends/backend.hpp"

namespace cyberui {

const char* backend_name(BackendKind kind) {
    switch (kind) {
        case BackendKind::Offscreen: return "offscreen";
        case BackendKind::X11: return "x11";
        case BackendKind::Wayland: return "wayland";
        case BackendKind::Win32: return "win32";
        case BackendKind::MacOS: return "macos";
        case BackendKind::Count: break;
    }
    return "unknown";
}

std::string nodata_backend(BackendKind kind) {
    return std::string("NODATA:backend-not-implemented:") + backend_name(kind);
}

namespace {

class UnavailableBackend : public Backend {
public:
    explicit UnavailableBackend(BackendKind kind) : kind_(kind) {}
    BackendStatus status() const override { return {kind_, false, nodata_backend(kind_)}; }
    std::unique_ptr<Window> open(const WindowDesc&) override { return nullptr; }

private:
    BackendKind kind_;
};

}  // namespace

std::unique_ptr<Backend> make_unavailable_backend(BackendKind kind) {
    return std::make_unique<UnavailableBackend>(kind);
}

}  // namespace cyberui
