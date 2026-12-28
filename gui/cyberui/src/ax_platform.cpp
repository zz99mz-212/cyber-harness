// cyberui - platform accessibility bridge seam (AT-SPI on Linux).
//
// The in-process AX tree (src/ax_bridge.cpp) is the source of truth. This
// translation unit is the only place that would talk to a platform assistive
// technology stack; today it reports an exact typed absence instead of a fake
// success.
//
// Availability is decided in two stages:
//   * build time  - the build defines CYBERUI_HAVE_ATSPI / CYBERUI_HAVE_DBUS
//                   from pkg-config (Makefile and CMake both do this).
//   * run time    - a D-Bus session bus must be reachable before an AT-SPI
//                   provider could register.
// Even with both present the provider itself is staged (it has never been
// exercised against a real AT-SPI client), so capabilities() stays 0 and the
// status is a typed NODATA. A frame is never reported as published before an
// assistive client could observe it.

#include <cstdio>
#include <cstdlib>

#include "cyberui/cyberui.h"

// The build owns these; the defaults keep a bare `g++ src/*.cpp` honest.
#if !defined(CYBERUI_HAVE_ATSPI)
#define CYBERUI_HAVE_ATSPI 0
#endif
#if !defined(CYBERUI_HAVE_DBUS)
#define CYBERUI_HAVE_DBUS 0
#endif

namespace {

#if CYBERUI_HAVE_ATSPI && CYBERUI_HAVE_DBUS
// A session bus is the transport an AT-SPI provider registers on. The
// environment address is authoritative; the systemd user socket is the
// fallback when the variable is unset.
bool session_bus_available() {
    const char* address = std::getenv("DBUS_SESSION_BUS_ADDRESS");
    if (address != nullptr && address[0] != '\0') return true;
    const char* runtime = std::getenv("XDG_RUNTIME_DIR");
    if (runtime == nullptr || runtime[0] == '\0') return false;
    char socket_path[512];
    const int written = std::snprintf(socket_path, sizeof socket_path, "%s/bus", runtime);
    if (written <= 0 || static_cast<std::size_t>(written) >= sizeof socket_path) return false;
    std::FILE* socket_file = std::fopen(socket_path, "rb");
    if (socket_file == nullptr) return false;
    std::fclose(socket_file);
    return true;
}
#endif

}  // namespace

extern "C" {

uint32_t cyberui_ax_platform_capabilities(void) {
    // No bit is claimed: AT-SPI headers (when present) are a precondition, not
    // a capability. The provider must first be exercised end to end.
    return 0u;
}

const char* cyberui_ax_platform_status(void) {
#if !CYBERUI_HAVE_ATSPI
    return "NODATA:platform-ax-bridge-unbuilt:no-atspi-headers";
#elif !CYBERUI_HAVE_DBUS
    return "NODATA:platform-ax-bridge-unbuilt:no-dbus-headers";
#elif !session_bus_available()
    return "NODATA:platform-ax-bridge-unbuilt:no-session-bus";
#else
    return "NODATA:platform-ax-bridge-unbuilt:atspi-provider-staged";
#endif
}

int cyberui_ax_platform_publish(const void* ax_snapshot) {
    if (ax_snapshot == nullptr) return CYBERUI_EINVAL;
    // No provider has accepted a frame in this build. Return the typed
    // absence; cyberui_ax_platform_status() explains it.
    return CYBERUI_ENODATA;
}

}  // extern "C"
