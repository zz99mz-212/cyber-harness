// cyberui - X11 backend (real window, XImage blit, event mapping).
#pragma once

#include "cyberui/backends/backend.hpp"

namespace cyberui {

class X11Backend : public Backend {
public:
    X11Backend();
    ~X11Backend() override;

    BackendStatus status() const override;
    std::unique_ptr<Window> open(const WindowDesc& desc) override;

    // True when the process can reach an X server (DISPLAY set and openable).
    static bool display_available(const char** reason = nullptr);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Pure keysym -> Key mapping, exposed for tests without an X server.
Key key_from_keysym(std::uint32_t keysym, std::uint32_t* codepoint = nullptr);

// Modifier mask mapping (X11 state bits -> KeyMods). Kept Xlib-free.
struct X11Mods {
    static constexpr unsigned Shift = 1u << 0;
    static constexpr unsigned Control = 1u << 2;
    static constexpr unsigned Mod1 = 1u << 3;
    static constexpr unsigned Mod4 = 1u << 6;
};
KeyMods keymods_from_x11(unsigned state);

// Mouse button mapping (X11 button number -> cyberui button, 0 = unknown).
int button_from_x11(unsigned button);

}  // namespace cyberui
