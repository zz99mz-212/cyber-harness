#include "cyberui/backends/x11.hpp"

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace cyberui {

namespace {

std::uint32_t mask_shift(unsigned long mask) {
    if (mask == 0) return 0;
    std::uint32_t shift = 0;
    while (((mask >> shift) & 1u) == 0) ++shift;
    return shift;
}

class X11Window final : public Window {
public:
    X11Window(Display* dpy, int screen, Atom wm_delete, const WindowDesc& desc)
        : dpy_(dpy),
          screen_(screen),
          wm_delete_(wm_delete),
          width_(std::max(desc.width, 1)),
          height_(std::max(desc.height, 1)),
          title_(desc.title) {
        win_ = XCreateSimpleWindow(dpy_, RootWindow(dpy_, screen_), 0, 0,
                                   static_cast<unsigned>(width_), static_cast<unsigned>(height_), 0,
                                   BlackPixel(dpy_, screen_), BlackPixel(dpy_, screen_));
        if (win_ == 0) return;
        XStoreName(dpy_, win_, title_.c_str());
        XSetWMProtocols(dpy_, win_, &wm_delete_, 1);
        XSelectInput(dpy_, win_,
                     ExposureMask | StructureNotifyMask | KeyPressMask | KeyReleaseMask |
                         ButtonPressMask | ButtonReleaseMask | PointerMotionMask | FocusChangeMask);
        gc_ = XCreateGC(dpy_, win_, 0, nullptr);
        XMapWindow(dpy_, win_);
        XFlush(dpy_);
    }

    ~X11Window() override { destroy(); }

    bool valid() const { return win_ != 0 && gc_ != nullptr; }

    Size size() const override { return {static_cast<f32>(width_), static_cast<f32>(height_)}; }

    void present(const Surface& surface) override {
        if (win_ == 0) return;
        const int w = std::min(surface.width(), width_);
        const int h = std::min(surface.height(), height_);
        if (w <= 0 || h <= 0) return;
        ensure_image(w, h);

        const std::uint32_t rs = mask_shift(red_mask_), gs = mask_shift(green_mask_),
                           bs = mask_shift(blue_mask_);
        auto* img = reinterpret_cast<std::uint32_t*>(image_->data);
        const int stride = image_->bytes_per_line / 4;
        for (int y = 0; y < h; ++y) {
            const std::uint8_t* src = surface.row(y);
            std::uint32_t* dst = img + static_cast<std::size_t>(y) * stride;
            for (int x = 0; x < w; ++x) {
                const std::uint32_t r = src[x * 4 + 0];
                const std::uint32_t g = src[x * 4 + 1];
                const std::uint32_t b = src[x * 4 + 2];
                dst[x] = ((r << rs) & red_mask_) | ((g << gs) & green_mask_) |
                         ((b << bs) & blue_mask_);
            }
        }
        XPutImage(dpy_, win_, gc_, image_, 0, 0, 0, 0, static_cast<unsigned>(w),
                  static_cast<unsigned>(h));
        XFlush(dpy_);
    }

    std::vector<Event> poll_events() override {
        std::vector<Event> out;
        while (dpy_ != nullptr && XPending(dpy_) > 0) {
            XEvent ev;
            XNextEvent(dpy_, &ev);
            switch (ev.type) {
                case Expose:
                    if (ev.xexpose.count == 0) out.push_back(make_window_event(EventType::WindowExpose));
                    break;
                case ConfigureNotify:
                    width_ = std::max(ev.xconfigure.width, 1);
                    height_ = std::max(ev.xconfigure.height, 1);
                    {
                        Event e = make_window_event(EventType::WindowResize);
                        e.pos = {static_cast<f32>(width_), static_cast<f32>(height_)};
                        out.push_back(e);
                    }
                    break;
                case KeyPress:
                case KeyRelease: {
                    Event e;
                    e.type = ev.type == KeyPress ? EventType::KeyDown : EventType::KeyUp;
                    char buf[8] = {};
                    KeySym ks = NoSymbol;
                    XComposeStatus compose {};
                    const int n = XLookupString(&ev.xkey, buf, sizeof(buf), &ks, &compose);
                    std::uint32_t cp = 0;
                    e.key = key_from_keysym(static_cast<std::uint32_t>(ks), &cp);
                    if (n > 0) cp = static_cast<std::uint32_t>(static_cast<unsigned char>(buf[0]));
                    e.codepoint = cp;
                    e.mods = keymods_from_x11(ev.xkey.state);
                    out.push_back(e);
                    break;
                }
                case ButtonPress: {
                    Event e;
                    e.pos = {static_cast<f32>(ev.xbutton.x), static_cast<f32>(ev.xbutton.y)};
                    if (ev.xbutton.button == Button4 || ev.xbutton.button == Button5) {
                        e.type = EventType::Wheel;
                        e.delta = {0.0f, ev.xbutton.button == Button4 ? -1.0f : 1.0f};
                    } else {
                        e.type = EventType::PointerDown;
                        e.button = button_from_x11(ev.xbutton.button);
                    }
                    out.push_back(e);
                    break;
                }
                case ButtonRelease: {
                    Event e;
                    e.type = EventType::PointerUp;
                    e.pos = {static_cast<f32>(ev.xbutton.x), static_cast<f32>(ev.xbutton.y)};
                    e.button = button_from_x11(ev.xbutton.button);
                    out.push_back(e);
                    break;
                }
                case MotionNotify: {
                    Event e;
                    e.type = EventType::PointerMove;
                    e.pos = {static_cast<f32>(ev.xmotion.x), static_cast<f32>(ev.xmotion.y)};
                    out.push_back(e);
                    break;
                }
                case ClientMessage:
                    if (static_cast<Atom>(ev.xclient.data.l[0]) == wm_delete_) {
                        out.push_back(make_window_event(EventType::WindowClose));
                        closed_ = true;
                    }
                    break;
                default: break;
            }
        }
        return out;
    }

    void set_title(const std::string& title) override {
        title_ = title;
        if (win_ != 0) XStoreName(dpy_, win_, title_.c_str());
    }

    void close() override { destroy(); }

    bool closed() const override { return closed_; }

private:
    static Event make_window_event(EventType type) {
        Event e;
        e.type = type;
        return e;
    }

    void ensure_image(int w, int h) {
        if (image_ != nullptr && w == img_w_ && h == img_h_) return;
        if (image_ != nullptr) {
            image_->data = nullptr;  // owned by image_buf_
            XDestroyImage(image_);
            image_ = nullptr;
        }
        img_w_ = w;
        img_h_ = h;
        image_buf_.assign(static_cast<std::size_t>(w) * static_cast<std::size_t>(h), 0);
        Visual* vis = DefaultVisual(dpy_, screen_);
        const int depth = DefaultDepth(dpy_, screen_);
        image_ = XCreateImage(dpy_, vis, static_cast<unsigned>(depth), ZPixmap, 0,
                              reinterpret_cast<char*>(image_buf_.data()), static_cast<unsigned>(w),
                              static_cast<unsigned>(h), 32, 0);
        if (image_ != nullptr) {
            red_mask_ = image_->red_mask;
            green_mask_ = image_->green_mask;
            blue_mask_ = image_->blue_mask;
        }
    }

    void destroy() {
        if (image_ != nullptr) {
            image_->data = nullptr;
            XDestroyImage(image_);
            image_ = nullptr;
        }
        if (gc_ != nullptr) {
            XFreeGC(dpy_, gc_);
            gc_ = nullptr;
        }
        if (win_ != 0) {
            XDestroyWindow(dpy_, win_);
            win_ = 0;
        }
        if (dpy_ != nullptr) XFlush(dpy_);
        closed_ = true;
    }

    Display* dpy_ = nullptr;
    int screen_ = 0;
    Atom wm_delete_ = 0;
    ::Window win_ = 0;
    GC gc_ = nullptr;
    XImage* image_ = nullptr;
    std::vector<std::uint32_t> image_buf_;
    int img_w_ = 0;
    int img_h_ = 0;
    unsigned long red_mask_ = 0, green_mask_ = 0, blue_mask_ = 0;
    int width_ = 1;
    int height_ = 1;
    std::string title_;
    bool closed_ = false;
};

}  // namespace

struct X11Backend::Impl {
    Display* dpy = nullptr;
    int screen = 0;
    Atom wm_delete = 0;
};

X11Backend::X11Backend() : impl_(std::make_unique<Impl>()) {
    impl_->dpy = XOpenDisplay(nullptr);
    if (impl_->dpy != nullptr) {
        impl_->screen = DefaultScreen(impl_->dpy);
        impl_->wm_delete = XInternAtom(impl_->dpy, "WM_DELETE_WINDOW", False);
    }
}

X11Backend::~X11Backend() {
    if (impl_->dpy != nullptr) XCloseDisplay(impl_->dpy);
}

bool X11Backend::display_available(const char** reason) {
    if (std::getenv("DISPLAY") == nullptr) {
        if (reason != nullptr) *reason = "NODATA:x11-no-display-env";
        return false;
    }
    Display* dpy = XOpenDisplay(nullptr);
    if (dpy == nullptr) {
        if (reason != nullptr) *reason = "NODATA:x11-display-unavailable";
        return false;
    }
    XCloseDisplay(dpy);
    return true;
}

BackendStatus X11Backend::status() const {
    if (impl_->dpy == nullptr) return {BackendKind::X11, false, "NODATA:x11-display-unavailable"};
    return {BackendKind::X11, true, "ok:xlib-ximage"};
}

std::unique_ptr<Window> X11Backend::open(const WindowDesc& desc) {
    if (impl_->dpy == nullptr) return nullptr;
    auto window = std::make_unique<X11Window>(impl_->dpy, impl_->screen, impl_->wm_delete, desc);
    if (!window->valid()) return nullptr;
    return window;
}

Key key_from_keysym(std::uint32_t ks, std::uint32_t* codepoint) {
    if (codepoint != nullptr) *codepoint = 0;
    switch (ks) {
        case XK_Tab: return Key::Tab;
        case XK_Return:
        case XK_KP_Enter: return Key::Enter;
        case XK_space: return Key::Space;
        case XK_Escape: return Key::Escape;
        case XK_BackSpace: return Key::Backspace;
        case XK_Delete: return Key::Delete;
        case XK_Left: return Key::Left;
        case XK_Right: return Key::Right;
        case XK_Up: return Key::Up;
        case XK_Down: return Key::Down;
        case XK_Home: return Key::Home;
        case XK_End: return Key::End;
        case XK_Page_Up: return Key::PageUp;
        case XK_Page_Down: return Key::PageDown;
        case XK_F1: return Key::F1;
        case XK_F2: return Key::F2;
        case XK_F3: return Key::F3;
        case XK_F4: return Key::F4;
        case XK_F5: return Key::F5;
        case XK_F6: return Key::F6;
        case XK_F7: return Key::F7;
        case XK_F8: return Key::F8;
        case XK_F9: return Key::F9;
        case XK_F10: return Key::F10;
        case XK_F11: return Key::F11;
        case XK_F12: return Key::F12;
        default: break;
    }
    if (ks >= XK_a && ks <= XK_z)
        return static_cast<Key>(static_cast<int>(Key::A) + static_cast<int>(ks - XK_a));
    if (ks >= XK_A && ks <= XK_Z)
        return static_cast<Key>(static_cast<int>(Key::A) + static_cast<int>(ks - XK_A));
    if (ks >= XK_0 && ks <= XK_9)
        return static_cast<Key>(static_cast<int>(Key::Num0) + static_cast<int>(ks - XK_0));
    if (ks >= 0x20 && ks < 0x7f) {
        if (codepoint != nullptr) *codepoint = ks;
        return Key::Char;
    }
    return Key::Unknown;
}

KeyMods keymods_from_x11(unsigned state) {
    KeyMods mods;
    mods.shift = (state & X11Mods::Shift) != 0;
    mods.ctrl = (state & X11Mods::Control) != 0;
    mods.alt = (state & X11Mods::Mod1) != 0;
    mods.super = (state & X11Mods::Mod4) != 0;
    return mods;
}

int button_from_x11(unsigned button) {
    switch (button) {
        case Button1: return 1;
        case Button2: return 2;
        case Button3: return 3;
        default: return 0;
    }
}

}  // namespace cyberui
