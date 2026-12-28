// C ABI implementation. The ABI is the stable boundary for FFI hosts; the
// C++ headers remain the rich interface.
#include "cyberui/cyberui.h"

#include <new>
#include <string>

#include "cyberui/core/color.hpp"
#include "cyberui/core/path.hpp"
#include "cyberui/raster/rasterizer.hpp"
#include "cyberui/raster/surface.hpp"
#include "cyberui/text/font.hpp"

struct CyberUISurface {
    cyberui::Surface surface;
};

namespace {

thread_local std::string g_last_error;

void set_error(const char* msg) { g_last_error = msg != nullptr ? msg : ""; }

cyberui::Color unpack(CyberUIRGBA c) {
    return cyberui::Color{static_cast<std::uint8_t>((c >> 24) & 0xFF),
                          static_cast<std::uint8_t>((c >> 16) & 0xFF),
                          static_cast<std::uint8_t>((c >> 8) & 0xFF),
                          static_cast<std::uint8_t>(c & 0xFF)};
}

cyberui::Rect unpack(CyberUIRect r) { return {r.x, r.y, r.w, r.h}; }

}  // namespace

extern "C" {

uint32_t cyberui_abi_version(void) {
    return (static_cast<uint32_t>(CYBERUI_ABI_MAJOR) << 16) | CYBERUI_ABI_MINOR;
}

const char* cyberui_version_string(void) { return "cyberui 0.1.0"; }

// Version of the additive hot-path families (event loop, glyph atlas, AX
// snapshot). The foundation version above stays 0.1 for the Avalonia manifest.
uint32_t cyberui_hotpath_abi_version(void) { return (0u << 16) | 1u; }

const char* cyberui_backend_nodata(const char* backend_name_) {
    static thread_local std::string s;
    s = std::string("NODATA:backend-not-implemented:") +
        (backend_name_ != nullptr ? backend_name_ : "unknown");
    return s.c_str();
}

CyberUISurface* cyberui_surface_create(int width, int height) {
    if (width <= 0 || height <= 0) {
        set_error("invalid surface size");
        return nullptr;
    }
    auto* s = new (std::nothrow) CyberUISurface{cyberui::Surface(width, height)};
    if (s == nullptr) {
        set_error("out of memory");
        return nullptr;
    }
    set_error("");
    return s;
}

void cyberui_surface_destroy(CyberUISurface* surface) { delete surface; }

int cyberui_surface_width(const CyberUISurface* surface) {
    return surface != nullptr ? surface->surface.width() : 0;
}

int cyberui_surface_height(const CyberUISurface* surface) {
    return surface != nullptr ? surface->surface.height() : 0;
}

void cyberui_surface_clear(CyberUISurface* surface, CyberUIRGBA color) {
    if (surface == nullptr) return;
    surface->surface.clear(unpack(color));
}

int cyberui_surface_write_ppm(const CyberUISurface* surface, const char* path) {
    if (surface == nullptr || path == nullptr) {
        set_error("null surface or path");
        return 0;
    }
    if (!surface->surface.write_ppm(path)) {
        set_error("failed to write ppm");
        return 0;
    }
    set_error("");
    return 1;
}

void cyberui_fill_rect(CyberUISurface* surface, CyberUIRect rect, CyberUIRGBA color) {
    if (surface == nullptr) return;
    cyberui::Rasterizer r(surface->surface);
    r.fill_rect(unpack(rect), cyberui::Paint::solid(unpack(color)));
}

void cyberui_fill_rounded_rect(CyberUISurface* surface, CyberUIRect rect, float radius,
                              CyberUIRGBA color) {
    if (surface == nullptr) return;
    cyberui::Rasterizer r(surface->surface);
    r.fill_rounded_rect(unpack(rect), radius, cyberui::Paint::solid(unpack(color)));
}

void cyberui_fill_rect_linear_gradient(CyberUISurface* surface, CyberUIRect rect, float x0,
                                      float y0, float x1, float y1, CyberUIRGBA c0,
                                      CyberUIRGBA c1) {
    if (surface == nullptr) return;
    cyberui::Rasterizer r(surface->surface);
    cyberui::Path p;
    p.add_rect(unpack(rect));
    r.fill_path(p, cyberui::Paint::linear({x0, y0}, {x1, y1}, unpack(c0), unpack(c1)));
}

void cyberui_draw_text(CyberUISurface* surface, const char* utf8, float x, float y, float size,
                       CyberUIRGBA color) {
    if (surface == nullptr || utf8 == nullptr) return;
    cyberui::Path path;
    cyberui::StrokeFont::builtin().append_text(path, utf8, {x, y}, size);
    cyberui::Rasterizer r(surface->surface);
    r.fill_path(path, cyberui::Paint::solid(unpack(color)));
}

const char* cyberui_last_error(void) { return g_last_error.c_str(); }

}  // extern "C"
