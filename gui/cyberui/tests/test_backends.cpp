#include <cstdio>
#include <memory>
#include <string>

#include "cyberui/backends/backend.hpp"
#include "cyberui/backends/offscreen.hpp"
#include "cyberui/core/color.hpp"
#include "cyberui/core/types.hpp"
#include "cyberui/cyberui.h"
#include "cyberui/raster/rasterizer.hpp"
#include "cyberui/raster/surface.hpp"
#include "test_util.hpp"

using namespace cyberui;

void run() {
    // --- offscreen backend ------------------------------------------------
    OffscreenBackend backend;
    const BackendStatus st = backend.status();
    CHECK(st.available);
    CHECK(st.kind == BackendKind::Offscreen);
    CHECK(st.detail == "ok:deterministic-cpu");

    WindowDesc desc;
    desc.width = 8;
    desc.height = 4;
    auto win = backend.open(desc);
    CHECK(win != nullptr);
    CHECK_NEAR(win->size().w, 8.0, 1e-6);
    CHECK_NEAR(win->size().h, 4.0, 1e-6);

    Surface s(8, 4);
    s.clear(Color{0, 0, 0, 255});
    Rasterizer r(s);
    r.fill_rect({2, 1, 3, 2}, Paint::solid(Color{255, 0, 0, 255}));
    win->present(s);
    CHECK(static_cast<OffscreenWindow&>(*win).present_count() == 1);
    const auto& frame = static_cast<OffscreenWindow&>(*win).last_frame();
    CHECK(frame.pixel_raw(3, 2) == s.pixel_raw(3, 2));
    CHECK(frame.pixel_raw(0, 0) == s.pixel_raw(0, 0));

    // Events are queued and drained in order.
    Event e1;
    e1.type = EventType::KeyDown;
    e1.key = Key::Enter;
    Event e2;
    e2.type = EventType::PointerDown;
    e2.pos = {3, 2};
    static_cast<OffscreenWindow&>(*win).push_event(e1);
    static_cast<OffscreenWindow&>(*win).push_event(e2);
    auto drained = win->poll_events();
    CHECK(drained.size() == 2);
    CHECK(drained[0].type == EventType::KeyDown && drained[0].key == Key::Enter);
    CHECK(drained[1].type == EventType::PointerDown);
    CHECK(win->poll_events().empty());

    win->close();
    CHECK(win->closed());

    // --- honest NODATA for unbuilt platforms ------------------------------
    for (BackendKind k : {BackendKind::Wayland, BackendKind::Win32, BackendKind::MacOS}) {
        auto b = make_unavailable_backend(k);
        const BackendStatus bs = b->status();
        CHECK(!bs.available);
        CHECK(bs.detail == nodata_backend(k));
        CHECK(bs.detail.rfind("NODATA:backend-not-implemented:", 0) == 0);
        CHECK(b->open(desc) == nullptr);
    }
    CHECK(nodata_backend(BackendKind::Wayland) == "NODATA:backend-not-implemented:wayland");

    // --- C ABI ------------------------------------------------------------
    CHECK(cyberui_abi_version() == ((0u << 16) | 1u));
    CHECK(cyberui_version_string() != nullptr);
    CHECK(cyberui_backend_nodata("win32") == std::string("NODATA:backend-not-implemented:win32"));

    CyberUISurface* cs = cyberui_surface_create(32, 16);
    CHECK(cs != nullptr);
    CHECK(cyberui_surface_width(cs) == 32);
    CHECK(cyberui_surface_height(cs) == 16);
    cyberui_surface_clear(cs, 0x000000FFu);              // opaque black
    cyberui_fill_rect(cs, CyberUIRect{0, 0, 16, 16}, 0xFF0000FFu);  // opaque red
    cyberui_fill_rounded_rect(cs, CyberUIRect{20, 4, 8, 8}, 2.0f, 0x00FF00FFu);
    cyberui_fill_rect_linear_gradient(cs, CyberUIRect{0, 8, 16, 8}, 0, 8, 16, 8, 0xFFFFFFFFu,
                                     0x000000FFu);
    cyberui_draw_text(cs, "OK", 2, 2, 8, 0xFFFFFFFFu);

    const char* path = "/tmp/opencode/cyberui_capi_test.ppm";
    CHECK(cyberui_surface_write_ppm(cs, path) == 1);
    std::FILE* f = std::fopen(path, "rb");
    CHECK(f != nullptr);
    if (f != nullptr) {
        char header[32] = {};
        const std::size_t n = std::fread(header, 1, sizeof(header) - 1, f);
        std::fclose(f);
        CHECK(n > 2 && header[0] == 'P' && header[1] == '6');
    }
    std::remove(path);
    CHECK(cyberui_surface_create(0, 10) == nullptr);
    CHECK(std::string(cyberui_last_error()) == "invalid surface size");
    cyberui_surface_destroy(cs);
}
TEST_MAIN()
