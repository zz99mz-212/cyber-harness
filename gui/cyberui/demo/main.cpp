// cyberui demo: cockpit-style panel rendered offscreen or into a real X11
// window. Deterministic: no time, randomness or platform state in the scene.
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cyberui/backends/backend.hpp"
#include "cyberui/backends/offscreen.hpp"
#include "cyberui/backends/x11.hpp"
#include "cyberui/core/color.hpp"
#include "cyberui/core/path.hpp"
#include "cyberui/raster/rasterizer.hpp"
#include "cyberui/raster/surface.hpp"
#include "cyberui/text/font.hpp"
#include "cyberui/util/sha256.hpp"

using namespace cyberui;

namespace {

Color hex(std::uint32_t rgb, std::uint8_t a = 255) { return Color::from_hex(rgb, a); }

void text(Rasterizer& r, const std::string& s, Vec2 at, f32 size, Color color) {
    Path p;
    StrokeFont::builtin().append_text(p, s, at, size);
    r.fill_path(p, Paint::solid(color));
}

void panel(Rasterizer& r, Rect box, Color top, Color bottom, Color border) {
    r.fill_rounded_rect(box, 12.0f, Paint::solid(border));
    r.fill_rounded_rect(box.inset(1.0f), 11.0f,
                       Paint::linear({box.x, box.y}, {box.x, box.y + box.h}, top, bottom));
}

void bar(Rasterizer& r, Rect box, f32 fraction, Color track, Color fill) {
    r.fill_rounded_rect(box, box.h * 0.5f, Paint::solid(track));
    const f32 w = std::max(box.w * std::clamp(fraction, 0.0f, 1.0f), box.h);
    r.fill_rounded_rect(Rect{box.x, box.y, w, box.h}, box.h * 0.5f, Paint::solid(fill));
}

void status_dot(Rasterizer& r, Vec2 c, f32 radius, Color color) {
    r.fill_circle(c, radius, Paint::solid(color));
    r.fill_circle(c, radius * 0.45f, Paint::solid(hex(0x0B1117)));
}

void gauge(Rasterizer& r, Vec2 center, f32 radius, f32 value) {
    const Color accent = hex(0x38E1C4);
    r.fill_circle(center, radius, Paint::radial(center, radius, hex(0x0E3B3B), hex(0x071014)));
    // Tick ring.
    for (int i = 0; i < 36; ++i) {
        const f32 a = static_cast<f32>(i) / 36.0f * 6.2831853f - 1.5707963f;
        const f32 rr = radius * 0.86f;
        const Vec2 p{center.x + std::cos(a) * rr, center.y + std::sin(a) * rr};
        const bool major = i % 3 == 0;
        const f32 d = major ? 3.0f : 1.5f;
        r.fill_rect(Rect{p.x - d * 0.5f, p.y - d * 0.5f, d, d},
                    Paint::solid(major ? accent : hex(0x2A4A52)));
    }
    // Value arc approximated by a fan of short spans (deterministic).
    const int steps = 26;
    const int lit = static_cast<int>(value * steps);
    for (int i = 0; i < lit; ++i) {
        const f32 a0 = static_cast<f32>(i) / steps * 6.2831853f - 1.5707963f;
        const f32 a1 = static_cast<f32>(i + 1) / steps * 6.2831853f - 1.5707963f;
        const f32 rr = radius * 0.76f;
        Path seg;
        seg.move_to({center.x, center.y});
        seg.line_to({center.x + std::cos(a0) * rr, center.y + std::sin(a0) * rr});
        seg.line_to({center.x + std::cos(a1) * rr, center.y + std::sin(a1) * rr});
        seg.close();
        r.fill_path(seg, Paint::solid(accent.with_alpha(150)));
    }
    r.fill_circle(center, radius * 0.55f, Paint::solid(hex(0x081014)));
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%d%%", static_cast<int>(value * 100.0f + 0.5f));
    const f32 size = radius * 0.38f;
    const f32 tw = StrokeFont::builtin().measure(buf, size);
    text(r, buf, {center.x - tw * 0.5f, center.y - size * 0.5f}, size, hex(0xDFFBFF));
}

void waveform(Rasterizer& r, Rect box, Color color) {
    Path p;
    const int n = 96;
    for (int i = 0; i < n; ++i) {
        const f32 t = static_cast<f32>(i) / static_cast<f32>(n - 1);
        const f32 x = box.x + t * box.w;
        const f32 y = box.y + box.h * 0.5f -
                      std::sin(t * 19.0f) * box.h * 0.22f -
                      std::sin(t * 7.0f + 1.3f) * box.h * 0.12f;
        if (i == 0)
            p.move_to({x, y});
        else
            p.line_to({x, y});
    }
    r.stroke_path(p, 2.0f, Paint::solid(color));
}

void render_dashboard(Surface& surf) {
    Rasterizer r(surf);
    const f32 W = static_cast<f32>(surf.width());
    const f32 H = static_cast<f32>(surf.height());

    r.fill_rect({0, 0, W, H}, Paint::linear({0, 0}, {0, H}, hex(0x121A24), hex(0x04060A)));

    const Rect header{16, 12, W - 32, 60};
    panel(r, header, hex(0x16202A), hex(0x0E141B), hex(0x223342));
    text(r, "CYBERUI // MISSION CONTROL", {36, 24}, 22, hex(0xC9E8FF));
    text(r, "CPU-NATIVE RENDER FOUNDATION", {36, 52}, 10, hex(0x6C8FA6));
    status_dot(r, {W - 96, 42}, 7, hex(0x38E1C4));
    status_dot(r, {W - 72, 42}, 7, hex(0xE1B438));
    status_dot(r, {W - 48, 42}, 7, hex(0xE15838));

    const f32 top = 88;
    const f32 bottom = H - 48;
    const f32 col_h = std::max(bottom - top, 80.0f);

    Rect left{16, top, std::min(300.0f, W * 0.26f), col_h};
    Rect right{W - 16 - std::min(320.0f, W * 0.28f), top, std::min(320.0f, W * 0.28f), col_h};
    Rect center{left.right() + 16, top, std::max(right.x - left.right() - 32, 80.0f), col_h};

    // --- telemetry column ------------------------------------------------
    panel(r, left, hex(0x101B26), hex(0x0A1118), hex(0x1E3040));
    text(r, "TELEMETRY", {left.x + 16, left.y + 14}, 14, hex(0x8FD8E8));
    const char* labels[] = {"CPU", "MEM", "GPU", "IO", "NET", "TEMP", "PWR", "TICK"};
    const f32 values[] = {0.72f, 0.55f, 0.31f, 0.84f, 0.47f, 0.66f, 0.39f, 0.91f};
    for (int i = 0; i < 8; ++i) {
        const f32 y = left.y + 48 + static_cast<f32>(i) * 32.0f;
        if (y + 24 > left.bottom() - 8) break;
        text(r, labels[i], {left.x + 16, y}, 9, hex(0x7FA0B4));
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%3d", static_cast<int>(values[i] * 100));
        text(r, buf, {left.x + left.w - 52, y}, 9, hex(0xC9E8FF));
        bar(r, {left.x + 16, y + 12, left.w - 32, 6}, values[i], hex(0x16262F),
            i % 3 == 0 ? hex(0x38E1C4) : hex(0x3A8FD8));
    }

    // --- central gauge + waveform ---------------------------------------
    panel(r, center, hex(0x0D1720), hex(0x080E14), hex(0x1B2C3A));
    text(r, "CORE UTILISATION", {center.x + 16, center.y + 14}, 13, hex(0x8FD8E8));
    const f32 g_radius = std::min(center.w, center.h) * 0.20f;
    gauge(r, {center.center().x, center.y + 36 + g_radius}, g_radius, 0.874f);
    text(r, "AVX2 SPAN KERNELS  /  SCALAR ORACLE  /  BIT-PARITY",
         {center.x + 16, center.y + 36 + g_radius * 2 + 18}, 9, hex(0x5F8196));
    if (center.h > 240) {
        const Rect wave{center.x + 16, center.y + 36 + g_radius * 2 + 40, center.w - 32,
                        std::min(120.0f, center.h - (g_radius * 2 + 120))};
        if (wave.h > 20) {
            waveform(r, wave, hex(0x3A8FD8));
            text(r, "SPAN CLOCK", {wave.x, wave.y - 14}, 8, hex(0x44677C));
        }
    }

    // --- card column ------------------------------------------------------
    panel(r, right, hex(0x101B26), hex(0x0A1118), hex(0x1E3040));
    text(r, "SURFACES", {right.x + 16, right.y + 14}, 14, hex(0x8FD8E8));
    const char* cards[] = {"OFFSCREEN", "X11", "WAYLAND", "WIN32", "MACOS"};
    const char* status[] = {"ACTIVE", "ACTIVE", "STAGED", "STAGED", "STAGED"};
    const Color card_color[] = {hex(0x38E1C4), hex(0x38E1C4), hex(0xE1B438), hex(0xE1B438),
                                hex(0xE1B438)};
    for (int i = 0; i < 5; ++i) {
        const f32 y = right.y + 44 + static_cast<f32>(i) * 52.0f;
        if (y + 44 > right.bottom() - 8) break;
        const Rect card{right.x + 12, y, right.w - 24, 44};
        r.fill_rounded_rect(card, 8, Paint::solid(hex(0x14212C)));
        r.fill_rect(Rect{card.x, card.y + 8, 3, card.h - 16}, Paint::solid(card_color[i]));
        text(r, cards[i], {card.x + 12, card.y + 8}, 10, hex(0xC9E8FF));
        text(r, status[i], {card.x + 12, card.y + 24}, 8, card_color[i]);
    }

    // --- footer -----------------------------------------------------------
    text(r, "CYBER HARNESS  //  IN-HOUSE UI FOUNDATION  //  RGBA8888  //  PREMULTIPLIED",
         {20, H - 26}, 9, hex(0x44677C));
}

struct Options {
    std::string offscreen;
    bool window = false;
    int frames = 300;
    int width = 1280;
    int height = 800;
    bool status = false;
};

void usage(const char* argv0) {
    std::printf(
        "usage: %s [--offscreen PATH] [--window] [--frames N] [--size WxH] [--status]\n"
        "  --offscreen PATH  render the dashboard to a binary PPM file\n"
        "  --window          open a real X11 window (requires DISPLAY)\n"
        "  --frames N        window frame budget (0 = until close, default 300)\n"
        "  --size WxH        surface/window size (default 1280x800)\n"
        "  --status          print backend capability status and exit\n",
        argv0);
}

bool parse_size(const std::string& s, int& w, int& h) {
    const std::size_t x = s.find('x');
    if (x == std::string::npos) return false;
    w = std::atoi(s.substr(0, x).c_str());
    h = std::atoi(s.substr(x + 1).c_str());
    return w > 0 && h > 0;
}

}  // namespace

int main(int argc, char** argv) {
    Options opt;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--offscreen" && i + 1 < argc) {
            opt.offscreen = argv[++i];
        } else if (arg == "--window") {
            opt.window = true;
        } else if (arg == "--frames" && i + 1 < argc) {
            opt.frames = std::atoi(argv[++i]);
        } else if (arg == "--size" && i + 1 < argc) {
            if (!parse_size(argv[++i], opt.width, opt.height)) {
                std::fprintf(stderr, "invalid --size (expected WxH)\n");
                return 2;
            }
        } else if (arg == "--status") {
            opt.status = true;
        } else if (arg == "--help" || arg == "-h") {
            usage(argv[0]);
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            usage(argv[0]);
            return 2;
        }
    }

    if (opt.status) {
        OffscreenBackend off;
        std::printf("offscreen: %s (%s)\n", off.status().available ? "available" : "unavailable",
                    off.status().detail.c_str());
        const char* reason = nullptr;
        const bool x11 = X11Backend::display_available(&reason);
        std::printf("x11: %s\n", x11 ? "available (display reachable)" : reason);
        for (BackendKind k : {BackendKind::Wayland, BackendKind::Win32, BackendKind::MacOS})
            std::printf("%s: %s\n", backend_name(k), nodata_backend(k).c_str());
        return 0;
    }

    if (!opt.offscreen.empty()) {
        Surface surf(opt.width, opt.height);
        surf.clear(hex(0x04060A));
        render_dashboard(surf);
        if (!surf.write_ppm(opt.offscreen)) {
            std::fprintf(stderr, "failed to write %s\n", opt.offscreen.c_str());
            return 1;
        }
        const std::vector<std::uint8_t> ppm = surf.to_ppm();
        const Sha256Digest digest = sha256(ppm.data(), ppm.size());
        std::printf("offscreen: %s\n", opt.offscreen.c_str());
        std::printf("size: %dx%d\n", opt.width, opt.height);
        std::printf("ppm_bytes: %zu\n", ppm.size());
        std::printf("sha256: %s\n", digest.hex().c_str());
    }

    if (opt.window) {
        X11Backend backend;
        const BackendStatus st = backend.status();
        if (!st.available) {
            std::fprintf(stderr, "window unavailable: %s\n", st.detail.c_str());
            return 1;
        }
        WindowDesc desc;
        desc.title = "cyberui // mission control";
        desc.width = opt.width;
        desc.height = opt.height;
        std::unique_ptr<Window> win = backend.open(desc);
        if (!win) {
            std::fprintf(stderr, "window unavailable: NODATA:x11-window-open-failed\n");
            return 1;
        }
        Surface surf(opt.width, opt.height);
        int frames_left = opt.frames;
        int presented = 0;
        while (!win->closed()) {
            bool dirty = true;
            for (const Event& e : win->poll_events()) {
                if (e.type == EventType::WindowClose) win->close();
                if (e.type == EventType::WindowResize) {
                    surf.resize(static_cast<int>(e.pos.x), static_cast<int>(e.pos.y));
                    dirty = true;
                }
                if (e.type == EventType::WindowExpose) dirty = true;
                if (e.type == EventType::KeyDown && e.key == Key::Escape) win->close();
            }
            if (win->closed()) break;
            if (dirty) {
                surf.clear(hex(0x04060A));
                render_dashboard(surf);
                win->present(surf);
                ++presented;
            }
            if (frames_left > 0) {
                if (--frames_left == 0) break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(16));
        }
        std::printf("window: closed after %d presented frames\n", presented);
    }

    if (opt.offscreen.empty() && !opt.window) usage(argv[0]);
    return 0;
}
