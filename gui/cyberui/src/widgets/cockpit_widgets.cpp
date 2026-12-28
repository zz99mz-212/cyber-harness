// cyberui - cockpit widgets, tokens.v1.json loader, damage-rect dirty
// rendering and the deterministic surface digest (Plan 30 §7.9.2 / §8.7 L6.5).
//
// Zero-allocation render path: the widgets draw with the span kernels and
// direct premultiplied-RGBA stores only. No std::vector, no Rasterizer (whose
// coverage buffers allocate), no std::string in cyberui_surface_render_dirty.
// Text is state-only in this raster layer (the host draws glyphs through the
// text subsystem); the widgets draw their chrome, geometry and state chips.
#include "cyberui/cyberui.h"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <string_view>

#include "cyberui/core/color.hpp"
#include "cyberui/core/types.hpp"
#include "cyberui/design/tokens.hpp"
#include "cyberui/raster/surface.hpp"
#include "cyberui/raster/span_ops.hpp"
#include "cyberui/util/sha256.hpp"

// The C ABI's surface handle is a one-field wrapper defined in c_api.cpp. The
// identical definition here is ODR-compatible (same token sequence) and keeps
// the widget layer on the stable C ABI.
struct CyberUISurface {
    cyberui::Surface surface;
};

namespace {

using cyberui::Color;
using cyberui::Rect;
using cyberui::f32;

constexpr int32_t kMaxWidgets = 64;
constexpr int32_t kMaxRailCards = 6;
constexpr int32_t kMaxInspectorRows = 6;
constexpr int32_t kRotorHistory = 96;
constexpr int32_t kOmniboxCap = 192;

// tokens.v1.json is a small design-token document; anything larger is not the
// SSOT and is rejected instead of being slurped into memory.
constexpr long kMaxTokensFileBytes = 1L << 20;

enum WidgetKind : uint8_t {
    kRail = 1,
    kDyson = 2,
    kRotor = 3,
    kOmnibox = 4,
    kHudDrawer = 5,
    kGlassBox = 6,
    kGlassPanel = 7,
};

// Glass-panel cell-damage bitset: 16 rows x 6 columns = 96 bits.
constexpr int32_t kPanelCellWords = 3;

// Source chips, in the order the cockpit uses them.
enum SourceState : uint8_t { kLive = 0, kStale = 1, kNoData = 2, kError = 3 };

struct RailCard {
    uint8_t collapsed = 0;
    uint8_t metric_count = 0;
    int32_t metrics[4] = {0, 0, 0, 0};
};

struct Widget {
    uint8_t kind = 0;
    uint8_t dirty = 1;
    uint8_t palette_open = 0;
    uint8_t drawer_target = 0;
    uint8_t drawer_fraction = 0;
    uint8_t selected_card = 0;
    uint8_t card_count = 0;
    uint8_t row_count = 0;
    int32_t x = 0, y = 0, w = 0, h = 0;
    uint32_t tick = 0;
    uint32_t accent = 0;
    float pr = 0.0f;
    float radii[12] = {};
    float pr_history[kRotorHistory] = {};
    uint8_t pr_count = 0;
    uint8_t pr_head = 0;
    uint8_t row_state[kMaxInspectorRows] = {};
    uint32_t row_value[kMaxInspectorRows] = {};
    RailCard cards[kMaxRailCards] = {};
    uint16_t text_len = 0;
    uint16_t caret = 0;
    char text[kOmniboxCap + 1] = {};
    // Glass-box inspector payload (kind == kGlassPanel) plus its per-cell
    // damage bitset. The panel is stored by value: fixed capacity, no heap.
    CyberUIPanel panel = {};
    uint32_t cell_dirty[kPanelCellWords] = {};
};

}  // namespace

// Opaque C handle. Members use TU-local helper types, which is fine for a
// non-template, non-inline class that never escapes this translation unit.
struct CyberUIScene {
    int32_t width = 0;
    int32_t height = 0;
    CyberUITokensV1 tokens {};
    char tokens_sha[65] = {};
    uint32_t tick = 0;
    int32_t focus = 0;
    int32_t count = 0;
    Widget widgets[kMaxWidgets] = {};
};

namespace {

/* ==========================================================================
 * Colour and raster helpers (premultiplied RGBA8888, no allocation).
 * ========================================================================== */

// The compiled baseline palette used before any SSOT document is loaded. It is
// not a fallback for a missing token: the loader in cyberui/design/tokens.hpp
// never substitutes a default for an absent or unknown name.
CyberUITokensV1 default_tokens() {
    CyberUITokensV1 t{};
    t.bg_canvas = 0x0B0F14FFu;
    t.bg_rail = 0x111722FFu;
    t.bg_card = 0x161E2CFFu;
    t.border_subtle = 0x243044FFu;
    t.text_primary = 0xE6EDF3FFu;
    t.text_muted = 0x8B949EFFu;
    t.accent_live = 0x00E5A0FFu;
    t.accent_nodata = 0xE3B341FFu;
    t.accent_red = 0xF85149FFu;
    t.accent_pulse = 0x58A6FFFFu;
    t.reduced_motion_ms = 0;
    t.question_pulse_hz = 2.0f;
    return t;
}

inline Color rgba(uint32_t packed) {
    return Color{static_cast<uint8_t>((packed >> 24) & 0xFFu),
                 static_cast<uint8_t>((packed >> 16) & 0xFFu),
                 static_cast<uint8_t>((packed >> 8) & 0xFFu),
                 static_cast<uint8_t>(packed & 0xFFu)};
}

inline Color rgba_alpha(uint32_t packed, uint8_t alpha) { return rgba(packed).with_alpha(alpha); }

inline uint32_t pack_rgba(Color c) {
    return static_cast<uint32_t>(c.r) | (static_cast<uint32_t>(c.g) << 8) |
           (static_cast<uint32_t>(c.b) << 16) | (static_cast<uint32_t>(c.a) << 24);
}

Rect clip_rect(const cyberui::Surface& s, Rect r) {
    const f32 x0 = std::max(0.0f, r.x);
    const f32 y0 = std::max(0.0f, r.y);
    const f32 x1 = std::min(static_cast<f32>(s.width()), r.right());
    const f32 y1 = std::min(static_cast<f32>(s.height()), r.bottom());
    if (x1 <= x0 || y1 <= y0) return {};
    return Rect{x0, y0, x1 - x0, y1 - y0};
}

// Straight-alpha source over premultiplied destination.
inline void blend_px(std::uint8_t* p, Color c) {
    if (c.a == 0) return;
    if (c.a == 255) {
        p[0] = c.r;
        p[1] = c.g;
        p[2] = c.b;
        p[3] = 255;
        return;
    }
    const std::uint32_t a = c.a;
    const std::uint32_t inv = 255u - a;
    p[0] = static_cast<std::uint8_t>(std::min<std::uint32_t>(
        255u, (static_cast<std::uint32_t>(c.r) * a + 127u) / 255u + (p[0] * inv + 127u) / 255u));
    p[1] = static_cast<std::uint8_t>(std::min<std::uint32_t>(
        255u, (static_cast<std::uint32_t>(c.g) * a + 127u) / 255u + (p[1] * inv + 127u) / 255u));
    p[2] = static_cast<std::uint8_t>(std::min<std::uint32_t>(
        255u, (static_cast<std::uint32_t>(c.b) * a + 127u) / 255u + (p[2] * inv + 127u) / 255u));
    p[3] = static_cast<std::uint8_t>(std::min<std::uint32_t>(255u, a + (p[3] * inv + 127u) / 255u));
}

void fill_rect(cyberui::Surface& s, Rect r, Color c) {
    const Rect cr = clip_rect(s, r);
    if (cr.empty()) return;
    const int x0 = static_cast<int>(cr.x);
    const int y0 = static_cast<int>(cr.y);
    const int x1 = static_cast<int>(cr.right());
    const int y1 = static_cast<int>(cr.bottom());
    if (c.a == 255) {
        const std::uint32_t px = pack_rgba(c);
        for (int y = y0; y < y1; ++y) {
            auto* row = reinterpret_cast<std::uint32_t*>(s.row(y));
            for (int x = x0; x < x1; ++x) row[x] = px;
        }
    } else {
        for (int y = y0; y < y1; ++y) {
            for (int x = x0; x < x1; ++x) blend_px(s.at(x, y), c);
        }
    }
}

void stroke_rect(cyberui::Surface& s, Rect r, Color c, int32_t t) {
    if (t <= 0) return;
    fill_rect(s, {r.x, r.y, r.w, static_cast<f32>(t)}, c);
    fill_rect(s, {r.x, r.bottom() - static_cast<f32>(t), r.w, static_cast<f32>(t)}, c);
    fill_rect(s, {r.x, r.y, static_cast<f32>(t), r.h}, c);
    fill_rect(s, {r.right() - static_cast<f32>(t), r.y, static_cast<f32>(t), r.h}, c);
}

inline void plot(cyberui::Surface& s, int x, int y, Color c) {
    if (x < 0 || y < 0 || x >= s.width() || y >= s.height()) return;
    blend_px(s.at(x, y), c);
}

void draw_line(cyberui::Surface& s, int x0, int y0, int x1, int y1, Color c) {
    int dx = std::abs(x1 - x0);
    int dy = -std::abs(y1 - y0);
    const int sx = x0 < x1 ? 1 : -1;
    const int sy = y0 < y1 ? 1 : -1;
    int err = dx + dy;
    for (;;) {
        plot(s, x0, y0, c);
        if (x0 == x1 && y0 == y1) break;
        const int e2 = 2 * err;
        if (e2 >= dy) {
            err += dy;
            x0 += sx;
        }
        if (e2 <= dx) {
            err += dx;
            y0 += sy;
        }
    }
}

// Parametric ellipse outline (deterministic, 96 segments).
void draw_ellipse(cyberui::Surface& s, float cx, float cy, float rx, float ry, Color c) {
    constexpr int kSegments = 96;
    constexpr float kTau = 6.28318530718f;
    int px = static_cast<int>(cx + rx);
    int py = static_cast<int>(cy);
    for (int i = 1; i <= kSegments; ++i) {
        const float t = kTau * static_cast<float>(i) / static_cast<float>(kSegments);
        const int nx = static_cast<int>(cx + rx * std::cos(t));
        const int ny = static_cast<int>(cy + ry * std::sin(t));
        draw_line(s, px, py, nx, ny, c);
        px = nx;
        py = ny;
    }
}

// Filled diamond (used for Dyson lane nodes).
void fill_diamond(cyberui::Surface& s, int cx, int cy, int radius, Color c) {
    for (int dy = -radius; dy <= radius; ++dy) {
        const int span = radius - std::abs(dy);
        for (int dx = -span; dx <= span; ++dx) plot(s, cx + dx, cy + dy, c);
    }
}

// 3x5 block glyph substitute: a text run rendered as height-coded bars. The
// exact string stays in the widget state; this raster layer only proves the
// run's length and per-character identity.
void draw_text_run(cyberui::Surface& s, int x, int y, int row_h, const char* text,
                   std::uint16_t len, std::uint16_t caret, Color c) {
    constexpr int kCell = 5;
    for (std::uint16_t i = 0; i < len; ++i) {
        const unsigned char ch = static_cast<unsigned char>(text[i]);
        const int h = 2 + static_cast<int>(ch % 5u) * (row_h - 2) / 4;
        const int cx = x + static_cast<int>(i) * kCell;
        fill_rect(s, {static_cast<f32>(cx), static_cast<f32>(y + row_h - h), 3.0f,
                      static_cast<f32>(h)},
                  c);
    }
    const int caret_x = x + static_cast<int>(caret) * kCell;
    fill_rect(s, {static_cast<f32>(caret_x), static_cast<f32>(y), 1.0f, static_cast<f32>(row_h)}, c);
}

/* ==========================================================================
 * Rotor 12-D math: Jacobi eigenvalues -> participation ratio.
 * ========================================================================== */

float participation_ratio_12(const float in[144]) {
    float a[12][12];
    for (int r = 0; r < 12; ++r) {
        for (int c = 0; c < 12; ++c) {
            a[r][c] = 0.5f * (in[r * 12 + c] + in[c * 12 + r]);
        }
    }
    for (int sweep = 0; sweep < 24; ++sweep) {
        float off = 0.0f;
        for (int r = 0; r < 12; ++r) {
            for (int c = r + 1; c < 12; ++c) off += a[r][c] * a[r][c];
        }
        if (off < 1e-10f) break;
        for (int p = 0; p < 11; ++p) {
            for (int q = p + 1; q < 12; ++q) {
                if (std::fabs(a[p][q]) < 1e-12f) continue;
                const float theta = (a[q][q] - a[p][p]) / (2.0f * a[p][q]);
                const float sign = theta >= 0.0f ? 1.0f : -1.0f;
                const float t = sign / (std::fabs(theta) + std::sqrt(theta * theta + 1.0f));
                const float cs = 1.0f / std::sqrt(t * t + 1.0f);
                const float sn = t * cs;
                for (int k = 0; k < 12; ++k) {
                    const float akp = a[k][p];
                    const float akq = a[k][q];
                    a[k][p] = cs * akp - sn * akq;
                    a[k][q] = sn * akp + cs * akq;
                }
                for (int k = 0; k < 12; ++k) {
                    const float apk = a[p][k];
                    const float aqk = a[q][k];
                    a[p][k] = cs * apk - sn * aqk;
                    a[q][k] = sn * apk + cs * aqk;
                }
            }
        }
    }
    float trace = 0.0f;
    float sum_sq = 0.0f;
    for (int i = 0; i < 12; ++i) {
        const float lambda = std::max(0.0f, a[i][i]);
        trace += lambda;
        sum_sq += lambda * lambda;
    }
    if (sum_sq <= 0.0f) return 0.0f;
    return std::clamp(trace * trace / sum_sq, 0.0f, 12.0f);
}

/* ==========================================================================
 * tokens.v1.json loader (minimal, dependency-free, setup-time only).
 * ========================================================================== */

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Reads a whole file into `out`, refusing anything beyond the documented
// bound. Setup-time only: the render path never calls this.
int read_tokens_file(const char* path, std::string* out) {
    std::FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return CYBERUI_EIO;
    if (std::fseek(f, 0, SEEK_END) != 0) {
        std::fclose(f);
        return CYBERUI_EIO;
    }
    const long size = std::ftell(f);
    if (size < 0 || std::fseek(f, 0, SEEK_SET) != 0) {
        std::fclose(f);
        return CYBERUI_EIO;
    }
    if (size > kMaxTokensFileBytes) {
        std::fclose(f);
        return CYBERUI_ELIMIT;
    }
    out->assign(static_cast<std::size_t>(size), '\0');
    const std::size_t read = std::fread(out->data(), 1, out->size(), f);
    std::fclose(f);
    if (read != out->size()) return CYBERUI_EIO;
    return CYBERUI_OK;
}

// Projects a parsed, audited TokenSet onto the flat dark-theme C ABI struct.
// The ABI struct has no theme field, so only Theme::Dark is convertible; a set
// that failed its self-audit is never projected (the caller keeps its old
// tokens instead of receiving compiled defaults).
int tokens_to_abi(const cyberui::design::TokenSet& set, CyberUITokensV1* out) {
    if (out == nullptr || !set.ok() || set.theme != cyberui::design::Theme::Dark) {
        return CYBERUI_ESCHEMA;
    }
    CyberUITokensV1 t{};
    struct ColorKey {
        const char* name;
        uint32_t* dst;
    };
    const ColorKey keys[] = {
        {"bg.canvas", &t.bg_canvas},       {"bg.rail", &t.bg_rail},
        {"bg.card", &t.bg_card},           {"border.subtle", &t.border_subtle},
        {"text.primary", &t.text_primary}, {"text.muted", &t.text_muted},
        {"accent.live", &t.accent_live},   {"accent.nodata", &t.accent_nodata},
        {"accent.red", &t.accent_red},     {"accent.pulse", &t.accent_pulse},
    };
    for (const ColorKey& k : keys) {
        const char* nodata = nullptr;
        if (!cyberui::design::color(set, k.name, k.dst, &nodata)) return CYBERUI_ESCHEMA;
    }
    if (!set.has_reduced_motion || !set.has_question_pulse) return CYBERUI_ESCHEMA;
    t.reduced_motion_ms = set.reduced_motion_ms;
    t.question_pulse_hz = set.question_pulse_hz;
    *out = t;  // assigned only after every token resolved
    return CYBERUI_OK;
}

/* ==========================================================================
 * Widget renderers.
 * ========================================================================== */

Color state_color(const CyberUITokensV1& t, uint8_t state) {
    switch (state) {
        case kLive: return rgba(t.accent_live);
        case kStale: return rgba(t.accent_nodata);
        case kNoData: return rgba_alpha(t.accent_nodata, 160);
        default: return rgba(t.accent_red);
    }
}

void draw_chevron(cyberui::Surface& s, int x, int y, bool open, Color c) {
    if (open) {
        for (int i = 0; i < 4; ++i) fill_rect(s, {static_cast<f32>(x + i), static_cast<f32>(y + i), 6.0f - 2.0f * static_cast<f32>(i), 1.0f}, c);
    } else {
        for (int i = 0; i < 4; ++i) fill_rect(s, {static_cast<f32>(x + i), static_cast<f32>(y + 3 - i), 1.0f, 6.0f - 2.0f * static_cast<f32>(i)}, c);
    }
}

void render_rail(cyberui::Surface& s, const Widget& w, const CyberUITokensV1& t) {
    const Rect box{static_cast<f32>(w.x), static_cast<f32>(w.y), static_cast<f32>(w.w),
                   static_cast<f32>(w.h)};
    fill_rect(s, box, rgba(t.bg_rail));
    stroke_rect(s, box, rgba(t.border_subtle), 1);
    fill_rect(s, {box.x, box.y, box.w, 22.0f}, rgba(t.bg_card));
    fill_rect(s, {box.x, box.y, 4.0f, 22.0f}, rgba(t.accent_pulse));
    // Header title block.
    fill_rect(s, {box.x + 10.0f, box.y + 8.0f, 92.0f, 6.0f}, rgba(t.text_primary));

    float y = box.y + 28.0f;
    for (int i = 0; i < w.card_count && i < kMaxRailCards; ++i) {
        const RailCard& card = w.cards[i];
        const bool selected = static_cast<int>(w.selected_card) == i;
        const float card_h =
            card.collapsed ? 18.0f : 18.0f + 8.0f * static_cast<float>(card.metric_count);
        const Rect card_box{box.x + 6.0f, y, box.w - 12.0f, card_h};
        fill_rect(s, card_box, rgba(t.bg_card));
        stroke_rect(s, card_box, selected ? rgba(t.accent_pulse) : rgba(t.border_subtle),
                    selected ? 2 : 1);
        fill_rect(s, {card_box.x + 4.0f, card_box.y + 4.0f, 46.0f, 5.0f}, rgba(t.text_muted));
        draw_chevron(s, static_cast<int>(card_box.right()) - 12,
                     static_cast<int>(card_box.y) + 6, card.collapsed == 0, rgba(t.text_muted));
        if (!card.collapsed) {
            for (int m = 0; m < card.metric_count; ++m) {
                const float my = card_box.y + 22.0f + 8.0f * static_cast<float>(m);
                const float track_w = card_box.w - 16.0f;
                fill_rect(s, {card_box.x + 8.0f, my, track_w, 4.0f},
                          rgba_alpha(t.border_subtle, 220));
                const int32_t v = std::clamp(card.metrics[m], 0, 100);
                fill_rect(s,
                          {card_box.x + 8.0f, my, track_w * static_cast<float>(v) / 100.0f, 4.0f},
                          m == 0 ? rgba(t.accent_live)
                                 : (m == 1 ? rgba(t.accent_pulse) : rgba(t.accent_nodata)));
            }
        }
        y += card_h + 6.0f;
    }
}

void render_dyson(cyberui::Surface& s, const Widget& w, const CyberUITokensV1& t) {
    const Rect box{static_cast<f32>(w.x), static_cast<f32>(w.y), static_cast<f32>(w.w),
                   static_cast<f32>(w.h)};
    fill_rect(s, box, rgba(t.bg_canvas));
    stroke_rect(s, box, rgba(t.border_subtle), 1);
    const float cx = box.center().x;
    const float cy = box.center().y;
    const float radius = std::min(box.w, box.h) * 0.42f;

    for (int i = 1; i <= 3; ++i) {
        draw_ellipse(s, cx, cy, radius * static_cast<float>(i) / 3.0f,
                     radius * static_cast<float>(i) / 3.3f, rgba_alpha(t.border_subtle, 210));
    }
    draw_ellipse(s, cx, cy, radius, radius * 0.32f, rgba_alpha(t.accent_pulse, 120));

    constexpr int kLanes = 8;
    constexpr float kTau = 6.28318530718f;
    const float pulse = static_cast<float>(w.tick % 16u) / 16.0f;
    for (int lane = 0; lane < kLanes; ++lane) {
        const float angle = kTau * static_cast<float>(lane) / static_cast<float>(kLanes);
        const float lane_radius = radius * (0.45f + 0.1f * static_cast<float>(lane % 3));
        const int nx = static_cast<int>(cx + lane_radius * std::cos(angle));
        const int ny = static_cast<int>(cy + lane_radius * std::sin(angle) * 0.5f);
        draw_line(s, static_cast<int>(cx), static_cast<int>(cy), nx, ny,
                  rgba_alpha(t.border_subtle, 180));
        const bool active = (static_cast<std::uint32_t>(lane) + w.tick) % 3u == 0u;
        const Color node = active ? rgba(t.accent_live) : rgba(t.accent_pulse);
        fill_diamond(s, nx, ny, 4, node);
        if (active) {
            fill_diamond(s, nx, ny, 4 + static_cast<int>(pulse * 4.0f),
                         rgba_alpha(t.accent_live, 90));
        }
    }
    fill_rect(s, {cx - 3.0f, cy - 3.0f, 6.0f, 6.0f}, rgba(t.accent_nodata));
}

void render_rotor(cyberui::Surface& s, const Widget& w, const CyberUITokensV1& t) {
    const Rect box{static_cast<f32>(w.x), static_cast<f32>(w.y), static_cast<f32>(w.w),
                   static_cast<f32>(w.h)};
    fill_rect(s, box, rgba(t.bg_card));
    stroke_rect(s, box, rgba(t.border_subtle), 1);

    const float radar_h = std::max(24.0f, box.h * 0.62f);
    const float cx = box.x + radar_h * 0.5f + 8.0f;
    const float cy = box.y + radar_h * 0.5f + 6.0f;
    const float radius = radar_h * 0.42f;
    constexpr float kTau = 6.28318530718f;

    float max_r = 0.001f;
    for (float r : w.radii) max_r = std::max(max_r, r);
    int px[12];
    int py[12];
    for (int i = 0; i < 12; ++i) {
        const float angle = -1.5707963268f + kTau * static_cast<float>(i) / 12.0f;
        draw_line(s, static_cast<int>(cx), static_cast<int>(cy),
                  static_cast<int>(cx + radius * std::cos(angle)),
                  static_cast<int>(cy + radius * std::sin(angle)),
                  rgba_alpha(t.border_subtle, 160));
        const float r = radius * std::clamp(w.radii[i] / max_r, 0.05f, 1.0f);
        px[i] = static_cast<int>(cx + r * std::cos(angle));
        py[i] = static_cast<int>(cy + r * std::sin(angle));
    }
    for (int i = 0; i < 12; ++i) {
        const int j = (i + 1) % 12;
        draw_line(s, px[i], py[i], px[j], py[j], rgba(t.accent_live));
        plot(s, px[i], py[i], rgba(t.accent_pulse));
    }
    draw_ellipse(s, cx, cy, radius, radius, rgba_alpha(t.border_subtle, 120));

    // Participation-ratio sparkline (96-frame parallel-coords history).
    const Rect strip{box.x + 8.0f, box.y + radar_h + 4.0f, box.w - 16.0f,
                     std::max(8.0f, box.h - radar_h - 12.0f)};
    fill_rect(s, strip, rgba_alpha(t.bg_canvas, 200));
    stroke_rect(s, strip, rgba_alpha(t.border_subtle, 180), 1);
    const int samples = std::min<int>(w.pr_count, kRotorHistory);
    int prev_x = 0;
    int prev_y = 0;
    for (int i = 0; i < samples; ++i) {
        const int idx = (static_cast<int>(w.pr_head) - samples + i + kRotorHistory) % kRotorHistory;
        const float v = std::clamp(w.pr_history[idx] / 12.0f, 0.0f, 1.0f);
        const int x = static_cast<int>(strip.x + 2.0f +
                                       (strip.w - 4.0f) * static_cast<float>(i) /
                                           static_cast<float>(kRotorHistory - 1));
        const int y = static_cast<int>(strip.bottom() - 2.0f - v * (strip.h - 4.0f));
        if (i > 0) draw_line(s, prev_x, prev_y, x, y, rgba(t.accent_pulse));
        prev_x = x;
        prev_y = y;
    }
    // PR gauge: 0..12 mapped across the strip's top edge.
    const float pr_x = strip.x + 2.0f + (strip.w - 4.0f) * std::clamp(w.pr / 12.0f, 0.0f, 1.0f);
    fill_rect(s, {pr_x - 1.0f, strip.y, 3.0f, strip.h}, rgba_alpha(t.accent_nodata, 200));
}

void render_omnibox(cyberui::Surface& s, const Widget& w, const CyberUITokensV1& t) {
    const Rect box{static_cast<f32>(w.x), static_cast<f32>(w.y), static_cast<f32>(w.w),
                   static_cast<f32>(w.h)};
    fill_rect(s, box, rgba(t.bg_card));
    stroke_rect(s, box, w.palette_open ? rgba(t.accent_pulse) : rgba(t.border_subtle), 1);

    const std::string_view input(w.text, w.text_len);
    uint32_t intent = t.text_muted;
    if (!input.empty() && input[0] == '/') intent = t.accent_pulse;
    else if (!input.empty() && input[0] == '@') intent = t.accent_live;
    else if (input.rfind("path:", 0) == 0) intent = t.accent_nodata;
    else if (input.rfind("receipt:", 0) == 0) intent = t.accent_red;

    fill_rect(s, {box.x + 6.0f, box.y + 6.0f, 12.0f, box.h - 12.0f}, rgba(intent));
    draw_text_run(s, static_cast<int>(box.x) + 24, static_cast<int>(box.y) + 5,
                  static_cast<int>(box.h) - 10, w.text, w.text_len, w.caret,
                  rgba(t.text_primary));

    if (w.palette_open) {
        const float palette_h = 68.0f;
        const Rect palette{box.x + 6.0f, box.y - palette_h - 4.0f, box.w - 12.0f, palette_h};
        fill_rect(s, palette, rgba_alpha(t.bg_rail, 235));
        stroke_rect(s, palette, rgba(t.accent_pulse), 1);
        for (int i = 0; i < 4; ++i) {
            fill_rect(s, {palette.x + 6.0f, palette.y + 8.0f + 16.0f * static_cast<float>(i),
                          10.0f, 8.0f},
                      rgba(i == 0 ? t.accent_live : t.text_muted));
            fill_rect(s, {palette.x + 22.0f, palette.y + 9.0f + 16.0f * static_cast<float>(i),
                          palette.w * (0.35f + 0.1f * static_cast<float>(i)), 5.0f},
                      rgba_alpha(t.text_muted, 200));
        }
    }
}

void render_hud(cyberui::Surface& s, const Widget& w, const CyberUITokensV1& t) {
    const Rect box{static_cast<f32>(w.x), static_cast<f32>(w.y), static_cast<f32>(w.w),
                   static_cast<f32>(w.h)};
    const float visible = box.h * static_cast<float>(w.drawer_fraction) / 255.0f;
    if (visible <= 0.0f) return;
    const Rect drawer{box.x, box.bottom() - visible, box.w, visible};
    fill_rect(s, drawer, rgba_alpha(t.bg_card, 230));
    fill_rect(s, {drawer.x, drawer.y, drawer.w, 2.0f}, rgba(t.accent_pulse));
    const int rows = std::min(3, static_cast<int>(visible) / 14);
    for (int i = 0; i < rows; ++i) {
        const float ry = drawer.y + 8.0f + 14.0f * static_cast<float>(i);
        fill_rect(s, {drawer.x + 8.0f, ry, 8.0f, 8.0f},
                  rgba(i == 0 ? t.accent_live : t.accent_nodata));
        fill_rect(s, {drawer.x + 22.0f, ry + 1.0f,
                      (drawer.w - 32.0f) * (0.3f + 0.2f * static_cast<float>(i)), 6.0f},
                  rgba_alpha(t.text_muted, 210));
    }
}

void render_glass_box(cyberui::Surface& s, const Widget& w, const CyberUITokensV1& t) {
    const Rect box{static_cast<f32>(w.x), static_cast<f32>(w.y), static_cast<f32>(w.w),
                   static_cast<f32>(w.h)};
    fill_rect(s, box, rgba(t.bg_rail));
    stroke_rect(s, box, rgba(t.border_subtle), 1);

    bool ungrounded = false;
    for (int i = 0; i < w.row_count && i < kMaxInspectorRows; ++i) {
        const float ry = box.y + 6.0f + 9.0f * static_cast<float>(i);
        fill_rect(s, {box.x + 6.0f, ry, 6.0f, 6.0f}, state_color(t, w.row_state[i]));
        fill_rect(s, {box.x + 16.0f, ry + 1.0f, 40.0f, 4.0f}, rgba_alpha(t.text_muted, 220));
        const float bar_w = std::min(box.w * 0.4f, static_cast<float>(w.row_value[i]) * 0.5f);
        fill_rect(s, {box.x + 62.0f, ry + 1.0f, bar_w, 4.0f}, state_color(t, w.row_state[i]));
        if (w.row_state[i] != kLive) ungrounded = true;
    }
    if (ungrounded) {
        const Rect badge{box.right() - 86.0f, box.y + 4.0f, 82.0f, 12.0f};
        stroke_rect(s, badge, rgba(t.accent_red), 1);
        fill_rect(s, {badge.x + 3.0f, badge.y + 4.0f, 76.0f, 4.0f}, rgba(t.accent_red));
    }
}

/* ==========================================================================
 * Glass-box inspectors (Plan 31 L13.4): fixed-capacity, file-backed panels.
 * ========================================================================== */

constexpr int32_t kPanelHeaderH = 22;
constexpr int32_t kPanelRowH = 10;
constexpr int32_t kPanelPad = 3;

// A bounded JSON tree in caller storage: no heap, recursion capped at
// kJsonMaxDepth, every string pointing into the caller's document buffer.
constexpr int32_t kJsonMaxNodes = 1024;
constexpr int32_t kJsonMaxDepth = 32;

enum JsonKind : uint8_t {
    kJsonNull = 0,
    kJsonBool,
    kJsonNumber,
    kJsonString,
    kJsonArray,
    kJsonObject
};

struct JsonNode {
    uint8_t kind = kJsonNull;
    uint8_t boolean = 0;
    uint16_t reserved = 0;
    const char* text = nullptr;  // string contents (still escaped) or number raw
    uint32_t len = 0;
    int32_t first_child = -1;
    int32_t last_child = -1;
    int32_t next_sibling = -1;
    const char* key = nullptr;
    uint32_t key_len = 0;
};

struct JsonDoc {
    JsonNode nodes[kJsonMaxNodes];
    int32_t count = 0;
};

struct JsonParser {
    const char* p = nullptr;
    const char* end = nullptr;
    JsonDoc* doc = nullptr;
    int depth = 0;

    void skip_ws() {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p;
    }

    int32_t add(uint8_t kind, const char* key, uint32_t key_len) {
        if (doc->count >= kJsonMaxNodes) return -1;
        const int32_t index = doc->count++;
        JsonNode& node = doc->nodes[index];
        node = JsonNode{};
        node.kind = kind;
        node.key = key;
        node.key_len = key_len;
        return index;
    }

    void attach(int32_t parent, int32_t child) {
        if (parent < 0) return;
        JsonNode& node = doc->nodes[parent];
        if (node.last_child >= 0) {
            doc->nodes[node.last_child].next_sibling = child;
        } else {
            node.first_child = child;
        }
        node.last_child = child;
    }

    bool literal(const char* lit) {
        const std::size_t n = std::strlen(lit);
        if (static_cast<std::size_t>(end - p) < n || std::memcmp(p, lit, n) != 0) return false;
        p += n;
        return true;
    }

    bool string(const char** out, uint32_t* out_len) {
        if (p >= end || *p != '"') return false;
        ++p;
        const char* start = p;
        while (p < end) {
            const char c = *p;
            if (c == '\\') {
                p += 2;
                continue;
            }
            if (c == '"') {
                *out = start;
                *out_len = static_cast<uint32_t>(p - start);
                ++p;
                return true;
            }
            ++p;
        }
        return false;
    }

    bool number(const char** out, uint32_t* out_len) {
        const char* start = p;
        if (p < end && *p == '-') ++p;
        if (p >= end) return false;
        if (*p == '0') {
            ++p;
        } else if (*p >= '1' && *p <= '9') {
            while (p < end && *p >= '0' && *p <= '9') ++p;
        } else {
            return false;
        }
        if (p < end && *p == '.') {
            ++p;
            if (p >= end || *p < '0' || *p > '9') return false;
            while (p < end && *p >= '0' && *p <= '9') ++p;
        }
        if (p < end && (*p == 'e' || *p == 'E')) {
            ++p;
            if (p < end && (*p == '+' || *p == '-')) ++p;
            if (p >= end || *p < '0' || *p > '9') return false;
            while (p < end && *p >= '0' && *p <= '9') ++p;
        }
        *out = start;
        *out_len = static_cast<uint32_t>(p - start);
        return true;
    }

    bool value(int32_t parent, const char* key, uint32_t key_len) {
        skip_ws();
        if (p >= end) return false;
        const char c = *p;
        if (c == '{' || c == '[') {
            if (depth >= kJsonMaxDepth) return false;
            ++depth;
            const bool is_object = c == '{';
            const int32_t node = add(is_object ? kJsonObject : kJsonArray, key, key_len);
            if (node < 0) return false;
            attach(parent, node);
            ++p;
            skip_ws();
            if (p < end && *p == (is_object ? '}' : ']')) {
                ++p;
                --depth;
                return true;
            }
            for (;;) {
                if (is_object) {
                    skip_ws();
                    const char* member_key = nullptr;
                    uint32_t member_key_len = 0;
                    if (!string(&member_key, &member_key_len)) return false;
                    skip_ws();
                    if (p >= end || *p != ':') return false;
                    ++p;
                    if (!value(node, member_key, member_key_len)) return false;
                } else if (!value(node, nullptr, 0)) {
                    return false;
                }
                skip_ws();
                if (p >= end) return false;
                if (*p == ',') {
                    ++p;
                    continue;
                }
                if (*p == (is_object ? '}' : ']')) {
                    ++p;
                    --depth;
                    return true;
                }
                return false;
            }
        }
        if (c == '"') {
            const char* text = nullptr;
            uint32_t len = 0;
            if (!string(&text, &len)) return false;
            const int32_t node = add(kJsonString, key, key_len);
            if (node < 0) return false;
            doc->nodes[node].text = text;
            doc->nodes[node].len = len;
            attach(parent, node);
            return true;
        }
        if (c == 't' || c == 'f' || c == 'n') {
            const char* lit = c == 't' ? "true" : (c == 'f' ? "false" : "null");
            if (!literal(lit)) return false;
            const int32_t node = add(c == 'n' ? kJsonNull : kJsonBool, key, key_len);
            if (node < 0) return false;
            doc->nodes[node].boolean = static_cast<uint8_t>(c == 't' ? 1 : 0);
            attach(parent, node);
            return true;
        }
        const char* num = nullptr;
        uint32_t len = 0;
        if (!number(&num, &len)) return false;
        const int32_t node = add(kJsonNumber, key, key_len);
        if (node < 0) return false;
        doc->nodes[node].text = num;
        doc->nodes[node].len = len;
        attach(parent, node);
        return true;
    }
};

bool json_parse(const char* text, std::size_t len, JsonDoc* doc) {
    doc->count = 0;
    JsonParser parser;
    parser.p = text;
    parser.end = text + len;
    parser.doc = doc;
    if (!parser.value(-1, nullptr, 0)) return false;
    parser.skip_ws();
    return parser.p == parser.end;
}

const JsonNode* json_member(const JsonDoc& doc, const JsonNode* object, const char* key) {
    if (object == nullptr || object->kind != kJsonObject) return nullptr;
    const std::size_t key_len = std::strlen(key);
    for (int32_t c = object->first_child; c >= 0; c = doc.nodes[c].next_sibling) {
        const JsonNode& child = doc.nodes[c];
        if (child.key_len == key_len && std::memcmp(child.key, key, key_len) == 0) return &child;
    }
    return nullptr;
}

int32_t json_array_size(const JsonDoc& doc, const JsonNode* array) {
    if (array == nullptr || array->kind != kJsonArray) return 0;
    int32_t n = 0;
    for (int32_t c = array->first_child; c >= 0; c = doc.nodes[c].next_sibling) ++n;
    return n;
}

const JsonNode* json_array_at(const JsonDoc& doc, const JsonNode* array, int32_t index) {
    if (array == nullptr || array->kind != kJsonArray || index < 0) return nullptr;
    int32_t i = 0;
    for (int32_t c = array->first_child; c >= 0; c = doc.nodes[c].next_sibling, ++i) {
        if (i == index) return &doc.nodes[c];
    }
    return nullptr;
}

void copy_span(char* dst, std::size_t cap, const char* src, std::size_t len) {
    if (dst == nullptr || cap == 0) return;
    std::size_t out = 0;
    for (; out + 1 < cap && out < len && src != nullptr; ++out) dst[out] = src[out];
    dst[out] = '\0';
}

void copy_literal(char* dst, std::size_t cap, const char* text) {
    copy_span(dst, cap, text, text != nullptr ? std::strlen(text) : 0);
}

// Copies a JSON scalar into a fixed buffer: strings are unescaped, numbers keep
// their raw spelling, booleans become true/false. A non-scalar (or absent)
// value is the caller's typed fallback, never a plausible-looking zero.
void json_copy_value(char* dst, std::size_t cap, const JsonNode* node, const char* fallback) {
    if (dst == nullptr || cap == 0) return;
    if (node == nullptr) {
        copy_literal(dst, cap, fallback);
        return;
    }
    switch (node->kind) {
        case kJsonString: {
            std::size_t out = 0;
            for (uint32_t i = 0; i < node->len && out + 1 < cap; ++i) {
                char c = node->text[i];
                if (c == '\\' && i + 1 < node->len) {
                    ++i;
                    c = node->text[i];
                    switch (c) {
                        case 'n': c = '\n'; break;
                        case 't': c = '\t'; break;
                        case 'r': c = '\r'; break;
                        case 'b': c = '\b'; break;
                        case 'f': c = '\f'; break;
                        case 'u': {
                            uint32_t cp = 0;
                            uint32_t j = i + 1;
                            for (; j < i + 5 && j < node->len; ++j) {
                                const int d = hex_digit(node->text[j]);
                                if (d < 0) break;
                                cp = (cp << 4) | static_cast<uint32_t>(d);
                            }
                            if (j == i + 5) {
                                c = cp < 0x80u ? static_cast<char>(cp) : '?';
                                i = j - 1;
                            } else {
                                c = '?';
                            }
                            break;
                        }
                        default: break;  // \" \\ \/ keep the escaped byte
                    }
                }
                dst[out++] = c;
            }
            dst[out] = '\0';
            break;
        }
        case kJsonNumber: copy_span(dst, cap, node->text, node->len); break;
        case kJsonBool: copy_literal(dst, cap, node->boolean != 0 ? "true" : "false"); break;
        case kJsonNull: copy_literal(dst, cap, "null"); break;
        default: copy_literal(dst, cap, fallback); break;
    }
}

void json_copy_nonempty(char* dst, std::size_t cap, const JsonNode* node, const char* fallback) {
    json_copy_value(dst, cap, node, fallback);
    if (dst[0] == '\0') copy_literal(dst, cap, fallback);
}

// Mirrors the Avalonia glass-box readers' Field()/FieldString() semantics: a
// string stays as written (an empty string is empty, not a fallback), a number
// keeps its raw spelling, a boolean is true/false, and an absent/null/non-scalar
// value is the caller's typed fallback.
void json_copy_field(char* dst, std::size_t cap, const JsonNode* node, const char* fallback) {
    if (node != nullptr && node->kind == kJsonNull) {
        copy_literal(dst, cap, fallback);
        return;
    }
    json_copy_value(dst, cap, node, fallback);
}

// Bounded text assembly into a fixed buffer (truncating, always NUL-terminated).
struct TextBuilder {
    char* dst;
    std::size_t cap;
    std::size_t pos = 0;

    TextBuilder(char* out, std::size_t capacity) : dst(out), cap(capacity) {
        if (dst != nullptr && cap > 0) dst[0] = '\0';
    }
    void add(const char* text) { add(text, text != nullptr ? std::strlen(text) : 0); }
    void add(const char* text, std::size_t len) {
        if (dst == nullptr || cap == 0 || text == nullptr) return;
        for (std::size_t i = 0; i < len && pos + 1 < cap; ++i) dst[pos++] = text[i];
        dst[pos] = '\0';
    }
    void add_int(long long value) {
        char buf[24];
        const int n = std::snprintf(buf, sizeof buf, "%lld", value);
        if (n > 0) add(buf, static_cast<std::size_t>(n));
    }
    void add_member(const JsonDoc& doc, const JsonNode* object, const char* key,
                    const char* fallback) {
        const JsonNode* node = json_member(doc, object, key);
        if (node == nullptr) {
            add(fallback);
            return;
        }
        char scratch[64];
        json_copy_value(scratch, sizeof scratch, node, fallback);
        add(scratch);
    }
};

enum ReadOutcome : uint8_t { kReadOk = 0, kReadAbsent, kReadTooLarge, kReadError };

// Setup-time bounded read. The render path never calls this.
ReadOutcome read_panel_text(const char* path, std::string* out) {
    out->clear();
    if (path == nullptr || path[0] == '\0') return kReadAbsent;
    std::FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return errno == ENOENT ? kReadAbsent : kReadError;
    if (std::fseek(f, 0, SEEK_END) != 0) {
        std::fclose(f);
        return kReadError;
    }
    const long size = std::ftell(f);
    if (size < 0 || std::fseek(f, 0, SEEK_SET) != 0) {
        std::fclose(f);
        return kReadError;
    }
    if (size > CYBERUI_PANEL_MAX_FILE_BYTES) {
        std::fclose(f);
        return kReadTooLarge;
    }
    out->assign(static_cast<std::size_t>(size), '\0');
    const std::size_t got = std::fread(out->data(), 1, out->size(), f);
    std::fclose(f);
    return got == out->size() ? kReadOk : kReadError;
}

const char* read_token(ReadOutcome outcome) {
    switch (outcome) {
        case kReadAbsent: return "NODATA:file-absent";
        case kReadTooLarge: return "NODATA:file-too-large";
        case kReadError: return "ERROR:read-failed";
        default: return "LIVE";
    }
}

uint32_t panel_state_from_token(const char* token) {
    if (std::strncmp(token, "LIVE", 4) == 0) return CYBERUI_PANEL_LIVE;
    if (std::strncmp(token, "ERROR", 5) == 0) return CYBERUI_PANEL_ERROR;
    return CYBERUI_PANEL_NODATA;
}

void panel_init(CyberUIPanel* panel, uint32_t kind) {
    std::memset(panel, 0, sizeof *panel);
    panel->kind = kind;
    panel->state = CYBERUI_PANEL_NODATA;
}

void panel_set_chip(CyberUIPanel* panel, const char* token, const char* path) {
    TextBuilder b(panel->chip, sizeof panel->chip);
    b.add(token);
    b.add(" \xC2\xB7 ");
    b.add(path != nullptr ? path : "");
    panel->state = panel_state_from_token(token);
}

void panel_set_summary(CyberUIPanel* panel, const char* text) {
    copy_literal(panel->summary, sizeof panel->summary, text);
}

void panel_set_empty(CyberUIPanel* panel, const char* text) {
    copy_literal(panel->empty_text, sizeof panel->empty_text, text);
}

// One NODATA/ERROR panel: a typed chip, an empty row set and a typed summary.
void panel_set_source_failure(CyberUIPanel* panel, const char* token, const char* path) {
    panel_set_chip(panel, token, path);
    panel_set_summary(panel, token);
    panel_set_empty(panel, "NODATA:no-rows");
}

const char* gate_status_from_receipt(const char* receipt_path, const char* gate_id, char* dst,
                                    std::size_t cap) {
    copy_literal(dst, cap, "NODATA:certify-receipt-absent");
    std::string text;
    if (read_panel_text(receipt_path, &text) != kReadOk) return dst;
    JsonDoc doc;
    if (!json_parse(text.data(), text.size(), &doc) || doc.count == 0 ||
        doc.nodes[0].kind != kJsonObject) {
        copy_literal(dst, cap, "NODATA:certify-receipt-parse-error");
        return dst;
    }
    const JsonNode* gates = json_member(doc, &doc.nodes[0], "gates");
    if (gates == nullptr || gates->kind != kJsonArray) return dst;
    const std::size_t gate_len = std::strlen(gate_id);
    for (int32_t i = 0;; ++i) {
        const JsonNode* gate = json_array_at(doc, gates, i);
        if (gate == nullptr) break;
        const JsonNode* id = json_member(doc, gate, "id");
        if (id == nullptr || id->kind != kJsonString || id->len != gate_len ||
            std::memcmp(id->text, gate_id, gate_len) != 0) {
            continue;
        }
        json_copy_value(dst, cap, json_member(doc, gate, "status"), "NODATA:gate-status-absent");
        return dst;
    }
    return dst;
}

const JsonNode* find_gate(const JsonDoc& doc, const JsonNode* gates, const char* gate_id) {
    if (gates == nullptr || gates->kind != kJsonArray) return nullptr;
    const std::size_t gate_len = std::strlen(gate_id);
    for (int32_t i = 0;; ++i) {
        const JsonNode* gate = json_array_at(doc, gates, i);
        if (gate == nullptr) return nullptr;
        const JsonNode* id = json_member(doc, gate, "id");
        if (id != nullptr && id->kind == kJsonString && id->len == gate_len &&
            std::memcmp(id->text, gate_id, gate_len) == 0) {
            return gate;
        }
    }
}

// --- frontier_bars.toml (the [[bars]] scalar subset this repo writes) -------

struct FrontierBarFields {
    char dimension[40];
    char metric_id[52];
    char direction[16];
    char t0[24];
    char t2[24];
    char t3[24];
    char producer[64];
    char arena_status[28];
    char oracle[28];
    char null_ablation[28];
    char tost[28];
};

void frontier_bar_reset(FrontierBarFields* bar) {
    copy_literal(bar->dimension, sizeof bar->dimension, "NODATA:dimension");
    copy_literal(bar->metric_id, sizeof bar->metric_id, "NODATA:metric-id");
    copy_literal(bar->direction, sizeof bar->direction, "NODATA:direction");
    copy_literal(bar->t0, sizeof bar->t0, "NODATA:t0");
    copy_literal(bar->t2, sizeof bar->t2, "NODATA:t2");
    copy_literal(bar->t3, sizeof bar->t3, "NODATA:t3");
    copy_literal(bar->producer, sizeof bar->producer, "NODATA:producer-rule");
    copy_literal(bar->arena_status, sizeof bar->arena_status, "NODATA:no-arena-state");
    copy_literal(bar->oracle, sizeof bar->oracle, "NODATA:no-oracle-flag");
    copy_literal(bar->null_ablation, sizeof bar->null_ablation, "NODATA:no-null-flag");
    copy_literal(bar->tost, sizeof bar->tost, "NODATA:no-tost-effect");
}

bool span_is(const char* text, std::size_t len, const char* lit) {
    const std::size_t lit_len = std::strlen(lit);
    return len == lit_len && std::memcmp(text, lit, len) == 0;
}

void frontier_bar_assign(FrontierBarFields* bar, const char* key, std::size_t key_len,
                        const char* value, std::size_t value_len) {
#define CYBERUI_BAR_FIELD(name, field)                                        \
    if (span_is(key, key_len, name)) {                                        \
        copy_span(bar->field, sizeof bar->field, value, value_len);           \
        return;                                                              \
    }
    CYBERUI_BAR_FIELD("dimension", dimension)
    CYBERUI_BAR_FIELD("metric_id", metric_id)
    CYBERUI_BAR_FIELD("direction", direction)
    CYBERUI_BAR_FIELD("t0_floor", t0)
    CYBERUI_BAR_FIELD("t2_frontier", t2)
    CYBERUI_BAR_FIELD("t3_stretch", t3)
    CYBERUI_BAR_FIELD("producer_rule", producer)
    CYBERUI_BAR_FIELD("arena_status", arena_status)
    CYBERUI_BAR_FIELD("oracle", oracle)
    CYBERUI_BAR_FIELD("null_ablation", null_ablation)
    CYBERUI_BAR_FIELD("tost_effect", tost)
#undef CYBERUI_BAR_FIELD
}

bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r'; }

void trim_span(const char** text, std::size_t* len) {
    while (*len > 0 && is_space((*text)[0])) {
        ++*text;
        --*len;
    }
    while (*len > 0 && is_space((*text)[*len - 1])) --*len;
}

// Parses up to `cap` [[bars]] tables. Returns the number of rows written;
// `truncated` is set when more tables existed than fit.
int32_t parse_frontier_bars(const char* text, std::size_t len, FrontierBarFields* bars,
                            int32_t cap, bool* truncated, char* active_engine,
                            std::size_t active_cap) {
    int32_t count = 0;
    bool in_bar = false;
    bool have_bar = false;
    FrontierBarFields current;
    frontier_bar_reset(&current);
    copy_literal(active_engine, active_cap, "NODATA:no-active-engine-reported");
    if (truncated != nullptr) *truncated = false;

    auto flush = [&]() {
        if (!have_bar) return;
        if (count < cap) {
            bars[count++] = current;
        } else if (truncated != nullptr) {
            *truncated = true;
        }
        frontier_bar_reset(&current);
        have_bar = false;
    };

    std::size_t i = 0;
    while (i < len) {
        std::size_t line_end = i;
        while (line_end < len && text[line_end] != '\n') ++line_end;
        const char* line = text + i;
        std::size_t line_len = line_end - i;
        i = line_end < len ? line_end + 1 : len;

        // Strip a comment outside quoted strings.
        bool quoted = false;
        for (std::size_t k = 0; k < line_len; ++k) {
            const char c = line[k];
            if (c == '"') quoted = !quoted;
            else if (c == '#' && !quoted) {
                line_len = k;
                break;
            }
        }
        trim_span(&line, &line_len);
        if (line_len == 0) continue;
        if (span_is(line, line_len, "[[bars]]")) {
            flush();
            in_bar = true;
            have_bar = true;
            continue;
        }
        std::size_t eq = 0;
        while (eq < line_len && line[eq] != '=') ++eq;
        if (eq == 0 || eq >= line_len) continue;
        const char* key = line;
        std::size_t key_len = eq;
        trim_span(&key, &key_len);
        const char* value = line + eq + 1;
        std::size_t value_len = line_len - eq - 1;
        trim_span(&value, &value_len);
        if (value_len >= 2 && value[0] == '"' && value[value_len - 1] == '"') {
            ++value;
            value_len -= 2;
        }
        if (!in_bar) {
            if (span_is(key, key_len, "active_engine")) {
                copy_span(active_engine, active_cap, value, value_len);
            }
            continue;
        }
        frontier_bar_assign(&current, key, key_len, value, value_len);
    }
    flush();
    return count;
}

// --- panel geometry and painting ------------------------------------------

bool cell_bit(const uint32_t bits[kPanelCellWords], int32_t index) {
    return ((bits[index >> 5] >> (index & 31)) & 1u) != 0;
}

void cell_set(uint32_t bits[kPanelCellWords], int32_t index) {
    bits[index >> 5] |= 1u << (index & 31);
}

void cell_clear(uint32_t bits[kPanelCellWords], int32_t index) {
    bits[index >> 5] &= ~(1u << (index & 31));
}

bool panel_has_cell_damage(const Widget& w) {
    for (int32_t i = 0; i < kPanelCellWords; ++i) {
        if (w.cell_dirty[i] != 0) return true;
    }
    return false;
}

void panel_clear_cell_damage(Widget& w) {
    for (int32_t i = 0; i < kPanelCellWords; ++i) w.cell_dirty[i] = 0;
}

int32_t panel_visible_rows(const Widget& w) {
    const int32_t rows = (w.h - kPanelHeaderH) / kPanelRowH;
    return std::clamp(rows, 0, static_cast<int32_t>(CYBERUI_MAX_PANEL_ROWS));
}

Rect panel_cell_rect(const Widget& w, int row, int col) {
    if (row < 0 || row >= static_cast<int>(CYBERUI_MAX_PANEL_ROWS) || col < 0 ||
        col >= static_cast<int>(CYBERUI_PANEL_COLUMNS)) {
        return {};
    }
    const int usable = w.w - 2 * kPanelPad;
    if (usable <= 0) return {};
    const int colw = usable / static_cast<int>(CYBERUI_PANEL_COLUMNS);
    if (colw <= 0) return {};
    const int x0 = w.x + kPanelPad + col * colw;
    const int w0 = col == static_cast<int>(CYBERUI_PANEL_COLUMNS) - 1
                       ? (w.x + w.w - kPanelPad - x0)
                       : colw;
    const int y0 = w.y + kPanelHeaderH + row * kPanelRowH;
    Rect r{static_cast<f32>(x0), static_cast<f32>(y0), static_cast<f32>(w0),
           static_cast<f32>(kPanelRowH)};
    // Never paint outside the retained widget box.
    const Rect box{static_cast<f32>(w.x), static_cast<f32>(w.y), static_cast<f32>(w.w),
                   static_cast<f32>(w.h)};
    const f32 x1 = std::min(r.right(), box.right());
    const f32 y1 = std::min(r.bottom(), box.bottom());
    if (x1 <= r.x || y1 <= r.y) return {};
    return Rect{r.x, r.y, x1 - r.x, y1 - r.y};
}

Rect intersect_rect(Rect a, Rect b) {
    const f32 x0 = std::max(a.x, b.x);
    const f32 y0 = std::max(a.y, b.y);
    const f32 x1 = std::min(a.right(), b.right());
    const f32 y1 = std::min(a.bottom(), b.bottom());
    if (x1 <= x0 || y1 <= y0) return {};
    return Rect{x0, y0, x1 - x0, y1 - y0};
}

void fill_rect_within(cyberui::Surface& s, Rect r, Color c, Rect clip) {
    const Rect bounded = intersect_rect(intersect_rect(r, clip), s.bounds());
    if (bounded.empty()) return;
    fill_rect(s, bounded, c);
}

uint16_t bounded_len(const char* text, std::size_t cap) {
    uint16_t len = 0;
    while (len < cap && text[len] != '\0') ++len;
    return len;
}

// Text is state in this raster layer: a run is drawn as height-coded bars, the
// same contract as draw_text_run, clipped to `clip` and with an optional caret.
void draw_text_run_within(cyberui::Surface& s, int x, int y, int row_h, const char* text,
                          uint16_t len, uint16_t caret, Color c, Rect clip) {
    constexpr int kCell = 5;
    if (row_h < 2) return;
    for (uint16_t i = 0; i < len; ++i) {
        const unsigned char ch = static_cast<unsigned char>(text[i]);
        const int h = 2 + static_cast<int>(ch % 5u) * (row_h - 2) / 4;
        const int cx = x + static_cast<int>(i) * kCell;
        fill_rect_within(s, {static_cast<f32>(cx), static_cast<f32>(y + row_h - h), 3.0f,
                             static_cast<f32>(h)},
                         c, clip);
    }
    if (caret <= len) {
        const int caret_x = x + static_cast<int>(caret) * kCell;
        fill_rect_within(s, {static_cast<f32>(caret_x), static_cast<f32>(y), 1.0f,
                             static_cast<f32>(row_h)},
                         c, clip);
    }
}

Color panel_state_color(const CyberUITokensV1& t, uint32_t state) {
    switch (state) {
        case CYBERUI_PANEL_LIVE: return rgba(t.accent_live);
        case CYBERUI_PANEL_ERROR: return rgba(t.accent_red);
        default: return rgba(t.accent_nodata);
    }
}

void render_panel_cell(cyberui::Surface& s, const Widget& w, const CyberUITokensV1& t, int row,
                       int col) {
    Rect r = clip_rect(s, panel_cell_rect(w, row, col));
    if (r.empty()) return;
    fill_rect(s, r, (row & 1) != 0 ? rgba(t.bg_card) : rgba_alpha(t.bg_card, 210));
    const char* text = w.panel.rows[row].cell[col];
    const uint16_t len = bounded_len(text, CYBERUI_PANEL_CELL_CHARS - 1);
    const Color fg = col == 0 ? rgba(t.text_primary) : rgba(t.text_muted);
    draw_text_run_within(s, static_cast<int>(r.x) + 1, static_cast<int>(r.y) + 1,
                         static_cast<int>(r.h) - 2, text, len, 0xFFFF, fg, r);
}

void render_glass_panel(cyberui::Surface& s, const Widget& w, const CyberUITokensV1& t) {
    const Rect box{static_cast<f32>(w.x), static_cast<f32>(w.y), static_cast<f32>(w.w),
                   static_cast<f32>(w.h)};
    fill_rect(s, box, rgba(t.bg_rail));
    stroke_rect(s, box, rgba(t.border_subtle), 1);
    const Rect header{box.x, box.y, box.w, static_cast<f32>(kPanelHeaderH)};
    fill_rect(s, header, rgba(t.bg_card));
    fill_rect(s, {box.x, box.y, 3.0f, static_cast<f32>(kPanelHeaderH)},
              panel_state_color(t, w.panel.state));
    draw_text_run_within(s, static_cast<int>(box.x) + 6, static_cast<int>(box.y) + 2, 9,
                         w.panel.chip, bounded_len(w.panel.chip, sizeof w.panel.chip - 1), 0xFFFF,
                         panel_state_color(t, w.panel.state), header);
    draw_text_run_within(s, static_cast<int>(box.x) + 6, static_cast<int>(box.y) + 12, 8,
                         w.panel.summary,
                         bounded_len(w.panel.summary, sizeof w.panel.summary - 1), 0xFFFF,
                         rgba(t.text_muted), header);

    const int32_t rows = panel_visible_rows(w);
    if (w.panel.row_count == 0) {
        const Rect area{box.x + kPanelPad, box.y + kPanelHeaderH, box.w - 2 * kPanelPad,
                        std::max(0.0f, box.h - kPanelHeaderH)};
        draw_text_run_within(s, static_cast<int>(area.x) + 2, static_cast<int>(area.y) + 1, 8,
                             w.panel.empty_text,
                             bounded_len(w.panel.empty_text, sizeof w.panel.empty_text - 1),
                             0xFFFF, rgba(t.accent_nodata), area);
        return;
    }
    for (int32_t row = 0; row < rows && row < static_cast<int32_t>(w.panel.row_count); ++row) {
        for (int32_t col = 0; col < static_cast<int32_t>(CYBERUI_PANEL_COLUMNS); ++col) {
            render_panel_cell(s, w, t, row, col);
        }
    }
}

// Repaints only the dirty cells; returns the damage rects in `out` (at most
// `cap`) and leaves overflow bits set for the next call.
int render_glass_panel_damage(cyberui::Surface& s, Widget& w, const CyberUITokensV1& t,
                             Rect* out, int cap) {
    int n = 0;
    const int32_t rows = panel_visible_rows(w);
    for (int32_t row = 0; row < rows && row < static_cast<int32_t>(w.panel.row_count); ++row) {
        for (int32_t col = 0; col < static_cast<int32_t>(CYBERUI_PANEL_COLUMNS); ++col) {
            const int32_t bit = row * static_cast<int32_t>(CYBERUI_PANEL_COLUMNS) + col;
            if (!cell_bit(w.cell_dirty, bit)) continue;
            if (n >= cap) return n;
            const Rect r = clip_rect(s, panel_cell_rect(w, row, col));
            if (!r.empty()) {
                render_panel_cell(s, w, t, row, col);
                out[n++] = r;
            }
            cell_clear(w.cell_dirty, bit);
        }
    }
    return n;
}

void render_widget(cyberui::Surface& s, Widget& w, const CyberUITokensV1& t) {
    switch (w.kind) {
        case kRail: render_rail(s, w, t); break;
        case kDyson: render_dyson(s, w, t); break;
        case kRotor: render_rotor(s, w, t); break;
        case kOmnibox: render_omnibox(s, w, t); break;
        case kHudDrawer: render_hud(s, w, t); break;
        case kGlassBox: render_glass_box(s, w, t); break;
        case kGlassPanel: render_glass_panel(s, w, t); break;
        default: break;
    }
}

Widget* append_widget(CyberUIScene* s, uint8_t kind, int32_t x, int32_t y, int32_t w, int32_t h) {
    if (s == nullptr) return nullptr;
    if (s->count >= kMaxWidgets) return nullptr;
    Widget& widget = s->widgets[s->count++];
    widget = Widget{};
    widget.kind = kind;
    widget.x = x;
    widget.y = y;
    widget.w = w;
    widget.h = h;
    widget.dirty = 1;
    widget.accent = s->tokens.accent_pulse;
    return &widget;
}

Widget* nth_glass_panel(CyberUIScene* s, int index) {
    if (s == nullptr || index < 0) return nullptr;
    int n = 0;
    for (int i = 0; i < s->count; ++i) {
        if (s->widgets[i].kind != kGlassPanel) continue;
        if (n == index) return &s->widgets[i];
        ++n;
    }
    return nullptr;
}

const Widget* nth_glass_panel(const CyberUIScene* s, int index) {
    return nth_glass_panel(const_cast<CyberUIScene*>(s), index);
}

}  // namespace

extern "C" {

uint32_t cyberui_scene_abi_version(void) { return (0u << 16) | 2u; }

CyberUIScene* cyberui_scene_create(int width, int height) {
    if (width <= 0 || height <= 0) return nullptr;
    auto* scene = new (std::nothrow) CyberUIScene{};
    if (scene == nullptr) return nullptr;
    scene->width = width;
    scene->height = height;
    scene->tokens = default_tokens();
    scene->count = 0;
    scene->focus = 0;
    return scene;
}

void cyberui_scene_destroy(CyberUIScene* scene) { delete scene; }

int cyberui_tokens_load_v1(const char* json_path, CyberUITokensV1* out_tokens) {
    if (json_path == nullptr || out_tokens == nullptr) return CYBERUI_EINVAL;
    cyberui::design::TokenSet set;
    const cyberui::design::TokenStatus status =
        cyberui::design::load_tokens_v1(json_path, cyberui::design::Theme::Dark, &set);
    switch (status) {
        case cyberui::design::TokenStatus::Ok: return tokens_to_abi(set, out_tokens);
        case cyberui::design::TokenStatus::Io: return CYBERUI_EIO;
        case cyberui::design::TokenStatus::Limit: return CYBERUI_ELIMIT;
        default: return CYBERUI_ESCHEMA;  // NoData and Schema are both a v1 mismatch
    }
}

int cyberui_scene_add_collapsible_rail(CyberUIScene* s, int32_t x, int32_t y, int32_t w, int32_t h) {
    if (s == nullptr || w <= 0 || h <= 0) return CYBERUI_EINVAL;
    Widget* widget = append_widget(s, kRail, x, y, w, h);
    if (widget == nullptr) return CYBERUI_ECAP;
    widget->card_count = kMaxRailCards;
    for (int i = 0; i < kMaxRailCards; ++i) {
        RailCard& card = widget->cards[i];
        card.collapsed = static_cast<uint8_t>(i == 2 || i == 4);
        card.metric_count = static_cast<uint8_t>(i == 0 ? 4 : 3);
        for (int m = 0; m < 4; ++m) {
            card.metrics[m] = (i * 23 + m * 17 + 31) % 101;
        }
    }
    return CYBERUI_OK;
}

int cyberui_scene_add_dyson_canvas(CyberUIScene* s, int32_t x, int32_t y, int32_t w, int32_t h) {
    if (s == nullptr || w <= 0 || h <= 0) return CYBERUI_EINVAL;
    return append_widget(s, kDyson, x, y, w, h) != nullptr ? CYBERUI_OK : CYBERUI_ECAP;
}

int cyberui_scene_add_rotor12d_canvas(CyberUIScene* s, const float cov12x12[144], float* out_pr) {
    if (s == nullptr || cov12x12 == nullptr) return CYBERUI_EINVAL;
    // The ABI's rotor stanza takes no rect: it docks under the Dyson canvas
    // (or fills the scene when no Dyson canvas exists yet).
    int32_t x = 0;
    int32_t y = 0;
    int32_t w = s->width;
    int32_t h = std::max(120, s->height / 3);
    for (int i = 0; i < s->count; ++i) {
        const Widget& other = s->widgets[i];
        if (other.kind == kDyson) {
            x = other.x;
            y = other.y + other.h;
            w = other.w;
            h = std::max(120, s->height - y - 60);
            break;
        }
    }
    Widget* widget = append_widget(s, kRotor, x, y, w, h);
    if (widget == nullptr) return CYBERUI_ECAP;
    for (int i = 0; i < 12; ++i) {
        widget->radii[i] = std::max(0.0f, cov12x12[i * 12 + i]);
    }
    widget->pr = participation_ratio_12(cov12x12);
    if (out_pr != nullptr) *out_pr = widget->pr;
    // Seed the 96-frame history deterministically so the parallel-coords strip
    // is populated before the first input event.
    for (int i = 0; i < kRotorHistory; ++i) {
        const float ramp = 0.5f + 0.5f * std::sin(static_cast<float>(i) * 0.19634954f);
        widget->pr_history[i] = std::clamp(widget->pr * ramp, 0.0f, 12.0f);
    }
    widget->pr_count = static_cast<uint8_t>(kRotorHistory);
    return CYBERUI_OK;
}

int cyberui_scene_add_omnibox_bar(CyberUIScene* s, const char* tokens_json_path) {
    if (s == nullptr) return CYBERUI_EINVAL;
    if (tokens_json_path != nullptr) {
        std::string text;
        const int rc = read_tokens_file(tokens_json_path, &text);
        if (rc != CYBERUI_OK) return rc;
        cyberui::design::TokenSet set;
        const cyberui::design::TokenStatus status = cyberui::design::parse_tokens_v1(
            text, cyberui::design::Theme::Dark, &set);
        if (status != cyberui::design::TokenStatus::Ok) return CYBERUI_ESCHEMA;
        CyberUITokensV1 tokens{};
        if (tokens_to_abi(set, &tokens) != CYBERUI_OK) return CYBERUI_ESCHEMA;
        s->tokens = tokens;
        const std::string hex = cyberui::sha256(text).hex();
        std::memcpy(s->tokens_sha, hex.c_str(), 64);
        s->tokens_sha[64] = '\0';
    }
    Widget* widget = append_widget(s, kOmnibox, 8, s->height - 40, s->width - 16, 32);
    return widget != nullptr ? CYBERUI_OK : CYBERUI_ECAP;
}

int cyberui_scene_add_slide_up_hud(CyberUIScene* s, int32_t x, int32_t y, int32_t w, int32_t h) {
    if (s == nullptr || w <= 0 || h <= 0) return CYBERUI_EINVAL;
    return append_widget(s, kHudDrawer, x, y, w, h) != nullptr ? CYBERUI_OK : CYBERUI_ECAP;
}

int cyberui_scene_add_glass_box_inspector(CyberUIScene* s, int32_t x, int32_t y, int32_t w,
                                         int32_t h) {
    if (s == nullptr || w <= 0 || h <= 0) return CYBERUI_EINVAL;
    Widget* widget = append_widget(s, kGlassBox, x, y, w, h);
    if (widget == nullptr) return CYBERUI_ECAP;
    widget->row_count = 4;
    const uint8_t states[4] = {kLive, kLive, kStale, kNoData};
    for (int i = 0; i < 4; ++i) {
        widget->row_state[i] = states[i];
        widget->row_value[i] = static_cast<uint32_t>(24 + i * 19);
    }
    return CYBERUI_OK;
}

/* ==========================================================================
 * Glass-box inspector loaders (setup-time) and retained-panel accessors.
 * ========================================================================== */

int cyberui_fleet_inspector_load(const char* snapshot_path, const char* receipt_path,
                                 CyberUIPanel* out_panel) {
    if (out_panel == nullptr) return CYBERUI_EINVAL;
    panel_init(out_panel, CYBERUI_PANEL_FLEET);
    panel_set_empty(out_panel, "NODATA:no-fleet-lanes");
    char cmbei[64];
    gate_status_from_receipt(receipt_path, "G17", cmbei, sizeof cmbei);

    std::string text;
    const ReadOutcome outcome = read_panel_text(snapshot_path, &text);
    if (outcome != kReadOk) {
        panel_set_source_failure(out_panel, read_token(outcome), snapshot_path);
        return CYBERUI_OK;
    }
    JsonDoc doc;
    if (!json_parse(text.data(), text.size(), &doc) || doc.count == 0 ||
        doc.nodes[0].kind != kJsonObject) {
        panel_set_source_failure(out_panel, "NODATA:parse-error", snapshot_path);
        return CYBERUI_OK;
    }
    const JsonNode* root = &doc.nodes[0];
    panel_set_chip(out_panel, "LIVE", snapshot_path);

    TextBuilder summary(out_panel->summary, sizeof out_panel->summary);
    const JsonNode* seal = json_member(doc, root, "seal");
    if (seal == nullptr || seal->kind != kJsonObject) {
        summary.add("seal=NODATA:seal-absent");
    } else {
        summary.add("seal=");
        summary.add_member(doc, seal, "state", "NODATA:seal-state");
        summary.add(" sealed=");
        summary.add_member(doc, seal, "sealed", "NODATA");
        summary.add("/");
        summary.add_member(doc, seal, "cycles", "NODATA");
        summary.add(" refused=");
        summary.add_member(doc, seal, "refused", "NODATA");
    }
    summary.add(" | CMBEI: ");
    summary.add(cmbei);

    const JsonNode* synthesis = json_member(doc, root, "synthesis");
    const int32_t total = json_array_size(doc, synthesis);
    for (int32_t i = 0; i < total && out_panel->row_count < CYBERUI_MAX_PANEL_ROWS; ++i) {
        const JsonNode* entry = json_array_at(doc, synthesis, i);
        if (entry == nullptr || entry->kind != kJsonObject) continue;
        CyberUIPanelRow& row = out_panel->rows[out_panel->row_count];
        // Avalonia FleetLaneRow column order: LaneId, State, PidText,
        // DiffSummary, ResumeAttemptsText, PeakRssText, StatusNote. The first
        // six fit the panel ABI; StatusNote is the seventh (NODATA:column-cap-6).
        json_copy_field(row.cell[0], CYBERUI_PANEL_CELL_CHARS,
                        json_member(doc, entry, "task_class"), "NODATA:field-absent");
        json_copy_field(row.cell[1], CYBERUI_PANEL_CELL_CHARS,
                        json_member(doc, entry, "outcome"), "NODATA:field-absent");
        copy_literal(row.cell[2], CYBERUI_PANEL_CELL_CHARS, "NODATA:no-pid");
        copy_literal(row.cell[3], CYBERUI_PANEL_CELL_CHARS, "NODATA:no-diff");
        json_copy_field(row.cell[4], CYBERUI_PANEL_CELL_CHARS,
                        json_member(doc, entry, "recovered"), "NODATA:field-absent");
        copy_literal(row.cell[5], CYBERUI_PANEL_CELL_CHARS, "NODATA:no-rss");
        ++out_panel->row_count;
    }

    TextBuilder status(out_panel->empty_text, sizeof out_panel->empty_text);
    if (out_panel->row_count == 0) {
        status.add("NODATA:no-fleet-lanes");
    } else {
        status.add_int(static_cast<long long>(out_panel->row_count));
        status.add(" lane(s)");
        if (total > static_cast<int32_t>(CYBERUI_MAX_PANEL_ROWS)) status.add(" (truncated)");
    }
    return CYBERUI_OK;
}

int cyberui_model_iso_load(const char* receipt_path, CyberUIPanel* out_panel) {
    if (out_panel == nullptr) return CYBERUI_EINVAL;
    panel_init(out_panel, CYBERUI_PANEL_MODEL_ISO);
    panel_set_empty(out_panel, "NODATA:no-model-iso-rows");
    std::string text;
    const ReadOutcome outcome = read_panel_text(receipt_path, &text);
    if (outcome != kReadOk) {
        panel_set_source_failure(out_panel, read_token(outcome), receipt_path);
        return CYBERUI_OK;
    }
    JsonDoc doc;
    if (!json_parse(text.data(), text.size(), &doc) || doc.count == 0 ||
        doc.nodes[0].kind != kJsonObject) {
        panel_set_source_failure(out_panel, "NODATA:parse-error", receipt_path);
        return CYBERUI_OK;
    }
    const JsonNode* root = &doc.nodes[0];
    panel_set_chip(out_panel, "LIVE", receipt_path);

    TextBuilder summary(out_panel->summary, sizeof out_panel->summary);
    summary.add("certify-v2 ");
    summary.add_member(doc, root, "blocks_passed", "NODATA");
    summary.add("/");
    summary.add_member(doc, root, "blocks_total", "NODATA");
    summary.add(" blocks \xC2\xB7 failed=");
    summary.add_member(doc, root, "failed", "NODATA");
    summary.add(" \xC2\xB7 nodata=");
    summary.add_member(doc, root, "nodata", "NODATA");
    summary.add(" \xC2\xB7 certified=");
    summary.add_member(doc, root, "certified_v2", "NODATA");

    const JsonNode* gates = json_member(doc, root, "gates");
    const char* const wanted[2] = {"G17", "G22"};
    for (const char* id : wanted) {
        if (out_panel->row_count >= CYBERUI_MAX_PANEL_ROWS) break;
        const JsonNode* gate = find_gate(doc, gates, id);
        CyberUIPanelRow& row = out_panel->rows[out_panel->row_count];
        // Avalonia ModelIsoRow column order: ModelId, CapabilityLcbText,
        // EffectiveCliffText, CmbeiText, StatusNote. The sixth cell is outside
        // the Avalonia row and carries a typed column-absent marker.
        if (gate == nullptr) {
            copy_literal(row.cell[0], CYBERUI_PANEL_CELL_CHARS, id);
            copy_literal(row.cell[1], CYBERUI_PANEL_CELL_CHARS, "NODATA");
            copy_literal(row.cell[2], CYBERUI_PANEL_CELL_CHARS, "NODATA");
            copy_literal(row.cell[3], CYBERUI_PANEL_CELL_CHARS, "NODATA");
            TextBuilder note(row.cell[4], CYBERUI_PANEL_CELL_CHARS);
            note.add("NODATA:gate-");
            note.add(id);
            note.add("-absent");
        } else {
            TextBuilder model(row.cell[0], CYBERUI_PANEL_CELL_CHARS);
            model.add(id);
            model.add(" ");
            model.add_member(doc, gate, "title", "NODATA:gate-title");
            json_copy_field(row.cell[1], CYBERUI_PANEL_CELL_CHARS,
                            json_member(doc, gate, "status"), "NODATA:gate-status");
            TextBuilder cliff(row.cell[2], CYBERUI_PANEL_CELL_CHARS);
            cliff.add("wall ");
            cliff.add_member(doc, gate, "wall_ms", "NODATA:wall-ms");
            cliff.add(" ms");
            TextBuilder exit(row.cell[3], CYBERUI_PANEL_CELL_CHARS);
            exit.add("exit ");
            exit.add_member(doc, gate, "exit_code", "NODATA:exit-code");
            json_copy_field(row.cell[4], CYBERUI_PANEL_CELL_CHARS,
                            json_member(doc, gate, "artifact"), "NODATA:artifact");
        }
        copy_literal(row.cell[5], CYBERUI_PANEL_CELL_CHARS, "NODATA:column-absent");
        ++out_panel->row_count;
    }

    TextBuilder status(out_panel->empty_text, sizeof out_panel->empty_text);
    if (out_panel->row_count == 0) {
        status.add("NODATA:no-model-iso-rows");
    } else {
        status.add_int(static_cast<long long>(out_panel->row_count));
        status.add(" model(s)");
    }
    return CYBERUI_OK;
}

int cyberui_frontier_arena_load(const char* bars_path, CyberUIPanel* out_panel) {
    if (out_panel == nullptr) return CYBERUI_EINVAL;
    panel_init(out_panel, CYBERUI_PANEL_FRONTIER);
    panel_set_empty(out_panel, "NODATA:no-frontier-engines");
    std::string text;
    const ReadOutcome outcome = read_panel_text(bars_path, &text);
    if (outcome != kReadOk) {
        panel_set_source_failure(out_panel, read_token(outcome), bars_path);
        return CYBERUI_OK;
    }
    FrontierBarFields bars[CYBERUI_MAX_PANEL_ROWS];
    bool truncated = false;
    char active[48];
    const int32_t n = parse_frontier_bars(text.data(), text.size(), bars,
                                         static_cast<int32_t>(CYBERUI_MAX_PANEL_ROWS), &truncated,
                                         active, sizeof active);
    if (n == 0) {
        panel_set_source_failure(out_panel, "NODATA:no-bars-entries", bars_path);
        return CYBERUI_OK;
    }
    panel_set_chip(out_panel, "LIVE", bars_path);
    for (int32_t i = 0; i < n; ++i) {
        CyberUIPanelRow& row = out_panel->rows[out_panel->row_count++];
        // Avalonia FrontierEngineRow column order: EngineId, Status,
        // OraclePassText, NullPassText, TostEffectText, Note.
        copy_literal(row.cell[0], CYBERUI_PANEL_CELL_CHARS, bars[i].metric_id);
        TextBuilder status(row.cell[1], CYBERUI_PANEL_CELL_CHARS);
        status.add(bars[i].direction);
        status.add(" \xC2\xB7 ");
        status.add(bars[i].dimension);
        TextBuilder oracle(row.cell[2], CYBERUI_PANEL_CELL_CHARS);
        oracle.add("T0 ");
        oracle.add(bars[i].t0);
        TextBuilder null_ablation(row.cell[3], CYBERUI_PANEL_CELL_CHARS);
        null_ablation.add("T2 ");
        null_ablation.add(bars[i].t2);
        TextBuilder tost(row.cell[4], CYBERUI_PANEL_CELL_CHARS);
        tost.add("T3 ");
        tost.add(bars[i].t3);
        copy_literal(row.cell[5], CYBERUI_PANEL_CELL_CHARS, bars[i].producer);
    }
    TextBuilder summary(out_panel->summary, sizeof out_panel->summary);
    summary.add_int(static_cast<long long>(n));
    summary.add(" frontier bar(s) \xC2\xB7 active: ");
    summary.add(active);
    if (truncated) summary.add(" \xC2\xB7 truncated");
    TextBuilder status(out_panel->empty_text, sizeof out_panel->empty_text);
    status.add_int(static_cast<long long>(n));
    status.add(" engine(s)");
    return CYBERUI_OK;
}

int cyberui_immune_console_load(const char* receipt_path, const char* audit_path,
                                CyberUIPanel* out_panel) {
    if (out_panel == nullptr) return CYBERUI_EINVAL;
    panel_init(out_panel, CYBERUI_PANEL_IMMUNE);
    panel_set_empty(out_panel, "NODATA:no-immune-rows");
    std::string text;
    const ReadOutcome outcome = read_panel_text(receipt_path, &text);
    if (outcome != kReadOk) {
        panel_set_source_failure(out_panel, read_token(outcome), receipt_path);
        return CYBERUI_OK;
    }
    JsonDoc doc;
    if (!json_parse(text.data(), text.size(), &doc) || doc.count == 0 ||
        doc.nodes[0].kind != kJsonObject) {
        panel_set_source_failure(out_panel, "NODATA:parse-error", receipt_path);
        return CYBERUI_OK;
    }
    const JsonNode* root = &doc.nodes[0];
    panel_set_chip(out_panel, "LIVE", receipt_path);

    char canary[32];
    char freeze[24];
    char merkle[64];
    json_copy_nonempty(canary, sizeof canary, json_member(doc, root, "canary_catch_rate"),
                       "NODATA:not-reported");
    json_copy_nonempty(freeze, sizeof freeze, json_member(doc, root, "freeze"),
                       "NODATA:not-reported");
    json_copy_nonempty(merkle, sizeof merkle, json_member(doc, root, "merkle_root"),
                       "NODATA:not-reported");
    TextBuilder summary(out_panel->summary, sizeof out_panel->summary);
    summary.add("canary=");
    summary.add(canary);
    summary.add(" \xC2\xB7 freeze=");
    summary.add(freeze);
    summary.add(" \xC2\xB7 merkle=");
    summary.add(merkle);

    const JsonNode* gates = json_member(doc, root, "gates");
    const char* const wanted[3] = {"G22", "G14", "G24"};
    for (const char* id : wanted) {
        if (out_panel->row_count >= CYBERUI_MAX_PANEL_ROWS) break;
        const JsonNode* gate = find_gate(doc, gates, id);
        CyberUIPanelRow& row = out_panel->rows[out_panel->row_count];
        // Avalonia ImmuneGateRow column order: Id, Title, Status, ValueText,
        // Note. The sixth cell is outside the Avalonia row.
        if (gate == nullptr) {
            copy_literal(row.cell[0], CYBERUI_PANEL_CELL_CHARS, id);
            TextBuilder title(row.cell[1], CYBERUI_PANEL_CELL_CHARS);
            title.add("NODATA:gate-");
            title.add(id);
            title.add("-absent");
            copy_literal(row.cell[2], CYBERUI_PANEL_CELL_CHARS, "NODATA:status");
            copy_literal(row.cell[3], CYBERUI_PANEL_CELL_CHARS, "NODATA");
            copy_literal(row.cell[4], CYBERUI_PANEL_CELL_CHARS, "NODATA:no-receipt");
        } else {
            json_copy_field(row.cell[0], CYBERUI_PANEL_CELL_CHARS,
                            json_member(doc, gate, "id"), "NODATA:gate-id");
            json_copy_field(row.cell[1], CYBERUI_PANEL_CELL_CHARS,
                            json_member(doc, gate, "title"), "NODATA:gate-title");
            json_copy_field(row.cell[2], CYBERUI_PANEL_CELL_CHARS,
                            json_member(doc, gate, "status"), "NODATA:gate-status");
            TextBuilder value(row.cell[3], CYBERUI_PANEL_CELL_CHARS);
            value.add("exit ");
            value.add_member(doc, gate, "exit_code", "NODATA:exit-code");
            value.add(" \xC2\xB7 wall ");
            value.add_member(doc, gate, "wall_ms", "NODATA:wall-ms");
            value.add(" ms");
            json_copy_field(row.cell[4], CYBERUI_PANEL_CELL_CHARS,
                            json_member(doc, gate, "artifact"), "NODATA:artifact");
        }
        copy_literal(row.cell[5], CYBERUI_PANEL_CELL_CHARS, "NODATA:column-absent");
        ++out_panel->row_count;
    }

    std::string audit;
    const ReadOutcome audit_outcome = read_panel_text(audit_path, &audit);
    if (audit_outcome == kReadOk && out_panel->row_count < CYBERUI_MAX_PANEL_ROWS) {
        int lines = 1;
        for (char c : audit) {
            if (c == '\n') ++lines;
        }
        CyberUIPanelRow& row = out_panel->rows[out_panel->row_count];
        copy_literal(row.cell[0], CYBERUI_PANEL_CELL_CHARS, "lockdown-audit");
        copy_literal(row.cell[1], CYBERUI_PANEL_CELL_CHARS, "Read-only lockdown audit");
        copy_literal(row.cell[2], CYBERUI_PANEL_CELL_CHARS, "PRESENT");
        TextBuilder value(row.cell[3], CYBERUI_PANEL_CELL_CHARS);
        value.add_int(lines);
        value.add(" line(s)");
        copy_literal(row.cell[4], CYBERUI_PANEL_CELL_CHARS, ".cyber/lockdown_audit.md");
        copy_literal(row.cell[5], CYBERUI_PANEL_CELL_CHARS, "NODATA:column-absent");
        ++out_panel->row_count;
    }

    TextBuilder status(out_panel->empty_text, sizeof out_panel->empty_text);
    if (out_panel->row_count == 0) {
        status.add("NODATA:no-immune-rows");
    } else {
        status.add_int(static_cast<long long>(out_panel->row_count));
        status.add(" row(s)");
    }
    return CYBERUI_OK;
}

int cyberui_scene_add_glass_panel(CyberUIScene* s, const CyberUIPanel* panel, int32_t x, int32_t y,
                                  int32_t w, int32_t h) {
    if (s == nullptr || panel == nullptr || w <= 0 || h <= 0) return CYBERUI_EINVAL;
    if (panel->kind < CYBERUI_PANEL_FLEET || panel->kind > CYBERUI_PANEL_IMMUNE) {
        return CYBERUI_EINVAL;
    }
    if (panel->row_count > CYBERUI_MAX_PANEL_ROWS) return CYBERUI_ESCHEMA;
    Widget* widget = append_widget(s, kGlassPanel, x, y, w, h);
    if (widget == nullptr) return CYBERUI_ECAP;
    widget->panel = *panel;
    panel_clear_cell_damage(*widget);
    return CYBERUI_OK;
}

int cyberui_scene_glass_panel_count(const CyberUIScene* s) {
    if (s == nullptr) return CYBERUI_EINVAL;
    int n = 0;
    for (int i = 0; i < s->count; ++i) {
        if (s->widgets[i].kind == kGlassPanel) ++n;
    }
    return n;
}

int cyberui_scene_glass_panel_get(const CyberUIScene* s, int index, CyberUIPanel* out_panel) {
    if (s == nullptr || out_panel == nullptr || index < 0) return CYBERUI_EINVAL;
    const Widget* widget = nth_glass_panel(s, index);
    if (widget == nullptr) return CYBERUI_EINVAL;
    *out_panel = widget->panel;
    return CYBERUI_OK;
}

int cyberui_scene_panel_set_cell(CyberUIScene* s, int panel_index, int row, int col,
                                 const char* text) {
    if (s == nullptr || text == nullptr || panel_index < 0 || row < 0 ||
        row >= static_cast<int>(CYBERUI_MAX_PANEL_ROWS) || col < 0 ||
        col >= static_cast<int>(CYBERUI_PANEL_COLUMNS)) {
        return CYBERUI_EINVAL;
    }
    Widget* widget = nth_glass_panel(s, panel_index);
    if (widget == nullptr || row >= static_cast<int>(widget->panel.row_count)) {
        return CYBERUI_EINVAL;
    }
    const std::size_t len = std::strlen(text);
    if (len >= CYBERUI_PANEL_CELL_CHARS) return CYBERUI_ELIMIT;
    char* cell = widget->panel.rows[row].cell[col];
    if (std::strcmp(cell, text) == 0) return CYBERUI_OK;  // unchanged: no damage
    std::memcpy(cell, text, len + 1);
    cell_set(widget->cell_dirty, row * static_cast<int>(CYBERUI_PANEL_COLUMNS) + col);
    return CYBERUI_OK;
}

int cyberui_scene_panel_cell_rect(const CyberUIScene* s, int panel_index, int row, int col,
                                  uint32_t out_xywh[4]) {
    if (s == nullptr || out_xywh == nullptr || panel_index < 0) return CYBERUI_EINVAL;
    const Widget* widget = nth_glass_panel(s, panel_index);
    if (widget == nullptr || row < 0 || row >= static_cast<int>(CYBERUI_MAX_PANEL_ROWS) ||
        col < 0 || col >= static_cast<int>(CYBERUI_PANEL_COLUMNS)) {
        return CYBERUI_EINVAL;
    }
    const Rect r = panel_cell_rect(*widget, row, col);
    if (r.empty()) return CYBERUI_EINVAL;
    out_xywh[0] = static_cast<uint32_t>(r.x);
    out_xywh[1] = static_cast<uint32_t>(r.y);
    out_xywh[2] = static_cast<uint32_t>(r.w);
    out_xywh[3] = static_cast<uint32_t>(r.h);
    return CYBERUI_OK;
}

int cyberui_scene_dispatch_key(CyberUIScene* s, uint32_t keycode, uint32_t mods) {
    if (s == nullptr) return CYBERUI_EINVAL;
    ++s->tick;

    Widget* omnibox = nullptr;
    Widget* rail = nullptr;
    Widget* hud = nullptr;
    Widget* rotor = nullptr;
    for (int i = 0; i < s->count; ++i) {
        Widget& w = s->widgets[i];
        w.tick = s->tick;
        switch (w.kind) {
            case kOmnibox: omnibox = &w; break;
            case kRail: rail = &w; break;
            case kHudDrawer: hud = &w; break;
            case kRotor: rotor = &w; break;
            default: break;
        }
    }

    const bool ctrl = (mods & CYBERUI_MOD_CTRL) != 0;
    if (ctrl && (keycode == 'k' || keycode == 'K')) {
        if (omnibox != nullptr) {
            omnibox->palette_open = static_cast<uint8_t>(omnibox->palette_open == 0);
            omnibox->dirty = 1;
        }
    } else if (keycode == CYBERUI_KEY_ESCAPE) {
        if (omnibox != nullptr && omnibox->palette_open != 0) {
            omnibox->palette_open = 0;
            omnibox->dirty = 1;
        }
        if (hud != nullptr && hud->drawer_target != 0) {
            hud->drawer_target = 0;
            hud->dirty = 1;
        }
    } else if (keycode == CYBERUI_KEY_UP || keycode == CYBERUI_KEY_DOWN) {
        if (rail != nullptr && rail->card_count > 0) {
            const int step = keycode == CYBERUI_KEY_DOWN ? 1 : -1;
            int selected = static_cast<int>(rail->selected_card) + step;
            selected = (selected + rail->card_count) % rail->card_count;
            rail->selected_card = static_cast<uint8_t>(selected);
            rail->dirty = 1;
        }
    } else if (keycode == '\r' || keycode == '\n') {
        if (hud != nullptr) {
            hud->drawer_target = static_cast<uint8_t>(hud->drawer_target == 0 ? 1 : 0);
            hud->dirty = 1;
        }
        if (rail != nullptr && rail->card_count > 0) {
            RailCard& card = rail->cards[rail->selected_card];
            card.collapsed = static_cast<uint8_t>(card.collapsed == 0 ? 1 : 0);
            rail->dirty = 1;
        }
    } else if (keycode == CYBERUI_KEY_BACKSPACE) {
        if (omnibox != nullptr && omnibox->text_len > 0) {
            --omnibox->text_len;
            omnibox->caret = omnibox->text_len;
            omnibox->text[omnibox->text_len] = '\0';
            omnibox->dirty = 1;
        }
    } else if (keycode >= 32 && keycode <= 126) {
        if (omnibox != nullptr && omnibox->text_len < kOmniboxCap) {
            omnibox->text[omnibox->text_len++] = static_cast<char>(keycode);
            omnibox->text[omnibox->text_len] = '\0';
            omnibox->caret = omnibox->text_len;
            omnibox->dirty = 1;
        }
    }

    if (hud != nullptr && hud->drawer_fraction != (hud->drawer_target != 0 ? 255 : 0)) {
        const int target = hud->drawer_target != 0 ? 255 : 0;
        int next = static_cast<int>(hud->drawer_fraction) + (target > 0 ? 64 : -64);
        next = std::clamp(next, 0, 255);
        if (hud->drawer_target == 0) next = std::max(next, 0);
        hud->drawer_fraction = static_cast<uint8_t>(next);
        hud->dirty = 1;
    }
    if (rotor != nullptr) {
        const int idx = static_cast<int>(rotor->pr_head);
        rotor->pr_history[idx] = rotor->pr;
        rotor->pr_head = static_cast<uint8_t>((idx + 1) % kRotorHistory);
        if (rotor->pr_count < kRotorHistory) ++rotor->pr_count;
        rotor->dirty = 1;
    }
    return CYBERUI_OK;
}

int cyberui_surface_render_dirty(CyberUIScene* s, CyberUISurface* surf,
                                uint32_t* out_damage_rects) {
    if (s == nullptr || surf == nullptr || out_damage_rects == nullptr) return CYBERUI_EINVAL;
    int count = 0;
    for (int i = 0; i < s->count; ++i) {
        Widget& w = s->widgets[i];
        const bool cell_damage = w.kind == kGlassPanel && panel_has_cell_damage(w);
        if (w.dirty == 0 && !cell_damage) continue;
        if (count >= CYBERUI_MAX_DAMAGE_RECTS) break;  // stays dirty for the next call
        if (w.dirty == 0) {
            // Cell-granular repaint: only the changed cells become damage.
            Rect rects[CYBERUI_MAX_DAMAGE_RECTS];
            const int n = render_glass_panel_damage(surf->surface, w, s->tokens, rects,
                                                   CYBERUI_MAX_DAMAGE_RECTS - count);
            for (int r = 0; r < n; ++r) {
                out_damage_rects[count * CYBERUI_DAMAGE_WORDS_PER_RECT + 0] =
                    static_cast<uint32_t>(rects[r].x);
                out_damage_rects[count * CYBERUI_DAMAGE_WORDS_PER_RECT + 1] =
                    static_cast<uint32_t>(rects[r].y);
                out_damage_rects[count * CYBERUI_DAMAGE_WORDS_PER_RECT + 2] =
                    static_cast<uint32_t>(rects[r].w);
                out_damage_rects[count * CYBERUI_DAMAGE_WORDS_PER_RECT + 3] =
                    static_cast<uint32_t>(rects[r].h);
                ++count;
            }
            continue;
        }
        const Rect clipped = clip_rect(surf->surface, Rect{static_cast<f32>(w.x),
                                                           static_cast<f32>(w.y),
                                                           static_cast<f32>(w.w),
                                                           static_cast<f32>(w.h)});
        if (clipped.empty()) {
            w.dirty = 0;
            if (w.kind == kGlassPanel) panel_clear_cell_damage(w);
            continue;
        }
        render_widget(surf->surface, w, s->tokens);
        out_damage_rects[count * CYBERUI_DAMAGE_WORDS_PER_RECT + 0] = static_cast<uint32_t>(clipped.x);
        out_damage_rects[count * CYBERUI_DAMAGE_WORDS_PER_RECT + 1] = static_cast<uint32_t>(clipped.y);
        out_damage_rects[count * CYBERUI_DAMAGE_WORDS_PER_RECT + 2] = static_cast<uint32_t>(clipped.w);
        out_damage_rects[count * CYBERUI_DAMAGE_WORDS_PER_RECT + 3] = static_cast<uint32_t>(clipped.h);
        w.dirty = 0;
        if (w.kind == kGlassPanel) panel_clear_cell_damage(w);
        ++count;
    }
    return count;
}

int cyberui_surface_sha256(const CyberUISurface* surf, char out_hex[65]) {
    if (surf == nullptr || out_hex == nullptr) return CYBERUI_EINVAL;
    const int width = surf->surface.width();
    const int height = surf->surface.height();
    if (width <= 0 || height <= 0) {
        out_hex[0] = '\0';
        return CYBERUI_EINVAL;
    }
    const std::size_t bytes = static_cast<std::size_t>(surf->surface.stride()) *
                              static_cast<std::size_t>(height);
    const std::string hex = cyberui::sha256(surf->surface.data(), bytes).hex();
    std::memcpy(out_hex, hex.c_str(), 64);
    out_hex[64] = '\0';
    return CYBERUI_OK;
}

// Bridges the retained cockpit tree into the fixed-capacity AX snapshot: one
// root covering the scene plus one child per widget in paint order. Labels are
// static literals, so the whole frame is heap-free.
int cyberui_ax_emit_scene(CyberUIScene* s, void* ax_snapshot) {
    if (s == nullptr || ax_snapshot == nullptr) return CYBERUI_EINVAL;
    cyberui_ax_snapshot_begin(ax_snapshot);
    const int root = cyberui_ax_add_node(ax_snapshot, CYBERUI_AX_NO_PARENT,
                                         CYBERUI_AX_ROLE_ROOT, "cockpit", 0.0f, 0.0f,
                                         static_cast<float>(s->width),
                                         static_cast<float>(s->height));
    if (root != CYBERUI_OK) return root;
    for (int i = 0; i < s->count; ++i) {
        const Widget& w = s->widgets[i];
        uint8_t role = CYBERUI_AX_ROLE_PANEL;
        const char* label = "panel";
        switch (w.kind) {
            case kRail: role = CYBERUI_AX_ROLE_LIST; label = "lane rail"; break;
            case kDyson: role = CYBERUI_AX_ROLE_CANVAS; label = "dyson canvas"; break;
            case kRotor: role = CYBERUI_AX_ROLE_CANVAS; label = "rotor12d canvas"; break;
            case kOmnibox: role = CYBERUI_AX_ROLE_TEXT; label = "omnibox"; break;
            case kHudDrawer: role = CYBERUI_AX_ROLE_PANEL; label = "hud drawer"; break;
            case kGlassBox: role = CYBERUI_AX_ROLE_PANEL; label = "glass box inspector"; break;
            case kGlassPanel:
                role = CYBERUI_AX_ROLE_PANEL;
                switch (w.panel.kind) {
                    case CYBERUI_PANEL_FLEET: label = "fleet inspector"; break;
                    case CYBERUI_PANEL_MODEL_ISO: label = "model iso dashboard"; break;
                    case CYBERUI_PANEL_FRONTIER: label = "frontier arena"; break;
                    case CYBERUI_PANEL_IMMUNE: label = "immune console"; break;
                    default: label = "glass panel"; break;
                }
                break;
            default: break;
        }
        const int rc = cyberui_ax_add_node(ax_snapshot, 0, role, label, static_cast<float>(w.x),
                                           static_cast<float>(w.y), static_cast<float>(w.w),
                                           static_cast<float>(w.h));
        if (rc != CYBERUI_OK) return rc;
    }
    return cyberui_ax_snapshot_commit(ax_snapshot);
}

}  // extern "C"
