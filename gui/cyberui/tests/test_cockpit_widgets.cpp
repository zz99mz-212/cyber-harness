// Cockpit scene ABI proof (Plan 30 §7.9.2, Plan 31 L13.5):
//   * every retained widget registers and renders into damage rects,
//   * two identical scenes produce the identical golden SHA-256,
//   * mutating one surface sample changes the digest,
//   * a full frame and an interaction frame allocate ZERO heap bytes
//     (counting operator new), and
//   * the 12x12 Jacobi participation ratio reports the measured dimension:
//     a 2D-in-12D covariance is ~2, never 12.
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>

#include "cyberui/cyberui.h"
#include "test_util.hpp"

// --- Counting global allocator (U19 zero-alloc frame proof) -----------------
namespace {
bool g_count_allocations = false;
unsigned long long g_allocation_count = 0;
}  // namespace

// GCC pairs the replaced new/delete below and cannot see that both sides use
// malloc/free, so suppress its false-positive mismatch diagnostic.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"

void* operator new(std::size_t size) {
    if (g_count_allocations) ++g_allocation_count;
    void* p = std::malloc(size != 0 ? size : 1);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}
void* operator new[](std::size_t size) { return operator new(size); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    if (g_count_allocations) ++g_allocation_count;
    return std::malloc(size != 0 ? size : 1);
}
void* operator new[](std::size_t size, const std::nothrow_t& tag) noexcept {
    return operator new(size, tag);
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }

#pragma GCC diagnostic pop

namespace {

constexpr int kWidth = 480;
constexpr int kHeight = 400;

// Valid tokens.v1.json (the loader requires the schema tag, themes.dark and
// every colour key).
constexpr const char* kTokensJson =
    "{\n"
    "  \"schema\": \"cyber.design.tokens.v1\",\n"
    "  \"themes\": {\n"
    "    \"dark\": {\n"
    "      \"bg.canvas\": \"#0B0F14\",\n"
    "      \"bg.rail\": \"#111722\",\n"
    "      \"bg.card\": \"#161E2C\",\n"
    "      \"border.subtle\": \"#243044\",\n"
    "      \"text.primary\": \"#E6EDF3\",\n"
    "      \"text.muted\": \"#8B949E\",\n"
    "      \"accent.live\": \"#00E5A0\",\n"
    "      \"accent.nodata\": \"#E3B341\",\n"
    "      \"accent.red\": \"#F85149\",\n"
    "      \"accent.pulse\": \"#58A6FF\"\n"
    "    }\n"
    "  },\n"
    "  \"motion\": { \"reduced_motion_duration_ms\": 0, \"question_pulse_hz\": 2.0 }\n"
    "}\n";

const char* const kTokensPath = "/tmp/opencode/p31cywidgets_tokens.json";
const char* const kBadTokensPath = "/tmp/opencode/p31cywidgets_tokens_bad.json";
const char* const kBigTokensPath = "/tmp/opencode/p31cywidgets_tokens_big.json";
const char* const kMissingPath = "/tmp/opencode/p31cywidgets_tokens_missing.json";

void write_file(const char* path, const char* text, std::size_t len) {
    std::FILE* f = std::fopen(path, "wb");
    CHECK(f != nullptr);
    if (f == nullptr) return;
    CHECK(std::fwrite(text, 1, len, f) == len);
    std::fclose(f);
}

// cov = w0 * u u^T + w1 * v v^T for orthonormal u, v: eigenvalues (w0, w1, 0...).
void two_plane_covariance(float out[144], float w0, float w1) {
    float u[12] = {};
    float v[12] = {};
    u[0] = u[1] = 0.70710678f;  // (e0 + e1)/sqrt2
    v[2] = v[3] = 0.70710678f;  // (e2 + e3)/sqrt2
    for (int i = 0; i < 12; ++i) {
        for (int j = 0; j < 12; ++j) {
            out[i * 12 + j] = w0 * u[i] * u[j] + w1 * v[i] * v[j];
        }
    }
}

CyberUIScene* build_cockpit(const char* tokens_path, float cov[144]) {
    CyberUIScene* s = cyberui_scene_create(kWidth, kHeight);
    CHECK(s != nullptr);
    if (s == nullptr) return nullptr;
    CHECK(cyberui_scene_add_collapsible_rail(s, 0, 0, 220, 200) == CYBERUI_OK);
    CHECK(cyberui_scene_add_dyson_canvas(s, 228, 0, 244, 120) == CYBERUI_OK);
    float pr = -1.0f;
    CHECK(cyberui_scene_add_rotor12d_canvas(s, cov, &pr) == CYBERUI_OK);
    CHECK_NEAR(pr, 2.0, 1e-3);
    CHECK(cyberui_scene_add_omnibox_bar(s, tokens_path) == CYBERUI_OK);
    CHECK(cyberui_scene_add_slide_up_hud(s, 0, 204, 220, 80) == CYBERUI_OK);
    CHECK(cyberui_scene_add_glass_box_inspector(s, 0, 288, 220, 80) == CYBERUI_OK);
    return s;
}

bool sha_of(CyberUISurface* surf, char out[65]) {
    out[0] = '\0';
    if (cyberui_surface_sha256(surf, out) != CYBERUI_OK) return false;
    return std::strlen(out) == 64;
}

}  // namespace

void run() {
    // --- ABI version ------------------------------------------------------
    CHECK(cyberui_scene_abi_version() == 2u);

    // --- tokens.v1.json loader: valid, missing, schema, bounded, null -----
    write_file(kTokensPath, kTokensJson, std::strlen(kTokensJson));
    {
        const char* bad = "{\"schema\":\"cyber.design.tokens.v2\"}";
        write_file(kBadTokensPath, bad, std::strlen(bad));
    }
    {
        // 1 MiB + 1: over the documented bound.
        std::string big(static_cast<std::size_t>(1) << 20, ' ');
        big += 'x';
        write_file(kBigTokensPath, big.data(), big.size());
    }
    CyberUITokensV1 tokens{};
    CHECK(cyberui_tokens_load_v1(kTokensPath, &tokens) == CYBERUI_OK);
    CHECK(tokens.bg_canvas == 0x0B0F14FFu);
    CHECK(tokens.bg_rail == 0x111722FFu);
    CHECK(tokens.accent_live == 0x00E5A0FFu);
    CHECK(tokens.accent_pulse == 0x58A6FFFFu);
    CHECK(tokens.question_pulse_hz == 2.0f);
    CHECK(cyberui_tokens_load_v1(kMissingPath, &tokens) == CYBERUI_EIO);
    CHECK(cyberui_tokens_load_v1(kBadTokensPath, &tokens) == CYBERUI_ESCHEMA);
    CHECK(cyberui_tokens_load_v1(kBigTokensPath, &tokens) == CYBERUI_ELIMIT);
    CHECK(cyberui_tokens_load_v1(kTokensPath, nullptr) == CYBERUI_EINVAL);
    CHECK(cyberui_tokens_load_v1(nullptr, &tokens) == CYBERUI_EINVAL);
    // A failed load never clobbers the caller's tokens.
    CHECK(tokens.bg_canvas == 0x0B0F14FFu);

    // --- rotor participation ratio: measured dimension, never a claim ----
    {
        float cov2[144] = {};
        two_plane_covariance(cov2, 2.0f, 2.0f);
        float cov1[144] = {};
        two_plane_covariance(cov1, 5.0f, 0.0f);
        float cov12[144] = {};
        for (int i = 0; i < 12; ++i) cov12[i * 12 + i] = 1.0f;

        CyberUIScene* rs = cyberui_scene_create(64, 64);
        CHECK(rs != nullptr);
        float pr2 = -1.0f, pr1 = -1.0f, pr12 = -1.0f;
        CHECK(cyberui_scene_add_rotor12d_canvas(rs, cov2, &pr2) == CYBERUI_OK);
        CHECK(cyberui_scene_add_rotor12d_canvas(rs, cov1, &pr1) == CYBERUI_OK);
        CHECK(cyberui_scene_add_rotor12d_canvas(rs, cov12, &pr12) == CYBERUI_OK);
        CHECK_NEAR(pr2, 2.0, 1e-3);
        CHECK(pr2 < 12.0f);  // 2D-in-12D must never masquerade as 12D
        CHECK_NEAR(pr1, 1.0, 1e-3);
        CHECK_NEAR(pr12, 12.0, 1e-3);
        std::printf("rotor PR: 2d=%.4f rank1=%.4f isotropic=%.4f\n", pr2, pr1, pr12);
        // out_pr is optional.
        CHECK(cyberui_scene_add_rotor12d_canvas(rs, cov2, nullptr) == CYBERUI_OK);
        CHECK(cyberui_scene_add_rotor12d_canvas(rs, nullptr, &pr2) == CYBERUI_EINVAL);
        cyberui_scene_destroy(rs);
    }

    // --- argument validation and fixed capacity ---------------------------
    CHECK(cyberui_scene_create(0, 10) == nullptr);
    CHECK(cyberui_scene_create(10, -1) == nullptr);
    CHECK(cyberui_scene_add_collapsible_rail(nullptr, 0, 0, 10, 10) == CYBERUI_EINVAL);
    CHECK(cyberui_scene_add_dyson_canvas(nullptr, 0, 0, 10, 10) == CYBERUI_EINVAL);
    CHECK(cyberui_scene_add_omnibox_bar(nullptr, nullptr) == CYBERUI_EINVAL);
    CHECK(cyberui_scene_add_slide_up_hud(nullptr, 0, 0, 10, 10) == CYBERUI_EINVAL);
    CHECK(cyberui_scene_add_glass_box_inspector(nullptr, 0, 0, 10, 10) == CYBERUI_EINVAL);
    CHECK(cyberui_scene_dispatch_key(nullptr, 'k', CYBERUI_MOD_CTRL) == CYBERUI_EINVAL);
    CHECK(cyberui_surface_render_dirty(nullptr, nullptr, nullptr) == CYBERUI_EINVAL);
    CHECK(cyberui_surface_sha256(nullptr, nullptr) == CYBERUI_EINVAL);
    {
        CyberUIScene* cap = cyberui_scene_create(64, 64);
        CHECK(cap != nullptr);
        int added = 0;
        while (cyberui_scene_add_dyson_canvas(cap, 0, 0, 8, 8) == CYBERUI_OK) ++added;
        CHECK(added == 64);
        CHECK(cyberui_scene_add_dyson_canvas(cap, 0, 0, 8, 8) == CYBERUI_ECAP);
        cyberui_scene_destroy(cap);
    }

    // --- full cockpit render, damage rects, golden digest -----------------
    float cov2[144] = {};
    two_plane_covariance(cov2, 2.0f, 2.0f);

    CyberUIScene* scene = build_cockpit(kTokensPath, cov2);
    CyberUISurface* surf = cyberui_surface_create(kWidth, kHeight);
    CHECK(surf != nullptr);
    cyberui_surface_clear(surf, 0x000000FFu);

    uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};
    const int rects = cyberui_surface_render_dirty(scene, surf, damage);
    CHECK(rects == 6);
    // Insertion order: rail, dyson, rotor, omnibox, hud, glass.
    CHECK(damage[0] == 0u && damage[1] == 0u && damage[2] == 220u && damage[3] == 200u);
    CHECK(damage[4] == 228u && damage[5] == 0u && damage[6] == 244u && damage[7] == 120u);
    CHECK(damage[8] == 228u && damage[9] == 120u && damage[10] == 244u && damage[11] == 220u);
    CHECK(damage[12] == 8u && damage[13] == 360u && damage[14] == 464u && damage[15] == 32u);
    CHECK(damage[16] == 0u && damage[17] == 204u && damage[18] == 220u && damage[19] == 80u);
    CHECK(damage[20] == 0u && damage[21] == 288u && damage[22] == 220u && damage[23] == 80u);

    char sha_a[65] = {};
    CHECK(sha_of(surf, sha_a));
    std::printf("cockpit sha256: %s\n", sha_a);
    {
        // Non-vacuity: the frame actually painted something.
        CyberUISurface* blank = cyberui_surface_create(kWidth, kHeight);
        CHECK(blank != nullptr);
        cyberui_surface_clear(blank, 0x000000FFu);
        char sha_blank[65] = {};
        CHECK(sha_of(blank, sha_blank));
        CHECK(std::strcmp(sha_a, sha_blank) != 0);
        cyberui_surface_destroy(blank);
    }

    // Identical scene rebuilt from scratch -> identical golden digest.
    {
        CyberUIScene* scene2 = build_cockpit(kTokensPath, cov2);
        CyberUISurface* surf2 = cyberui_surface_create(kWidth, kHeight);
        CHECK(surf2 != nullptr);
        cyberui_surface_clear(surf2, 0x000000FFu);
        CHECK(cyberui_surface_render_dirty(scene2, surf2, damage) == 6);
        char sha_b[65] = {};
        CHECK(sha_of(surf2, sha_b));
        CHECK(std::strcmp(sha_a, sha_b) == 0);

        // Mutate exactly one sample -> the digest must change.
        cyberui_fill_rect(surf2, CyberUIRect{5.0f, 5.0f, 1.0f, 1.0f}, 0xDEADBEEFu);
        char sha_c[65] = {};
        CHECK(sha_of(surf2, sha_c));
        CHECK(std::strcmp(sha_a, sha_c) != 0);
        cyberui_surface_destroy(surf2);
        cyberui_scene_destroy(scene2);
    }

    // Already-clean widgets are not repainted.
    CHECK(cyberui_surface_render_dirty(scene, surf, damage) == 0);

    // --- key dispatch re-dirties and changes the frame --------------------
    {
        char prev[65] = {};
        std::memcpy(prev, sha_a, sizeof prev);
        struct Key {
            uint32_t code;
            uint32_t mods;
        };
        const Key keys[] = {
            {'k', CYBERUI_MOD_CTRL},  // open the omnibox palette
            {'a', 0},                // edit the omnibox text
            {CYBERUI_KEY_BACKSPACE, 0},
            {CYBERUI_KEY_DOWN, 0},    // move the rail selection
            {'\r', 0},               // activate the focused widget
            {CYBERUI_KEY_ESCAPE, 0},  // close overlays
        };
        for (const Key& k : keys) {
            CHECK(cyberui_scene_dispatch_key(scene, k.code, k.mods) == CYBERUI_OK);
            CHECK(cyberui_surface_render_dirty(scene, surf, damage) >= 1);
            char next[65] = {};
            CHECK(sha_of(surf, next));
            CHECK(std::strcmp(prev, next) != 0);
            std::memcpy(prev, next, sizeof prev);
        }
    }

    // --- zero heap allocations per frame (counting operator new) ---------
    {
        // Warm any lazily-initialised runtime state first.
        CyberUIScene* warm = build_cockpit(kTokensPath, cov2);
        CyberUISurface* warm_surf = cyberui_surface_create(kWidth, kHeight);
        CHECK(warm_surf != nullptr);
        cyberui_surface_clear(warm_surf, 0x000000FFu);
        CHECK(cyberui_surface_render_dirty(warm, warm_surf, damage) == 6);
        cyberui_surface_destroy(warm_surf);
        cyberui_scene_destroy(warm);

        CyberUIScene* measured = build_cockpit(kTokensPath, cov2);
        CyberUISurface* measured_surf = cyberui_surface_create(kWidth, kHeight);
        CHECK(measured_surf != nullptr);
        cyberui_surface_clear(measured_surf, 0x000000FFu);

        g_allocation_count = 0;
        g_count_allocations = true;
        const int full_frame = cyberui_surface_render_dirty(measured, measured_surf, damage);
        g_count_allocations = false;
        CHECK(full_frame == 6);
        CHECK(g_allocation_count == 0);
        std::printf("allocs/full frame: %llu\n", g_allocation_count);

        CHECK(cyberui_scene_dispatch_key(measured, 'x', 0) == CYBERUI_OK);
        CHECK(cyberui_scene_dispatch_key(measured, CYBERUI_KEY_DOWN, 0) == CYBERUI_OK);
        g_allocation_count = 0;
        g_count_allocations = true;
        const int interaction_frame =
            cyberui_surface_render_dirty(measured, measured_surf, damage);
        g_count_allocations = false;
        CHECK(interaction_frame >= 1);
        CHECK(g_allocation_count == 0);
        std::printf("allocs/interaction frame: %llu\n", g_allocation_count);

        cyberui_surface_destroy(measured_surf);
        cyberui_scene_destroy(measured);

        // Counter non-vacuity: a real heap allocation must be seen.
        g_allocation_count = 0;
        g_count_allocations = true;
        {
            std::string heap_probe(4096, 'x');
            volatile char first = heap_probe[0];
            (void)first;
        }
        g_count_allocations = false;
        CHECK(g_allocation_count > 0);
    }

    cyberui_surface_destroy(surf);
    cyberui_scene_destroy(scene);
}
TEST_MAIN()
