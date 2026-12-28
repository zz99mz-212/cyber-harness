// Hot-path ABI proof (Plan 31 §9 item 6 / L13.5): event loop seam, subpixel
// glyph atlas and accessibility snapshot.
//
//   * every entry point is exercised - happy path, typed rejection, capacity,
//   * the event loop routes key-down into a scene, never re-dispatches key-up,
//     counts pointer events as unrouted (the scene ABI has no pointer route)
//     and reports typed NODATA for backends whose native code is not built,
//   * glyph coverage is deterministic (same key -> same bytes), the four
//     subpixel buckets genuinely differ, and the LRU actually evicts,
//   * the AX snapshot publishes atomically, truncates and counts labels, and
//     rejects malformed input with typed statuses,
//   * after warm-up, one full frame of each subsystem performs ZERO heap
//     allocations (counting operator new override). The counter is proven
//     non-vacuous by a real allocation at the end.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>

#include "cyberui/cyberui.h"
#include "test_util.hpp"

// --- Counting global allocator (U19 zero-alloc proof) ----------------------
namespace {
bool g_count_allocations = false;
unsigned long long g_allocation_count = 0;
}  // namespace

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

// One caller-owned startup arena, reused by each subsystem in turn. A second
// arena lets the determinism test compare two independently built atlases.
alignas(16) unsigned char g_pool[512 * 1024];
alignas(16) unsigned char g_pool_b[512 * 1024];

void count_start() {
    g_allocation_count = 0;
    g_count_allocations = true;
}

unsigned long long count_stop() {
    g_count_allocations = false;
    return g_allocation_count;
}

// --- Event loop ------------------------------------------------------------

void test_event_loop() {
    const std::size_t need = cyberui_event_loop_storage_bytes();
    CHECK(need > 0);
    CHECK(cyberui_event_loop_queue_capacity() == 128u);

    CHECK(cyberui_event_loop_init(nullptr, need, nullptr) == nullptr);
    CHECK(cyberui_event_loop_init(g_pool, need - 16, nullptr) == nullptr);  // too small
    // Unaligned caller storage is aligned internally; the padding is counted.
    void* loop = cyberui_event_loop_init(g_pool + 1, need, nullptr);
    CHECK(loop != nullptr);
    CHECK(cyberui_event_loop_status(loop) != nullptr);
    CHECK(std::strcmp(cyberui_event_loop_status(loop), "OK:headless") == 0);

    // Invalid handles are typed, never crashes.
    CHECK(cyberui_event_loop_set_backend(nullptr, CYBERUI_BACKEND_HEADLESS) == CYBERUI_EINVAL);
    CHECK(cyberui_event_loop_set_backend_state(nullptr, nullptr) == CYBERUI_EINVAL);
    CHECK(cyberui_event_loop_inject(nullptr, CYBERUI_EVENT_KEY_DOWN, 0, 0, 0, 0, 0, 0) ==
          CYBERUI_EINVAL);
    CHECK(cyberui_event_loop_drain(nullptr, 4) == 0u);
    CHECK(std::strcmp(cyberui_event_loop_status(nullptr), "NODATA:event-loop-invalid") == 0);

    // Fixed-capacity injection queue: exactly 128 fit, the 129th is dropped.
    CHECK(cyberui_event_loop_set_backend(loop, CYBERUI_BACKEND_HEADLESS) == CYBERUI_OK);
    CHECK(cyberui_event_loop_set_backend(loop, 99u) == CYBERUI_EINVAL);
    CHECK(cyberui_event_loop_inject(loop, 0u, 0, 0, 0, 0, 0, 0) == CYBERUI_EINVAL);  // no kind 0
    CHECK(cyberui_event_loop_inject(loop, 99u, 0, 0, 0, 0, 0, 0) == CYBERUI_EINVAL);
    for (std::uint32_t i = 0; i < 128u; ++i) {
        CHECK(cyberui_event_loop_inject(loop, CYBERUI_EVENT_KEY_DOWN, 'a', 0, 0, 0, 0, 0) ==
              CYBERUI_OK);
    }
    CHECK(cyberui_event_loop_inject(loop, CYBERUI_EVENT_KEY_DOWN, 'a', 0, 0, 0, 0, 0) ==
          CYBERUI_ECAP);
    std::uint64_t stats[8] = {};
    cyberui_event_loop_stats(loop, stats);
    CHECK(stats[0] == 128u);  // injected
    CHECK(stats[6] == 128u);  // high water
    // No scene attached: every drained key is a typed routing failure.
    CHECK(cyberui_event_loop_drain(loop, 128) == 128u);
    cyberui_event_loop_stats(loop, stats);
    CHECK(stats[1] == 128u);  // pumped
    CHECK(stats[3] == 128u);  // failed (no scene)
    std::int64_t last[8] = {};
    cyberui_event_loop_last_event(loop, last);
    CHECK(last[0] == CYBERUI_EVENT_KEY_DOWN);
    CHECK(last[1] == 'a');
    CHECK(last[7] == -1);  // kNoScene

    // With a scene: key-down routes, key-up is drained but NOT re-dispatched.
    CyberUIScene* scene = cyberui_scene_create(64, 64);
    CHECK(scene != nullptr);
    CHECK(cyberui_scene_add_dyson_canvas(scene, 0, 0, 32, 32) == CYBERUI_OK);
    void* loop2 = cyberui_event_loop_init(g_pool, need, scene);
    CHECK(loop2 != nullptr);

    CHECK(cyberui_event_loop_inject(loop2, CYBERUI_EVENT_KEY_DOWN, '\r', 0, 0, 0, 0, 0) ==
          CYBERUI_OK);
    CHECK(cyberui_event_loop_drain(loop2, 1) == 1u);
    cyberui_event_loop_stats(loop2, stats);
    CHECK(stats[2] == 1u);  // dispatched
    CHECK(stats[3] == 0u);
    cyberui_event_loop_last_event(loop2, last);
    CHECK(last[7] == 0);  // routed

    // A key-up takes the same code path as before, but must not toggle state.
    CHECK(cyberui_event_loop_inject(loop2, CYBERUI_EVENT_KEY_UP, '\r', 0, 0, 0, 0, 0) ==
          CYBERUI_OK);
    CHECK(cyberui_event_loop_drain(loop2, 1) == 1u);
    cyberui_event_loop_stats(loop2, stats);
    CHECK(stats[2] == 2u);  // dispatched (drained)
    CHECK(stats[3] == 0u);  // no failure
    cyberui_event_loop_last_event(loop2, last);
    CHECK(last[0] == CYBERUI_EVENT_KEY_UP);
    CHECK(last[7] == 0);  // routed, not re-dispatched

    // The stats alone cannot distinguish "drained" from "re-dispatched", so
    // prove it observably: a key-down edits the omnibox (frame changes), a
    // key-up must leave the frame untouched and dirty nothing.
    {
        CyberUIScene* ks = cyberui_scene_create(64, 64);
        CHECK(ks != nullptr);
        CHECK(cyberui_scene_add_omnibox_bar(ks, nullptr) == CYBERUI_OK);
        CyberUISurface* ks_surf = cyberui_surface_create(64, 64);
        CHECK(ks_surf != nullptr);
        cyberui_surface_clear(ks_surf, 0x000000FFu);
        void* kloop = cyberui_event_loop_init(g_pool_b + 1, need, ks);
        CHECK(kloop != nullptr);

        uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};
        CHECK(cyberui_surface_render_dirty(ks, ks_surf, damage) >= 1);
        char before[65] = {}, after_down[65] = {}, after_up[65] = {};
        CHECK(cyberui_surface_sha256(ks_surf, before) == CYBERUI_OK);

        CHECK(cyberui_event_loop_inject(kloop, CYBERUI_EVENT_KEY_DOWN, 'a', 0, 0, 0, 0, 0) ==
              CYBERUI_OK);
        CHECK(cyberui_event_loop_drain(kloop, 1) == 1u);
        CHECK(cyberui_surface_render_dirty(ks, ks_surf, damage) >= 1);
        CHECK(cyberui_surface_sha256(ks_surf, after_down) == CYBERUI_OK);
        CHECK(std::strcmp(before, after_down) != 0);

        CHECK(cyberui_event_loop_inject(kloop, CYBERUI_EVENT_KEY_UP, 'a', 0, 0, 0, 0, 0) ==
              CYBERUI_OK);
        CHECK(cyberui_event_loop_drain(kloop, 1) == 1u);
        CHECK(cyberui_surface_render_dirty(ks, ks_surf, damage) == 0);  // nothing re-dirtied
        CHECK(cyberui_surface_sha256(ks_surf, after_up) == CYBERUI_OK);
        CHECK(std::strcmp(after_down, after_up) == 0);

        cyberui_surface_destroy(ks_surf);
        cyberui_scene_destroy(ks);
    }

    // Pointer events have no scene entry point: drained, counted unrouted.
    CHECK(cyberui_event_loop_inject(loop2, CYBERUI_EVENT_POINTER_DOWN, 1, 0, 11, 12, 0, 0) ==
          CYBERUI_OK);
    CHECK(cyberui_event_loop_drain(loop2, 1) == 1u);
    cyberui_event_loop_stats(loop2, stats);
    CHECK(stats[4] == 1u);  // unrouted
    cyberui_event_loop_last_event(loop2, last);
    CHECK(last[3] == 11 && last[4] == 12);
    CHECK(last[7] == -3);  // kNoSceneRoute

    // Resize/expose are presentation concerns the loop accepts; close latches.
    CHECK(cyberui_event_loop_inject(loop2, CYBERUI_EVENT_RESIZE, 0, 0, 0, 0, 80, 60) ==
          CYBERUI_OK);
    CHECK(cyberui_event_loop_drain(loop2, 1) == 1u);
    cyberui_event_loop_last_event(loop2, last);
    CHECK(last[5] == 80 && last[6] == 60 && last[7] == 0);
    CHECK(cyberui_event_loop_inject(loop2, CYBERUI_EVENT_CLOSE, 0, 0, 0, 0, 0, 0) == CYBERUI_OK);
    CHECK(cyberui_event_loop_drain(loop2, 1) == 1u);
    cyberui_event_loop_stats(loop2, stats);
    CHECK(stats[7] == 1u);  // closed

    // An empty queue returns immediately (non-blocking seam, no spin).
    CHECK(cyberui_event_loop_drain(loop2, 4) == 0u);

    // Native backends that were not compiled in are typed NODATA, not a
    // silent success: the drain returns immediately and increments nodata.
    for (std::uint32_t backend : {CYBERUI_BACKEND_X11, CYBERUI_BACKEND_WAYLAND}) {
        CHECK(cyberui_event_loop_set_backend(loop2, backend) == CYBERUI_OK);
        const char* status = cyberui_event_loop_status(loop2);
        CHECK(std::strncmp(status, "NODATA:", 7) == 0);
        CHECK(std::strstr(status, backend == CYBERUI_BACKEND_X11 ? "x11" : "wayland") != nullptr);
        std::printf("event-loop backend %u: %s\n", backend, status);
        CHECK(cyberui_event_loop_drain(loop2, 4) == 0u);
    }

    // Zero heap allocations while draining a routed frame.
    for (int warm = 0; warm < 2; ++warm) {
        CHECK(cyberui_event_loop_inject(loop2, CYBERUI_EVENT_KEY_DOWN, 'x', 0, 0, 0, 0, 0) ==
              CYBERUI_OK);
        CHECK(cyberui_event_loop_drain(loop2, 1) == 1u);
    }
    CHECK(cyberui_event_loop_inject(loop2, CYBERUI_EVENT_KEY_DOWN, 'x', 0, 0, 0, 0, 0) ==
          CYBERUI_OK);
    count_start();
    const std::uint32_t drained = cyberui_event_loop_drain(loop2, 1);
    const unsigned long long allocs = count_stop();
    CHECK(drained == 1u);
    CHECK(allocs == 0);
    std::printf("event-loop allocs/drained event: %llu\n", allocs);

    cyberui_scene_destroy(scene);
}

// --- Glyph atlas -----------------------------------------------------------

void test_glyph_atlas() {
    const std::size_t need = cyberui_glyph_atlas_storage_bytes();
    CHECK(need > 0);
    CHECK(cyberui_glyph_atlas_slots() == 256u);
    CHECK(cyberui_glyph_atlas_subpixel_buckets() == 4u);
    CHECK(cyberui_glyph_atlas_init(nullptr, need) == nullptr);
    CHECK(cyberui_glyph_atlas_init(g_pool, need - 16) == nullptr);
    void* atlas = cyberui_glyph_atlas_init(g_pool + 1, need);
    CHECK(atlas != nullptr);

    std::uint32_t w = 0, h = 0, stride = 0;
    const std::uint8_t* b0 =
        cyberui_glyph_lookup(atlas, 'A', 16, 0, &w, &h, &stride);
    CHECK(b0 != nullptr);
    CHECK(w == 16u && h == 16u && stride == 16u);
    std::uint8_t copy0[32 * 32] = {};
    if (b0 != nullptr) std::memcpy(copy0, b0, static_cast<std::size_t>(w) * h);

    // The four subpixel phases must genuinely change coverage (a bucket that
    // never differs would be a fake subpixel atlas).
    for (std::uint8_t bucket = 1; bucket < 4; ++bucket) {
        const std::uint8_t* b = cyberui_glyph_lookup(atlas, 'A', 16, bucket, &w, &h, &stride);
        CHECK(b != nullptr);
        if (b != nullptr) CHECK(std::memcmp(copy0, b, 16u * 16u) != 0);
    }

    // Determinism: the same key returns the same bytes, and a second atlas
    // built from scratch reproduces them byte-for-byte.
    const std::uint8_t* again = cyberui_glyph_lookup(atlas, 'A', 16, 0, &w, &h, &stride);
    CHECK(again != nullptr);
    if (again != nullptr) CHECK(std::memcmp(copy0, again, 16u * 16u) == 0);

    void* atlas2 = cyberui_glyph_atlas_init(g_pool_b + 1, need);
    CHECK(atlas2 != nullptr);
    for (std::uint32_t cp = 0; cp < 8; ++cp) {
        for (std::uint8_t bucket = 0; bucket < 4; ++bucket) {
            std::uint32_t w1 = 0, h1 = 0, s1 = 0, w2 = 0, h2 = 0, s2 = 0;
            const std::uint8_t* x = cyberui_glyph_lookup(atlas, cp, 12, bucket, &w1, &h1, &s1);
            const std::uint8_t* y = cyberui_glyph_lookup(atlas2, cp, 12, bucket, &w2, &h2, &s2);
            CHECK(x != nullptr && y != nullptr);
            CHECK(w1 == w2 && h1 == h2 && s1 == s2);
            if (x != nullptr && y != nullptr) {
                CHECK(std::memcmp(x, y, static_cast<std::size_t>(w1) * h1) == 0);
            }
        }
    }

    // Typed rejections: size bounds, bucket bound, null handle.
    CHECK(cyberui_glyph_lookup(atlas, 'A', 5, 0, nullptr, nullptr, nullptr) == nullptr);
    CHECK(cyberui_glyph_lookup(atlas, 'A', 33, 0, nullptr, nullptr, nullptr) == nullptr);
    CHECK(cyberui_glyph_lookup(atlas, 'A', 16, 4, nullptr, nullptr, nullptr) == nullptr);
    CHECK(cyberui_glyph_lookup(nullptr, 'A', 16, 0, nullptr, nullptr, nullptr) == nullptr);

    std::uint64_t stats[4] = {};
    cyberui_glyph_atlas_stats(atlas, stats);
    CHECK(stats[3] == stats[0] + stats[1]);  // lookups == hits + misses
    CHECK(stats[0] > 0u);                    // the repeat lookup hit
    CHECK(stats[1] > 0u);                    // the first lookups missed

    // Capacity is finite: walking 300 distinct keys must evict.
    for (std::uint32_t cp = 0; cp < 300; ++cp) {
        CHECK(cyberui_glyph_lookup(atlas, 0x100 + cp, 10, 0, nullptr, nullptr, nullptr) != nullptr);
    }
    cyberui_glyph_atlas_stats(atlas, stats);
    CHECK(stats[2] > 0u);  // evictions

    // Zero heap allocations for a measured run of lookups.
    for (int warm = 0; warm < 4; ++warm) {
        (void)cyberui_glyph_lookup(atlas, 'Z', 20, 2, nullptr, nullptr, nullptr);
    }
    count_start();
    for (std::uint32_t i = 0; i < 64; ++i) {
        (void)cyberui_glyph_lookup(atlas, 'a' + (i % 26), static_cast<std::uint16_t>(8 + i % 20),
                                  static_cast<std::uint8_t>(i % 4), nullptr, nullptr, nullptr);
    }
    const unsigned long long allocs = count_stop();
    CHECK(allocs == 0);
    std::printf("glyph-atlas allocs/64 lookups: %llu\n", allocs);

    cyberui_glyph_atlas_reset(atlas);
    cyberui_glyph_atlas_stats(atlas, stats);
    CHECK(stats[0] == 0u && stats[1] == 0u && stats[2] == 0u && stats[3] == 0u);
}

// --- Accessibility tree ----------------------------------------------------

void test_ax_snapshot() {
    const std::size_t need = cyberui_ax_snapshot_storage_bytes();
    CHECK(need > 0);
    CHECK(cyberui_ax_capacity() == 256u);
    CHECK(cyberui_ax_snapshot_init(nullptr, need) == nullptr);
    CHECK(cyberui_ax_snapshot_init(g_pool, need - 16) == nullptr);
    void* ax = cyberui_ax_snapshot_init(g_pool + 1, need);
    CHECK(ax != nullptr);
    CHECK(cyberui_ax_node_count(ax) == 0u);
    CHECK(cyberui_ax_generation(ax) == 0u);

    cyberui_ax_snapshot_begin(ax);
    CHECK(cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "cockpit", 0, 0, 480,
                              400) == CYBERUI_OK);
    CHECK(cyberui_ax_add_node(ax, 0, CYBERUI_AX_ROLE_BUTTON, "run", 10, 10, 80, 24) == CYBERUI_OK);
    // Typed rejections: bad parent, null handle.
    CHECK(cyberui_ax_add_node(ax, 9, CYBERUI_AX_ROLE_TEXT, "orphan", 0, 0, 1, 1) ==
          CYBERUI_EINVAL);
    CHECK(cyberui_ax_add_node(nullptr, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "x", 0, 0, 1,
                              1) == CYBERUI_EINVAL);
    CHECK(cyberui_ax_snapshot_commit(ax) == 2);
    CHECK(cyberui_ax_generation(ax) == 1u);

    std::uint16_t parent = 0;
    std::uint8_t role = 0;
    char label[48] = {};
    float bounds[4] = {};
    CHECK(cyberui_ax_node_get(ax, 1, &parent, &role, label, sizeof label, bounds) == CYBERUI_OK);
    CHECK(parent == 0u);
    CHECK(role == CYBERUI_AX_ROLE_BUTTON);
    CHECK(std::strcmp(label, "run") == 0);
    CHECK(bounds[0] == 10.0f && bounds[1] == 10.0f && bounds[2] == 80.0f && bounds[3] == 24.0f);
    CHECK(cyberui_ax_node_get(ax, 2, nullptr, nullptr, nullptr, 0, nullptr) == CYBERUI_EINVAL);
    // A short caller buffer still gets a NUL-terminated label.
    char tiny[3] = {'x', 'x', 'x'};
    CHECK(cyberui_ax_node_get(ax, 1, nullptr, nullptr, tiny, sizeof tiny, nullptr) == CYBERUI_OK);
    CHECK(std::strcmp(tiny, "ru") == 0);

    // Visibility is per node, defaults visible, and is part of the digest.
    CHECK(cyberui_ax_node_visible(ax, 1) == 1);
    CHECK(cyberui_ax_set_node_visible(ax, 1, 0) == CYBERUI_OK);
    CHECK(cyberui_ax_node_visible(ax, 1) == 0);
    CHECK(cyberui_ax_set_node_visible(ax, 99, 0) == CYBERUI_EINVAL);
    std::uint64_t digest_hidden[2] = {};
    cyberui_ax_snapshot_digest(ax, digest_hidden);
    CHECK(cyberui_ax_set_node_visible(ax, 1, 1) == CYBERUI_OK);
    std::uint64_t digest_visible[2] = {};
    cyberui_ax_snapshot_digest(ax, digest_visible);
    CHECK(digest_hidden[0] != digest_visible[0]);

    // Deterministic digest across identical frames.
    std::uint64_t d1[2] = {}, d2[2] = {};
    cyberui_ax_snapshot_digest(ax, d1);
    cyberui_ax_snapshot_digest(ax, d2);
    CHECK(d1[0] == d2[0] && d1[1] == d2[1]);

    // Atomic publish: a rejected add never destroys the committed frame.
    {
        CHECK(cyberui_ax_node_count(ax) == 2u);
        cyberui_ax_snapshot_begin(ax);
        CHECK(cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "new", 0, 0,
                                  1, 1) == CYBERUI_OK);
        CHECK(cyberui_ax_add_node(ax, 9, CYBERUI_AX_ROLE_TEXT, "orphan", 0, 0, 1, 1) ==
              CYBERUI_EINVAL);
        // Readback still sees the previous committed frame, not the staged one.
        CHECK(cyberui_ax_node_count(ax) == 2u);
        char kept[48] = {};
        CHECK(cyberui_ax_node_get(ax, 1, nullptr, nullptr, kept, sizeof kept, nullptr) ==
              CYBERUI_OK);
        CHECK(std::strcmp(kept, "run") == 0);
        // commit() is the publish point of the valid staged frame.
        CHECK(cyberui_ax_snapshot_commit(ax) == 1);
        CHECK(cyberui_ax_node_count(ax) == 1u);
    }

    // Role spellings are static and total.
    CHECK(std::strcmp(cyberui_ax_role_name(CYBERUI_AX_ROLE_ROOT), "root") == 0);
    CHECK(std::strcmp(cyberui_ax_role_name(CYBERUI_AX_ROLE_BUTTON), "button") == 0);
    CHECK(std::strcmp(cyberui_ax_role_name(CYBERUI_AX_ROLE_SLIDER), "slider") == 0);
    CHECK(std::strcmp(cyberui_ax_role_name(200), "unknown") == 0);

    // Scene -> AX bridge: one root plus one child per widget in paint order.
    {
        CyberUIScene* scene = cyberui_scene_create(320, 200);
        CHECK(scene != nullptr);
        CHECK(cyberui_scene_add_collapsible_rail(scene, 0, 0, 100, 100) == CYBERUI_OK);
        CHECK(cyberui_scene_add_dyson_canvas(scene, 100, 0, 120, 80) == CYBERUI_OK);
        CHECK(cyberui_scene_add_omnibox_bar(scene, nullptr) == CYBERUI_OK);
        CHECK(cyberui_scene_add_slide_up_hud(scene, 0, 100, 100, 40) == CYBERUI_OK);
        CHECK(cyberui_scene_add_glass_box_inspector(scene, 0, 140, 100, 40) == CYBERUI_OK);

        CHECK(cyberui_ax_emit_scene(scene, ax) == 6);
        CHECK(cyberui_ax_node_count(ax) == 6u);
        std::uint16_t parent = 1;
        std::uint8_t role = 0;
        char label[48] = {};
        float bounds[4] = {};
        CHECK(cyberui_ax_node_get(ax, 0, &parent, &role, label, sizeof label, bounds) ==
              CYBERUI_OK);
        CHECK(parent == CYBERUI_AX_NO_PARENT && role == CYBERUI_AX_ROLE_ROOT);
        CHECK(std::strcmp(label, "cockpit") == 0);
        CHECK(bounds[2] == 320.0f && bounds[3] == 200.0f);
        CHECK(cyberui_ax_node_get(ax, 1, &parent, &role, label, sizeof label, bounds) ==
              CYBERUI_OK);
        CHECK(parent == 0u && role == CYBERUI_AX_ROLE_LIST);
        CHECK(std::strcmp(label, "lane rail") == 0);
        CHECK(bounds[0] == 0.0f && bounds[1] == 0.0f && bounds[2] == 100.0f &&
              bounds[3] == 100.0f);
        CHECK(cyberui_ax_node_get(ax, 3, &parent, &role, label, sizeof label, bounds) ==
              CYBERUI_OK);
        CHECK(role == CYBERUI_AX_ROLE_TEXT && std::strcmp(label, "omnibox") == 0);
        // Typed rejections for the bridge.
        CHECK(cyberui_ax_emit_scene(nullptr, ax) == CYBERUI_EINVAL);
        CHECK(cyberui_ax_emit_scene(scene, nullptr) == CYBERUI_EINVAL);

        // Deterministic digest across two emissions of the same scene.
        std::uint64_t e1[2] = {}, e2[2] = {};
        CHECK(cyberui_ax_emit_scene(scene, ax) == 6);
        cyberui_ax_snapshot_digest(ax, e1);
        CHECK(cyberui_ax_emit_scene(scene, ax) == 6);
        cyberui_ax_snapshot_digest(ax, e2);
        CHECK(e1[0] == e2[0] && e1[1] == e2[1]);

        // Zero heap allocations for the bridge frame.
        for (int warm = 0; warm < 2; ++warm) (void)cyberui_ax_emit_scene(scene, ax);
        count_start();
        const int emitted = cyberui_ax_emit_scene(scene, ax);
        const unsigned long long bridge_allocs = count_stop();
        CHECK(emitted == 6);
        CHECK(bridge_allocs == 0);
        std::printf("ax-bridge allocs/scene frame: %llu\n", bridge_allocs);

        cyberui_scene_destroy(scene);
    }

    // Truncation is counted, never hidden: a 60-byte label keeps 47 + NUL.
    {
        char long_label[61];
        std::memset(long_label, 'L', 60);
        long_label[60] = '\0';
        cyberui_ax_snapshot_begin(ax);
        CHECK(cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, long_label, 0, 0,
                                  1, 1) == CYBERUI_OK);
        CHECK(cyberui_ax_snapshot_commit(ax) == 1);
        CHECK(cyberui_ax_label_truncations(ax) == 13u);  // 60 - 47
        char readback[48] = {};
        CHECK(cyberui_ax_node_get(ax, 0, nullptr, nullptr, readback, sizeof readback, nullptr) ==
              CYBERUI_OK);
        CHECK(std::strlen(readback) == 47u);
    }

    // Fixed capacity: the 257th node is rejected and counted, the 256 remain.
    cyberui_ax_snapshot_begin(ax);
    CHECK(cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "root", 0, 0, 1,
                              1) == CYBERUI_OK);
    for (std::uint32_t i = 1; i < 256; ++i) {
        CHECK(cyberui_ax_add_node(ax, 0, CYBERUI_AX_ROLE_TEXT, "n", 0, 0, 1, 1) == CYBERUI_OK);
    }
    CHECK(cyberui_ax_add_node(ax, 0, CYBERUI_AX_ROLE_TEXT, "overflow", 0, 0, 1, 1) == CYBERUI_ECAP);
    CHECK(cyberui_ax_overflow_count(ax) == 1u);
    CHECK(cyberui_ax_snapshot_commit(ax) == 256);

    // Zero heap allocations for a full 256-node frame.
    for (int warm = 0; warm < 2; ++warm) {
        cyberui_ax_snapshot_begin(ax);
        (void)cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "warm", 0, 0, 1, 1);
        (void)cyberui_ax_snapshot_commit(ax);
    }
    count_start();
    cyberui_ax_snapshot_begin(ax);
    (void)cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "root", 0, 0, 480,
                             400);
    for (std::uint32_t i = 1; i < 256; ++i) {
        (void)cyberui_ax_add_node(ax, 0, CYBERUI_AX_ROLE_TEXT, "frame", static_cast<float>(i), 0,
                                  1, 1);
    }
    const int committed = cyberui_ax_snapshot_commit(ax);
    const unsigned long long allocs = count_stop();
    CHECK(committed == 256);
    CHECK(allocs == 0);
    std::printf("ax-snapshot allocs/256-node frame: %llu\n", allocs);

    // Non-vacuity: the counter must see a real heap allocation.
    count_start();
    {
        std::string heap_probe(4096, 'x');
        volatile char first = heap_probe[0];
        (void)first;
    }
    CHECK(count_stop() > 0);
}

}  // namespace

void run() {
    CHECK(cyberui_hotpath_abi_version() == ((0u << 16) | 1u));
    test_event_loop();
    test_glyph_atlas();
    test_ax_snapshot();
}
TEST_MAIN()
