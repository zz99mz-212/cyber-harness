/*
 * tests/test_cyberui_rt.cpp - Plan 31 CW_31_37 LD_PRELOAD zero-alloc / zero-lock
 * RT trap verification for gui/cyberui's retained-mode cockpit render + AX tree.
 *
 * Run with:
 *   LD_PRELOAD=./build/librt_audit_preload.so ./build/test_cyberui_rt
 *
 * Proves:
 *   1. The LD_PRELOAD trap (`cyber_rt_guard_enter`/`leave`,
 *      `cyber_rt_alloc_violations`, `cyber_rt_lock_violations`) is live.
 *   2. Steady-state `cyberui_surface_render_dirty()` and the AX snapshot frame
 *      perform ZERO heap allocations and ZERO mutex acquisitions under the
 *      interposed malloc/calloc/realloc/pthread_mutex_lock trap.
 *   3. Non-vacuity negative control: a deliberate heap allocation inside the
 *      RT guard MUST increment `cyber_rt_alloc_violations() > 0`.
 *
 * Reconciled against the shipped gui/cyberui/include/cyberui/cyberui.h:
 * the scene ABI and the AX snapshot are now declared by the public header, so
 * the old local extern "C" mirror was dropped. The one genuine shape change is
 * cyberui_ax_add_node: the old prototype took integer bounds plus a trailing
 * `flags` word, the shipped ABI takes float bounds and no flags (visibility is
 * a per-node setter, default visible). The intent - a two-node root+canvas
 * frame built inside the guard - is unchanged.
 */
#include "cyberui/cyberui.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>

namespace {

using VoidFn = void (*)(void);
using CountFn = std::uint64_t (*)(void);

struct RtTrap {
    VoidFn  enter{nullptr};
    VoidFn  leave{nullptr};
    VoidFn  reset{nullptr};
    CountFn allocs{nullptr};
    CountFn locks{nullptr};

    bool loaded() const noexcept {
        return enter && leave && reset && allocs && locks;
    }
};

RtTrap resolve_rt_trap() {
    RtTrap t;
    t.enter  = reinterpret_cast<VoidFn>(::dlsym(RTLD_DEFAULT, "cyber_rt_guard_enter"));
    t.leave  = reinterpret_cast<VoidFn>(::dlsym(RTLD_DEFAULT, "cyber_rt_guard_leave"));
    t.reset  = reinterpret_cast<VoidFn>(::dlsym(RTLD_DEFAULT, "cyber_rt_reset_violations"));
    t.allocs = reinterpret_cast<CountFn>(::dlsym(RTLD_DEFAULT, "cyber_rt_alloc_violations"));
    t.locks  = reinterpret_cast<CountFn>(::dlsym(RTLD_DEFAULT, "cyber_rt_lock_violations"));
    return t;
}

} // namespace

int main() {
    const RtTrap trap = resolve_rt_trap();
    if (!trap.loaded()) {
        std::fprintf(stderr,
                     "NODATA:rt-preload-absent:run with LD_PRELOAD=./build/librt_audit_preload.so\n");
        return 2;
    }

    // Pre-allocate scene, surface, and AX snapshot storage OUTSIDE the RT guard.
    CyberUISurface* surf = cyberui_surface_create(640, 360);
    CyberUIScene* scene = cyberui_scene_create(640, 360);
    if (!surf || !scene) {
        std::fprintf(stderr, "RED:cyberui-rt-init-failed\n");
        return 1;
    }

    if (cyberui_scene_add_collapsible_rail(scene, 0, 0, 120, 360) != CYBERUI_OK ||
        cyberui_scene_add_dyson_canvas(scene, 120, 0, 520, 260) != CYBERUI_OK ||
        cyberui_scene_add_slide_up_hud(scene, 120, 260, 520, 100) != CYBERUI_OK) {
        std::fprintf(stderr, "RED:cyberui-rt-widget-add-failed\n");
        cyberui_scene_destroy(scene);
        cyberui_surface_destroy(surf);
        return 1;
    }

    float cov[144] = {};
    for (int i = 0; i < 12; ++i) cov[i * 12 + i] = 1.0f;
    float pr = 0.0f;
    if (cyberui_scene_add_rotor12d_canvas(scene, cov, &pr) != CYBERUI_OK) {
        std::fprintf(stderr, "RED:cyberui-rt-rotor-add-failed\n");
        cyberui_scene_destroy(scene);
        cyberui_surface_destroy(surf);
        return 1;
    }

    const std::size_t ax_bytes = cyberui_ax_snapshot_storage_bytes();
    // Storage is caller-owned; one heap allocation here, before the guard.
    std::uint64_t* ax_buf = static_cast<std::uint64_t*>(std::calloc(
        (ax_bytes + sizeof(std::uint64_t) - 1u) / sizeof(std::uint64_t), sizeof(std::uint64_t)));
    if (ax_buf == nullptr) {
        std::fprintf(stderr, "RED:cyberui-ax-storage-alloc-failed\n");
        cyberui_scene_destroy(scene);
        cyberui_surface_destroy(surf);
        return 1;
    }
    void* ax = cyberui_ax_snapshot_init(ax_buf, ax_bytes);
    if (!ax) {
        std::fprintf(stderr, "RED:cyberui-ax-init-failed\n");
        std::free(ax_buf);
        cyberui_scene_destroy(scene);
        cyberui_surface_destroy(surf);
        return 1;
    }

    std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {};
    // Warm up one frame outside the RT guard (lazy init, first-touch caches).
    const int warm_rects = cyberui_surface_render_dirty(scene, surf, damage);
    if (warm_rects < 1) {
        std::fprintf(stderr, "RED:cyberui-rt-warm-render-empty:%d\n", warm_rects);
        std::free(ax_buf);
        cyberui_scene_destroy(scene);
        cyberui_surface_destroy(surf);
        return 1;
    }

    // 1. Hot-path RT check: 60 frames of key dispatch + dirty render + AX frame.
    // The rail has 6 cards and the rotor appends to its history, so every key
    // dispatch genuinely re-dirties widgets: the render work is not vacuous.
    int hot_rects = 0;
    int hot_commits = 0;
    trap.reset();
    trap.enter();
    for (int f = 0; f < 60; ++f) {
        (void)cyberui_scene_dispatch_key(scene, CYBERUI_KEY_DOWN, 0);
        const int rects = cyberui_surface_render_dirty(scene, surf, damage);
        if (rects < 1) {
            trap.leave();
            std::fprintf(stderr, "RED:cyberui-rt-hot-render-empty:frame=%d:rects=%d\n", f, rects);
            std::free(ax_buf);
            cyberui_scene_destroy(scene);
            cyberui_surface_destroy(surf);
            return 1;
        }
        hot_rects += rects;
        cyberui_ax_snapshot_begin(ax);
        if (cyberui_ax_add_node(ax, CYBERUI_AX_NO_PARENT, CYBERUI_AX_ROLE_ROOT, "cockpit-root",
                                0.0f, 0.0f, 640.0f, 360.0f) != CYBERUI_OK ||
            cyberui_ax_add_node(ax, 0u, CYBERUI_AX_ROLE_CANVAS, "dyson-canvas", 120.0f, 0.0f,
                                520.0f, 260.0f) != CYBERUI_OK) {
            trap.leave();
            std::fprintf(stderr, "RED:cyberui-rt-ax-add-failed:frame=%d\n", f);
            std::free(ax_buf);
            cyberui_scene_destroy(scene);
            cyberui_surface_destroy(surf);
            return 1;
        }
        const int committed = cyberui_ax_snapshot_commit(ax);
        if (committed != 2) {
            trap.leave();
            std::fprintf(stderr, "RED:cyberui-rt-ax-commit-unexpected:frame=%d:committed=%d\n", f,
                         committed);
            std::free(ax_buf);
            cyberui_scene_destroy(scene);
            cyberui_surface_destroy(surf);
            return 1;
        }
        hot_commits += committed;
    }
    trap.leave();

    const std::uint64_t hot_allocs = trap.allocs();
    const std::uint64_t hot_locks  = trap.locks();
    if (hot_allocs != 0 || hot_locks != 0) {
        std::fprintf(stderr, "RED:cyberui-rt-alloc:allocs=%llu:locks=%llu\n",
                     static_cast<unsigned long long>(hot_allocs),
                     static_cast<unsigned long long>(hot_locks));
        std::free(ax_buf);
        cyberui_scene_destroy(scene);
        cyberui_surface_destroy(surf);
        return 1;
    }

    // 2. Non-vacuity negative control: deliberate malloc inside guard MUST trip.
    trap.reset();
    trap.enter();
    volatile void* probe = std::malloc(64);
    if (probe != nullptr) {
        std::free(const_cast<void*>(probe));
    }
    trap.leave();
    const std::uint64_t neg_allocs = trap.allocs();
    if (neg_allocs == 0) {
        std::fprintf(stderr, "RED:cyberui-rt-trap-vacuous:malloc-not-caught\n");
        std::free(ax_buf);
        cyberui_scene_destroy(scene);
        cyberui_surface_destroy(surf);
        return 1;
    }

    const std::uint32_t ax_nodes = cyberui_ax_node_count(ax);
    // The shipped ABI defaults every added node to visible (the dropped flags
    // word used to carry the same default).
    const int child_visible = cyberui_ax_node_visible(ax, 1);
    std::free(ax_buf);
    cyberui_scene_destroy(scene);
    cyberui_surface_destroy(surf);

    if (ax_nodes != 2u) {
        std::fprintf(stderr, "RED:cyberui-ax-count-unexpected:%u\n", ax_nodes);
        return 1;
    }
    if (child_visible != 1) {
        std::fprintf(stderr, "RED:cyberui-ax-child-hidden:%d\n", child_visible);
        return 1;
    }

    std::printf("PASS:test_cyberui_rt hot_allocs=0 hot_locks=0 neg_control_allocs=%llu "
                "ax_nodes=%u warm_rects=%d hot_rects=%d hot_commits=%d pr=%.3f\n",
                static_cast<unsigned long long>(neg_allocs), ax_nodes, warm_rects, hot_rects,
                hot_commits, static_cast<double>(pr));
    return 0;
}
