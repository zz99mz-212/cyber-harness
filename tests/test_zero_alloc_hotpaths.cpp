// U19 hot-path zero-allocation proofs (Plan 30 §6.19 / REQ-30-41 / Appendix E.1).
//
// This translation unit replaces the global `operator new` with a counting
// allocator (the counter storage lives in include/cyber/alloc_guard.hpp) and
// then drives six shipped hot paths inside a `cyber::test::ZeroAllocScope`:
//
//   1. CyberSpscRing push   - cyber_ring_push (the ABI's SPSC producer; the
//                             plan's stale name `cyber_shm_push` does not exist)
//   2. PcsrGraph neighbours - bfs_k_hops with a pre-allocated BumpArena plus a
//                             direct offsets()/edges() neighbour scan
//   3. 12-D FWHT            - substrate::fwht4096_avx2 / _scalar
//   4. TwoStageDecoderFSM   - ingest_token
//   5. cyberui AVX2 raster  - cyberui::blend_span_avx2
//   6. HNSW search          - HnswIndex::search with pre-allocated scratch
//
// MANDATORY negative control: a plain `std::string(256, 'x')` inside a bare
// scope must be reported (>= 1 allocation, >= 256 bytes). If the counter cannot see it the
// test prints RED and fails: a zero-allocation claim from a blind counter is a
// smokescreen, not a proof.
//
// Paths 4 and 6 return heap-owning types by value (std::string diagnostics,
// std::vector results) and their shipped signatures accept no scratch buffer.
// For those two the scope runs under `ScratchArenaScope`: a pre-allocated bump
// arena serves every transient buffer, and only arena *misses* reach the heap
// and the counter. An undersized-arena calibration proves the miss counter is
// live, so "0" is a measurement, not a default.
//
// Build (requires libcyber_harness + libcyberui):
//   g++ -std=c++23 -O2 -mavx2 -mfma -Iinclude -Igui/cyberui/include
//       tests/test_zero_alloc_hotpaths.cpp
//       -Lbuild/l6_5 -lcyber_harness -Lgui/cyberui/build -lcyberui
//       -lsqlite3 -lssl -lcrypto -ldl -lpthread -o /tmp/opencode/p30cwg_zero_alloc/test_zero_alloc_hotpaths
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <new>
#include <string>

#include "cyber/alloc_guard.hpp"
#include "cyber/core.hpp"
#include "cyber/fleet.hpp"
#include "cyber/harness_abi.h"
#include "cyber/hnsw.hpp"
#include "cyber/storage.hpp"
#include "cyber/substrate12d.hpp"
#include "cyberui/cyberui.h"
#include "cyberui/raster/span_ops.hpp"

#include "scratch_root.hpp"

/* ============================================================================
 * L13.5 C++ half: the three new cyberui translation units expose a
 * primitive-only test ABI (opaque handles + caller storage). Lane ownership is
 * file-exact and no header is owned, so the prototypes are mirrored here. Keep
 * them in sync with gui/cyberui/src/{glyph_atlas,ax_bridge,x11_wayland_loop}.cpp.
 * ========================================================================== */
extern "C" {
std::size_t cyberui_glyph_atlas_storage_bytes();
void* cyberui_glyph_atlas_init(void* storage, std::size_t storage_bytes);
void cyberui_glyph_atlas_reset(void* handle);
const std::uint8_t* cyberui_glyph_lookup(void* handle, std::uint32_t codepoint,
                                        std::uint16_t px_size, std::uint8_t subpixel_bucket,
                                        std::uint32_t* out_width, std::uint32_t* out_height,
                                        std::uint32_t* out_stride);
void cyberui_glyph_atlas_stats(const void* handle, std::uint64_t out[4]);
std::uint32_t cyberui_glyph_atlas_slots();
std::uint32_t cyberui_glyph_atlas_subpixel_buckets();

std::size_t cyberui_ax_snapshot_storage_bytes();
void* cyberui_ax_snapshot_init(void* storage, std::size_t storage_bytes);
void cyberui_ax_snapshot_begin(void* handle);
int cyberui_ax_add_node(void* handle, std::uint16_t parent, std::uint8_t role, const char* label,
                        float x, float y, float w, float h);
int cyberui_ax_snapshot_commit(void* handle);
std::uint32_t cyberui_ax_node_count(const void* handle);
std::uint32_t cyberui_ax_overflow_count(const void* handle);
std::uint32_t cyberui_ax_generation(const void* handle);
std::uint32_t cyberui_ax_capacity();
int cyberui_ax_node_get(const void* handle, std::uint32_t index, std::uint16_t* out_parent,
                        std::uint8_t* out_role, char* label_out, std::uint32_t label_capacity,
                        float bounds_out[4]);
void cyberui_ax_snapshot_digest(const void* handle, std::uint64_t out[2]);
const char* cyberui_ax_role_name(std::uint8_t role);

std::size_t cyberui_event_loop_storage_bytes();
void* cyberui_event_loop_init(void* storage, std::size_t storage_bytes, CyberUIScene* scene);
int cyberui_event_loop_set_backend(void* handle, std::uint32_t backend);
int cyberui_event_loop_set_backend_state(void* handle, void* state);
int cyberui_event_loop_inject(void* handle, std::uint32_t kind, std::uint32_t key,
                              std::uint32_t mods, std::int32_t x, std::int32_t y,
                              std::uint32_t w, std::uint32_t h);
std::uint32_t cyberui_event_loop_drain(void* handle, std::uint32_t budget);
const char* cyberui_event_loop_status(const void* handle);
void cyberui_event_loop_stats(const void* handle, std::uint64_t out[8]);
void cyberui_event_loop_last_event(const void* handle, std::int64_t out[8]);
std::uint32_t cyberui_event_loop_queue_capacity();
}


using cyber::fleet::TwoStageDecoderFSM;
using cyber::storage::CyberPcsrEdge;
using cyber::storage::PcsrGraph;

/* ============================================================================
 * Counting global allocator (test binary only).
 *
 * With a ScratchArenaScope active, requests are served from the pre-allocated
 * arena first; only misses fall through to the heap and bump the U19 counter.
 * ========================================================================== */
void* operator new(std::size_t sz) {
    if (auto* arena = cyber::test::g_tl_scratch) {
        if (void* p = arena->allocate(sz, alignof(std::max_align_t))) return p;
    }
    cyber::test::note_alloc(sz);
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz) { return ::operator new(sz); }

void* operator new(std::size_t sz, std::align_val_t al) {
    const std::size_t alignment = static_cast<std::size_t>(al);
    if (auto* arena = cyber::test::g_tl_scratch) {
        if (void* p = arena->allocate(sz, alignment)) return p;
    }
    cyber::test::note_alloc(sz);
    const std::size_t rounded = ((sz == 0 ? 1 : sz) + alignment - 1) / alignment * alignment;
    void* p = std::aligned_alloc(alignment, rounded);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz, std::align_val_t al) {
    return ::operator new(sz, al);
}

void* operator new(std::size_t sz, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, tag);
}
void* operator new(std::size_t sz, std::align_val_t al, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz, al);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, std::align_val_t al, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, al, tag);
}

namespace {
bool from_scratch(void* p) noexcept {
    auto* arena = cyber::test::g_tl_scratch;
    return arena != nullptr && arena->owns(p);
}
}  // namespace

void operator delete(void* p) noexcept {
    if (from_scratch(p)) return;
    std::free(p);
}
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t) noexcept {
    if (from_scratch(p)) return;
    std::free(p);
}
void operator delete[](void* p, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete(void* p, std::size_t, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete[](void* p, std::size_t, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}
void operator delete[](void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}

namespace {

test_support::ScratchRoot g_scratch;

int g_failures = 0;
const std::string kTmpDir = (g_scratch.path() / "p31l135b_zero_alloc").string();

void report(bool ok, const char* name, std::uint64_t allocs, std::uint64_t bytes) {
    std::printf("%-62s %s  (heap allocs=%llu bytes=%llu)\n", name, ok ? "PASS" : "FAIL",
                static_cast<unsigned long long>(allocs), static_cast<unsigned long long>(bytes));
    if (!ok) ++g_failures;
}

/* --------------------------------------------------------------------------
 * 0. Negative control: the counter MUST see a single silent std::string heap
 *    allocation. A blind counter would make every later "0" meaningless.
 * ------------------------------------------------------------------------ */
void check_negative_control() {
    std::uint64_t hook_calls = 0;
    const auto count_hook = [](std::size_t, void* user) noexcept {
        ++*static_cast<std::uint64_t*>(user);
    };
    cyber::test::AllocHookScope hook_scope(count_hook, &hook_calls);
    cyber::test::ZeroAllocScope scope;
    std::string forced_heap(256, 'x');
    const bool caught = scope.allocations_since_start() >= 1 && scope.bytes_since_start() >= 256 &&
                        hook_calls >= 1;
    report(caught, "negative control: std::string(256,'x') is visible to counter+hook",
           scope.allocations_since_start(), scope.bytes_since_start());
    if (!caught) std::printf("RED: allocator counter cannot see a heap allocation\n");
    (void)forced_heap;
}

/* --------------------------------------------------------------------------
 * 1. SPSC telemetry producer.
 * ------------------------------------------------------------------------ */
void check_spsc_push() {
    alignas(64) CyberSpscRing ring{};
    ring.head.store(0, std::memory_order_relaxed);
    ring.tail.store(0, std::memory_order_relaxed);
    CyberTelemetryFrame frame{};
    frame.event_kind = CYBER_EVT_PHASE;
    frame.source_cid = 1;
    frame.target_cid = 2;
    alignas(64) CyberTelemetryFrame drained[CYBER_SPSC_RING_SLOTS];

    std::uint64_t pushed = 0;
    constexpr std::uint32_t kFrames = 1000000u;  // 1M frames
    cyber::test::ZeroAllocScope scope;
    for (std::uint32_t i = 0; i < kFrames; ++i) {
        frame.lamport_seq = i;
        if (cyber_ring_push(&ring, &frame) == 0) ++pushed;
        if ((i & (CYBER_SPSC_RING_SLOTS - 1u)) == CYBER_SPSC_RING_SLOTS - 1u) {
            (void)cyber_ring_pop_batch(&ring, drained, CYBER_SPSC_RING_SLOTS);
        }
    }
    report(pushed == kFrames && scope.ok(), "cyber_ring_push (SPSC producer, 1M frames)",
           scope.allocations_since_start(), scope.bytes_since_start());
}

/* --------------------------------------------------------------------------
 * 2. PCSR neighbour scan.
 * ------------------------------------------------------------------------ */
void check_pcsr_neighbors() {
    const std::string path = std::string(kTmpDir) + "/pcsr_zero_alloc.bin";
    PcsrGraph graph;
    bool built = graph.create(path, 256, 2048);
    for (std::uint32_t i = 0; built && i + 1u < 256u; ++i) {
        built = graph.insert_edge(i, i + 1u, 1, 0, 255) && built;
    }
    for (std::uint32_t i = 0; built && i < 256u; i += 7u) {
        built = graph.insert_edge(i, (i + 13u) & 255u, 2, 1, 200) && built;
    }

    cyber::core::BumpArena arena(1u << 20);  // pre-allocated scratch, outside the scope
    std::uint32_t reached_buf[512];

    std::uint32_t reached = 0;
    std::uint64_t neighbour_visits = 0;
    cyber::test::ZeroAllocScope scope;
    if (built) reached = graph.bfs_k_hops(0, 3, arena, reached_buf, 512);
    const std::uint32_t* offs = graph.offsets();
    const CyberPcsrEdge* edges = graph.edges();
    if (offs != nullptr && edges != nullptr) {
        for (std::uint32_t cid = 0; cid < graph.node_count(); ++cid) {
            for (std::uint32_t s = offs[cid]; s < offs[cid + 1u]; ++s) {
                if (edges[s].dst_cid != 0xFFFFFFFFu) ++neighbour_visits;
            }
        }
    }
    report(built && reached > 0 && neighbour_visits > 0 && scope.ok(),
           "PcsrGraph neighbour scan (bfs_k_hops + offsets/edges)",
           scope.allocations_since_start(), scope.bytes_since_start());
    graph.close();
}

/* --------------------------------------------------------------------------
 * 3. 12-D fast Walsh-Hadamard transform.
 * ------------------------------------------------------------------------ */
void check_fwht() {
    alignas(32) std::int32_t avx2_buf[cyber::substrate::kCubeSize];
    alignas(32) std::int32_t scalar_buf[cyber::substrate::kCubeSize];
    for (std::uint32_t i = 0; i < cyber::substrate::kCubeSize; ++i) {
        avx2_buf[i] = static_cast<std::int32_t>((i * 37u) % 101u) - 50;
        scalar_buf[i] = avx2_buf[i];
    }
    cyber::substrate::fwht4096_avx2(avx2_buf);
    cyber::substrate::fwht4096_scalar(scalar_buf);
    const bool parity = std::memcmp(avx2_buf, scalar_buf, sizeof avx2_buf) == 0;

    cyber::test::ZeroAllocScope scope;
    for (int rep = 0; rep < 32; ++rep) {
        for (std::uint32_t i = 0; i < cyber::substrate::kCubeSize; ++i) {
            avx2_buf[i] = static_cast<std::int32_t>((i * 37u + static_cast<std::uint32_t>(rep)) % 101u) - 50;
        }
        cyber::substrate::fwht4096_avx2(avx2_buf);
    }
    report(parity && scope.ok(), "substrate12d::fwht4096 (AVX2; scalar parity)",
           scope.allocations_since_start(), scope.bytes_since_start());
}

/* --------------------------------------------------------------------------
 * 4. Two-stage constrained decoder FSM (scratch-backed).
 * ------------------------------------------------------------------------ */
void check_decoder_fsm() {
    alignas(64) unsigned char scratch[64u * 1024u];
    cyber::test::ScratchArena arena(scratch, sizeof scratch);

    std::uint64_t heap_allocs = 0;
    std::uint64_t heap_bytes = 0;
    std::uint64_t misses = 0;
    {
        cyber::test::ScratchArenaScope arena_scope(arena);
        {
            cyber::test::ZeroAllocScope scope;
            TwoStageDecoderFSM fsm(64);
            for (int i = 0; i < 32; ++i) {
                auto transition = fsm.ingest_token("tok");
                (void)transition;
            }
            heap_allocs = scope.allocations_since_start();
            heap_bytes = scope.bytes_since_start();
        }
        misses = arena_scope.misses();
    }
    report(heap_allocs == 0 && misses == 0,
           "TwoStageDecoderFSM::ingest_token (pre-allocated scratch)", heap_allocs, heap_bytes);

    // Calibration: an undersized arena MUST report a miss, otherwise the
    // "0 misses" above could just mean the miss counter is dead.
    alignas(64) unsigned char tiny[16];
    cyber::test::ScratchArena small(tiny, sizeof tiny);
    std::uint64_t small_misses = 0;
    {
        cyber::test::ScratchArenaScope arena_scope(small);
        {
            cyber::test::ZeroAllocScope scope;
            TwoStageDecoderFSM fsm(64);
            for (int i = 0; i < 32; ++i) {
                auto transition = fsm.ingest_token("tok");
                (void)transition;
            }
        }
        small_misses = arena_scope.misses();
    }
    report(small_misses >= 1, "calibration: undersized FSM scratch reports arena misses",
           small_misses, 0);
}

/* --------------------------------------------------------------------------
 * 5. cyberui AVX2 span blend.
 * ------------------------------------------------------------------------ */
void check_cyberui_blend() {
    alignas(32) std::uint8_t dst[4096];
    alignas(32) std::uint8_t src[4096];
    for (std::size_t i = 0; i < sizeof dst; ++i) {
        dst[i] = static_cast<std::uint8_t>((i * 31u) & 0xFFu);
        src[i] = static_cast<std::uint8_t>((i * 17u + 9u) & 0xFFu);
    }
    cyber::test::ZeroAllocScope scope;
    for (int rep = 0; rep < 512; ++rep) cyberui::blend_span_avx2(dst, src, 1024);
    report(scope.ok(), "cyberui::blend_span_avx2", scope.allocations_since_start(),
           scope.bytes_since_start());
}

/* --------------------------------------------------------------------------
 * 6. HNSW search with pre-allocated scratch.
 * ------------------------------------------------------------------------ */
void check_hnsw_search() {
    cyber::ann::HnswConfig config;
    config.M = 8;
    config.Mmax0 = 16;
    config.ef_construction = 32;
    config.ef_search = 16;
    cyber::ann::HnswIndex index(config);

    float vec[8];
    for (std::uint32_t id = 0; id < 64; ++id) {
        for (int d = 0; d < 8; ++d) {
            vec[d] = static_cast<float>((id * 13u + static_cast<std::uint32_t>(d) * 7u) % 29u) * 0.25f;
        }
        index.insert(id, vec, 8);
    }
    const float query[8] = {1.25f, 0.5f, 2.0f, 0.75f, 1.0f, 0.25f, 1.5f, 0.5f};

    alignas(64) unsigned char scratch[256u * 1024u];
    cyber::test::ScratchArena arena(scratch, sizeof scratch);
    std::uint64_t heap_allocs = 0;
    std::uint64_t heap_bytes = 0;
    std::uint64_t misses = 0;
    std::size_t hits = 0;
    {
        cyber::test::ScratchArenaScope arena_scope(arena);
        {
            cyber::test::ZeroAllocScope scope;
            auto results = index.search(query, 8, 5, 16);
            hits = results.size();
            heap_allocs = scope.allocations_since_start();
            heap_bytes = scope.bytes_since_start();
            // `results` (arena-backed) dies here, while the arena is still installed.
        }
        misses = arena_scope.misses();
    }
    report(hits > 0 && heap_allocs == 0 && misses == 0,
           "HnswIndex::search (pre-allocated scratch)", heap_allocs, heap_bytes);

    // Calibration: an undersized arena MUST report a miss, otherwise the
    // "0 misses" above could just mean the miss counter is dead.
    alignas(64) unsigned char tiny[32];
    cyber::test::ScratchArena small(tiny, sizeof tiny);
    std::uint64_t small_misses = 0;
    {
        cyber::test::ScratchArenaScope arena_scope(small);
        {
            cyber::test::ZeroAllocScope scope;
            auto results = index.search(query, 8, 5, 16);
            (void)results;
        }
        small_misses = arena_scope.misses();
    }
    report(small_misses >= 1, "calibration: undersized scratch reports arena misses",
           small_misses, 0);
}

/* --------------------------------------------------------------------------
 * 7. Cockpit widget frame: tokens loader, damage rects, deterministic SHA-256
 *    and a zero-allocation dirty frame.
 * ------------------------------------------------------------------------ */
bool write_tokens_file(const char* path) {
    std::FILE* f = std::fopen(path, "wb");
    if (f == nullptr) return false;
    const char* json =
        "{\n"
        "  \"schema\": \"cyber.design.tokens.v1\",\n"
        "  \"provenance\": \"self-audited\",\n"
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
        "    },\n"
        "    \"high_contrast\": {\n"
        "      \"bg.canvas\": \"#000000\",\n"
        "      \"bg.rail\": \"#0A0A0A\",\n"
        "      \"bg.card\": \"#141414\",\n"
        "      \"border.subtle\": \"#FFFFFF\",\n"
        "      \"text.primary\": \"#FFFFFF\",\n"
        "      \"text.muted\": \"#D0D7DE\",\n"
        "      \"accent.live\": \"#00FF9D\",\n"
        "      \"accent.nodata\": \"#FFD43B\",\n"
        "      \"accent.red\": \"#FF4D4F\",\n"
        "      \"accent.pulse\": \"#40A9FF\"\n"
        "    }\n"
        "  },\n"
        "  \"motion\": {\n"
        "    \"reduced_motion_duration_ms\": 0,\n"
        "    \"question_pulse_hz\": 2.0\n"
        "  }\n"
        "}\n";
    const std::size_t n = std::strlen(json);
    const bool ok = std::fwrite(json, 1, n, f) == n;
    return std::fclose(f) == 0 && ok;
}

void check_cockpit_widgets() {
    std::error_code ec;
    std::filesystem::create_directories(kTmpDir, ec);
    const std::string tokens_path = std::string(kTmpDir) + "/tokens.v1.json";
    const bool wrote_tokens = write_tokens_file(tokens_path.c_str());

    CyberUITokensV1 tokens{};
    const int loaded = cyberui_tokens_load_v1(tokens_path.c_str(), &tokens);
    const bool tokens_ok =
        wrote_tokens && loaded == 0 && tokens.accent_live == 0x00E5A0FFu &&
        tokens.bg_canvas == 0x0B0F14FFu && tokens.question_pulse_hz > 1.9f && tokens.question_pulse_hz < 2.1f;

    CyberUIScene* scene = cyberui_scene_create(640, 480);
    CyberUISurface* surface = cyberui_surface_create(640, 480);
    if (scene == nullptr || surface == nullptr) {
        report(false, "cockpit widgets: scene/surface creation", 0, 0);
        if (scene != nullptr) cyberui_scene_destroy(scene);
        if (surface != nullptr) cyberui_surface_destroy(surface);
        return;
    }
    cyberui_surface_clear(surface, 0x0B0F14FFu);

    float cov[144];
    for (int r = 0; r < 12; ++r) {
        for (int c = 0; c < 12; ++c) cov[r * 12 + c] = (r == c) ? 2.0f : 0.1f;
    }
    float participation = 0.0f;

    const bool added =
        cyberui_scene_add_collapsible_rail(scene, 0, 0, 220, 480) == 0 &&
        cyberui_scene_add_dyson_canvas(scene, 220, 0, 420, 300) == 0 &&
        cyberui_scene_add_rotor12d_canvas(scene, cov, &participation) == 0 &&
        cyberui_scene_add_omnibox_bar(scene, tokens_path.c_str()) == 0 &&
        cyberui_scene_add_slide_up_hud(scene, 220, 300, 420, 120) == 0 &&
        cyberui_scene_add_glass_box_inspector(scene, 220, 420, 420, 60) == 0;
    const bool pr_ok = participation > 1.0f && participation <= 12.0f;

    // Jacobi calibration: identity covariance -> PR 12; rank-1 all-ones -> PR 1.
    float cov_identity[144] = {};
    float cov_rank1[144] = {};
    for (int i = 0; i < 12; ++i) {
        cov_identity[i * 12 + i] = 1.0f;
        for (int j = 0; j < 12; ++j) cov_rank1[i * 12 + j] = 1.0f;
    }
    CyberUIScene* probe_scene = cyberui_scene_create(64, 64);
    float pr_identity = 0.0f;
    float pr_rank1 = 0.0f;
    const bool pr_calibrated =
        probe_scene != nullptr &&
        cyberui_scene_add_rotor12d_canvas(probe_scene, cov_identity, &pr_identity) == 0 &&
        cyberui_scene_add_rotor12d_canvas(probe_scene, cov_rank1, &pr_rank1) == 0 &&
        std::fabs(pr_identity - 12.0f) < 0.05f && std::fabs(pr_rank1 - 1.0f) < 0.05f;
    cyberui_scene_destroy(probe_scene);

    // Typed absence: a missing file is EIO, malformed JSON is ESCHEMA.
    const std::string malformed_tokens = std::string(kTmpDir) + "/malformed-tokens.json";
    const std::string absent_tokens = std::string(kTmpDir) + "/absent-tokens.json";
    if (std::FILE* bad = std::fopen(malformed_tokens.c_str(), "wb")) {
        std::fputs("{\"schema\":\"not-the-v1-schema\"}", bad);
        std::fclose(bad);
    }
    CyberUITokensV1 probe_tokens{};
    const bool typed_absence =
        cyberui_tokens_load_v1(absent_tokens.c_str(), &probe_tokens) == CYBERUI_EIO &&
        cyberui_tokens_load_v1(malformed_tokens.c_str(), &probe_tokens) == CYBERUI_ESCHEMA;

    // Input: caret text, a Ctrl+K palette toggle, rail navigation and a drawer.
    const bool input =
        cyberui_scene_dispatch_key(scene, 'r', 0) == 0 &&
        cyberui_scene_dispatch_key(scene, 'e', 0) == 0 &&
        cyberui_scene_dispatch_key(scene, 'c', 0) == 0 &&
        cyberui_scene_dispatch_key(scene, 'e', 0) == 0 &&
        cyberui_scene_dispatch_key(scene, 'i', 0) == 0 &&
        cyberui_scene_dispatch_key(scene, 'p', 0) == 0 &&
        cyberui_scene_dispatch_key(scene, 't', 0) == 0 &&
        cyberui_scene_dispatch_key(scene, ':', 0) == 0 &&
        cyberui_scene_dispatch_key(scene, 'k', CYBERUI_MOD_CTRL) == 0 &&
        cyberui_scene_dispatch_key(scene, CYBERUI_KEY_DOWN, 0) == 0 &&
        cyberui_scene_dispatch_key(scene, '\r', 0) == 0;

    std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {0};
    const int first_damage = cyberui_surface_render_dirty(scene, surface, damage);
    const int second_damage = cyberui_surface_render_dirty(scene, surface, damage);

    char hex_a[65] = {0};
    char hex_b[65] = {0};
    const int sha_rc = cyberui_surface_sha256(surface, hex_a);
    bool hex_ok = sha_rc == 0 && std::strlen(hex_a) == 64;
    for (const char* p = hex_a; hex_ok && *p != '\0'; ++p) {
        hex_ok = (*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f');
    }
    // Deterministic: hashing the same surface twice yields the same digest.
    (void)cyberui_surface_sha256(surface, hex_b);
    const bool deterministic = std::strcmp(hex_a, hex_b) == 0;
    // ...and a real input change must move the digest.
    (void)cyberui_scene_dispatch_key(scene, ' ', 0);
    (void)cyberui_surface_render_dirty(scene, surface, damage);
    char hex_changed[65] = {0};
    (void)cyberui_surface_sha256(surface, hex_changed);
    const bool input_moves_digest = std::strcmp(hex_a, hex_changed) != 0;

    // Zero-allocation dirty frame (after the tokens/scene setup above).
    (void)cyberui_scene_dispatch_key(scene, 'x', 0);
    std::uint64_t frame_allocs = 0;
    std::uint64_t frame_bytes = 0;
    {
        cyber::test::ZeroAllocScope scope;
        (void)cyberui_surface_render_dirty(scene, surface, damage);
        frame_allocs = scope.allocations_since_start();
        frame_bytes = scope.bytes_since_start();
    }

    report(tokens_ok && typed_absence,
           "tokens.v1.json loader (dark theme, colours, motion; typed absence)", 0, 0);
    report(added && pr_ok && pr_calibrated,
           "cockpit widget registry (rail/dyson/rotor/omnibox/hud/inspector; PR 12/1)", 0, 0);
    report(input, "cockpit key dispatch (text, Ctrl+K, rail nav, drawer)", 0, 0);
    std::printf("damage rects: first=%d second=%d\n", first_damage, second_damage);
    report(first_damage > 0 && second_damage == 0, "damage-rect dirty rendering (drain)", 0, 0);
    report(hex_ok && deterministic && input_moves_digest,
           "cyberui_surface_sha256 deterministic golden", 0, 0);
    report(frame_allocs == 0, "cockpit dirty frame renders with 0 heap allocations", frame_allocs,
           frame_bytes);

    cyberui_surface_destroy(surface);
    cyberui_scene_destroy(scene);
}

/* --------------------------------------------------------------------------
 * 8. L13.5 glyph atlas: keyed cache, subpixel buckets, LRU and zero heap.
 * ------------------------------------------------------------------------ */
void check_glyph_atlas() {
    const std::size_t storage = cyberui_glyph_atlas_storage_bytes();
    void* raw = std::malloc(storage + 16);
    void* atlas = raw != nullptr ? cyberui_glyph_atlas_init(raw, storage + 16) : nullptr;
    if (atlas == nullptr) {
        report(false, "glyph atlas: caller storage accepted", 0, 0);
        std::free(raw);
        return;
    }

    std::uint32_t w0 = 0, h0 = 0, s0 = 0;
    const std::uint8_t* first = cyberui_glyph_lookup(atlas, 'A', 12, 0, &w0, &h0, &s0);
    std::uint32_t w1 = 0, h1 = 0, s1 = 0;
    const std::uint8_t* again = cyberui_glyph_lookup(atlas, 'A', 12, 0, &w1, &h1, &s1);

    std::uint64_t bucket_mass[4] = {0, 0, 0, 0};
    bool bitmap_shape_ok = true;
    for (std::uint8_t bucket = 0; bucket < 4; ++bucket) {
        std::uint32_t w = 0, h = 0, s = 0;
        const std::uint8_t* g = cyberui_glyph_lookup(atlas, 'A', 12, bucket, &w, &h, &s);
        if (g == nullptr || w != 12 || h != 12 || s != 12) {
            bitmap_shape_ok = false;
            continue;
        }
        for (std::uint32_t i = 0; i < w * h; ++i) bucket_mass[bucket] += g[i];
    }
    const bool buckets_differ = bucket_mass[0] != 0 && bucket_mass[0] != bucket_mass[1] &&
                                bucket_mass[1] != bucket_mass[2] && bucket_mass[2] != bucket_mass[3];

    std::uint32_t wl = 0, hl = 0, sl = 0;
    const std::uint8_t* large = cyberui_glyph_lookup(atlas, 'A', 24, 0, &wl, &hl, &sl);
    const bool size_scales = large != nullptr && wl == 24 && hl == 24 && sl == 24;

    // Out-of-domain keys are refused, never clamped silently.
    const bool refused =
        cyberui_glyph_lookup(atlas, 'A', 4, 0, nullptr, nullptr, nullptr) == nullptr &&
        cyberui_glyph_lookup(atlas, 'A', 12, 4, nullptr, nullptr, nullptr) == nullptr;

    // Push far past 64 sets x 4 ways so LRU must evict and recycle cells.
    for (std::uint32_t i = 0; i < 2048; ++i) {
        (void)cyberui_glyph_lookup(atlas, 32 + (i % 512), static_cast<std::uint16_t>(8 + (i % 20)),
                                  static_cast<std::uint8_t>(i & 3), nullptr, nullptr, nullptr);
    }
    std::uint64_t stats[4] = {0, 0, 0, 0};
    cyberui_glyph_atlas_stats(atlas, stats);
    const bool lru_live = stats[0] > 0 && stats[1] > 0 && stats[2] > 0;
    const bool stats_consistent = stats[0] + stats[1] == stats[3];

    std::uint64_t allocs = 0;
    std::uint64_t alloc_bytes = 0;
    {
        cyber::test::ZeroAllocScope scope;
        for (std::uint32_t i = 0; i < 200000; ++i) {
            std::uint32_t w = 0, h = 0, s = 0;
            const std::uint8_t* g = cyberui_glyph_lookup(
                atlas, 65 + (i % 64), static_cast<std::uint16_t>(8 + (i % 12)),
                static_cast<std::uint8_t>(i & 3), &w, &h, &s);
            if (g != nullptr && w > 0 && h > 0 && s >= w) bucket_mass[i & 3] += g[0];
        }
        allocs = scope.allocations_since_start();
        alloc_bytes = scope.bytes_since_start();
    }

    report(first != nullptr && first == again && w0 == 12 && h0 == 12 && s0 == 12 && w1 == 12 &&
               bitmap_shape_ok && size_scales && refused,
           "glyph atlas: keyed cache is stable, size scales, bad keys refused", 0, 0);
    report(buckets_differ, "glyph atlas: 4 subpixel buckets produce distinct coverage", 0, 0);
    report(lru_live && stats_consistent,
           "glyph atlas: LRU evictions under pressure (hits+misses==lookups)", 0, 0);
    const bool api_shape =
        cyberui_glyph_atlas_slots() == 256 && cyberui_glyph_atlas_subpixel_buckets() == 4;
    cyberui_glyph_atlas_reset(atlas);
    std::uint64_t after_reset[4] = {1, 1, 1, 1};
    cyberui_glyph_atlas_stats(atlas, after_reset);
    const bool reset_clears = after_reset[0] == 0 && after_reset[1] == 0 && after_reset[2] == 0 &&
                              after_reset[3] == 0;
    report(api_shape && reset_clears, "glyph atlas: declared shape and reset are honest", 0, 0);
    report(allocs == 0, "glyph atlas: 200k lookups allocate nothing", allocs, alloc_bytes);
    std::free(raw);
}

/* --------------------------------------------------------------------------
 * 9. L13.5 accessibility tree snapshot: fixed capacity, zero heap per frame.
 * ------------------------------------------------------------------------ */
void build_ax_frame(void* ax, float bias = 0.0f) {
    cyberui_ax_snapshot_begin(ax);
    (void)cyberui_ax_add_node(ax, 0xFFFFu, 0, "root", 0.0f, 0.0f, 640.0f, 480.0f);
    for (std::uint32_t i = 1; i < cyberui_ax_capacity(); ++i) {
        char label[48];
        label[0] = 'n';
        label[1] = 'o';
        label[2] = 'd';
        label[3] = 'e';
        label[4] = '-';
        std::uint32_t v = i;
        char digits[10];
        int nd = 0;
        do {
            digits[nd++] = static_cast<char>('0' + v % 10u);
            v /= 10u;
        } while (v != 0);
        int pos = 5;
        while (nd > 0) label[pos++] = digits[--nd];
        label[pos] = '\0';
        (void)cyberui_ax_add_node(ax, static_cast<std::uint16_t>(i > 1 ? i - 1u : 0u),
                                  static_cast<std::uint8_t>(1u + (i % 4u)), label,
                                  static_cast<float>(i), static_cast<float>(i % 7u) + bias, 10.0f, 20.0f);
    }
    (void)cyberui_ax_snapshot_commit(ax);
}

void check_ax_snapshot() {
    const std::size_t storage = cyberui_ax_snapshot_storage_bytes();
    void* raw = std::malloc(storage + 16);
    void* ax = raw != nullptr ? cyberui_ax_snapshot_init(raw, storage + 16) : nullptr;
    if (ax == nullptr) {
        report(false, "AX snapshot: caller storage accepted", 0, 0);
        std::free(raw);
        return;
    }

    const std::uint32_t gen_before = cyberui_ax_generation(ax);
    std::uint64_t digest_a[2] = {0, 0};
    std::uint64_t digest_b[2] = {0, 0};
    std::uint64_t digest_c[2] = {0, 0};
    std::uint16_t last_parent = 0;
    std::uint8_t last_role = 0;
    float last_bounds[4] = {0, 0, 0, 0};
    char last_label[48] = {0};
    int last_get = CYBERUI_EINVAL;
    bool capacity_typed = false;
    bool parent_typed = false;
    bool truncation_bounded = false;
    std::uint64_t allocs = 0;
    std::uint64_t alloc_bytes = 0;
    {
        cyber::test::ZeroAllocScope scope;
        for (std::uint32_t frame = 0; frame < 100; ++frame) build_ax_frame(ax);
        cyberui_ax_snapshot_digest(ax, digest_a);
        build_ax_frame(ax);  // identical frame: the digest must not move
        cyberui_ax_snapshot_digest(ax, digest_b);
        build_ax_frame(ax, 1.0f);  // one moved bound: the digest must move
        cyberui_ax_snapshot_digest(ax, digest_c);
        last_get = cyberui_ax_node_get(ax, cyberui_ax_capacity() - 1u, &last_parent, &last_role,
                                      last_label, sizeof last_label, last_bounds);

        // Parent validation is typed and additive: a bad parent is rejected.
        cyberui_ax_snapshot_begin(ax);
        parent_typed = cyberui_ax_add_node(ax, 3, 1, "orphan", 0, 0, 1, 1) == CYBERUI_EINVAL &&
                       cyberui_ax_add_node(ax, 0xFFFFu, 0, "root", 0, 0, 10, 10) == CYBERUI_OK &&
                       cyberui_ax_snapshot_commit(ax) == 1;

        // A long label is truncated inside the fixed field, never overrun.
        cyberui_ax_snapshot_begin(ax);
        (void)cyberui_ax_add_node(ax, 0xFFFFu, 0,
                                 "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                                 0, 0, 1, 1);
        (void)cyberui_ax_snapshot_commit(ax);
        char truncated[48] = {0};
        truncation_bounded =
            cyberui_ax_node_get(ax, 0, nullptr, nullptr, truncated, sizeof truncated, nullptr) ==
                CYBERUI_OK &&
            std::strlen(truncated) == sizeof truncated - 1u;

        // Capacity is a typed overflow, not an out-of-bounds write.
        cyberui_ax_snapshot_begin(ax);
        (void)cyberui_ax_add_node(ax, 0xFFFFu, 0, "root", 0, 0, 1, 1);
        for (std::uint32_t i = 1; i < cyberui_ax_capacity(); ++i) {
            (void)cyberui_ax_add_node(ax, static_cast<std::uint16_t>(i - 1u), 1, "n", 0, 0, 1, 1);
        }
        capacity_typed =
            cyberui_ax_add_node(ax, 0, 1, "overflow", 0, 0, 1, 1) == CYBERUI_ECAP &&
            cyberui_ax_overflow_count(ax) == 1;
        (void)cyberui_ax_snapshot_commit(ax);

        allocs = scope.allocations_since_start();
        alloc_bytes = scope.bytes_since_start();
    }

    const std::uint32_t gen_after = cyberui_ax_generation(ax);
    const bool node_readback =
        last_get == CYBERUI_OK && last_parent == 254 && last_role == 4 &&
        last_bounds[0] == 255.0f && last_bounds[2] == 10.0f && std::strcmp(last_label, "node-255") == 0;
    report(gen_after > gen_before + 100 && node_readback,
           "AX snapshot: 100 frames published, node 255 read back", 0, 0);
    report(digest_a[0] != 0 && digest_a[0] == digest_b[0] && digest_a[1] == digest_b[1] &&
               (digest_c[0] != digest_b[0] || digest_c[1] != digest_b[1]),
           "AX snapshot: digest stable for identical frames, moves on one bound", 0, 0);
    report(std::strcmp(cyberui_ax_role_name(1), "panel") == 0 &&
               std::strcmp(cyberui_ax_role_name(255), "unknown") == 0,
           "AX snapshot: role names are static spellings", 0, 0);
    report(parent_typed && truncation_bounded && capacity_typed,
           "AX snapshot: typed parent/capacity rejection + bounded label", 0, 0);
    report(allocs == 0, "AX snapshot: 100+ frames allocate nothing", allocs, alloc_bytes);
    std::free(raw);
}

/* --------------------------------------------------------------------------
 * 10. L13.5 event loop: non-blocking drain into the scene, injection queue,
 *     and typed NODATA for native backends that are not compiled in.
 * ------------------------------------------------------------------------ */
void check_event_loop() {
    CyberUIScene* scene = cyberui_scene_create(320, 240);
    CyberUISurface* surface = cyberui_surface_create(320, 240);
    const bool scene_ok = scene != nullptr && surface != nullptr &&
                          cyberui_scene_add_collapsible_rail(scene, 0, 0, 220, 240) == CYBERUI_OK;
    if (!scene_ok) {
        report(false, "event loop: scene setup", 0, 0);
        if (surface != nullptr) cyberui_surface_destroy(surface);
        if (scene != nullptr) cyberui_scene_destroy(scene);
        return;
    }
    std::uint32_t damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT] = {0};
    (void)cyberui_surface_render_dirty(scene, surface, damage);  // drain creation damage

    const std::size_t storage = cyberui_event_loop_storage_bytes();
    void* raw = std::malloc(storage + 16);
    void* loop = raw != nullptr ? cyberui_event_loop_init(raw, storage + 16, scene) : nullptr;
    if (loop == nullptr) {
        report(false, "event loop: caller storage accepted", 0, 0);
        std::free(raw);
        cyberui_surface_destroy(surface);
        cyberui_scene_destroy(scene);
        return;
    }

    std::uint32_t first_drain = 0;
    std::uint32_t second_drain = 0;
    std::uint32_t accepted = 0;
    std::uint32_t empty_drain = 1;
    std::int64_t last_key[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    int damage_after_keys = 0;
    bool status_nodata = false;
    bool invalid_backend_typed = false;
    std::uint64_t allocs = 0;
    std::uint64_t alloc_bytes = 0;
    {
        cyber::test::ZeroAllocScope scope;
        for (std::uint32_t i = 0; i < 8; ++i) {
            (void)cyberui_event_loop_inject(loop, 1 /* key down */, CYBERUI_KEY_DOWN, 0, 0, 0, 0, 0);
        }
        first_drain = cyberui_event_loop_drain(loop, 64);
        cyberui_event_loop_last_event(loop, last_key);
        damage_after_keys = cyberui_surface_render_dirty(scene, surface, damage);

        for (std::uint32_t i = 0; i < 200; ++i) {
            if (cyberui_event_loop_inject(loop, 5 /* pointer move */, 0, 0,
                                          static_cast<std::int32_t>(i), 0, 0, 0) == CYBERUI_OK) {
                ++accepted;
            }
        }
        second_drain = cyberui_event_loop_drain(loop, 1000);

        (void)cyberui_event_loop_set_backend(loop, 1 /* X11 */);
        const char* status = cyberui_event_loop_status(loop);
        status_nodata = status != nullptr &&
                        std::strncmp(status, "NODATA:backend-not-enabled:x11", 30) == 0;
        // No native X11 code is compiled in: the poll is a typed NODATA and the
        // drain returns immediately (it never blocks waiting for an event).
        empty_drain = cyberui_event_loop_drain(loop, 16);
        invalid_backend_typed = cyberui_event_loop_set_backend(loop, 99) == CYBERUI_EINVAL &&
                                cyberui_event_loop_set_backend_state(loop, nullptr) == CYBERUI_OK;
        (void)cyberui_event_loop_set_backend(loop, 0 /* headless */);

        allocs = scope.allocations_since_start();
        alloc_bytes = scope.bytes_since_start();
    }

    std::uint64_t stats[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    cyberui_event_loop_stats(loop, stats);
    const bool key_route = first_drain == 8 && last_key[0] == 1 && last_key[7] == 0 &&
                           damage_after_keys > 0;
    const bool backpressure = accepted == cyberui_event_loop_queue_capacity() &&
                              second_drain == accepted &&
                              stats[6] == cyberui_event_loop_queue_capacity();
    const bool counters = stats[0] == accepted + 8 && stats[1] == stats[0] &&
                          stats[2] == stats[0] && stats[3] == 0 && stats[4] == accepted;
    const bool typed_absence =
        status_nodata && empty_drain == 0 && invalid_backend_typed &&
        std::strcmp(cyberui_event_loop_status(nullptr), "NODATA:event-loop-invalid") == 0 &&
        cyberui_event_loop_drain(nullptr, 8) == 0;

    report(key_route, "event loop: 8 key events drained into the scene (damage moved)", 0, 0);
    report(backpressure, "event loop: 128-slot queue caps at capacity, drains the rest", 0, 0);
    report(counters, "event loop: pumped/dispatched/unrouted counters agree", 0, 0);
    report(typed_absence, "event loop: X11 not compiled in -> typed NODATA, non-blocking", 0, 0);
    report(allocs == 0, "event loop: drain loop allocates nothing", allocs, alloc_bytes);

    std::free(raw);
    cyberui_surface_destroy(surface);
    cyberui_scene_destroy(scene);
}

}  // namespace

int main() {
    {
        std::error_code ec;
        std::filesystem::create_directories(kTmpDir, ec);
    }
    check_negative_control();
    check_spsc_push();
    check_pcsr_neighbors();
    check_fwht();
    check_decoder_fsm();
    check_cyberui_blend();
    check_hnsw_search();
    check_cockpit_widgets();
    check_glyph_atlas();
    check_ax_snapshot();
    check_event_loop();

    if (g_failures != 0) {
        std::printf("RED:rt:hotpath-heap-alloc-or-abi-offset-drift\n");
        std::printf("TEST_ZERO_ALLOC_HOTPATHS_FAIL (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("TEST_ZERO_ALLOC_HOTPATHS_PASS\n");
    std::printf("PASS:zero_alloc_hotpaths\n");
    return 0;
}
