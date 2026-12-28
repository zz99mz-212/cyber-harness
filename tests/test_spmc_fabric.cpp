// tests/test_spmc_fabric.cpp - Plan 31 L8.7 / REQ-31-53 / CW_31_13.
//
// Proofs for cyber::ipc::CyberSpmcBroadcastRing (include/cyber/event_fabric.hpp):
//   1. Layout: 64 B frame, 64 B ConsumerCursor, cursors begin at offset 64,
//      every cursor field lives on its own cache line, isolated from the
//      producer head and from every sibling cursor.
//   2. Semantics: 16-consumer attach limit, attach snapshots head, every
//      consumer broadcasts independently, detach/reattach.
//   3. Zero allocation: 200,000 publishes inside cyber::test::ZeroAllocScope
//      with a live negative control (std::string must be counted).
//   4. Non-vacuity: a shared (non-isolated) cursor loses frames that the
//      isolated ring broadcasts to both consumers.
//   5. CW_31_13: 4 consumers (1 stalled, 3 active) x 1,000,000 frames under
//      TSan. The producer loop and every consumer drain run inside
//      ZeroAllocScope with the counting operator new override: 0 heap
//      allocations after startup. Every received frame is monotonically
//      increasing and self-consistent (no torn frame), the stalled consumer
//      records dropped_overruns > 0, and for every consumer
//      received + dropped == tail (no silent loss).
//   6. Producer isolation: the per-publish cost with a never-polling stalled
//      consumer attached stays inside the run-to-run noise band of the cost
//      without it (the producer never reads a consumer cursor, so it cannot
//      block on one).
//   7. Two stalled consumers do not starve the three active ones.
//
// Build (private):
//   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off
//       -Wall -Wextra -Werror -Iinclude tests/test_spmc_fabric.cpp
//       src/surfaces/event_fabric.cpp -lpthread -o /tmp/opencode/build_p31l87/test_spmc_fabric
// TSan: add -O1 -g -fsanitize=thread and run under `setarch -R`.
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include "cyber/alloc_guard.hpp"
#include "cyber/event_fabric.hpp"

namespace ipc = cyber::ipc;

#if defined(__SANITIZE_THREAD__)
inline constexpr const char* kSanitizer = "tsan";
#elif defined(__SANITIZE_ADDRESS__)
inline constexpr const char* kSanitizer = "asan";
#else
inline constexpr const char* kSanitizer = "none";
#endif

/* ============================================================================
 * Counting global allocator (test binary only), same contract as
 * tests/test_zero_alloc_hotpaths.cpp: the counter storage is thread-local in
 * alloc_guard.hpp, so a ZeroAllocScope measures exactly this thread.
 * ========================================================================== */
void* operator new(std::size_t sz) {
    if (auto* arena = cyber::test::g_tl_scratch) {
        if (void* p = arena->allocate(sz, alignof(std::max_align_t))) return p;
    }
    ++cyber::test::g_tl_alloc_count;
    cyber::test::g_tl_alloc_bytes += sz;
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
    ++cyber::test::g_tl_alloc_count;
    cyber::test::g_tl_alloc_bytes += sz;
    const std::size_t rounded = ((sz == 0 ? 1 : sz) + alignment - 1) / alignment * alignment;
    void* p = std::aligned_alloc(alignment, rounded);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz, std::align_val_t al) { return ::operator new(sz, al); }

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
void operator delete[](void* p, std::size_t, std::align_val_t al) noexcept {
    ::operator delete(p, al);
}
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}
void operator delete[](void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}

namespace {

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

/* --------------------------------------------------------------------------
 * Deterministic frame codec: every field is a function of seq, so a frame
 * assembled from two different generations can never pass frame_consistent().
 * ------------------------------------------------------------------------ */
std::uint64_t golden(std::uint64_t s) noexcept { return s * 0x9E3779B97F4A7C15ull; }

ipc::FabricFrame64 make_frame(std::uint64_t seq) noexcept {
    ipc::FabricFrame64 f{};
    f.seq           = seq;
    f.ts_ns         = golden(seq) ^ 0x5DEECE66Dull;
    f.rss_bytes     = golden(seq + 1u);
    f.phase_id      = static_cast<std::uint32_t>(seq & 0xFFFFu);
    f.governor_tier = static_cast<std::uint32_t>((seq >> 8) & 0xFFu);
    f.active_lanes  = static_cast<std::uint32_t>(seq * 3u);
    f.sealed_total  = static_cast<std::uint32_t>(seq * 7u);
    f.gpu_temp_c    = static_cast<float>(seq % 997u) * 0.5f;
    f.tokamak_q     = static_cast<float>(seq % 89u) + 0.25f;
    f.cmbei_latest  = static_cast<float>(seq % 31u) * 0.125f;
    f.immune_frozen = static_cast<std::uint32_t>(seq & 1u);
    f.reserved[0]   = static_cast<std::uint32_t>(golden(seq) >> 32);
    f.reserved[1]   = static_cast<std::uint32_t>(~seq);
    return f;
}

bool frame_consistent(const ipc::FabricFrame64& f) noexcept {
    if (f.seq == 0) return false;
    const ipc::FabricFrame64 expected = make_frame(f.seq);
    return std::memcmp(&f, &expected, sizeof f) == 0;
}

/* --------------------------------------------------------------------------
 * Compile-time layout facts.
 * ------------------------------------------------------------------------ */
static_assert(sizeof(ipc::FabricFrame64) == 64, "frame must be one cache line");
static_assert(alignof(ipc::FabricFrame64) == 64, "frame must be cache-line aligned");
static_assert(sizeof(ipc::ConsumerCursor) == 64, "cursor must be one cache line");
static_assert(alignof(ipc::ConsumerCursor) == 64, "cursor must be cache-line aligned");
static_assert(offsetof(ipc::CyberSpmcBroadcastRing, head) == 0);
static_assert(offsetof(ipc::CyberSpmcBroadcastRing, consumers) == 64);
static_assert(offsetof(ipc::CyberSpmcBroadcastRing, slots) == 64 + 16 * 64);
static_assert(alignof(ipc::CyberSpmcBroadcastRing) == 64);
static_assert(ipc::kMaxFabricConsumers == 16);
static_assert(ipc::kFabricRingSlots == 4096);
/* Each cursor field must stay inside its own 64 B line. */
static_assert(offsetof(ipc::ConsumerCursor, tail) < 64);
static_assert(offsetof(ipc::ConsumerCursor, dropped_overruns) < 64);
static_assert(offsetof(ipc::ConsumerCursor, active) < 64);
static_assert(offsetof(ipc::ConsumerCursor, client_kind) < 64);

/* --------------------------------------------------------------------------
 * 1. Runtime layout: every cursor is a distinct cache line at offset 64.
 * ------------------------------------------------------------------------ */
bool cursor_line_isolated(const ipc::CyberSpmcBroadcastRing& ring, std::uint32_t i) {
    const auto* base = reinterpret_cast<const unsigned char*>(&ring);
    const auto* line = reinterpret_cast<const unsigned char*>(&ring.consumers[i]);
    if (line != base + 64 + i * 64) return false;
    if ((reinterpret_cast<std::uintptr_t>(line) & 63u) != 0) return false;

    /* Every field of this cursor lives in this one line. */
    const auto in_line = [line](const void* p) {
        const auto* q = static_cast<const unsigned char*>(p);
        return q >= line && q < line + 64;
    };
    if (!in_line(&ring.consumers[i].tail)) return false;
    if (!in_line(&ring.consumers[i].dropped_overruns)) return false;
    if (!in_line(&ring.consumers[i].active)) return false;
    if (!in_line(&ring.consumers[i].client_kind)) return false;

    /* The head line and this cursor line do not overlap. */
    const auto* head = reinterpret_cast<const unsigned char*>(&ring.head);
    return !(line < head + 64 && head < line + 64);
}

void check_layout() {
    auto ring = std::make_unique<ipc::CyberSpmcBroadcastRing>();
    const auto* base = reinterpret_cast<const unsigned char*>(ring.get());
    check(reinterpret_cast<const unsigned char*>(&ring->head) == base, "head at offset 0");
    check(reinterpret_cast<const unsigned char*>(&ring->consumers[0]) == base + 64,
          "consumers begin at offset 64");
    bool isolated = true;
    for (std::uint32_t i = 0; i < ipc::kMaxFabricConsumers; ++i) {
        isolated = isolated && cursor_line_isolated(*ring, i);
    }
    check(isolated, "every ConsumerCursor is 64 B apart, cache-line aligned and field-isolated");
    check((reinterpret_cast<std::uintptr_t>(&ring->slots[0]) & 63u) == 0,
          "slots are cache-line aligned");
    check(reinterpret_cast<const unsigned char*>(&ring->slots[0]) ==
              base + 64 + ipc::kMaxFabricConsumers * 64,
          "slots follow the cursors");
    std::printf("layout: sizeof(ring)=%zu sizeof(frame)=%zu sizeof(cursor)=%zu sanitizer=%s\n",
                sizeof(ipc::CyberSpmcBroadcastRing), sizeof(ipc::FabricFrame64),
                sizeof(ipc::ConsumerCursor), kSanitizer);
}

/* --------------------------------------------------------------------------
 * 2. Semantics: attach limit, broadcast independence, attach snapshots head,
 *    detach/reattach, overrun accounting.
 * ------------------------------------------------------------------------ */
void check_semantics() {
    auto ring = std::make_unique<ipc::CyberSpmcBroadcastRing>();

    int cids[ipc::kMaxFabricConsumers];
    for (std::uint32_t i = 0; i < ipc::kMaxFabricConsumers; ++i) {
        cids[i] = ring->attach_consumer(i + 1u);
    }
    bool all_attached = true;
    for (std::uint32_t i = 0; i < ipc::kMaxFabricConsumers; ++i) {
        all_attached = all_attached && cids[i] == static_cast<int>(i);
        all_attached = all_attached && ring->consumer_kind(cids[i]) == i + 1u;
        all_attached = all_attached && cursor_line_isolated(*ring, i);
    }
    check(all_attached, "16 consumers attach on 16 isolated cursors");
    check(ring->attach_consumer(99) == -1, "17th attach is rejected with -1");

    for (std::uint64_t seq = 1; seq <= 3; ++seq) ring->publish(make_frame(seq));
    bool broadcast = true;
    for (std::uint32_t i = 0; i < ipc::kMaxFabricConsumers; ++i) {
        for (std::uint64_t seq = 1; seq <= 3; ++seq) {
            ipc::FabricFrame64 out{};
            broadcast = broadcast && ring->poll_consumer(cids[i], &out);
            broadcast = broadcast && out.seq == seq && frame_consistent(out);
        }
        ipc::FabricFrame64 out{};
        broadcast = broadcast && !ring->poll_consumer(cids[i], &out);
    }
    check(broadcast, "every consumer independently receives the full broadcast");

    check(ring->detach_consumer(cids[0]), "detach succeeds");
    check(!ring->detach_consumer(cids[0]), "double detach returns false");
    check(!ring->consumer_attached(cids[0]), "detached cursor is inactive");
    ipc::FabricFrame64 out{};
    check(!ring->poll_consumer(cids[0], &out), "detached cursor polls nothing");

    /* Attach snapshots head: the recycled cursor starts at the next frame. */
    const int late = ring->attach_consumer(7);
    check(late == cids[0] && ring->consumer_tail(late) == 3,
          "attach snapshots head as tail");
    check(!ring->poll_consumer(late, &out), "late consumer sees no stale frames");
    ring->publish(make_frame(4));
    check(ring->poll_consumer(late, &out) && out.seq == 4 && frame_consistent(out),
          "late consumer receives the next frame");
    check(ring->attach_consumer(1) == -1, "all cursors attached again");

    /* Single-threaded overrun: 5000 frames, one lagging consumer. */
    auto over = std::make_unique<ipc::CyberSpmcBroadcastRing>();
    const int cid = over->attach_consumer(1);
    for (std::uint64_t seq = 1; seq <= 5000; ++seq) over->publish(make_frame(seq));
    ipc::FabricFrame64 first{};
    const bool got = over->poll_consumer(cid, &first);
    const std::uint64_t dropped_after_first = over->consumer_dropped(cid);
    std::uint64_t received = got ? 1u : 0u;
    bool monotonic = got && frame_consistent(first);
    std::uint64_t last = first.seq;
    while (over->poll_consumer(cid, &out)) {
        ++received;
        monotonic = monotonic && out.seq > last && frame_consistent(out);
        last = out.seq;
    }
    const std::uint64_t dropped = over->consumer_dropped(cid);
    std::printf("overrun: first_seq=%llu dropped_after_first=%llu received=%llu dropped=%llu\n",
                static_cast<unsigned long long>(first.seq),
                static_cast<unsigned long long>(dropped_after_first),
                static_cast<unsigned long long>(received),
                static_cast<unsigned long long>(dropped));
    check(got && first.seq == 906, "lagging consumer resumes at the oldest intact frame");
    check(dropped_after_first == 905, "lagging consumer counts exactly the lost frames");
    check(monotonic && received + dropped == 5000 && over->consumer_tail(cid) == 5000,
          "overrun accounting: received + dropped == tail");
}

/* --------------------------------------------------------------------------
 * 3. Zero-allocation publish (U19).
 * ------------------------------------------------------------------------ */
void check_zero_alloc() {
    {
        cyber::test::ZeroAllocScope scope;
        std::string forced(128, 'x');
        const bool caught = scope.allocations_since_start() >= 1 &&
                            scope.bytes_since_start() >= 128;
        check(caught, "negative control: a std::string allocation is visible");
        (void)forced;
    }

    auto ring = std::make_unique<ipc::CyberSpmcBroadcastRing>();
    (void)ring->attach_consumer(1);

    std::uint64_t allocs = 0;
    std::uint64_t bytes  = 0;
    {
        cyber::test::ZeroAllocScope scope;
        for (std::uint64_t seq = 1; seq <= 200000; ++seq) ring->publish(make_frame(seq));
        allocs = scope.allocations_since_start();
        bytes  = scope.bytes_since_start();
    }
    std::printf("zero-alloc: 200000 publishes -> allocs=%llu bytes=%llu\n",
                static_cast<unsigned long long>(allocs),
                static_cast<unsigned long long>(bytes));
    check(allocs == 0 && bytes == 0, "200k publishes allocate nothing");
}

/* --------------------------------------------------------------------------
 * 4. Non-vacuity: shared (non-isolated) cursor vs isolated cursors.
 * ------------------------------------------------------------------------ */
struct SharedCursorRing {
    std::atomic<std::uint64_t> head{0};
    std::atomic<std::uint64_t> shared_tail{0};
    std::uint64_t              slots[128]{};

    void publish(std::uint64_t seq) noexcept {
        slots[(seq - 1u) & 127u] = seq;
        head.store(seq, std::memory_order_release);
    }
    bool poll(std::uint64_t* out) noexcept {
        const std::uint64_t h = head.load(std::memory_order_acquire);
        const std::uint64_t t = shared_tail.load(std::memory_order_relaxed);
        if (t >= h) return false;
        *out = slots[t & 127u];
        shared_tail.store(t + 1u, std::memory_order_release);
        return true;
    }
};

void check_shared_cursor_non_vacuity() {
    /* Shared cursor: frames consumed by A are gone for B. */
    SharedCursorRing shared;
    for (std::uint64_t seq = 1; seq <= 100; ++seq) shared.publish(seq);
    std::uint64_t a = 0;
    std::uint64_t b = 0;
    for (int i = 0; i < 50; ++i) (void)shared.poll(&a);
    (void)shared.poll(&b);
    std::printf("non-vacuity shared cursor: A_last=%llu B_first=%llu (B lost 1..50)\n",
                static_cast<unsigned long long>(a), static_cast<unsigned long long>(b));
    check(b == 51, "shared cursor loses frames (B's first frame is 51, not 1)");

    /* Matched control: the isolated ring broadcasts the same frames to both. */
    auto ring = std::make_unique<ipc::CyberSpmcBroadcastRing>();
    const int ca = ring->attach_consumer(1);
    const int cb = ring->attach_consumer(2);
    for (std::uint64_t seq = 1; seq <= 100; ++seq) ring->publish(make_frame(seq));
    ipc::FabricFrame64 fa{};
    ipc::FabricFrame64 fb{};
    for (int i = 0; i < 50; ++i) (void)ring->poll_consumer(ca, &fa);
    (void)ring->poll_consumer(cb, &fb);
    std::printf("non-vacuity isolated ring: A_last=%llu B_first=%llu\n",
                static_cast<unsigned long long>(fa.seq),
                static_cast<unsigned long long>(fb.seq));
    check(fa.seq == 50 && fb.seq == 1, "isolated cursors broadcast instead of stealing");
}

/* --------------------------------------------------------------------------
 * 5. CW_31_13: 4 consumers (1 stalled, 3 active) x 1,000,000 frames, with the
 *    producer and every consumer drain under ZeroAllocScope.
 * ------------------------------------------------------------------------ */
constexpr std::uint64_t kFrames       = 1'000'000;
constexpr std::uint32_t kActiveCount  = 3;

struct DrainResult {
    std::uint64_t received      = 0;
    std::uint64_t last_seq      = 0;
    std::uint64_t torn          = 0;
    std::uint64_t non_monotonic = 0;
    std::uint64_t allocs        = 0;
    std::uint64_t alloc_bytes   = 0;
};

/* Drains `cid` until its tail reaches target_head, counting allocations on
 * this thread for the whole drain. */
DrainResult drain_to(ipc::CyberSpmcBroadcastRing& ring, int cid, std::uint64_t target_head) {
    DrainResult r;
    ipc::FabricFrame64 frame{};
    {
        cyber::test::ZeroAllocScope scope;
        while (ring.consumer_tail(cid) < target_head) {
            if (ring.poll_consumer(cid, &frame)) {
                ++r.received;
                if (frame.seq <= r.last_seq || frame.seq > target_head) ++r.non_monotonic;
                if (!frame_consistent(frame)) ++r.torn;
                r.last_seq = frame.seq;
            } else {
                std::this_thread::yield();
            }
        }
        r.allocs      = scope.allocations_since_start();
        r.alloc_bytes = scope.bytes_since_start();
    }
    return r;
}

/* Release gate: consumers announce readiness, the producer starts them all at
 * once, so the measurement is not dominated by thread-start skew. */
struct StartGate {
    std::atomic<std::uint32_t> ready{0};
    std::atomic<bool>          go{false};

    void arrive_and_wait() noexcept {
        ready.fetch_add(1, std::memory_order_acq_rel);
        while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
    }
    void wait_ready_and_open(std::uint32_t n) noexcept {
        while (ready.load(std::memory_order_acquire) < n) std::this_thread::yield();
        go.store(true, std::memory_order_release);
    }
};

/* One broadcast run: kActiveCount polling consumers plus `stalled_count`
 * consumers that attach and never poll during the run. */
void run_broadcast_case(std::uint32_t stalled_count, const char* label) {
    std::printf("\n[%s] sanitizer=%s\n", label, kSanitizer);
    auto ring = std::make_unique<ipc::CyberSpmcBroadcastRing>();

    int active[kActiveCount];
    int stalled[2];
    bool attach_ok = stalled_count <= 2;
    for (std::uint32_t i = 0; i < kActiveCount; ++i) {
        active[i] = ring->attach_consumer(static_cast<std::uint32_t>(ipc::FabricClientKind::Avalonia) + i);
        attach_ok = attach_ok && active[i] == static_cast<int>(i);
    }
    for (std::uint32_t i = 0; i < stalled_count; ++i) {
        stalled[i] = ring->attach_consumer(static_cast<std::uint32_t>(ipc::FabricClientKind::ShadowMirror));
        attach_ok = attach_ok && stalled[i] >= 0;
    }
    check(attach_ok, "all cursors attach");

    StartGate gate;
    DrainResult results[kActiveCount]{};
    std::thread workers[kActiveCount];
    for (std::uint32_t i = 0; i < kActiveCount; ++i) {
        workers[i] = std::thread([&ring, &gate, &results, cid = active[i], i] {
            gate.arrive_and_wait();
            results[i] = drain_to(*ring, cid, kFrames);
        });
    }

    gate.wait_ready_and_open(kActiveCount);

    std::uint64_t producer_allocs = 0;
    std::uint64_t producer_bytes  = 0;
    const auto start = std::chrono::steady_clock::now();
    {
        cyber::test::ZeroAllocScope scope;
        for (std::uint64_t seq = 1; seq <= kFrames; ++seq) ring->publish(make_frame(seq));
        producer_allocs = scope.allocations_since_start();
        producer_bytes  = scope.bytes_since_start();
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);

    for (auto& worker : workers) worker.join();

    std::printf("producer: %llu frames, allocs=%llu bytes=%llu, elapsed=%lld ms\n",
                static_cast<unsigned long long>(kFrames),
                static_cast<unsigned long long>(producer_allocs),
                static_cast<unsigned long long>(producer_bytes),
                static_cast<long long>(elapsed.count()));
    check(producer_allocs == 0 && producer_bytes == 0,
          "producer publishes 1M frames with zero heap allocations");

    for (std::uint32_t i = 0; i < kActiveCount; ++i) {
        const std::uint64_t dropped = ring->consumer_dropped(active[i]);
        const std::uint64_t total   = results[i].received + dropped;
        const double        pct =
            total == 0 ? 0.0 : 100.0 * static_cast<double>(results[i].received) / static_cast<double>(total);
        const double mono_pct =
            results[i].received == 0
                ? 0.0
                : 100.0 * static_cast<double>(results[i].received - results[i].non_monotonic) /
                      static_cast<double>(results[i].received);
        std::printf("active[%u]: received=%llu dropped=%llu delivered=%.2f%% monotonic=%.2f%% "
                    "torn=%llu non_monotonic=%llu allocs=%llu tail=%llu\n",
                    i, static_cast<unsigned long long>(results[i].received),
                    static_cast<unsigned long long>(dropped), pct, mono_pct,
                    static_cast<unsigned long long>(results[i].torn),
                    static_cast<unsigned long long>(results[i].non_monotonic),
                    static_cast<unsigned long long>(results[i].allocs),
                    static_cast<unsigned long long>(ring->consumer_tail(active[i])));
        check(results[i].torn == 0 && results[i].non_monotonic == 0 && results[i].received > 0,
              "active consumer: 100% of received frames are monotonic and untorn");
        check(results[i].allocs == 0 && results[i].alloc_bytes == 0,
              "active consumer drain allocates nothing");
        check(total == kFrames && ring->consumer_tail(active[i]) == kFrames,
              "active consumer accounting: received + dropped == tail == 1M");
    }

    for (std::uint32_t i = 0; i < stalled_count; ++i) {
        ipc::FabricFrame64 frame{};
        const bool got                  = ring->poll_consumer(stalled[i], &frame);
        const std::uint64_t after_first  = ring->consumer_dropped(stalled[i]);
        const bool consistent           = got && frame_consistent(frame);
        const DrainResult rest          = drain_to(*ring, stalled[i], kFrames);
        const std::uint64_t total_dropped = ring->consumer_dropped(stalled[i]);
        std::printf("stalled[%u]: first_seq=%llu dropped_after_first=%llu then received=%llu "
                    "received_total=%llu dropped_total=%llu torn=%llu tail=%llu\n",
                    i, static_cast<unsigned long long>(frame.seq),
                    static_cast<unsigned long long>(after_first),
                    static_cast<unsigned long long>(rest.received),
                    static_cast<unsigned long long>(1u + rest.received),
                    static_cast<unsigned long long>(total_dropped),
                    static_cast<unsigned long long>(rest.torn),
                    static_cast<unsigned long long>(ring->consumer_tail(stalled[i])));
        check(got && consistent, "stalled consumer's resumed frame is intact");
        check(after_first > 0, "stalled consumer records dropped_overruns > 0");
        check(rest.torn == 0 && rest.non_monotonic == 0,
              "stalled consumer drains without torn frames");
        check(rest.allocs == 0 && rest.alloc_bytes == 0,
              "stalled consumer drain allocates nothing");
        check(1u + rest.received + total_dropped == kFrames,
              "stalled consumer accounting: received + dropped == tail");
    }
}

/* --------------------------------------------------------------------------
 * 6. Producer isolation: a never-polling consumer cannot slow publish().
 * ------------------------------------------------------------------------ */
constexpr int           kCostRounds = 9;
constexpr std::uint64_t kCostFrames = 200'000;

std::uint64_t median(std::array<std::uint64_t, kCostRounds> v) {
    std::sort(v.begin(), v.end());
    return v[kCostRounds / 2];
}

void check_producer_isolation() {
    auto ring = std::make_unique<ipc::CyberSpmcBroadcastRing>();
    std::array<std::uint64_t, kCostRounds> baseline{};
    std::array<std::uint64_t, kCostRounds> stalled{};
    std::uint64_t seq = 1;

    const auto measure = [&ring, &seq]() -> std::uint64_t {
        const auto t0 = std::chrono::steady_clock::now();
        for (std::uint64_t i = 0; i < kCostFrames; ++i) ring->publish(make_frame(++seq));
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - t0).count());
    };

    for (int r = 0; r < kCostRounds; ++r) {
        baseline[r] = measure();
        const int cid = ring->attach_consumer(static_cast<std::uint32_t>(ipc::FabricClientKind::Cli));
        stalled[r] = measure();  // attached, never polled
        check(cid >= 0 && ring->detach_consumer(cid), "cost probe consumer attach/detach");
    }

    const std::uint64_t base_med  = median(baseline);
    const std::uint64_t stall_med = median(stalled);
    const auto [bmin, bmax]       = std::minmax_element(baseline.begin(), baseline.end());
    const std::uint64_t noise    = *bmax - *bmin;
    const std::uint64_t allowed  = std::max<std::uint64_t>(noise, base_med / 10u);
    const double base_ns  = static_cast<double>(base_med) / static_cast<double>(kCostFrames);
    const double stall_ns = static_cast<double>(stall_med) / static_cast<double>(kCostFrames);
    std::printf("producer isolation: baseline median=%llu ns min=%llu (spread %llu) "
                "stalled median=%llu ns min=%llu -> %.2f vs %.2f ns/frame, ratio=%.3f\n",
                static_cast<unsigned long long>(base_med),
                static_cast<unsigned long long>(*bmin),
                static_cast<unsigned long long>(noise),
                static_cast<unsigned long long>(stall_med),
                static_cast<unsigned long long>(*std::min_element(stalled.begin(), stalled.end())),
                base_ns, stall_ns,
                base_med == 0 ? 0.0 : static_cast<double>(stall_med) / static_cast<double>(base_med));
    check(stall_med <= base_med + allowed,
          "publish cost with a stalled consumer stays within the baseline noise band");
    check(stall_med * 2u <= base_med * 3u,
          "publish cost with a stalled consumer stays under 1.5x baseline");
}

}  // namespace

int main(int argc, char** argv) {
    /* Optional --case <name>: contract_registry.cpp's canonical probe for
     * CW_31_13 is "./build/test_spmc_fabric --case 4clients_1M_tsan_zero_alloc".
     * No argument runs every case. */
    std::string_view case_name = "all";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--case") case_name = argv[i + 1];
    }
    if (case_name != "all" && case_name != "4clients_1M_tsan_zero_alloc") {
        std::fprintf(stderr, "unknown --case %s\n", std::string(case_name).c_str());
        return 2;
    }

    if (case_name == "all") {
        check_layout();
        check_semantics();
        check_shared_cursor_non_vacuity();
    }
    check_zero_alloc();
    run_broadcast_case(1, "CW_31_13: 4 consumers (1 stalled, 3 active) x 1M");
    check_producer_isolation();
    run_broadcast_case(2, "isolation: 2 stalled consumers must not starve 3 active x 1M");

    if (g_failures != 0) {
        std::printf("RED:spmc-race-or-alloc\n");
        std::printf("TEST_SPMC_FABRIC_FAIL (%d failure(s))\n", g_failures);
        return 1;
    }
    std::printf("TEST_SPMC_FABRIC_PASS\n");
    return 0;
}
