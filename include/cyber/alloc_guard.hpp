#pragma once

/* ============================================================================
 * U19 - hot-path zero-allocation guard (Plan 30 §6.19, REQ-30-41).
 *
 * Blind spot this closes: grepping a hot loop for `new`/`malloc` is a
 * smokescreen, because `std::string` / `std::vector` allocate silently. This
 * header gives a test binary a *runtime* counter of every global `operator new`
 * call plus an optional pre-allocated bump arena for transient scratch.
 *
 * Division of labour:
 *   - The counter storage lives here (inline thread_local, so several test TUs
 *     share one instance without an ODR clash).
 *   - The overridden global `operator new` / `operator delete` live in the test
 *     binary (tests/test_zero_alloc_hotpaths.cpp), never in production code:
 *     the harness itself keeps the default allocator with zero overhead.
 *
 * `ZeroAllocScope` snapshots the counters and reports the delta. When a
 * `ScratchArenaScope` is active, `operator new` first tries the pre-allocated
 * arena; only arena misses fall through to the heap and bump the counter. A
 * miss is itself counted, so an undersized arena is reported honestly instead
 * of silently succeeding.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>

namespace cyber::test {

/* Thread-local counters bumped by the test binary's overridden operator new. */
inline thread_local std::uint64_t g_tl_alloc_count = 0;
inline thread_local std::uint64_t g_tl_alloc_bytes = 0;

/* Optional observation hook. A test binary's `operator new` calls note_alloc()
 * instead of incrementing the counters directly when it wants a second observer
 * (for example a per-frame histogram) without losing the ZeroAllocScope delta.
 * The hook is a plain function pointer, null by default: when it is null the
 * cost is one predictable branch inside the already-test-only allocator. */
using AllocHook = void (*)(std::size_t bytes, void* user) noexcept;
inline thread_local AllocHook g_tl_alloc_hook = nullptr;
inline thread_local void* g_tl_alloc_hook_user = nullptr;

/* Counts one heap allocation and forwards it to the installed hook, if any. */
inline void note_alloc(std::size_t bytes) noexcept {
    ++g_tl_alloc_count;
    g_tl_alloc_bytes += bytes;
    if (g_tl_alloc_hook != nullptr) g_tl_alloc_hook(bytes, g_tl_alloc_hook_user);
}

/* Installs an allocation observer for the lifetime of the scope. */
struct AllocHookScope {
    AllocHook previous_hook;
    void* previous_user;

    explicit AllocHookScope(AllocHook hook, void* user = nullptr) noexcept
        : previous_hook(g_tl_alloc_hook), previous_user(g_tl_alloc_hook_user) {
        g_tl_alloc_hook = hook;
        g_tl_alloc_hook_user = user;
    }
    AllocHookScope(const AllocHookScope&)            = delete;
    AllocHookScope& operator=(const AllocHookScope&) = delete;
    ~AllocHookScope() noexcept {
        g_tl_alloc_hook = previous_hook;
        g_tl_alloc_hook_user = previous_user;
    }
};

/* RAII snapshot of the thread-local allocation counters. */
struct ZeroAllocScope {
    std::uint64_t start_count;
    std::uint64_t start_bytes;

    ZeroAllocScope() noexcept : start_count(g_tl_alloc_count), start_bytes(g_tl_alloc_bytes) {}

    std::uint64_t allocations_since_start() const noexcept {
        return g_tl_alloc_count - start_count;
    }
    std::uint64_t bytes_since_start() const noexcept { return g_tl_alloc_bytes - start_bytes; }
    bool ok() const noexcept { return allocations_since_start() == 0 && bytes_since_start() == 0; }

    ZeroAllocScope(const ZeroAllocScope&)            = delete;
    ZeroAllocScope& operator=(const ZeroAllocScope&) = delete;
    ~ZeroAllocScope() noexcept                      = default;
};

/* Pre-allocated bump arena. Storage is supplied by the caller; this type never
 * allocates. Alignment is honoured by padding the offset. */
struct ScratchArena {
    unsigned char* base     = nullptr;
    std::size_t    capacity = 0;
    std::size_t    offset   = 0;
    std::uint64_t  misses   = 0;

    ScratchArena() noexcept = default;
    ScratchArena(void* storage, std::size_t bytes) noexcept
        : base(static_cast<unsigned char*>(storage)), capacity(bytes) {}

    void reset() noexcept {
        offset = 0;
        misses = 0;
    }

    std::size_t used() const noexcept { return offset; }
    std::size_t remaining() const noexcept { return capacity - offset; }

    bool owns(const void* p) const noexcept {
        if (base == nullptr) return false;
        const auto q = reinterpret_cast<std::uintptr_t>(p);
        const auto lo = reinterpret_cast<std::uintptr_t>(base);
        return q >= lo && q < lo + capacity;
    }

    /* Returns nullptr and increments `misses` when the request does not fit. */
    void* allocate(std::size_t bytes, std::size_t alignment) noexcept {
        if (base == nullptr || alignment == 0) {
            ++misses;
            return nullptr;
        }
        const std::size_t off = (offset + alignment - 1u) & ~(alignment - 1u);
        if (bytes == 0) bytes = 1;
        if (off > capacity || capacity - off < bytes) {
            ++misses;
            return nullptr;
        }
        offset = off + bytes;
        return base + off;
    }
};

/* Active arena for the current thread (nullptr = allocate from the heap). */
inline thread_local ScratchArena* g_tl_scratch = nullptr;

/* Installs `arena` for the lifetime of the scope and resets it on entry. The
 * arena storage must outlive every pointer handed out while the scope is
 * active, so hot-path objects must be destroyed before this scope ends. */
struct ScratchArenaScope {
    ScratchArena* previous;
    ScratchArena* arena;

    explicit ScratchArenaScope(ScratchArena& a) noexcept : previous(g_tl_scratch), arena(&a) {
        arena->reset();
        g_tl_scratch = arena;
    }
    ScratchArenaScope(const ScratchArenaScope&)            = delete;
    ScratchArenaScope& operator=(const ScratchArenaScope&) = delete;
    ~ScratchArenaScope() noexcept { g_tl_scratch = previous; }

    std::uint64_t misses() const noexcept { return arena->misses; }
};

}  // namespace cyber::test
