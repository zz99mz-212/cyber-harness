#pragma once

/*
 * Sanitizer-aware RSS budgets for tests.
 *
 * A test's RSS ceiling is a *product* bound calibrated for the optimized
 * build.  Instrumentation changes the thing being measured: ASan keeps a
 * shadow mapping for touched bytes plus redzones and a quarantine of freed
 * chunks, TSan keeps its own shadow and history, and either one can inflate
 * the resident set by hundreds of MiB even when the product allocation is
 * flat.  Applying the native ceiling under a sanitizer therefore measures the
 * sanitizer, not the product.
 *
 * This header keeps the native ceiling byte-identical and, only under a
 * sanitizer, adds a finite, clearly-labelled allowance.  It is never an
 * unbounded pass: `ceiling_bytes()` is always a concrete number, and the test
 * still fails if the measured value exceeds it.
 *
 * UBSan alone carries no shadow mapping, so it keeps the native ceiling.
 * MSan is not in the sweep and keeps the native ceiling too (reported as
 * NODATA in the [RSS-BUDGET] line rather than silently relaxed).  A
 * trustworthy MSan allowance cannot be measured here: MSan needs every
 * dependency instrumented, and this host links the uninstrumented system
 * libsqlite3/libssl/libz3, so an MSan run aborts inside them before reaching
 * the product code (probed: sqlite3_open -> "use-of-uninitialized-value" in
 * sqlite3BtreeOpen).  The exact reason is printed rather than guessed.
 *
 * Each caller supplies its own allowance, measured on the same binary and
 * fixture as the native bound, and documents the measurement next to it.
 */

#include <cstdint>
#include <cstdio>

namespace test_support {

enum class SanitizerKind { None, Address, Thread, Memory, Undefined, Leak };

constexpr SanitizerKind active_sanitizer() {
#if defined(__SANITIZE_ADDRESS__)
    return SanitizerKind::Address;
#elif defined(__SANITIZE_THREAD__)
    return SanitizerKind::Thread;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
    return SanitizerKind::Address;
#elif __has_feature(thread_sanitizer)
    return SanitizerKind::Thread;
#elif __has_feature(memory_sanitizer)
    return SanitizerKind::Memory;
#elif __has_feature(undefined_behavior_sanitizer)
    return SanitizerKind::Undefined;
#elif __has_feature(leak_sanitizer)
    return SanitizerKind::Leak;
#else
    return SanitizerKind::None;
#endif
#else
    return SanitizerKind::None;
#endif
}

constexpr const char* sanitizer_name(SanitizerKind kind) {
    switch (kind) {
        case SanitizerKind::Address:   return "address(ASan)";
        case SanitizerKind::Thread:    return "thread(TSan)";
        case SanitizerKind::Memory:    return "memory(MSan)";
        case SanitizerKind::Undefined: return "undefined(UBSan)";
        case SanitizerKind::Leak:      return "leak(LSan)";
        case SanitizerKind::None:      break;
    }
    return "none";
}

constexpr std::uint64_t kMib = 1024ull * 1024ull;

/*
 * native_bytes          the production ceiling, unchanged from the native test
 * asan_allowance_bytes  measured ASan instrumentation overhead (0 = none)
 * tsan_allowance_bytes  measured TSan instrumentation overhead (0 = none)
 */
struct RssBudget {
    std::uint64_t native_bytes          = 0;
    std::uint64_t asan_allowance_bytes   = 0;
    std::uint64_t tsan_allowance_bytes   = 0;
    const char*   label                 = "rss";

    constexpr std::uint64_t allowance_bytes() const {
        switch (active_sanitizer()) {
            case SanitizerKind::Address: return asan_allowance_bytes;
            case SanitizerKind::Thread:  return tsan_allowance_bytes;
            default:                    return 0;
        }
    }

    constexpr std::uint64_t ceiling_bytes() const { return native_bytes + allowance_bytes(); }

    static constexpr double mib(std::uint64_t bytes) {
        return static_cast<double>(bytes) / 1048576.0;
    }
    constexpr double native_mib() const { return mib(native_bytes); }
    constexpr double allowance_mib() const { return mib(allowance_bytes()); }
    constexpr double ceiling_mib() const { return mib(ceiling_bytes()); }

    /* Print which ceiling was used, so a sanitizer run is never mistaken for
     * the native product bound. */
    void report() const {
        const SanitizerKind kind = active_sanitizer();
        std::printf("[RSS-BUDGET] %s: sanitizer=%s native=%.1f MiB allowance=%.1f MiB "
                    "effective_ceiling=%.1f MiB\n",
                    label, sanitizer_name(kind), native_mib(), allowance_mib(), ceiling_mib());
        if (kind == SanitizerKind::Memory) {
            std::printf("[RSS-BUDGET] %s: NODATA:msan-allowance-not-calibrated "
                        "(native ceiling applied; MSan needs an instrumented C++ "
                        "runtime and libc, and the uninstrumented system "
                        "libsqlite3/libssl/libz3 abort the run first)\n",
                        label);
        }
    }
};

/*
 * Sanitizer-aware wall-clock budget for a timed test.
 *
 * Instrumentation also slows execution, so a fixed millisecond budget
 * measures the sanitizer instead of the product.  The native budget is kept
 * exactly and, only under a sanitizer, multiplied by a finite, measured
 * scale.  `exceeded()` still returns true for any elapsed time above the
 * effective budget, so the allowance is never an unbounded pass.
 *
 * native_ms   the production budget, unchanged
 * asan_scale  measured ASan slowdown factor (1.0 = no allowance)
 * tsan_scale  measured TSan slowdown factor (1.0 = no allowance)
 */
struct TimingBudget {
    double      native_ms  = 0.0;
    double      asan_scale = 1.0;
    double      tsan_scale = 1.0;
    const char* label      = "timing";

    constexpr double scale() const {
        switch (active_sanitizer()) {
            case SanitizerKind::Address: return asan_scale;
            case SanitizerKind::Thread:  return tsan_scale;
            default:                    return 1.0;
        }
    }

    constexpr double budget_ms() const { return native_ms * scale(); }

    constexpr bool exceeded(double elapsed_ms) const { return elapsed_ms > budget_ms(); }

    /* Print which budget was used, so a sanitizer run is never mistaken for
     * the native product bound. */
    void report() const {
        const SanitizerKind kind = active_sanitizer();
        std::printf("[TIMING-BUDGET] %s: sanitizer=%s native=%.1f ms scale=%.2f "
                    "effective=%.1f ms\n",
                    label, sanitizer_name(kind), native_ms, scale(), budget_ms());
        if (kind == SanitizerKind::Memory) {
            std::printf("[TIMING-BUDGET] %s: NODATA:msan-allowance-not-calibrated "
                        "(native budget applied; MSan needs an instrumented C++ "
                        "runtime and libc)\n",
                        label);
        }
    }
};

} // namespace test_support
