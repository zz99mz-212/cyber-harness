#pragma once

/* ============================================================================
 * U30 - live hardware PMU feedback (Plan 31 Wave 8, REQ-31-50, CW_31_08).
 *
 * PmuScope opens Linux `perf_event_open` counters for cycles, instructions,
 * L1D read misses, LLC misses and branch mispredicts, then hands out immutable
 * snapshots. Every counter is typed: a counter the kernel refused is
 * `std::nullopt` and `nodata_reason` says why - it is NEVER a 0 that a caller
 * could mistake for a measurement. A measured zero (for example
 * branch_misses on a branchless loop) is still `std::optional(0)`: the type
 * carries the distinction, the value does not.
 *
 * `nodata_reason` is a `std::string_view` over a static literal rather than the
 * `std::string` in the design sketch. "NODATA:pmu-paranoid" is 18 bytes, past
 * libstdc++'s 15-byte small-string buffer, so assigning it to a std::string
 * would heap-allocate on every read() and violate the U19 zero-allocation
 * bound. A string_view is allocation-free and compares equal to the literal.
 *
 * Zero allocation: the constructor only issues syscalls and stores POD;
 * read(), ipc() and classify_tma_l1() touch no heap after construction.
 *
 * ipc() contract: returns 0.0 ONLY when the measurement is absent
 * (cycles or instructions is nullopt) or when cycles is a measured 0. 0.0 is
 * therefore never a measured IPC - callers that need to distinguish must check
 * the optionals (or nodata_reason). A present, non-zero cycle count yields a
 * finite positive value whenever instructions is present.
 * ========================================================================== */

#include <cstdint>
#include <optional>
#include <string_view>

#if defined(__linux__)
#include <sched.h>
#endif

namespace cyber::hw {

/* Static typed-absence reasons. string_view keeps the hot path allocation
 * free; the literals outlive every snapshot. */
inline constexpr std::string_view kPmuNoDataParanoid    = "NODATA:pmu-paranoid";
inline constexpr std::string_view kPmuNoDataUnsupported = "NODATA:pmu-unsupported";
inline constexpr std::string_view kPmuNoDataNonLinux    = "NODATA:non-linux";
inline constexpr std::string_view kPmuNoDataPartial     = "NODATA:pmu-partial-events";

struct PmuCounterSnapshot {
    std::optional<std::uint64_t> cycles;
    std::optional<std::uint64_t> instructions;
    std::optional<std::uint64_t> l1d_misses;
    std::optional<std::uint64_t> llc_misses;
    std::optional<std::uint64_t> branch_misses;

    /* Empty when every opened counter was read; a static NODATA literal
     * otherwise. Never a formatted string (that would allocate). */
    std::string_view nodata_reason;

    /* True when at least one counter is a real measurement. */
    bool measured_any() const noexcept;
    /* True when every counter is typed absent. */
    bool blocked() const noexcept;

    /* instructions / cycles when both are present and cycles != 0, else 0.0.
     * See the contract in the file header: 0.0 is not a measured IPC. */
    double ipc() const noexcept;
};

/* TMA level-1 (Top-Down) style breakdown.
 *
 * Generic perf events do not expose Intel TOPDOWN.* or AMD slot events, so
 * every fraction is a documented MODEL over the counters this scope provides,
 * never a claim of a hardware top-down measurement:
 *
 *   slots      = cycles
 *   retiring   = min(instructions / (cycles * kMaxRetireWidth), 1)
 *   bad_spec   = min(branch_misses * kMispredictBubbleSlots / cycles,
 *                    1 - retiring)
 *   backend    = min(llc_misses * kLlcMissBubbleSlots / cycles,
 *                    1 - retiring - bad_spec)
 *   frontend   = 1 - retiring - bad_spec - backend   (only when all three
 *                above are measured; frontend absorbs the remainder)
 *
 * A field whose source counter is absent stays std::nullopt with the typed
 * reason - it is never filled with 0.0. */
struct TmaL1Breakdown {
    std::optional<double> retiring;
    std::optional<double> frontend_bound;
    std::optional<double> bad_speculation;
    std::optional<double> backend_bound;
    std::string_view      nodata_reason;

    bool complete() const noexcept;
};

TmaL1Breakdown classify_tma_l1(const PmuCounterSnapshot& snapshot) noexcept;

class PmuScope {
public:
    /* `physical_core_id >= 0` pins the calling thread to that CPU for the
     * scope's lifetime (restored on destruction) and opens the counters
     * CPU-local; -1 measures wherever the thread runs. */
    explicit PmuScope(int physical_core_id = -1) noexcept;
    ~PmuScope() noexcept;

    PmuScope(const PmuScope&)            = delete;
    PmuScope& operator=(const PmuScope&) = delete;

    /* Cumulative counters since construction. Typed absence on refusal.
     * Fail-closed: a scope that recorded a hard refusal (paranoid /
     * unsupported) exposes no value at all; an opened counter that cannot be
     * read is nullopt and marks the snapshot partial. A refused counter is
     * never a 0. */
    PmuCounterSnapshot read() const noexcept;

    /* True when at least one perf counter fd was opened. */
    bool pmu_open() const noexcept;
    /* Static reason recorded at construction (empty when all events opened). */
    std::string_view open_status() const noexcept;

private:
    int fd_cycles_       = -1;
    int fd_instructions_ = -1;
    int fd_l1d_          = -1;
    int fd_llc_          = -1;
    int fd_branch_       = -1;
    std::string_view open_status_{};

#if defined(__linux__)
    cpu_set_t previous_affinity_{};
    bool      affinity_saved_ = false;
#endif
};

} // namespace cyber::hw
