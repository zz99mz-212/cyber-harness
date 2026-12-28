#pragma once

/* ============================================================================
 * U27 - Dual-Daemon Shadow-Canary Traffic Mirror (Plan 31 Wave 11, REQ-31-46,
 * CW_31_05).
 *
 * The production cyberd is the only writer of its control state. Before the
 * W12/rc=42 swap, a candidate cyberd' runs beside it in a Landlock + RO-repo +
 * tmpfs-ledger shadow jail and receives a *mirror* of live traffic (SPSC
 * events, OperatorInbox arrivals, cyber-mcp queries, SessionDag ticks,
 * hardware samples). This class is the prod -> shadow hand-off.
 *
 * Hard rules encoded here:
 *   - The production hot path NEVER blocks. mirror_nonblocking() is a
 *     single-producer lock-free ring push: fixed-size slots, no heap
 *     allocation, no mutex, no wait on the consumer. A full ring (the shadow
 *     is slow, stopped or SIGSTOPped) or an over-capacity event is dropped and
 *     counted - never retried, never waited on.
 *   - Exactly one producer thread calls mirror_nonblocking(); exactly one
 *     shadow thread calls pop_for_shadow()/drain_shadow(). All counters are
 *     atomics, so summary() is safe from any thread.
 *   - Drop accounting is explicit: dropped_backpressure counts ring-full
 *     refusals; dropped_oversize counts events whose payload/hash does not
 *     fit a fixed slot. Neither is ever folded into `mirrored`.
 *   - Parity is a verdict comparison. matched / diverged count the shadow
 *     verdict against the production decision hash; e_value_divergence is a
 *     one-sided sequential e-process (likelihood ratio of the pre-registered
 *     alternative kDivergenceAltRate against the tolerated null
 *     kDivergenceNullRate): matches shrink it, divergences grow it, and
 *     e >= kDivergenceEValueStop is anytime-valid alpha=0.05 evidence. It is
 *     evidence, never the gate - max_verdict_divergences is the gate.
 *   - Latency and RSS samples are audit-side observations. Recording one is an
 *     O(1) lock-free store; they exist so W17 can compute p99 and peak RSS
 *     without a second, racy source of truth.
 *
 * attach_shadow() starts a fresh session (ring and counters reset). It must
 * run before traffic starts, never concurrently with mirroring.
 * ========================================================================== */

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <sys/types.h>

namespace cyber::upgrade {

/* Event kinds carried over the mirror. The numeric values are part of the
 * shadow IPC contract; append only. */
enum class MirroredEventKind : std::uint32_t {
    Tick = 0,
    Intent = 1,
    McpCall = 2,
    ProviderResp = 3,
    HardwareSample = 4,
};

const char* to_string(MirroredEventKind kind) noexcept;

/* e-process parameters for e_value_divergence. H0: the shadow diverges at
 * most kDivergenceNullRate of the time; the alternative is the pre-registered
 * kDivergenceAltRate. e >= kDivergenceEValueStop is anytime-valid alpha=0.05
 * evidence (1 / alpha), the same stop line as U05. */
inline constexpr double kDivergenceNullRate  = 0.1;
inline constexpr double kDivergenceAltRate   = 0.9;
inline constexpr double kDivergenceEValueStop = 20.0;

/* One mirrored production event. `prod_decision_sha256` is the production
 * verdict for this event; the shadow recomputes its own verdict from the
 * payload and the mirror compares the two hashes. */
struct MirroredEvent {
    std::uint64_t        lamport_seq{0};
    std::uint32_t        kind{0};
    std::vector<std::uint8_t> payload;
    std::string          prod_decision_sha256;
};

/* What the shadow decided for one event, plus the audit-side cost of getting
 * there. An empty decision hash never matches a non-empty production hash. */
struct ShadowVerdict {
    std::string  decision_sha256;
    double       latency_ms{0.0};
    std::uint32_t rss_mib{0};
};

/* Runs on the shadow side (never on the production hot path). It may allocate
 * and it may throw; the mirror does not mark it noexcept on purpose. */
using ShadowVerdictFn = std::function<ShadowVerdict(const MirroredEvent&)>;

class ShadowTrafficMirror {
public:
    /* Ring geometry is fixed at compile time so a slot copy is bounded and
     * allocation free. Both capacities must be powers of two. */
    static constexpr std::uint32_t kRingCapacity = 128;
    static constexpr std::uint32_t kMaxPayloadBytes = 1024;
    static constexpr std::uint32_t kLatencySampleCapacity = 4096;
    static_assert((kRingCapacity & (kRingCapacity - 1)) == 0,
                  "ring capacity must be a power of two");
    static_assert((kLatencySampleCapacity & (kLatencySampleCapacity - 1)) == 0,
                  "latency sample capacity must be a power of two");

    /* Snapshot of the mirror's counters. The first five fields are the Plan 31
     * contract; the rest are explicit extensions (pending / attached /
     * oversize drops) so no absence hides inside a count. */
    struct ParitySummary {
        std::uint64_t mirrored{0};
        std::uint64_t dropped_backpressure{0};
        std::uint64_t matched{0};
        std::uint64_t diverged{0};
        double        e_value_divergence{1.0};

        std::uint64_t dropped_oversize{0};
        std::uint64_t pending{0};
        bool          shadow_attached{false};
    };

    ShadowTrafficMirror() noexcept = default;
    ~ShadowTrafficMirror() = default;

    ShadowTrafficMirror(const ShadowTrafficMirror&)            = delete;
    ShadowTrafficMirror& operator=(const ShadowTrafficMirror&) = delete;
    ShadowTrafficMirror(ShadowTrafficMirror&&)                 = delete;
    ShadowTrafficMirror& operator=(ShadowTrafficMirror&&)      = delete;

    /* Attach the shadow consumer and start a fresh session. Returns false on
     * an invalid pid / empty socket path, or when a shadow is already
     * attached. The socket path is recorded, not opened: the shadow daemon
     * owns its end of the IPC. */
    bool attach_shadow(pid_t shadow_pid, const std::filesystem::path& shadow_ipc_sock);

    /* Detach. Traffic already in the ring stays drainable. */
    void detach_shadow() noexcept;

    bool  shadow_attached() const noexcept;
    pid_t shadow_pid() const noexcept;
    std::filesystem::path shadow_ipc_sock() const;

    /* Production hot path. One bounded slot copy into the SPSC ring.
     * Returns true when the event was queued, false when it was dropped
     * (ring full -> dropped_backpressure, over-capacity -> dropped_oversize)
     * or when no shadow is attached. Never blocks, never allocates, never
     * waits for the consumer. */
    bool mirror_nonblocking(const MirroredEvent& ev) noexcept;

    /* Shadow side. Pop one queued event into *out. Returns false when the ring
     * is empty (or out is null). May allocate (payload copy). */
    bool pop_for_shadow(MirroredEvent* out);

    /* Shadow side. Drain up to max_events queued events, obtaining a verdict
     * for each from `evaluate`, recording its latency/RSS, and comparing its
     * decision hash with the production hash. Returns the number of events
     * drained. An empty `evaluate` drains nothing (a shadow that evaluated
     * nothing must not be counted as a match). */
    std::uint32_t drain_shadow(const ShadowVerdictFn& evaluate,
                              std::uint32_t max_events = 0xFFFFFFFFu);

    /* Audit-side observations. O(1), lock-free, callable from any thread. */
    void record_prod_tick(double latency_ms, std::uint32_t rss_mib) noexcept;
    void record_shadow_tick(double latency_ms, std::uint32_t rss_mib) noexcept;

    /* Nearest-rank p99 of the recorded samples; 0.0 when no sample exists
     * (check latency_sample_counts() to distinguish 0.0-as-absent from a
     * measured 0.0 - a fast tick can legitimately round to 0.0 ms). */
    double   prod_p99_ms() const;
    double   shadow_p99_ms() const;
    std::uint64_t prod_latency_samples() const noexcept;
    std::uint64_t shadow_latency_samples() const noexcept;

    /* Peak RSS in MiB; 0 when never observed. */
    std::uint32_t prod_peak_rss_mib() const noexcept;
    std::uint32_t shadow_peak_rss_mib() const noexcept;

    /* A shadow crash is reported by the supervisor that owns the shadow
     * process; W17 turns it into RED:shadow-crash. */
    void mark_shadow_crashed() noexcept;
    bool shadow_crashed() const noexcept;

    ParitySummary summary() const noexcept;

    /* Reset ring and every counter (safe only when no thread is inside). */
    void reset() noexcept;

private:
    struct Slot {
        std::uint64_t lamport_seq{0};
        std::uint32_t kind{0};
        std::uint32_t payload_len{0};
        std::uint8_t  payload[kMaxPayloadBytes]{};
        char          prod_decision_sha256[65]{};
    };

    static std::uint64_t double_bits(double v) noexcept {
        return std::bit_cast<std::uint64_t>(v);
    }
    static double bits_double(std::uint64_t v) noexcept {
        return std::bit_cast<double>(v);
    }
    static void bump_max(std::atomic<std::uint32_t>& target, std::uint32_t value) noexcept;

    void record_latency(std::atomic<std::uint64_t>* samples,
                        std::atomic<std::uint64_t>& count, double latency_ms) noexcept;
    static double p99_of(const std::atomic<std::uint64_t>* samples,
                         const std::atomic<std::uint64_t>& count);
    void observe_parity(bool matched) noexcept;

    /* --- SPSC ring ------------------------------------------------------- */
    std::array<Slot, kRingCapacity> slots_{};
    alignas(64) std::atomic<std::uint64_t> head_{0}; /* producer */
    alignas(64) std::atomic<std::uint64_t> tail_{0}; /* consumer */

    /* --- session metadata ------------------------------------------------ */
    std::atomic<bool> attached_{false};
    std::atomic<int>  shadow_pid_{0};
    mutable std::mutex attach_mu_;
    std::filesystem::path shadow_ipc_sock_;

    /* --- parity counters ------------------------------------------------- */
    std::atomic<std::uint64_t> mirrored_{0};
    std::atomic<std::uint64_t> dropped_backpressure_{0};
    std::atomic<std::uint64_t> dropped_oversize_{0};
    std::atomic<std::uint64_t> matched_{0};
    std::atomic<std::uint64_t> diverged_{0};
    std::atomic<std::uint64_t> e_value_bits_{double_bits(1.0)};
    std::atomic<bool>         shadow_crashed_{false};

    /* Consumer-thread-only e-process state. */
    double e_log_value_{0.0};

    /* --- audit-side samples ---------------------------------------------- */
    std::array<std::atomic<std::uint64_t>, kLatencySampleCapacity> prod_latency_{};
    std::array<std::atomic<std::uint64_t>, kLatencySampleCapacity> shadow_latency_{};
    std::atomic<std::uint64_t> prod_latency_count_{0};
    std::atomic<std::uint64_t> shadow_latency_count_{0};
    std::atomic<std::uint32_t> prod_peak_rss_{0};
    std::atomic<std::uint32_t> shadow_peak_rss_{0};
};

/* The Plan 31 sketch nests ParitySummary inside the class; this alias keeps
 * both spellings (ShadowTrafficMirror::ParitySummary and
 * cyber::upgrade::ParitySummary) valid. */
using ParitySummary = ShadowTrafficMirror::ParitySummary;

} // namespace cyber::upgrade
