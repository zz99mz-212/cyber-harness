#pragma once

/* ============================================================================
 * U35 - zero-copy multi-consumer broadcast event fabric.
 *
 * Plan 31 Appendix L.1 / REQ-31-53 / CW_31_13, lane L8.7.
 *
 * Blind spot this closes: CyberSpscRing (harness_abi.h) has exactly ONE
 * consumer, so the Avalonia cockpit, the pure-C++23 cyberui shell, cyber-mcp
 * and `cyber watch` steal frames from each other and fall back to polling
 * SQLite. This ring is a single-producer / multi-consumer *broadcast*: every
 * attached consumer walks its own tail across the same slot array, so one slow
 * client can never stall cyberd or its siblings.
 *
 * Layout (cache-line isolation is a compile-time fact):
 *   head                          offset 0      producer writes only
 *   consumers[kMaxFabricConsumers] offset 64     64 B each: tail, dropped
 *                                               overruns, active, client_kind
 *                                               (every field is atomic: attach
 *                                               and detach are thread-safe)
 *   slots[kFabricRingSlots]       offset 1088   64 B frames, 256 KiB
 *
 * Every ConsumerCursor is alignas(64) and exactly one cache line, so the
 * producer head and all consumer cursors live on distinct lines: no false
 * sharing between a stalled client and an active one.
 *
 * Slot publication is a per-slot seqlock whose payload words are atomic: a
 * consumer that is lapped while copying detects the generation change and
 * discards the frame. A torn frame is therefore never delivered, and the copy
 * itself is race-free by construction (ThreadSanitizer clean without relying
 * on scheduling luck). x86-64 TSO already orders the producer's stores, so a
 * compiler barrier suffices there; weakly ordered targets get a release fence.
 *
 * The ring owns the sequence number: a published frame is delivered with
 * seq == generation + 1, where generation is its zero-based slot generation.
 * Producers fill the other fields; a frame handed to publish() is stamped.
 * ========================================================================== */

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace cyber::ipc {

inline constexpr std::uint32_t kMaxFabricConsumers = 16;
inline constexpr std::uint32_t kFabricRingSlots    = 4096;  // power of two: 256 KiB
inline constexpr std::uint32_t kFabricRingMask     = kFabricRingSlots - 1u;

/* Consumer identity carried by ConsumerCursor::client_kind. 0 == unattached. */
enum class FabricClientKind : std::uint32_t {
    Avalonia     = 1,
    CyberUi      = 2,
    Mcp          = 3,
    Cli          = 4,
    ShadowMirror = 5,
};

/* One published telemetry frame: exactly one cache line, trivially copyable. */
struct alignas(64) FabricFrame64 {
    std::uint64_t ts_ns{0};
    std::uint64_t seq{0};  // stamped by the ring: generation + 1
    std::uint64_t rss_bytes{0};
    std::uint32_t phase_id{0};
    std::uint32_t governor_tier{0};
    std::uint32_t active_lanes{0};
    std::uint32_t sealed_total{0};
    float         gpu_temp_c{0.0f};
    float         tokamak_q{0.0f};
    float         cmbei_latest{0.0f};
    std::uint32_t immune_frozen{0};
    std::uint32_t reserved[2]{};
};

/* One consumer cursor: exactly one cache line, isolated from every sibling
 * and from the producer head. */
struct alignas(64) ConsumerCursor {
    std::atomic<std::uint64_t> tail{0};
    std::atomic<std::uint64_t> dropped_overruns{0};
    std::atomic<std::uint32_t> active{0};
    std::atomic<std::uint32_t> client_kind{0};  // FabricClientKind; 0 == none
};

static_assert(sizeof(FabricFrame64) == 64, "FabricFrame64 must occupy 1 cache line");
static_assert(alignof(FabricFrame64) == 64, "FabricFrame64 must be cache-line aligned");
static_assert(sizeof(ConsumerCursor) == 64, "ConsumerCursor must be cache-line isolated");
static_assert(alignof(ConsumerCursor) == 64, "ConsumerCursor must be cache-line aligned");

namespace detail {

/* Payload words per slot: 56 bytes. The 8th frame word is `seq`, which the
 * ring derives from the slot stamp instead of storing it twice. */
inline constexpr std::uint32_t kFabricPayloadWords = 7;

/* Internal slot representation (Plan 31 L.1 keeps the public 64 B frame).
 * stamp == 2*gen+1 while generation `gen` is being written, 2*gen+2 once it is
 * stable. Payload words are atomic so a lapped consumer's copy is defined
 * behaviour; the stamp re-check turns it into a discarded frame. */
struct alignas(64) FabricSlot {
    std::atomic<std::uint64_t> stamp{0};
    std::atomic<std::uint64_t> words[kFabricPayloadWords]{};
};

static_assert(sizeof(FabricSlot) == 64, "FabricSlot must occupy 1 cache line");

}  // namespace detail

/* Single-producer / 16-consumer broadcast ring. The producer is cyberd; the
 * consumers are the cockpit, cyberui, MCP, the CLI and shadow mirrors. */
struct alignas(64) CyberSpmcBroadcastRing {
    alignas(64) std::atomic<std::uint64_t> head{0};  // sole writer: the producer
    ConsumerCursor                        consumers[kMaxFabricConsumers]{};
    alignas(64) detail::FabricSlot         slots[kFabricRingSlots]{};

    CyberSpmcBroadcastRing() noexcept                                   = default;
    CyberSpmcBroadcastRing(const CyberSpmcBroadcastRing&)               = delete;
    CyberSpmcBroadcastRing& operator=(const CyberSpmcBroadcastRing&)    = delete;
    CyberSpmcBroadcastRing(CyberSpmcBroadcastRing&&)                    = delete;
    CyberSpmcBroadcastRing& operator=(CyberSpmcBroadcastRing&&)         = delete;

    /* Sole producer. Wait-free, zero heap allocation, never waits for a
     * consumer: the oldest generations are simply overwritten. */
    void publish(const FabricFrame64& frame) noexcept;

    /* Claims a free cursor, snapshots head as its tail and returns the id, or
     * -1 when all kMaxFabricConsumers cursors are attached. Thread-safe. */
    int attach_consumer(std::uint32_t client_kind) noexcept;

    /* Releases a cursor. Returns false when cid is invalid or unattached. */
    bool detach_consumer(int cid) noexcept;

    /* Copies the next frame for this consumer into *out. Returns false when no
     * frame is pending (or the cursor is unattached). A slow consumer skips
     * lost generations and counts them in dropped_overruns; it never blocks
     * the producer or a sibling cursor. Bounded retries, never spins forever. */
    bool poll_consumer(int cid, FabricFrame64* out) noexcept;

    /* Next generation the producer will publish (== frames published so far). */
    std::uint64_t head_seq() const noexcept;

    std::uint64_t consumer_tail(int cid) const noexcept;
    std::uint64_t consumer_dropped(int cid) const noexcept;
    std::uint32_t consumer_kind(int cid) const noexcept;
    bool          consumer_attached(int cid) const noexcept;
};

static_assert(offsetof(CyberSpmcBroadcastRing, head) == 0,
              "head must start the first cache line");
static_assert(offsetof(CyberSpmcBroadcastRing, consumers) == 64,
              "consumer cursors must begin on the second cache line");
static_assert(offsetof(CyberSpmcBroadcastRing, slots) == 64 + kMaxFabricConsumers * 64,
              "slots must start after the head and every isolated cursor");

}  // namespace cyber::ipc
