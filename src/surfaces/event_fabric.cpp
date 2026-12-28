/* U35 - zero-copy multi-consumer broadcast event fabric (Plan 31 L8.7,
 * REQ-31-53, CW_31_13). See include/cyber/event_fabric.hpp for the contract.
 *
 * Producer: wait-free, zero heap allocation. Each publish stamps the slot odd,
 * writes the 7 payload words, stamps it even with release, then publishes head.
 * Consumers never write anything the producer reads, so a stalled consumer
 * cannot stall publish().
 *
 * Consumer: reads head, skips generations that have been overwritten (counting
 * them in dropped_overruns), copies the slot, and re-checks the stamp. A copy
 * that raced with the producer is discarded, never returned: no torn frames.
 */
#include "cyber/event_fabric.hpp"

#include <cstring>

namespace cyber::ipc {
namespace {

/* Bounded retries: a consumer is lock-free, not allowed to spin forever while
 * the producer laps it. The caller simply polls again. */
constexpr std::uint32_t kPollAttempts = 4;

constexpr std::uint64_t stamp_writing(std::uint64_t generation) noexcept {
    return 2u * generation + 1u;
}

constexpr std::uint64_t stamp_stable(std::uint64_t generation) noexcept {
    return 2u * generation + 2u;
}

/* Oldest generation a reader can still find intact in a slot holding `stamp`.
 * Odd 2g+1: g is in flight, so g is the oldest that will become readable.
 * Even 2g+2: g is intact. 0 means the slot was never written. */
constexpr std::uint64_t oldest_intact(std::uint64_t stamp) noexcept {
    if (stamp == 0) return 0;
    return (stamp & 1u) != 0 ? (stamp >> 1) : (stamp >> 1) - 1u;
}

/* Writer-side store/store barrier between the odd stamp and the payload words.
 * x86-64 TSO already orders stores, so a compiler barrier is sufficient there
 * (and keeps the TSan lane buildable: GCC's -Wtsan rejects
 * atomic_thread_fence, but every shared slot access is atomic, so TSan's race
 * detection is unaffected). Weakly ordered targets get the real release
 * fence. */
inline void payload_store_barrier() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    std::atomic_signal_fence(std::memory_order_seq_cst);
#else
    std::atomic_thread_fence(std::memory_order_release);
#endif
}

/* Reader-side load/load barrier after the first stamp check. */
inline void payload_load_barrier() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    std::atomic_signal_fence(std::memory_order_seq_cst);
#else
    std::atomic_thread_fence(std::memory_order_acquire);
#endif
}

static_assert(sizeof(FabricFrame64) == sizeof(std::uint64_t) * 8,
              "the slot codec assumes an 8-word frame");

/* Pack the frame into the 7 payload words. Word 1 of the frame (`seq`) is not
 * stored: the ring derives it from the slot generation. */
void encode_frame(const FabricFrame64& frame,
                  std::uint64_t          words[detail::kFabricPayloadWords]) noexcept {
    std::uint64_t raw[8];
    std::memcpy(raw, &frame, sizeof raw);
    words[0] = raw[0];  // ts_ns
    for (std::uint32_t i = 0; i < 6; ++i) words[i + 1] = raw[i + 2];
}

/* Inverse of encode_frame; `seq` is the generation-derived sequence number. */
FabricFrame64 decode_frame(const std::uint64_t words[detail::kFabricPayloadWords],
                           std::uint64_t       seq) noexcept {
    std::uint64_t raw[8];
    raw[0] = words[0];
    raw[1] = seq;
    for (std::uint32_t i = 0; i < 6; ++i) raw[i + 2] = words[i + 1];
    FabricFrame64 frame;
    std::memcpy(&frame, raw, sizeof frame);
    return frame;
}

}  // namespace

void CyberSpmcBroadcastRing::publish(const FabricFrame64& frame) noexcept {
    const std::uint64_t generation = head.load(std::memory_order_relaxed);  // sole writer
    detail::FabricSlot& slot       = slots[generation & kFabricRingMask];

    std::uint64_t words[detail::kFabricPayloadWords];
    encode_frame(frame, words);

    slot.stamp.store(stamp_writing(generation), std::memory_order_relaxed);
    /* Keep the payload stores after the odd stamp: otherwise a lapped reader
     * could see mixed words while the stamp still looks stable. */
    payload_store_barrier();
    for (std::uint32_t i = 0; i < detail::kFabricPayloadWords; ++i) {
        slot.words[i].store(words[i], std::memory_order_relaxed);
    }
    slot.stamp.store(stamp_stable(generation), std::memory_order_release);
    head.store(generation + 1u, std::memory_order_release);
}

int CyberSpmcBroadcastRing::attach_consumer(std::uint32_t client_kind) noexcept {
    const std::uint64_t h = head.load(std::memory_order_acquire);
    for (int i = 0; i < static_cast<int>(kMaxFabricConsumers); ++i) {
        std::uint32_t expected = 0;
        if (consumers[i].active.compare_exchange_strong(expected, 1u,
                                                       std::memory_order_acq_rel)) {
            consumers[i].client_kind.store(client_kind, std::memory_order_release);
            consumers[i].tail.store(h, std::memory_order_release);
            consumers[i].dropped_overruns.store(0, std::memory_order_relaxed);
            return i;
        }
    }
    return -1;
}

bool CyberSpmcBroadcastRing::detach_consumer(int cid) noexcept {
    if (cid < 0 || cid >= static_cast<int>(kMaxFabricConsumers)) return false;
    if (consumers[cid].active.exchange(0u, std::memory_order_acq_rel) == 0u) return false;
    consumers[cid].client_kind.store(0, std::memory_order_release);
    return true;
}

bool CyberSpmcBroadcastRing::poll_consumer(int cid, FabricFrame64* out) noexcept {
    if (cid < 0 || cid >= static_cast<int>(kMaxFabricConsumers) || out == nullptr) return false;
    ConsumerCursor& cursor = consumers[cid];
    if (cursor.active.load(std::memory_order_acquire) == 0u) return false;

    for (std::uint32_t attempt = 0; attempt < kPollAttempts; ++attempt) {
        const std::uint64_t h = head.load(std::memory_order_acquire);
        std::uint64_t       t = cursor.tail.load(std::memory_order_relaxed);
        if (t >= h) return false;

        /* Slow consumer: generation h shares its slot with generation
         * h - kFabricRingSlots, which is being overwritten right now, so
         * h - (kFabricRingSlots - 1) is the oldest generation still intact. */
        const std::uint64_t oldest =
            h >= kFabricRingSlots ? h - (kFabricRingSlots - 1u) : 0u;
        if (t < oldest) {
            cursor.dropped_overruns.fetch_add(oldest - t, std::memory_order_relaxed);
            t = oldest;
        }

        detail::FabricSlot& slot  = slots[t & kFabricRingMask];
        const std::uint64_t stamp = slot.stamp.load(std::memory_order_acquire);
        if (stamp != stamp_stable(t)) {
            /* The slot already holds another generation: we were lapped. */
            const std::uint64_t intact = oldest_intact(stamp);
            if (intact > t) {
                cursor.dropped_overruns.fetch_add(intact - t, std::memory_order_relaxed);
                cursor.tail.store(intact, std::memory_order_release);
            }
            continue;
        }

        payload_load_barrier();
        std::uint64_t words[detail::kFabricPayloadWords];
        for (std::uint32_t i = 0; i < detail::kFabricPayloadWords; ++i) {
            words[i] = slot.words[i].load(std::memory_order_relaxed);
        }
        const std::uint64_t stamp_after = slot.stamp.load(std::memory_order_acquire);
        if (stamp_after != stamp) {
            /* Torn copy: the producer overwrote the slot while we copied it.
             * Discard it and jump to the oldest intact generation. */
            std::uint64_t       next   = t + 1u;
            const std::uint64_t intact = oldest_intact(stamp_after);
            if (intact > next) next = intact;
            cursor.dropped_overruns.fetch_add(next - t, std::memory_order_relaxed);
            cursor.tail.store(next, std::memory_order_release);
            continue;
        }

        *out = decode_frame(words, t + 1u);
        cursor.tail.store(t + 1u, std::memory_order_release);
        return true;
    }
    return false;  // bounded retries exhausted; the caller may poll again
}

std::uint64_t CyberSpmcBroadcastRing::head_seq() const noexcept {
    return head.load(std::memory_order_acquire);
}

std::uint64_t CyberSpmcBroadcastRing::consumer_tail(int cid) const noexcept {
    if (cid < 0 || cid >= static_cast<int>(kMaxFabricConsumers)) return 0;
    return consumers[cid].tail.load(std::memory_order_acquire);
}

std::uint64_t CyberSpmcBroadcastRing::consumer_dropped(int cid) const noexcept {
    if (cid < 0 || cid >= static_cast<int>(kMaxFabricConsumers)) return 0;
    return consumers[cid].dropped_overruns.load(std::memory_order_relaxed);
}

std::uint32_t CyberSpmcBroadcastRing::consumer_kind(int cid) const noexcept {
    if (cid < 0 || cid >= static_cast<int>(kMaxFabricConsumers)) return 0;
    return consumers[cid].client_kind.load(std::memory_order_acquire);
}

bool CyberSpmcBroadcastRing::consumer_attached(int cid) const noexcept {
    if (cid < 0 || cid >= static_cast<int>(kMaxFabricConsumers)) return false;
    return consumers[cid].active.load(std::memory_order_acquire) != 0u;
}

}  // namespace cyber::ipc
