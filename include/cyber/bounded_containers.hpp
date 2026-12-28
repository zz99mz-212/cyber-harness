#pragma once

/*
 * Bounded, allocation-stable containers for streaming ingest.
 *
 * Both containers size themselves once, at construction, and never grow
 * afterwards: a 7 GB agent database must not turn into gigabytes of RSS in a
 * de-duplication set or an event log.
 *
 *   - BoundedMap<K,V> : open-addressed hash map with lazy tick-decayed utility
 *                       and O(1)-amortized generation-halving eviction (the
 *                       coldest half of the live entries is dropped when the
 *                       bound is reached).  It is a PREFILTER, never an
 *                       authority: a persisted unique key (records.sha256)
 *                       decides what survives.
 *   - RingLog<T,G,S>  : fixed 2-D generation ring.  When the write cursor
 *                       enters a generation, the oldest generation is
 *                       invalidated wholesale before the first new slot is
 *                       written, so a reader never sees a generation mixing
 *                       old and new contents.  Memory is exactly G*S elements.
 */

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

namespace cyber::mem {

/* Bound-by-construction open-addressed hash map with lazy tick-decayed utility
 * and O(1)-amortized generation-halving eviction.
 *
 * Layout (allocated once, never resized):
 *
 *   entries_ : max_entries() dense Entry records (live entries are [0,size())).
 *   index_   : `slots()` uint32 slots, a power of two at least twice the entry
 *              bound so linear probing stays under 50% load.  Slot value 0 is
 *              empty; otherwise it is entry_index + 1.
 *
 * Dense entries plus a separate index is what makes the eviction pass cheap:
 * the coldest half is selected inside the dense array with std::nth_element and
 * the index is rebuilt in one linear probe pass, with no tombstones ever
 * accumulating and no rebuild buffer to allocate.
 *
 * Utility is Q16 fixed point and the touch tick is a 32-bit monotonic counter
 * (differences stay correct modulo 2^32), which keeps an Entry for
 * BoundedMap<uint64_t, uint8_t> at 16 bytes.
 *
 * Eviction order is a total order - utility desc, last touch desc, hash desc -
 * so the retained set is deterministic for distinct-hash keys.  The previous
 * implementation compared utility only: with every utility decayed to zero the
 * tie was broken by table position, which retained a table-contiguous run of
 * keys and collapsed probing into one O(n) cluster (measured: 21k probes/put,
 * 120 s for 1M puts).
 */
template <typename K, typename V>
class BoundedMap {
public:
    /* Field order is deliberate: for K=uint64_t, V=uint8_t an Entry is exactly
     * 16 bytes (8 + 4 + 2 + 1 + 1 padding).  Occupancy lives in the index, so
     * an Entry is pure payload. */
    struct Entry {
        K        key{};
        uint32_t last_touch_tick{0};
        uint16_t utility{0};
        V        value{};
    };

    /* `max_entries` is the hard bound on live entries; `half_life_ticks`
     * controls how fast an untouched entry's utility decays.  Ticks are
     * caller-supplied and monotonically non-decreasing (e.g. a row counter). */
    explicit BoundedMap(size_t max_entries, double half_life_ticks = 32.0)
        : max_entries_(max_entries == 0 ? 1 : max_entries),
          half_life_ticks_(half_life_ticks > 0.0 ? half_life_ticks : 32.0),
          slots_(slot_count_for(max_entries_)),
          entries_(max_entries_),
          index_(slots_, 0u) {}

    /* Largest power-of-two capacity whose fixed allocation fits `bytes`
     * (0 when not even one entry fits; the constructor clamps that to 1). */
    static constexpr size_t entries_for_bytes(size_t bytes) {
        size_t best = 0;
        /* layout_bytes(cap) >= cap * (sizeof(Entry) + sizeof(uint32_t)), so a
         * capacity above this quotient cannot fit; the guard also keeps the
         * doubling (and 2*cap inside slot_count_for) from overflowing. */
        for (size_t cap = 1; cap <= bytes / (sizeof(Entry) + sizeof(uint32_t)); cap <<= 1) {
            if (layout_bytes(cap) > bytes) break;
            best = cap;
            if (cap > (SIZE_MAX >> 1)) break;
        }
        return best;
    }
    /* Fixed allocation for `max_entries` entries: the dense records plus the
     * uint32 probe index. */
    static constexpr size_t layout_bytes(size_t max_entries) {
        const size_t n = max_entries == 0 ? 1 : max_entries;
        return n * sizeof(Entry) + slot_count_for(n) * sizeof(uint32_t);
    }

    /* True when the key was ABSENT (inserted, or re-inserted after eviction),
     * false when it is already tracked.  A hash collision or an eviction can
     * only make this prefilter answer "absent" for something the authority
     * would reject - never the other way around. */
    bool put(const K& key, V value, uint64_t tick) {
        const uint32_t now = static_cast<uint32_t>(tick);
        if (const uint32_t at = find(key); at != 0) {
            Entry& e = entries_[at - 1];
            e.value           = std::move(value);
            e.utility         = bumped(e.utility, now - e.last_touch_tick);
            e.last_touch_tick = now;
            return false;
        }
        if (live_count_ >= max_entries_) evict_coldest_half(now);
        Entry& e          = entries_[live_count_];
        e.key             = key;
        e.value           = std::move(value);
        e.utility         = kTouchGain;
        e.last_touch_tick = now;
        insert_index(key, live_count_);
        ++live_count_;
        return true;
    }

    /* Lookup that also rewards the hit (utility + decay). */
    std::optional<V> get(const K& key, uint64_t tick) {
        const uint32_t now = static_cast<uint32_t>(tick);
        const uint32_t at  = find(key);
        if (at == 0) return std::nullopt;
        Entry& e          = entries_[at - 1];
        e.utility         = bumped(e.utility, now - e.last_touch_tick);
        e.last_touch_tick = now;
        return e.value;
    }

    /* Read-only probe: never changes eviction order. */
    bool contains(const K& key) const { return find(key) != 0; }

    size_t size() const noexcept { return live_count_; }
    size_t capacity() const noexcept { return max_entries_; }
    size_t slots() const noexcept { return slots_; }
    uint64_t evictions() const noexcept { return evictions_; }
    size_t memory_bytes() const noexcept {
        return entries_.capacity() * sizeof(Entry) + index_.capacity() * sizeof(uint32_t);
    }

private:
    static constexpr uint16_t kTouchGain = 3277; /* 0.05 in Q16 */

    static constexpr size_t slot_count_for(size_t max_entries) {
        const size_t n = max_entries == 0 ? 1 : max_entries;
        size_t       slots = 2;
        while (slots < n * 2) slots <<= 1;
        return slots;
    }

    static size_t hash_of(const K& key) { return std::hash<K>{}(key); }

    /* splitmix64 finalizer over the caller's hash: linear probing is only as
     * good as the low bits it indexes with, and std::hash is the identity for
     * integral keys (an arithmetic-progression key stream would cluster). */
    static size_t mixed(size_t h) noexcept {
        uint64_t x = static_cast<uint64_t>(h);
        x ^= x >> 30;
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
        x *= 0x94D049BB133111EBULL;
        x ^= x >> 31;
        return static_cast<size_t>(x);
    }

    size_t home(const K& key) const noexcept { return mixed(hash_of(key)) & (slots_ - 1); }

    /* Entry index + 1 for a tracked key, 0 when absent. */
    uint32_t find(const K& key) const noexcept {
        const size_t mask = slots_ - 1;
        size_t       i    = home(key);
        for (size_t probe = 0; probe < slots_; ++probe) {
            const uint32_t at = index_[i];
            if (at == 0) return 0;
            if (entries_[at - 1].key == key) return at;
            i = (i + 1) & mask;
        }
        return 0;
    }

    void insert_index(const K& key, size_t entry_index) noexcept {
        const size_t mask = slots_ - 1;
        size_t       i    = home(key);
        while (index_[i] != 0) i = (i + 1) & mask;
        index_[i] = static_cast<uint32_t>(entry_index + 1);
    }

    uint16_t decayed(uint16_t u, uint32_t dt) const noexcept {
        if (dt == 0 || u == 0) return u;
        const double d =
            static_cast<double>(u) * std::exp2(-static_cast<double>(dt) / half_life_ticks_);
        if (!(d > 0.0)) return 0;
        if (d >= 65535.0) return 65535;
        return static_cast<uint16_t>(d);
    }

    uint16_t bumped(uint16_t u, uint32_t dt) const noexcept {
        const uint32_t v = static_cast<uint32_t>(decayed(u, dt)) + kTouchGain;
        return static_cast<uint16_t>(v > 65535 ? 65535 : v);
    }

    /* Total eviction order: hotter first.  Ties at equal utility and tick are
     * broken by hash so the retained set never depends on table position.
     * (The hash tie-break is cheap for the intended integral keys; a string
     * key would hash on every comparison.) */
    static bool hotter(const Entry& a, const Entry& b) {
        if (a.utility != b.utility) return a.utility > b.utility;
        if (a.last_touch_tick != b.last_touch_tick) return a.last_touch_tick > b.last_touch_tick;
        return hash_of(a.key) > hash_of(b.key);
    }

    /* Decay every live entry, then keep only the most useful half.  Survivors
     * keep their decayed utility (the tick is rebased to `now`), the coldest
     * half is dropped by shrinking the dense array, and the index is rebuilt
     * from scratch: no tombstones ever accumulate and the bound is restored in
     * one pass over the fixed allocation, i.e. O(1) amortized per insert. */
    void evict_coldest_half(uint32_t now) {
        const size_t live = live_count_;
        for (size_t i = 0; i < live; ++i) {
            Entry& e          = entries_[i];
            e.utility         = decayed(e.utility, now - e.last_touch_tick);
            e.last_touch_tick = now;
        }
        if (live < 2) {
            evictions_ += live;
            live_count_ = 0;
            std::fill(index_.begin(), index_.end(), 0u);
            return;
        }
        const size_t keep = live / 2;
        std::nth_element(entries_.begin(),
                         entries_.begin() + static_cast<std::ptrdiff_t>(keep),
                         entries_.begin() + static_cast<std::ptrdiff_t>(live), hotter);
        std::fill(index_.begin(), index_.end(), 0u);
        for (size_t i = 0; i < keep; ++i) insert_index(entries_[i].key, i);
        evictions_ += live - keep;
        live_count_ = keep;
    }

    size_t                max_entries_;
    double                half_life_ticks_;
    size_t                slots_;
    size_t                live_count_{0};
    uint64_t              evictions_{0};
    std::vector<Entry>    entries_;
    std::vector<uint32_t> index_;
};

/* Fixed 2-D generation ring log: G generations of S slots.  A push writes the
 * next slot; when a generation fills, the next one starts.  Entering a
 * generation invalidates the oldest generation wholesale (its S slots stop
 * being readable before the first new slot is written), so a reader never sees
 * a generation that mixes old and new contents.  The readable window is the
 * surviving complete generations plus the current generation's written prefix:
 * after the first wrap size() is in [(G-1)*S+1, G*S].  Zero allocation after
 * construction (the backing vector is sized once). */
template <typename T, size_t Generations, size_t SlotsPerGen>
class RingLog {
    static_assert(Generations >= 2, "a ring needs at least two generations");
    static_assert(SlotsPerGen >= 16, "a generation must hold at least 16 slots");

public:
    RingLog() : buf_(Generations * SlotsPerGen) {}

    void push(const T& item) { write(item); }
    void push(T&& item) { write(std::move(item)); }

    /* Total retained capacity: Generations * SlotsPerGen. */
    size_t capacity() const noexcept { return buf_.size(); }
    /* Readable items: at most capacity(), and after the first wrap at least
     * (Generations-1)*SlotsPerGen + 1. */
    size_t size() const noexcept { return count_; }
    bool empty() const noexcept { return count_ == 0; }

    /* 0 = oldest retained item, size()-1 = newest. */
    const T& at(size_t i) const {
        const size_t cap    = buf_.size();
        const size_t oldest = (write_pos() + cap - count_) % cap;
        return buf_[(oldest + i) % cap];
    }

    template <typename Fn>
    void for_each(Fn&& fn) const {
        const size_t n = size();
        for (size_t i = 0; i < n; ++i) fn(at(i));
    }

    size_t generation() const noexcept { return gen_; }
    size_t slot() const noexcept { return slot_; }

    void clear() noexcept {
        gen_   = 0;
        slot_  = 0;
        count_ = 0;
    }

private:
    size_t write_pos() const noexcept { return gen_ * SlotsPerGen + slot_; }

    template <typename Ref>
    void write(Ref&& item) {
        /* Entering a generation (slot 0 of a full ring) invalidates the oldest
         * generation wholesale, before the first new slot is written: a reader
         * can never observe a generation that mixes old and new contents. */
        if (slot_ == 0 && count_ == buf_.size()) count_ = (Generations - 1) * SlotsPerGen;
        buf_[write_pos()] = std::forward<Ref>(item);
        if (count_ < buf_.size()) ++count_;
        if (++slot_ == SlotsPerGen) {
            slot_ = 0;
            gen_  = (gen_ + 1) % Generations;
        }
    }

    std::vector<T> buf_;
    size_t gen_{0};
    size_t slot_{0};
    size_t count_{0};
};

} // namespace cyber::mem
