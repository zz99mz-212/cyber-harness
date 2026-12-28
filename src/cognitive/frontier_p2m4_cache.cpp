// P2-M4 packed mutable cache / workspace index layouts R&D.
// Classical CPU arithmetic only; new unowned R&D module; no production wiring.

#include "cyber/frontier_p2m4_math_quant.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <new>
#include <utility>
#include <vector>

namespace cyber::frontier::p2m4 {

namespace {

constexpr std::size_t kAlign = 64u;

std::size_t align_up(std::size_t v, std::size_t a) noexcept {
    return (v + a - 1u) & ~(a - 1u);
}

inline std::uint64_t line_of(const void* p) noexcept {
    return reinterpret_cast<std::uint64_t>(p) &
           ~static_cast<std::uint64_t>(kP4LineBytes - 1u);
}

inline std::size_t bs_steps(std::size_t n) noexcept {
    std::size_t s = 0;
    while (n) { ++s; n >>= 1; }
    return s;
}

inline void store24(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v & 0xFFu);
    p[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
}
inline std::uint32_t load24(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16);
}

struct Arena {
    std::uint8_t* data{nullptr};
    std::size_t alloc_bytes{0};
    Arena() = default;
    ~Arena() { release(); }
    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;
    void allocate(std::size_t bytes) {
        release();
        if (bytes == 0) return;
        alloc_bytes = align_up(bytes, kAlign);
        void* p = ::operator new(alloc_bytes, std::align_val_t(kAlign));
        data = static_cast<std::uint8_t*>(p);
        std::memset(data, 0, alloc_bytes);
    }
    void release() noexcept {
        if (data)
            ::operator delete(static_cast<void*>(data),
                              std::align_val_t(kAlign));
        data = nullptr;
        alloc_bytes = 0;
    }
};

} // namespace

const char* p4_cache_kind_name(P4CacheKind kind) noexcept {
    switch (kind) {
        case P4CacheKind::PackedBucket8: return "p4_packed_bucket8";
        case P4CacheKind::PackedBucket8Prefetch:
            return "p4_packed_bucket8_prefetch";
        case P4CacheKind::PackedBucket12: return "p4_packed_bucket12";
        case P4CacheKind::PackedFlat24: return "p4_packed_flat24";
    }
    return "unknown";
}

struct P4PackedCache::Impl {
    P4CacheKind kind{P4CacheKind::PackedBucket8};
    Arena arena;
    std::size_t dir_entries{0};
    std::size_t dir_bytes{0};
    std::size_t keys_off{0};
    std::size_t payload_off{0};
    std::size_t keys_stride{2}; /* 2 = u16 residual, 3 = packed u24 */
    std::size_t n{0};
    std::size_t cap{0};
    bool prefetch{false};

    void reset() noexcept {
        arena.release();
        kind = P4CacheKind::PackedBucket8;
        dir_entries = dir_bytes = keys_off = payload_off = 0;
        keys_stride = 2;
        n = cap = 0;
        prefetch = false;
    }

    std::uint8_t* base() noexcept { return arena.data; }
    const std::uint8_t* base() const noexcept { return arena.data; }
    std::uint32_t* dir() noexcept {
        return reinterpret_cast<std::uint32_t*>(base());
    }
    const std::uint32_t* dir() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(base());
    }
    std::uint8_t* keys() noexcept { return base() + keys_off; }
    const std::uint8_t* keys() const noexcept { return base() + keys_off; }
    std::uint32_t* payloads() noexcept {
        return reinterpret_cast<std::uint32_t*>(base() + payload_off);
    }
    const std::uint32_t* payloads() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(base() + payload_off);
    }
    std::uint16_t key16(std::size_t i) const noexcept {
        std::uint16_t v;
        std::memcpy(&v, keys() + i * 2u, 2);
        return v;
    }
    void set_key16(std::size_t i, std::uint16_t v) noexcept {
        std::memcpy(keys() + i * 2u, &v, 2);
    }
    std::uint32_t key24(std::size_t i) const noexcept {
        return load24(keys() + i * 3u);
    }
    void set_key24(std::size_t i, std::uint32_t v) noexcept {
        store24(keys() + i * 3u, v);
    }
};

namespace {

bool allocate_layout(P4PackedCache::Impl& im, P4CacheKind kind,
                     std::size_t n_active, std::size_t capacity,
                     std::size_t& alignment_bytes, std::size_t& padding_bytes,
                     std::size_t& total_bytes, P4CacheStats& stats) noexcept {
    im.kind = kind;
    im.n = n_active;
    im.cap = capacity;
    im.prefetch = (kind == P4CacheKind::PackedBucket8Prefetch);
    if (kind == P4CacheKind::PackedBucket8 ||
        kind == P4CacheKind::PackedBucket8Prefetch) {
        im.dir_entries = 257u;
        im.keys_stride = 2u;
    } else if (kind == P4CacheKind::PackedBucket12) {
        im.dir_entries = 4097u;
        im.keys_stride = 2u;
    } else {
        im.dir_entries = 0u;
        im.keys_stride = 3u;
    }
    im.dir_bytes = im.dir_entries * sizeof(std::uint32_t);
    im.keys_off = im.dir_bytes;
    const std::size_t key_bytes = capacity * im.keys_stride;
    const std::size_t raw_payload_off = im.keys_off + key_bytes;
    im.payload_off = align_up(raw_payload_off, 4u);
    alignment_bytes = im.payload_off - raw_payload_off;
    const std::size_t payload_bytes = capacity * sizeof(std::uint32_t);
    const std::size_t used = im.payload_off + payload_bytes;
    total_bytes = align_up(used, kAlign);
    padding_bytes = total_bytes - used;
    im.arena.allocate(total_bytes);
    if (!im.arena.data) return false;
    stats.kind = kind;
    stats.keys = n_active;
    stats.capacity = capacity;
    stats.dir_entries = im.dir_entries;
    stats.dir_bytes = im.dir_bytes;
    stats.key_bytes = key_bytes;
    stats.payload_bytes = payload_bytes;
    stats.alignment_bytes = alignment_bytes;
    stats.padding_bytes = padding_bytes;
    stats.total_bytes = total_bytes;
    stats.max_depth = kind == P4CacheKind::PackedFlat24
        ? bs_steps(capacity) : 1u + bs_steps(capacity);
    stats.base_address = reinterpret_cast<std::uint64_t>(im.arena.data);
    return true;
}

void build_dir_from_sorted(
    P4PackedCache::Impl& im,
    const std::vector<std::pair<std::uint32_t, std::uint32_t>>& pairs) noexcept {
    if (im.dir_entries == 0) return;
    std::uint32_t* d = im.dir();
    const std::size_t nb = im.dir_entries - 1u;
    std::size_t at = 0;
    for (std::size_t b = 0; b < nb; ++b) {
        d[b] = static_cast<std::uint32_t>(at);
        while (at < pairs.size()) {
            const std::uint32_t k = pairs[at].first;
            const std::size_t kb = (nb == 256u)
                ? static_cast<std::size_t>((k >> 16) & 0xFFu)
                : static_cast<std::size_t>((k >> 12) & 0xFFFu);
            if (kb != b) break;
            ++at;
        }
    }
    d[nb] = static_cast<std::uint32_t>(pairs.size());
}

} // namespace

P4PackedCache::P4PackedCache() : impl_(new Impl()) {}
P4PackedCache::~P4PackedCache() { delete impl_; }
P4PackedCache::P4PackedCache(P4PackedCache&& o) noexcept
    : impl_(o.impl_), kind_(o.kind_), stats_(o.stats_) {
    o.impl_ = nullptr; o.kind_ = -1; o.stats_ = P4CacheStats{};
}
P4PackedCache& P4PackedCache::operator=(P4PackedCache&& o) noexcept {
    if (this != &o) {
        delete impl_;
        impl_ = o.impl_; kind_ = o.kind_; stats_ = o.stats_;
        o.impl_ = nullptr; o.kind_ = -1; o.stats_ = P4CacheStats{};
    }
    return *this;
}

void P4PackedCache::clear() {
    if (!impl_) impl_ = new Impl();
    if (impl_) {
        impl_->reset();
    }
    kind_ = -1;
    stats_ = P4CacheStats{};
}

bool P4PackedCache::empty() const noexcept {
    return !impl_ || kind_ < 0 || impl_->n == 0;
}

std::size_t P4PackedCache::capacity() const noexcept {
    return impl_ ? impl_->cap : 0;
}
std::size_t P4PackedCache::size() const noexcept {
    return impl_ ? impl_->n : 0;
}

bool P4PackedCache::build(P4CacheKind kind,
                          const std::vector<std::uint32_t>& raw_keys,
                          std::size_t reserve_slack) {
    if (!impl_) impl_ = new Impl();
    if (!impl_) return false;
    impl_->reset();
    kind_ = -1;
    stats_ = P4CacheStats{};
    if (raw_keys.empty()) return false;
    if (raw_keys.size() > (1u << 22)) return false;
    for (std::uint32_t k : raw_keys)
        if (k >= kP4KeyLimit) return false;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs;
    pairs.reserve(raw_keys.size());
    for (std::size_t i = 0; i < raw_keys.size(); ++i)
        pairs.push_back({raw_keys[i], static_cast<std::uint32_t>(i)});
    std::sort(pairs.begin(), pairs.end());
    if (std::adjacent_find(
            pairs.begin(), pairs.end(),
            [](const auto& a, const auto& b) { return a.first == b.first; }) !=
        pairs.end())
        return false;
    const std::size_t n = pairs.size();
    if (reserve_slack > (1u << 22) - n) return false;
    const std::size_t cap = n + reserve_slack;
    std::size_t align_b = 0, pad = 0, total = 0;
    if (!allocate_layout(*impl_, kind, n, cap, align_b, pad, total, stats_))
        return false;
    Impl& im = *impl_;
    if (kind == P4CacheKind::PackedFlat24) {
        for (std::size_t i = 0; i < n; ++i) {
            im.set_key24(i, pairs[i].first);
            im.payloads()[i] = pairs[i].second;
        }
    } else {
        for (std::size_t i = 0; i < n; ++i) {
            const std::uint32_t k = pairs[i].first;
            const std::uint16_t residual = (kind == P4CacheKind::PackedBucket12)
                ? static_cast<std::uint16_t>(k & 0xFFFu)
                : static_cast<std::uint16_t>(k & 0xFFFFu);
            im.set_key16(i, residual);
            im.payloads()[i] = pairs[i].second;
        }
        build_dir_from_sorted(im, pairs);
    }
    kind_ = static_cast<int>(kind);
    return true;
}

bool P4PackedCache::lookup(std::uint32_t key, std::uint32_t* payload,
                           std::vector<std::uint64_t>* line_addrs,
                           std::uint32_t* node_visits) const noexcept {
    if (!impl_ || kind_ < 0 || key >= kP4KeyLimit) return false;
    const Impl& im = *impl_;
    const P4CacheKind kind = static_cast<P4CacheKind>(kind_);
    std::uint32_t visits = 0;
    auto touch = [&](const void* p) {
        ++visits;
        if (line_addrs) line_addrs->push_back(line_of(p));
    };
    if (kind == P4CacheKind::PackedFlat24) {
        const std::size_t n = im.n;
        std::size_t lo = 0, hi = n;
        while (lo < hi) {
            const std::size_t mid = (lo + hi) / 2;
            touch(im.keys() + mid * 3u);
            const std::uint32_t km = im.key24(mid);
            if (km < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo >= n) return false;
        touch(im.keys() + lo * 3u);
        if (im.key24(lo) != key) return false;
        touch(&im.payloads()[lo]);
        if (payload) *payload = im.payloads()[lo];
        if (node_visits) *node_visits = visits;
        return true;
    }
    const bool is12 = (kind == P4CacheKind::PackedBucket12);
    const std::size_t b = is12 ? (key >> 12) : (key >> 16);
    const std::uint16_t residual = is12
        ? static_cast<std::uint16_t>(key & 0xFFFu)
        : static_cast<std::uint16_t>(key & 0xFFFFu);
    const std::uint32_t* d = im.dir();
    touch(&d[b]);
    touch(&d[b + 1]);
    std::size_t lo = d[b], hi = d[b + 1];
    if (lo >= hi) {
        if (node_visits) *node_visits = visits;
        return false;
    }
    if (im.prefetch) {
        const std::size_t mid0 = (lo + hi) / 2;
        __builtin_prefetch(im.keys() + mid0 * 2u, 0, 1);
    }
    const std::size_t end = hi;
    while (lo < hi) {
        const std::size_t mid = (lo + hi) / 2;
        touch(im.keys() + mid * 2u);
        if (im.key16(mid) < residual) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= end) return false;
    touch(im.keys() + lo * 2u);
    if (im.key16(lo) != residual) return false;
    touch(&im.payloads()[lo]);
    if (payload) *payload = im.payloads()[lo];
    if (node_visits) *node_visits = visits;
    return true;
}

bool P4PackedCache::contains(std::uint32_t key) const noexcept {
    return lookup(key, nullptr, nullptr, nullptr);
}

namespace {

std::size_t lower_bound_bucket(const P4PackedCache::Impl& im, bool is12,
                               std::uint32_t key, std::size_t& bucket) noexcept {
    if (im.keys_stride == 3u) {
        bucket = 0;
        std::size_t lo = 0, hi = im.n;
        while (lo < hi) {
            const std::size_t mid = (lo + hi) / 2;
            if (im.key24(mid) < key) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }
    bucket = is12 ? (key >> 12) : (key >> 16);
    const std::uint16_t residual = is12
        ? static_cast<std::uint16_t>(key & 0xFFFu)
        : static_cast<std::uint16_t>(key & 0xFFFFu);
    const std::uint32_t* d = im.dir();
    std::size_t lo = d[bucket], hi = d[bucket + 1];
    while (lo < hi) {
        const std::size_t mid = (lo + hi) / 2;
        if (im.key16(mid) < residual) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

} // namespace

bool P4PackedCache::insert(std::uint32_t key, std::uint32_t payload) {
    if (!impl_ || kind_ < 0 || key >= kP4KeyLimit) return false;
    Impl& im = *impl_;
    if (contains(key)) return false;
    const P4CacheKind kind = static_cast<P4CacheKind>(kind_);
    if (im.n >= im.cap) {
        /* Grow preserving arbitrary payloads: collect (key,payload), append,
         * sort, reallocate to doubled capacity and refill. */
        std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs;
        pairs.reserve(im.n + 1);
        if (kind == P4CacheKind::PackedFlat24) {
            for (std::size_t i = 0; i < im.n; ++i)
                pairs.push_back({im.key24(i), im.payloads()[i]});
        } else {
            const std::size_t nb = im.dir_entries - 1u;
            const std::uint32_t* d = im.dir();
            const bool is12 = (kind == P4CacheKind::PackedBucket12);
            for (std::size_t b = 0; b < nb; ++b)
                for (std::uint32_t i = d[b]; i < d[b + 1]; ++i) {
                    const std::uint32_t full = is12
                        ? ((static_cast<std::uint32_t>(b) << 12) |
                           static_cast<std::uint32_t>(im.key16(i)))
                        : ((static_cast<std::uint32_t>(b) << 16) |
                           static_cast<std::uint32_t>(im.key16(i)));
                    pairs.push_back({full, im.payloads()[i]});
                }
        }
        pairs.push_back({key, payload});
        std::sort(pairs.begin(), pairs.end(),
                  [](const auto& a, const auto& b) {
                      return a.first < b.first;
                  });
        const std::size_t newcap = std::max<std::size_t>(im.cap * 2u, 16u);
        std::size_t align_b = 0, pad = 0, total = 0;
        P4CacheStats ns;
        if (!allocate_layout(im, kind, pairs.size(), newcap, align_b, pad,
                             total, ns))
            return false;
        if (kind == P4CacheKind::PackedFlat24) {
            for (std::size_t i = 0; i < pairs.size(); ++i) {
                im.set_key24(i, pairs[i].first);
                im.payloads()[i] = pairs[i].second;
            }
        } else {
            const bool is12 = (kind == P4CacheKind::PackedBucket12);
            for (std::size_t i = 0; i < pairs.size(); ++i) {
                const std::uint32_t k = pairs[i].first;
                im.set_key16(i, static_cast<std::uint16_t>(is12
                    ? (k & 0xFFFu) : (k & 0xFFFFu)));
                im.payloads()[i] = pairs[i].second;
            }
            build_dir_from_sorted(im, pairs);
        }
        stats_ = ns;
        return true;
    }
    std::size_t bucket = 0;
    const std::size_t pos = lower_bound_bucket(
        im, kind == P4CacheKind::PackedBucket12, key, bucket);
    /* Shift [pos, n) right by one. */
    if (im.n > pos) {
        if (im.keys_stride == 3u) {
            std::memmove(im.keys() + (pos + 1) * 3u,
                         im.keys() + pos * 3u, (im.n - pos) * 3u);
        } else {
            std::memmove(im.keys() + (pos + 1) * 2u,
                         im.keys() + pos * 2u, (im.n - pos) * 2u);
        }
        std::memmove(im.payloads() + (pos + 1), im.payloads() + pos,
                     (im.n - pos) * sizeof(std::uint32_t));
    }
    if (im.keys_stride == 3u) {
        im.set_key24(pos, key);
    } else {
        const std::uint16_t residual = (kind == P4CacheKind::PackedBucket12)
            ? static_cast<std::uint16_t>(key & 0xFFFu)
            : static_cast<std::uint16_t>(key & 0xFFFFu);
        im.set_key16(pos, residual);
    }
    im.payloads()[pos] = payload;
    ++im.n;
    if (im.dir_entries) {
        std::uint32_t* d = im.dir();
        for (std::size_t j = bucket + 1; j < im.dir_entries; ++j) ++d[j];
    }
    stats_.keys = im.n;
    return true;
}

bool P4PackedCache::erase(std::uint32_t key) noexcept {
    if (!impl_ || kind_ < 0 || key >= kP4KeyLimit) return false;
    Impl& im = *impl_;
    if (im.n == 0) return false;
    const P4CacheKind kind = static_cast<P4CacheKind>(kind_);
    std::size_t bucket = 0;
    const std::size_t pos = lower_bound_bucket(im, kind == P4CacheKind::PackedBucket12,
                                               key, bucket);
    if (pos >= im.n) return false;
    const bool match = im.keys_stride == 3u
        ? (im.key24(pos) == key)
        : (im.key16(pos) == (kind == P4CacheKind::PackedBucket12
              ? static_cast<std::uint16_t>(key & 0xFFFu)
              : static_cast<std::uint16_t>(key & 0xFFFFu)));
    if (!match) return false;
    /* For bucket layouts verify the key belongs to the expected bucket via
     * directory bounds. */
    if (im.dir_entries) {
        const std::uint32_t* d = im.dir();
        if (pos < d[bucket] || pos >= d[bucket + 1]) return false;
    }
    if (im.n > pos + 1) {
        if (im.keys_stride == 3u) {
            std::memmove(im.keys() + pos * 3u,
                         im.keys() + (pos + 1) * 3u,
                         (im.n - pos - 1) * 3u);
        } else {
            std::memmove(im.keys() + pos * 2u,
                         im.keys() + (pos + 1) * 2u,
                         (im.n - pos - 1) * 2u);
        }
        std::memmove(im.payloads() + pos, im.payloads() + pos + 1,
                     (im.n - pos - 1) * sizeof(std::uint32_t));
    }
    --im.n;
    if (im.dir_entries) {
        std::uint32_t* d = im.dir();
        for (std::size_t j = bucket + 1; j < im.dir_entries; ++j) --d[j];
    }
    stats_.keys = im.n;
    return true;
}

/* Default-disabled workspace seam. */
bool P4WorkspaceIndexSeam::build(P4CacheKind kind,
                                 const std::vector<std::uint32_t>& keys) {
    built_ = cache_.build(kind, keys, 0);
    return built_;
}

bool P4WorkspaceIndexSeam::lookup_token(std::uint32_t token_hash,
                                        std::uint32_t* rank) const noexcept {
    if (!enabled_ || !built_) return false;
    return cache_.lookup(token_hash, rank);
}

bool P4WorkspaceIndexSeam::insert_token(std::uint32_t token_hash,
                                        std::uint32_t rank) {
    if (!enabled_ || !built_) return false;
    return cache_.insert(token_hash, rank);
}

} // namespace cyber::frontier::p2m4
