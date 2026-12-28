// P2-M5 opt-in packed mutable workspace index / seam R&D module.
// Classical CPU arithmetic only; new unowned R&D module; no production wiring.

#include "cyber/frontier_p2m5_math_quant.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <new>
#include <utility>
#include <vector>

namespace cyber::frontier::p2m5 {

namespace {

constexpr std::size_t kAlign = 64u;

std::size_t align_up(std::size_t v, std::size_t a) noexcept {
    return (v + a - 1u) & ~(a - 1u);
}

inline std::uint64_t line_of(const void* p) noexcept {
    return reinterpret_cast<std::uint64_t>(p) &
           ~static_cast<std::uint64_t>(kP5LineBytes - 1u);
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

struct KindTraits {
    std::size_t dir_entries{0};
    std::size_t dir_width{0};   /* 0, 3 or 4 bytes per directory entry */
    std::size_t keys_stride{2}; /* 2 = u16 residual, 3 = packed u24 */
    bool is12{false};
    bool prefetch{false};
};

KindTraits traits_for(P5CacheKind kind) noexcept {
    KindTraits t;
    switch (kind) {
        case P5CacheKind::Bucket8:
            t = {257u, 4u, 2u, false, false};
            break;
        case P5CacheKind::Bucket8Prefetch:
            t = {257u, 4u, 2u, false, true};
            break;
        case P5CacheKind::Bucket8Dir24:
            t = {257u, 3u, 2u, false, false};
            break;
        case P5CacheKind::Bucket12:
            t = {4097u, 4u, 2u, true, false};
            break;
        case P5CacheKind::Bucket12Dir24:
            t = {4097u, 3u, 2u, true, false};
            break;
        case P5CacheKind::Flat24:
            t = {0u, 0u, 3u, false, false};
            break;
    }
    return t;
}

} // namespace

const char* p5_cache_kind_name(P5CacheKind kind) noexcept {
    switch (kind) {
        case P5CacheKind::Bucket8: return "p5_bucket8";
        case P5CacheKind::Bucket8Prefetch: return "p5_bucket8_prefetch";
        case P5CacheKind::Bucket8Dir24: return "p5_bucket8_dir24";
        case P5CacheKind::Bucket12: return "p5_bucket12";
        case P5CacheKind::Bucket12Dir24: return "p5_bucket12_dir24";
        case P5CacheKind::Flat24: return "p5_flat24";
    }
    return "unknown";
}

struct P5PackedIndex::Impl {
    P5CacheKind kind{P5CacheKind::Bucket8};
    KindTraits tr{};
    Arena arena;
    std::size_t keys_off{0};
    std::size_t payload_off{0};
    std::size_t n{0};
    std::size_t cap{0};

    void reset() noexcept {
        arena.release();
        kind = P5CacheKind::Bucket8;
        tr = KindTraits{};
        keys_off = payload_off = 0;
        n = cap = 0;
    }
    std::uint8_t* base() noexcept { return arena.data; }
    const std::uint8_t* base() const noexcept { return arena.data; }
    std::uint8_t* keys() noexcept { return base() + keys_off; }
    const std::uint8_t* keys() const noexcept { return base() + keys_off; }
    std::uint32_t* payloads() noexcept {
        return reinterpret_cast<std::uint32_t*>(base() + payload_off);
    }
    const std::uint32_t* payloads() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(base() + payload_off);
    }
    std::uint8_t* dir_bytes_ptr() noexcept { return base(); }
    const std::uint8_t* dir_bytes_ptr() const noexcept { return base(); }
    std::uint32_t dir_get(std::size_t i) const noexcept {
        if (tr.dir_width == 4u) {
            std::uint32_t v;
            std::memcpy(&v, dir_bytes_ptr() + i * 4u, 4);
            return v;
        }
        return load24(dir_bytes_ptr() + i * 3u);
    }
    void dir_set(std::size_t i, std::uint32_t v) noexcept {
        if (tr.dir_width == 4u) {
            std::memcpy(dir_bytes_ptr() + i * 4u, &v, 4);
        } else {
            store24(dir_bytes_ptr() + i * 3u, v);
        }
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
    std::size_t bucket_of(std::uint32_t key) const noexcept {
        return tr.is12 ? static_cast<std::size_t>((key >> 12) & 0xFFFu)
                       : static_cast<std::size_t>((key >> 16) & 0xFFu);
    }
    std::uint16_t residual_of(std::uint32_t key) const noexcept {
        return tr.is12 ? static_cast<std::uint16_t>(key & 0xFFFu)
                       : static_cast<std::uint16_t>(key & 0xFFFFu);
    }
};

namespace {

bool allocate_layout(P5PackedIndex::Impl& im, P5CacheKind kind,
                     std::size_t n_active, std::size_t capacity,
                     P5CacheStats& stats) noexcept {
    im.kind = kind;
    im.tr = traits_for(kind);
    im.n = n_active;
    im.cap = capacity;
    const std::size_t dir_bytes = im.tr.dir_entries * im.tr.dir_width;
    im.keys_off = dir_bytes;
    const std::size_t key_bytes = capacity * im.tr.keys_stride;
    const std::size_t raw_payload_off = im.keys_off + key_bytes;
    im.payload_off = align_up(raw_payload_off, 4u);
    const std::size_t alignment_bytes = im.payload_off - raw_payload_off;
    const std::size_t payload_bytes = capacity * sizeof(std::uint32_t);
    const std::size_t used = im.payload_off + payload_bytes;
    const std::size_t total_bytes = align_up(used, kAlign);
    const std::size_t padding_bytes = total_bytes - used;
    im.arena.allocate(total_bytes);
    if (!im.arena.data) return false;
    stats.kind = kind;
    stats.keys = n_active;
    stats.capacity = capacity;
    stats.dir_entries = im.tr.dir_entries;
    stats.dir_bytes = dir_bytes;
    stats.key_bytes = key_bytes;
    stats.payload_bytes = payload_bytes;
    stats.alignment_bytes = alignment_bytes;
    stats.padding_bytes = padding_bytes;
    stats.total_bytes = total_bytes;
    stats.max_depth = im.tr.dir_entries == 0u
        ? bs_steps(capacity) : 1u + bs_steps(capacity);
    stats.base_address = reinterpret_cast<std::uint64_t>(im.arena.data);
    return true;
}

void build_dir_from_sorted(
    P5PackedIndex::Impl& im,
    const std::vector<std::pair<std::uint32_t, std::uint32_t>>& pairs) noexcept {
    if (im.tr.dir_entries == 0u) return;
    const std::size_t nb = im.tr.dir_entries - 1u;
    std::size_t at = 0;
    for (std::size_t b = 0; b < nb; ++b) {
        im.dir_set(b, static_cast<std::uint32_t>(at));
        while (at < pairs.size() && im.bucket_of(pairs[at].first) == b) ++at;
    }
    im.dir_set(nb, static_cast<std::uint32_t>(pairs.size()));
}

void refill(P5PackedIndex::Impl& im,
            const std::vector<std::pair<std::uint32_t, std::uint32_t>>& pairs,
            const std::vector<std::uint32_t>& raw_keys) noexcept {
    (void)raw_keys;
    if (im.tr.dir_entries == 0u) {
        for (std::size_t i = 0; i < pairs.size(); ++i) {
            im.set_key24(i, pairs[i].first);
            im.payloads()[i] = pairs[i].second;
        }
    } else {
        for (std::size_t i = 0; i < pairs.size(); ++i) {
            im.set_key16(i, im.residual_of(pairs[i].first));
            im.payloads()[i] = pairs[i].second;
        }
        build_dir_from_sorted(im, pairs);
    }
}

/* Lower bound over key array; also returns bucket for bucket layouts. */
std::size_t lower_bound_key(const P5PackedIndex::Impl& im, std::uint32_t key,
                            std::size_t& bucket) noexcept {
    if (im.tr.dir_entries == 0u) {
        bucket = 0;
        std::size_t lo = 0, hi = im.n;
        while (lo < hi) {
            const std::size_t mid = (lo + hi) / 2;
            if (im.key24(mid) < key) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }
    bucket = im.bucket_of(key);
    const std::uint16_t residual = im.residual_of(key);
    std::size_t lo = im.dir_get(bucket);
    std::size_t hi = im.dir_get(bucket + 1u);
    const std::size_t end = hi;
    while (lo < hi) {
        const std::size_t mid = (lo + hi) / 2;
        if (im.key16(mid) < residual) lo = mid + 1;
        else hi = mid;
    }
    if (lo > end) lo = end;
    return lo;
}

std::vector<std::pair<std::uint32_t, std::uint32_t>> export_pairs(
    const P5PackedIndex::Impl& im) {
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs;
    pairs.reserve(im.n);
    if (im.tr.dir_entries == 0u) {
        for (std::size_t i = 0; i < im.n; ++i)
            pairs.push_back({im.key24(i), im.payloads()[i]});
    } else {
        const std::size_t nb = im.tr.dir_entries - 1u;
        for (std::size_t b = 0; b < nb; ++b) {
            const std::uint32_t s = im.dir_get(b);
            const std::uint32_t e = im.dir_get(b + 1u);
            for (std::uint32_t i = s; i < e && i < im.n; ++i) {
                const std::uint32_t full = im.tr.is12
                    ? ((static_cast<std::uint32_t>(b) << 12) |
                       static_cast<std::uint32_t>(im.key16(i)))
                    : ((static_cast<std::uint32_t>(b) << 16) |
                       static_cast<std::uint32_t>(im.key16(i)));
                pairs.push_back({full, im.payloads()[i]});
            }
        }
    }
    return pairs;
}

} // namespace

P5PackedIndex::P5PackedIndex() : impl_(new Impl()) {}
P5PackedIndex::~P5PackedIndex() { delete impl_; }
P5PackedIndex::P5PackedIndex(P5PackedIndex&& o) noexcept
    : impl_(o.impl_), kind_(o.kind_), stats_(o.stats_) {
    o.impl_ = nullptr;
    o.kind_ = -1;
    o.stats_ = P5CacheStats{};
}
P5PackedIndex& P5PackedIndex::operator=(P5PackedIndex&& o) noexcept {
    if (this != &o) {
        delete impl_;
        impl_ = o.impl_;
        kind_ = o.kind_;
        stats_ = o.stats_;
        o.impl_ = nullptr;
        o.kind_ = -1;
        o.stats_ = P5CacheStats{};
    }
    return *this;
}

void P5PackedIndex::clear() {
    if (!impl_) impl_ = new Impl();
    if (impl_) impl_->reset();
    kind_ = -1;
    stats_ = P5CacheStats{};
}

bool P5PackedIndex::empty() const noexcept {
    return !impl_ || kind_ < 0 || impl_->n == 0u;
}

std::size_t P5PackedIndex::capacity() const noexcept {
    return impl_ ? impl_->cap : 0u;
}

std::size_t P5PackedIndex::size() const noexcept {
    return impl_ ? impl_->n : 0u;
}

bool P5PackedIndex::build(P5CacheKind kind,
                          const std::vector<std::uint32_t>& keys,
                          const std::vector<std::uint32_t>& payloads,
                          std::size_t reserve_slack) {
    if (!impl_) impl_ = new Impl();
    if (!impl_) return false;
    impl_->reset();
    kind_ = -1;
    stats_ = P5CacheStats{};
    if (keys.empty() || keys.size() != payloads.size()) return false;
    if (keys.size() > (1u << 22)) return false;
    for (std::uint32_t k : keys)
        if (k >= kP5KeyLimit) return false;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs;
    pairs.reserve(keys.size());
    for (std::size_t i = 0; i < keys.size(); ++i)
        pairs.push_back({keys[i], payloads[i]});
    std::sort(pairs.begin(), pairs.end());
    if (std::adjacent_find(
            pairs.begin(), pairs.end(),
            [](const auto& a, const auto& b) {
                return a.first == b.first;
            }) != pairs.end())
        return false;
    const std::size_t n = pairs.size();
    if (reserve_slack > (1u << 22) - n) return false;
    const std::size_t cap = n + reserve_slack;
    if (!allocate_layout(*impl_, kind, n, cap, stats_)) return false;
    refill(*impl_, pairs, keys);
    kind_ = static_cast<int>(kind);
    return true;
}

bool P5PackedIndex::build_ranked(P5CacheKind kind,
                                 const std::vector<std::uint32_t>& keys,
                                 std::size_t reserve_slack) {
    std::vector<std::uint32_t> payloads(keys.size());
    for (std::size_t i = 0; i < keys.size(); ++i)
        payloads[i] = static_cast<std::uint32_t>(i);
    return build(kind, keys, payloads, reserve_slack);
}

bool P5PackedIndex::lookup(std::uint32_t key, std::uint32_t* payload,
                           std::vector<std::uint64_t>* line_addrs,
                           std::uint32_t* node_visits) const noexcept {
    if (!impl_ || kind_ < 0 || key >= kP5KeyLimit) return false;
    const Impl& im = *impl_;
    std::uint32_t visits = 0;
    auto touch = [&](const void* p) {
        ++visits;
        if (line_addrs) line_addrs->push_back(line_of(p));
    };
    if (im.tr.dir_entries == 0u) {
        const std::size_t n = im.n;
        std::size_t lo = 0, hi = n;
        while (lo < hi) {
            const std::size_t mid = (lo + hi) / 2;
            touch(im.keys() + mid * 3u);
            if (im.key24(mid) < key) lo = mid + 1;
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
    const std::size_t b = im.bucket_of(key);
    const std::uint16_t residual = im.residual_of(key);
    touch(im.dir_bytes_ptr() + b * im.tr.dir_width);
    touch(im.dir_bytes_ptr() + (b + 1u) * im.tr.dir_width);
    std::size_t lo = im.dir_get(b);
    const std::size_t end = im.dir_get(b + 1u);
    if (lo >= end) {
        if (node_visits) *node_visits = visits;
        return false;
    }
    if (im.tr.prefetch) {
        const std::size_t mid0 = (lo + end) / 2;
        __builtin_prefetch(im.keys() + mid0 * 2u, 0, 1);
    }
    std::size_t hi = end;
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

bool P5PackedIndex::contains(std::uint32_t key) const noexcept {
    return lookup(key, nullptr, nullptr, nullptr);
}

bool P5PackedIndex::insert(std::uint32_t key, std::uint32_t payload) {
    if (!impl_ || kind_ < 0 || key >= kP5KeyLimit) return false;
    Impl& im = *impl_;
    if (contains(key)) return false;
    if (im.n >= im.cap) {
        std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs =
            export_pairs(im);
        pairs.push_back({key, payload});
        std::sort(pairs.begin(), pairs.end(),
                  [](const auto& a, const auto& b) {
                      return a.first < b.first;
                  });
        const std::size_t newcap = std::max<std::size_t>(im.cap * 2u, 16u);
        P5CacheStats ns;
        if (!allocate_layout(im, static_cast<P5CacheKind>(kind_), pairs.size(),
                             newcap, ns))
            return false;
        std::vector<std::uint32_t> dummy;
        refill(im, pairs, dummy);
        stats_ = ns;
        return true;
    }
    std::size_t bucket = 0;
    const std::size_t pos = lower_bound_key(im, key, bucket);
    if (im.n > pos) {
        if (im.tr.keys_stride == 3u) {
            std::memmove(im.keys() + (pos + 1u) * 3u,
                         im.keys() + pos * 3u, (im.n - pos) * 3u);
        } else {
            std::memmove(im.keys() + (pos + 1u) * 2u,
                         im.keys() + pos * 2u, (im.n - pos) * 2u);
        }
        std::memmove(im.payloads() + (pos + 1u), im.payloads() + pos,
                     (im.n - pos) * sizeof(std::uint32_t));
    }
    if (im.tr.keys_stride == 3u) im.set_key24(pos, key);
    else im.set_key16(pos, im.residual_of(key));
    im.payloads()[pos] = payload;
    ++im.n;
    if (im.tr.dir_entries != 0u) {
        for (std::size_t j = bucket + 1u; j < im.tr.dir_entries; ++j)
            im.dir_set(j, im.dir_get(j) + 1u);
    }
    stats_.keys = im.n;
    return true;
}

bool P5PackedIndex::erase(std::uint32_t key) noexcept {
    if (!impl_ || kind_ < 0 || key >= kP5KeyLimit) return false;
    Impl& im = *impl_;
    if (im.n == 0u) return false;
    std::size_t bucket = 0;
    const std::size_t pos = lower_bound_key(im, key, bucket);
    if (pos >= im.n) return false;
    if (im.tr.dir_entries == 0u) {
        if (im.key24(pos) != key) return false;
    } else {
        if (pos < im.dir_get(bucket) || pos >= im.dir_get(bucket + 1u))
            return false;
        if (im.key16(pos) != im.residual_of(key)) return false;
    }
    if (im.n > pos + 1u) {
        if (im.tr.keys_stride == 3u) {
            std::memmove(im.keys() + pos * 3u,
                         im.keys() + (pos + 1u) * 3u,
                         (im.n - pos - 1u) * 3u);
        } else {
            std::memmove(im.keys() + pos * 2u,
                         im.keys() + (pos + 1u) * 2u,
                         (im.n - pos - 1u) * 2u);
        }
        std::memmove(im.payloads() + pos, im.payloads() + pos + 1u,
                     (im.n - pos - 1u) * sizeof(std::uint32_t));
    }
    --im.n;
    if (im.tr.dir_entries != 0u) {
        for (std::size_t j = bucket + 1u; j < im.tr.dir_entries; ++j)
            im.dir_set(j, im.dir_get(j) - 1u);
    }
    stats_.keys = im.n;
    return true;
}

bool P5PackedIndex::reserve(std::size_t min_capacity) {
    if (!impl_ || kind_ < 0) return false;
    Impl& im = *impl_;
    if (min_capacity <= im.cap) return true;
    if (min_capacity > (1u << 22)) return false;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs =
        export_pairs(im);
    const std::size_t newcap =
        std::max<std::size_t>(min_capacity, std::max<std::size_t>(im.cap * 2u, 16u));
    if (newcap > (1u << 22)) return false;
    P5CacheStats ns;
    if (!allocate_layout(im, static_cast<P5CacheKind>(kind_), pairs.size(),
                         newcap, ns))
        return false;
    std::vector<std::uint32_t> dummy;
    refill(im, pairs, dummy);
    stats_ = ns;
    return true;
}

/* ------------------------- default-disabled seam ------------------------- */
bool P5WorkspaceIndexSeam::build(P5CacheKind kind,
                                 const std::vector<std::uint32_t>& keys,
                                 const std::vector<std::uint32_t>& payloads,
                                 std::size_t reserve_slack) {
    built_ = index_.build(kind, keys, payloads, reserve_slack);
    if (!built_) {
        reason_ = "NODATA:build-failed";
        return false;
    }
    reason_ = enabled_ ? "OK" : "NODATA:seam-disabled";
    return true;
}

bool P5WorkspaceIndexSeam::lookup_token(std::uint32_t token_hash,
                                        std::uint32_t* rank) const noexcept {
    if (!enabled_) {
        reason_ = "NODATA:seam-disabled";
        return false;
    }
    if (!built_) {
        reason_ = "NODATA:not-built";
        return false;
    }
    const bool ok = index_.lookup(token_hash, rank);
    reason_ = ok ? "OK" : "NODATA:key-absent";
    return ok;
}

bool P5WorkspaceIndexSeam::insert_token(std::uint32_t token_hash,
                                        std::uint32_t rank) {
    if (!enabled_) {
        reason_ = "NODATA:seam-disabled";
        return false;
    }
    if (!built_) {
        reason_ = "NODATA:not-built";
        return false;
    }
    const bool ok = index_.insert(token_hash, rank);
    reason_ = ok ? "OK" : "NODATA:insert-failed";
    return ok;
}

bool P5WorkspaceIndexSeam::erase_token(std::uint32_t token_hash) noexcept {
    if (!enabled_) {
        reason_ = "NODATA:seam-disabled";
        return false;
    }
    if (!built_) {
        reason_ = "NODATA:not-built";
        return false;
    }
    const bool ok = index_.erase(token_hash);
    reason_ = ok ? "OK" : "NODATA:erase-failed";
    return ok;
}

bool P5WorkspaceIndexSeam::grow_to(std::size_t min_capacity) {
    if (!enabled_) {
        reason_ = "NODATA:seam-disabled";
        return false;
    }
    if (!built_) {
        reason_ = "NODATA:not-built";
        return false;
    }
    const bool ok = index_.reserve(min_capacity);
    reason_ = ok ? "OK" : "NODATA:grow-failed";
    return ok;
}

} // namespace cyber::frontier::p2m5
