// P2-M3 optimized cache prototype layouts R&D.
// Classical CPU arithmetic only; new unowned R&D module; no production wiring.

#include "cyber/frontier_p2m3_math_quant.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <new>
#include <utility>
#include <vector>

namespace cyber::frontier::p2m3 {

namespace {

template <typename T>
struct AlignedArray {
    T* data{nullptr};
    std::size_t count{0};
    std::size_t alloc_bytes{0};
    AlignedArray() = default;
    ~AlignedArray() { release(); }
    AlignedArray(const AlignedArray&) = delete;
    AlignedArray& operator=(const AlignedArray&) = delete;
    AlignedArray(AlignedArray&& o) noexcept
        : data(o.data), count(o.count), alloc_bytes(o.alloc_bytes) {
        o.data = nullptr; o.count = 0; o.alloc_bytes = 0;
    }
    AlignedArray& operator=(AlignedArray&& o) noexcept {
        if (this != &o) {
            release();
            data = o.data; count = o.count; alloc_bytes = o.alloc_bytes;
            o.data = nullptr; o.count = 0; o.alloc_bytes = 0;
        }
        return *this;
    }
    void allocate(std::size_t n) {
        release();
        if (n == 0) return;
        count = n;
        const std::size_t raw = n * sizeof(T);
        alloc_bytes = (raw + 63u) & ~static_cast<std::size_t>(63u);
        void* p = ::operator new(alloc_bytes, std::align_val_t(64));
        data = static_cast<T*>(p);
    }
    void release() noexcept {
        if (data)
            ::operator delete(static_cast<void*>(data), std::align_val_t(64));
        data = nullptr; count = 0; alloc_bytes = 0;
    }
};

inline std::uint64_t line_of(const void* p) noexcept {
    return reinterpret_cast<std::uint64_t>(p) &
           ~static_cast<std::uint64_t>(kM3LineBytes - 1u);
}
inline std::uint32_t popcount16(std::uint16_t v) noexcept {
    return static_cast<std::uint32_t>(__builtin_popcount(
        static_cast<unsigned>(v)));
}

struct __attribute__((packed)) CritNode6 {
    std::uint16_t c0;
    std::uint16_t c1;
    std::uint8_t bit;
    std::uint8_t pad;
};
static_assert(sizeof(CritNode6) == 6, "CritNode6 packed size");

struct Radix16Node {
    std::uint16_t bitmap;
    std::uint16_t pad;
    std::uint32_t pool_off;
};
static_assert(sizeof(Radix16Node) == 8, "Radix16Node size");

constexpr std::uint32_t kLeafBit = 0x80000000u;
constexpr std::uint32_t kMissingRef = 0xFFFFFFFFu;

struct TempArt {
    int type{4};
    std::uint8_t count{0};
    std::uint8_t prefix_len{0};
    std::uint8_t prefix[3]{0, 0, 0};
    std::uint8_t keys[256]{};
    std::uint32_t children[256]{};
    std::uint8_t index[256]{};
};

std::size_t art_node_size(int type) noexcept {
    switch (type) {
        case 4: return 8u + 4u + 16u;      /* 28 */
        case 16: return 8u + 16u + 64u;    /* 88 */
        case 48: return 8u + 256u + 192u;  /* 456 */
        default: return 8u + 1024u;        /* 1032 */
    }
}

} // namespace

const char* m3_cache_kind_name(M3CacheKind kind) noexcept {
    switch (kind) {
        case M3CacheKind::BucketedSorted: return "m3_bucketed_sorted";
        case M3CacheKind::SortedBinary: return "m3_sorted_binary";
        case M3CacheKind::CritBitU16: return "m3_critbit_u16";
        case M3CacheKind::CritBitU16Prefetch: return "m3_critbit_u16_prefetch";
        case M3CacheKind::ArtCompact: return "m3_art_compact";
        case M3CacheKind::Radix16x6Compact: return "m3_radix16x6_compact";
    }
    return "unknown";
}

struct M3Cache::Impl {
    M3CacheKind kind{M3CacheKind::BucketedSorted};
    AlignedArray<std::uint8_t> arena;
    std::size_t nodes_count{0};
    std::size_t nodes_bytes{0};
    std::size_t pool_count{0};
    std::size_t pool_bytes{0};
    std::size_t max_depth{0};
    std::uint32_t root_ref{0};
    std::size_t keys_off{0};
    std::size_t payload_off{0};
    std::size_t payload_count{0};
    bool crit_prefetch{false};

    std::uint8_t* base() noexcept { return arena.data; }
    const std::uint8_t* base() const noexcept { return arena.data; }
    std::uint32_t* dir() noexcept {
        return reinterpret_cast<std::uint32_t*>(base());
    }
    const std::uint32_t* dir() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(base());
    }
    std::uint32_t* keys() noexcept {
        return reinterpret_cast<std::uint32_t*>(base() + keys_off);
    }
    const std::uint32_t* keys() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(base() + keys_off);
    }
    std::uint32_t* payloads() noexcept {
        return reinterpret_cast<std::uint32_t*>(base() + payload_off);
    }
    const std::uint32_t* payloads() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(base() + payload_off);
    }
    CritNode6* crit() noexcept {
        return reinterpret_cast<CritNode6*>(base());
    }
    const CritNode6* crit() const noexcept {
        return reinterpret_cast<const CritNode6*>(base());
    }
    Radix16Node* r16() noexcept {
        return reinterpret_cast<Radix16Node*>(base());
    }
    const Radix16Node* r16() const noexcept {
        return reinterpret_cast<const Radix16Node*>(base());
    }
    std::uint32_t* r16pool() noexcept {
        return reinterpret_cast<std::uint32_t*>(base() + nodes_bytes);
    }
    const std::uint32_t* r16pool() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(base() + nodes_bytes);
    }
    std::uint8_t* art_nodes() noexcept { return base(); }
    const std::uint8_t* art_nodes() const noexcept { return base(); }
};

M3Cache::M3Cache() : impl_(new Impl()) {}
M3Cache::~M3Cache() { delete impl_; }
M3Cache::M3Cache(M3Cache&& o) noexcept : impl_(o.impl_), kind_(o.kind_),
                                         stats_(o.stats_) {
    o.impl_ = nullptr;
    o.kind_ = -1;
}
M3Cache& M3Cache::operator=(M3Cache&& o) noexcept {
    if (this != &o) {
        delete impl_;
        impl_ = o.impl_;
        kind_ = o.kind_;
        stats_ = o.stats_;
        o.impl_ = nullptr;
        o.kind_ = -1;
    }
    return *this;
}

void M3Cache::clear() {
    if (!impl_) impl_ = new Impl();
    *impl_ = Impl();
    kind_ = -1;
    stats_ = M3CacheStats{};
}

bool M3Cache::build(M3CacheKind kind, const std::vector<std::uint32_t>& keys) {
    if (!impl_) impl_ = new Impl();
    *impl_ = Impl();
    kind_ = -1;
    stats_ = M3CacheStats{};
    if (keys.empty() || keys.size() > 32768u) return false;
    for (std::uint32_t k : keys)
        if (k >= kM3KeyLimit) return false;
    std::vector<std::uint32_t> sorted = keys;
    std::sort(sorted.begin(), sorted.end());
    if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end())
        return false;
    const std::size_t n = keys.size();
    std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs;
    pairs.reserve(n);
    for (std::size_t i = 0; i < n; ++i) pairs.push_back({keys[i],
                                                          static_cast<std::uint32_t>(i)});
    std::sort(pairs.begin(), pairs.end());

    Impl& im = *impl_;
    im.kind = kind;
    stats_.kind = kind;
    stats_.keys = n;
    stats_.max_depth = 0;
    std::size_t used = 0;

    if (kind == M3CacheKind::BucketedSorted) {
        const std::size_t dir_bytes = 257u * sizeof(std::uint32_t);
        const std::size_t keys_off = dir_bytes;
        const std::size_t pay_off = keys_off + n * sizeof(std::uint32_t);
        used = pay_off + n * sizeof(std::uint32_t);
        im.arena.allocate(used);
        std::uint32_t* d = im.dir();
        std::size_t at = 0;
        for (std::size_t b = 0; b < 256; ++b) {
            d[b] = static_cast<std::uint32_t>(at);
            while (at < n && (pairs[at].first >> 16) == b) ++at;
        }
        d[256] = static_cast<std::uint32_t>(n);
        im.keys_off = keys_off;
        im.payload_off = pay_off;
        im.payload_count = n;
        std::uint32_t* ks = im.keys();
        std::uint32_t* ps = im.payloads();
        for (std::size_t i = 0; i < n; ++i) {
            ks[i] = pairs[i].first;
            ps[i] = pairs[i].second;
        }
        im.nodes_count = 257u + n;
        im.nodes_bytes = used;
        stats_.nodes = im.nodes_count;
        stats_.node_struct_bytes = used;
        stats_.max_depth = 9;
    } else if (kind == M3CacheKind::SortedBinary) {
        used = 2u * n * sizeof(std::uint32_t);
        im.arena.allocate(used);
        im.keys_off = 0;
        im.payload_off = n * sizeof(std::uint32_t);
        std::uint32_t* ks = im.keys();
        std::uint32_t* ps = im.payloads();
        for (std::size_t i = 0; i < n; ++i) {
            ks[i] = pairs[i].first;
            ps[i] = pairs[i].second;
        }
        im.nodes_count = n;
        im.nodes_bytes = used;
        stats_.nodes = n;
        stats_.node_struct_bytes = used;
        stats_.max_depth = 24;
    } else if (kind == M3CacheKind::CritBitU16 ||
               kind == M3CacheKind::CritBitU16Prefetch) {
        im.crit_prefetch = kind == M3CacheKind::CritBitU16Prefetch;
        std::vector<CritNode6> nodes;
        nodes.reserve(n > 1 ? n - 1 : 0);
        std::size_t max_depth = 0;
        struct Builder {
            const std::vector<std::pair<std::uint32_t, std::uint32_t>>& p;
            std::vector<CritNode6>& nodes;
            std::size_t& md;
            std::uint16_t rec(std::size_t l, std::size_t r, std::size_t d) {
                if (d > md) md = d;
                if (r - l == 1) {
                    return static_cast<std::uint16_t>(
                        0x8000u | static_cast<unsigned>(l));
                }
                const std::uint32_t x = p[l].first ^ p[r - 1].first;
                const std::uint32_t bit =
                    31u - static_cast<std::uint32_t>(__builtin_clz(x));
                std::size_t lo = l, hi = r;
                while (lo < hi) {
                    const std::size_t mid = (lo + hi) / 2;
                    if (((p[mid].first >> bit) & 1u) == 0u) lo = mid + 1;
                    else hi = mid;
                }
                const std::size_t m = lo;
                const std::uint16_t c0 = rec(l, m, d + 1);
                const std::uint16_t c1 = rec(m, r, d + 1);
                if (nodes.size() >= 0x7FFFu) return 0x7FFFu;
                CritNode6 node{c0, c1, static_cast<std::uint8_t>(bit), 0};
                nodes.push_back(node);
                return static_cast<std::uint16_t>(nodes.size() - 1u);
            }
        };
        Builder b{pairs, nodes, max_depth};
        const std::uint16_t root = b.rec(0, n, 0);
        const std::size_t internals_bytes = nodes.size() * sizeof(CritNode6);
        const std::size_t keys_off = (internals_bytes + 3u) & ~std::size_t(3u);
        const std::size_t pay_off = keys_off + n * sizeof(std::uint32_t);
        used = pay_off + n * sizeof(std::uint32_t);
        im.arena.allocate(used);
        im.keys_off = keys_off;
        im.payload_off = pay_off;
        for (std::size_t i = 0; i < nodes.size(); ++i)
            std::memcpy(im.base() + i * sizeof(CritNode6), &nodes[i],
                        sizeof(CritNode6));
        std::uint32_t* ks = im.keys();
        std::uint32_t* ps = im.payloads();
        for (std::size_t i = 0; i < n; ++i) {
            ks[i] = pairs[i].first;
            ps[i] = pairs[i].second;
        }
        im.root_ref = root;
        im.nodes_count = 2u * n - 1u;
        im.nodes_bytes = used;
        stats_.nodes = im.nodes_count;
        stats_.node_struct_bytes = used;
        stats_.max_depth = max_depth;
    } else if (kind == M3CacheKind::ArtCompact) {
        std::vector<TempArt> temps;
        std::size_t max_depth = 0;
        struct ArtBuilder {
            const std::vector<std::pair<std::uint32_t, std::uint32_t>>& p;
            std::vector<TempArt>& temps;
            std::size_t& md;
            std::uint32_t rec(std::size_t l, std::size_t r, int depth,
                              int level) {
                if (static_cast<std::size_t>(level) > md)
                    md = static_cast<std::size_t>(level);
                if (r - l == 1)
                    return kLeafBit | static_cast<std::uint32_t>(l);
                const std::uint32_t k0 = p[l].first;
                const std::uint32_t k1 = p[r - 1].first;
                int lcp = 0;
                while (depth + lcp < 3) {
                    const int sh = 16 - 8 * (depth + lcp);
                    if (((k0 >> sh) & 0xFFu) != ((k1 >> sh) & 0xFFu)) break;
                    ++lcp;
                }
                const int base_depth = depth + lcp;
                const int sh = 16 - 8 * base_depth;
                std::vector<std::pair<std::uint8_t, std::pair<std::size_t, std::size_t>>> groups;
                std::size_t i = l;
                while (i < r) {
                    const std::uint8_t byte = static_cast<std::uint8_t>(
                        (p[i].first >> sh) & 0xFFu);
                    std::size_t j = i + 1;
                    while (j < r && static_cast<std::uint8_t>(
                               (p[j].first >> sh) & 0xFFu) == byte) ++j;
                    groups.push_back({byte, {i, j}});
                    i = j;
                }
                TempArt node;
                for (int q = 0; q < 256; ++q) {
                    node.children[q] = kMissingRef;
                    node.index[q] = 0xFFu;
                }
                node.prefix_len = static_cast<std::uint8_t>(lcp);
                for (int q = 0; q < lcp; ++q) {
                    const int s = 16 - 8 * (depth + q);
                    node.prefix[q] = static_cast<std::uint8_t>(
                        (k0 >> s) & 0xFFu);
                }
                node.count = static_cast<std::uint8_t>(groups.size());
                if (groups.size() <= 4) node.type = 4;
                else if (groups.size() <= 16) node.type = 16;
                else if (groups.size() <= 48) node.type = 48;
                else node.type = 256;
                if (node.type == 48) {
                    std::memset(node.index, 0xFF, sizeof(node.index));
                }
                std::vector<std::uint32_t> refs;
                refs.reserve(groups.size());
                for (const auto& gr : groups) {
                    refs.push_back(rec(gr.second.first, gr.second.second,
                                       base_depth + 1, level + 1));
                }
                for (std::size_t gi = 0; gi < groups.size(); ++gi) {
                    const std::uint8_t byte = groups[gi].first;
                    const std::uint32_t ref = refs[gi];
                    if (node.type == 4 || node.type == 16) {
                        node.keys[gi] = byte;
                        node.children[gi] = ref;
                    } else if (node.type == 48) {
                        node.index[byte] = static_cast<std::uint8_t>(gi);
                        node.children[gi] = ref;
                    } else {
                        node.children[byte] = ref;
                    }
                }
                const std::uint32_t idx =
                    static_cast<std::uint32_t>(temps.size());
                temps.push_back(node);
                return idx;
            }
        };
        ArtBuilder b{pairs, temps, max_depth};
        const std::uint32_t root_temp = b.rec(0, n, 0, 1);
        std::vector<std::uint32_t> offsets(temps.size(), 0);
        std::size_t node_bytes = 0;
        for (std::size_t i = 0; i < temps.size(); ++i) {
            offsets[i] = static_cast<std::uint32_t>(node_bytes);
            node_bytes += art_node_size(temps[i].type);
        }
        const std::size_t keys_off = node_bytes;
        const std::size_t pay_off = keys_off + n * sizeof(std::uint32_t);
        used = pay_off + n * sizeof(std::uint32_t);
        im.arena.allocate(used);
        im.keys_off = keys_off;
        im.payload_off = pay_off;
        for (std::size_t i = 0; i < temps.size(); ++i) {
            const TempArt& t = temps[i];
            std::uint8_t* dst = im.base() + offsets[i];
            dst[0] = static_cast<std::uint8_t>(t.type == 4 ? 4
                : (t.type == 16 ? 16 : (t.type == 48 ? 48 : 0)));
            dst[1] = t.count;
            dst[2] = t.prefix_len;
            dst[3] = t.prefix[0];
            dst[4] = t.prefix[1];
            dst[5] = t.prefix[2];
            dst[6] = 0;
            dst[7] = 0;
            auto fix = [&](std::uint32_t ref) -> std::uint32_t {
                if (ref & kLeafBit) return ref;
                return offsets[ref];
            };
            if (t.type == 4) {
                for (int k = 0; k < 4; ++k)
                    dst[8 + k] = k < t.count ? t.keys[k] : 0;
                for (int k = 0; k < 4; ++k) {
                    const std::uint32_t v =
                        k < t.count ? fix(t.children[k]) : 0;
                    std::memcpy(dst + 12 + k * 4, &v, 4);
                }
            } else if (t.type == 16) {
                for (int k = 0; k < 16; ++k)
                    dst[8 + k] = k < t.count ? t.keys[k] : 0;
                for (int k = 0; k < 16; ++k) {
                    const std::uint32_t v =
                        k < t.count ? fix(t.children[k]) : 0;
                    std::memcpy(dst + 24 + k * 4, &v, 4);
                }
            } else if (t.type == 48) {
                std::memcpy(dst + 8, t.index, 256);
                for (int k = 0; k < 48; ++k) {
                    const std::uint32_t v =
                        k < t.count ? fix(t.children[k]) : 0;
                    std::memcpy(dst + 264 + k * 4, &v, 4);
                }
            } else {
                for (int k = 0; k < 256; ++k) {
                    const std::uint32_t v =
                        t.children[k] == kMissingRef ? kMissingRef
                                                     : fix(t.children[k]);
                    std::memcpy(dst + 8 + k * 4, &v, 4);
                }
            }
        }
        std::uint32_t* ks = im.keys();
        std::uint32_t* ps = im.payloads();
        for (std::size_t i = 0; i < n; ++i) {
            ks[i] = pairs[i].first;
            ps[i] = pairs[i].second;
        }
        im.root_ref = (root_temp & kLeafBit) ? root_temp
                                             : offsets[root_temp];
        im.nodes_count = temps.size();
        im.nodes_bytes = used;
        stats_.nodes = temps.size();
        stats_.node_struct_bytes = used;
        stats_.max_depth = max_depth;
    } else { /* Radix16x6Compact */
        struct TmpR16 {
            std::uint16_t bm{0};
            std::uint32_t count{0};
            std::uint32_t children[16]{};
            int level{0};
        };
        std::vector<TmpR16> temps;
        struct R16Builder {
            const std::vector<std::pair<std::uint32_t, std::uint32_t>>& p;
            std::vector<TmpR16>& temps;
            std::uint32_t rec(int level, std::size_t l, std::size_t r) {
                const int shift = 20 - 4 * level;
                TmpR16 node;
                node.level = level;
                std::size_t i = l;
                while (i < r) {
                    const std::uint32_t d =
                        (p[i].first >> shift) & 0xFu;
                    std::size_t j = i + 1;
                    while (j < r &&
                           ((p[j].first >> shift) & 0xFu) == d) ++j;
                    node.bm |= static_cast<std::uint16_t>(1u << d);
                    ++node.count;
                    if (level == 5) {
                        node.children[d] = p[i].second;
                    } else {
                        node.children[d] = rec(level + 1, i, j);
                    }
                    i = j;
                }
                const std::uint32_t idx =
                    static_cast<std::uint32_t>(temps.size());
                temps.push_back(node);
                return idx;
            }
        };
        R16Builder b{pairs, temps};
        const std::uint32_t root = b.rec(0, 0, n);
        std::size_t pool_total = 0;
        for (const auto& t : temps) pool_total += t.count;
        const std::size_t nodes_bytes = temps.size() * sizeof(Radix16Node);
        const std::size_t pool_bytes = pool_total * sizeof(std::uint32_t);
        used = nodes_bytes + pool_bytes;
        im.arena.allocate(used);
        im.nodes_count = temps.size();
        im.nodes_bytes = nodes_bytes;
        im.pool_count = pool_total;
        im.pool_bytes = pool_bytes;
        std::size_t pool_at = 0;
        for (std::size_t i = 0; i < temps.size(); ++i) {
            const TmpR16& t = temps[i];
            Radix16Node node{};
            node.bitmap = t.bm;
            node.pad = 0;
            node.pool_off = static_cast<std::uint32_t>(pool_at);
            im.r16()[i] = node;
            for (int d = 0; d < 16; ++d) {
                if ((t.bm >> d) & 1u) {
                    im.r16pool()[pool_at++] = t.children[d];
                }
            }
        }
        im.root_ref = root;
        stats_.nodes = temps.size();
        stats_.node_struct_bytes = nodes_bytes;
        stats_.pool_entries = pool_total;
        stats_.pool_bytes = pool_bytes;
        stats_.max_depth = 6;
    }
    const std::size_t alloc_bytes = im.arena.alloc_bytes;
    stats_.padding_bytes = alloc_bytes - used;
    stats_.total_bytes = alloc_bytes;
    stats_.base_address = reinterpret_cast<std::uint64_t>(im.arena.data);
    kind_ = static_cast<int>(kind);
    return true;
}

bool M3Cache::lookup(std::uint32_t key, std::uint32_t* payload,
                     std::vector<std::uint64_t>* line_addrs,
                     std::uint32_t* node_visits) const noexcept {
    if (!impl_ || kind_ < 0 || key >= kM3KeyLimit) return false;
    const Impl& im = *impl_;
    const M3CacheKind kind = static_cast<M3CacheKind>(kind_);
    std::uint32_t visits = 0;
    auto touch = [&](const void* p) {
        ++visits;
        if (line_addrs) line_addrs->push_back(line_of(p));
    };
    if (kind == M3CacheKind::SortedBinary) {
        const std::uint32_t* ks = im.keys();
        const std::uint32_t* ps = im.payloads();
        std::size_t lo = 0, hi = stats_.keys;
        while (lo < hi) {
            const std::size_t mid = (lo + hi) / 2;
            touch(&ks[mid]);
            if (ks[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo >= stats_.keys) return false;
        touch(&ks[lo]);
        if (ks[lo] != key) return false;
        touch(&ps[lo]);
        if (payload) *payload = ps[lo];
        if (node_visits) *node_visits = visits;
        return true;
    }
    if (kind == M3CacheKind::BucketedSorted) {
        const std::size_t b = key >> 16;
        touch(&im.dir()[b]);
        touch(&im.dir()[b + 1]);
        std::size_t lo = im.dir()[b], hi = im.dir()[b + 1];
        const std::uint32_t* ks = im.keys();
        const std::uint32_t* ps = im.payloads();
        while (lo < hi) {
            const std::size_t mid = (lo + hi) / 2;
            touch(&ks[mid]);
            if (ks[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo >= im.dir()[b + 1]) return false;
        touch(&ks[lo]);
        if (ks[lo] != key) return false;
        touch(&ps[lo]);
        if (payload) *payload = ps[lo];
        if (node_visits) *node_visits = visits;
        return true;
    }
    if (kind == M3CacheKind::CritBitU16 ||
        kind == M3CacheKind::CritBitU16Prefetch) {
        std::uint16_t cur = static_cast<std::uint16_t>(im.root_ref);
        for (std::size_t guard = 0; guard < 2 * stats_.keys + 2; ++guard) {
            if (cur & 0x8000u) {
                const std::size_t leaf = cur & 0x7FFFu;
                touch(&im.keys()[leaf]);
                if (im.keys()[leaf] != key) return false;
                touch(&im.payloads()[leaf]);
                if (payload) *payload = im.payloads()[leaf];
                if (node_visits) *node_visits = visits;
                return true;
            }
            const CritNode6& n = im.crit()[cur];
            touch(&n);
            if (im.crit_prefetch) {
                if (!(n.c0 & 0x8000u)) __builtin_prefetch(&im.crit()[n.c0]);
                if (!(n.c1 & 0x8000u)) __builtin_prefetch(&im.crit()[n.c1]);
            }
            cur = ((key >> n.bit) & 1u) ? n.c1 : n.c0;
        }
        return false;
    }
    if (kind == M3CacheKind::ArtCompact) {
        std::uint32_t ref = im.root_ref;
        int depth = 0;
        for (std::size_t guard = 0; guard < 8; ++guard) {
            if (ref & kLeafBit) {
                const std::size_t leaf = ref & ~kLeafBit;
                touch(&im.keys()[leaf]);
                if (im.keys()[leaf] != key) return false;
                touch(&im.payloads()[leaf]);
                if (payload) *payload = im.payloads()[leaf];
                if (node_visits) *node_visits = visits;
                return true;
            }
            if (ref >= stats_.node_struct_bytes) return false;
            const std::uint8_t* node = im.art_nodes() + ref;
            touch(node);
            const unsigned type = node[0] == 0 ? 256u : node[0];
            const unsigned count = node[1];
            const unsigned plen = node[2];
            if (depth + static_cast<int>(plen) > 3) return false;
            for (unsigned i = 0; i < plen; ++i) {
                const int sh = 16 - 8 * (depth + static_cast<int>(i));
                const std::uint8_t b = static_cast<std::uint8_t>(
                    (key >> sh) & 0xFFu);
                if (node[3 + i] != b) return false;
            }
            depth += static_cast<int>(plen);
            if (depth >= 3) return false;
            const int sh = 16 - 8 * depth;
            const std::uint8_t b = static_cast<std::uint8_t>(
                (key >> sh) & 0xFFu);
            std::uint32_t child = 0;
            if (type == 4 || type == 16) {
                const std::size_t cbytes = type == 4 ? 28u : 88u;
                (void)cbytes;
                bool found = false;
                for (unsigned i = 0; i < count; ++i) {
                    if (node[8 + i] == b) {
                        std::memcpy(&child, node + (type == 4 ? 12u : 24u) +
                                               i * 4u, 4);
                        found = true;
                        break;
                    }
                }
                if (!found) return false;
            } else if (type == 48) {
                const unsigned slot = node[8 + b];
                if (slot == 0xFFu || slot >= count) return false;
                std::memcpy(&child, node + 264u + slot * 4u, 4);
            } else {
                std::memcpy(&child, node + 8u + b * 4u, 4);
                if (child == kMissingRef) return false;
            }
            ref = child;
            ++depth;
        }
        return false;
    }
    /* Radix16x6Compact */
    std::uint32_t cur = im.root_ref;
    const Radix16Node* nodes = im.r16();
    const std::uint32_t* pool = im.r16pool();
    for (int lvl = 0; lvl < 6; ++lvl) {
        const unsigned digit = (key >> (20 - 4 * lvl)) & 0xFu;
        const Radix16Node& node = nodes[cur];
        touch(&node);
        if (((node.bitmap >> digit) & 1u) == 0u) return false;
        const std::uint16_t below = static_cast<std::uint16_t>(
            digit == 0 ? 0u : ((1u << digit) - 1u));
        const std::uint32_t rank = popcount16(
            static_cast<std::uint16_t>(node.bitmap & below));
        const std::uint32_t ch = pool[node.pool_off + rank];
        touch(&pool[node.pool_off + rank]);
        if (lvl == 5) {
            if (payload) *payload = ch;
            if (node_visits) *node_visits = visits;
            return true;
        }
        cur = ch;
    }
    return false;
}

} // namespace cyber::frontier::p2m3
