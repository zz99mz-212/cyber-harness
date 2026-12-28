// P2-M1 frontier classical math / quantization R&D module implementation.
// See include/cyber/frontier_p2_math_quant.hpp for contracts.

#include "cyber/frontier_p2_math_quant.hpp"

#include "cyber/plan13_base60.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <limits>
#include <numeric>
#include <utility>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

namespace cyber::frontier::p2 {

namespace {

inline void put_u32(std::uint8_t* base, std::size_t off, std::uint32_t v) noexcept {
    std::memcpy(base + off, &v, sizeof(v));
}
inline std::uint32_t get_u32(const std::uint8_t* base, std::size_t off) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, base + off, sizeof(v));
    return v;
}
inline std::uint32_t popcount64(std::uint64_t v) noexcept {
    return static_cast<std::uint32_t>(__builtin_popcountll(v));
}

/* ---------------------- radix trie internals ---------------------------- */
struct LevelSpec {
    int radix{2};
    bool dense{true};
    int bits{1};
    std::size_t stride{16};
    std::size_t words{0};
    std::size_t meta_off{8};
    std::size_t header_bytes{0};
};

std::size_t dense_stride(int radix) noexcept {
    if (radix == 2) return 16;
    if (radix == 60) return 256;
    if (radix == 64) return 260;
    return 0;
}

std::size_t sparse_stride(int radix) noexcept {
    if (radix == 256) return 48;
    return 24;
}

std::size_t sparse_words(int radix) noexcept {
    return radix == 256 ? 4u : 1u;
}

LevelSpec make_level(int radix, bool dense) noexcept {
    LevelSpec s;
    s.radix = radix;
    s.dense = dense;
    if (dense) {
        s.stride = dense_stride(radix);
        s.meta_off = static_cast<std::size_t>(radix) * 4u;
        s.header_bytes = s.meta_off + 4u;
        s.words = 0;
        const int r = radix;
        int bits = 0;
        int v = 1;
        while (v < r) { v <<= 1; ++bits; }
        s.bits = bits;
    } else {
        s.words = sparse_words(radix);
        s.stride = sparse_stride(radix);
        s.meta_off = s.words * 8u;
        s.header_bytes = s.words * 8u + 12u;
        const int r = radix;
        int bits = 0;
        int v = 1;
        while (v < r) { v <<= 1; ++bits; }
        /* radix 60 still uses 6-bit digit values 0..59 */
        s.bits = bits;
    }
    return s;
}

int digit_count(RadixKind kind, int radix) noexcept {
    switch (kind) {
        case RadixKind::BinaryDense: return 24;
        case RadixKind::Radix60Dense: return 5;
        case RadixKind::Radix64Dense: return 4;
        case RadixKind::Radix16Bitmap: return 6;
        case RadixKind::Radix60Bitmap: return 5;
        case RadixKind::Radix64Bitmap: return 4;
        case RadixKind::Radix256Bitmap: return 3;
        case RadixKind::Hybrid256_16: return 5;
        case RadixKind::CritBitBinary: return 0;
    }
    (void)radix;
    return 0;
}

std::uint32_t digit_at(RadixKind kind, int level, std::uint32_t key) noexcept {
    switch (kind) {
        case RadixKind::BinaryDense:
            return (key >> (23 - level)) & 1u;
        case RadixKind::Radix16Bitmap:
            return (key >> (20 - 4 * level)) & 15u;
        case RadixKind::Radix64Dense:
        case RadixKind::Radix64Bitmap:
            return (key >> (18 - 6 * level)) & 63u;
        case RadixKind::Radix256Bitmap:
            return (key >> (16 - 8 * level)) & 255u;
        case RadixKind::Hybrid256_16: {
            if (level == 0) return (key >> 16) & 255u;
            const int shift = 12 - 4 * (level - 1);
            return (key >> shift) & 15u;
        }
        case RadixKind::Radix60Dense:
        case RadixKind::Radix60Bitmap: {
            std::uint32_t d[5] = {0, 0, 0, 0, 0};
            std::uint64_t x = key;
            for (int i = 4; i >= 0; --i) {
                const auto dm = cyber::base60::divmod60_scalar(x);
                d[i] = dm.remainder;
                x = dm.quotient;
            }
            return d[level];
        }
        case RadixKind::CritBitBinary:
            return 0;
    }
    return 0;
}

void append_range_lines(std::vector<std::uint64_t>* out, std::uint64_t addr,
                        std::size_t bytes) noexcept {
    if (out == nullptr || bytes == 0) return;
    const std::uint64_t first = addr / kTrieLineBytes;
    const std::uint64_t last = (addr + bytes - 1) / kTrieLineBytes;
    for (std::uint64_t ln = first; ln <= last; ++ln) {
        out->push_back(ln * kTrieLineBytes);
    }
}

struct TmpNode {
    std::vector<std::pair<std::uint16_t, std::uint32_t>> ch;
    std::uint32_t meta{0};
};

struct SpecLevel {
    LevelSpec spec{};
    std::vector<TmpNode> nodes;
};

struct CbNode {
    std::uint32_t child[2]{kNoChild, kNoChild};
    std::uint32_t meta{0};
    std::uint32_t key{0};
    std::int32_t bit{-1};
};

} // namespace

struct P2RadixTrie::Impl {
    RadixKind kind{RadixKind::BinaryDense};
    bool critbit{false};
    std::vector<SpecLevel> levels;       /* level 0..D */
    std::vector<std::vector<std::uint8_t>> node_bytes; /* per level */
    std::vector<std::vector<std::uint32_t>> pools;     /* per level */
    std::vector<std::uint64_t> node_base;
    std::vector<std::uint64_t> pool_base;
    std::vector<CbNode> cb;
    std::uint64_t cb_base{0};
    int D{0};
    std::vector<std::uint32_t> keys;
};

P2RadixTrie::P2RadixTrie() : impl_(new Impl()) {}
P2RadixTrie::~P2RadixTrie() { delete impl_; }
P2RadixTrie::P2RadixTrie(P2RadixTrie&& other) noexcept
    : impl_(other.impl_), kind_(other.kind_), stats_(other.stats_) {
    other.impl_ = nullptr;
    other.kind_ = -1;
}
P2RadixTrie& P2RadixTrie::operator=(P2RadixTrie&& other) noexcept {
    if (this != &other) {
        delete impl_;
        impl_ = other.impl_;
        kind_ = other.kind_;
        stats_ = other.stats_;
        other.impl_ = nullptr;
        other.kind_ = -1;
    }
    return *this;
}

void P2RadixTrie::clear() {
    delete impl_;
    impl_ = new Impl();
    kind_ = -1;
    stats_ = RadixTrieStats{};
}

bool P2RadixTrie::build(RadixKind kind, const std::vector<std::uint32_t>& keys) {
    clear();
    if (keys.empty()) return false;
    for (std::uint32_t k : keys) {
        if (k >= kTrieKeyLimit) return false;
    }
    {
        std::vector<std::uint32_t> sorted = keys;
        std::sort(sorted.begin(), sorted.end());
        if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end()) {
            return false;
        }
    }
    Impl* im = impl_;
    im->kind = kind;
    im->keys = keys;
    stats_.kind = kind;
    stats_.keys = keys.size();
    kind_ = static_cast<int>(kind);

    if (kind == RadixKind::CritBitBinary) {
        im->critbit = true;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> kv;
        kv.reserve(keys.size());
        for (std::size_t i = 0; i < keys.size(); ++i) {
            kv.push_back({keys[i], static_cast<std::uint32_t>(i)});
        }
        std::sort(kv.begin(), kv.end());

        auto build_range = [&](auto&& self, std::size_t l, std::size_t r) -> std::uint32_t {
            const std::uint32_t idx = static_cast<std::uint32_t>(im->cb.size());
            im->cb.push_back(CbNode{});
            if (r - l == 1) {
                im->cb[idx].bit = -1;
                im->cb[idx].key = kv[l].first;
                im->cb[idx].meta = kv[l].second + 1u;
                return idx;
            }
            const std::uint32_t diff = kv[l].first ^ kv[r - 1].first;
            const int bit = 31 - __builtin_clz(diff);
            std::size_t m = l;
            while (m < r && (((kv[m].first >> bit) & 1u) == 0u)) ++m;
            const std::uint32_t left = self(self, l, m);
            const std::uint32_t right = self(self, m, r);
            im->cb[idx].bit = bit;
            im->cb[idx].child[0] = left;
            im->cb[idx].child[1] = right;
            return idx;
        };
        const std::size_t nn = kv.size();
        (void)build_range(build_range, 0, nn);
        stats_.nodes = im->cb.size();
        stats_.node_struct_bytes = sizeof(CbNode);
        stats_.node_array_bytes = im->cb.size() * sizeof(CbNode);
        stats_.pool_entries = 0;
        stats_.pool_bytes = 0;
        im->cb_base = 0;
        stats_.total_bytes = stats_.node_array_bytes;
        stats_.max_depth = 0;
        std::vector<std::uint64_t> dummy;
        for (std::uint32_t k : keys) {
            std::uint32_t visits = 0;
            std::uint32_t payload = 0;
            (void)lookup(k, &payload, nullptr, &visits);
            if (visits > stats_.max_depth) stats_.max_depth = visits;
            (void)dummy;
        }
        return true;
    }

    im->D = digit_count(kind, 0);
    im->levels.resize(static_cast<std::size_t>(im->D + 1));
    if (kind == RadixKind::Hybrid256_16) {
        im->levels[0].spec = make_level(256, false);
        for (int l = 1; l <= im->D; ++l) im->levels[static_cast<std::size_t>(l)].spec = make_level(16, false);
    } else {
        int radix = 2;
        bool dense = true;
        switch (kind) {
            case RadixKind::BinaryDense: radix = 2; dense = true; break;
            case RadixKind::Radix60Dense: radix = 60; dense = true; break;
            case RadixKind::Radix64Dense: radix = 64; dense = true; break;
            case RadixKind::Radix16Bitmap: radix = 16; dense = false; break;
            case RadixKind::Radix60Bitmap: radix = 60; dense = false; break;
            case RadixKind::Radix64Bitmap: radix = 64; dense = false; break;
            case RadixKind::Radix256Bitmap: radix = 256; dense = false; break;
            default: break;
        }
        for (int l = 0; l <= im->D; ++l) {
            im->levels[static_cast<std::size_t>(l)].spec = make_level(radix, dense);
        }
    }
    /* root */
    im->levels[0].nodes.push_back(TmpNode{});
    for (std::size_t i = 0; i < keys.size(); ++i) {
        const std::uint32_t key = keys[i];
        std::uint32_t node = 0;
        for (int l = 0; l < im->D; ++l) {
            const std::uint32_t digit = digit_at(kind, l, key);
            auto& ch = im->levels[static_cast<std::size_t>(l)].nodes[node].ch;
            std::uint32_t next = kNoChild;
            for (const auto& pr : ch) {
                if (pr.first == digit) { next = pr.second; break; }
            }
            if (next == kNoChild) {
                next = static_cast<std::uint32_t>(
                    im->levels[static_cast<std::size_t>(l + 1)].nodes.size());
                im->levels[static_cast<std::size_t>(l + 1)].nodes.push_back(TmpNode{});
                ch.push_back({static_cast<std::uint16_t>(digit), next});
                std::sort(ch.begin(), ch.end(),
                          [](const auto& a, const auto& b) { return a.first < b.first; });
            }
            node = next;
        }
        im->levels[static_cast<std::size_t>(im->D)].nodes[node].meta =
            static_cast<std::uint32_t>(i) + 1u;
    }

    /* Flatten into byte buffers + pools. */
    im->node_bytes.resize(static_cast<std::size_t>(im->D + 1));
    im->pools.resize(static_cast<std::size_t>(im->D + 1));
    im->node_base.assign(static_cast<std::size_t>(im->D + 1), 0);
    im->pool_base.assign(static_cast<std::size_t>(im->D + 1), 0);
    std::uint64_t cursor = 0;
    std::size_t total_nodes = 0;
    std::size_t total_pool = 0;
    for (int l = 0; l <= im->D; ++l) {
        const LevelSpec& sp = im->levels[static_cast<std::size_t>(l)].spec;
        const auto& nodes = im->levels[static_cast<std::size_t>(l)].nodes;
        auto& nb = im->node_bytes[static_cast<std::size_t>(l)];
        auto& pl = im->pools[static_cast<std::size_t>(l)];
        nb.assign(nodes.size() * sp.stride, 0);
        if (sp.dense) {
            for (std::size_t ni = 0; ni < nodes.size(); ++ni) {
                std::uint8_t* p = nb.data() + ni * sp.stride;
                for (int d = 0; d < sp.radix; ++d) {
                    put_u32(p, static_cast<std::size_t>(d) * 4u, kNoChild);
                }
                for (const auto& pr : nodes[ni].ch) {
                    put_u32(p, static_cast<std::size_t>(pr.first) * 4u, pr.second);
                }
                put_u32(p, sp.meta_off, nodes[ni].meta);
            }
        } else {
            for (std::size_t ni = 0; ni < nodes.size(); ++ni) {
                std::uint8_t* p = nb.data() + ni * sp.stride;
                std::uint64_t bitmap[4] = {0, 0, 0, 0};
                for (const auto& pr : nodes[ni].ch) {
                    const unsigned d = pr.first;
                    bitmap[d / 64u] |= (std::uint64_t{1} << (d % 64u));
                }
                for (std::size_t w = 0; w < sp.words; ++w) {
                    std::memcpy(p + w * 8u, &bitmap[w], sizeof(std::uint64_t));
                }
                const std::uint32_t base =
                    static_cast<std::uint32_t>(pl.size());
                for (const auto& pr : nodes[ni].ch) pl.push_back(pr.second);
                put_u32(p, sp.meta_off, nodes[ni].meta);
                put_u32(p, sp.meta_off + 4u, base);
                put_u32(p, sp.meta_off + 8u,
                        static_cast<std::uint32_t>(nodes[ni].ch.size()));
            }
        }
        im->node_base[static_cast<std::size_t>(l)] = cursor;
        cursor += nb.size();
        im->pool_base[static_cast<std::size_t>(l)] = cursor;
        cursor += pl.size() * sizeof(std::uint32_t);
        total_nodes += nodes.size();
        total_pool += pl.size();
    }
    const LevelSpec& sp0 = im->levels[0].spec;
    stats_.nodes = total_nodes;
    stats_.node_struct_bytes = sp0.stride;
    stats_.node_array_bytes = cursor - total_pool * sizeof(std::uint32_t);
    stats_.pool_entries = total_pool;
    stats_.pool_bytes = total_pool * sizeof(std::uint32_t);
    stats_.total_bytes = cursor;
    stats_.max_depth = 0;
    for (std::uint32_t k : keys) {
        std::uint32_t visits = 0;
        std::uint32_t payload = 0;
        (void)lookup(k, &payload, nullptr, &visits);
        if (visits > stats_.max_depth) stats_.max_depth = visits;
    }
    return true;
}

bool P2RadixTrie::lookup(std::uint32_t key, std::uint32_t* payload,
                         std::vector<std::uint64_t>* line_addrs,
                         std::uint32_t* node_visits) const noexcept {
    if (impl_ == nullptr || kind_ < 0 || key >= kTrieKeyLimit) return false;
    const Impl* im = impl_;
    const RadixKind kind = static_cast<RadixKind>(kind_);
    std::uint32_t visits = 0;
    if (im->critbit) {
        std::uint32_t node = 0;
        for (int guard = 0; guard < 64; ++guard) {
            if (node >= im->cb.size()) break;
            ++visits;
            const CbNode& cn = im->cb[node];
            if (line_addrs != nullptr) {
                append_range_lines(line_addrs, im->cb_base + node * sizeof(CbNode),
                                   sizeof(CbNode));
            }
            if (cn.bit < 0) {
                if (node_visits != nullptr) *node_visits = visits;
                if (cn.key != key || cn.meta == 0) return false;
                if (payload != nullptr) *payload = cn.meta - 1u;
                return true;
            }
            const int bit = cn.bit;
            node = cn.child[(key >> bit) & 1u];
        }
        if (node_visits != nullptr) *node_visits = visits;
        return false;
    }
    if (im->D <= 0) return false;
    std::uint32_t node = 0;
    for (int l = 0; l < im->D; ++l) {
        const LevelSpec& sp = im->levels[static_cast<std::size_t>(l)].spec;
        const auto& nb = im->node_bytes[static_cast<std::size_t>(l)];
        if (node >= im->levels[static_cast<std::size_t>(l)].nodes.size()) {
            if (node_visits != nullptr) *node_visits = visits;
            return false;
        }
        ++visits;
        const std::uint32_t digit = digit_at(kind, l, key);
        const std::uint8_t* p = nb.data() + static_cast<std::size_t>(node) * sp.stride;
        if (sp.dense) {
            if (line_addrs != nullptr) {
                append_range_lines(line_addrs,
                                   im->node_base[static_cast<std::size_t>(l)] +
                                       static_cast<std::uint64_t>(node) * sp.stride +
                                       static_cast<std::uint64_t>(digit) * 4u,
                                   4u);
            }
            const std::uint32_t next =
                get_u32(p, static_cast<std::size_t>(digit) * 4u);
            if (next == kNoChild) {
                if (node_visits != nullptr) *node_visits = visits;
                return false;
            }
            node = next;
        } else {
            if (line_addrs != nullptr) {
                append_range_lines(line_addrs,
                                   im->node_base[static_cast<std::size_t>(l)] +
                                       static_cast<std::uint64_t>(node) * sp.stride,
                                   sp.header_bytes);
            }
            std::uint64_t bitmap[4] = {0, 0, 0, 0};
            for (std::size_t w = 0; w < sp.words; ++w) {
                std::memcpy(&bitmap[w], p + w * 8u, sizeof(std::uint64_t));
            }
            const unsigned d = digit;
            if ((bitmap[d / 64u] & (std::uint64_t{1} << (d % 64u))) == 0) {
                if (node_visits != nullptr) *node_visits = visits;
                return false;
            }
            std::uint32_t rank = 0;
            for (std::size_t w = 0; w < static_cast<std::size_t>(d / 64u); ++w) {
                rank += popcount64(bitmap[w]);
            }
            if ((d % 64u) > 0) {
                rank += popcount64(bitmap[d / 64u] &
                                   ((std::uint64_t{1} << (d % 64u)) - 1u));
            }
            const std::uint32_t base = get_u32(p, sp.meta_off + 4u);
            const auto& pl = im->pools[static_cast<std::size_t>(l)];
            const std::size_t pidx = static_cast<std::size_t>(base) + rank;
            if (pidx >= pl.size()) {
                if (node_visits != nullptr) *node_visits = visits;
                return false;
            }
            if (line_addrs != nullptr) {
                append_range_lines(line_addrs,
                                   im->pool_base[static_cast<std::size_t>(l)] +
                                       pidx * sizeof(std::uint32_t),
                                   sizeof(std::uint32_t));
            }
            node = pl[pidx];
        }
    }
    /* leaf level D */
    const LevelSpec& sp = im->levels[static_cast<std::size_t>(im->D)].spec;
    const auto& nb = im->node_bytes[static_cast<std::size_t>(im->D)];
    if (node >= im->levels[static_cast<std::size_t>(im->D)].nodes.size()) {
        if (node_visits != nullptr) *node_visits = visits;
        return false;
    }
    ++visits;
    const std::uint8_t* p = nb.data() + static_cast<std::size_t>(node) * sp.stride;
    if (sp.dense) {
        if (line_addrs != nullptr) {
            append_range_lines(line_addrs,
                               im->node_base[static_cast<std::size_t>(im->D)] +
                                   static_cast<std::uint64_t>(node) * sp.stride +
                                   sp.meta_off,
                               4u);
        }
        const std::uint32_t meta = get_u32(p, sp.meta_off);
        if (node_visits != nullptr) *node_visits = visits;
        if (meta == 0) return false;
        if (payload != nullptr) *payload = meta - 1u;
        return true;
    }
    if (line_addrs != nullptr) {
        append_range_lines(line_addrs,
                           im->node_base[static_cast<std::size_t>(im->D)] +
                               static_cast<std::uint64_t>(node) * sp.stride,
                           sp.header_bytes);
    }
    const std::uint32_t meta = get_u32(p, sp.meta_off);
    if (node_visits != nullptr) *node_visits = visits;
    if (meta == 0) return false;
    if (payload != nullptr) *payload = meta - 1u;
    return true;
}

const char* radix_kind_name(RadixKind kind) noexcept {
    switch (kind) {
        case RadixKind::BinaryDense: return "binary_dense16";
        case RadixKind::Radix60Dense: return "radix60_dense256";
        case RadixKind::Radix64Dense: return "radix64_dense260";
        case RadixKind::Radix16Bitmap: return "radix16_bitmap";
        case RadixKind::Radix60Bitmap: return "radix60_bitmap";
        case RadixKind::Radix64Bitmap: return "radix64_bitmap";
        case RadixKind::Radix256Bitmap: return "radix256_bitmap";
        case RadixKind::Hybrid256_16: return "hybrid_256_16x4";
        case RadixKind::CritBitBinary: return "critbit_binary";
    }
    return "unknown";
}

Base60SparseResult base60_sparse_weighted_sum(
    const std::vector<Base60SparseEntry>& entries,
    const std::vector<std::uint32_t>& dense_weights) noexcept {
    Base60SparseResult out;
    unsigned __int128 plane[6] = {0, 0, 0, 0, 0, 0};
    for (const auto& e : entries) {
        if (e.index >= dense_weights.size()) continue;
        std::uint64_t x = e.value;
        const unsigned __int128 w = dense_weights[e.index];
        for (int d = 0; d < 6; ++d) {
            const auto dm = cyber::base60::divmod60_scalar(x);
            plane[d] += static_cast<unsigned __int128>(dm.remainder) * w;
            x = dm.quotient;
            if (x == 0) break;
        }
    }
    unsigned __int128 total = 0;
    unsigned __int128 pow60 = 1;
    for (int d = 0; d < 6; ++d) {
        total += plane[d] * pow60;
        pow60 *= 60u;
    }
    if (total > static_cast<unsigned __int128>(
                    std::numeric_limits<std::uint64_t>::max())) {
        out.overflow = true;
        out.sum = 0;
    } else {
        out.sum = static_cast<std::uint64_t>(total);
    }
    return out;
}

Base60SparseResult base60_sparse_weighted_sum_u64ref(
    const std::vector<Base60SparseEntry>& entries,
    const std::vector<std::uint32_t>& dense_weights) noexcept {
    Base60SparseResult out;
    unsigned __int128 total = 0;
    for (const auto& e : entries) {
        if (e.index >= dense_weights.size()) continue;
        total += static_cast<unsigned __int128>(e.value) *
                 static_cast<unsigned __int128>(dense_weights[e.index]);
    }
    if (total > static_cast<unsigned __int128>(
                    std::numeric_limits<std::uint64_t>::max())) {
        out.overflow = true;
        out.sum = 0;
    } else {
        out.sum = static_cast<std::uint64_t>(total);
    }
    return out;
}

/* --------------------- ternary quantization internals ------------------- */
std::size_t groups_for(const P2QuantMatrix& m) noexcept {
    return m.groups_per_row == 0 ? 1 : m.groups_per_row;
}

std::size_t eff_group_size(const P2QuantMatrix& m) noexcept {
    const std::size_t g = groups_for(m);
    return g <= 1 ? m.cols : m.group_size;
}

float scale_for(const P2QuantMatrix& m, std::size_t r, std::size_t g) noexcept {
    switch (m.scheme) {
        case P2QuantScheme::TernaryPerTensorStd:
            return m.scales.empty() ? 0.0f : m.scales[0];
        default:
            return m.scales[r * groups_for(m) + g];
    }
}

constexpr std::uint8_t code_from_trit(std::int8_t t) noexcept {
    if (t < 0) return 0u;
    if (t > 0) return 2u;
    return 1u;
}
constexpr std::int8_t trit_from_code(unsigned code) noexcept {
    return static_cast<std::int8_t>(static_cast<int>(code) - 1);
}

void build_packed_and_wsum(P2QuantMatrix& m) {
    m.groups_per_row = (m.scheme == P2QuantScheme::TernaryPerGroupStd ||
                        m.scheme == P2QuantScheme::TernaryPerGroupCalib ||
                        m.scheme == P2QuantScheme::Int8PerGroup)
                           ? (m.cols + m.group_size - 1) / m.group_size
                           : 1;
    if (m.groups_per_row == 0) m.groups_per_row = 1;
    if (m.ternary()) {
        const std::size_t row_bytes = (m.cols + 3) / 4;
        m.packed2.assign(m.rows * row_bytes, 0u);
        for (std::size_t r = 0; r < m.rows; ++r) {
            for (std::size_t c = 0; c < row_bytes * 4; ++c) {
                const std::uint8_t code =
                    c < m.cols ? code_from_trit(m.q[r * m.cols + c]) : 1u;
                const unsigned shift = 2u * static_cast<unsigned>(c % 4);
                m.packed2[r * row_bytes + c / 4] |=
                    static_cast<std::uint8_t>(code << shift);
            }
        }
    } else {
        m.packed2.clear();
    }
    const std::size_t gs = eff_group_size(m);
    const std::size_t ng = groups_for(m);
    m.group_wsum.assign(m.rows * ng, 0);
    for (std::size_t r = 0; r < m.rows; ++r) {
        for (std::size_t g = 0; g < ng; ++g) {
            const std::size_t c0 = g * gs;
            const std::size_t c1 = std::min(m.cols, c0 + gs);
            std::int32_t s = 0;
            for (std::size_t c = c0; c < c1; ++c) {
                s += static_cast<std::int32_t>(m.q[r * m.cols + c]);
            }
            m.group_wsum[r * ng + g] = s;
        }
    }
}

std::int8_t quant_trit(double v, double delta) noexcept {
    if (v > delta) return 1;
    if (v < -delta) return -1;
    return 0;
}

bool calib_block(const float* W, std::size_t r, std::size_t c0, std::size_t c1,
                 std::size_t cols, double alpha_max,
                 std::vector<std::int8_t>& q, float& scale_out,
                 double& best_obj) {
    const std::size_t n = c1 - c0;
    double abs_sum = 0.0;
    for (std::size_t c = c0; c < c1; ++c) {
        abs_sum += std::fabs(static_cast<double>(W[r * cols + c]));
    }
    const double mean_abs = n > 0 ? abs_sum / static_cast<double>(n) : 0.0;
    if (!(mean_abs > 0.0)) {
        for (std::size_t c = c0; c < c1; ++c) q[r * cols + c] = 0;
        scale_out = 0.0f;
        best_obj = 0.0;
        return true;
    }
    double best_mse = std::numeric_limits<double>::infinity();
    std::vector<std::int8_t> best_q(n, 0);
    double best_scale = 0.0;
    int steps = 0;
    for (double a = 0.20; a <= alpha_max + 1e-12; a += 0.05) {
        ++steps;
        const double delta = a * mean_abs;
        std::int8_t tmp[4096];
        if (n > 4096) return false;
        double dot = 0.0;
        std::size_t nz = 0;
        for (std::size_t i = 0; i < n; ++i) {
            const double v = static_cast<double>(W[r * cols + c0 + i]);
            const std::int8_t t = quant_trit(v, delta);
            tmp[i] = t;
            if (t != 0) { dot += v * static_cast<double>(t); ++nz; }
        }
        const double sc = nz > 0 ? dot / static_cast<double>(nz) : 0.0;
        if (!(sc > 0.0)) continue;
        double mse = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            const double e = static_cast<double>(W[r * cols + c0 + i]) -
                             sc * static_cast<double>(tmp[i]);
            mse += e * e;
        }
        if (mse < best_mse) {
            best_mse = mse;
            best_scale = sc;
            for (std::size_t i = 0; i < n; ++i) best_q[i] = tmp[i];
        }
    }
    if (steps == 0) return false;
    for (std::size_t i = 0; i < n; ++i) q[r * cols + c0 + i] = best_q[i];
    scale_out = static_cast<float>(best_scale);
    best_obj = best_mse;
    return true;
}

void fill_int8_act(const float* x, std::size_t cols, std::vector<std::int8_t>& xq,
                   float& xscale) {
    float absmax = 0.0f;
    for (std::size_t c = 0; c < cols; ++c) {
        const float a = std::fabs(x[c]);
        if (a > absmax) absmax = a;
    }
    xq.assign(cols, 0);
    if (!(absmax > 0.0f) || !std::isfinite(absmax)) {
        xscale = 0.0f;
        return;
    }
    xscale = absmax / 127.0f;
    for (std::size_t c = 0; c < cols; ++c) {
        long q = std::lround(static_cast<double>(x[c] / xscale));
        if (q > 127) q = 127;
        if (q < -127) q = -127;
        xq[c] = static_cast<std::int8_t>(q);
    }
}

/* --------------------- ternary public API ------------------------------- */
const char* p2_quant_scheme_name(P2QuantScheme scheme) noexcept {
    switch (scheme) {
        case P2QuantScheme::TernaryPerTensorStd: return "ternary_per_tensor_std";
        case P2QuantScheme::TernaryPerRowStd: return "ternary_per_row_std";
        case P2QuantScheme::TernaryPerGroupStd: return "ternary_per_group_std";
        case P2QuantScheme::TernaryPerRowCalib: return "ternary_per_row_calib";
        case P2QuantScheme::TernaryPerGroupCalib: return "ternary_per_group_calib";
        case P2QuantScheme::TernarySparseRow: return "ternary_sparse_row";
        case P2QuantScheme::Int8PerRow: return "int8_per_row";
        case P2QuantScheme::Int8PerGroup: return "int8_per_group";
    }
    return "unknown";
}

bool p2_quantize(const float* W, std::size_t rows, std::size_t cols,
                 P2QuantScheme scheme, std::size_t group_size, double alpha,
                 double density, P2QuantMatrix& out) {
    if (rows == 0 || cols == 0 || W == nullptr) return false;
    if (!std::isfinite(alpha) || !(alpha > 0.0)) return false;
    if (!std::isfinite(density) || !(density > 0.0) || density > 1.0) return false;
    if (rows > (std::numeric_limits<std::size_t>::max() / cols)) return false;
    const std::size_t count = rows * cols;
    for (std::size_t i = 0; i < count; ++i) {
        if (!std::isfinite(W[i])) return false;
    }
    P2QuantMatrix m;
    m.rows = rows;
    m.cols = cols;
    m.scheme = scheme;
    m.alpha_used = alpha;
    m.density_used = density;
    m.q.assign(count, 0);
    const bool group_scheme = scheme == P2QuantScheme::TernaryPerGroupStd ||
                              scheme == P2QuantScheme::TernaryPerGroupCalib ||
                              scheme == P2QuantScheme::Int8PerGroup;
    std::size_t gs = group_scheme ? std::min(group_size, cols) : cols;
    if (gs == 0) return false;
    m.group_size = gs;
    const std::size_t ng = group_scheme ? (cols + gs - 1) / gs : 1;

    if (scheme == P2QuantScheme::Int8PerRow || scheme == P2QuantScheme::Int8PerGroup) {
        m.scales.assign(scheme == P2QuantScheme::Int8PerRow ? rows : rows * ng, 1.0f);
        for (std::size_t r = 0; r < rows; ++r) {
            for (std::size_t g = 0; g < ng; ++g) {
                const std::size_t c0 = g * gs;
                const std::size_t c1 = std::min(cols, c0 + gs);
                double maxabs = 0.0;
                for (std::size_t c = c0; c < c1; ++c) {
                    const double a = std::fabs(static_cast<double>(W[r * cols + c]));
                    if (a > maxabs) maxabs = a;
                }
                const float sc = maxabs > 0.0
                                     ? static_cast<float>(maxabs / 127.0)
                                     : 1.0f;
                const std::size_t sidx =
                    (scheme == P2QuantScheme::Int8PerRow) ? r : r * ng + g;
                m.scales[sidx] = sc;
                for (std::size_t c = c0; c < c1; ++c) {
                    double v = static_cast<double>(W[r * cols + c]) /
                               static_cast<double>(sc);
                    long q = std::lround(v);
                    if (q > 127) q = 127;
                    if (q < -127) q = -127;
                    m.q[r * cols + c] = static_cast<std::int8_t>(q);
                }
            }
        }
        m.groups_per_row = ng;
        m.group_size = gs;
        build_packed_and_wsum(m);
        out = std::move(m);
        return true;
    }

    if (scheme == P2QuantScheme::TernaryPerTensorStd) {
        double abs_sum = 0.0;
        for (std::size_t i = 0; i < count; ++i) {
            abs_sum += std::fabs(static_cast<double>(W[i]));
        }
        const double delta = alpha * abs_sum / static_cast<double>(count);
        m.scales.assign(1, static_cast<float>(delta));
        if (delta > 0.0) {
            for (std::size_t i = 0; i < count; ++i) {
                m.q[i] = quant_trit(static_cast<double>(W[i]), delta);
            }
        }
    } else if (scheme == P2QuantScheme::TernaryPerRowStd) {
        m.scales.assign(rows, 0.0f);
        for (std::size_t r = 0; r < rows; ++r) {
            double abs_sum = 0.0;
            for (std::size_t c = 0; c < cols; ++c) {
                abs_sum += std::fabs(static_cast<double>(W[r * cols + c]));
            }
            const double delta = alpha * abs_sum / static_cast<double>(cols);
            m.scales[r] = static_cast<float>(delta);
            if (delta > 0.0) {
                for (std::size_t c = 0; c < cols; ++c) {
                    m.q[r * cols + c] = quant_trit(
                        static_cast<double>(W[r * cols + c]), delta);
                }
            }
        }
    } else if (scheme == P2QuantScheme::TernaryPerGroupStd) {
        m.scales.assign(rows * ng, 0.0f);
        for (std::size_t r = 0; r < rows; ++r) {
            for (std::size_t g = 0; g < ng; ++g) {
                const std::size_t c0 = g * gs;
                const std::size_t c1 = std::min(cols, c0 + gs);
                const std::size_t n = c1 - c0;
                double abs_sum = 0.0;
                for (std::size_t c = c0; c < c1; ++c) {
                    abs_sum += std::fabs(static_cast<double>(W[r * cols + c]));
                }
                const double delta = alpha * abs_sum / static_cast<double>(n);
                m.scales[r * ng + g] = static_cast<float>(delta);
                if (delta > 0.0) {
                    for (std::size_t c = c0; c < c1; ++c) {
                        m.q[r * cols + c] = quant_trit(
                            static_cast<double>(W[r * cols + c]), delta);
                    }
                }
            }
        }
    } else if (scheme == P2QuantScheme::TernaryPerRowCalib) {
        m.scales.assign(rows, 0.0f);
        for (std::size_t r = 0; r < rows; ++r) {
            float sc = 0.0f;
            double obj = 0.0;
            if (!calib_block(W, r, 0, cols, cols, alpha, m.q, sc, obj)) {
                return false;
            }
            m.scales[r] = sc;
        }
    } else if (scheme == P2QuantScheme::TernaryPerGroupCalib) {
        m.scales.assign(rows * ng, 0.0f);
        for (std::size_t r = 0; r < rows; ++r) {
            for (std::size_t g = 0; g < ng; ++g) {
                const std::size_t c0 = g * gs;
                const std::size_t c1 = std::min(cols, c0 + gs);
                float sc = 0.0f;
                double obj = 0.0;
                if (!calib_block(W, r, c0, c1, cols, alpha, m.q, sc, obj)) {
                    return false;
                }
                m.scales[r * ng + g] = sc;
            }
        }
    } else if (scheme == P2QuantScheme::TernarySparseRow) {
        m.scales.assign(rows, 0.0f);
        std::vector<std::pair<double, std::size_t>> ord(cols);
        for (std::size_t r = 0; r < rows; ++r) {
            for (std::size_t c = 0; c < cols; ++c) {
                ord[c] = {std::fabs(static_cast<double>(W[r * cols + c])), c};
            }
            std::sort(ord.begin(), ord.end(),
                      [](const auto& a, const auto& b) {
                          if (a.first != b.first) return a.first > b.first;
                          return a.second < b.second;
                      });
            std::size_t keep = static_cast<std::size_t>(
                std::ceil(density * static_cast<double>(cols)));
            if (keep == 0) keep = 1;
            if (keep > cols) keep = cols;
            double dot = 0.0;
            std::size_t nz = 0;
            for (std::size_t i = 0; i < keep; ++i) {
                const std::size_t c = ord[i].second;
                const double w = static_cast<double>(W[r * cols + c]);
                const std::int8_t t = (w > 0.0) ? 1 : (w < 0.0 ? -1 : 0);
                m.q[r * cols + c] = t;
                if (t != 0) { dot += std::fabs(w); ++nz; }
            }
            const double sc = nz > 0 ? dot / static_cast<double>(nz) : 0.0;
            m.scales[r] = static_cast<float>(sc);
        }
    }
    m.groups_per_row = ng;
    m.group_size = gs;
    build_packed_and_wsum(m);
    out = std::move(m);
    return true;
}

void p2_dequantize(const P2QuantMatrix& m, std::vector<float>& out) {
    out.assign(m.rows * m.cols, 0.0f);
    const std::size_t ng = groups_for(m);
    for (std::size_t r = 0; r < m.rows; ++r) {
        for (std::size_t c = 0; c < m.cols; ++c) {
            const std::size_t g = (ng <= 1) ? 0 : (c / m.group_size);
            out[r * m.cols + c] =
                static_cast<float>(m.q[r * m.cols + c]) * scale_for(m, r, g);
        }
    }
}

bool p2_pack_trits(const P2QuantMatrix& m, std::vector<std::uint8_t>& out) {
    if (!m.ternary() || m.rows == 0 || m.cols == 0) return false;
    out = m.packed2;
    return !out.empty();
}

bool p2_trits_roundtrip(const P2QuantMatrix& m) noexcept {
    if (!m.ternary() || m.rows == 0 || m.cols == 0) return false;
    const std::size_t row_bytes = (m.cols + 3) / 4;
    if (m.packed2.size() != m.rows * row_bytes) return false;
    for (std::size_t r = 0; r < m.rows; ++r) {
        for (std::size_t c = 0; c < m.cols; ++c) {
            const unsigned shift = 2u * static_cast<unsigned>(c % 4);
            const unsigned code =
                (m.packed2[r * row_bytes + c / 4] >> shift) & 3u;
            if (code == 3u) return false;
            if (trit_from_code(code) != m.q[r * m.cols + c]) return false;
        }
    }
    return true;
}

/* --------------------- fp32 / ternary kernels --------------------------- */
void p2_matvec_fp32_scalar(const float* W, std::size_t rows, std::size_t cols,
                           const float* x, float* y) noexcept {
    for (std::size_t r = 0; r < rows; ++r) {
        float acc = 0.0f;
        for (std::size_t c = 0; c < cols; ++c) {
            const float term = W[r * cols + c] * x[c];
            acc = acc + term;
        }
        y[r] = acc;
    }
}

bool p2_avx2_available() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    return cyber::cognitive::avx2_attested();
#else
    return false;
#endif
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2")))
static void fp32_matvec_avx2_kernel(const float* W, std::size_t rows,
                                    std::size_t cols, const float* x,
                                    float* y) noexcept {
    for (std::size_t r = 0; r < rows; ++r) {
        const float* wr = W + r * cols;
        __m256 acc = _mm256_setzero_ps();
        std::size_t c = 0;
        for (; c + 8 <= cols; c += 8) {
            const __m256 wv = _mm256_loadu_ps(wr + c);
            const __m256 xv = _mm256_loadu_ps(x + c);
            acc = _mm256_add_ps(acc, _mm256_mul_ps(wv, xv));
        }
        float lane[8];
        _mm256_storeu_ps(lane, acc);
        float sum = 0.0f;
        for (int i = 0; i < 8; ++i) sum = sum + lane[i];
        for (; c < cols; ++c) sum = sum + wr[c] * x[c];
        y[r] = sum;
    }
}
#endif

void p2_matvec_fp32_avx2(const float* W, std::size_t rows, std::size_t cols,
                         const float* x, float* y) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    fp32_matvec_avx2_kernel(W, rows, cols, x, y);
#else
    p2_matvec_fp32_scalar(W, rows, cols, x, y);
#endif
}

void p2_matvec_fp32weights_scalar(const P2QuantMatrix& m, const float* x,
                                  float* y) noexcept {
    const std::size_t rows = m.rows, cols = m.cols;
    const std::size_t ng = groups_for(m);
    for (std::size_t r = 0; r < rows; ++r) {
        float acc = 0.0f;
        for (std::size_t c = 0; c < cols; ++c) {
            const std::size_t g = (ng <= 1) ? 0 : (c / m.group_size);
            const float w = static_cast<float>(m.q[r * cols + c]) *
                            scale_for(m, r, g);
            const float term = w * x[c];
            acc = acc + term;
        }
        y[r] = acc;
    }
}

void p2_matvec_int8act_scalar(const P2QuantMatrix& m, const float* x,
                              float* y) noexcept {
    thread_local std::vector<std::int8_t> xq;
    float xscale = 0.0f;
    fill_int8_act(x, m.cols, xq, xscale);
    const std::size_t rows = m.rows, cols = m.cols;
    const std::size_t ng = groups_for(m);
    const std::size_t gs = eff_group_size(m);
    for (std::size_t r = 0; r < rows; ++r) {
        float yv = 0.0f;
        for (std::size_t g = 0; g < ng; ++g) {
            const std::size_t c0 = g * gs;
            const std::size_t c1 = std::min(cols, c0 + gs);
            std::int32_t acc = 0;
            for (std::size_t c = c0; c < c1; ++c) {
                acc += static_cast<std::int32_t>(m.q[r * cols + c]) *
                       static_cast<std::int32_t>(xq[c]);
            }
            const float term =
                (static_cast<float>(acc) * xscale) * scale_for(m, r, g);
            yv = yv + term;
        }
        y[r] = yv;
    }
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2")))
static void int8act_avx2_kernel(const P2QuantMatrix& m, const float* x,
                                float* y) noexcept {
    thread_local std::vector<std::int8_t> xq;
    float xscale = 0.0f;
    fill_int8_act(x, m.cols, xq, xscale);
    const std::size_t rows = m.rows, cols = m.cols;
    const std::size_t ng = groups_for(m);
    const std::size_t gs = eff_group_size(m);
    for (std::size_t r = 0; r < rows; ++r) {
        float yv = 0.0f;
        for (std::size_t g = 0; g < ng; ++g) {
            const std::size_t c0 = g * gs;
            const std::size_t c1 = std::min(cols, c0 + gs);
            __m256i accv = _mm256_setzero_si256();
            std::size_t c = c0;
            for (; c + 16 <= c1; c += 16) {
                const __m128i qb = _mm_loadu_si128(
                    reinterpret_cast<const __m128i*>(m.q.data() + r * cols + c));
                const __m128i xb = _mm_loadu_si128(
                    reinterpret_cast<const __m128i*>(xq.data() + c));
                const __m256i q16 = _mm256_cvtepi8_epi16(qb);
                const __m256i x16 = _mm256_cvtepi8_epi16(xb);
                accv = _mm256_add_epi32(accv, _mm256_madd_epi16(q16, x16));
            }
            std::int32_t lane[8];
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(lane), accv);
            std::int32_t acc = 0;
            for (int i = 0; i < 8; ++i) acc += lane[i];
            for (; c < c1; ++c) {
                acc += static_cast<std::int32_t>(m.q[r * cols + c]) *
                       static_cast<std::int32_t>(xq[c]);
            }
            const float term =
                (static_cast<float>(acc) * xscale) * scale_for(m, r, g);
            yv = yv + term;
        }
        y[r] = yv;
    }
}
#endif

void p2_matvec_int8act_avx2(const P2QuantMatrix& m, const float* x,
                            float* y) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    int8act_avx2_kernel(m, x, y);
#else
    p2_matvec_int8act_scalar(m, x, y);
#endif
}

namespace {
constexpr std::array<std::uint32_t, 256> make_trit_lut() {
    std::array<std::uint32_t, 256> t{};
    for (unsigned b = 0; b < 256; ++b) {
        std::uint32_t w = 0;
        for (unsigned j = 0; j < 4; ++j) {
            const unsigned code = (b >> (2u * j)) & 3u;
            const std::int8_t trit = trit_from_code(code);
            const std::uint32_t byte =
                static_cast<std::uint32_t>(static_cast<std::uint8_t>(trit));
            w |= byte << (8u * j);
        }
        t[b] = w;
    }
    return t;
}
constexpr auto kTritLut = make_trit_lut();
} // namespace

void p2_matvec_packed2_int8act_scalar(const P2QuantMatrix& m, const float* x,
                                      float* y) noexcept {
    if (!m.ternary()) return;
    thread_local std::vector<std::int8_t> xq;
    float xscale = 0.0f;
    fill_int8_act(x, m.cols, xq, xscale);
    const std::size_t rows = m.rows, cols = m.cols;
    const std::size_t ng = groups_for(m);
    const std::size_t gs = eff_group_size(m);
    const std::size_t row_bytes = (cols + 3) / 4;
    for (std::size_t r = 0; r < rows; ++r) {
        const std::uint8_t* pr = m.packed2.data() + r * row_bytes;
        float yv = 0.0f;
        for (std::size_t g = 0; g < ng; ++g) {
            const std::size_t c0 = g * gs;
            const std::size_t c1 = std::min(cols, c0 + gs);
            std::int32_t acc = 0;
            for (std::size_t c = c0; c < c1; ++c) {
                const unsigned code = (pr[c / 4] >> (2u * (c % 4))) & 3u;
                const std::int32_t w = static_cast<std::int32_t>(trit_from_code(code));
                acc += w * static_cast<std::int32_t>(xq[c]);
            }
            const float term =
                (static_cast<float>(acc) * xscale) * scale_for(m, r, g);
            yv = yv + term;
        }
        y[r] = yv;
    }
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2")))
static void packed2_avx2_kernel(const P2QuantMatrix& m, const float* x,
                                float* y) noexcept {
    thread_local std::vector<std::int8_t> xq;
    float xscale = 0.0f;
    fill_int8_act(x, m.cols, xq, xscale);
    const std::size_t rows = m.rows, cols = m.cols;
    const std::size_t ng = groups_for(m);
    const std::size_t gs = eff_group_size(m);
    const std::size_t row_bytes = (cols + 3) / 4;
    for (std::size_t r = 0; r < rows; ++r) {
        const std::uint8_t* pr = m.packed2.data() + r * row_bytes;
        float yv = 0.0f;
        for (std::size_t g = 0; g < ng; ++g) {
            const std::size_t c0 = g * gs;
            const std::size_t c1 = std::min(cols, c0 + gs);
            __m256i accv = _mm256_setzero_si256();
            std::size_t c = c0;
            for (; c + 16 <= c1; c += 16) {
                alignas(16) std::int8_t wbuf[16];
                for (int j = 0; j < 4; ++j) {
                    const std::uint32_t word =
                        kTritLut[pr[(c / 4) + static_cast<std::size_t>(j)]];
                    std::memcpy(wbuf + j * 4, &word, 4);
                }
                const __m128i wb = _mm_load_si128(
                    reinterpret_cast<const __m128i*>(wbuf));
                const __m128i xb = _mm_loadu_si128(
                    reinterpret_cast<const __m128i*>(xq.data() + c));
                const __m256i w16 = _mm256_cvtepi8_epi16(wb);
                const __m256i x16 = _mm256_cvtepi8_epi16(xb);
                accv = _mm256_add_epi32(accv, _mm256_madd_epi16(w16, x16));
            }
            std::int32_t lane[8];
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(lane), accv);
            std::int32_t acc = 0;
            for (int i = 0; i < 8; ++i) acc += lane[i];
            for (; c < c1; ++c) {
                const unsigned code = (pr[c / 4] >> (2u * (c % 4))) & 3u;
                acc += static_cast<std::int32_t>(trit_from_code(code)) *
                       static_cast<std::int32_t>(xq[c]);
            }
            const float term =
                (static_cast<float>(acc) * xscale) * scale_for(m, r, g);
            yv = yv + term;
        }
        y[r] = yv;
    }
}
#endif

void p2_matvec_packed2_int8act_avx2(const P2QuantMatrix& m, const float* x,
                                    float* y) noexcept {
    if (!m.ternary()) return;
#if defined(__x86_64__) || defined(__i386__)
    packed2_avx2_kernel(m, x, y);
#else
    p2_matvec_packed2_int8act_scalar(m, x, y);
#endif
}

/* --------------------- sparse/row fp32 fallback ------------------------- */
bool p2_quantize_hybrid(const float* W, std::size_t rows, std::size_t cols,
                        P2QuantScheme scheme, std::size_t group_size,
                        double alpha, double fallback_fraction,
                        P2HybridMatrix& out) {
    if (!std::isfinite(fallback_fraction) || fallback_fraction < 0.0 ||
        fallback_fraction > 1.0) {
        return false;
    }
    P2QuantMatrix qm;
    if (!p2_quantize(W, rows, cols, scheme, group_size, alpha, 1.0, qm)) {
        return false;
    }
    if (!qm.ternary()) return false;
    std::vector<float> deq;
    p2_dequantize(qm, deq);
    std::vector<std::pair<double, std::size_t>> err(rows);
    for (std::size_t r = 0; r < rows; ++r) {
        double num = 0.0, den = 0.0;
        for (std::size_t c = 0; c < cols; ++c) {
            const double w = static_cast<double>(W[r * cols + c]);
            const double d = w - static_cast<double>(deq[r * cols + c]);
            num += d * d;
            den += w * w;
        }
        err[r] = {den > 0.0 ? num / den : num, r};
    }
    std::sort(err.begin(), err.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first > b.first;
        return a.second < b.second;
    });
    std::size_t keep = static_cast<std::size_t>(
        std::ceil(fallback_fraction * static_cast<double>(rows)));
    if (keep > rows) keep = rows;
    P2HybridMatrix h;
    h.ternary = std::move(qm);
    h.rows = rows;
    h.cols = cols;
    h.fp32_row.assign(rows, 0u);
    std::vector<std::size_t> selected;
    selected.reserve(keep);
    for (std::size_t i = 0; i < keep; ++i) selected.push_back(err[i].second);
    std::sort(selected.begin(), selected.end());
    h.fp32_data.reserve(keep * cols);
    for (std::size_t r : selected) {
        h.fp32_row[r] = 1u;
        h.fp32_data.insert(h.fp32_data.end(), W + r * cols,
                           W + (r + 1) * cols);
    }
    out = std::move(h);
    return true;
}

void p2_hybrid_matvec_scalar(const P2HybridMatrix& h, const float* x,
                             float* y) noexcept {
    const std::size_t rows = h.rows, cols = h.cols;
    const std::size_t ng = groups_for(h.ternary);
    std::size_t fb_pos = 0;
    for (std::size_t r = 0; r < rows; ++r) {
        if (h.fp32_row[r] != 0) {
            const float* wr = h.fp32_data.data() + fb_pos * cols;
            ++fb_pos;
            float acc = 0.0f;
            for (std::size_t c = 0; c < cols; ++c) {
                const float term = wr[c] * x[c];
                acc = acc + term;
            }
            y[r] = acc;
        } else {
            float acc = 0.0f;
            for (std::size_t c = 0; c < cols; ++c) {
                const std::size_t g = (ng <= 1) ? 0 : (c / h.ternary.group_size);
                const float w = static_cast<float>(h.ternary.q[r * cols + c]) *
                                scale_for(h.ternary, r, g);
                const float term = w * x[c];
                acc = acc + term;
            }
            y[r] = acc;
        }
    }
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2")))
static void hybrid_avx2_kernel(const P2HybridMatrix& h, const float* x,
                               float* y) noexcept {
    const std::size_t rows = h.rows, cols = h.cols;
    const std::size_t ng = groups_for(h.ternary);
    const std::size_t gs = eff_group_size(h.ternary);
    std::size_t fb_pos = 0;
    for (std::size_t r = 0; r < rows; ++r) {
        if (h.fp32_row[r] != 0) {
            const float* wr = h.fp32_data.data() + fb_pos * cols;
            ++fb_pos;
            __m256 acc = _mm256_setzero_ps();
            std::size_t c = 0;
            for (; c + 8 <= cols; c += 8) {
                const __m256 wv = _mm256_loadu_ps(wr + c);
                const __m256 xv = _mm256_loadu_ps(x + c);
                acc = _mm256_add_ps(acc, _mm256_mul_ps(wv, xv));
            }
            float lane[8];
            _mm256_storeu_ps(lane, acc);
            float sum = 0.0f;
            for (int i = 0; i < 8; ++i) sum = sum + lane[i];
            for (; c < cols; ++c) sum = sum + wr[c] * x[c];
            y[r] = sum;
        } else {
            float total = 0.0f;
            for (std::size_t g = 0; g < ng; ++g) {
                const std::size_t c0 = g * gs;
                const std::size_t c1 = std::min(cols, c0 + gs);
                const float sc = scale_for(h.ternary, r, g);
                __m256 acc = _mm256_setzero_ps();
                std::size_t c = c0;
                for (; c + 8 <= c1; c += 8) {
                    const __m128i qb = _mm_loadl_epi64(
                        reinterpret_cast<const __m128i*>(
                            h.ternary.q.data() + r * cols + c));
                    const __m256i qi = _mm256_cvtepi8_epi32(qb);
                    const __m256 wf = _mm256_mul_ps(_mm256_cvtepi32_ps(qi),
                                                    _mm256_set1_ps(sc));
                    const __m256 xv = _mm256_loadu_ps(x + c);
                    acc = _mm256_add_ps(acc, _mm256_mul_ps(wf, xv));
                }
                float lane[8];
                _mm256_storeu_ps(lane, acc);
                float gsum = 0.0f;
                for (int i = 0; i < 8; ++i) gsum = gsum + lane[i];
                for (; c < c1; ++c) {
                    const float w = static_cast<float>(
                                        h.ternary.q[r * cols + c]) * sc;
                    gsum = gsum + w * x[c];
                }
                total = total + gsum;
            }
            y[r] = total;
        }
    }
}
#endif

void p2_hybrid_matvec_avx2(const P2HybridMatrix& h, const float* x,
                           float* y) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    hybrid_avx2_kernel(h, x, y);
#else
    p2_hybrid_matvec_scalar(h, x, y);
#endif
}

double p2_relative_l2_error(const P2QuantMatrix& m, const float* W) noexcept {
    std::vector<float> deq;
    p2_dequantize(m, deq);
    double num = 0.0, den = 0.0;
    const std::size_t n = m.rows * m.cols;
    for (std::size_t i = 0; i < n; ++i) {
        const double w = static_cast<double>(W[i]);
        const double e = w - static_cast<double>(deq[i]);
        num += e * e;
        den += w * w;
    }
    if (!(den > 0.0)) return num > 0.0 ? std::numeric_limits<double>::infinity() : 0.0;
    return std::sqrt(num / den);
}

double p2_relative_l2_error_hybrid(const P2HybridMatrix& h,
                                   const float* W) noexcept {
    std::vector<float> deq;
    p2_dequantize(h.ternary, deq);
    std::size_t fb_pos = 0;
    double num = 0.0, den = 0.0;
    const std::size_t rows = h.rows, cols = h.cols;
    for (std::size_t r = 0; r < rows; ++r) {
        const float* src = nullptr;
        if (h.fp32_row[r] != 0) {
            src = h.fp32_data.data() + fb_pos * cols;
            ++fb_pos;
        }
        for (std::size_t c = 0; c < cols; ++c) {
            const double w = static_cast<double>(W[r * cols + c]);
            const double d = (src != nullptr)
                                 ? static_cast<double>(src[c])
                                 : static_cast<double>(deq[r * cols + c]);
            const double e = w - d;
            num += e * e;
            den += w * w;
        }
    }
    if (!(den > 0.0)) return num > 0.0 ? std::numeric_limits<double>::infinity() : 0.0;
    return std::sqrt(num / den);
}

/* --------------------- Floquet watchdogs -------------------------------- */
namespace {

constexpr double kPi = 3.1415926535897932384626433832795;

} // namespace

const char* p2_watch_class_name(P2WatchClass cls) noexcept {
    switch (cls) {
        case P2WatchClass::Benign: return "BENIGN";
        case P2WatchClass::FlipCycle: return "FLIP_CYCLE";
        case P2WatchClass::Oscillation: return "OSCILLATION";
        case P2WatchClass::Instability: return "INSTABILITY";
        case P2WatchClass::InvalidConfig: return "INVALID_CONFIG";
        case P2WatchClass::NonFiniteInput: return "NON_FINITE_INPUT";
        case P2WatchClass::InsufficientData: return "INSUFFICIENT_DATA";
    }
    return "UNKNOWN";
}

P2Watchdog::P2Watchdog(Variant variant, P2WatchOptions options) noexcept
    : variant_(variant), opt_(options) {
    valid_ = (opt_.dim >= 1 && opt_.dim <= kP2WatchMaxDim &&
              opt_.window >= 6 && opt_.window <= kP2WatchMaxWindow &&
              opt_.consec_required >= 1 &&
              opt_.consec_required <= opt_.window &&
              std::isfinite(opt_.slope_threshold) &&
              std::isfinite(opt_.growth_ratio_threshold) &&
              opt_.growth_ratio_threshold > 1.0 &&
              std::isfinite(opt_.sign_flip_threshold) &&
              opt_.sign_flip_threshold >= 0.0 &&
              opt_.sign_flip_threshold <= 1.0 &&
              std::isfinite(opt_.spectral_concentration) &&
              opt_.spectral_concentration > 0.0 &&
              opt_.spectral_concentration <= 1.0 &&
              std::isfinite(opt_.nondecay_slope_floor) &&
              opt_.nondecay_slope_floor <= 0.0 &&
              std::isfinite(opt_.min_signal_norm) && opt_.min_signal_norm >= 0.0);
}

void P2Watchdog::reset() noexcept {
    head_ = 0;
    count_ = 0;
    consec_hits_ = 0;
    tripped_ = false;
}

P2WatchVerdict P2Watchdog::classify_static_() const noexcept {
    P2WatchVerdict v;
    const std::size_t W = opt_.window;
    const std::size_t d = opt_.dim;
    int flips = 0;
    for (std::size_t i = 1; i < W; ++i) {
        const auto& prev = ring_[(head_ + i - 1) % W];
        const auto& cur = ring_[(head_ + i) % W];
        if ((cur[0] >= 0.0) != (prev[0] >= 0.0)) ++flips;
    }
    const double flip_frac =
        static_cast<double>(flips) / static_cast<double>(W - 1);
    double first_norm = 0.0, last_norm = 0.0;
    const auto& oldest = ring_[head_];
    const auto& newest = ring_[(head_ + W - 1) % W];
    for (std::size_t j = 0; j < d; ++j) {
        first_norm += oldest[j] * oldest[j];
        last_norm += newest[j] * newest[j];
    }
    first_norm = std::sqrt(first_norm);
    last_norm = std::sqrt(last_norm);
    const double ratio =
        first_norm > 1e-12 ? last_norm / first_norm : 0.0;
    v.growth_ratio = ratio;
    v.slope = ratio > 0.0 ? std::log(ratio) / static_cast<double>(W - 1) : 0.0;
    const bool flip = flip_frac > opt_.sign_flip_threshold;
    const bool inst = ratio > opt_.growth_ratio_threshold;
    if (flip) {
        v.cls = P2WatchClass::FlipCycle;
    } else if (inst) {
        v.cls = P2WatchClass::Instability;
    } else {
        v.cls = P2WatchClass::Benign;
    }
    v.trip = flip || inst;
    v.period = flip ? 2u : 0u;
    v.score = flip ? flip_frac : ratio;
    v.reason = flip ? "TRIP:flip-cycle"
                    : (inst ? "TRIP:instability" : "OK:benign");
    return v;
}

P2WatchVerdict P2Watchdog::classify_spectral_(bool hybrid) const noexcept {
    P2WatchVerdict v;
    const std::size_t W = opt_.window;
    const std::size_t d = opt_.dim;
    /* Regression slope of log(norm) over the window. */
    double mean_i = 0.0, mean_y = 0.0;
    std::array<double, kP2WatchMaxWindow> ylog{};
    double first_norm = 0.0, last_norm = 0.0;
    for (std::size_t i = 0; i < W; ++i) {
        const auto& st = ring_[(head_ + i) % W];
        double n2 = 0.0;
        for (std::size_t j = 0; j < d; ++j) n2 += st[j] * st[j];
        const double nrm = std::sqrt(n2);
        if (i == 0) first_norm = nrm;
        if (i + 1 == W) last_norm = nrm;
        ylog[i] = std::log(nrm + 1e-12);
        mean_i += static_cast<double>(i);
        mean_y += ylog[i];
    }
    mean_i /= static_cast<double>(W);
    mean_y /= static_cast<double>(W);
    double num = 0.0, den = 0.0;
    for (std::size_t i = 0; i < W; ++i) {
        const double dx = static_cast<double>(i) - mean_i;
        num += dx * (ylog[i] - mean_y);
        den += dx * dx;
    }
    const double slope = den > 0.0 ? num / den : 0.0;
    const double ratio =
        first_norm > 1e-12 ? last_norm / first_norm : 0.0;
    v.slope = slope;
    v.growth_ratio = ratio;

    /* Per-dimension centered DFT over non-DC bins 1..W/2. */
    const std::size_t nbins = W / 2;
    std::array<double, kP2WatchMaxWindow / 2> power{};
    double total_energy = 0.0;
    for (std::size_t j = 0; j < d; ++j) {
        double meanx = 0.0;
        for (std::size_t i = 0; i < W; ++i) {
            meanx += ring_[(head_ + i) % W][j];
        }
        meanx /= static_cast<double>(W);
        for (std::size_t i = 0; i < W; ++i) {
            const double xc = ring_[(head_ + i) % W][j] - meanx;
            total_energy += xc * xc;
        }
        for (std::size_t k = 1; k <= nbins; ++k) {
            const double omega =
                2.0 * kPi * static_cast<double>(k) / static_cast<double>(W);
            const double cw = std::cos(omega);
            const double sw = std::sin(omega);
            double c = 1.0, s = 0.0;
            double re = 0.0, im = 0.0;
            for (std::size_t i = 0; i < W; ++i) {
                const double xc = ring_[(head_ + i) % W][j] - meanx;
                re += xc * c;
                im += xc * s;
                const double nc = c * cw - s * sw;
                const double ns = s * cw + c * sw;
                c = nc;
                s = ns;
            }
            power[k] += re * re + im * im;
        }
    }
    double total_contrib = 0.0;
    double peak_contrib = 0.0;
    std::size_t peak_k = 0;
    for (std::size_t k = 1; k <= nbins; ++k) {
        const double contrib =
            (k == nbins && W % 2 == 0) ? power[k] : 2.0 * power[k];
        total_contrib += contrib;
        if (contrib > peak_contrib) {
            peak_contrib = contrib;
            peak_k = k;
        }
    }
    const double concentration =
        total_contrib > 0.0 ? peak_contrib / total_contrib : 0.0;
    v.spectral_concentration = concentration;

    bool inst = false;
    bool flip = false;
    bool osc = false;
    if (hybrid) {
        inst = slope > opt_.slope_threshold &&
               ratio > 1.2;
        const bool surviving = slope > opt_.nondecay_slope_floor;
        if (surviving && concentration >= opt_.spectral_concentration) {
            if (peak_k == nbins && W % 2 == 0) flip = true;
            else if (peak_k > 0) osc = true;
        }
    } else {
        inst = ratio > opt_.growth_ratio_threshold;
        if (concentration >= opt_.spectral_concentration) {
            if (peak_k == nbins && W % 2 == 0) flip = true;
            else if (peak_k > 0) osc = true;
        }
    }
    if (inst) {
        v.cls = P2WatchClass::Instability;
    } else if (flip) {
        v.cls = P2WatchClass::FlipCycle;
    } else if (osc) {
        v.cls = P2WatchClass::Oscillation;
    } else {
        v.cls = P2WatchClass::Benign;
    }
    v.trip = inst || flip || osc;
    if (flip) v.period = 2u;
    else if (osc) v.period = static_cast<std::uint32_t>(
                                std::max<std::size_t>(1, W / std::max<std::size_t>(1, peak_k)));
    else if (inst) v.period = 1u;
    v.score = concentration;
    v.reason = inst ? "TRIP:instability"
                    : (flip ? "TRIP:flip-cycle"
                            : (osc ? "TRIP:oscillation" : "OK:benign"));
    return v;
}

P2WatchVerdict P2Watchdog::classify_() const noexcept {
    if (variant_ == Variant::Static) return classify_static_();
    return classify_spectral_(variant_ == Variant::Hybrid);
}

P2WatchVerdict P2Watchdog::push(const double* state, std::size_t dim) noexcept {
    P2WatchVerdict v;
    if (!valid_ || state == nullptr || dim != opt_.dim) {
        v.cls = P2WatchClass::InvalidConfig;
        v.reason = "NODATA:invalid-config";
        return v;
    }
    for (std::size_t j = 0; j < dim; ++j) {
        if (!std::isfinite(state[j])) {
            v.cls = P2WatchClass::NonFiniteInput;
            v.nan_rejected = true;
            v.reason = "NODATA:non-finite";
            return v;
        }
    }
    const std::size_t W = opt_.window;
    for (std::size_t j = 0; j < dim; ++j) ring_[head_][j] = state[j];
    head_ = (head_ + 1) % W;
    if (count_ < W) ++count_;
    if (count_ < W) {
        v.cls = P2WatchClass::InsufficientData;
        v.reason = "NODATA:watch-warmup";
        return v;
    }
    P2WatchVerdict raw = classify_();
    if (raw.trip) {
        ++consec_hits_;
        if (consec_hits_ >= opt_.consec_required) tripped_ = true;
    } else {
        consec_hits_ = 0;
    }
    v = raw;
    v.consec_hits = consec_hits_;
    v.trip = raw.trip && (consec_hits_ >= opt_.consec_required);
    v.reason = v.trip ? raw.reason
                      : (raw.trip ? "WARMUP:confirm-pending" : raw.reason);
    if (!raw.trip) v.reason = raw.reason;
    if (v.cls == P2WatchClass::Benign) v.reason = "OK:benign";
    return v;
}

P2WatchVerdict P2Watchdog::push_pair(double x0, double x1) noexcept {
    const double s[2] = {x0, x1};
    return push(s, 2);
}

} // namespace cyber::frontier::p2
