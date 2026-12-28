// P9 - int8 symmetric-quantized OnlineHnsw with true neighbour-link repair on
// delete (Plan 31 §4.3 P9, Appendix J.3, REQ-31-22).
//
// Delete is a real excision, never a tombstone-only no-op: the victim is
// removed from every surviving adjacency list, each orphaned neighbour is
// reconnected to the victim's surviving neighbours (nearest first, bounded by
// Mmax), and the entry point is re-elected. Q8DeletePolicy::Tombstone exists
// only as the non-vacuity oracle: it keeps the dead node and its links, so the
// graph clogs with unusable hops.
//
// The int8 dot product is AVX2
//     _mm256_maddubs_epi16(abs(a), sign(b, a)) -> _mm256_madd_epi16(..., 1)
// with an exact scalar oracle. Level assignment is deterministic XorShift64.

#include "cyber/community_drift.hpp"

#include <algorithm>
#include <cmath>
#include <functional>
#include <limits>
#include <queue>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#define CYBER_Q8_X86 1
#if defined(__GNUC__) || defined(__clang__)
#define CYBER_Q8_AVX2 __attribute__((target("avx2")))
#else
#define CYBER_Q8_AVX2
#endif
#endif

namespace cyber::uscwm {
namespace {

constexpr uint32_t kInvalidNode = 0xFFFFFFFFu;

int32_t dot_scalar_impl(const int8_t* a, const int8_t* b, size_t n) noexcept {
    int64_t acc = 0;
    for (size_t i = 0; i < n; ++i) {
        acc += static_cast<int32_t>(a[i]) * static_cast<int32_t>(b[i]);
    }
    return static_cast<int32_t>(acc);
}

#ifdef CYBER_Q8_X86
CYBER_Q8_AVX2 int32_t dot_avx2_impl(const int8_t* a, const int8_t* b,
                                   size_t n) noexcept {
    __m256i acc = _mm256_setzero_si256();
    __m256i acc_bad = _mm256_setzero_si256();
    const __m256i zero = _mm256_setzero_si256();
    const __m256i minus128 = _mm256_set1_epi8(-128);
    size_t i = 0;
    for (; i + 32 <= n; i += 32) {
        const __m256i va =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a + i));
        const __m256i vb =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b + i));
        // sign(b, a) = b * sign(a) is only representable when b != -128:
        // for a < 0 it computes -b, and -(-128) wraps. Mask those bytes out
        // of the maddubs path and account for them exactly below.
        const __m256i bad_mask = _mm256_and_si256(
            _mm256_cmpeq_epi8(vb, minus128), _mm256_cmpgt_epi8(zero, va));
        const __m256i b_safe = _mm256_andnot_si256(bad_mask, vb);
        // abs(a) is unsigned, sign(b, a) is signed; their product is a*b.
        const __m256i prod16 =
            _mm256_maddubs_epi16(_mm256_abs_epi8(va),
                                _mm256_sign_epi8(b_safe, va));
        acc = _mm256_add_epi32(
            acc, _mm256_madd_epi16(prod16, _mm256_set1_epi16(1)));
        // Each masked byte contributes nothing to the maddubs path; its exact
        // value is 128*|a| (a < 0, b == -128).
        const __m256i abs_bad =
            _mm256_and_si256(bad_mask, _mm256_abs_epi8(va));
        acc_bad = _mm256_add_epi64(acc_bad, _mm256_sad_epu8(abs_bad, zero));
    }
    __m128i lo = _mm256_castsi256_si128(acc);
    __m128i hi = _mm256_extracti128_si256(acc, 1);
    __m128i s = _mm_add_epi32(lo, hi);
    s = _mm_hadd_epi32(s, s);
    s = _mm_hadd_epi32(s, s);

    const __m128i bad_lo = _mm256_castsi256_si128(acc_bad);
    const __m128i bad_hi = _mm256_extracti128_si256(acc_bad, 1);
    const __m128i bad_sum128 = _mm_add_epi64(bad_lo, bad_hi);
    const uint64_t bad_sum =
        static_cast<uint64_t>(_mm_cvtsi128_si64(bad_sum128)) +
        static_cast<uint64_t>(_mm_extract_epi64(bad_sum128, 1));

    const int64_t corrected = static_cast<int64_t>(_mm_cvtsi128_si32(s)) +
                              static_cast<int64_t>(bad_sum) * 128;
    return static_cast<int32_t>(corrected +
                               dot_scalar_impl(a + i, b + i, n - i));
}
#endif

} // namespace

uint64_t xorshift64_next(uint64_t& state) noexcept {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

int32_t OnlineHnswQ8::dot_i8_scalar(const int8_t* a, const int8_t* b,
                                   size_t n) noexcept {
    if (a == nullptr || b == nullptr || n == 0) return 0;
    return dot_scalar_impl(a, b, n);
}

int32_t OnlineHnswQ8::dot_i8_avx2(const int8_t* a, const int8_t* b,
                                 size_t n) noexcept {
    if (a == nullptr || b == nullptr || n == 0) return 0;
#ifdef CYBER_Q8_X86
    if (__builtin_cpu_supports("avx2")) return dot_avx2_impl(a, b, n);
#endif
    return dot_scalar_impl(a, b, n);
}

OnlineHnswQ8::OnlineHnswQ8(Q8HnswConfig config)
    : config_(config), dim_(config.dim) {
    if (config_.M == 0) config_.M = 1;
    if (config_.Mmax0 < config_.M) config_.Mmax0 = config_.M;
    if (config_.ef_construction == 0) config_.ef_construction = 1;
    if (config_.ef_search == 0) config_.ef_search = 1;
    rng_state_ = config_.seed != 0 ? config_.seed : 0x9E3779B97F4A7C15ULL;
}

int32_t OnlineHnswQ8::score(uint32_t node, const int8_t* q) const noexcept {
    return dot_scalar_impl(q, node_vec(node), dim_);
}

int OnlineHnswQ8::random_level() {
    const double u = (static_cast<double>(xorshift64_next(rng_state_) >> 11) +
                      1.0) /
                     9007199254740992.0; // (0, 1]
    const double m_l =
        config_.M > 1 ? 1.0 / std::log(static_cast<double>(config_.M)) : 1.0;
    const int level = static_cast<int>(-std::log(u) * m_l);
    return std::min(level, 31);
}

uint32_t OnlineHnswQ8::alive_entry() const {
    if (entry_ < nodes_.size() && nodes_[entry_].alive) return entry_;
    uint32_t best = kInvalidNode;
    int best_level = std::numeric_limits<int>::min();
    for (uint32_t i = 0; i < nodes_.size(); ++i) {
        if (!nodes_[i].alive) continue;
        if (nodes_[i].level > best_level ||
            (nodes_[i].level == best_level && i < best)) {
            best = i;
            best_level = nodes_[i].level;
        }
    }
    return best;
}

uint32_t OnlineHnswQ8::greedy_search(const int8_t* q, uint32_t entry,
                                     int level) const {
    if (entry >= nodes_.size() || !nodes_[entry].alive) return entry;
    uint32_t cur = entry;
    int32_t cur_score = score(cur, q);
    std::vector<uint8_t> visited(nodes_.size(), 0);
    visited[cur] = 1;
    bool improved = true;
    while (improved) {
        improved = false;
        if (level < 0 || level >= static_cast<int>(nodes_[cur].links.size())) break;
        for (uint32_t nb : nodes_[cur].links[level]) {
            if (nb >= nodes_.size() || !nodes_[nb].alive || visited[nb]) continue;
            visited[nb] = 1;
            const int32_t s = score(nb, q);
            if (s > cur_score) {
                cur = nb;
                cur_score = s;
                improved = true;
            }
        }
    }
    return cur;
}

std::vector<std::pair<uint32_t, int32_t>> OnlineHnswQ8::search_layer(
    const int8_t* q, uint32_t entry, size_t ef, int level) const {
    std::vector<std::pair<uint32_t, int32_t>> out;
    if (entry >= nodes_.size() || !nodes_[entry].alive || level < 0) return out;
    ef = std::max<size_t>(ef, 1);

    using DistNode = std::pair<int32_t, uint32_t>; // (negated score, node)
    std::vector<uint8_t> visited(nodes_.size(), 0);
    std::priority_queue<DistNode, std::vector<DistNode>, std::greater<DistNode>>
        candidates;
    std::priority_queue<DistNode> best;

    const int32_t d0 = -score(entry, q);
    visited[entry] = 1;
    candidates.push({d0, entry});
    best.push({d0, entry});

    while (!candidates.empty()) {
        const auto [cd, c] = candidates.top();
        candidates.pop();
        if (best.size() >= ef && cd > best.top().first) break;
        if (level >= static_cast<int>(nodes_[c].links.size())) continue;
        for (uint32_t nb : nodes_[c].links[level]) {
            if (nb >= nodes_.size() || !nodes_[nb].alive || visited[nb]) continue;
            visited[nb] = 1;
            const int32_t d = -score(nb, q);
            if (best.size() < ef || d < best.top().first) {
                candidates.push({d, nb});
                best.push({d, nb});
                if (best.size() > ef) best.pop();
            }
        }
    }

    out.reserve(best.size());
    while (!best.empty()) {
        const auto [d, id] = best.top();
        best.pop();
        out.emplace_back(id, -d);
    }
    std::sort(out.begin(), out.end(),
              [](const auto& a, const auto& b) {
                  if (a.second != b.second) return a.second > b.second;
                  return a.first < b.first;
              });
    return out;
}

std::vector<uint32_t> OnlineHnswQ8::select_neighbors(
    uint32_t base, std::vector<std::pair<int32_t, uint32_t>> scored,
    size_t max_links) const {
    std::sort(scored.begin(), scored.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first > b.first;
        return a.second < b.second;
    });
    std::vector<uint32_t> selected;
    selected.reserve(max_links);
    const int8_t* base_vec = node_vec(base);
    for (const auto& [s, c] : scored) {
        if (selected.size() >= max_links) break;
        if (c == base) continue;
        bool keep = true;
        for (uint32_t other : selected) {
            const int32_t to_other = dot_scalar_impl(node_vec(c), node_vec(other), dim_);
            const int32_t to_base = dot_scalar_impl(node_vec(c), base_vec, dim_);
            if (to_other > to_base) {
                keep = false;
                break;
            }
        }
        if (keep) selected.push_back(c);
    }
    if (selected.size() < max_links) {
        for (const auto& [s, c] : scored) {
            (void)s;
            if (selected.size() >= max_links) break;
            if (c == base) continue;
            if (std::find(selected.begin(), selected.end(), c) == selected.end()) {
                selected.push_back(c);
            }
        }
    }
    return selected;
}

void OnlineHnswQ8::prune(uint32_t node, int level, size_t cap) {
    auto& adj = nodes_[node].links[level];
    if (adj.size() <= cap) return;
    std::vector<std::pair<int32_t, uint32_t>> scored;
    scored.reserve(adj.size());
    for (uint32_t nb : adj) {
        if (nb >= nodes_.size() || !nodes_[nb].alive) continue;
        scored.emplace_back(dot_scalar_impl(node_vec(node), node_vec(nb), dim_), nb);
    }
    adj = select_neighbors(node, std::move(scored), cap);
}

bool OnlineHnswQ8::upsert(uint32_t id, const int8_t* vec) {
    if (vec == nullptr || dim_ == 0) return false;

    const auto existing = id_to_node_.find(id);
    if (existing != id_to_node_.end()) {
        uint32_t node = existing->second;
        if (nodes_[node].alive) {
            std::copy(vec, vec + dim_, data_.begin() +
                                      static_cast<std::ptrdiff_t>(node) * dim_);
            for (int l = 0; l <= nodes_[node].level; ++l) {
                prune(node, l, l == 0 ? config_.Mmax0 : config_.M);
            }
            return true;
        }
    }

    const int level = random_level();
    const uint32_t node = static_cast<uint32_t>(nodes_.size());
    Node fresh;
    fresh.id = id;
    fresh.level = level;
    fresh.alive = true;
    fresh.links.resize(static_cast<size_t>(level) + 1);
    nodes_.push_back(std::move(fresh));
    data_.insert(data_.end(), vec, vec + dim_);
    id_to_node_[id] = node;
    ++alive_count_;

    const uint32_t entry = alive_entry();
    if (entry == kInvalidNode) {
        entry_ = node;
        max_level_ = level;
        return true;
    }

    uint32_t cur = entry;
    for (int l = max_level_; l > level; --l) cur = greedy_search(vec, cur, l);
    for (int l = std::min(level, max_level_); l >= 0; --l) {
        auto candidates = search_layer(vec, cur, config_.ef_construction, l);
        std::vector<std::pair<int32_t, uint32_t>> scored;
        scored.reserve(candidates.size());
        for (const auto& [cand_id, cand_score] : candidates) {
            scored.emplace_back(cand_score, cand_id);
        }
        auto chosen = select_neighbors(
            node, std::move(scored), l == 0 ? config_.Mmax0 : config_.M);
        nodes_[node].links[l] = chosen;
        for (uint32_t nb : chosen) {
            auto& adj = nodes_[nb].links[l];
            if (std::find(adj.begin(), adj.end(), node) == adj.end()) {
                adj.push_back(node);
            }
            prune(nb, l, l == 0 ? config_.Mmax0 : config_.M);
        }
        const auto& own = nodes_[node].links[l];
        if (!own.empty()) cur = own.front();
    }
    if (level > max_level_) {
        max_level_ = level;
        entry_ = node;
    }
    return true;
}

bool OnlineHnswQ8::remove(uint32_t id) {
    const auto it = id_to_node_.find(id);
    if (it == id_to_node_.end()) return false;
    const uint32_t victim = it->second;
    if (!nodes_[victim].alive) return false;

    if (config_.delete_policy == Q8DeletePolicy::Tombstone) {
        // Oracle only: dead for results and expansion, links retained.
        nodes_[victim].alive = false;
        --alive_count_;
        id_to_node_.erase(it);
        return true;
    }

    const std::vector<std::vector<uint32_t>> victim_links = nodes_[victim].links;
    const int victim_level = nodes_[victim].level;
    for (int l = 0; l <= victim_level; ++l) {
        const size_t cap = l == 0 ? config_.Mmax0 : config_.M;
        for (uint32_t u = 0; u < nodes_.size(); ++u) {
            if (u == victim || !nodes_[u].alive) continue;
            if (l > nodes_[u].level) continue;
            auto& adj = nodes_[u].links[l];
            const auto pos = std::find(adj.begin(), adj.end(), victim);
            if (pos == adj.end()) continue;
            adj.erase(pos);
            // True repair: reconnect the orphan to the victim's surviving
            // neighbours, nearest first, bounded by the level capacity.
            std::vector<std::pair<int32_t, uint32_t>> candidates;
            for (uint32_t c : victim_links[l]) {
                if (c == u || c >= nodes_.size() || !nodes_[c].alive) continue;
                if (std::find(adj.begin(), adj.end(), c) != adj.end()) continue;
                candidates.emplace_back(dot_scalar_impl(node_vec(u), node_vec(c), dim_), c);
            }
            std::sort(candidates.begin(), candidates.end(),
                      [](const auto& a, const auto& b) {
                          if (a.first != b.first) return a.first > b.first;
                          return a.second < b.second;
                      });
            for (const auto& [sc, c] : candidates) {
                (void)sc;
                if (adj.size() >= cap) break;
                adj.push_back(c);
                auto& back = nodes_[c].links[l];
                if (back.size() < cap &&
                    std::find(back.begin(), back.end(), u) == back.end()) {
                    back.push_back(u);
                }
            }
        }
    }

    nodes_[victim].alive = false;
    nodes_[victim].links.clear();
    id_to_node_.erase(it);
    --alive_count_;

    if (entry_ == victim) {
        entry_ = kInvalidNode;
        max_level_ = -1;
        for (uint32_t u = 0; u < nodes_.size(); ++u) {
            if (!nodes_[u].alive) continue;
            if (entry_ == kInvalidNode || nodes_[u].level > max_level_ ||
                (nodes_[u].level == max_level_ && u < entry_)) {
                entry_ = u;
                max_level_ = nodes_[u].level;
            }
        }
    }
    return true;
}

std::vector<std::pair<uint32_t, int32_t>> OnlineHnswQ8::search(
    const int8_t* query, size_t k, size_t ef) const {
    std::vector<std::pair<uint32_t, int32_t>> out;
    if (query == nullptr || k == 0 || dim_ == 0) return out;
    const uint32_t entry = alive_entry();
    if (entry == kInvalidNode) return out;
    if (ef == 0) ef = config_.ef_search;
    ef = std::max(ef, k);

    uint32_t cur = entry;
    for (int l = max_level_; l > 0; --l) cur = greedy_search(query, cur, l);
    auto found = search_layer(query, cur, ef, 0);
    out.reserve(std::min(k, found.size()));
    for (const auto& p : found) {
        if (out.size() >= k) break;
        out.push_back(p);
    }
    return out;
}

bool OnlineHnswQ8::contains(uint32_t id) const noexcept {
    return id_to_node_.find(id) != id_to_node_.end();
}

std::vector<uint32_t> OnlineHnswQ8::neighbors(uint32_t id,
                                              uint32_t level) const {
    std::vector<uint32_t> out;
    const auto it = id_to_node_.find(id);
    if (it == id_to_node_.end()) return out;
    const Node& node = nodes_[it->second];
    if (!node.alive || level >= node.links.size()) return out;
    out.reserve(node.links[level].size());
    for (uint32_t internal : node.links[level]) {
        if (internal < nodes_.size()) out.push_back(nodes_[internal].id);
    }
    return out;
}

int OnlineHnswQ8::level_of(uint32_t id) const {
    const auto it = id_to_node_.find(id);
    if (it == id_to_node_.end()) return -1;
    return nodes_[it->second].level;
}

} // namespace cyber::uscwm
