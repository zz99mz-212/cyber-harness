// HNSW approximate nearest-neighbour index (clean-room, Anvil A08 transfer).
// See include/cyber/hnsw.hpp for the design contract.

#include "cyber/hnsw.hpp"

#include "cyber/hardware.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <limits>
#include <mutex>
#include <queue>
#include <stdexcept>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

/* Plan 30 L7.5: per-function ISA dispatch. The AVX2 distance kernels carry
 * their own target attribute, so this TU stays baseline-safe when the global
 * -mavx2 flag is removed from the build. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_HNSW_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_HNSW_AVX2
#endif

namespace cyber::ann {
namespace {

/* Seeded SplitMix64: the only source of randomness in the index. */
uint64_t splitmix_next(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

#if defined(__x86_64__) || defined(__i386__)
/* The ISA rung is selected exactly once per process from the attested
 * hardware (std::call_once + hardware::select_dispatch_rung). The
 * CYBER_ISA_RUNG=scalar override exists only so tests can exercise the scalar
 * fallback on a machine that has AVX2; it can never force a rung *up*. */
bool cpu_has_avx2() noexcept {
    static std::once_flag once;
    static bool enabled = false;
    std::call_once(once, [] {
        const char* forced = std::getenv("CYBER_ISA_RUNG");
        if (forced != nullptr && std::strcmp(forced, "scalar") == 0) {
            enabled = false;
            return;
        }
        const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
        enabled = cyber::hardware::select_dispatch_rung(caps) >= cyber::hardware::IsaRung::Avx2;
    });
    return enabled;
}

CYBER_HNSW_AVX2 float hsum256(__m256 v) noexcept {
    __m128 lo = _mm256_castps256_ps128(v);
    __m128 hi = _mm256_extractf128_ps(v, 1);
    __m128 s  = _mm_add_ps(lo, hi);
    s         = _mm_hadd_ps(s, s);
    s         = _mm_hadd_ps(s, s);
    return _mm_cvtss_f32(s);
}
#endif

/* Scalar reduction matching hsum256 exactly: ((x0+x1)+(x2+x3)) where
 * xi = lane_i + lane_{i+4}. This keeps the scalar oracle bit-comparable. */
float hsum_lanes(const float a[8]) noexcept {
    const float x0 = a[0] + a[4];
    const float x1 = a[1] + a[5];
    const float x2 = a[2] + a[6];
    const float x3 = a[3] + a[7];
    return (x0 + x1) + (x2 + x3);
}

constexpr uint32_t kHnswMagic        = 0x574E4843u; // "CHNW"
constexpr uint32_t kHnswVersion      = 1u;          // FP32 payload (unchanged)
constexpr uint32_t kHnswVersionInt8  = 2u;          // int8 payload + scales/norms

template <class T>
void write_pod(std::ostream& os, const T& v) {
    os.write(reinterpret_cast<const char*>(&v), sizeof(T));
}

template <class T>
bool read_pod(std::istream& is, T& v) {
    is.read(reinterpret_cast<char*>(&v), sizeof(T));
    return static_cast<bool>(is);
}

} // namespace

/* ---------------------------------------------------------------------------
 * Distance kernels
 * ------------------------------------------------------------------------ */

float HnswIndex::l2_sq_scalar(const float* a, const float* b, size_t dim) noexcept {
    float  acc[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    size_t i      = 0;
    for (; i + 8 <= dim; i += 8) {
        for (size_t l = 0; l < 8; ++l) {
            const float d = a[i + l] - b[i + l];
            acc[l] += d * d;
        }
    }
    float s = hsum_lanes(acc);
    for (; i < dim; ++i) {
        const float d = a[i] - b[i];
        s += d * d;
    }
    return s;
}

CYBER_HNSW_AVX2 float HnswIndex::l2_sq_avx2(const float* a, const float* b, size_t dim) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    if (cpu_has_avx2()) {
        __m256 acc = _mm256_setzero_ps();
        size_t i   = 0;
        for (; i + 8 <= dim; i += 8) {
            const __m256 va = _mm256_loadu_ps(a + i);
            const __m256 vb = _mm256_loadu_ps(b + i);
            const __m256 d  = _mm256_sub_ps(va, vb);
            acc             = _mm256_add_ps(acc, _mm256_mul_ps(d, d));
        }
        float s = hsum256(acc);
        for (; i < dim; ++i) {
            const float d = a[i] - b[i];
            s += d * d;
        }
        return s;
    }
#endif
    return l2_sq_scalar(a, b, dim);
}

float HnswIndex::cosine_scalar(const float* a, const float* b, size_t dim) noexcept {
    float  dot[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    float  na[8]  = {0, 0, 0, 0, 0, 0, 0, 0};
    float  nb[8]  = {0, 0, 0, 0, 0, 0, 0, 0};
    size_t i      = 0;
    for (; i + 8 <= dim; i += 8) {
        for (size_t l = 0; l < 8; ++l) {
            const float x = a[i + l];
            const float y = b[i + l];
            dot[l] += x * y;
            na[l] += x * x;
            nb[l] += y * y;
        }
    }
    float d  = hsum_lanes(dot);
    float xa = hsum_lanes(na);
    float xb = hsum_lanes(nb);
    for (; i < dim; ++i) {
        const float x = a[i];
        const float y = b[i];
        d += x * y;
        xa += x * x;
        xb += y * y;
    }
    if (xa <= 0.0f || xb <= 0.0f) return 1.0f;
    return 1.0f - d / (std::sqrt(xa) * std::sqrt(xb));
}

CYBER_HNSW_AVX2 float HnswIndex::cosine_avx2(const float* a, const float* b, size_t dim) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    if (cpu_has_avx2()) {
        __m256 vdot = _mm256_setzero_ps();
        __m256 vna  = _mm256_setzero_ps();
        __m256 vnb  = _mm256_setzero_ps();
        size_t i    = 0;
        for (; i + 8 <= dim; i += 8) {
            const __m256 va = _mm256_loadu_ps(a + i);
            const __m256 vb = _mm256_loadu_ps(b + i);
            vdot            = _mm256_add_ps(vdot, _mm256_mul_ps(va, vb));
            vna             = _mm256_add_ps(vna, _mm256_mul_ps(va, va));
            vnb             = _mm256_add_ps(vnb, _mm256_mul_ps(vb, vb));
        }
        float d  = hsum256(vdot);
        float xa = hsum256(vna);
        float xb = hsum256(vnb);
        for (; i < dim; ++i) {
            const float x = a[i];
            const float y = b[i];
            d += x * y;
            xa += x * x;
            xb += y * y;
        }
        if (xa <= 0.0f || xb <= 0.0f) return 1.0f;
        return 1.0f - d / (std::sqrt(xa) * std::sqrt(xb));
    }
#endif
    return cosine_scalar(a, b, dim);
}

/* ---------------------------------------------------------------------------
 * Int8 dot kernel (symmetric quantization)
 *
 * Codes are in [-127, 127] (the quantizer never emits -128), so
 * _mm256_maddubs_epi16 cannot saturate: the largest pairwise sum is
 * 2 * 127 * 127 = 32258 < 32767. The AVX2 reduction and the scalar oracle both
 * accumulate in exact int32, so they are bit-identical (integer addition is
 * associative; there is no rounding).
 * ------------------------------------------------------------------------ */

int32_t HnswIndex::dot_i8_scalar(const int8_t* a, const int8_t* b, size_t dim) noexcept {
    int32_t acc = 0;
    for (size_t i = 0; i < dim; ++i) {
        acc += static_cast<int32_t>(a[i]) * static_cast<int32_t>(b[i]);
    }
    return acc;
}

CYBER_HNSW_AVX2 int32_t HnswIndex::dot_i8_avx2(const int8_t* a, const int8_t* b,
                                              size_t dim) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    if (cpu_has_avx2()) {
        __m256i       acc  = _mm256_setzero_si256();
        const __m256i ones = _mm256_set1_epi16(1);
        size_t        i    = 0;
        for (; i + 32 <= dim; i += 32) {
            const __m256i va = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a + i));
            const __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b + i));
            /* abs(a) is unsigned, sign(b, a) is signed; their product is a*b. */
            const __m256i prod16 =
                _mm256_maddubs_epi16(_mm256_abs_epi8(va), _mm256_sign_epi8(vb, va));
            acc = _mm256_add_epi32(acc, _mm256_madd_epi16(prod16, ones));
        }
        __m128i s = _mm_add_epi32(_mm256_castsi256_si128(acc),
                                 _mm256_extracti128_si256(acc, 1));
        s         = _mm_hadd_epi32(s, s);
        s         = _mm_hadd_epi32(s, s);
        return _mm_cvtsi128_si32(s) + dot_i8_scalar(a + i, b + i, dim - i);
    }
#endif
    return dot_i8_scalar(a, b, dim);
}

/* ---------------------------------------------------------------------------
 * Construction
 * ------------------------------------------------------------------------ */

HnswIndex::HnswIndex(HnswConfig config, Metric metric)
    : config_(config), metric_(metric), quant_(config.quantization), rng_state_(config.seed) {
    if (config_.M < 2) config_.M = 2;
    if (config_.Mmax0 < config_.M) config_.Mmax0 = config_.M;
    if (config_.ef_construction < 1) config_.ef_construction = 1;
    if (config_.ef_search < 1) config_.ef_search = 1;
}

void HnswIndex::clear() {
    dim_         = 0;
    nodes_.clear();
    data_.clear();
    qdata_.clear();
    scales_.clear();
    qnorms_.clear();
    id_to_node_.clear();
    entry_       = 0xFFFFFFFFu;
    max_level_   = -1;
    alive_count_ = 0;
    rng_state_   = config_.seed;
}

float HnswIndex::distance(const float* a, const float* b, size_t dim) const noexcept {
    return metric_ == Metric::Cosine ? cosine_avx2(a, b, dim) : l2_sq_avx2(a, b, dim);
}

void HnswIndex::quantize_vec(const float* v, int8_t* out, float& scale,
                             uint64_t& norm) const noexcept {
    float amax = 0.0f;
    for (size_t i = 0; i < dim_; ++i) amax = std::max(amax, std::fabs(v[i]));
    if (amax <= 0.0f) {
        scale = 0.0f;
        norm  = 0;
        std::fill(out, out + dim_, int8_t{0});
        return;
    }
    /* Start from the max-abs bound, then refine the scale by least squares
     * (two fixed-point iterations): s = sum(v*q) / sum(q*q). Deterministic and
     * strictly no worse in squared reconstruction error at each step. */
    double s = static_cast<double>(amax) / 127.0;
    for (int iter = 0; iter < 2; ++iter) {
        double vq = 0.0;
        double qq = 0.0;
        for (size_t i = 0; i < dim_; ++i) {
            long q = std::lround(static_cast<double>(v[i]) / s);
            if (q > 127) q = 127;
            if (q < -127) q = -127;
            vq += static_cast<double>(v[i]) * static_cast<double>(q);
            qq += static_cast<double>(q) * static_cast<double>(q);
        }
        if (qq <= 0.0) break;
        s = vq / qq;
        if (s <= 0.0) s = static_cast<double>(amax) / 127.0;
    }
    scale            = static_cast<float>(s);
    const double inv = 1.0 / s;
    uint64_t     sq  = 0;
    for (size_t i = 0; i < dim_; ++i) {
        long q = std::lround(static_cast<double>(v[i]) * inv);
        if (q > 127) q = 127;
        if (q < -127) q = -127;
        out[i] = static_cast<int8_t>(q);
        sq += static_cast<uint64_t>(q * q);
    }
    norm = sq;
}

/* Node-to-node distance: FP32 kernels, or the integer dot product plus the two
 * cached code norms and per-vector scales in Int8 mode. */
float HnswIndex::distance_nodes(uint32_t a, uint32_t b) const noexcept {
    if (quant_ == Quantization::None) return distance(node_vec(a), node_vec(b), dim_);
    const int32_t dot = dot_i8_avx2(node_qvec(a), node_qvec(b), dim_);
    const double  na  = static_cast<double>(qnorms_[a]);
    const double  nb  = static_cast<double>(qnorms_[b]);
    if (metric_ == Metric::Cosine) {
        if (na <= 0.0 || nb <= 0.0) return 1.0f;
        return static_cast<float>(1.0 - static_cast<double>(dot) / std::sqrt(na * nb));
    }
    const double sa = static_cast<double>(scales_[a]);
    const double sb = static_cast<double>(scales_[b]);
    const double d  = sa * sa * na + sb * sb * nb - 2.0 * sa * sb * static_cast<double>(dot);
    return static_cast<float>(d > 0.0 ? d : 0.0);
}

/* Query-to-node distance. In Int8 mode the query was quantized once by the
 * caller, so this is allocation-free and does no per-node re-quantization. */
float HnswIndex::distance_query(const QueryRef& q, uint32_t node) const noexcept {
    if (quant_ == Quantization::None) return distance(q.f, node_vec(node), dim_);
    const int32_t dot = dot_i8_avx2(q.q8, node_qvec(node), dim_);
    const double  nq  = static_cast<double>(q.norm);
    const double  na  = static_cast<double>(qnorms_[node]);
    if (metric_ == Metric::Cosine) {
        if (nq <= 0.0 || na <= 0.0) return 1.0f;
        return static_cast<float>(1.0 - static_cast<double>(dot) / std::sqrt(nq * na));
    }
    const double sq = static_cast<double>(q.scale);
    const double sa = static_cast<double>(scales_[node]);
    const double d  = sq * sq * nq + sa * sa * na - 2.0 * sq * sa * static_cast<double>(dot);
    return static_cast<float>(d > 0.0 ? d : 0.0);
}

uint32_t HnswIndex::random_level() {
    const double u = std::max(1e-12, static_cast<double>(splitmix_next(rng_state_) >> 11) *
                                        (1.0 / 9007199254740992.0));
    const double mL  = 1.0 / std::log(static_cast<double>(config_.M));
    double       lvl = std::floor(-std::log(u) * mL);
    if (lvl < 0.0) lvl = 0.0;
    if (lvl > 32.0) lvl = 32.0;
    return static_cast<uint32_t>(lvl);
}

std::vector<uint32_t>
HnswIndex::select_neighbors(std::vector<std::pair<float, uint32_t>> scored,
                            size_t max_links) const {
    std::sort(scored.begin(), scored.end(), [this](const auto& x, const auto& y) {
        if (x.first != y.first) return x.first < y.first;
        return nodes_[x.second].id < nodes_[y.second].id;
    });

    std::vector<uint32_t> selected;
    selected.reserve(std::min(max_links, scored.size()));
    // Diversified heuristic: keep e only if it is closer to the base than to
    // every already-selected neighbour (the classic HNSW selection rule).
    for (const auto& s : scored) {
        if (selected.size() >= max_links) break;
        const float d       = s.first;
        bool        diverse = true;
        for (uint32_t r : selected) {
            if (distance_nodes(s.second, r) < d) {
                diverse = false;
                break;
            }
        }
        if (diverse) selected.push_back(s.second);
    }
    // Backfill with the nearest rejected candidates so connectivity is never
    // left thinner than the budget allows.
    if (selected.size() < max_links) {
        for (const auto& s : scored) {
            if (selected.size() >= max_links) break;
            if (std::find(selected.begin(), selected.end(), s.second) != selected.end()) continue;
            selected.push_back(s.second);
        }
    }
    return selected;
}

void HnswIndex::prune(uint32_t node, uint32_t level, size_t max_links) {
    auto& links = nodes_[node].links[level];
    if (links.size() <= max_links) return;

    std::vector<std::pair<float, uint32_t>> scored;
    scored.reserve(links.size());
    for (uint32_t nb : links) scored.emplace_back(distance_nodes(node, nb), nb);
    links = select_neighbors(std::move(scored), max_links);
}

std::vector<std::pair<float, uint32_t>>
HnswIndex::search_layer(const QueryRef& q, uint32_t entry, size_t ef, uint32_t level) const {
    using P = std::pair<float, uint32_t>;
    std::vector<uint8_t> visited(nodes_.size(), 0);
    std::priority_queue<P, std::vector<P>, std::greater<P>> candidates;
    std::priority_queue<P>                                  results;

    const float d0 = distance_query(q, entry);
    visited[entry] = 1;
    candidates.emplace(d0, entry);
    results.emplace(d0, entry);

    while (!candidates.empty()) {
        const auto [cd, cn] = candidates.top();
        if (results.size() >= ef && cd > results.top().first) break;
        candidates.pop();
        for (uint32_t nb : nodes_[cn].links[level]) {
            if (visited[nb]) continue;
            visited[nb]        = 1;
            const float d      = distance_query(q, nb);
            if (results.size() < ef || d < results.top().first) {
                candidates.emplace(d, nb);
                results.emplace(d, nb);
                if (results.size() > ef) results.pop();
            }
        }
    }

    std::vector<P> out;
    out.reserve(results.size());
    while (!results.empty()) {
        out.push_back(results.top());
        results.pop();
    }
    return out;
}

/* Allocation-free search_layer: the same algorithm as above, but the visited
 * bitmap and both heaps live in caller-owned scratch and are only cleared (not
 * freed) between calls. Requires scratch.visited to cover every node and the
 * heap buffers to have capacity for at most nodes_.size() live entries (every
 * node is pushed at most once). */
void HnswIndex::search_layer_scratch(const QueryRef& q, uint32_t entry, size_t ef, uint32_t level,
                                    HnswSearchScratch& scratch) const {
    std::fill(scratch.visited.begin(), scratch.visited.begin() + nodes_.size(), 0);
    auto& cand = scratch.candidates;
    auto& res  = scratch.results;
    cand.clear();
    res.clear();

    const float d0   = distance_query(q, entry);
    scratch.visited[entry] = 1;
    cand.emplace_back(d0, entry);
    std::push_heap(cand.begin(), cand.end(), std::greater<>{}); // min-heap
    res.emplace_back(d0, entry);
    std::push_heap(res.begin(), res.end(), std::less<>{}); // max-heap

    while (!cand.empty()) {
        const auto [cd, cn] = cand.front();
        if (res.size() >= ef && cd > res.front().first) break;
        std::pop_heap(cand.begin(), cand.end(), std::greater<>{});
        cand.pop_back();
        for (uint32_t nb : nodes_[cn].links[level]) {
            if (scratch.visited[nb]) continue;
            scratch.visited[nb] = 1;
            const float d       = distance_query(q, nb);
            if (res.size() < ef || d < res.front().first) {
                cand.emplace_back(d, nb);
                std::push_heap(cand.begin(), cand.end(), std::greater<>{});
                res.emplace_back(d, nb);
                std::push_heap(res.begin(), res.end(), std::less<>{});
                if (res.size() > ef) {
                    std::pop_heap(res.begin(), res.end(), std::less<>{});
                    res.pop_back();
                }
            }
        }
    }
}

void HnswIndex::insert(uint32_t id, const float* vec, size_t dim) {
    if (vec == nullptr || dim == 0) {
        throw std::invalid_argument("HnswIndex::insert: null or empty vector");
    }
    if (dim_ == 0) {
        dim_ = dim;
    } else if (dim != dim_) {
        throw std::invalid_argument("HnswIndex::insert: dimension mismatch");
    }

    const bool int8 = quant_ == Quantization::Int8;

    const auto existing = id_to_node_.find(id);
    if (existing != id_to_node_.end()) {
        const uint32_t      node = existing->second;
        const std::ptrdiff_t off = static_cast<std::ptrdiff_t>(static_cast<size_t>(node) * dim_);
        if (int8) {
            float    scale = 0.0f;
            uint64_t norm  = 0;
            quantize_vec(vec, qdata_.data() + off, scale, norm);
            scales_[node] = scale;
            qnorms_[node] = norm;
        } else {
            std::copy(vec, vec + dim, data_.begin() + off);
        }
        return;
    }

    const uint32_t node  = static_cast<uint32_t>(nodes_.size());
    const uint32_t level = random_level();

    nodes_.emplace_back();
    Node& n    = nodes_.back();
    n.id       = id;
    n.level    = level;
    n.alive    = true;
    n.links.resize(static_cast<size_t>(level) + 1);

    /* Prepare the query once: FP32 aliases `vec`, Int8 quantizes it into a
     * local buffer that stays valid for the whole insertion. */
    QueryRef qr;
    qr.f = vec;
    std::vector<int8_t> qbuf;
    if (int8) {
        qbuf.resize(dim);
        float    scale = 0.0f;
        uint64_t norm  = 0;
        quantize_vec(vec, qbuf.data(), scale, norm);
        qr.q8    = qbuf.data();
        qr.scale = scale;
        qr.norm  = norm;
        qdata_.insert(qdata_.end(), qbuf.begin(), qbuf.end());
        scales_.push_back(scale);
        qnorms_.push_back(norm);
    } else {
        data_.insert(data_.end(), vec, vec + dim);
    }
    id_to_node_.emplace(id, node);
    ++alive_count_;

    if (entry_ == 0xFFFFFFFFu) {
        entry_     = node;
        max_level_ = static_cast<int>(level);
        return;
    }

    uint32_t  ep  = entry_;
    const int top = max_level_;
    if (static_cast<int>(level) < top) {
        for (int l = top; l > static_cast<int>(level); --l) {
            bool improved = true;
            while (improved) {
                improved      = false;
                float best    = distance_query(qr, ep);
                for (uint32_t nb : nodes_[ep].links[static_cast<size_t>(l)]) {
                    const float d = distance_query(qr, nb);
                    if (d < best) {
                        best     = d;
                        ep       = nb;
                        improved = true;
                    }
                }
            }
        }
    }

    const int start = std::min<int>(static_cast<int>(level), top);
    for (int l = start; l >= 0; --l) {
        auto cand = search_layer(qr, ep, config_.ef_construction, static_cast<uint32_t>(l));
        const size_t max_links =
            l == 0 ? std::max(config_.Mmax0, config_.M) : config_.M;
        const auto selected = select_neighbors(std::move(cand), max_links);

        auto& nlinks = nodes_[node].links[static_cast<size_t>(l)];
        for (uint32_t nb : selected) {
            nlinks.push_back(nb);
            // Bidirectional link repair: every forward edge gets its back-link,
            // and the neighbour prunes its own list (never the new node's).
            auto& lnb = nodes_[nb].links[static_cast<size_t>(l)];
            if (std::find(lnb.begin(), lnb.end(), node) == lnb.end()) {
                lnb.push_back(node);
                if (lnb.size() > max_links) prune(nb, static_cast<uint32_t>(l), max_links);
            }
        }
        if (!selected.empty()) ep = selected.front();
    }

    if (static_cast<int>(level) > max_level_) {
        max_level_ = static_cast<int>(level);
        entry_     = node;
    }
}

/* ---------------------------------------------------------------------------
 * Search / removal
 * ------------------------------------------------------------------------ */

std::vector<std::pair<uint32_t, float>>
HnswIndex::search(const float* q, size_t dim, size_t k, size_t ef) const {
    if (q == nullptr || nodes_.empty() || k == 0) return {};
    if (dim != dim_) {
        throw std::invalid_argument("HnswIndex::search: dimension mismatch");
    }

    size_t ef_eff = ef == 0 ? config_.ef_search : ef;
    if (ef_eff < k) ef_eff = k;

    QueryRef qr;
    qr.f = q;
    std::vector<int8_t> qbuf; // vector overload is documented as allocating
    if (quant_ == Quantization::Int8) {
        qbuf.resize(dim_);
        quantize_vec(q, qbuf.data(), qr.scale, qr.norm);
        qr.q8 = qbuf.data();
    }

    uint32_t ep   = entry_;
    float    best = distance_query(qr, ep);
    for (int l = max_level_; l > 0; --l) {
        bool improved = true;
        while (improved) {
            improved = false;
            for (uint32_t nb : nodes_[ep].links[static_cast<size_t>(l)]) {
                const float d = distance_query(qr, nb);
                if (d < best) {
                    best     = d;
                    ep       = nb;
                    improved = true;
                }
            }
        }
    }

    auto cand = search_layer(qr, ep, ef_eff, 0);
    std::vector<std::pair<uint32_t, float>> out;
    out.reserve(cand.size());
    for (const auto& c : cand) {
        const Node& n = nodes_[c.second];
        if (n.alive) out.emplace_back(n.id, c.first);
    }
    std::sort(out.begin(), out.end(), [](const auto& x, const auto& y) {
        if (x.second != y.second) return x.second < y.second;
        return x.first < y.first;
    });
    if (out.size() > k) out.resize(k);
    return out;
}

void HnswIndex::prepare(HnswSearchScratch& scratch) const {
    scratch.visited.resize(nodes_.size());
    scratch.candidates.clear();
    scratch.results.clear();
    scratch.out.clear();
    /* n is a hard upper bound: each node is visited and pushed at most once,
     * the result heap is capped at ef <= n, and out holds at most ef entries
     * before truncation to k. */
    scratch.candidates.reserve(nodes_.size());
    scratch.results.reserve(nodes_.size());
    scratch.out.reserve(nodes_.size());
    scratch.q8.resize(dim_);
}

std::span<const std::pair<uint32_t, float>>
HnswIndex::search(const float* q, size_t dim, size_t k, size_t ef,
                  HnswSearchScratch& scratch) const {
    scratch.out.clear();
    if (q == nullptr || nodes_.empty() || k == 0) return {};
    if (dim != dim_) {
        throw std::invalid_argument("HnswIndex::search: dimension mismatch");
    }

    /* Steady state after prepare(): these are no-ops. They only allocate if the
     * index grew (or was never prepared), which the header documents. */
    size_t ef_eff = ef == 0 ? config_.ef_search : ef;
    if (ef_eff < k) ef_eff = k;

    if (scratch.visited.size() < nodes_.size()) scratch.visited.resize(nodes_.size());
    if (scratch.candidates.capacity() < nodes_.size()) {
        scratch.candidates.reserve(nodes_.size());
    }
    if (scratch.results.capacity() < nodes_.size()) scratch.results.reserve(nodes_.size());
    const size_t out_bound = std::min(nodes_.size(), ef_eff);
    if (scratch.out.capacity() < out_bound) scratch.out.reserve(out_bound);

    QueryRef qr;
    qr.f = q;
    if (quant_ == Quantization::Int8) {
        if (scratch.q8.size() < dim_) scratch.q8.resize(dim_);
        quantize_vec(q, scratch.q8.data(), qr.scale, qr.norm);
        qr.q8 = scratch.q8.data();
    }

    uint32_t ep   = entry_;
    float    best = distance_query(qr, ep);
    for (int l = max_level_; l > 0; --l) {
        bool improved = true;
        while (improved) {
            improved = false;
            for (uint32_t nb : nodes_[ep].links[static_cast<size_t>(l)]) {
                const float d = distance_query(qr, nb);
                if (d < best) {
                    best     = d;
                    ep       = nb;
                    improved = true;
                }
            }
        }
    }

    search_layer_scratch(qr, ep, ef_eff, 0, scratch);
    for (const auto& c : scratch.results) {
        const Node& n = nodes_[c.second];
        if (n.alive) scratch.out.emplace_back(n.id, c.first);
    }
    std::sort(scratch.out.begin(), scratch.out.end(), [](const auto& x, const auto& y) {
        if (x.second != y.second) return x.second < y.second;
        return x.first < y.first;
    });
    if (scratch.out.size() > k) scratch.out.resize(k);
    return std::span<const std::pair<uint32_t, float>>(scratch.out.data(), scratch.out.size());
}

/* Real excision with neighbour-link repair. The victim is deleted from every
 * surviving adjacency list; each orphan is reconnected to the victim's
 * surviving neighbours (nearest first, bounded by the level capacity), and an
 * orphan left with no links is attached to its nearest live peer. Node index
 * order plus the id tie-break make the whole repair deterministic. */
bool HnswIndex::remove(uint32_t id) {
    const auto it = id_to_node_.find(id);
    if (it == id_to_node_.end()) return false;
    const uint32_t victim = it->second;
    if (!nodes_[victim].alive) return false;

    const int                               vlevel = static_cast<int>(nodes_[victim].level);
    const std::vector<std::vector<uint32_t>> vlinks = nodes_[victim].links;

    for (int l = 0; l <= vlevel; ++l) {
        const size_t cap = l == 0 ? std::max(config_.Mmax0, config_.M) : config_.M;

        /* The victim's surviving neighbours at this level, in link order. */
        std::vector<uint32_t> vnbrs;
        for (uint32_t nb : vlinks[static_cast<size_t>(l)]) {
            if (nb == victim || nb >= nodes_.size()) continue;
            if (!nodes_[nb].alive) continue;
            if (static_cast<int>(nodes_[nb].level) < l) continue;
            if (std::find(vnbrs.begin(), vnbrs.end(), nb) == vnbrs.end()) vnbrs.push_back(nb);
        }

        for (uint32_t u = 0; u < nodes_.size(); ++u) {
            if (u == victim || !nodes_[u].alive) continue;
            if (static_cast<int>(nodes_[u].level) < l) continue;
            auto&      adj = nodes_[u].links[static_cast<size_t>(l)];
            const auto pos = std::find(adj.begin(), adj.end(), victim);
            if (pos == adj.end()) continue;
            adj.erase(pos);

            std::vector<std::pair<float, uint32_t>> cand;
            for (uint32_t c : vnbrs) {
                if (c == u) continue;
                if (std::find(adj.begin(), adj.end(), c) != adj.end()) continue;
                cand.emplace_back(distance_nodes(u, c), c);
            }
            std::sort(cand.begin(), cand.end(), [this](const auto& x, const auto& y) {
                if (x.first != y.first) return x.first < y.first;
                return nodes_[x.second].id < nodes_[y.second].id;
            });
            for (const auto& [dist, c] : cand) {
                (void)dist;
                if (adj.size() >= cap) break;
                adj.push_back(c);
                auto& back = nodes_[c].links[static_cast<size_t>(l)];
                if (back.size() < cap &&
                    std::find(back.begin(), back.end(), u) == back.end()) {
                    back.push_back(u);
                }
            }

            /* If the victim was the orphan's only link, attach it to its
             * nearest live peer at this level so the graph cannot fragment. */
            if (adj.empty() && alive_count_ > 1) {
                uint32_t best    = 0xFFFFFFFFu;
                float    best_d  = std::numeric_limits<float>::infinity();
                for (uint32_t c = 0; c < nodes_.size(); ++c) {
                    if (c == u || c == victim || !nodes_[c].alive) continue;
                    if (static_cast<int>(nodes_[c].level) < l) continue;
                    const float d = distance_nodes(u, c);
                    if (d < best_d ||
                        (d == best_d && best != 0xFFFFFFFFu && nodes_[c].id < nodes_[best].id)) {
                        best_d = d;
                        best   = c;
                    }
                }
                if (best != 0xFFFFFFFFu) {
                    adj.push_back(best);
                    auto& back = nodes_[best].links[static_cast<size_t>(l)];
                    if (back.size() < cap &&
                        std::find(back.begin(), back.end(), u) == back.end()) {
                        back.push_back(u);
                    }
                }
            }
        }
    }

    nodes_[victim].alive = false;
    /* Keep the per-level vectors sized (the persistence format writes one list
     * per level) but empty, so the node is no longer a routing hop. */
    for (auto& l : nodes_[victim].links) l.clear();
    id_to_node_.erase(it);
    --alive_count_;

    if (entry_ == victim) {
        entry_     = 0xFFFFFFFFu;
        max_level_ = -1;
        for (uint32_t u = 0; u < nodes_.size(); ++u) {
            if (!nodes_[u].alive) continue;
            const int ul = static_cast<int>(nodes_[u].level);
            if (entry_ == 0xFFFFFFFFu || ul > max_level_ ||
                (ul == max_level_ && u < entry_)) {
                entry_     = u;
                max_level_ = ul;
            }
        }
    }
    return true;
}

size_t HnswIndex::size() const noexcept { return alive_count_; }

bool HnswIndex::contains(uint32_t id) const noexcept {
    const auto it = id_to_node_.find(id);
    return it != id_to_node_.end() && nodes_[it->second].alive;
}

size_t HnswIndex::memory_bytes() const noexcept {
    size_t bytes = sizeof(HnswIndex);
    bytes += nodes_.capacity() * sizeof(Node);
    bytes += data_.capacity() * sizeof(float);
    bytes += qdata_.capacity() * sizeof(int8_t);
    bytes += scales_.capacity() * sizeof(float);
    bytes += qnorms_.capacity() * sizeof(uint64_t);
    for (const Node& n : nodes_) {
        bytes += n.links.capacity() * sizeof(std::vector<uint32_t>);
        for (const auto& l : n.links) bytes += l.capacity() * sizeof(uint32_t);
    }
    bytes += id_to_node_.bucket_count() * sizeof(void*);
    bytes += id_to_node_.size() * (sizeof(std::pair<const uint32_t, uint32_t>) + sizeof(void*));
    return bytes;
}

/* ---------------------------------------------------------------------------
 * Persistence
 * ------------------------------------------------------------------------ */

bool HnswIndex::save(const std::string& path) const {
    std::ofstream os(path, std::ios::binary | std::ios::trunc);
    if (!os) return false;

    const bool int8 = quant_ == Quantization::Int8;
    // Version 1 is the original FP32 layout (unchanged). Version 2 carries the
    // int8 payload instead of the float payload.
    write_pod(os, kHnswMagic);
    write_pod(os, int8 ? kHnswVersionInt8 : kHnswVersion);
    write_pod(os, static_cast<uint64_t>(dim_));
    write_pod(os, static_cast<uint8_t>(metric_));
    write_pod(os, static_cast<uint64_t>(config_.M));
    write_pod(os, static_cast<uint64_t>(config_.Mmax0));
    write_pod(os, static_cast<uint64_t>(config_.ef_construction));
    write_pod(os, static_cast<uint64_t>(config_.ef_search));
    write_pod(os, config_.seed);
    write_pod(os, rng_state_);
    write_pod(os, entry_);
    write_pod(os, static_cast<int32_t>(max_level_));
    write_pod(os, static_cast<uint64_t>(nodes_.size()));
    write_pod(os, static_cast<uint64_t>(alive_count_));

    for (const Node& n : nodes_) {
        write_pod(os, n.id);
        write_pod(os, n.level);
        write_pod(os, static_cast<uint8_t>(n.alive ? 1 : 0));
        for (const auto& l : n.links) {
            write_pod(os, static_cast<uint64_t>(l.size()));
            for (uint32_t nb : l) write_pod(os, nb);
        }
    }
    if (int8) {
        for (float s : scales_) write_pod(os, s);
        for (uint64_t nn : qnorms_) write_pod(os, nn);
        if (!qdata_.empty()) {
            os.write(reinterpret_cast<const char*>(qdata_.data()),
                     static_cast<std::streamsize>(qdata_.size() * sizeof(int8_t)));
        }
    } else if (!data_.empty()) {
        os.write(reinterpret_cast<const char*>(data_.data()),
                 static_cast<std::streamsize>(data_.size() * sizeof(float)));
    }
    return static_cast<bool>(os);
}

bool HnswIndex::load(const std::string& path) {
    std::ifstream is(path, std::ios::binary);
    if (!is) return false;

    uint32_t magic = 0, version = 0;
    if (!read_pod(is, magic) || !read_pod(is, version)) return false;
    if (magic != kHnswMagic || (version != kHnswVersion && version != kHnswVersionInt8)) {
        return false;
    }
    const bool int8 = version == kHnswVersionInt8;

    uint64_t dim64 = 0, count64 = 0, alive64 = 0;
    uint8_t  metric8 = 0;
    uint64_t m = 0, mmax0 = 0, efc = 0, efs = 0, seed = 0, rng = 0;
    uint32_t entry = 0;
    int32_t  max_level = -1;
    if (!read_pod(is, dim64) || !read_pod(is, metric8) || !read_pod(is, m) ||
        !read_pod(is, mmax0) || !read_pod(is, efc) || !read_pod(is, efs) ||
        !read_pod(is, seed) || !read_pod(is, rng) || !read_pod(is, entry) ||
        !read_pod(is, max_level) || !read_pod(is, count64) || !read_pod(is, alive64)) {
        return false;
    }
    if (dim64 == 0 || dim64 > (1u << 20) || count64 > (1u << 28) ||
        metric8 > static_cast<uint8_t>(Metric::Cosine)) {
        return false;
    }

    std::vector<Node> nodes;
    nodes.reserve(static_cast<size_t>(count64));
    for (uint64_t i = 0; i < count64; ++i) {
        Node n;
        uint8_t alive8 = 0;
        if (!read_pod(is, n.id) || !read_pod(is, n.level) || !read_pod(is, alive8)) return false;
        if (n.level > 64) return false;
        n.alive = alive8 != 0;
        n.links.resize(static_cast<size_t>(n.level) + 1);
        for (auto& l : n.links) {
            uint64_t nlinks = 0;
            if (!read_pod(is, nlinks) || nlinks > count64) return false;
            l.resize(static_cast<size_t>(nlinks));
            for (uint32_t& nb : l) {
                if (!read_pod(is, nb) || nb >= count64) return false;
            }
        }
        nodes.push_back(std::move(n));
    }

    std::vector<float>    data;
    std::vector<int8_t>   qdata;
    std::vector<float>    scales;
    std::vector<uint64_t> qnorms;
    if (int8) {
        scales.resize(static_cast<size_t>(count64));
        qnorms.resize(static_cast<size_t>(count64));
        qdata.resize(static_cast<size_t>(count64 * dim64));
        for (float& s : scales) {
            if (!read_pod(is, s)) return false;
        }
        for (uint64_t& nn : qnorms) {
            if (!read_pod(is, nn)) return false;
        }
        if (!qdata.empty()) {
            is.read(reinterpret_cast<char*>(qdata.data()),
                    static_cast<std::streamsize>(qdata.size() * sizeof(int8_t)));
            if (!is) return false;
        }
    } else {
        data.resize(static_cast<size_t>(count64 * dim64));
        if (!data.empty()) {
            is.read(reinterpret_cast<char*>(data.data()),
                    static_cast<std::streamsize>(data.size() * sizeof(float)));
            if (!is) return false;
        }
    }
    if (count64 > 0 && alive64 > 0 && entry >= count64) return false;

    std::unordered_map<uint32_t, uint32_t> id_map;
    id_map.reserve(nodes.size());
    // A real deletion leaves a dead node behind but erases its id mapping, so
    // only live nodes are re-indexed on load.
    for (uint32_t i = 0; i < nodes.size(); ++i) {
        if (nodes[i].alive) id_map.emplace(nodes[i].id, i);
    }

    HnswConfig cfg;
    cfg.M               = static_cast<size_t>(m);
    cfg.Mmax0           = static_cast<size_t>(mmax0);
    cfg.ef_construction = static_cast<size_t>(efc);
    cfg.ef_search       = static_cast<size_t>(efs);
    cfg.seed            = seed;
    cfg.quantization    = int8 ? Quantization::Int8 : Quantization::None;
    if (cfg.M < 2) cfg.M = 2;

    config_      = cfg;
    metric_      = static_cast<Metric>(metric8);
    quant_       = cfg.quantization;
    dim_         = static_cast<size_t>(dim64);
    nodes_       = std::move(nodes);
    data_        = std::move(data);
    qdata_       = std::move(qdata);
    scales_      = std::move(scales);
    qnorms_      = std::move(qnorms);
    id_to_node_  = std::move(id_map);
    entry_       = entry;
    max_level_   = max_level;
    alive_count_ = static_cast<size_t>(alive64);
    rng_state_   = rng;
    return true;
}

} // namespace cyber::ann
