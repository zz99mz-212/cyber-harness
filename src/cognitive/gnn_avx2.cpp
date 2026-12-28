/* Plan 30 L7.5a: the TU baseline is the scalar reference. The library headers
 * are parsed with the AVX baseline switched off, so every `always_inline`
 * helper they define (std::array::data(), std::atomic::fetch_add(), ...) is a
 * legal callee for both a baseline function and an AVX2-target function (a
 * lower-ISA callee may inline into a higher-ISA caller, never the reverse).
 * <immintrin.h> is included after the pop because the intrinsic wrappers need
 * the real AVX2 baseline. The global -mavx2 -mfma flags stay in the Makefile
 * until the fleet drains; CYBER_GNN_BASE pins the scalar functions explicitly
 * so this TU is already correct without them. */
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC push_options
#pragma GCC target("no-avx,no-avx2,no-fma")
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <numeric>
#include <queue>
#include <string>

namespace {
/* libstdc++ marks these members `always_inline`, so GCC refuses to inline an
 * AVX2-instantiated copy into a baseline-target function. ODR-using them here,
 * while the AVX baseline is off, locks their instantiation to the baseline
 * options before the project headers use the same types under -mavx2. */
[[maybe_unused]] void ymm_audit_baseline_instantiations(std::array<int32_t, 16>& a16,
                                       std::array<int32_t, 256>& a256,
                                       std::array<int32_t, 8>& a8,
                                       std::atomic<uint64_t>& counter) noexcept {
    (void)a16.data();
    (void)a256.data();
    (void)a8.data();
    (void)counter.fetch_add(1, std::memory_order_relaxed);
    (void)counter.load(std::memory_order_relaxed);
}
} // namespace
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif

#include "cyber/cognitive.hpp"

#include "cyber/hardware.hpp"

#if defined(__GNUC__) || defined(__clang__)
#include <cpuid.h>
#endif
#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

/* Plan 30 L7.5: per-function ISA dispatch. Each AVX2 kernel carries its own
 * target attribute, so this TU stays baseline-safe when the global -mavx2 flag
 * is removed from the build. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_GNN_AVX2 __attribute__((target("avx2,fma")))
#if defined(__GNUC__) && !defined(__clang__)
#define CYBER_GNN_BASE __attribute__((target("no-avx,no-avx2,no-fma")))
#else
#define CYBER_GNN_BASE
#endif
#else
#define CYBER_GNN_AVX2
#define CYBER_GNN_BASE
#endif

namespace cyber::cognitive {

namespace {

std::atomic<uint64_t> g_scalar_calls{0};
std::atomic<uint64_t> g_avx2_calls{0};
std::atomic<uint64_t> g_avx2_fallback_calls{0};

CYBER_GNN_BASE inline void note_scalar_call() noexcept {
    g_scalar_calls.fetch_add(1, std::memory_order_relaxed);
}
CYBER_GNN_BASE inline void note_avx2_call() noexcept {
    g_avx2_calls.fetch_add(1, std::memory_order_relaxed);
}
CYBER_GNN_BASE inline void note_avx2_fallback() noexcept {
    g_avx2_fallback_calls.fetch_add(1, std::memory_order_relaxed);
}

/* The ISA rung is selected exactly once per process from the attested
 * hardware (std::call_once + hardware::select_dispatch_rung). The
 * CYBER_ISA_RUNG=scalar override exists only so tests can exercise the scalar
 * fallback on a machine that has AVX2; it can never force a rung *up*. */
CYBER_GNN_BASE bool isa_rung_forced_scalar() noexcept {
    const char* forced = std::getenv("CYBER_ISA_RUNG");
    return forced != nullptr && std::strcmp(forced, "scalar") == 0;
}

CYBER_GNN_BASE bool avx2_rung_enabled() noexcept {
    static std::once_flag once;
    static bool enabled = false;
    std::call_once(once, [] {
        if (isa_rung_forced_scalar()) {
            enabled = false;
            return;
        }
        /* Runtime attestation is the gate: CPUID says the host *can* run AVX2,
         * avx2_attested() also proves the OS saved YMM state (XCR0). A host
         * that fails attestation must take the scalar reference. */
        if (!avx2_attested()) {
            enabled = false;
            return;
        }
        const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
        enabled = cyber::hardware::select_dispatch_rung(caps) >= cyber::hardware::IsaRung::Avx2;
    });
    return enabled;
}

CYBER_GNN_BASE inline uint64_t read_xcr0() noexcept {
#if defined(__GNUC__) || defined(__clang__)
    uint32_t eax = 0, edx = 0;
    __asm__ __volatile__("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return (static_cast<uint64_t>(edx) << 32) | static_cast<uint64_t>(eax);
#else
    return 0;
#endif
}

CYBER_GNN_BASE inline int32_t clamp_q16(int64_t v) noexcept {
    constexpr int64_t kMax = 16LL * kOneQ16;
    constexpr int64_t kMin = -16LL * kOneQ16;
    if (v > kMax) return static_cast<int32_t>(kMax);
    if (v < kMin) return static_cast<int32_t>(kMin);
    return static_cast<int32_t>(v);
}

CYBER_GNN_BASE inline int32_t mul_q16_scalar(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>((static_cast<int64_t>(a) * static_cast<int64_t>(b)) >> 16);
}

/* Exact arithmetic right shift by 16 on 4x int64_t lanes in AVX2 (bit-identical to C++ int64_t >> 16) */
CYBER_GNN_AVX2 inline __m256i srai64_16_avx2(__m256i v) noexcept {
    __m256i zero = _mm256_setzero_si256();
    __m256i neg  = _mm256_cmpgt_epi64(zero, v);
    __m256i lo   = _mm256_srli_epi64(v, 16);
    __m256i hi   = _mm256_slli_epi64(neg, 48);
    return _mm256_or_si256(lo, hi);
}

/* Exact Q16 dot product over len elements (bit-identical to scalar loop) */
CYBER_GNN_AVX2 inline int64_t dot_q16_avx2(const int32_t* a, const int32_t* b, uint32_t len) noexcept {
    __m256i acc = _mm256_setzero_si256();
    uint32_t i = 0;
    for (; i + 4 <= len; i += 4) {
        __m128i va128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(a + i));
        __m128i vb128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + i));
        __m256i va64  = _mm256_cvtepi32_epi64(va128);
        __m256i vb64  = _mm256_cvtepi32_epi64(vb128);
        __m256i prod  = _mm256_mul_epi32(va64, vb64);
        __m256i q16   = srai64_16_avx2(prod);
        acc = _mm256_add_epi64(acc, q16);
    }
    alignas(32) int64_t lanes[4];
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), acc);
    int64_t sum = lanes[0] + lanes[1] + lanes[2] + lanes[3];
    for (; i < len; ++i) {
        sum += (static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[i])) >> 16;
    }
    return sum;
}

CYBER_GNN_BASE inline int64_t dot_q16_scalar(const int32_t* a, const int32_t* b, uint32_t len) noexcept {
    int64_t sum = 0;
    for (uint32_t i = 0; i < len; ++i) {
        sum += (static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[i])) >> 16;
    }
    return sum;
}

/* Exact 8-lane Q16 multiply: (int64_t)a[i] * b[i] >> 16, matching the scalar
 * definition bit-for-bit (including arithmetic shift of negative products). */
CYBER_GNN_AVX2 inline __m256i mul_q16_avx2_8(__m256i va, __m256i vb) noexcept {
    __m256i even = srai64_16_avx2(_mm256_mul_epi32(va, vb));
    __m256i odd  = srai64_16_avx2(_mm256_mul_epi32(_mm256_srli_epi64(va, 32),
                                                  _mm256_srli_epi64(vb, 32)));
    return _mm256_blend_epi32(even, _mm256_slli_epi64(odd, 32), 0xAA);
}

/* SplitMix64 deterministic weight initializer */
CYBER_GNN_BASE uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

CYBER_GNN_BASE int32_t q16_relu(int32_t x) noexcept {
    return x > 0 ? x : (x >> 3); // leaky ReLU in pure integer arithmetic
}

/* Neighbour aggregation is a segmented reduction. To make it independent of
 * CSR storage order (ingestion order, worker partitioning), each node's
 * incident edges are visited in a canonical order: (target node, family,
 * direction, storage index). The permutation is built once per forward call. */
CYBER_GNN_BASE __attribute__((noinline)) void build_sorted_edge_order(
    const CsrGraphView& graph, std::vector<uint32_t>& order) {
    const uint32_t edges = static_cast<uint32_t>(graph.col_indices.size());
    order.resize(edges);
    std::iota(order.begin(), order.end(), 0u);
    for (uint32_t u = 0; u + 1 < graph.row_offsets.size(); ++u) {
        const uint32_t beg = std::min(graph.row_offsets[u], edges);
        const uint32_t end = std::min(graph.row_offsets[u + 1], edges);
        if (beg >= end) continue;
        std::sort(order.begin() + beg, order.begin() + end, [&](uint32_t a, uint32_t b) {
            const uint32_t va = graph.col_indices[a];
            const uint32_t vb = graph.col_indices[b];
            if (va != vb) return va < vb;
            const uint32_t fa = (a < graph.edge_family.size()) ? graph.edge_family[a] : 0u;
            const uint32_t fb = (b < graph.edge_family.size()) ? graph.edge_family[b] : 0u;
            if (fa != fb) return fa < fb;
            const uint32_t da = (a < graph.edge_dir.size()) ? graph.edge_dir[a] : 0u;
            const uint32_t db = (b < graph.edge_dir.size()) ? graph.edge_dir[b] : 0u;
            if (da != db) return da < db;
            return a < b;
        });
    }
}

CYBER_GNN_BASE inline double q16_to_f64(int32_t v) noexcept {
    return static_cast<double>(v) * (1.0 / 65536.0);
}

CYBER_GNN_AVX2 inline double hsum256_pd_fixed(__m256d v) noexcept {
    alignas(32) double lanes[4];
    _mm256_store_pd(lanes, v);
    double s = 0.0; // fixed left-to-right order, never a tree reduction
    for (int i = 0; i < 4; ++i) s += lanes[i];
    return s;
}


CYBER_GNN_BASE double compute_rank_displacement(const CsrGraphView& graph, const std::vector<MetaGnnHeadOutput>& heads) {
    const uint32_t n = graph.num_nodes;
    if (n <= 1) return 0.0;

    std::vector<uint32_t> deg_order(n), gnn_order(n);
    std::iota(deg_order.begin(), deg_order.end(), 0u);
    std::iota(gnn_order.begin(), gnn_order.end(), 0u);

    std::sort(deg_order.begin(), deg_order.end(), [&](uint32_t a, uint32_t b) {
        uint32_t da = graph.row_offsets[a + 1] - graph.row_offsets[a];
        uint32_t db = graph.row_offsets[b + 1] - graph.row_offsets[b];
        if (da != db) return da > db;
        return a < b;
    });
    std::sort(gnn_order.begin(), gnn_order.end(), [&](uint32_t a, uint32_t b) {
        if (heads[a].root_cause_rank_q16 != heads[b].root_cause_rank_q16) {
            return heads[a].root_cause_rank_q16 > heads[b].root_cause_rank_q16;
        }
        return a < b;
    });

    std::vector<uint32_t> deg_pos(n), gnn_pos(n);
    for (uint32_t i = 0; i < n; ++i) {
        deg_pos[deg_order[i]] = i;
        gnn_pos[gnn_order[i]] = i;
    }

    double total_disp = 0.0;
    for (uint32_t i = 0; i < n; ++i) {
        total_disp += std::abs(static_cast<double>(deg_pos[i]) - static_cast<double>(gnn_pos[i]));
    }
    return total_disp / static_cast<double>(n);
}

CYBER_GNN_BASE uint64_t parse_sysfs_size(const std::string& raw) noexcept {
    uint64_t val = 0;
    size_t i = 0;
    while (i < raw.size() && raw[i] >= '0' && raw[i] <= '9') {
        val = val * 10 + static_cast<uint64_t>(raw[i] - '0');
        ++i;
    }
    if (i < raw.size()) {
        if (raw[i] == 'K' || raw[i] == 'k') val *= 1024ULL;
        else if (raw[i] == 'M' || raw[i] == 'm') val *= 1024ULL * 1024ULL;
        else if (raw[i] == 'G' || raw[i] == 'g') val *= 1024ULL * 1024ULL * 1024ULL;
    }
    return val;
}

} // namespace

/* ============================================================================
 * Runtime attestation + dispatch accounting
 * ========================================================================== */

CYBER_GNN_BASE bool avx2_attested() noexcept {
#if defined(__GNUC__) || defined(__clang__)
    if (isa_rung_forced_scalar()) return false; // test-only forced scalar rung
    unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) == 0) return false;

    const bool osxsave = (ecx & (1u << 27)) != 0;
    const bool avx     = (ecx & (1u << 28)) != 0;
    if (!osxsave || !avx) return false;

    // XCR0 bits 1 (SSE) and 2 (AVX/YMM) must both be enabled by the OS.
    const uint64_t xcr0 = read_xcr0();
    if ((xcr0 & 0x6ULL) != 0x6ULL) return false;

    unsigned a7 = 0, b7 = 0, c7 = 0, d7 = 0;
    if (__get_cpuid_count(7, 0, &a7, &b7, &c7, &d7) == 0) return false;
    return (b7 & (1u << 5)) != 0; // AVX2
#else
    return false;
#endif
}

CYBER_GNN_BASE KernelDispatchCounters dispatch_counters() noexcept {
    return KernelDispatchCounters{
        g_scalar_calls.load(std::memory_order_relaxed),
        g_avx2_calls.load(std::memory_order_relaxed),
        g_avx2_fallback_calls.load(std::memory_order_relaxed),
    };
}

CYBER_GNN_BASE void reset_dispatch_counters() noexcept {
    g_scalar_calls.store(0, std::memory_order_relaxed);
    g_avx2_calls.store(0, std::memory_order_relaxed);
    g_avx2_fallback_calls.store(0, std::memory_order_relaxed);
}

/* ============================================================================
 * 1. MetaGNN
 * ========================================================================== */

namespace {
/* The weight initialisation lives in a baseline-target free function: GCC 13
 * applies a constructor's target attribute only when it is written on the
 * in-class declaration (which this lane may not edit), so the constructor body
 * itself would still auto-vectorize to %ymm under the global -mavx2 flags. The
 * constructor is left as a plain call, which cannot contain vector code. */
CYBER_GNN_BASE __attribute__((noinline, noclone)) void init_meta_gnn_weights(
    std::array<int32_t, kLatentDim * kLatentDim>& w_self,
    std::array<int32_t, kNumChannels * kLatentDim>& w_chan,
    std::array<int32_t, 5 * kLatentDim>& w_heads,
    std::array<int32_t, 5>& b_heads,
    uint64_t seed) noexcept {
    uint64_t st = seed;
    for (size_t i = 0; i < w_self.size(); ++i) {
        int32_t r = static_cast<int32_t>(splitmix64(st) & 0xFFFFu) - 32768;
        w_self[i] = r >> 2; // [-8192, +8192] in Q16 (~[-0.125, 0.125])
    }
    for (uint32_t d = 0; d < kLatentDim; ++d) {
        w_self[d * kLatentDim + d] += (kOneQ16 >> 1); // residual diagonal bias
    }
    for (size_t i = 0; i < w_chan.size(); ++i) {
        int32_t r = static_cast<int32_t>(splitmix64(st) & 0xFFFFu) - 32768;
        w_chan[i] = r >> 3;
    }
    for (size_t i = 0; i < w_heads.size(); ++i) {
        int32_t r = static_cast<int32_t>(splitmix64(st) & 0xFFFFu) - 32768;
        w_heads[i] = r >> 2;
    }
    for (size_t i = 0; i < b_heads.size(); ++i) {
        b_heads[i] = static_cast<int32_t>((i + 1) * 1024);
    }
}
} // namespace

MetaGNN::MetaGNN(uint64_t seed) {
    init_meta_gnn_weights(w_self_, w_chan_, w_heads_, b_heads_, seed);
}

CYBER_GNN_BASE void MetaGNN::propagate_width_scalar(const int32_t* x_in, const int32_t* weights, int32_t* y_out,
                                     uint32_t num_rows, uint32_t width) const noexcept {
    note_scalar_call();
    for (uint32_t r = 0; r < num_rows; ++r) {
        int64_t acc = dot_q16_scalar(x_in + r * width, weights + r * width, width);
        y_out[r] = clamp_q16(acc);
    }
}

CYBER_GNN_AVX2 void MetaGNN::propagate_width_avx2(const int32_t* x_in, const int32_t* weights, int32_t* y_out,
                                   uint32_t num_rows, uint32_t width) const noexcept {
    if (!avx2_rung_enabled()) {
        note_avx2_fallback();
        propagate_width_scalar(x_in, weights, y_out, num_rows, width);
        return;
    }
    note_avx2_call();
    for (uint32_t r = 0; r < num_rows; ++r) {
        int64_t acc = dot_q16_avx2(x_in + r * width, weights + r * width, width);
        y_out[r] = clamp_q16(acc);
    }
}

CYBER_GNN_BASE MetaGnnOutput MetaGNN::forward_scalar(const CsrGraphView& graph,
                                      const std::vector<std::array<int32_t, kLatentDim>>& node_features) const {
    note_scalar_call();
    const uint32_t n = graph.num_nodes;
    MetaGnnOutput out;
    out.embeddings = node_features;
    out.embeddings.resize(n);
    out.heads.resize(n);

    std::vector<uint32_t> edge_order;
    build_sorted_edge_order(graph, edge_order);
    std::vector<std::array<int32_t, kLatentDim>> next_h(n);

    // 3-hop message passing
    for (int hop = 0; hop < 3; ++hop) {
        for (uint32_t u = 0; u < n; ++u) {
            std::array<int64_t, kLatentDim> msg{};
            const uint32_t beg = graph.row_offsets[u];
            const uint32_t end = graph.row_offsets[u + 1];
            const uint32_t deg = end - beg;

            for (uint32_t oi = beg; oi < end; ++oi) {
                const uint32_t e = edge_order[oi];
                uint32_t v = graph.col_indices[e];
                uint32_t fam = (e < graph.edge_family.size()) ? (graph.edge_family[e] % kNumFamilies) : 0u;
                uint32_t dir = (e < graph.edge_dir.size()) ? (graph.edge_dir[e] & 1u) : 0u;
                uint32_t ch  = fam * 2u + dir;
                const int32_t* wc = &w_chan_[ch * kLatentDim];
                for (uint32_t d = 0; d < kLatentDim; ++d) {
                    msg[d] += (static_cast<int64_t>(out.embeddings[v][d]) * static_cast<int64_t>(wc[d])) >> 16;
                }
            }

            for (uint32_t d = 0; d < kLatentDim; ++d) {
                int64_t self_val = dot_q16_scalar(out.embeddings[u].data(), &w_self_[d * kLatentDim], kLatentDim);
                int64_t m = (deg > 0) ? (msg[d] / static_cast<int64_t>(deg)) : 0;
                next_h[u][d] = q16_relu(clamp_q16(self_val + m));
            }
        }
        out.embeddings.swap(next_h);
    }

    // 5 heads + epistemic uncertainty
    for (uint32_t u = 0; u < n; ++u) {
        int32_t hvals[5];
        for (uint32_t k = 0; k < 5; ++k) {
            int64_t v = dot_q16_scalar(out.embeddings[u].data(), &w_heads_[k * kLatentDim], kLatentDim) + b_heads_[k];
            hvals[k] = clamp_q16(v);
        }
        int64_t energy = dot_q16_scalar(out.embeddings[u].data(), out.embeddings[u].data(), kLatentDim);
        out.heads[u] = MetaGnnHeadOutput{
            hvals[0], hvals[1], hvals[2], hvals[3], hvals[4],
            clamp_q16(kOneQ16 / (1 + (std::abs(energy) >> 14)))
        };
    }

    out.rank_displacement = compute_rank_displacement(graph, out.heads);
    return out;
}

CYBER_GNN_AVX2 MetaGnnOutput MetaGNN::forward_avx2(const CsrGraphView& graph,
                                    const std::vector<std::array<int32_t, kLatentDim>>& node_features) const {
    if (!avx2_rung_enabled()) {
        note_avx2_fallback();
        return forward_scalar(graph, node_features);
    }
    note_avx2_call();
    const uint32_t n = graph.num_nodes;
    MetaGnnOutput out;
    out.embeddings = node_features;
    out.embeddings.resize(n);
    out.heads.resize(n);

    std::vector<uint32_t> edge_order;
    build_sorted_edge_order(graph, edge_order);
    std::vector<std::array<int32_t, kLatentDim>> next_h(n);

    // 3-hop AVX2 message passing (bit-identical to forward_scalar)
    for (int hop = 0; hop < 3; ++hop) {
        for (uint32_t u = 0; u < n; ++u) {
            alignas(32) int64_t msg[kLatentDim] = {};
            const uint32_t beg = graph.row_offsets[u];
            const uint32_t end = graph.row_offsets[u + 1];
            const uint32_t deg = end - beg;

            for (uint32_t oi = beg; oi < end; ++oi) {
                const uint32_t e = edge_order[oi];
                uint32_t v = graph.col_indices[e];
                uint32_t fam = (e < graph.edge_family.size()) ? (graph.edge_family[e] % kNumFamilies) : 0u;
                uint32_t dir = (e < graph.edge_dir.size()) ? (graph.edge_dir[e] & 1u) : 0u;
                uint32_t ch  = fam * 2u + dir;
                const int32_t* wc = &w_chan_[ch * kLatentDim];
                const int32_t* hv = out.embeddings[v].data();

                for (uint32_t d = 0; d < kLatentDim; d += 4) {
                    __m128i va128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hv + d));
                    __m128i vb128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(wc + d));
                    __m256i prod  = _mm256_mul_epi32(_mm256_cvtepi32_epi64(va128), _mm256_cvtepi32_epi64(vb128));
                    __m256i q16   = srai64_16_avx2(prod);
                    __m256i prev  = _mm256_load_si256(reinterpret_cast<const __m256i*>(msg + d));
                    _mm256_store_si256(reinterpret_cast<__m256i*>(msg + d), _mm256_add_epi64(prev, q16));
                }
            }

            for (uint32_t d = 0; d < kLatentDim; ++d) {
                int64_t self_val = dot_q16_avx2(out.embeddings[u].data(), &w_self_[d * kLatentDim], kLatentDim);
                int64_t m = (deg > 0) ? (msg[d] / static_cast<int64_t>(deg)) : 0;
                next_h[u][d] = q16_relu(clamp_q16(self_val + m));
            }
        }
        out.embeddings.swap(next_h);
    }

    for (uint32_t u = 0; u < n; ++u) {
        int32_t hvals[5];
        for (uint32_t k = 0; k < 5; ++k) {
            int64_t v = dot_q16_avx2(out.embeddings[u].data(), &w_heads_[k * kLatentDim], kLatentDim) + b_heads_[k];
            hvals[k] = clamp_q16(v);
        }
        int64_t energy = dot_q16_avx2(out.embeddings[u].data(), out.embeddings[u].data(), kLatentDim);
        out.heads[u] = MetaGnnHeadOutput{
            hvals[0], hvals[1], hvals[2], hvals[3], hvals[4],
            clamp_q16(kOneQ16 / (1 + (std::abs(energy) >> 14)))
        };
    }

    out.rank_displacement = compute_rank_displacement(graph, out.heads);
    return out;
}

CYBER_GNN_BASE MetaGnnFloatOutput MetaGNN::forward_float_scalar(
    const CsrGraphView& graph,
    const std::vector<std::array<float, kLatentDim>>& node_features) const {
    note_scalar_call();
    const uint32_t n = graph.num_nodes;
    MetaGnnFloatOutput out;
    out.embeddings.assign(n, {});
    for (uint32_t u = 0; u < n; ++u) {
        if (u < node_features.size()) out.embeddings[u] = node_features[u];
    }

    // float32 storage, float64 accumulation: the only rounding is the final
    // store back to float32, which keeps the path inside a few ULP of the
    // long-double oracle instead of accumulating float32 error over 3 hops.
    std::array<double, kLatentDim * kLatentDim> ws{};
    std::array<double, kNumChannels * kLatentDim> wc{};
    for (size_t i = 0; i < ws.size(); ++i) ws[i] = q16_to_f64(w_self_[i]);
    for (size_t i = 0; i < wc.size(); ++i) wc[i] = q16_to_f64(w_chan_[i]);

    std::vector<uint32_t> edge_order;
    build_sorted_edge_order(graph, edge_order);
    std::vector<std::array<float, kLatentDim>> next_h(n);

    for (int hop = 0; hop < 3; ++hop) {
        for (uint32_t u = 0; u < n; ++u) {
            std::array<double, kLatentDim> msg{};
            const uint32_t beg = graph.row_offsets[u];
            const uint32_t end = graph.row_offsets[u + 1];
            const uint32_t deg = end - beg;

            for (uint32_t oi = beg; oi < end; ++oi) {
                const uint32_t e = edge_order[oi];
                const uint32_t v = graph.col_indices[e];
                const uint32_t fam = (e < graph.edge_family.size()) ? (graph.edge_family[e] % kNumFamilies) : 0u;
                const uint32_t dir = (e < graph.edge_dir.size()) ? (graph.edge_dir[e] & 1u) : 0u;
                const double* w = &wc[(fam * 2u + dir) * kLatentDim];
                for (uint32_t d = 0; d < kLatentDim; ++d) {
                    msg[d] += static_cast<double>(out.embeddings[v][d]) * w[d];
                }
            }

            for (uint32_t d = 0; d < kLatentDim; ++d) {
                double self_val = 0.0;
                for (uint32_t j = 0; j < kLatentDim; ++j) {
                    self_val += static_cast<double>(out.embeddings[u][j]) * ws[d * kLatentDim + j];
                }
                const double m = (deg > 0) ? (msg[d] / static_cast<double>(deg)) : 0.0;
                const double x = std::clamp(self_val + m, -16.0, 16.0);
                next_h[u][d] = static_cast<float>(x > 0.0 ? x : x * 0.125);
            }
        }
        out.embeddings.swap(next_h);
    }
    return out;
}

CYBER_GNN_AVX2 MetaGnnFloatOutput MetaGNN::forward_float_avx2(
    const CsrGraphView& graph,
    const std::vector<std::array<float, kLatentDim>>& node_features) const {
    if (!avx2_rung_enabled()) {
        note_avx2_fallback();
        return forward_float_scalar(graph, node_features);
    }
    note_avx2_call();
    const uint32_t n = graph.num_nodes;
    MetaGnnFloatOutput out;
    out.embeddings.assign(n, {});
    for (uint32_t u = 0; u < n; ++u) {
        if (u < node_features.size()) out.embeddings[u] = node_features[u];
    }

    std::array<double, kLatentDim * kLatentDim> ws{};
    std::array<double, kNumChannels * kLatentDim> wc{};
    for (size_t i = 0; i < ws.size(); ++i) ws[i] = q16_to_f64(w_self_[i]);
    for (size_t i = 0; i < wc.size(); ++i) wc[i] = q16_to_f64(w_chan_[i]);

    std::vector<uint32_t> edge_order;
    build_sorted_edge_order(graph, edge_order);
    std::vector<std::array<float, kLatentDim>> next_h(n);

    for (int hop = 0; hop < 3; ++hop) {
        for (uint32_t u = 0; u < n; ++u) {
            alignas(32) double msg[kLatentDim] = {};
            const uint32_t beg = graph.row_offsets[u];
            const uint32_t end = graph.row_offsets[u + 1];
            const uint32_t deg = end - beg;

            for (uint32_t oi = beg; oi < end; ++oi) {
                const uint32_t e = edge_order[oi];
                const uint32_t v = graph.col_indices[e];
                const uint32_t fam = (e < graph.edge_family.size()) ? (graph.edge_family[e] % kNumFamilies) : 0u;
                const uint32_t dir = (e < graph.edge_dir.size()) ? (graph.edge_dir[e] & 1u) : 0u;
                const double* w = &wc[(fam * 2u + dir) * kLatentDim];
                const float* hv = out.embeddings[v].data();
                for (uint32_t d = 0; d < kLatentDim; d += 4) {
                    const __m256d vh = _mm256_cvtps_pd(_mm_loadu_ps(hv + d));
                    const __m256d vw = _mm256_loadu_pd(w + d);
                    const __m256d prev = _mm256_loadu_pd(msg + d);
                    _mm256_storeu_pd(msg + d, _mm256_add_pd(prev, _mm256_mul_pd(vh, vw)));
                }
            }

            const float* hu = out.embeddings[u].data();
            for (uint32_t d = 0; d < kLatentDim; ++d) {
                const double* wrow = &ws[d * kLatentDim];
                const __m256d p0 = _mm256_mul_pd(_mm256_cvtps_pd(_mm_loadu_ps(hu)), _mm256_loadu_pd(wrow));
                const __m256d p1 = _mm256_mul_pd(_mm256_cvtps_pd(_mm_loadu_ps(hu + 4)), _mm256_loadu_pd(wrow + 4));
                const __m256d p2 = _mm256_mul_pd(_mm256_cvtps_pd(_mm_loadu_ps(hu + 8)), _mm256_loadu_pd(wrow + 8));
                const __m256d p3 = _mm256_mul_pd(_mm256_cvtps_pd(_mm_loadu_ps(hu + 12)), _mm256_loadu_pd(wrow + 12));
                const double self_val =
                    ((hsum256_pd_fixed(p0) + hsum256_pd_fixed(p1)) + hsum256_pd_fixed(p2)) +
                    hsum256_pd_fixed(p3);
                const double m = (deg > 0) ? (msg[d] / static_cast<double>(deg)) : 0.0;
                const double x = std::clamp(self_val + m, -16.0, 16.0);
                next_h[u][d] = static_cast<float>(x > 0.0 ? x : x * 0.125);
            }
        }
        out.embeddings.swap(next_h);
    }
    return out;
}

CYBER_GNN_BASE int64_t MetaGNN::train_step_scalar(const CsrGraphView& graph,
                                   const std::vector<std::array<int32_t, kLatentDim>>& node_features,
                                   const std::vector<int32_t>& target_p_seal_q16,
                                   int32_t lr_shift) {
    auto fwd = forward_scalar(graph, node_features);
    const uint32_t n = std::min<uint32_t>(graph.num_nodes, static_cast<uint32_t>(target_p_seal_q16.size()));
    if (n == 0) return 0;

    int64_t total_sq_err = 0;
    std::array<int64_t, kLatentDim> grad_w0{};
    int64_t grad_b0 = 0;

    for (uint32_t u = 0; u < n; ++u) {
        int64_t err = static_cast<int64_t>(fwd.heads[u].p_seal_q16) - static_cast<int64_t>(target_p_seal_q16[u]);
        total_sq_err += (err * err) >> 16;
        grad_b0 += err;
        for (uint32_t d = 0; d < kLatentDim; ++d) {
            grad_w0[d] += (err * static_cast<int64_t>(fwd.embeddings[u][d])) >> 16;
        }
    }

    // Integer BPTT update with L2 shrinkage (w -= w >> 12)
    for (uint32_t d = 0; d < kLatentDim; ++d) {
        int64_t g = grad_w0[d] / static_cast<int64_t>(n);
        int32_t w = w_heads_[d];
        w -= (w >> 12);
        w -= static_cast<int32_t>(g >> lr_shift);
        w_heads_[d] = clamp_q16(w);
    }
    int64_t gb = grad_b0 / static_cast<int64_t>(n);
    b_heads_[0] -= (b_heads_[0] >> 12);
    b_heads_[0] -= static_cast<int32_t>(gb >> lr_shift);

    return total_sq_err / static_cast<int64_t>(n);
}

CYBER_GNN_AVX2 int64_t MetaGNN::train_step_avx2(const CsrGraphView& graph,
                                 const std::vector<std::array<int32_t, kLatentDim>>& node_features,
                                 const std::vector<int32_t>& target_p_seal_q16,
                                 int32_t lr_shift) {
    if (!avx2_rung_enabled()) {
        note_avx2_fallback();
        return train_step_scalar(graph, node_features, target_p_seal_q16, lr_shift);
    }
    auto fwd = forward_avx2(graph, node_features);
    const uint32_t n = std::min<uint32_t>(graph.num_nodes, static_cast<uint32_t>(target_p_seal_q16.size()));
    if (n == 0) return 0;

    int64_t total_sq_err = 0;
    alignas(32) int64_t grad_w0[kLatentDim] = {};
    int64_t grad_b0 = 0;

    for (uint32_t u = 0; u < n; ++u) {
        int64_t err = static_cast<int64_t>(fwd.heads[u].p_seal_q16) - static_cast<int64_t>(target_p_seal_q16[u]);
        total_sq_err += (err * err) >> 16;
        grad_b0 += err;
        __m256i verr = _mm256_set1_epi64x(static_cast<int32_t>(err));
        const int32_t* hu = fwd.embeddings[u].data();
        for (uint32_t d = 0; d < kLatentDim; d += 4) {
            __m256i vh   = _mm256_cvtepi32_epi64(_mm_loadu_si128(reinterpret_cast<const __m128i*>(hu + d)));
            __m256i prod = _mm256_mul_epi32(verr, vh);
            __m256i q16  = srai64_16_avx2(prod);
            __m256i prev = _mm256_load_si256(reinterpret_cast<const __m256i*>(grad_w0 + d));
            _mm256_store_si256(reinterpret_cast<__m256i*>(grad_w0 + d), _mm256_add_epi64(prev, q16));
        }
    }

    for (uint32_t d = 0; d < kLatentDim; ++d) {
        int64_t g = grad_w0[d] / static_cast<int64_t>(n);
        int32_t w = w_heads_[d];
        w -= (w >> 12);
        w -= static_cast<int32_t>(g >> lr_shift);
        w_heads_[d] = clamp_q16(w);
    }
    int64_t gb = grad_b0 / static_cast<int64_t>(n);
    b_heads_[0] -= (b_heads_[0] >> 12);
    b_heads_[0] -= static_cast<int32_t>(gb >> lr_shift);

    return total_sq_err / static_cast<int64_t>(n);
}

/* ============================================================================
 * 2. ControlFlowMPNN
 * ========================================================================== */

CYBER_GNN_BASE ControlFlowResult ControlFlowMPNN::run_scalar(const CsrGraphView& graph,
                                              const std::vector<int32_t>& salience_q16,
                                              uint32_t top_k_movers) const {
    note_scalar_call();
    const uint32_t n = graph.num_nodes;
    ControlFlowResult res;
    res.control_rank_q16.assign(n, 0);
    if (n == 0) return res;

    std::vector<uint32_t> indeg(n, 0);
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) {
            uint32_t v = graph.col_indices[e];
            if (v < n) ++indeg[v];
        }
    }

    struct PqItem {
        int32_t  salience;
        uint32_t id;
        bool operator<(const PqItem& o) const noexcept {
            if (salience != o.salience) return salience < o.salience;
            return id > o.id;
        }
    };
    std::priority_queue<PqItem> pq;
    for (uint32_t u = 0; u < n; ++u) {
        if (indeg[u] == 0) {
            int32_t s = (u < salience_q16.size()) ? salience_q16[u] : 0;
            pq.push({s, u});
        }
    }

    uint32_t step = 0;
    while (!pq.empty()) {
        auto [sal, u] = pq.top();
        pq.pop();
        res.topo_order.push_back(u);
        res.control_rank_q16[u] = sal + static_cast<int32_t>((n - step) * 256u);
        ++step;
        for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) {
            uint32_t v = graph.col_indices[e];
            if (v < n && --indeg[v] == 0) {
                int32_t sv = (v < salience_q16.size()) ? salience_q16[v] : 0;
                pq.push({sv, v});
            }
        }
    }

    res.has_cycle = (res.topo_order.size() < n);
    std::vector<uint32_t> sorted_nodes(n);
    std::iota(sorted_nodes.begin(), sorted_nodes.end(), 0u);
    std::sort(sorted_nodes.begin(), sorted_nodes.end(), [&](uint32_t a, uint32_t b) {
        if (res.control_rank_q16[a] != res.control_rank_q16[b]) {
            return res.control_rank_q16[a] > res.control_rank_q16[b];
        }
        return a < b;
    });
    uint32_t k = std::min<uint32_t>(top_k_movers, n);
    res.bar_movers.assign(sorted_nodes.begin(), sorted_nodes.begin() + k);
    return res;
}

CYBER_GNN_BASE ControlFlowResult ControlFlowMPNN::run_avx2(const CsrGraphView& graph,
                                            const std::vector<int32_t>& salience_q16,
                                            uint32_t top_k_movers) const {
    // Declared scalar-authoritative (kScalarAuthoritativeKernels): Kahn's
    // priority-queue ordering has no safe data-parallel form, so this entry
    // point honestly reports a fallback instead of pretending to be vectorized.
    note_avx2_fallback();
    return run_scalar(graph, salience_q16, top_k_movers);
}

/* ============================================================================
 * 3. QualifierGatedMPNN
 * ========================================================================== */

CYBER_GNN_BASE QualifierGatedResult QualifierGatedMPNN::run_scalar(const CsrGraphView& graph,
                                                    const std::vector<EvidenceState>& node_states) const {
    note_scalar_call();
    const uint32_t n = graph.num_nodes;
    QualifierGatedResult res;
    res.blind_acc_q16.assign(n, 0);
    res.guarded_acc_q16.assign(n, 0);
    res.final_state.assign(n, EvidenceState::Green);
    res.blind_facade_flag.assign(n, false);
    res.poison_leak_flag.assign(n, false);

    auto state_score_blind = [](EvidenceState s) noexcept -> int32_t {
        switch (s) {
            case EvidenceState::Green:  return kOneQ16;
            case EvidenceState::Amber:  return kOneQ16 >> 1;
            case EvidenceState::Red:    return -kOneQ16;
            case EvidenceState::NoData: return kOneQ16; // Blind path falsely treats NODATA as optimistic GREEN
        }
        return 0;
    };
    auto state_score_guarded = [](EvidenceState s) noexcept -> int32_t {
        switch (s) {
            case EvidenceState::Green:  return kOneQ16;
            case EvidenceState::Amber:  return kOneQ16 >> 1;
            case EvidenceState::Red:    return -kOneQ16;
            case EvidenceState::NoData: return -kOneQ16; // Guarded path blocks NODATA
        }
        return 0;
    };

    for (uint32_t u = 0; u < n; ++u) {
        EvidenceState self_s = (u < node_states.size()) ? node_states[u] : EvidenceState::NoData;
        bool saw_nodata = (self_s == EvidenceState::NoData);
        int64_t b_acc = state_score_blind(self_s);
        int64_t g_acc = state_score_guarded(self_s);
        uint32_t count = 1;

        for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) {
            uint32_t v = graph.col_indices[e];
            if (v >= n) continue;
            EvidenceState vs = (v < node_states.size()) ? node_states[v] : EvidenceState::NoData;
            if (vs == EvidenceState::NoData) saw_nodata = true;
            b_acc += state_score_blind(vs);
            g_acc += state_score_guarded(vs);
            ++count;
        }

        res.blind_acc_q16[u]   = static_cast<int32_t>(b_acc / static_cast<int64_t>(count));
        res.guarded_acc_q16[u] = static_cast<int32_t>(g_acc / static_cast<int64_t>(count));

        bool blind_green   = (res.blind_acc_q16[u] >= (kOneQ16 * 3) / 4);
        bool guarded_green = (res.guarded_acc_q16[u] >= (kOneQ16 * 3) / 4);

        if (saw_nodata && blind_green && !guarded_green) {
            res.blind_facade_flag[u] = true;
            res.poison_leak_flag[u]  = true;
            res.any_blind_facade     = true;
            res.any_poison_leak      = true;
            res.final_state[u]       = EvidenceState::NoData;
        } else if (res.guarded_acc_q16[u] < 0) {
            res.final_state[u] = EvidenceState::Red;
        } else if (guarded_green) {
            res.final_state[u] = EvidenceState::Green;
        } else {
            res.final_state[u] = EvidenceState::Amber;
        }
    }
    return res;
}

CYBER_GNN_BASE QualifierGatedResult QualifierGatedMPNN::run_avx2(const CsrGraphView& graph,
                                                  const std::vector<EvidenceState>& node_states) const {
    // Declared scalar-authoritative: the NODATA trap logic is branch-heavy and
    // data-dependent; a fake vector twin would be worse than an honest fallback.
    note_avx2_fallback();
    return run_scalar(graph, node_states);
}

/* ============================================================================
 * 4. CacheLadderTopologyMPNN
 * ========================================================================== */

CYBER_GNN_BASE CacheGeometry CacheLadderTopologyMPNN::probe_sysfs_cache_geometry() {
    CacheGeometry geom;
    for (int idx = 0; idx < 8; ++idx) {
        std::string base = "/sys/devices/system/cpu/cpu0/cache/index" + std::to_string(idx);
        std::ifstream f_level(base + "/level");
        std::ifstream f_type(base + "/type");
        std::ifstream f_size(base + "/size");
        if (!f_level || !f_type || !f_size) continue;

        int level = 0;
        std::string type, size_str;
        f_level >> level;
        f_type >> type;
        f_size >> size_str;
        uint64_t bytes = parse_sysfs_size(size_str);
        if (bytes == 0) continue;

        if (level == 1 && (type == "Data" || type == "Unified")) {
            geom.l1d_bytes = bytes;
            geom.from_sysfs = true;
        } else if (level == 2) {
            geom.l2_bytes = bytes;
            geom.from_sysfs = true;
        } else if (level == 3) {
            geom.l3_bytes = bytes;
            geom.from_sysfs = true;
        }
    }
    return geom;
}

CYBER_GNN_BASE CacheLadderResult CacheLadderTopologyMPNN::run_scalar(const CsrGraphView& graph,
                                                      const std::vector<uint64_t>& working_set_bytes) const {
    note_scalar_call();
    const uint32_t n = graph.num_nodes;
    CacheLadderResult res;
    res.geometry = probe_sysfs_cache_geometry();
    res.node_tiers.resize(n, CacheTier::L1D);
    res.read_amp_cap_q16.resize(n, kOneQ16);

    constexpr uint64_t kDramCap = 16ULL * 1024ULL * 1024ULL * 1024ULL;
    for (uint32_t u = 0; u < n; ++u) {
        uint64_t ws = (u < working_set_bytes.size()) ? working_set_bytes[u] : 64ULL;
        if (ws <= res.geometry.l1d_bytes) {
            res.node_tiers[u] = CacheTier::L1D;
            res.read_amp_cap_q16[u] = kOneQ16;
        } else if (ws <= res.geometry.l2_bytes) {
            res.node_tiers[u] = CacheTier::L2;
            res.read_amp_cap_q16[u] = kOneQ16 * 2;
        } else if (ws <= res.geometry.l3_bytes) {
            res.node_tiers[u] = CacheTier::L3;
            res.read_amp_cap_q16[u] = kOneQ16 * 4;
        } else if (ws <= kDramCap) {
            res.node_tiers[u] = CacheTier::DRAM;
            res.read_amp_cap_q16[u] = kOneQ16 * 8;
        } else {
            res.node_tiers[u] = CacheTier::STORAGE;
            res.read_amp_cap_q16[u] = kOneQ16 * 16;
        }
    }
    return res;
}

CYBER_GNN_BASE CacheLadderResult CacheLadderTopologyMPNN::run_avx2(const CsrGraphView& graph,
                                                    const std::vector<uint64_t>& working_set_bytes) const {
    // Declared scalar-authoritative: per-node sysfs tier classification is a
    // handful of 64-bit compares, not a throughput kernel.
    note_avx2_fallback();
    return run_scalar(graph, working_set_bytes);
}

/* ============================================================================
 * 5. TemporalStalenessMPNN
 * ========================================================================== */

CYBER_GNN_BASE TemporalStalenessResult TemporalStalenessMPNN::run_scalar(const CsrGraphView& graph,
                                                          const std::vector<int32_t>& age_q16,
                                                          int32_t half_life_decay_q16,
                                                          int32_t stale_threshold_q16) const {
    note_scalar_call();
    const uint32_t n = graph.num_nodes;
    TemporalStalenessResult res;
    res.propagated_age_q16 = age_q16;
    res.propagated_age_q16.resize(n, 0);
    res.stale_flag.assign(n, false);

    std::vector<int32_t> next = res.propagated_age_q16;
    for (int hop = 0; hop < 3; ++hop) {
        next = res.propagated_age_q16;
        for (uint32_t u = 0; u < n; ++u) {
            int32_t decayed = mul_q16_scalar(res.propagated_age_q16[u], half_life_decay_q16);
            for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) {
                uint32_t v = graph.col_indices[e];
                if (v < n && decayed > next[v]) {
                    next[v] = decayed;
                }
            }
        }
        res.propagated_age_q16.swap(next);
    }

    for (uint32_t u = 0; u < n; ++u) {
        res.stale_flag[u] = (res.propagated_age_q16[u] >= stale_threshold_q16);
    }
    return res;
}

CYBER_GNN_AVX2 TemporalStalenessResult TemporalStalenessMPNN::run_avx2(const CsrGraphView& graph,
                                                        const std::vector<int32_t>& age_q16,
                                                        int32_t half_life_decay_q16,
                                                        int32_t stale_threshold_q16) const {
    const uint32_t n = graph.num_nodes;
    if (!avx2_rung_enabled() || n < 8) {
        note_avx2_fallback();
        return run_scalar(graph, age_q16, half_life_decay_q16, stale_threshold_q16);
    }
    note_avx2_call();

    TemporalStalenessResult res;
    res.propagated_age_q16 = age_q16;
    res.propagated_age_q16.resize(n, 0);
    res.stale_flag.assign(n, false);

    std::vector<int32_t> next = res.propagated_age_q16;
    std::vector<int32_t> decayed(n, 0);
    const __m256i vdecay = _mm256_set1_epi32(half_life_decay_q16);

    for (int hop = 0; hop < 3; ++hop) {
        next = res.propagated_age_q16;

        // Vectorized Q16 decay over 8 nodes at a time; identical integer
        // semantics to mul_q16_scalar (exact 64-bit product then >> 16).
        uint32_t u = 0;
        for (; u + 8 <= n; u += 8) {
            __m256i va = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(res.propagated_age_q16.data() + u));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(decayed.data() + u),
                               mul_q16_avx2_8(va, vdecay));
        }
        for (; u < n; ++u) {
            decayed[u] = mul_q16_scalar(res.propagated_age_q16[u], half_life_decay_q16);
        }

        // Max-propagation stays scalar: scatter with a data-dependent target.
        for (u = 0; u < n; ++u) {
            const int32_t decayed_u = decayed[u];
            for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) {
                uint32_t v = graph.col_indices[e];
                if (v < n && decayed_u > next[v]) {
                    next[v] = decayed_u;
                }
            }
        }
        res.propagated_age_q16.swap(next);
    }

    for (uint32_t u = 0; u < n; ++u) {
        res.stale_flag[u] = (res.propagated_age_q16[u] >= stale_threshold_q16);
    }
    return res;
}

/* ============================================================================
 * 6. Simplicial2SimplexMPNN
 * ========================================================================== */

CYBER_GNN_BASE SimplicialResult Simplicial2SimplexMPNN::run_scalar(const CsrGraphView& graph,
                                                    const std::vector<int32_t>& edge_polarity_q16) const {
    note_scalar_call();
    const uint32_t n = graph.num_nodes;
    SimplicialResult res;
    res.coherence_q16.assign(n, kOneQ16);

    auto find_edge_pol = [&](uint32_t u, uint32_t v) -> std::optional<int32_t> {
        for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) {
            if (graph.col_indices[e] == v) {
                return (e < edge_polarity_q16.size()) ? edge_polarity_q16[e] : kOneQ16;
            }
        }
        return std::nullopt;
    };

    for (uint32_t u = 0; u < n; ++u) {
        int64_t coh_sum = 0;
        uint32_t tri_cnt = 0;
        for (uint32_t e1 = graph.row_offsets[u]; e1 < graph.row_offsets[u + 1]; ++e1) {
            uint32_t w = graph.col_indices[e1];
            if (w >= n) continue;
            if (w < u && find_edge_pol(w, u).has_value()) {
                ++res.cyclic_back_edges;
            }
            int32_t p1 = (e1 < edge_polarity_q16.size()) ? edge_polarity_q16[e1] : kOneQ16;
            for (uint32_t e2 = graph.row_offsets[w]; e2 < graph.row_offsets[w + 1]; ++e2) {
                uint32_t v = graph.col_indices[e2];
                if (v >= n || v == u) continue;
                auto direct = find_edge_pol(u, v);
                if (direct.has_value()) {
                    int32_t p2 = (e2 < edge_polarity_q16.size()) ? edge_polarity_q16[e2] : kOneQ16;
                    int32_t composed = mul_q16_scalar(p1, p2);
                    int32_t agreement = mul_q16_scalar(composed, *direct);
                    coh_sum += agreement;
                    ++tri_cnt;
                    if (agreement < 0) {
                        ++res.contradiction_count;
                    }
                }
            }
        }
        if (tri_cnt > 0) {
            res.coherence_q16[u] = static_cast<int32_t>(coh_sum / static_cast<int64_t>(tri_cnt));
        }
    }
    return res;
}

CYBER_GNN_BASE SimplicialResult Simplicial2SimplexMPNN::run_avx2(const CsrGraphView& graph,
                                                  const std::vector<int32_t>& edge_polarity_q16) const {
    // Declared scalar-authoritative: triangle enumeration with per-triangle
    // edge lookup is pointer-chasing, not a vectorizable dense kernel.
    note_avx2_fallback();
    return run_scalar(graph, edge_polarity_q16);
}

/* ============================================================================
 * 7. SettlementFixpointMPNN (16 relaxation iterations)
 * ========================================================================== */

CYBER_GNN_BASE SettlementResult SettlementFixpointMPNN::run_scalar(const CsrGraphView& graph,
                                                    const std::vector<int32_t>& init_q16,
                                                    uint32_t steps,
                                                    int32_t damping_q16) const {
    note_scalar_call();
    const uint32_t n = graph.num_nodes;
    SettlementResult res;
    res.settled_q16 = init_q16;
    res.settled_q16.resize(n, 0);
    res.residuals_q16.assign(n, 0);

    std::vector<int32_t> x0 = res.settled_q16;
    std::vector<int32_t> next(n, 0);
    const int32_t one_minus_d = kOneQ16 - damping_q16;

    for (uint32_t s = 0; s < steps; ++s) {
        for (uint32_t u = 0; u < n; ++u) {
            uint32_t beg = graph.row_offsets[u];
            uint32_t end = graph.row_offsets[u + 1];
            uint32_t deg = end - beg;
            int64_t nbr_avg = 0;
            if (deg > 0) {
                int64_t sum = 0;
                for (uint32_t e = beg; e < end; ++e) {
                    sum += res.settled_q16[graph.col_indices[e]];
                }
                nbr_avg = sum / static_cast<int64_t>(deg);
            } else {
                nbr_avg = res.settled_q16[u];
            }
            int32_t updated = mul_q16_scalar(static_cast<int32_t>(nbr_avg), damping_q16) +
                              mul_q16_scalar(x0[u], one_minus_d);
            next[u] = updated;
            res.residuals_q16[u] = std::abs(updated - res.settled_q16[u]);
        }
        res.settled_q16.swap(next);
    }

    int32_t max_r = 0;
    for (int32_t r : res.residuals_q16) {
        if (r > max_r) max_r = r;
    }
    res.max_residual_q16 = max_r;
    res.converged = (max_r <= 256);
    return res;
}

CYBER_GNN_BASE SettlementResult SettlementFixpointMPNN::run_avx2(const CsrGraphView& graph,
                                                  const std::vector<int32_t>& init_q16,
                                                  uint32_t steps,
                                                  int32_t damping_q16) const {
    // Declared scalar-authoritative: the per-node neighbor average needs a
    // 64-bit division by degree, which AVX2 cannot do exactly; the scalar
    // reference is therefore the only correct implementation.
    note_avx2_fallback();
    return run_scalar(graph, init_q16, steps, damping_q16);
}

/* ============================================================================
 * 8. FWHTDebyeFieldMPNN (256-lane AVX2 integer Walsh-Hadamard)
 * ========================================================================== */

CYBER_GNN_BASE void FWHTDebyeFieldMPNN::fwht256_scalar(int32_t* data) noexcept {
    for (uint32_t len = 1; len < kFwhtLanes; len <<= 1) {
        for (uint32_t i = 0; i < kFwhtLanes; i += (len << 1)) {
            for (uint32_t j = 0; j < len; ++j) {
                int32_t u = data[i + j];
                int32_t v = data[i + j + len];
                data[i + j]       = u + v;
                data[i + j + len] = u - v;
            }
        }
    }
}

CYBER_GNN_AVX2 void FWHTDebyeFieldMPNN::fwht256_avx2(int32_t* data) noexcept {
    if (!avx2_rung_enabled()) {
        fwht256_scalar(data);
        return;
    }
    // Stage 1 (stride 1), Stage 2 (stride 2), Stage 3 (stride 4) in AVX2 registers
    for (uint32_t i = 0; i < kFwhtLanes; i += 8) {
        __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i));

        // Stride 1: swap adjacent pairs [0,1], [2,3], [4,5], [6,7]
        __m256i v_s1 = _mm256_shuffle_epi32(v, _MM_SHUFFLE(2, 3, 0, 1));
        __m256i add1 = _mm256_add_epi32(v, v_s1);
        __m256i sub1 = _mm256_sub_epi32(v_s1, v);
        v = _mm256_blend_epi32(add1, sub1, 0b10101010);

        // Stride 2: swap pairs of 2 [0,1]<->[2,3], [4,5]<->[6,7]
        __m256i v_s2 = _mm256_shuffle_epi32(v, _MM_SHUFFLE(1, 0, 3, 2));
        __m256i add2 = _mm256_add_epi32(v, v_s2);
        __m256i sub2 = _mm256_sub_epi32(v_s2, v);
        v = _mm256_blend_epi32(add2, sub2, 0b11001100);

        // Stride 4: swap 128-bit halves [0..3]<->[4..7]
        __m256i v_s4 = _mm256_permute2x128_si256(v, v, 0x01);
        __m256i add4 = _mm256_add_epi32(v, v_s4);
        __m256i sub4 = _mm256_sub_epi32(v_s4, v);
        v = _mm256_blend_epi32(add4, sub4, 0b11110000);

        _mm256_storeu_si256(reinterpret_cast<__m256i*>(data + i), v);
    }

    // Stages 4..8 (stride 8, 16, 32, 64, 128) using full 8-lane AVX2 vector butterflies
    for (uint32_t len = 8; len < kFwhtLanes; len <<= 1) {
        for (uint32_t i = 0; i < kFwhtLanes; i += (len << 1)) {
            for (uint32_t j = 0; j < len; j += 8) {
                __m256i vu = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i + j));
                __m256i vv = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i + j + len));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(data + i + j), _mm256_add_epi32(vu, vv));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(data + i + j + len), _mm256_sub_epi32(vu, vv));
            }
        }
    }
}

CYBER_GNN_AVX2 void FWHTDebyeFieldMPNN::fwht256_batch_avx2(int32_t* data, uint32_t width) noexcept {
    for (uint32_t w = 0; w < width; ++w) {
        fwht256_avx2(data + w * kFwhtLanes);
    }
}

CYBER_GNN_BASE void FWHTDebyeFieldMPNN::fwht256_batch_scalar(int32_t* data, uint32_t width) noexcept {
    for (uint32_t w = 0; w < width; ++w) {
        fwht256_scalar(data + w * kFwhtLanes);
    }
}

CYBER_GNN_BASE DebyeFieldResult FWHTDebyeFieldMPNN::run_scalar(const std::array<int32_t, kFwhtLanes>& input,
                                                const std::array<int32_t, 8>& debye_taps_q16) noexcept {
    note_scalar_call();
    DebyeFieldResult res;
    res.transformed = input;
    fwht256_scalar(res.transformed.data());

    // Verify exact involution H(H(x))/256 == x
    std::array<int32_t, kFwhtLanes> inv = res.transformed;
    fwht256_scalar(inv.data());
    bool exact = true;
    for (uint32_t i = 0; i < kFwhtLanes; ++i) {
        if ((inv[i] / 256) != input[i]) {
            exact = false;
            break;
        }
    }
    res.involution_exact = exact;

    // 8-tap Debye coupling potentials
    for (uint32_t i = 0; i < kFwhtLanes; ++i) {
        int64_t pot = 0;
        for (uint32_t t = 0; t < 8; ++t) {
            uint32_t idx = (i + t) & (kFwhtLanes - 1u);
            pot += (static_cast<int64_t>(res.transformed[idx]) * static_cast<int64_t>(debye_taps_q16[t])) >> 16;
        }
        res.potential_q16[i] = static_cast<int32_t>(pot);
    }
    return res;
}

CYBER_GNN_AVX2 DebyeFieldResult FWHTDebyeFieldMPNN::run_avx2(const std::array<int32_t, kFwhtLanes>& input,
                                              const std::array<int32_t, 8>& debye_taps_q16) noexcept {
    if (!avx2_rung_enabled()) {
        note_avx2_fallback();
        return run_scalar(input, debye_taps_q16);
    }
    note_avx2_call();
    DebyeFieldResult res;
    res.transformed = input;
    fwht256_avx2(res.transformed.data());

    std::array<int32_t, kFwhtLanes> inv = res.transformed;
    fwht256_avx2(inv.data());
    bool exact = true;
    for (uint32_t i = 0; i < kFwhtLanes; ++i) {
        if ((inv[i] / 256) != input[i]) {
            exact = false;
            break;
        }
    }
    res.involution_exact = exact;

    for (uint32_t i = 0; i < kFwhtLanes; ++i) {
        int32_t window[8];
        for (uint32_t t = 0; t < 8; ++t) {
            window[t] = res.transformed[(i + t) & (kFwhtLanes - 1u)];
        }
        res.potential_q16[i] = static_cast<int32_t>(dot_q16_avx2(window, debye_taps_q16.data(), 8));
    }
    return res;
}

/* ============================================================================
 * Batch Q16 Personalized PageRank (AVX2 vs Scalar Twin, W in {1, 2, 4, 8, 16})
 * ========================================================================== */

CYBER_GNN_BASE void ppr_batch_q16_scalar(const CsrGraphView& graph, const uint32_t* seeds, uint32_t width,
                          uint32_t iterations, int32_t alpha_q16, int32_t* out_ranks) {
    const uint32_t n = graph.num_nodes;
    const size_t total = static_cast<size_t>(n) * width;
    std::vector<int32_t> rank(total, 0);
    std::vector<int32_t> next(total, 0);

    for (uint32_t w = 0; w < width; ++w) {
        if (seeds[w] < n) rank[static_cast<size_t>(seeds[w]) * width + w] = kOneQ16;
    }

    const int32_t damp_q16 = kOneQ16 - alpha_q16;
    for (uint32_t it = 0; it < iterations; ++it) {
        std::fill(next.begin(), next.end(), 0);
        for (uint32_t w = 0; w < width; ++w) {
            if (seeds[w] < n) next[static_cast<size_t>(seeds[w]) * width + w] = alpha_q16;
        }
        for (uint32_t u = 0; u < n; ++u) {
            uint32_t beg = graph.row_offsets[u];
            uint32_t end = graph.row_offsets[u + 1];
            uint32_t deg = end - beg;
            for (uint32_t w = 0; w < width; ++w) {
                int32_t r = rank[static_cast<size_t>(u) * width + w];
                if (r == 0) continue;
                if (deg == 0) {
                    if (seeds[w] < n) {
                        next[static_cast<size_t>(seeds[w]) * width + w] +=
                            static_cast<int32_t>((static_cast<int64_t>(r) * damp_q16) >> 16);
                    }
                    continue;
                }
                int32_t share = static_cast<int32_t>((static_cast<int64_t>(r) * damp_q16) / (static_cast<int64_t>(deg) << 16));
                for (uint32_t e = beg; e < end; ++e) {
                    next[static_cast<size_t>(graph.col_indices[e]) * width + w] += share;
                }
            }
        }
        rank.swap(next);
    }
    std::copy(rank.begin(), rank.end(), out_ranks);
}

CYBER_GNN_AVX2 void ppr_batch_q16_avx2(const CsrGraphView& graph, const uint32_t* seeds, uint32_t width,
                        uint32_t iterations, int32_t alpha_q16, int32_t* out_ranks) {
    if (!avx2_rung_enabled()) {
        ppr_batch_q16_scalar(graph, seeds, width, iterations, alpha_q16, out_ranks);
        return;
    }
    const uint32_t n = graph.num_nodes;
    const size_t total = static_cast<size_t>(n) * width;
    std::vector<int32_t> rank(total, 0);
    std::vector<int32_t> next(total, 0);

    for (uint32_t w = 0; w < width; ++w) {
        if (seeds[w] < n) rank[static_cast<size_t>(seeds[w]) * width + w] = kOneQ16;
    }

    const int32_t damp_q16 = kOneQ16 - alpha_q16;
    std::vector<int32_t> shares(width, 0);

    for (uint32_t it = 0; it < iterations; ++it) {
        size_t i = 0;
        __m256i vzero = _mm256_setzero_si256();
        for (; i + 8 <= total; i += 8) {
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(next.data() + i), vzero);
        }
        for (; i < total; ++i) next[i] = 0;

        for (uint32_t w = 0; w < width; ++w) {
            if (seeds[w] < n) next[static_cast<size_t>(seeds[w]) * width + w] = alpha_q16;
        }

        for (uint32_t u = 0; u < n; ++u) {
            uint32_t beg = graph.row_offsets[u];
            uint32_t end = graph.row_offsets[u + 1];
            uint32_t deg = end - beg;
            const int32_t* ru = rank.data() + static_cast<size_t>(u) * width;

            if (deg == 0) {
                for (uint32_t w = 0; w < width; ++w) {
                    if (ru[w] != 0 && seeds[w] < n) {
                        next[static_cast<size_t>(seeds[w]) * width + w] +=
                            static_cast<int32_t>((static_cast<int64_t>(ru[w]) * damp_q16) >> 16);
                    }
                }
                continue;
            }

            bool any_nz = false;
            for (uint32_t w = 0; w < width; ++w) {
                if (ru[w] != 0) {
                    shares[w] = static_cast<int32_t>((static_cast<int64_t>(ru[w]) * damp_q16) / (static_cast<int64_t>(deg) << 16));
                    any_nz = true;
                } else {
                    shares[w] = 0;
                }
            }
            if (!any_nz) continue;

            for (uint32_t e = beg; e < end; ++e) {
                int32_t* dst = next.data() + static_cast<size_t>(graph.col_indices[e]) * width;
                uint32_t w = 0;
                for (; w + 8 <= width; w += 8) {
                    __m256i vd = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + w));
                    __m256i vs = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(shares.data() + w));
                    _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + w), _mm256_add_epi32(vd, vs));
                }
                for (; w < width; ++w) {
                    dst[w] += shares[w];
                }
            }
        }
        rank.swap(next);
    }
    std::copy(rank.begin(), rank.end(), out_ranks);
}

} // namespace cyber::cognitive
