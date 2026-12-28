/* Plan 30 L7.5a: the TU baseline is the scalar reference. The standard library
 * headers are parsed with the AVX baseline switched off so their
 * `always_inline` members are legal callees for baseline-target functions (a
 * lower-ISA callee may inline into a higher-ISA caller, never the reverse).
 * <immintrin.h> and the project headers follow the pop: their declarations must
 * keep the command-line ISA so the AVX2-target definitions still match.
 * CYBER_HDC_BASE then pins every scalar function explicitly; the global
 * -mavx2 -mfma flags stay in the Makefile until the fleet drains. */
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC push_options
#pragma GCC target("no-avx,no-avx2,no-fma")
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <queue>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {
/* ODR-use the libstdc++ `always_inline` members of the types the project
 * headers instantiate under -mavx2, while the AVX baseline is off, so their
 * single instantiation keeps baseline options. */
[[maybe_unused]] void ymm_audit_baseline_instantiations(
    std::array<uint64_t, 128>& hv_words, std::array<uint64_t, 157>& hv10k_words,
    std::vector<float>& floats, std::atomic<uint64_t>& counter) noexcept {
    (void)hv_words.data();
    (void)hv10k_words.data();
    (void)floats.data();
    (void)counter.fetch_add(1, std::memory_order_relaxed);
    (void)counter.load(std::memory_order_relaxed);
}
} // namespace
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif

#include "cyber/cognitive.hpp"

#include "cyber/core.hpp"
#include "cyber/hardware.hpp"
#include "cyber/hnsw.hpp"

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

/* Plan 30 L7.5: per-function ISA dispatch. Each AVX2 kernel carries its own
 * target attribute, so this TU stays baseline-safe when the global -mavx2 flag
 * is removed from the build (the scalar twin is always compiled). */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_HDC_AVX2 __attribute__((target("avx2,fma")))
#if defined(__GNUC__) && !defined(__clang__)
#define CYBER_HDC_BASE __attribute__((target("no-avx,no-avx2,no-fma")))
#else
#define CYBER_HDC_BASE
#endif
#else
#define CYBER_HDC_AVX2
#define CYBER_HDC_BASE
#endif

namespace cyber::hdc {

namespace {

std::atomic<uint64_t> g_scalar_calls{0};
std::atomic<uint64_t> g_avx2_calls{0};
std::atomic<uint64_t> g_avx2_fallback_calls{0};

CYBER_HDC_BASE inline void note_scalar_call() noexcept {
    g_scalar_calls.fetch_add(1, std::memory_order_relaxed);
}
CYBER_HDC_BASE inline void note_avx2_call() noexcept {
    g_avx2_calls.fetch_add(1, std::memory_order_relaxed);
}
CYBER_HDC_BASE inline void note_avx2_fallback() noexcept {
    g_avx2_fallback_calls.fetch_add(1, std::memory_order_relaxed);
}

/* The ISA rung is selected exactly once per process from the attested
 * hardware (std::call_once + hardware::select_dispatch_rung). The
 * CYBER_ISA_RUNG=scalar override exists only so tests can exercise the scalar
 * fallback on a machine that has AVX2; it can never force a rung *up*. */
CYBER_HDC_BASE bool avx2_rung_enabled() noexcept {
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

CYBER_HDC_BASE inline bool avx2_ok() noexcept { return avx2_rung_enabled(); }

/* Byte-wise population count of 32x uint8_t lanes, then horizontal sum into
 * four uint64_t lanes via SAD. Exact, no floating point. */
CYBER_HDC_AVX2 inline __m256i popcount256_epi8(__m256i v) noexcept {
    const __m256i lut = _mm256_setr_epi8(
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4);
    const __m256i mask = _mm256_set1_epi8(0x0F);
    const __m256i lo   = _mm256_and_si256(v, mask);
    const __m256i hi   = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask);
    const __m256i cnt  = _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo),
                                        _mm256_shuffle_epi8(lut, hi));
    return _mm256_sad_epu8(cnt, _mm256_setzero_si256());
}

CYBER_HDC_AVX2 inline uint32_t hsum_popcount(__m256i acc) noexcept {
    alignas(32) uint64_t lanes[4];
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), acc);
    return static_cast<uint32_t>(lanes[0] + lanes[1] + lanes[2] + lanes[3]);
}

/* Scalar per-bit majority oracle used by the AVX2 bundler's decision stage
 * and by bundle_majority_scalar. Tie (ones == zeros) resolves to 0. */
CYBER_HDC_BASE inline bool majority_bit(uint64_t ones, uint64_t zeros) noexcept {
    return ones > zeros;
}

} // namespace

CYBER_HDC_BASE HdcDispatchCounters hdc_dispatch_counters() noexcept {
    return HdcDispatchCounters{
        g_scalar_calls.load(std::memory_order_relaxed),
        g_avx2_calls.load(std::memory_order_relaxed),
        g_avx2_fallback_calls.load(std::memory_order_relaxed),
    };
}

CYBER_HDC_BASE void reset_hdc_dispatch_counters() noexcept {
    g_scalar_calls.store(0, std::memory_order_relaxed);
    g_avx2_calls.store(0, std::memory_order_relaxed);
    g_avx2_fallback_calls.store(0, std::memory_order_relaxed);
}

/* ============================================================================
 * bind (XOR)
 * ========================================================================== */

CYBER_HDC_BASE Hv bind_scalar(const Hv& a, const Hv& b) noexcept {
    note_scalar_call();
    Hv out;
    for (size_t i = 0; i < Hv::kWords; ++i) {
        out.words[i] = a.words[i] ^ b.words[i];
    }
    return out;
}

CYBER_HDC_AVX2 Hv bind(const Hv& a, const Hv& b) noexcept {
    if (!avx2_ok()) {
        note_avx2_fallback();
        return bind_scalar(a, b);
    }
    note_avx2_call();
    Hv out;
    size_t i = 0;
    for (; i + 4 <= Hv::kWords; i += 4) {
        __m256i va = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a.words.data() + i));
        __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b.words.data() + i));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out.words.data() + i),
                           _mm256_xor_si256(va, vb));
    }
    for (; i < Hv::kWords; ++i) {
        out.words[i] = a.words[i] ^ b.words[i];
    }
    return out;
}

/* ============================================================================
 * bundle_majority
 * ========================================================================== */

CYBER_HDC_BASE Hv bundle_majority_scalar(const std::vector<Hv>& inputs) {
    note_scalar_call();
    Hv out;
    const uint64_t n = static_cast<uint64_t>(inputs.size());
    if (n == 0) return out;
    for (size_t w = 0; w < Hv::kWords; ++w) {
        for (size_t b = 0; b < 64; ++b) {
            uint64_t ones = 0;
            for (const Hv& h : inputs) {
                ones += (h.words[w] >> b) & 1ULL;
            }
            const uint64_t zeros = n - ones;
            if (majority_bit(ones, zeros)) out.words[w] |= (1ULL << b);
        }
    }
    return out;
}

CYBER_HDC_AVX2 Hv bundle_majority(const std::vector<Hv>& inputs) {
    if (!avx2_ok() || inputs.size() < 2) {
        note_avx2_fallback();
        return bundle_majority_scalar(inputs);
    }
    note_avx2_call();

    Hv out;
    const uint64_t n = static_cast<uint64_t>(inputs.size());

    /* Bit-sliced binary counters: ctr[k] holds bit k of the per-bit count for
     * 4 words (256 bits) at a time. Adding one hypervector is an exact ripple
     * carry over XOR/AND. Works for up to 2^64 inputs. */
    for (size_t blk = 0; blk + 4 <= Hv::kWords; blk += 4) {
        alignas(32) __m256i ctr[64];
        for (int k = 0; k < 64; ++k) ctr[k] = _mm256_setzero_si256();

        for (const Hv& h : inputs) {
            __m256i carry = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(h.words.data() + blk));
            int k = 0;
            while (!_mm256_testz_si256(carry, carry)) {
                const __m256i next_carry = _mm256_and_si256(ctr[k], carry);
                ctr[k] = _mm256_xor_si256(ctr[k], carry);
                carry  = next_carry;
                ++k;
            }
        }

        alignas(32) uint64_t counter_bits[64][4];
        for (int k = 0; k < 64; ++k) {
            _mm256_store_si256(reinterpret_cast<__m256i*>(counter_bits[k]), ctr[k]);
        }

        for (int w = 0; w < 4; ++w) {
            uint64_t word = 0;
            for (int b = 0; b < 64; ++b) {
                uint64_t ones = 0;
                for (int k = 0; k < 64; ++k) {
                    ones |= ((counter_bits[k][w] >> b) & 1ULL) << k;
                }
                const uint64_t zeros = n - ones;
                if (majority_bit(ones, zeros)) word |= (1ULL << b);
            }
            out.words[blk + static_cast<size_t>(w)] = word;
        }
    }
    return out;
}

/* ============================================================================
 * permute (cyclic left bit rotation)
 * ========================================================================== */

CYBER_HDC_BASE Hv permute_scalar(const Hv& v, size_t shift) noexcept {
    note_scalar_call();
    const size_t N = Hv::kWords;
    const size_t s = shift % Hv::kBits;
    const size_t w = s / 64;
    const uint32_t b = static_cast<uint32_t>(s % 64);
    Hv out;
    for (size_t j = 0; j < N; ++j) {
        const size_t src  = (j + N - w) % N;
        const size_t prev = (j + N - w - 1) % N;
        if (b == 0) {
            out.words[j] = v.words[src];
        } else {
            out.words[j] = (v.words[src] << b) | (v.words[prev] >> (64 - b));
        }
    }
    return out;
}

CYBER_HDC_AVX2 Hv permute(const Hv& v, size_t shift) noexcept {
    if (!avx2_ok()) {
        note_avx2_fallback();
        return permute_scalar(v, shift);
    }
    note_avx2_call();
    const size_t N = Hv::kWords;
    const size_t s = shift % Hv::kBits;
    const size_t w = s / 64;
    const uint32_t b = static_cast<uint32_t>(s % 64);
    const long long* base = reinterpret_cast<const long long*>(v.words.data());
    const __m256i vshift_l = _mm256_set1_epi64x(static_cast<long long>(b));
    const __m256i vshift_r = _mm256_set1_epi64x(static_cast<long long>(64 - b));
    Hv out;
    for (size_t j = 0; j < N; j += 4) {
        long long idx0[4];
        long long idx1[4];
        for (int lane = 0; lane < 4; ++lane) {
            const long long t = static_cast<long long>(j + static_cast<size_t>(lane));
            idx0[lane] = (t - static_cast<long long>(w) + static_cast<long long>(N)) %
                         static_cast<long long>(N);
            idx1[lane] = (t - static_cast<long long>(w) - 1 + static_cast<long long>(N)) %
                         static_cast<long long>(N);
        }
        __m256i vi0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(idx0));
        __m256i vi1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(idx1));
        __m256i v0 = _mm256_i64gather_epi64(base, vi0, 8);
        __m256i result = v0;
        if (b != 0) {
            __m256i v1 = _mm256_i64gather_epi64(base, vi1, 8);
            result = _mm256_or_si256(_mm256_sllv_epi64(v0, vshift_l),
                                    _mm256_srlv_epi64(v1, vshift_r));
        }
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out.words.data() + j), result);
    }
    return out;
}

/* ============================================================================
 * hamming / similarity
 * ========================================================================== */

CYBER_HDC_BASE uint32_t hamming_scalar(const Hv& a, const Hv& b) noexcept {
    note_scalar_call();
    uint32_t d = 0;
    for (size_t i = 0; i < Hv::kWords; ++i) {
        d += static_cast<uint32_t>(__builtin_popcountll(a.words[i] ^ b.words[i]));
    }
    return d;
}

CYBER_HDC_AVX2 uint32_t hamming(const Hv& a, const Hv& b) noexcept {
    if (!avx2_ok()) {
        note_avx2_fallback();
        return hamming_scalar(a, b);
    }
    note_avx2_call();
    __m256i acc = _mm256_setzero_si256();
    size_t i = 0;
    for (; i + 4 <= Hv::kWords; i += 4) {
        __m256i va = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a.words.data() + i));
        __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b.words.data() + i));
        const __m256i x = _mm256_xor_si256(va, vb);
        acc = _mm256_add_epi64(acc, popcount256_epi8(x));
    }
    uint32_t d = hsum_popcount(acc);
    for (; i < Hv::kWords; ++i) {
        d += static_cast<uint32_t>(__builtin_popcountll(a.words[i] ^ b.words[i]));
    }
    return d;
}

CYBER_HDC_BASE double similarity(const Hv& a, const Hv& b) noexcept {
    return 1.0 - static_cast<double>(hamming(a, b)) / static_cast<double>(Hv::kBits);
}

/* ============================================================================
 * f64 dot product (AVX2 float multiply, double accumulation)
 * ========================================================================== */

CYBER_HDC_BASE double dot_f64_scalar(const float* a, const float* b, size_t n) noexcept {
    note_scalar_call();
    double sum = 0.0;
    for (size_t i = 0; i < n; ++i) {
        sum += static_cast<double>(a[i]) * static_cast<double>(b[i]);
    }
    return sum;
}

CYBER_HDC_AVX2 double dot_f64(const float* a, const float* b, size_t n) noexcept {
    if (!avx2_ok() || n < 4) {
        note_avx2_fallback();
        return dot_f64_scalar(a, b, n);
    }
    note_avx2_call();
    __m256d acc = _mm256_setzero_pd();
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        __m128 af = _mm_loadu_ps(a + i);
        __m128 bf = _mm_loadu_ps(b + i);
        __m256d ad = _mm256_cvtps_pd(af);
        __m256d bd = _mm256_cvtps_pd(bf);
        acc = _mm256_add_pd(acc, _mm256_mul_pd(ad, bd));
    }
    alignas(32) double lanes[4];
    _mm256_store_pd(lanes, acc);
    double sum = lanes[0] + lanes[1] + lanes[2] + lanes[3];
    for (; i < n; ++i) {
        sum += static_cast<double>(a[i]) * static_cast<double>(b[i]);
    }
    return sum;
}

/* ============================================================================
 * Modern Hopfield top-k retrieval
 * ========================================================================== */

CYBER_HDC_BASE std::vector<size_t> hopfield_retrieve(const std::vector<std::vector<float>>& patterns,
                                     const std::vector<float>& query,
                                     const HopfieldConfig& config) {
    std::vector<size_t> result;
    const size_t n = patterns.size();
    if (n == 0 || query.empty() || config.top_k == 0) return result;

    /* Scores s_i = beta * <pattern_i, query>. A dimension mismatch is typed
     * absence (-infinity), never a zero-filled dot product. */
    std::vector<double> scores(n, -std::numeric_limits<double>::infinity());
    double max_score = -std::numeric_limits<double>::infinity();
    for (size_t i = 0; i < n; ++i) {
        if (patterns[i].size() != query.size()) continue;
        scores[i] = config.beta * dot_f64(patterns[i].data(), query.data(), query.size());
        if (scores[i] > max_score) max_score = scores[i];
    }
    if (!std::isfinite(max_score)) return result; // every pattern was NODATA

    /* Stable softmax: subtract the max before exp. */
    std::vector<double> probs(n, 0.0);
    double denom = 0.0;
    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(scores[i])) continue;
        probs[i] = std::exp(scores[i] - max_score);
        denom += probs[i];
    }
    if (!(denom > 0.0)) return result;
    for (size_t i = 0; i < n; ++i) probs[i] /= denom;

    /* Deterministic top-k over the patterns that actually had a score:
     * probability descending, index ascending on ties. */
    std::vector<size_t> order;
    order.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        if (std::isfinite(scores[i])) order.push_back(i);
    }
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        if (probs[a] != probs[b]) return probs[a] > probs[b];
        return a < b;
    });
    const size_t k = std::min(config.top_k, order.size());
    result.assign(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(k));
    return result;
}

/* ============================================================================
 * Plan 30 L7.3 · 10,000-bit binary HDC pre-filter in front of HnswIndex.
 *
 * 157 uint64_t words = 10,048 bits, of which 10,000 are live and the 48 pad
 * bits are always zero. Hamming distance is AVX2 XOR + byte-LUT popcount with a
 * scalar oracle. The pre-filter is exact branch-and-bound: partial (prefix)
 * distances are a lower bound on the full distance, so a candidate is only
 * pruned once its partial distance exceeds the current k-th best full
 * distance. Recall therefore equals exact search by construction, while far
 * candidates are abandoned after a fraction of their words.
 * ========================================================================== */

namespace binary {

inline constexpr size_t kHv10kBits  = 10000;
inline constexpr size_t kHv10kWords = (kHv10kBits + 63) / 64; // 157

struct Hv10k {
    static constexpr size_t kBits  = kHv10kBits;
    static constexpr size_t kWords = kHv10kWords;
    std::array<uint64_t, kWords> words{};
    bool operator==(const Hv10k&) const noexcept = default;
};

CYBER_HDC_BASE uint32_t hamming10k_scalar(const Hv10k& a, const Hv10k& b) noexcept {
    uint32_t d = 0;
    for (size_t i = 0; i < Hv10k::kWords; ++i) {
        d += static_cast<uint32_t>(__builtin_popcountll(a.words[i] ^ b.words[i]));
    }
    return d;
}

CYBER_HDC_AVX2 uint32_t hamming10k(const Hv10k& a, const Hv10k& b) noexcept {
    if (!avx2_ok()) return hamming10k_scalar(a, b);
    __m256i acc = _mm256_setzero_si256();
    size_t i = 0;
    for (; i + 4 <= Hv10k::kWords; i += 4) {
        const __m256i va = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a.words.data() + i));
        const __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b.words.data() + i));
        acc = _mm256_add_epi64(acc, popcount256_epi8(_mm256_xor_si256(va, vb)));
    }
    uint32_t d = hsum_popcount(acc);
    for (; i < Hv10k::kWords; ++i) {
        d += static_cast<uint32_t>(__builtin_popcountll(a.words[i] ^ b.words[i]));
    }
    return d;
}

/* Hamming distance over words [begin, end) (each partial is a lower bound on
 * the full distance because every extra word only adds mismatches). */
CYBER_HDC_AVX2 uint32_t hamming10k_range(const Hv10k& a, const Hv10k& b, size_t begin, size_t end) noexcept {
    end = std::min(end, Hv10k::kWords);
    uint32_t d = 0;
    size_t i = begin;
    if (avx2_ok()) {
        __m256i acc = _mm256_setzero_si256();
        for (; i + 4 <= end; i += 4) {
            const __m256i va = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a.words.data() + i));
            const __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b.words.data() + i));
            acc = _mm256_add_epi64(acc, popcount256_epi8(_mm256_xor_si256(va, vb)));
        }
        d = hsum_popcount(acc);
    }
    for (; i < end; ++i) {
        d += static_cast<uint32_t>(__builtin_popcountll(a.words[i] ^ b.words[i]));
    }
    return d;
}

CYBER_HDC_BASE Hv10k bind10k(const Hv10k& a, const Hv10k& b) noexcept {
    Hv10k out;
    for (size_t i = 0; i < Hv10k::kWords; ++i) out.words[i] = a.words[i] ^ b.words[i];
    return out;
}

/* Cyclic left bit rotation of exactly the 10,000 live bits. A word-level
 * rotation over the 157-word storage would rotate 10,048 bits and lose the 48
 * live bits that cross into the pad region, so the rotation is defined on the
 * live bit count and the pad bits stay zero. */
CYBER_HDC_BASE Hv10k permute10k(const Hv10k& v, size_t shift) noexcept {
    const size_t s = shift % Hv10k::kBits;
    Hv10k out;
    if (s == 0) {
        out = v;
    } else {
        for (size_t j = 0; j < Hv10k::kBits; ++j) {
            const size_t src = (j + Hv10k::kBits - s) % Hv10k::kBits;
            const uint64_t bit = (v.words[src / 64] >> (src % 64)) & 1ull;
            out.words[j / 64] |= bit << (j % 64);
        }
    }
    constexpr size_t kPad = Hv10k::kWords * 64 - Hv10k::kBits;
    if (kPad != 0) out.words[Hv10k::kWords - 1] &= (~0ull >> kPad);
    return out;
}

/* Token symbol: k = 8 SHA-256-derived bit positions, spread by a slot salt
 * (a position-dependent permutation keeps token order distinguishable). */
CYBER_HDC_BASE Hv10k token_symbol(std::string_view token, uint32_t slot) {
    Hv10k h;
    const std::string digest = ::cyber::core::sha256_hex(token);
    auto hexval = [](char c) -> uint32_t {
        if (c >= '0' && c <= '9') return static_cast<uint32_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint32_t>(c - 'a' + 10);
        return 0;
    };
    for (uint32_t p = 0; p < 8; ++p) {
        const size_t at = (static_cast<size_t>(p) * 8) % std::max<size_t>(digest.size(), 1);
        const uint32_t byte = (at + 1 < digest.size())
                                  ? (hexval(digest[at]) * 16u + hexval(digest[at + 1]))
                                  : hexval(digest[at]);
        const uint32_t pos = (byte * 257u + p * 1237u + slot * 7919u) % static_cast<uint32_t>(kHv10kBits);
        h.words[pos / 64] |= (1ull << (pos % 64));
    }
    return h;
}

/* Sequence encoding: XOR of slot-permuted token symbols (binding, no bundle). */
CYBER_HDC_BASE Hv10k encode_tokens(const std::vector<std::string>& tokens) {
    Hv10k h;
    for (size_t i = 0; i < tokens.size(); ++i) {
        h = bind10k(h, permute10k(token_symbol(tokens[i], static_cast<uint32_t>(i)), i * 13));
    }
    return h;
}

struct PrefilterStats {
    size_t screened{0};       // database vectors considered
    size_t prefix_pruned{0};   // abandoned before all words were read
    size_t full_evaluated{0};  // candidates whose full 10,000-bit distance was computed
};

/* Exact top-k by branch-and-bound over cumulative word checkpoints. Returns ids
 * ordered by (Hamming distance ascending, id ascending). */
CYBER_HDC_BASE std::vector<uint32_t> prefilter_topk(const Hv10k& q, const std::vector<Hv10k>& db, size_t k,
                                    PrefilterStats* stats = nullptr) {
    PrefilterStats local;
    std::vector<uint32_t> result;
    if (k == 0 || db.empty()) {
        if (stats) *stats = local;
        return result;
    }
    k = std::min(k, db.size());
    local.screened = db.size();

    /* Max-heap of (distance, id): the top is the worst kept candidate. */
    std::priority_queue<std::pair<uint32_t, uint32_t>> heap;
    for (size_t i = 0; i < k; ++i) {
        const uint32_t d = hamming10k(q, db[i]);
        ++local.full_evaluated;
        heap.push({d, static_cast<uint32_t>(i)});
    }

    static constexpr size_t kCheckpoints[] = {16, 32, 64, 128, Hv10k::kWords};
    for (size_t i = k; i < db.size(); ++i) {
        const uint32_t worst = heap.top().first;
        uint32_t partial = 0;
        size_t scanned = 0;
        bool pruned = false;
        for (size_t cp : kCheckpoints) {
            partial += hamming10k_range(q, db[i], scanned, cp);
            scanned = cp;
            if (partial > worst) { pruned = true; break; }
        }
        if (pruned) {
            ++local.prefix_pruned;
            continue;
        }
        ++local.full_evaluated;
        if (partial < worst) {
            heap.pop();
            heap.push({partial, static_cast<uint32_t>(i)});
        }
    }

    result.reserve(k);
    while (!heap.empty()) {
        result.push_back(heap.top().second);
        heap.pop();
    }
    std::sort(result.begin(), result.end(), [&](uint32_t a, uint32_t b) {
        const uint32_t da = hamming10k(q, db[a]);
        const uint32_t db_ = hamming10k(q, db[b]);
        if (da != db_) return da < db_;
        return a < b;
    });
    if (stats) *stats = local;
    return result;
}

/* HDC pre-filter in front of the HNSW index.
 *
 * The pre-filter supplies the eligible candidate set (pruned branch-and-bound,
 * so it contains the exact Hamming top-`candidate_cap`), HNSW navigates the
 * graph, and only hits inside the candidate set are kept; if HNSW returns too
 * few, the remaining candidates fill the result in exact Hamming order. The
 * reported distance is the exact 10,000-bit Hamming distance, never HNSW's
 * float distance.
 *
 * Hook (parent): HnswIndex::search() has no candidate-mask parameter, so HNSW
 * still explores its whole graph and the pruning happens on the result set and
 * in the HDC verification. A `search_subset(q, dim, k, ef, allowed_ids)` in
 * hnsw.hpp/.cpp (owned by another lane) would prune inside the traversal too. */
CYBER_HDC_BASE std::vector<std::pair<uint32_t, float>> hnsw_search_prefiltered(
    const ::cyber::ann::HnswIndex& index, const Hv10k& q, const std::vector<Hv10k>& db, size_t k,
    size_t ef, size_t candidate_cap, PrefilterStats* stats = nullptr) {
    std::vector<std::pair<uint32_t, float>> out;
    if (k == 0 || db.empty() || index.size() == 0) {
        if (stats) *stats = PrefilterStats{};
        return out;
    }
    const size_t cap = std::max(k, candidate_cap);
    const std::vector<uint32_t> candidates = prefilter_topk(q, db, cap, stats);

    std::vector<float> qf(kHv10kBits);
    for (size_t bit = 0; bit < kHv10kBits; ++bit) {
        qf[bit] = ((q.words[bit / 64] >> (bit % 64)) & 1ull) ? 1.0f : -1.0f;
    }
    const size_t hnsw_k = std::min(cap, index.size());
    const auto hits = index.search(qf.data(), qf.size(), hnsw_k, ef);

    std::vector<bool> allowed(db.size(), false);
    for (uint32_t id : candidates) {
        if (id < allowed.size()) allowed[id] = true;
    }
    std::vector<bool> taken(db.size(), false);
    for (const auto& hit : hits) {
        if (hit.first < allowed.size() && allowed[hit.first] && !taken[hit.first]) {
            taken[hit.first] = true;
            out.push_back({hit.first, static_cast<float>(hamming10k(q, db[hit.first]))});
        }
    }
    for (uint32_t id : candidates) {
        if (out.size() >= k) break;
        if (id < taken.size() && !taken[id]) {
            taken[id] = true;
            out.push_back({id, static_cast<float>(hamming10k(q, db[id]))});
        }
    }
    out.resize(std::min(out.size(), k));
    return out;
}

} // namespace binary

} // namespace cyber::hdc
