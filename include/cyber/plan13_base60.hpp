#pragma once

/* Plan 13 M13-07 / §20: base-60 mixed-radix index and exact Q60 rationals.
 *
 * Classical deterministic CPU arithmetic only; no quantum speedup is claimed.
 *
 * What is implemented here:
 *  - exact base-60 integer codec (digits 0..59) for uint64_t values;
 *  - digit extraction by reciprocal multiply (Granlund-Montgomery): the
 *    quotient is a high half of a product with ceil(2^N/60), followed by one
 *    exact remainder correction; a scalar twin and an AVX2 batch twin that
 *    must agree bit-for-bit;
 *  - Q60 = { a / 60^k } exact rationals over unsigned __int128 numerators,
 *    closed under +, -, * and exact division by any n | 60^k, with overflow
 *    reported as a typed Status instead of wrapping;
 *  - the honest node layouts: a 60 x uint32 child array is 240 B = 4 cache
 *    lines (the "one cache line" claim is arithmetically false), plus a
 *    bitmap + rank-packed alternative whose hot metadata fits one line;
 *  - a binary-trie matched control and a deterministic set-associative LRU
 *    cache model used to compare LLC-model misses per lookup at equal node
 *    bytes.  The model is NOT hardware LLC evidence: without PMU counters
 *    that arm is NODATA:no-perf-counter.
 *
 * AVX2 entry points use a per-function target attribute and a runtime
 * attestation; on a host without AVX2 the scalar twin runs and is recorded as
 * a fallback, never as AVX2.
 */

#include "cyber/cognitive.hpp"

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

namespace cyber::base60 {

/* ------------------------------------------------------------------ */
/* Status and constants                                                */
/* ------------------------------------------------------------------ */

enum class Status : uint8_t {
    Ok = 0,
    Overflow,
    InvalidDigit,
    InvalidScale,
    NotRepresentable,
    NonFinite,
    Empty,
    CapacityExceeded,
    InvalidKey,
};

inline const char* to_string(Status status) noexcept {
    switch (status) {
    case Status::Ok: return "ok";
    case Status::Overflow: return "overflow";
    case Status::InvalidDigit: return "invalid-digit";
    case Status::InvalidScale: return "invalid-scale";
    case Status::NotRepresentable: return "not-representable";
    case Status::NonFinite: return "non-finite";
    case Status::Empty: return "empty";
    case Status::CapacityExceeded: return "capacity-exceeded";
    case Status::InvalidKey: return "invalid-key";
    }
    return "unknown";
}

inline constexpr uint32_t kRadix = 60;
/* 60^10 < 2^64 < 60^11, so a uint64_t needs at most 11 base-60 digits. */
inline constexpr size_t kMaxU64Digits = 11;
/* 60^20 < 2^128; a Q60 scale beyond this cannot be held exactly. */
inline constexpr size_t kMaxScale = 20;

inline constexpr uint32_t kNoChild = 0xFFFFFFFFu;

constexpr uint64_t pow60_u64(size_t k) noexcept {
    uint64_t v = 1;
    for (size_t i = 0; i < k; ++i) v *= 60u;
    return v;
}

constexpr unsigned __int128 pow60_u128(size_t k) noexcept {
    unsigned __int128 v = 1;
    for (size_t i = 0; i < k; ++i) v *= 60u;
    return v;
}

/* ------------------------------------------------------------------ */
/* Reciprocal-multiply division by 60                                  */
/* ------------------------------------------------------------------ */

/* m = ceil(2^32 / 60); m * 60 - 2^32 = 44 < 60, so one remainder correction
 * makes q = floor(x / 60) exact for every uint32_t x. */
inline constexpr uint32_t kReciprocal60U32 = 71582789u;
/* m = ceil(2^64 / 60); m * 60 - 2^64 = 44 < 60 (same error), exact for every
 * uint64_t x after one correction. */
inline constexpr uint64_t kReciprocal60U64 = 307445734561825861ull;

struct DivMod60 {
    uint64_t quotient = 0;
    uint32_t remainder = 0;
};

inline DivMod60 divmod60_scalar(uint64_t x) noexcept {
    DivMod60 out;
    const uint64_t hi = static_cast<uint64_t>(
        (static_cast<unsigned __int128>(x) * kReciprocal60U64) >> 64);
    uint64_t q = hi;
    uint64_t r = x - q * 60u;
    /* q is floor(x/60) or floor(x/60)+1; the wrapped remainder is huge. */
    if (r >= 60u) {
        --q;
        r += 60u;
    }
    out.quotient = q;
    out.remainder = static_cast<uint32_t>(r);
    return out;
}

struct BatchDiv60 {
    uint32_t quotient = 0;
    uint32_t remainder = 0;
};

struct Base60DispatchCounters {
    uint64_t scalar_calls = 0;
    uint64_t avx2_calls = 0;
    uint64_t avx2_fallback_calls = 0;
};

inline Base60DispatchCounters& dispatch_counters_ref() noexcept {
    static Base60DispatchCounters counters;
    return counters;
}

inline Base60DispatchCounters dispatch_counters() noexcept {
    return dispatch_counters_ref();
}

inline void reset_dispatch_counters() noexcept {
    dispatch_counters_ref() = Base60DispatchCounters{};
}

inline size_t divmod60_batch_scalar(const uint32_t* in, BatchDiv60* out,
                                   size_t n) noexcept {
    if (in == nullptr || out == nullptr) return 0;
    for (size_t i = 0; i < n; ++i) {
        const uint64_t prod =
            static_cast<uint64_t>(in[i]) * kReciprocal60U32;
        uint32_t q = static_cast<uint32_t>(prod >> 32);
        uint32_t r = in[i] - q * 60u;
        if (r >= 60u) {
            --q;
            r += 60u;
        }
        out[i].quotient = q;
        out[i].remainder = r;
    }
    return n;
}

#if defined(__x86_64__) || defined(__i386__)
#define CYBER_BASE60_AVX2 __attribute__((target("avx2")))
#else
#define CYBER_BASE60_AVX2
#endif

CYBER_BASE60_AVX2 inline size_t divmod60_batch_avx2_kernel(
    const uint32_t* in, BatchDiv60* out, size_t n) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    size_t i = 0;
    const __m256i magic = _mm256_set1_epi64x(
        static_cast<long long>(kReciprocal60U32));
    const __m256i sixty = _mm256_set1_epi32(60);
    const __m256i zero = _mm256_setzero_si256();
    for (; i + 8 <= n; i += 8) {
        const __m256i x = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(in + i));
        /* Even 32-bit lanes: low half of each 64-bit element. */
        const __m256i even_prod = _mm256_mul_epu32(x, magic);
        /* Odd 32-bit lanes: shift them into the low half first. */
        const __m256i odd_prod =
            _mm256_mul_epu32(_mm256_srli_epi64(x, 32), magic);
        const __m256i even_q = _mm256_srli_epi64(even_prod, 32);
        const __m256i odd_q = _mm256_srli_epi64(odd_prod, 32);
        __m256i q = _mm256_blend_epi32(even_q, _mm256_slli_epi64(odd_q, 32),
                                      static_cast<int>(0xAA));
        __m256i r = _mm256_sub_epi32(x, _mm256_mullo_epi32(q, sixty));
        /* One exact correction: q is floor(x/60) or one larger.  When it is
         * one larger the unsigned remainder wrapped to a value whose signed
         * interpretation is negative; that is the exact detector. */
        const __m256i wrap = _mm256_cmpgt_epi32(zero, r);
        q = _mm256_sub_epi32(q, _mm256_and_si256(wrap, _mm256_set1_epi32(1)));
        r = _mm256_add_epi32(r, _mm256_and_si256(wrap, sixty));
        /* Interleave q and r as the scalar layout: {q, r} per element. */
        const __m256i q_even = _mm256_and_si256(q, _mm256_set1_epi64x(0xFFFFFFFFull));
        const __m256i q_odd = _mm256_srli_epi64(q, 32);
        const __m256i r_even = _mm256_and_si256(r, _mm256_set1_epi64x(0xFFFFFFFFull));
        const __m256i r_odd = _mm256_srli_epi64(r, 32);
        /* 64-bit elements are [q0,q2,q4,q6] and [q1,q3,q5,q7]; interleave and
         * reorder to the scalar order [q0..q3] / [q4..q7]. */
        const __m256i q_lo_pairs = _mm256_unpacklo_epi64(q_even, q_odd);
        const __m256i q_hi_pairs = _mm256_unpackhi_epi64(q_even, q_odd);
        const __m256i r_lo_pairs = _mm256_unpacklo_epi64(r_even, r_odd);
        const __m256i r_hi_pairs = _mm256_unpackhi_epi64(r_even, r_odd);
        const __m256i q_lo = _mm256_permute2x128_si256(q_lo_pairs, q_hi_pairs, 0x20);
        const __m256i q_hi = _mm256_permute2x128_si256(q_lo_pairs, q_hi_pairs, 0x31);
        const __m256i r_lo = _mm256_permute2x128_si256(r_lo_pairs, r_hi_pairs, 0x20);
        const __m256i r_hi = _mm256_permute2x128_si256(r_lo_pairs, r_hi_pairs, 0x31);
        const __m256i lo = _mm256_or_si256(q_lo, _mm256_slli_epi64(r_lo, 32));
        const __m256i hi = _mm256_or_si256(q_hi, _mm256_slli_epi64(r_hi, 32));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + i), lo);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + i + 4), hi);
    }
    if (i < n) {
        (void)divmod60_batch_scalar(in + i, out + i, n - i);
    }
    return n;
#else
    (void)in;
    (void)out;
    (void)n;
    return 0;
#endif
}

/* Runtime dispatch: attested AVX2 runs the vector twin, otherwise the scalar
 * oracle runs and the fallback is recorded. */
inline size_t divmod60_batch(const uint32_t* in, BatchDiv60* out,
                            size_t n) noexcept {
    if (in == nullptr || out == nullptr) return 0;
    if (cyber::cognitive::avx2_attested()) {
        dispatch_counters_ref().avx2_calls++;
        return divmod60_batch_avx2_kernel(in, out, n);
    }
    dispatch_counters_ref().avx2_fallback_calls++;
    dispatch_counters_ref().scalar_calls++;
    return divmod60_batch_scalar(in, out, n);
}

/* ------------------------------------------------------------------ */
/* Base-60 integer codec                                               */
/* ------------------------------------------------------------------ */

/* Least-significant digit first. */
struct Digits60 {
    std::array<uint8_t, kMaxU64Digits> digit{};
    size_t count = 0;
};

inline bool valid_digits(const Digits60& digits) noexcept {
    if (digits.count == 0 || digits.count > kMaxU64Digits) return false;
    for (size_t i = 0; i < digits.count; ++i) {
        if (digits.digit[i] >= kRadix) return false;
    }
    if (digits.count == kMaxU64Digits &&
        digits.digit[kMaxU64Digits - 1] > 30) {
        return false; /* floor((2^64-1)/60^10) == 30 */
    }
    return true;
}

inline Status encode_u64(uint64_t value, Digits60& out) noexcept {
    out = Digits60{};
    size_t n = 0;
    do {
        if (n >= kMaxU64Digits) return Status::Overflow;
        const DivMod60 dm = divmod60_scalar(value);
        out.digit[n++] = static_cast<uint8_t>(dm.remainder);
        value = dm.quotient;
    } while (value != 0);
    out.count = n;
    return Status::Ok;
}

inline Status decode_u64(const Digits60& digits, uint64_t& out) noexcept {
    if (!valid_digits(digits)) return Status::InvalidDigit;
    unsigned __int128 acc = 0;
    for (size_t i = digits.count; i-- > 0;) {
        acc = acc * kRadix + digits.digit[i];
        if (acc > std::numeric_limits<uint64_t>::max()) return Status::Overflow;
    }
    out = static_cast<uint64_t>(acc);
    return Status::Ok;
}

/* ------------------------------------------------------------------ */
/* Q60 exact rationals: a / 60^scale                                    */
/* ------------------------------------------------------------------ */

struct Q60 {
    unsigned __int128 num = 0;
    uint32_t scale = 0;
    bool negative = false;
    Status status = Status::Ok;

    bool ok() const noexcept { return status == Status::Ok; }
};

inline bool mul_u128_checked(unsigned __int128 a, unsigned __int128 b,
                             unsigned __int128& out) noexcept {
    return !__builtin_mul_overflow(a, b, &out);
}

inline bool add_u128_checked(unsigned __int128 a, unsigned __int128 b,
                             unsigned __int128& out) noexcept {
    return !__builtin_add_overflow(a, b, &out);
}

inline Q60 invalid_q60(Status status) noexcept {
    Q60 q;
    q.status = status;
    return q;
}

inline Q60 normalize_q60(unsigned __int128 num, uint32_t scale,
                         bool negative) noexcept {
    if (scale > kMaxScale) return invalid_q60(Status::InvalidScale);
    while (scale > 0 && (num % kRadix) == 0) {
        num /= kRadix;
        --scale;
    }
    Q60 q;
    q.num = num;
    q.scale = scale;
    q.negative = (num == 0) ? false : negative;
    q.status = Status::Ok;
    return q;
}

inline Q60 make_q60(int64_t numerator, uint32_t scale) noexcept {
    const uint64_t magnitude =
        numerator < 0 ? static_cast<uint64_t>(-(numerator + 1)) + 1u
                      : static_cast<uint64_t>(numerator);
    return normalize_q60(static_cast<unsigned __int128>(magnitude), scale,
                         numerator < 0);
}

inline bool q60_equal(const Q60& a, const Q60& b) noexcept {
    if (!a.ok() || !b.ok()) return false;
    return a.num == b.num && a.scale == b.scale && a.negative == b.negative;
}

inline int q60_compare(const Q60& a, const Q60& b, Status& status) noexcept {
    status = Status::Ok;
    if (!a.ok() || !b.ok()) {
        status = Status::NonFinite;
        return 0;
    }
    const uint32_t scale = a.scale > b.scale ? a.scale : b.scale;
    unsigned __int128 an = a.num;
    unsigned __int128 bn = b.num;
    if (a.scale < scale &&
        !mul_u128_checked(an, pow60_u128(scale - a.scale), an)) {
        status = Status::Overflow;
        return 0;
    }
    if (b.scale < scale &&
        !mul_u128_checked(bn, pow60_u128(scale - b.scale), bn)) {
        status = Status::Overflow;
        return 0;
    }
    const int sign_a = a.negative ? -1 : 1;
    const int sign_b = b.negative ? -1 : 1;
    if (a.num == 0 || b.num == 0) {
        const int sa = a.num == 0 ? 0 : sign_a;
        const int sb = b.num == 0 ? 0 : sign_b;
        return sa < sb ? -1 : (sa > sb ? 1 : 0);
    }
    if (sign_a != sign_b) return sign_a < sign_b ? -1 : 1;
    const int magnitude = an < bn ? -1 : (an > bn ? 1 : 0);
    return sign_a * magnitude;
}

inline Q60 add_q60(const Q60& a, const Q60& b) noexcept {
    if (!a.ok() || !b.ok()) return invalid_q60(Status::NonFinite);
    if (a.num == 0) return b;
    if (b.num == 0) return a;
    const uint32_t scale = a.scale > b.scale ? a.scale : b.scale;
    unsigned __int128 an = a.num;
    unsigned __int128 bn = b.num;
    if (a.scale < scale &&
        !mul_u128_checked(an, pow60_u128(scale - a.scale), an)) {
        return invalid_q60(Status::Overflow);
    }
    if (b.scale < scale &&
        !mul_u128_checked(bn, pow60_u128(scale - b.scale), bn)) {
        return invalid_q60(Status::Overflow);
    }
    unsigned __int128 sum = 0;
    bool negative = false;
    if (a.negative == b.negative) {
        if (!add_u128_checked(an, bn, sum)) return invalid_q60(Status::Overflow);
        negative = a.negative;
    } else if (an >= bn) {
        sum = an - bn;
        negative = a.negative;
    } else {
        sum = bn - an;
        negative = b.negative;
    }
    return normalize_q60(sum, scale, negative);
}

inline Q60 sub_q60(const Q60& a, const Q60& b) noexcept {
    Q60 negated = b;
    negated.negative = b.num == 0 ? false : !b.negative;
    return add_q60(a, negated);
}

inline Q60 mul_q60(const Q60& a, const Q60& b) noexcept {
    if (!a.ok() || !b.ok()) return invalid_q60(Status::NonFinite);
    if (a.scale + b.scale > kMaxScale) return invalid_q60(Status::Overflow);
    unsigned __int128 product = 0;
    if (!mul_u128_checked(a.num, b.num, product)) {
        return invalid_q60(Status::Overflow);
    }
    return normalize_q60(product, a.scale + b.scale, a.negative != b.negative);
}

/* Exact division by n when n | 60^k for some k <= kMaxScale.  Any other
 * divisor is NotRepresentable: the result is not a finite Q60. */
inline Q60 div_by_q60(const Q60& a, uint64_t divisor) noexcept {
    if (!a.ok()) return invalid_q60(Status::NonFinite);
    if (divisor == 0) return invalid_q60(Status::NotRepresentable);
    uint64_t rest = divisor;
    uint32_t twos = 0;
    uint32_t threes = 0;
    uint32_t fives = 0;
    while ((rest & 1u) == 0) {
        rest >>= 1u;
        ++twos;
    }
    while (rest % 3u == 0) {
        rest /= 3u;
        ++threes;
    }
    while (rest % 5u == 0) {
        rest /= 5u;
        ++fives;
    }
    if (rest != 1) return invalid_q60(Status::NotRepresentable);
    const uint32_t k2 = (twos + 1u) / 2u; /* 60 = 2^2 * 3 * 5 */
    uint32_t need = k2 > threes ? k2 : threes;
    if (fives > need) need = fives;
    if (a.scale + need > kMaxScale) return invalid_q60(Status::Overflow);
    const unsigned __int128 factor = pow60_u128(need) / divisor;
    unsigned __int128 scaled = 0;
    if (!mul_u128_checked(a.num, factor, scaled)) {
        return invalid_q60(Status::Overflow);
    }
    return normalize_q60(scaled, a.scale + need, a.negative);
}

/* Long-double reference rounded once to double.  This is not an
 * infinite-precision correctly-rounded conversion: values within a double
 * midpoint can hit double rounding and are reported as such by
 * classify_f64(). */
inline double q60_to_double(const Q60& q) noexcept {
    if (!q.ok()) return std::numeric_limits<double>::quiet_NaN();
    const long double value =
        static_cast<long double>(q.num) /
        static_cast<long double>(pow60_u128(q.scale));
    return q.negative ? -static_cast<double>(value) : static_cast<double>(value);
}

enum class F64Class : uint8_t {
    Exact = 0,
    OneUlp,
    MoreThanOneUlp,
};

struct F64Comparison {
    F64Class cls = F64Class::MoreThanOneUlp;
    double nearest = 0.0;
    double approx = 0.0;
    double rel_error = 0.0;
};

inline F64Comparison classify_f64(const Q60& exact, double approx) noexcept {
    F64Comparison c;
    c.approx = approx;
    c.nearest = q60_to_double(exact);
    if (!exact.ok() || !std::isfinite(approx)) {
        c.cls = F64Class::MoreThanOneUlp;
        c.rel_error = std::numeric_limits<double>::infinity();
        return c;
    }
    if (approx == c.nearest) {
        c.cls = F64Class::Exact;
    } else if (std::nextafter(c.nearest,
                              approx > c.nearest
                                  ? std::numeric_limits<double>::infinity()
                                  : -std::numeric_limits<double>::infinity()) ==
               approx) {
        c.cls = F64Class::OneUlp;
    } else {
        c.cls = F64Class::MoreThanOneUlp;
    }
    const double denom = c.nearest == 0.0 ? 1.0 : std::abs(c.nearest);
    c.rel_error = std::abs(approx - c.nearest) / denom;
    return c;
}

/* ------------------------------------------------------------------ */
/* Node layouts (honest cache-line accounting)                         */
/* ------------------------------------------------------------------ */

inline constexpr size_t kCacheLineBytes = 64;
inline constexpr size_t kNode60ChildBytes = 60 * sizeof(uint32_t); /* 240 */
inline constexpr size_t kNode60ChildLines =
    (kNode60ChildBytes + kCacheLineBytes - 1) / kCacheLineBytes; /* 4 */

struct alignas(64) Node60Full {
    std::array<uint32_t, kRadix> child{};
    uint32_t meta = 0;

    Node60Full() noexcept { child.fill(kNoChild); }
};

/* alignas(64) rounds 244 B up to 256 B = four lines. */
static_assert(sizeof(Node60Full) == 256, "Node60Full must be four 64-B lines");
static_assert(kNode60ChildBytes == 240, "60 uint32 offsets are 240 B, not 64 B");
static_assert(kNode60ChildLines == 4, "240 B spans four 64-B lines");

/* Bitmap + rank-packed children: one 8-byte bitmap covers all 60 digits, so
 * the hot metadata fits in a single line; child offsets live in a side pool. */
struct Node60Packed {
    uint64_t bitmap = 0;
    uint32_t meta = 0;
    uint32_t child_base = 0;
    uint32_t count = 0;
    uint32_t reserved = 0;
};
static_assert(sizeof(Node60Packed) <= kCacheLineBytes,
              "packed node metadata must fit one cache line");

inline uint32_t popcount64(uint64_t v) noexcept {
    return static_cast<uint32_t>(__builtin_popcountll(v));
}

/* Rank of `digit` among set bits; requires the bit to be set. */
inline uint32_t bitmap_rank(uint64_t bitmap, uint32_t digit) noexcept {
    const uint64_t below = (digit == 0)
                              ? 0
                              : (bitmap & ((uint64_t{1} << digit) - 1u));
    return popcount64(below);
}

inline uint32_t packed_child_get(const Node60Packed& node,
                                 const uint32_t* children,
                                 uint32_t digit) noexcept {
    if ((node.bitmap & (uint64_t{1} << digit)) == 0) return kNoChild;
    return children[node.child_base + bitmap_rank(node.bitmap, digit)];
}

/* ------------------------------------------------------------------ */
/* Base-60 trie and binary-trie matched control                         */
/* ------------------------------------------------------------------ */

class Base60Trie {
public:
    explicit Base60Trie(size_t node_capacity)
        : nodes_(node_capacity), capacity_(node_capacity) {
        if (capacity_ > 0) used_ = 1; /* root */
    }

    bool insert(const Digits60& key, uint32_t payload) noexcept {
        if (capacity_ == 0 || !valid_digits(key)) return false;
        uint32_t node = 0;
        for (size_t i = key.count; i-- > 0;) {
            const uint32_t digit = key.digit[i];
            uint32_t next = nodes_[node].child[digit];
            if (next == kNoChild) {
                if (used_ >= capacity_) return false;
                next = static_cast<uint32_t>(used_++);
                nodes_[node].child[digit] = next;
            }
            node = next;
        }
        nodes_[node].meta = payload + 1u; /* 0 = absent */
        return true;
    }

    bool lookup(const Digits60& key, uint32_t* payload,
                std::vector<uint32_t>* visited = nullptr) const noexcept {
        if (!valid_digits(key) || used_ == 0) return false;
        uint32_t node = 0;
        if (visited != nullptr) visited->push_back(node);
        for (size_t i = key.count; i-- > 0;) {
            const uint32_t next = nodes_[node].child[key.digit[i]];
            if (next == kNoChild) return false;
            node = next;
            if (visited != nullptr) visited->push_back(node);
        }
        if (nodes_[node].meta == 0) return false;
        if (payload != nullptr) *payload = nodes_[node].meta - 1u;
        return true;
    }

    size_t used_nodes() const noexcept { return used_; }
    size_t capacity() const noexcept { return capacity_; }
    size_t bytes() const noexcept {
        return nodes_.capacity() * sizeof(Node60Full);
    }
    size_t node_bytes() const noexcept { return sizeof(Node60Full); }

private:
    std::vector<Node60Full> nodes_;
    size_t capacity_ = 0;
    size_t used_ = 0;
};

struct BinaryTrieNode {
    uint32_t child[2] = {kNoChild, kNoChild};
    uint32_t meta = 0;
    uint32_t pad = 0;
};
static_assert(sizeof(BinaryTrieNode) == 16, "binary node is four uint32");

class BinaryTrie {
public:
    static constexpr size_t kKeyBits = 24;

    explicit BinaryTrie(size_t node_capacity)
        : nodes_(node_capacity), capacity_(node_capacity) {
        if (capacity_ > 0) used_ = 1;
    }

    bool insert(uint64_t key, uint32_t payload) noexcept {
        if (capacity_ == 0 || key >= (uint64_t{1} << kKeyBits)) return false;
        uint32_t node = 0;
        for (size_t bit = kKeyBits; bit-- > 0;) {
            const uint32_t b = static_cast<uint32_t>((key >> bit) & 1u);
            uint32_t next = nodes_[node].child[b];
            if (next == kNoChild) {
                if (used_ >= capacity_) return false;
                next = static_cast<uint32_t>(used_++);
                nodes_[node].child[b] = next;
            }
            node = next;
        }
        nodes_[node].meta = payload + 1u;
        return true;
    }

    bool lookup(uint64_t key, uint32_t* payload,
                std::vector<uint32_t>* visited = nullptr) const noexcept {
        if (capacity_ == 0 || key >= (uint64_t{1} << kKeyBits)) return false;
        uint32_t node = 0;
        if (visited != nullptr) visited->push_back(node);
        for (size_t bit = kKeyBits; bit-- > 0;) {
            const uint32_t next =
                nodes_[node].child[(key >> bit) & 1u];
            if (next == kNoChild) return false;
            node = next;
            if (visited != nullptr) visited->push_back(node);
        }
        if (nodes_[node].meta == 0) return false;
        if (payload != nullptr) *payload = nodes_[node].meta - 1u;
        return true;
    }

    size_t used_nodes() const noexcept { return used_; }
    size_t capacity() const noexcept { return capacity_; }
    size_t bytes() const noexcept {
        return nodes_.capacity() * sizeof(BinaryTrieNode);
    }
    size_t node_bytes() const noexcept { return sizeof(BinaryTrieNode); }

private:
    std::vector<BinaryTrieNode> nodes_;
    size_t capacity_ = 0;
    size_t used_ = 0;
};

/* ------------------------------------------------------------------ */
/* Deterministic set-associative LRU cache model                        */
/* ------------------------------------------------------------------ */

struct CacheConfig {
    size_t line_bytes = 64;
    size_t sets = 64;
    size_t ways = 8;

    size_t capacity_bytes() const noexcept {
        return line_bytes * sets * ways;
    }
};

class SetAssocLru {
public:
    explicit SetAssocLru(const CacheConfig& config)
        : config_(config),
          lines_(config.sets * config.ways),
          stamps_(config.sets, 0) {}

    /* Returns true on a hit. */
    bool access(uint64_t byte_address) noexcept {
        const uint64_t line = byte_address / config_.line_bytes;
        const size_t set = static_cast<size_t>(line % config_.sets);
        const uint64_t tag = line / config_.sets;
        auto& stamp = stamps_[set];
        ++stamp;
        Line* victim = nullptr;
        for (size_t w = 0; w < config_.ways; ++w) {
            Line& candidate = lines_[set * config_.ways + w];
            if (candidate.valid && candidate.tag == tag) {
                candidate.stamp = stamp;
                ++hits_;
                return true;
            }
            if (!candidate.valid && victim == nullptr) victim = &candidate;
        }
        if (victim == nullptr) {
            victim = &lines_[set * config_.ways];
            for (size_t w = 1; w < config_.ways; ++w) {
                if (lines_[set * config_.ways + w].stamp < victim->stamp) {
                    victim = &lines_[set * config_.ways + w];
                }
            }
        }
        victim->valid = true;
        victim->tag = tag;
        victim->stamp = stamp;
        ++misses_;
        return false;
    }

    uint64_t hits() const noexcept { return hits_; }
    uint64_t misses() const noexcept { return misses_; }
    double miss_rate() const noexcept {
        const uint64_t total = hits_ + misses_;
        return total == 0 ? 0.0 : static_cast<double>(misses_) /
                                     static_cast<double>(total);
    }
    void reset() noexcept {
        for (auto& line : lines_) line = Line{};
        for (auto& stamp : stamps_) stamp = 0;
        hits_ = 0;
        misses_ = 0;
    }

private:
    struct Line {
        uint64_t tag = 0;
        uint64_t stamp = 0;
        bool valid = false;
    };
    CacheConfig config_;
    std::vector<Line> lines_;
    std::vector<uint64_t> stamps_;
    uint64_t hits_ = 0;
    uint64_t misses_ = 0;
};

/* Line addresses touched while walking one trie node for a child digit:
 * the child array is four lines (digit / 16), plus the metadata line. */
inline void touch_full_node(uint64_t node_index, uint32_t digit,
                            std::vector<uint64_t>& lines) noexcept {
    const uint64_t base = node_index * sizeof(Node60Full);
    lines.push_back(base + (digit * sizeof(uint32_t)) / kCacheLineBytes *
                               kCacheLineBytes);
    lines.push_back(base + 3 * kCacheLineBytes); /* meta at offset 240 */
}

inline void touch_binary_node(uint64_t node_index,
                              std::vector<uint64_t>& lines) noexcept {
    lines.push_back(node_index * sizeof(BinaryTrieNode));
}

} // namespace cyber::base60
