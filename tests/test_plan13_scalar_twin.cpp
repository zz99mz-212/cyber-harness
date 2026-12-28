/* Plan 13 REQ-D13-10 / REQ-D13-12: scalar-vs-AVX2 bit-identity twins.
 *
 * Covers the two Plan 13 exact-integer paths that ship an independent scalar
 * oracle and an AVX2 twin:
 *   1. include/cyber/plan13_sdm_integer.hpp: Hamming distance over 64-bit
 *      address words, int16 saturating counter update with a caller clamp,
 *      and int64 counter summation for the sign(sum) read path.  All three
 *      use integer arithmetic only (no floating point) and must be bit-exact
 *      between the scalar oracle and the AVX2 kernel (0 bit diffs;
 *      REQ-D13-12).
 *   2. include/cyber/plan13_base60.hpp: reciprocal-multiply division by 60
 *      (uint32 batch) scalar oracle vs AVX2 twin, plus the documented exact
 *      Q60 rational invariants and f64 error classes.
 *
 * On a non-attested host the wrappers take the recorded scalar fallback and
 * never execute AVX2 instructions; the direct kernel comparisons are guarded
 * by avx2_attested().  No quantum speedup is claimed.
 */

#include "cyber/plan13_sdm_integer.hpp"
#include "cyber/plan13_base60.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;
uint64_t g_hamming_mismatches = 0;
uint64_t g_counter_add_mismatches = 0;
uint64_t g_counter_sum_mismatches = 0;
uint64_t g_base60_batch_mismatches = 0;
int g_f64_samples = 0;
int g_f64_exact = 0;
int g_f64_one_ulp = 0;
int g_f64_more = 0;
bool g_avx2_attested = false;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

struct Rng {
    uint64_t state;
    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    int16_t next_i16() noexcept {
        return static_cast<int16_t>(next_u64() & 0xFFFFu);
    }
};

void test_integer_twins() {
    using namespace cyber::plan13::integer;
    const bool attested = cyber::cognitive::avx2_attested();
    g_avx2_attested = attested;

    /* Dispatch must pick exactly one rung and record it. */
    reset_dispatch_counters();
    uint64_t a[4] = {0x0123456789ABCDEFull, 0, ~0ull, 0xF0F0F0F0F0F0F0F0ull};
    uint64_t b[4] = {0xFFFFFFFFFFFFFFFFull, 0, 0, 0x0F0F0F0F0F0F0F0Full};
    const uint32_t hw = hamming_words(a, b, 4);
    IntegerDispatchCounters dc = dispatch_counters();
    check(dc.avx2_calls == (attested ? 1ull : 0ull),
          "hamming dispatch records the attested AVX2 rung");
    check(dc.avx2_fallback_calls == (attested ? 0ull : 1ull),
          "hamming dispatch records the scalar fallback only when unattested");
    check(hw == hamming_words_scalar(a, b, 4),
          "hamming wrapper equals the scalar oracle");
    std::printf("integer twins: avx2_attested=%d hamming4=%u\n",
                static_cast<int>(attested), hw);

    /* Hamming: lengths 0..129, boundary patterns, and random words. */
    Rng rng{0x13A131E0ULL};
    bool hamming_ok = true;
    uint64_t mismatches = 0;
    (void)mismatches;
    for (size_t n = 0; n <= 129; ++n) {
        std::vector<uint64_t> x(n), y(n);
        for (size_t i = 0; i < n; ++i) {
            x[i] = rng.next_u64();
            y[i] = rng.next_u64();
            if (n == 7) { x[i] = 0; y[i] = ~0ull; }
            if (n == 8) { x[i] = ~0ull; y[i] = ~0ull; }
            if (n == 9) { x[i] = 0xF0F0F0F0F0F0F0F0ull; y[i] = 0x0F0F0F0F0F0F0F0Full; }
        }
        const uint32_t scalar = hamming_words_scalar(x.data(), y.data(), n);
        const uint32_t wrapped = hamming_words(x.data(), y.data(), n);
        if (wrapped != scalar) { hamming_ok = false; ++mismatches; }
        if (attested) {
            const uint32_t direct = hamming_words_avx2_kernel(x.data(), y.data(), n);
            if (direct != scalar) { hamming_ok = false; ++mismatches; }
        }
        if (n == 9) {
            /* 64 bits differ in each of 9 words = 576. */
            hamming_ok = hamming_ok && scalar == 576u;
        }
    }
    g_hamming_mismatches = mismatches;
    check(hamming_ok, "hamming AVX2 twin is bit-identical to scalar (0 bit diffs)");
    std::printf("hamming twin: lengths=0..129 mismatches=%llu\n",
                static_cast<unsigned long long>(mismatches));

    /* int16 saturating counter update with clamp. */
    for (int16_t clamp : {int16_t{0}, int16_t{1}, int16_t{100},
                          int16_t{32767}, int16_t{-5}}) {
        bool add_ok = true;
        uint64_t add_mismatch = 0;
        for (size_t n : {size_t{0}, size_t{1}, size_t{15}, size_t{16},
                         size_t{17}, size_t{31}, size_t{32}, size_t{65},
                         size_t{257}}) {
            std::vector<int16_t> base(n), delta(n);
            for (size_t i = 0; i < n; ++i) {
                base[i] = rng.next_i16();
                delta[i] = rng.next_i16();
            }
            if (n >= 8) {
                base[0] = std::numeric_limits<int16_t>::min();
                base[1] = std::numeric_limits<int16_t>::max();
                delta[0] = std::numeric_limits<int16_t>::min();
                delta[1] = std::numeric_limits<int16_t>::max();
                delta[2] = -1;
                base[2] = 0;
                delta[3] = 1;
                base[3] = 0;
            }
            std::vector<int16_t> s = base, d = base;
            counters_add_scalar(s.data(), delta.data(), n, clamp);
            counters_add(d.data(), delta.data(), n, clamp);
            if (s != d) { add_ok = false; ++add_mismatch; }
            if (attested) {
                std::vector<int16_t> k = base;
                counters_add_avx2_kernel(k.data(), delta.data(), n, clamp);
                if (k != s) { add_ok = false; ++add_mismatch; }
            }
            for (int16_t v : s) {
                const int hi = clamp > 0 ? static_cast<int>(clamp) : 0;
                const int lo = clamp > 0 ? -static_cast<int>(clamp) : 0;
                if (static_cast<int>(v) > hi || static_cast<int>(v) < lo) {
                    add_ok = false;
                }
            }
        }
        g_counter_add_mismatches += add_mismatch;
        check(add_ok, "int16 counter add AVX2 twin is bit-identical and clamped "
                      "for clamp=" + std::to_string(clamp));
        if (!add_ok) {
            std::printf("counter add mismatches clamp=%d: %llu\n",
                        static_cast<int>(clamp),
                        static_cast<unsigned long long>(add_mismatch));
        }
    }

    /* int64 sign(sum) read path. */
    bool sum_ok = true;
    uint64_t sum_mismatch = 0;
    for (size_t n : {size_t{0}, size_t{1}, size_t{7}, size_t{15}, size_t{16},
                     size_t{17}, size_t{33}, size_t{257}}) {
        std::vector<int16_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = rng.next_i16();
        if (n >= 5) {
            v[0] = std::numeric_limits<int16_t>::min();
            v[1] = std::numeric_limits<int16_t>::max();
            v[2] = -1;
            v[3] = 1;
            v[4] = 0;
        }
        const int64_t scalar = counters_sum_scalar(v.data(), n);
        const int64_t wrapped = counters_sum(v.data(), n);
        if (wrapped != scalar) { sum_ok = false; ++sum_mismatch; }
        if (attested) {
            const int64_t direct = counters_sum_avx2_kernel(v.data(), n);
            if (direct != scalar) { sum_ok = false; ++sum_mismatch; }
        }
    }
    g_counter_sum_mismatches = sum_mismatch;
    check(sum_ok, "int64 counter sum AVX2 twin is bit-identical to scalar");
    std::printf("counter sum twin: mismatches=%llu\n",
                static_cast<unsigned long long>(sum_mismatch));
    check(read_bit_from_sum(1) == 1 && read_bit_from_sum(0) == 0 &&
              read_bit_from_sum(-1) == 0,
          "sign(sum) read is strict positive integer threshold");
}

void test_base60_twin_and_q60() {
    using namespace cyber::base60;
    const bool attested = cyber::cognitive::avx2_attested();

    /* Batch reciprocal division: scalar oracle vs AVX2 twin across a dense
     * range (0..1,000,000) and random uint32 with tail lengths mod 8. */
    Rng rng{0xB45607A1ULL};
    std::vector<uint32_t> input(1024);
    std::vector<BatchDiv60> scalar(1024), wrapped(1024), direct(1024);
    bool batch_ok = true;
    uint64_t batch_mismatch = 0;
    for (uint32_t base = 0; base < 1000000u; base += 1024u) {
        for (size_t i = 0; i < input.size(); ++i) input[i] = base + static_cast<uint32_t>(i);
        divmod60_batch_scalar(input.data(), scalar.data(), input.size());
        reset_dispatch_counters();
        divmod60_batch(input.data(), wrapped.data(), input.size());
        const Base60DispatchCounters dc = dispatch_counters();
        if (dc.avx2_calls != (attested ? 1ull : 0ull) ||
            dc.avx2_fallback_calls != (attested ? 0ull : 1ull)) {
            batch_ok = false;
            ++batch_mismatch;
        }
        if (attested) {
            divmod60_batch_avx2_kernel(input.data(), direct.data(), input.size());
        }
        for (size_t i = 0; i < input.size(); ++i) {
            if (wrapped[i].quotient != input[i] / 60u ||
                wrapped[i].remainder != input[i] % 60u ||
                wrapped[i].quotient != scalar[i].quotient ||
                wrapped[i].remainder != scalar[i].remainder) {
                batch_ok = false;
                ++batch_mismatch;
            }
            if (attested && (direct[i].quotient != scalar[i].quotient ||
                             direct[i].remainder != scalar[i].remainder)) {
                batch_ok = false;
                ++batch_mismatch;
            }
        }
    }
    check(batch_ok, "base60 AVX2 batch division is bit-identical to scalar on 0..1e6");

    bool random_batch_ok = true;
    for (size_t n : {size_t{0}, size_t{1}, size_t{2}, size_t{7}, size_t{8},
                     size_t{9}, size_t{15}, size_t{16}, size_t{17},
                     size_t{31}, size_t{257}}) {
        std::vector<uint32_t> x(n);
        for (size_t i = 0; i < n; ++i) {
            x[i] = static_cast<uint32_t>(rng.next_u64());
            if (i == 0) x[i] = 0xFFFFFFFFu;
            if (i == 1) x[i] = 0xFFFFFFFEu;
            if (i == 2) x[i] = 59;
            if (i == 3) x[i] = 60;
            if (i == 4) x[i] = 61;
        }
        std::vector<BatchDiv60> s(n), w(n);
        if (divmod60_batch_scalar(x.data(), s.data(), n) != n ||
            divmod60_batch(x.data(), w.data(), n) != n) {
            random_batch_ok = false;
            ++batch_mismatch;
        }
        if (n == 0) {
            /* nullptr/empty safety */
            BatchDiv60 out{};
            if (divmod60_batch(nullptr, &out, 1) != 0) {
                random_batch_ok = false;
                ++batch_mismatch;
            }
            continue;
        }
        for (size_t i = 0; i < n; ++i) {
            if (s[i].quotient != x[i] / 60u || s[i].remainder != x[i] % 60u ||
                w[i].quotient != s[i].quotient ||
                w[i].remainder != s[i].remainder) {
                random_batch_ok = false;
                ++batch_mismatch;
            }
        }
    }
    g_base60_batch_mismatches = batch_mismatch;
    check(random_batch_ok, "base60 batch division bit-identical on random/tail lengths");

    /* Documented exact Q60 arithmetic. */
    const Q60 third = div_by_q60(make_q60(1, 0), 3);
    const Q60 sixth = div_by_q60(make_q60(1, 0), 6);
    check(q60_equal(add_q60(add_q60(third, third), third), make_q60(1, 0)),
          "Q60: 1/3 + 1/3 + 1/3 == 1 exactly");
    check(q60_equal(mul_q60(third, make_q60(2, 0)), div_by_q60(make_q60(2, 0), 3)),
          "Q60: (1/3)*(2) == 2/3 exactly");
    check(q60_equal(div_by_q60(make_q60(1, 0), 60), make_q60(1, 1)),
          "Q60: 1/60 is exact at scale 1");
    check(div_by_q60(make_q60(1, 0), 7).status == Status::NotRepresentable,
          "Q60: 1/7 is typed NotRepresentable");
    check(make_q60(1, static_cast<uint32_t>(kMaxScale + 1)).status ==
              Status::InvalidScale,
          "Q60: scale 21 is typed InvalidScale");
    (void)sixth;

    /* f64 error classes against the exact Q60 value (documented arm; sample
     * size bounded for a unit test, not the Plan's 1e8 run). */
    Rng r2{0xF64C1A56ULL};
    int exact = 0, one_ulp = 0, more = 0;
    constexpr int kSamples = 100000;
    for (int i = 0; i < kSamples; ++i) {
        const uint32_t scale = static_cast<uint32_t>(r2.next_u64() % 13);
        const int64_t num = static_cast<int64_t>(r2.next_u64() % 1000000) - 500000;
        const Q60 q = make_q60(num, scale);
        const double approx =
            static_cast<double>(num) / std::pow(60.0, static_cast<double>(scale));
        const F64Comparison c = classify_f64(q, approx);
        if (c.cls == F64Class::Exact) ++exact;
        else if (c.cls == F64Class::OneUlp) ++one_ulp;
        else ++more;
    }
    check(exact + one_ulp + more == kSamples, "every f64 sample is classified");
    check(exact < kSamples, "f64 is not exact for every Q60 sample");
    g_f64_samples = kSamples;
    g_f64_exact = exact;
    g_f64_one_ulp = one_ulp;
    g_f64_more = more;
    std::printf("f64 classes (%d samples): exact=%d one_ulp=%d more=%d; "
                "base60 avx2_attested=%d\n",
                kSamples, exact, one_ulp, more, static_cast<int>(attested));
}

} // namespace

int main() {
    test_integer_twins();
    test_base60_twin_and_q60();
    const bool all_zero = g_hamming_mismatches == 0 &&
                          g_counter_add_mismatches == 0 &&
                          g_counter_sum_mismatches == 0 &&
                          g_base60_batch_mismatches == 0;
    std::printf("JSON:{\"avx2_attested\":%s,\"hamming_mismatches\":%llu,"
                "\"counter_add_mismatches\":%llu,"
                "\"counter_sum_mismatches\":%llu,"
                "\"base60_batch_mismatches\":%llu,"
                "\"f64_samples\":%d,\"f64_exact\":%d,"
                "\"f64_one_ulp\":%d,\"f64_more\":%d,"
                "\"verdict\":\"%s\"}\n",
                g_avx2_attested ? "true" : "false",
                static_cast<unsigned long long>(g_hamming_mismatches),
                static_cast<unsigned long long>(g_counter_add_mismatches),
                static_cast<unsigned long long>(g_counter_sum_mismatches),
                static_cast<unsigned long long>(g_base60_batch_mismatches),
                g_f64_samples, g_f64_exact, g_f64_one_ulp, g_f64_more,
                all_zero ? "PASS:0-bit-diffs" : "RED:bit-drift");
    std::printf("=== test_plan13_scalar_twin summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
