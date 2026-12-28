/* Plan 13 M13-07 / §20 base-60 mixed-radix index: unit + matched-control test.
 *
 * Arms:
 *  1. reciprocal-multiply division by 60 is exact on exhaustive small values,
 *     word boundaries and random 64-bit values;
 *  2. base-60 encode/decode round-trips and rejects invalid digit strings;
 *  3. AVX2 batch twin is bit-identical to the scalar oracle (or the run is
 *     recorded as a scalar fallback, never as AVX2);
 *  4. Q60 exact rational arithmetic (1/3 + 1/3 + 1/3 == 1), exact division by
 *     divisors of 60^k, typed rejection of 1/7, and overflow guards;
 *  5. f64 error classes against the exact Q60 value;
 *  6. honest node layout: 60 uint32 = 240 B = 4 lines, packed metadata = 1;
 *  7. base-60 trie versus a binary-trie matched control under a deterministic
 *     set-associative LRU cache model at equal node bytes.
 *
 * The cache model is a model, not hardware: without PMU counters the
 * real-LLC arm is NODATA:no-perf-counter.
 */

#include "cyber/plan13_base60.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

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
};

void test_divmod_exact() {
    using namespace cyber::base60;
    bool exhaustive_ok = true;
    for (uint64_t x = 0; x <= 200000; ++x) {
        const DivMod60 dm = divmod60_scalar(x);
        if (dm.quotient != x / 60 || dm.remainder != x % 60) {
            exhaustive_ok = false;
            break;
        }
    }
    check(exhaustive_ok, "divmod60_scalar exact for 0..200000");

    const uint64_t boundaries[] = {
        0, 1, 59, 60, 61, 3599, 3600, 3601,
        (uint64_t{1} << 31) - 1, uint64_t{1} << 31, (uint64_t{1} << 32) - 1,
        uint64_t{1} << 32, (uint64_t{1} << 32) + 1,
        (uint64_t{1} << 63) - 1, uint64_t{1} << 63,
        std::numeric_limits<uint64_t>::max(),
        std::numeric_limits<uint64_t>::max() - 59,
    };
    bool boundary_ok = true;
    for (uint64_t x : boundaries) {
        const DivMod60 dm = divmod60_scalar(x);
        if (dm.quotient != x / 60 || dm.remainder != x % 60) boundary_ok = false;
    }
    check(boundary_ok, "divmod60_scalar exact on word boundaries");

    Rng rng{0xB4560ULL};
    bool random_ok = true;
    for (int i = 0; i < 1000000; ++i) {
        const uint64_t x = rng.next_u64();
        const DivMod60 dm = divmod60_scalar(x);
        if (dm.quotient != x / 60 || dm.remainder != x % 60) {
            random_ok = false;
            break;
        }
    }
    check(random_ok, "divmod60_scalar exact on 1e6 random uint64");
}

void test_codec() {
    using namespace cyber::base60;
    Rng rng{0xC0DE60ULL};
    bool roundtrip_ok = true;
    for (uint64_t x = 0; x <= 100000; ++x) {
        Digits60 d;
        uint64_t y = 0;
        if (encode_u64(x, d) != Status::Ok || decode_u64(d, y) != Status::Ok ||
            y != x) {
            roundtrip_ok = false;
            break;
        }
    }
    for (int i = 0; i < 100000 && roundtrip_ok; ++i) {
        const uint64_t x = rng.next_u64();
        Digits60 d;
        uint64_t y = 0;
        if (encode_u64(x, d) != Status::Ok || decode_u64(d, y) != Status::Ok ||
            y != x) {
            roundtrip_ok = false;
        }
    }
    check(roundtrip_ok, "base-60 encode/decode round-trips");

    Digits60 bad;
    bad.count = 2;
    bad.digit[0] = 60;
    bad.digit[1] = 1;
    uint64_t out = 0;
    check(decode_u64(bad, out) == Status::InvalidDigit,
          "digit 60 is rejected");
    bad.digit[0] = 59;
    bad.count = 0;
    check(decode_u64(bad, out) == Status::InvalidDigit, "empty digits rejected");
    check(pow60_u64(10) == 604661760000000000ULL, "60^10 exact");
}

void test_avx2_twin() {
    using namespace cyber::base60;
    constexpr size_t kN = 8 * 257 + 3;
    std::vector<uint32_t> input(kN);
    Rng rng{0xA7A2560ULL};
    for (size_t i = 0; i < kN; ++i) input[i] = static_cast<uint32_t>(rng.next_u64());
    input[0] = 0;
    input[1] = 59;
    input[2] = 60;
    input[3] = 61;
    input[4] = 0xFFFFFFFFu;
    input[5] = 0xFFFFFFFEu;

    std::vector<BatchDiv60> scalar(kN);
    std::vector<BatchDiv60> dispatched(kN);
    reset_dispatch_counters();
    divmod60_batch_scalar(input.data(), scalar.data(), kN);
    divmod60_batch(input.data(), dispatched.data(), kN);
    bool identical = true;
    for (size_t i = 0; i < kN; ++i) {
        if (scalar[i].quotient != dispatched[i].quotient ||
            scalar[i].remainder != dispatched[i].remainder) {
            identical = false;
        }
        if (scalar[i].quotient != input[i] / 60 ||
            scalar[i].remainder != input[i] % 60) {
            identical = false;
        }
    }
    check(identical, "batch division matches the scalar oracle bit-for-bit");
    const Base60DispatchCounters counters = dispatch_counters();
    check(counters.avx2_calls + counters.avx2_fallback_calls == 1,
          "batch dispatch records exactly one rung");
    std::printf("dispatch: avx2=%llu fallback=%llu scalar=%llu attested=%d\n",
                static_cast<unsigned long long>(counters.avx2_calls),
                static_cast<unsigned long long>(counters.avx2_fallback_calls),
                static_cast<unsigned long long>(counters.scalar_calls),
                static_cast<int>(cyber::cognitive::avx2_attested()));
}

void test_q60() {
    using namespace cyber::base60;
    const Q60 one_third = div_by_q60(make_q60(1, 0), 3);
    const Q60 sum = add_q60(add_q60(one_third, one_third), one_third);
    check(q60_equal(sum, make_q60(1, 0)), "1/3 + 1/3 + 1/3 == 1 exactly in Q60");

    const Q60 half = div_by_q60(make_q60(1, 0), 2);
    const Q60 quarter = div_by_q60(half, 2);
    check(q60_equal(quarter, div_by_q60(make_q60(1, 0), 4)),
          "1/2 / 2 == 1/4 in Q60");
    check(q60_equal(mul_q60(half, one_third), div_by_q60(make_q60(1, 0), 6)),
          "(1/2)*(1/3) == 1/6");

    const Q60 seventh = div_by_q60(make_q60(1, 0), 7);
    check(seventh.status == Status::NotRepresentable,
          "1/7 is typed NotRepresentable, not rounded");

    const Q60 max_scale = make_q60(1, static_cast<uint32_t>(kMaxScale));
    check(max_scale.ok(), "scale 20 is representable");
    check(make_q60(1, static_cast<uint32_t>(kMaxScale + 1)).status ==
              Status::InvalidScale,
          "scale 21 is typed InvalidScale");
    check(mul_q60(max_scale, max_scale).status == Status::Overflow,
          "scale overflow is typed, not wrapped");

    const Q60 big = normalize_q60(
        static_cast<unsigned __int128>(std::numeric_limits<unsigned __int128>::max()),
        0, false);
    check(add_q60(big, big).status == Status::Overflow,
          "numerator overflow is typed, not wrapped");

    const Q60 negative = make_q60(-3, 1);
    check(q60_equal(add_q60(make_q60(3, 1), negative), make_q60(0, 0)),
          "signed Q60 addition cancels exactly");
    Status status = Status::Ok;
    check(q60_compare(one_third, half, status) < 0 && status == Status::Ok,
          "Q60 ordering 1/3 < 1/2");
}

void test_f64_classes() {
    using namespace cyber::base60;
    Rng rng{0xF64C1A55ULL};
    int exact = 0;
    int one_ulp = 0;
    int more = 0;
    constexpr int kSamples = 20000;
    for (int i = 0; i < kSamples; ++i) {
        const uint32_t scale = static_cast<uint32_t>(rng.next_u64() % 13);
        const int64_t num = static_cast<int64_t>(rng.next_u64() % 1000000) - 500000;
        const Q60 q = make_q60(num, scale);
        /* The f64 reference is the same value computed through double
         * arithmetic, which is what a consumer would actually do. */
        const double approx =
            static_cast<double>(num) / std::pow(60.0, static_cast<double>(scale));
        const F64Comparison c = classify_f64(q, approx);
        if (c.cls == F64Class::Exact) ++exact;
        else if (c.cls == F64Class::OneUlp) ++one_ulp;
        else ++more;
    }
    check(exact + one_ulp + more == kSamples, "every f64 sample is classified");
    check(exact < kSamples, "f64 reference is not exact for every Q60 value");
    std::printf("f64 classes: exact=%d one_ulp=%d more=%d of %d\n", exact, one_ulp,
                more, kSamples);
}

std::vector<uint64_t> make_symbol_ids(size_t count) {
    std::vector<uint64_t> keys(count);
    for (size_t i = 0; i < count; ++i) keys[i] = i;
    return keys;
}

/* Deterministic skewed access order: 80% of lookups target the first 20% of
 * keys, the rest are uniform over the tail. */
std::vector<size_t> make_access_order(size_t key_count, size_t lookups,
                                      uint64_t seed) {
    Rng rng{seed};
    std::vector<size_t> order;
    order.reserve(lookups);
    const size_t hot = std::max<size_t>(1, key_count / 5);
    for (size_t i = 0; i < lookups; ++i) {
        if (rng.next_u64() % 100 < 80) {
            order.push_back(rng.next_u64() % hot);
        } else {
            order.push_back(hot + rng.next_u64() % (key_count - hot));
        }
    }
    return order;
}

struct CacheArm {
    double misses_per_lookup = 0.0;
    double hit_rate = 0.0;
    uint64_t touched_lines = 0;
};

CacheArm run_cache_arm(const std::vector<uint64_t>& keys,
                       const std::vector<size_t>& order, bool base60_arm,
                       const cyber::base60::CacheConfig& config) {
    using namespace cyber::base60;
    CacheArm arm;
    std::vector<uint64_t> lines;
    SetAssocLru cache(config);
    uint64_t total = 0;
    if (base60_arm) {
        Base60Trie trie(8192);
        std::vector<Digits60> digits(keys.size());
        for (size_t i = 0; i < keys.size(); ++i) {
            encode_u64(keys[i], digits[i]);
            trie.insert(digits[i], static_cast<uint32_t>(i));
        }
        for (size_t index : order) {
            lines.clear();
            std::vector<uint32_t> visited;
            uint32_t payload = 0;
            trie.lookup(digits[index], &payload, &visited);
            for (size_t v = 0; v + 1 < visited.size(); ++v) {
                /* The digit chosen at this node. */
                const size_t depth = visited.size() - 1 - v;
                const uint32_t digit = digits[index].digit[depth - 1];
                touch_full_node(visited[v], digit, lines);
            }
            for (uint64_t line : lines) {
                cache.access(line);
                ++total;
            }
        }
    } else {
        BinaryTrie trie(131072); /* equal node bytes to 8192 * 256 */
        for (size_t i = 0; i < keys.size(); ++i) {
            trie.insert(keys[i], static_cast<uint32_t>(i));
        }
        for (size_t index : order) {
            lines.clear();
            std::vector<uint32_t> visited;
            uint32_t payload = 0;
            trie.lookup(keys[index], &payload, &visited);
            for (uint32_t v : visited) touch_binary_node(v, lines);
            for (uint64_t line : lines) {
                cache.access(line);
                ++total;
            }
        }
    }
    arm.touched_lines = total;
    arm.hit_rate = cache.miss_rate() == 0.0 ? 1.0 : 1.0 - cache.miss_rate();
    arm.misses_per_lookup =
        order.empty() ? 0.0
                      : static_cast<double>(cache.misses()) /
                            static_cast<double>(order.size());
    return arm;
}

void test_tries_and_cache_model() {
    using namespace cyber::base60;
    const std::vector<uint64_t> keys = make_symbol_ids(4096);
    Base60Trie b60(8192);
    BinaryTrie bin(131072);
    bool insert_ok = true;
    for (size_t i = 0; i < keys.size(); ++i) {
        Digits60 d;
        encode_u64(keys[i], d);
        insert_ok = insert_ok && b60.insert(d, static_cast<uint32_t>(i));
        insert_ok = insert_ok && bin.insert(keys[i], static_cast<uint32_t>(i));
    }
    check(insert_ok, "both tries accept 4096 keys");
    bool lookup_ok = true;
    for (size_t i = 0; i < keys.size(); ++i) {
        Digits60 d;
        encode_u64(keys[i], d);
        uint32_t a = 0;
        uint32_t b = 0;
        lookup_ok = lookup_ok && b60.lookup(d, &a) && a == i;
        lookup_ok = lookup_ok && bin.lookup(keys[i], &b) && b == i;
    }
    check(lookup_ok, "both tries return every payload");
    check(b60.bytes() == 8192 * 256, "base-60 pool is 8192 four-line nodes");
    check(bin.bytes() == 131072 * 16, "binary control gets equal node bytes");

    const std::vector<size_t> order = make_access_order(keys.size(), 20000, 0xACC355ULL);
    const CacheConfig config{64, 256, 8}; /* 128 KiB, 8-way */
    const CacheArm base = run_cache_arm(keys, order, true, config);
    const CacheArm binary = run_cache_arm(keys, order, false, config);
    const double gain_pct =
        binary.misses_per_lookup == 0.0
            ? 0.0
            : 100.0 * (binary.misses_per_lookup - base.misses_per_lookup) /
                  binary.misses_per_lookup;
    std::printf(
        "cache model (64B line, 256 sets, 8 ways): base60=%.4f misses/lookup "
        "(hit %.3f, %llu line touches) binary=%.4f (hit %.3f, %llu) "
        "base60_gain=%.2f%%\n",
        base.misses_per_lookup, base.hit_rate,
        static_cast<unsigned long long>(base.touched_lines),
        binary.misses_per_lookup, binary.hit_rate,
        static_cast<unsigned long long>(binary.touched_lines), gain_pct);

    /* Pre-registered kill line (M13-07): below 2% LLC-model gain the base-60
     * index is retired; no advantage is claimed from this run either way. */
    constexpr double kRetireMarginPct = 2.0;
    const char* verdict = gain_pct >= kRetireMarginPct
                              ? "PROMISING:needs-tost-and-pmu"
                              : "RETIRE:below-preregistered-margin";
    std::printf("base60 cache-model verdict: %s\n", verdict);
    check(base.misses_per_lookup > 0.0 && binary.misses_per_lookup > 0.0,
          "cache model actually misses (non-degenerate)");
    std::printf("hardware LLC arm: NODATA:no-perf-counter\n");
}

void test_packed_layout() {
    using namespace cyber::base60;
    Node60Full full;
    full.child[0] = 10;
    full.child[59] = 20;
    Node60Packed packed;
    packed.bitmap = (uint64_t{1} << 0) | (uint64_t{1} << 59);
    packed.count = 2;
    packed.child_base = 0;
    const std::array<uint32_t, 2> children{10, 20};
    check(packed_child_get(packed, children.data(), 0) == 10,
          "packed rank 0 resolves the first child");
    check(packed_child_get(packed, children.data(), 59) == 20,
          "packed rank 1 resolves the last child");
    check(packed_child_get(packed, children.data(), 30) == kNoChild,
          "unset digit is absent, not child 0");
    check(bitmap_rank(packed.bitmap, 59) == 1, "rank below digit 59 is 1");
    std::printf("layout: Node60Full=%zu B (%zu child lines) Node60Packed=%zu B\n",
                sizeof(Node60Full), kNode60ChildLines, sizeof(Node60Packed));
}

} // namespace

int main() {
    test_divmod_exact();
    test_codec();
    test_avx2_twin();
    test_q60();
    test_f64_classes();
    test_tries_and_cache_model();
    test_packed_layout();
    std::printf("=== test_plan13_base60 summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
