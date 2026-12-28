#include "cyber/cognitive.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>
#include <vector>

/* 10,000-bit binary HDC pre-filter (Plan 30 L7.3). The production definitions
 * live in src/cognitive/hdc_kernels.cpp with external linkage but are not
 * re-declared in the public header; this mirrors the exact layouts the test
 * consumes (same convention test_substrate12d.cpp uses for its detail types). */
namespace cyber::hdc::binary {

inline constexpr size_t kHv10kBits = 10000;
inline constexpr size_t kHv10kWords = (kHv10kBits + 63) / 64; // 157

struct Hv10k {
    static constexpr size_t kBits = kHv10kBits;
    static constexpr size_t kWords = kHv10kWords;
    std::array<uint64_t, kWords> words{};
    bool operator==(const Hv10k&) const noexcept = default;
};

uint32_t hamming10k_scalar(const Hv10k& a, const Hv10k& b) noexcept;
uint32_t hamming10k(const Hv10k& a, const Hv10k& b) noexcept;

struct PrefilterStats {
    size_t screened{0};
    size_t prefix_pruned{0};
    size_t full_evaluated{0};
};

std::vector<uint32_t> prefilter_topk(const Hv10k& q, const std::vector<Hv10k>& db, size_t k,
                                    PrefilterStats* stats = nullptr);

} // namespace cyber::hdc::binary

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

/* Deterministic SplitMix64 + Box-Muller, so every experiment is reproducible. */
struct Rng {
    uint64_t state;

    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
    }
    double gauss() noexcept {
        double u1 = uniform();
        if (u1 < 1e-12) u1 = 1e-12;
        const double u2 = uniform();
        return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
    }
};

using cyber::hdc::Hv;

Hv random_hv(Rng& rng) noexcept {
    Hv h;
    for (uint64_t& w : h.words) w = rng.next_u64();
    return h;
}

using cyber::hdc::binary::Hv10k;

/* Random 10,000-bit vector: 157 words with the 48 pad bits kept zero. */
Hv10k random_hv10k(Rng& rng) noexcept {
    Hv10k h;
    for (uint64_t& w : h.words) w = rng.next_u64();
    constexpr size_t kPad = Hv10k::kWords * 64 - Hv10k::kBits;
    if (kPad != 0) h.words[Hv10k::kWords - 1] &= (~0ull >> kPad);
    return h;
}

volatile uint64_t g_bin_sink = 0;

void test_bind_self_inverse() {
    Rng rng{0xA11CE01};
    const Hv a = random_hv(rng);
    const Hv b = random_hv(rng);
    check(cyber::hdc::bind(a, b) == cyber::hdc::bind(b, a), "bind is not commutative");
    check(cyber::hdc::bind(cyber::hdc::bind(a, b), b) == a, "bind is not self-inverse");
    check(cyber::hdc::bind(a, a).words == Hv{}.words, "bind(a,a) is not the zero hypervector");
}

void test_bundle_majority() {
    using cyber::hdc::bundle_majority;
    using cyber::hdc::bundle_majority_scalar;
    Rng rng{0xB0D1E5};

    /* 3 copies of b beat 2 of ~b, bit by bit. */
    const Hv b = random_hv(rng);
    Hv not_b;
    for (size_t i = 0; i < Hv::kWords; ++i) not_b.words[i] = ~b.words[i];
    const std::vector<Hv> odd{b, b, b, not_b, not_b};
    check(bundle_majority(odd) == b, "bundle did not recover the 3-vs-2 majority");

    /* Documented tie rule: an even split resolves to 0. */
    const std::vector<Hv> tie{b, not_b};
    check(bundle_majority(tie) == Hv{}, "bundle tie did not resolve to zero");

    /* Parity with the scalar oracle across several sizes, including even n. */
    for (size_t n : {size_t{1}, size_t{2}, size_t{5}, size_t{8}, size_t{17}}) {
        std::vector<Hv> inputs;
        for (size_t i = 0; i < n; ++i) inputs.push_back(random_hv(rng));
        check(bundle_majority(inputs) == bundle_majority_scalar(inputs),
              "bundle AVX2 != scalar oracle for n=" + std::to_string(n));
    }
}

void test_permute_bijective() {
    using cyber::hdc::permute;
    Rng rng{0x9E4};
    const Hv x = random_hv(rng);
    for (size_t shift : {size_t{0}, size_t{1}, size_t{63}, size_t{64}, size_t{65},
                         size_t{1000}, size_t{8191}}) {
        const Hv fwd = permute(x, shift);
        const Hv back = permute(fwd, Hv::kBits - (shift % Hv::kBits));
        check(back == x, "permute is not bijective at shift=" + std::to_string(shift));

        uint32_t pop_in = 0;
        uint32_t pop_out = 0;
        for (size_t i = 0; i < Hv::kWords; ++i) {
            pop_in += static_cast<uint32_t>(__builtin_popcountll(x.words[i]));
            pop_out += static_cast<uint32_t>(__builtin_popcountll(fwd.words[i]));
        }
        check(pop_in == pop_out, "permute changed the number of set bits");
    }
}

void test_similarity_bounds() {
    using cyber::hdc::hamming;
    using cyber::hdc::similarity;
    Rng rng{0x51A};
    for (int t = 0; t < 16; ++t) {
        const Hv a = random_hv(rng);
        const Hv b = random_hv(rng);
        const double s = similarity(a, b);
        check(s >= 0.0 && s <= 1.0, "similarity escaped [0,1]");
        check(hamming(a, b) <= Hv::kBits, "hamming exceeded kBits");
        check(similarity(a, a) == 1.0, "similarity(x,x) != 1");
    }
}

void test_avx2_scalar_parity() {
    using namespace cyber::hdc;
    Rng rng{0xFA11};
    for (int t = 0; t < 24; ++t) {
        const Hv a = random_hv(rng);
        const Hv b = random_hv(rng);
        check(bind(a, b) == bind_scalar(a, b), "bind parity mismatch");
        check(hamming(a, b) == hamming_scalar(a, b), "hamming parity mismatch");
        for (size_t shift : {size_t{0}, size_t{7}, size_t{64}, size_t{319}, size_t{7777}}) {
            check(permute(a, shift) == permute_scalar(a, shift),
                  "permute parity mismatch at shift=" + std::to_string(shift));
        }
    }
    for (size_t n : {size_t{1}, size_t{3}, size_t{6}, size_t{11}}) {
        std::vector<Hv> inputs;
        for (size_t i = 0; i < n; ++i) inputs.push_back(random_hv(rng));
        check(bundle_majority(inputs) == bundle_majority_scalar(inputs),
              "bundle parity mismatch");
    }

    if (cyber::cognitive::avx2_attested()) {
        reset_hdc_dispatch_counters();
        const Hv a = random_hv(rng);
        const Hv b = random_hv(rng);
        (void)bind(a, b);
        (void)hamming(a, b);
        (void)permute(a, 123);
        (void)bundle_majority({a, b, a});
        const HdcDispatchCounters c = hdc_dispatch_counters();
        check(c.avx2_calls >= 4, "AVX2 path was not recorded in the HDC counters");
        check(c.avx2_fallback_calls == 0, "AVX2 fallback recorded on an attested host");
    }
}

void test_dot_parity() {
    using cyber::hdc::dot_f64;
    using cyber::hdc::dot_f64_scalar;
    Rng rng{0xD07};
    const size_t n = 1000;
    std::vector<float> a(n);
    std::vector<float> b(n);
    for (size_t i = 0; i < n; ++i) {
        a[i] = static_cast<float>(rng.gauss());
        b[i] = static_cast<float>(rng.gauss());
    }
    const double avx = dot_f64(a.data(), b.data(), n);
    const double ref = dot_f64_scalar(a.data(), b.data(), n);
    const double diff = std::abs(avx - ref);
    std::printf("dot_f64 parity: avx2=%.12f scalar=%.12f |diff|=%.3e (threshold 1e-6)\n",
                avx, ref, diff);
    check(diff < 1e-6, "dot_f64 AVX2 differs from the f64 scalar oracle by >= 1e-6");
}

void test_hopfield_planted() {
    using cyber::hdc::HopfieldConfig;
    using cyber::hdc::hopfield_retrieve;
    Rng rng{0x40FE1};
    const size_t k = 8;
    const size_t d = 64;
    std::vector<std::vector<float>> patterns(k, std::vector<float>(d));
    for (auto& p : patterns) {
        double norm = 0.0;
        for (float& x : p) {
            x = static_cast<float>(rng.gauss());
            norm += static_cast<double>(x) * x;
        }
        norm = std::sqrt(norm);
        for (float& x : p) x = static_cast<float>(x / norm);
    }
    const size_t planted = 3;
    std::vector<float> query = patterns[planted];
    for (float& x : query) x += static_cast<float>(0.05 * rng.gauss());

    const HopfieldConfig cfg{16.0, 1};
    const auto hit = hopfield_retrieve(patterns, query, cfg);
    check(!hit.empty() && hit[0] == planted, "Hopfield did not retrieve the planted pattern");
}

void test_hopfield_ties_and_determinism() {
    using cyber::hdc::HopfieldConfig;
    using cyber::hdc::hopfield_retrieve;
    Rng rng{0x71E5};
    const size_t d = 32;
    std::vector<float> p(d);
    for (float& x : p) x = static_cast<float>(rng.gauss());
    const std::vector<std::vector<float>> patterns{p, p, p};
    const HopfieldConfig cfg{8.0, 2};
    const auto first = hopfield_retrieve(patterns, p, cfg);
    const auto second = hopfield_retrieve(patterns, p, cfg);
    check(first == second, "Hopfield top-k is not deterministic");
    check(first.size() == 2 && first[0] == 0 && first[1] == 1,
          "Hopfield ties were not broken by ascending index");

    /* Dimension mismatch is typed absence, not a zero dot product. */
    const std::vector<float> wrong_dim(d + 1, 1.0f);
    const auto nodata = hopfield_retrieve(patterns, wrong_dim, cfg);
    check(nodata.empty(), "dimension-mismatched patterns were not treated as NODATA");
}

/* Capacity experiment: at equal stored bytes the Hopfield memory holds k
 * patterns of dimension d (k*d floats) and the dense linear-associative
 * baseline holds a d x d correlation matrix (d*d floats). Equal bytes means
 * k = d. Recall = fraction of trials whose top-1 is the planted pattern. */
void test_capacity_table() {
    using cyber::hdc::HopfieldConfig;
    using cyber::hdc::hopfield_retrieve;
    const int trials = 60;
    const double sigmas[] = {0.1, 0.5, 1.0};

    std::printf("\ncapacity experiment (equal bytes: k = d, %d trials)\n", trials);
    std::printf("%6s %10s %8s %12s %14s\n", "k", "bytes", "sigma", "hopfield", "linear-assoc");

    for (size_t k : {size_t{16}, size_t{32}, size_t{64}, size_t{128}}) {
        const size_t d = k; // equal bytes
        Rng rng{0xCA9AC17ULL ^ (k * 0x9E3779B97F4A7C15ULL)};

        std::vector<std::vector<float>> patterns(k, std::vector<float>(d));
        for (auto& p : patterns) {
            double norm = 0.0;
            for (float& x : p) {
                x = static_cast<float>(rng.gauss());
                norm += static_cast<double>(x) * x;
            }
            norm = std::sqrt(norm);
            for (float& x : p) x = static_cast<float>(x / norm);
        }

        /* Dense linear associative memory: W = sum_i p_i p_i^T (d x d). */
        std::vector<double> W(d * d, 0.0);
        for (const auto& p : patterns) {
            for (size_t r = 0; r < d; ++r) {
                for (size_t c = 0; c < d; ++c) {
                    W[r * d + c] += static_cast<double>(p[r]) * static_cast<double>(p[c]);
                }
            }
        }

        for (double sigma : sigmas) {
            int hopfield_hits = 0;
            int linear_hits = 0;
            for (int t = 0; t < trials; ++t) {
                const size_t target = static_cast<size_t>(t) % k;
                std::vector<float> q(d);
                for (size_t i = 0; i < d; ++i) {
                    q[i] = patterns[target][i] + static_cast<float>(sigma * rng.gauss());
                }

                const auto hit = hopfield_retrieve(patterns, q, HopfieldConfig{8.0, 1});
                if (!hit.empty() && hit[0] == target) ++hopfield_hits;

                /* r = W q, then nearest stored pattern by cosine. */
                std::vector<double> r(d, 0.0);
                for (size_t row = 0; row < d; ++row) {
                    double acc = 0.0;
                    for (size_t c = 0; c < d; ++c) acc += W[row * d + c] * static_cast<double>(q[c]);
                    r[row] = acc;
                }
                double rnorm = 0.0;
                for (double v : r) rnorm += v * v;
                rnorm = std::sqrt(rnorm);
                size_t best = 0;
                double best_score = -1e300;
                for (size_t i = 0; i < k; ++i) {
                    double dot = 0.0;
                    for (size_t c = 0; c < d; ++c) dot += r[c] * static_cast<double>(patterns[i][c]);
                    const double score = (rnorm > 0.0) ? dot / rnorm : 0.0;
                    if (score > best_score) {
                        best_score = score;
                        best = i;
                    }
                }
                if (best == target) ++linear_hits;
            }

            std::printf("%6zu %10zu %8.2f %11.1f%% %13.1f%%\n", k, k * d * sizeof(float),
                        sigma, 100.0 * hopfield_hits / trials, 100.0 * linear_hits / trials);
        }
    }
    std::printf("(measured only; no capacity advantage is claimed without this table)\n\n");
}

/* 10k-bit Hamming parity: AVX2 XOR+LUT-popcount vs the scalar reference. */
void test_binary_hamming_parity() {
    using namespace cyber::hdc::binary;
    Rng rng{0x10A10A};
    uint64_t mismatches = 0;
    uint64_t elements = 0;
    for (int t = 0; t < 512; ++t) {
        const Hv10k a = random_hv10k(rng);
        const Hv10k b = random_hv10k(rng);
        mismatches += (hamming10k(a, b) != hamming10k_scalar(a, b)) ? 1u : 0u;
        ++elements;
        /* Edge cases: identical vector and a single flipped bit. */
        mismatches += (hamming10k(a, a) != hamming10k_scalar(a, a)) ? 1u : 0u;
        Hv10k flipped = a;
        flipped.words[0] ^= 1ull;
        mismatches += (hamming10k(a, flipped) != hamming10k_scalar(a, flipped)) ? 1u : 0u;
        elements += 2;
    }
    check(mismatches == 0, "hamming10k AVX2 != scalar reference");
    std::printf("hamming10k parity: %llu mismatches over %llu distances\n",
                static_cast<unsigned long long>(mismatches),
                static_cast<unsigned long long>(elements));
}

/* The branch-and-bound pre-filter must return exactly the brute-force top-k
 * (same distance sequence), and its pruning counters must add up. */
void test_binary_prefilter_exact() {
    using namespace cyber::hdc::binary;
    Rng rng{0xBEEF10};
    constexpr size_t kN = 4000;
    constexpr size_t k = 16;

    const Hv10k q = random_hv10k(rng);
    std::vector<Hv10k> db(kN);
    /* First k are near neighbours so the k-th best distance is small and the
     * remaining candidates are pruned at the first checkpoints. */
    for (size_t i = 0; i < k; ++i) {
        db[i] = q;
        for (int f = 0; f < 4; ++f) {
            const size_t pos = static_cast<size_t>(rng.next_u64() % Hv10k::kBits);
            db[i].words[pos / 64] ^= (1ull << (pos % 64));
        }
        constexpr size_t kPad = Hv10k::kWords * 64 - Hv10k::kBits;
        if (kPad != 0) db[i].words[Hv10k::kWords - 1] &= (~0ull >> kPad);
    }
    for (size_t i = k; i < kN; ++i) db[i] = random_hv10k(rng);

    PrefilterStats stats;
    const std::vector<uint32_t> got = prefilter_topk(q, db, k, &stats);

    std::vector<std::pair<uint32_t, uint32_t>> brute;
    brute.reserve(kN);
    for (uint32_t i = 0; i < kN; ++i) brute.push_back({hamming10k_scalar(q, db[i]), i});
    std::sort(brute.begin(), brute.end());

    check(got.size() == k, "pre-filter did not return k candidates");
    for (size_t i = 0; i < std::min(got.size(), k); ++i) {
        check(hamming10k_scalar(q, db[got[i]]) == brute[i].first,
              "pre-filter top-k distance sequence differs from brute force");
    }
    check(stats.screened == kN, "pre-filter did not screen every vector");
    check(stats.prefix_pruned + stats.full_evaluated == kN,
          "pre-filter counters do not account for every vector");
    check(stats.prefix_pruned > 0, "pre-filter never pruned (branch-and-bound not exercised)");
    std::printf("prefilter_topk: k=%zu of %zu screened, %zu prefix-pruned, %zu fully evaluated, "
                "exact top-k recall=1\n",
                k, stats.screened, stats.prefix_pruned, stats.full_evaluated);
}

/* 100k x 10,000-bit scan, scalar reference vs AVX2 XOR+popcount. A speedup
 * below 1.15x is reported as NODATA, never as a win. */
void test_binary_prefilter_bench() {
    using namespace cyber::hdc::binary;
    Rng rng{0x5EED5EED};
    constexpr size_t kN = 100000;
    std::vector<Hv10k> db(kN);
    for (Hv10k& h : db) h = random_hv10k(rng);
    const Hv10k q = random_hv10k(rng);

    auto scan_scalar = [&]() {
        uint64_t acc = 0;
        for (const Hv10k& h : db) acc += hamming10k_scalar(q, h);
        return acc;
    };
    auto scan_avx2 = [&]() {
        uint64_t acc = 0;
        for (const Hv10k& h : db) acc += hamming10k(q, h);
        return acc;
    };

    const uint64_t sum_scalar = scan_scalar();
    const uint64_t sum_avx2 = scan_avx2();
    g_bin_sink = sum_avx2;
    check(sum_scalar == sum_avx2, "10k-bit scan AVX2 sum != scalar sum over 100k vectors");

    const auto cpu_seconds = []() {
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
    };
    double best_scalar = 1e300;
    double best_avx2 = 1e300;
    for (int trial = 0; trial < 3; ++trial) {
        double t0 = cpu_seconds();
        g_bin_sink = scan_scalar();
        best_scalar = std::min(best_scalar, cpu_seconds() - t0);
        t0 = cpu_seconds();
        g_bin_sink = scan_avx2();
        best_avx2 = std::min(best_avx2, cpu_seconds() - t0);
    }

    const double speedup = best_scalar / best_avx2;
    const char* status = (speedup >= 1.15) ? "MEASURED" : "NODATA (<1.15x)";
    std::printf("\n10k-bit HDC scan over %zu vectors (%zu bits): scalar=%.3f ms avx2=%.3f ms "
                "speedup=%.2fx -> %s\n",
                kN, Hv10k::kBits, best_scalar * 1e3, best_avx2 * 1e3, speedup, status);
}

} // namespace

int main() {
    test_bind_self_inverse();
    test_bundle_majority();
    test_permute_bijective();
    test_similarity_bounds();
    test_avx2_scalar_parity();
    test_dot_parity();
    test_hopfield_planted();
    test_hopfield_ties_and_determinism();
    test_capacity_table();
    test_binary_hamming_parity();
    test_binary_prefilter_exact();
    test_binary_prefilter_bench();

    std::printf("=== test_hdc_kernels summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
