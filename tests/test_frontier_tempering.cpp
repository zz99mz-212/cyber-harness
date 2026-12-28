/* Standalone tests for Plan 31 (E13 / CW_31_33) bit-packed replica exchange.
 *
 * Build (never in the shared build/; NO global -mavx2 required per ADR-0004):
 *   g++ -std=c++23 -O2 -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_frontier_tempering.cpp \
 *       src/cognitive/frontier_tempering.cpp \
 *       -Lbuild -lcyber_harness -Wl,-rpath,"$PWD/build" \
 *       -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz \
 *       -o <build_dir>/test_frontier_tempering
 *
 * What is checked (each against the real public kernel):
 *   1. Energy kernel: scalar XOR+POPCNT == an independent naive oracle, and
 *      AVX2 == scalar bit-exactly on many random models/configs.
 *   2. Detailed balance on a 2-spin system: >= 1e6 kernel steps, every
 *      unordered state pair's directional transition counts inside the
 *      Clopper-Pearson 99.9% interval around 1/2.
 *   3. Ergodicity: the Metropolis move graph is one component; the joint
 *      3-replica chain is one component; the greedy (uphill-forbidden) graph
 *      is disconnected (non-vacuity).
 *   4. Boltzmann recovery on 4 spins: chi-square against the analytic
 *      distribution (and rejection against a wrong beta, non-vacuity).
 *   5. Escape from a constructed local minimum: PT succeeds, greedy descent
 *      and a cold single-temperature chain fail (negative controls), and a
 *      degenerate ladder reproduces the cold-chain failure.
 *   6. Determinism / receipt: same seed -> same receipt, different seed ->
 *      different receipt.
 *   7. Benchmark: 1000 spins / 100 clauses, flips/sec and best energy vs the
 *      number of replicas and vs single-temperature annealing.
 */

#include "cyber/frontier_tempering.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <numeric>
#include <string>
#include <utility>
#include <vector>

using namespace cyber::frontier;

static int g_checks = 0;
static int g_failures = 0;

static void check(bool cond, const char* what) {
    ++g_checks;
    if (!cond) {
        std::printf("FAIL %s\n", what);
        ++g_failures;
    }
}

/* ------------------------------------------------------------------------- */
/* Independent deterministic RNG for fixtures (same splitmix64 constants,     */
/* but owned by the test so a module bug cannot hide in shared code).         */
/* ------------------------------------------------------------------------- */
struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed) {}
    uint64_t next() noexcept {
        uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept { return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0); }
};

/* ------------------------------------------------------------------------- */
/* Exact statistics helpers (no external dependency).                         */
/* ------------------------------------------------------------------------- */
/* Regularized incomplete beta I_x(a,b) via the Lentz continued fraction. */
static double betacf(double a, double b, double x) {
    constexpr int kMaxIt = 300;
    constexpr double kEps = 3e-16;
    constexpr double kFpMin = 1e-300;
    const double qab = a + b, qap = a + 1.0, qam = a - 1.0;
    double c = 1.0;
    double d = 1.0 - qab * x / qap;
    if (std::fabs(d) < kFpMin) d = kFpMin;
    d = 1.0 / d;
    double h = d;
    for (int m = 1; m <= kMaxIt; ++m) {
        const int m2 = 2 * m;
        double aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        const double del = d * c;
        h *= del;
        if (std::fabs(del - 1.0) < kEps) break;
    }
    return h;
}

static double betai(double a, double b, double x) {
    if (x <= 0.0) return 0.0;
    if (x >= 1.0) return 1.0;
    const double bt = std::exp(std::lgamma(a + b) - std::lgamma(a) - std::lgamma(b) +
                              a * std::log(x) + b * std::log1p(-x));
    if (x < (a + 1.0) / (a + b + 2.0)) return bt * betacf(a, b, x) / a;
    return 1.0 - bt * betacf(b, a, 1.0 - x) / b;
}

/* Inverse of betai in x by bisection (monotone increasing in x). */
static double beta_quantile(double a, double b, double p) {
    double lo = 0.0, hi = 1.0;
    for (int it = 0; it < 200; ++it) {
        const double mid = 0.5 * (lo + hi);
        if (betai(a, b, mid) < p) lo = mid; else hi = mid;
    }
    return 0.5 * (lo + hi);
}

/* Clopper-Pearson exact interval for x successes in n Bernoulli trials. */
static double clopper_pearson_low(uint64_t x, uint64_t n, double alpha) {
    if (x == 0) return 0.0;
    return beta_quantile(static_cast<double>(x), static_cast<double>(n - x + 1), alpha / 2.0);
}
static double clopper_pearson_high(uint64_t x, uint64_t n, double alpha) {
    if (x == n) return 1.0;
    return beta_quantile(static_cast<double>(x + 1), static_cast<double>(n - x), 1.0 - alpha / 2.0);
}

/* Upper regularized incomplete gamma Q(a,x) (Numerical Recipes gser/gcf). */
static double gser(double a, double x) {
    double ap = a, sum = 1.0 / a, del = sum;
    for (int n = 0; n < 500; ++n) {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if (std::fabs(del) < std::fabs(sum) * 1e-15) break;
    }
    return sum * std::exp(-x + a * std::log(x) - std::lgamma(a));
}
static double gcf(double a, double x) {
    constexpr double kFpMin = 1e-300;
    double b = x + 1.0 - a, c = 1.0 / kFpMin, d = 1.0 / b, h = d;
    for (int i = 1; i <= 500; ++i) {
        const double an = -i * (i - a);
        b += 2.0;
        d = an * d + b;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = b + an / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        const double del = d * c;
        h *= del;
        if (std::fabs(del - 1.0) < 1e-15) break;
    }
    return std::exp(-x + a * std::log(x) - std::lgamma(a)) * h;
}
static double gammq(double a, double x) {
    if (x < 0.0 || a <= 0.0) return std::numeric_limits<double>::quiet_NaN();
    if (x == 0.0) return 1.0;
    if (x < a + 1.0) return 1.0 - gser(a, x);
    return gcf(a, x);
}
/* Chi-square survival function. */
static double chi2_sf(double statistic, int df) {
    return gammq(0.5 * df, 0.5 * statistic);
}

/* ------------------------------------------------------------------------- */
/* Model helpers.                                                            */
/* ------------------------------------------------------------------------- */
static void add_clause(TemperModel& m, std::initializer_list<std::pair<uint32_t, uint64_t>> terms,
                       uint32_t weight, uint8_t target) {
    std::vector<uint64_t> masks(m.num_words, 0);
    for (const auto& [word, mask] : terms) masks[word] |= mask;
    const bool ok = temper_add_clause(m, masks.data(), weight, target);
    check(ok, "fixture clause is accepted");
}

/* Independent naive energy: explicit bit-by-bit parity, no shared code. */
static int64_t naive_energy(const TemperModel& m, const std::vector<uint64_t>& s) {
    int64_t e = 0;
    for (uint32_t c = 0; c < temper_num_clauses(m); ++c) {
        int par = 0;
        for (uint32_t t = m.term_ptr[c]; t < m.term_ptr[c + 1]; ++t) {
            uint64_t v = m.term_mask[t] & s[m.term_word[t]];
            while (v) { par ^= 1; v &= v - 1; }
        }
        if (par != m.clause_target[c]) e += m.clause_weight[c];
    }
    return e;
}

static std::vector<uint64_t> random_config(const TemperModel& m, Rng& rng) {
    std::vector<uint64_t> s(m.num_words);
    for (uint32_t w = 0; w < m.num_words; ++w) s[w] = rng.next();
    const uint32_t used = m.num_spins % kTemperSpinsPerWord;
    if (used != 0) s.back() &= (1ull << used) - 1ull;
    return s;
}

/* Exact Boltzmann weights over all 2^n states for a tiny model (n <= 16). */
static void exact_boltzmann(const TemperModel& m, double beta, std::vector<double>& pi,
                            std::vector<int64_t>& energies) {
    const uint32_t n = m.num_spins;
    const uint32_t states = 1u << n;
    energies.assign(states, 0);
    pi.assign(states, 0.0);
    std::vector<uint64_t> s(m.num_words);
    double e_min = std::numeric_limits<double>::infinity();
    for (uint32_t x = 0; x < states; ++x) {
        for (uint32_t w = 0; w < m.num_words; ++w) s[w] = 0;
        s[0] = x;
        energies[x] = temper_energy_scalar(m, s.data());
        e_min = std::min(e_min, beta * static_cast<double>(energies[x]));
    }
    double z = 0.0;
    for (uint32_t x = 0; x < states; ++x) {
        pi[x] = std::exp(-beta * static_cast<double>(energies[x]) - (-e_min));
        z += pi[x];
    }
    for (uint32_t x = 0; x < states; ++x) pi[x] /= z;
}

/* A harder benchmark landscape: dense parity clauses over 2-3 words each, so
 * the 100 constraints genuinely frustrate the 1000 spins (E_min > 0). */
static TemperModel make_bench_model(uint32_t n_spins, uint32_t n_clauses, uint64_t seed) {
    TemperModel m;
    temper_model_init(m, n_spins);
    Rng rng(seed);
    std::vector<uint64_t> masks(m.num_words);
    for (uint32_t c = 0; c < n_clauses; ++c) {
        std::fill(masks.begin(), masks.end(), 0);
        const uint32_t nterms = 2 + static_cast<uint32_t>(rng.next() % 2);
        for (uint32_t t = 0; t < nterms; ++t) {
            const uint32_t word = static_cast<uint32_t>(rng.next() % m.num_words);
            uint64_t mask = 0;
            for (uint32_t b = 0; b < 16; ++b) mask |= 1ull << (rng.next() % 64);
            masks[word] |= mask;
        }
        const uint32_t used = n_spins % kTemperSpinsPerWord;
        if (used != 0) masks.back() &= (1ull << used) - 1ull;
        if (!temper_add_clause(m, masks.data(), 1 + static_cast<uint32_t>(rng.next() % 3),
                               static_cast<uint8_t>(rng.next() & 1u))) {
            masks[0] |= 1ull;
            temper_add_clause(m, masks.data(), 1, 0);
        }
    }
    temper_model_finalize(m);
    return m;
}

/* ------------------------------------------------------------------------- */
/* 1. Energy kernels: naive oracle, AVX2 == scalar, bit-exact.               */
/* ------------------------------------------------------------------------- */
static TemperModel make_mixed_model(uint32_t n_spins, uint64_t seed, uint32_t n_clauses) {
    TemperModel m;
    temper_model_init(m, n_spins);
    Rng rng(seed);
    std::vector<uint64_t> masks(m.num_words);
    for (uint32_t c = 0; c < n_clauses; ++c) {
        std::fill(masks.begin(), masks.end(), 0);
        const uint32_t nterms = 1 + static_cast<uint32_t>(rng.next() % 3);
        for (uint32_t t = 0; t < nterms; ++t) {
            const uint32_t word = static_cast<uint32_t>(rng.next() % m.num_words);
            const uint32_t nbits = 4 + static_cast<uint32_t>(rng.next() % 12);
            uint64_t mask = 0;
            for (uint32_t b = 0; b < nbits; ++b) mask |= 1ull << (rng.next() % 64);
            masks[word] |= mask;
        }
        const uint32_t used = n_spins % kTemperSpinsPerWord;
        if (used != 0) masks.back() &= (1ull << used) - 1ull;
        if (!temper_add_clause(m, masks.data(), 1 + static_cast<uint32_t>(rng.next() % 3),
                               static_cast<uint8_t>(rng.next() & 1u))) {
            masks[0] |= 1ull;
            temper_add_clause(m, masks.data(), 1, 0);
        }
    }
    temper_model_finalize(m);
    return m;
}

static void test_energy_kernels() {
    std::printf("[kernel] energy: naive oracle, AVX2 == scalar (avx2_available=%d)\n",
                temper_avx2_available() ? 1 : 0);
    /* CW_34_09: runtime CPUID probe must match host CPUID even when compiled
     * without -mavx2 (no compile-time #if defined(__AVX2__) regression). */
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    const bool host_cpuid_avx2 = (__builtin_cpu_supports("avx2") != 0);
    check(temper_avx2_available() == host_cpuid_avx2,
          "CW_34_09: temper_avx2_available() matches runtime CPUID without -mavx2");
#else
    const bool host_cpuid_avx2 = false;
    check(!temper_avx2_available(), "non-x86_64 reports temper_avx2_available() == false");
#endif
    if (!temper_avx2_available()) {
        std::printf("[kernel] NODATA:host-without-avx2 (energy falls back to scalar)\n");
    }

    temper_reset_dispatch_counters();
    check(temper_avx2_calls() == 0 && temper_scalar_calls() == 0,
          "dispatch counters reset to zero");

    uint64_t distinct = 0;
    uint64_t total_evals = 0;
    int64_t last = std::numeric_limits<int64_t>::min();
    for (uint32_t n : {1u, 7u, 64u, 65u, 130u}) {
        TemperModel m = make_mixed_model(n, 1000 + n, 24);
        check(temper_model_valid(m), "mixed model is valid");
        check(temper_model_has_derived(m), "mixed model is finalized");
        Rng rng(77 + n);
        for (int trial = 0; trial < 64; ++trial) {
            const std::vector<uint64_t> s = random_config(m, rng);
            const int64_t naive = naive_energy(m, s);
            const int64_t scalar = temper_energy_scalar(m, s.data());
            const int64_t avx2 = temper_energy_avx2(m, s.data());
            ++total_evals;
            check(scalar == naive, "scalar XOR+POPCNT == naive bit oracle");
            check(avx2 == scalar, "AVX2 nibble-LUT POPCNT == scalar (bit-exact)");
            if (scalar != last) { ++distinct; last = scalar; }
        }
        /* Replica energy cache must equal the kernel after arbitrary flips. */
        TemperReplica r;
        temper_replica_init(m, r, nullptr, 9 + n);
        uint64_t rng_state = 5 + n;
        for (int i = 0; i < 2000; ++i) {
            temper_metropolis_flip(m, r, rng_state, 0.7);
            check(r.energy == temper_energy_scalar(m, r.spins.data()),
                  "replica cached energy == exact kernel energy");
        }
    }
    check(distinct > 10, "energies are non-constant across random configs");
    std::printf("[kernel] dispatch: avx2_calls=%llu scalar_calls=%llu total_evals=%llu\n",
                static_cast<unsigned long long>(temper_avx2_calls()),
                static_cast<unsigned long long>(temper_scalar_calls()),
                static_cast<unsigned long long>(total_evals));
    if (host_cpuid_avx2) {
        check(temper_avx2_calls() == total_evals,
              "CW_34_09: every finalized energy eval entered AVX2 kernel");
        check(temper_scalar_calls() == 0,
              "CW_34_09: zero scalar fallbacks on finalized models on AVX2 host");
    } else {
        check(temper_avx2_calls() == 0 && temper_scalar_calls() == total_evals,
              "non-AVX2 host records scalar fallback calls");
    }

    /* Negative control: unfinalized model must fall back to scalar honestly. */
    temper_reset_dispatch_counters();
    TemperModel unfin;
    temper_model_init(unfin, 4);
    const uint64_t mask = 0b0011u;
    check(temper_add_clause(unfin, &mask, 5, 1), "unfinalized clause accepted");
    check(!temper_model_has_derived(unfin), "model is unfinalized");
    const uint64_t cfg = 0b0001u;
    const int64_t e_fallback = temper_energy_avx2(unfin, &cfg);
    check(e_fallback == temper_energy_scalar(unfin, &cfg),
          "unfinalized fallback matches scalar oracle");
    check(temper_avx2_calls() == 0 && temper_scalar_calls() == 1,
          "unfinalized model increments scalar_calls, never avx2_calls");
}

/* ------------------------------------------------------------------------- */
/* 2. Detailed balance on a 2-spin system (>= 1e6 kernel steps).             */
/* ------------------------------------------------------------------------- */
static void test_detailed_balance() {
    std::printf("[db] detailed balance, 2 spins, 1e6 steps\n");
    TemperModel m;
    temper_model_init(m, 2);
    add_clause(m, {{0, 0b11u}}, 2, 1); /* s0 xor s1 == 1 */
    add_clause(m, {{0, 0b01u}}, 1, 1); /* field: s0 == 1       */
    add_clause(m, {{0, 0b10u}}, 1, 0); /* field: s1 == 0       */
    check(temper_model_finalize(m), "2-spin model finalizes");

    const double beta = 0.9;
    std::vector<double> pi;
    std::vector<int64_t> e;
    exact_boltzmann(m, beta, pi, e);
    for (uint32_t x = 0; x < 4; ++x) std::printf("  [db] state %u E=%lld pi=%.6f\n", x,
                                                static_cast<long long>(e[x]), pi[x]);

    TemperReplica r;
    temper_replica_init(m, r, nullptr, 12345);
    uint64_t rng = 999;
    constexpr uint64_t kSteps = 1000000;
    uint64_t counts[4][4] = {};
    uint32_t prev = static_cast<uint32_t>(r.spins[0] & 3u);
    for (uint64_t i = 0; i < kSteps; ++i) {
        temper_metropolis_flip(m, r, rng, beta);
        const uint32_t cur = static_cast<uint32_t>(r.spins[0] & 3u);
        if (cur != prev) ++counts[prev][cur];
        prev = cur;
    }

    constexpr double kAlpha = 1e-3; /* 99.9% Clopper-Pearson */
    uint32_t visited = 0;
    for (uint32_t s = 0; s < 4; ++s) {
        uint64_t total = 0;
        for (uint32_t t = 0; t < 4; ++t) total += counts[s][t] + counts[t][s];
        if (total > 0) ++visited;
    }
    check(visited == 4, "every state of the 2-spin system is visited");
    for (uint32_t i = 0; i < 4; ++i) {
        for (uint32_t j = i + 1; j < 4; ++j) {
            /* Only Hamming-1 pairs can have a direct transition. */
            if (__builtin_popcount(i ^ j) != 1) continue;
            const uint64_t n = counts[i][j] + counts[j][i];
            const uint64_t x = counts[i][j];
            const double frac = n ? static_cast<double>(x) / static_cast<double>(n) : 0.0;
            const double lo = clopper_pearson_low(x, n, kAlpha);
            const double hi = clopper_pearson_high(x, n, kAlpha);
            std::printf("  [db] pair (%u,%u) n=%llu x=%llu frac=%.6f CP99.9=[%.6f,%.6f] %s\n",
                        i, j, static_cast<unsigned long long>(n),
                        static_cast<unsigned long long>(x), frac, lo, hi,
                        (lo <= 0.5 && 0.5 <= hi) ? "contains-0.5" : "OUT");
            check(n > 1000, "pair is visited often enough for the interval to be tight");
            check(lo <= 0.5 && 0.5 <= hi,
                  "detailed balance: 0.5 is inside the Clopper-Pearson 99.9% interval");
        }
    }
    /* A deliberately broken kernel (always accept uphill) must fail the same
     * test - proves the interval check is sensitive, not vacuous. */
    uint64_t broken[4][4] = {};
    uint64_t rng_b = 1;
    uint32_t st = 0;
    for (uint64_t i = 0; i < 200000; ++i) {
        const uint32_t nxt = st ^ (1u << (rng_b % 2));
        rng_b = rng_b * 6364136223846793005ull + 1442695040888963407ull;
        ++broken[st][nxt];
        st = nxt;
    }
    bool any_out = false;
    for (uint32_t i = 0; i < 4; ++i)
        for (uint32_t j = i + 1; j < 4; ++j) {
            const uint64_t n = broken[i][j] + broken[j][i];
            if (!n) continue;
            const double lo = clopper_pearson_low(broken[i][j], n, kAlpha);
            const double hi = clopper_pearson_high(broken[i][j], n, kAlpha);
            if (!(lo <= 0.5 && 0.5 <= hi)) any_out = true;
        }
    check(any_out, "biased-move control fails the same CP test (non-vacuous)");
}

/* ------------------------------------------------------------------------- */
/* 3. Ergodicity.                                                            */
/* ------------------------------------------------------------------------- */
/* Connected components of the state graph under a move predicate. */
static int count_components(uint32_t n, const std::vector<bool>& edge /* n*n */) {
    const uint32_t states = 1u << n;
    std::vector<int> seen(states, 0);
    int comps = 0;
    for (uint32_t s0 = 0; s0 < states; ++s0) {
        if (seen[s0]) continue;
        ++comps;
        std::vector<uint32_t> stack{s0};
        seen[s0] = 1;
        while (!stack.empty()) {
            const uint32_t s = stack.back();
            stack.pop_back();
            for (uint32_t t = 0; t < states; ++t) {
                if (!seen[t] && edge[s * states + t]) { seen[t] = 1; stack.push_back(t); }
            }
        }
    }
    return comps;
}

static void test_ergodicity() {
    std::printf("[ergodicity] move graph connectivity\n");
    TemperModel m;
    temper_model_init(m, 3);
    add_clause(m, {{0, 0b011u}}, 2, 0);
    add_clause(m, {{0, 0b110u}}, 1, 1);
    add_clause(m, {{0, 0b101u}}, 1, 0);
    check(temper_model_finalize(m), "3-spin model finalizes");

    const uint32_t states = 1u << m.num_spins;
    const double beta = 1.1;
    std::vector<bool> metro(states * states, false);
    std::vector<bool> greedy(states * states, false);
    for (uint32_t s = 0; s < states; ++s) {
        TemperReplica r;
        std::vector<uint64_t> cfg(m.num_words, 0);
        cfg[0] = s;
        temper_replica_init(m, r, &cfg, 1);
        for (uint32_t i = 0; i < m.num_spins; ++i) {
            const int64_t d = temper_flip_delta(m, r.clause_parity.data(), i);
            const uint32_t t = s ^ (1u << i);
            /* Metropolis: reachable with positive probability at finite beta. */
            if (d <= 0 || std::exp(-beta * static_cast<double>(d)) > 0.0) metro[s * states + t] = true;
            /* Greedy: only non-increasing moves. */
            if (d <= 0) greedy[s * states + t] = true;
        }
    }
    const int comps_metro = count_components(m.num_spins, metro);
    const int comps_greedy = count_components(m.num_spins, greedy);
    std::printf("  [ergodicity] Metropolis components=%d greedy components=%d of %u states\n",
                comps_metro, comps_greedy, states);
    check(comps_metro == 1, "the Metropolis move graph is one component (every state reachable)");
    check(comps_greedy > 1, "the greedy move graph is disconnected (non-vacuity: uphill moves matter)");

    /* Joint chain of 3 replicas on 2 spins: state = 4^3, moves = flip in any
     * replica + swap of adjacent replicas.  Irreducibility of the joint chain
     * is what makes replica exchange a valid sampler, not just each replica. */
    const uint32_t nr = 3;
    const uint32_t joint = 4u * 4u * 4u;
    auto decode = [](uint32_t x, uint32_t k) { return (x >> (2 * k)) & 3u; };
    std::vector<bool> jedge(joint * joint, false);
    for (uint32_t x = 0; x < joint; ++x) {
        for (uint32_t k = 0; k < nr; ++k) {
            const uint32_t c = decode(x, k);
            for (uint32_t b = 0; b < 2; ++b) {
                const uint32_t nc = c ^ (1u << b);
                const uint32_t y = (x & ~(3u << (2 * k))) | (nc << (2 * k));
                jedge[x * joint + y] = true;
            }
            if (k + 1 < nr) {
                const uint32_t c0 = decode(x, k), c1 = decode(x, k + 1);
                const uint32_t y = (x & ~((3u << (2 * k)) | (3u << (2 * (k + 1))))) |
                                   (c1 << (2 * k)) | (c0 << (2 * (k + 1)));
                jedge[x * joint + y] = true;
            }
        }
    }
    const int cj = count_components(6 /* 64 states encoded in 6 bits */, jedge);
    std::printf("  [ergodicity] joint 3-replica chain components=%d of %u\n", cj, joint);
    check(cj == 1, "the joint replica-exchange chain is irreducible");
}

/* ------------------------------------------------------------------------- */
/* 4. Boltzmann distribution recovery (chi-square).                          */
/* ------------------------------------------------------------------------- */
static void test_boltzmann() {
    std::printf("[boltzmann] 4 spins, chi-square vs analytic\n");
    TemperModel m;
    temper_model_init(m, 4);
    add_clause(m, {{0, 0b0011u}}, 2, 0);
    add_clause(m, {{0, 0b0110u}}, 1, 0);
    add_clause(m, {{0, 0b1100u}}, 3, 1);
    add_clause(m, {{0, 0b0001u}}, 1, 1);
    add_clause(m, {{0, 0b1000u}}, 2, 0);
    check(temper_model_finalize(m), "4-spin model finalizes");

    const double beta = 0.7;
    std::vector<double> pi;
    std::vector<int64_t> e;
    exact_boltzmann(m, beta, pi, e);
    const uint32_t states = 1u << m.num_spins;

    TemperReplica r;
    temper_replica_init(m, r, nullptr, 4242);
    uint64_t rng = 31337;
    constexpr uint64_t kSteps = 4000000;
    constexpr uint64_t kThin = 16; /* decimate to break the chain autocorrelation */
    std::vector<uint64_t> hist(states, 0);
    uint64_t samples = 0;
    for (uint64_t i = 0; i < kSteps; ++i) {
        temper_metropolis_flip(m, r, rng, beta);
        if (i % kThin == 0) { ++hist[r.spins[0] & 15u]; ++samples; }
    }
    double chi2 = 0.0, tv = 0.0;
    for (uint32_t x = 0; x < states; ++x) {
        const double expect = static_cast<double>(samples) * pi[x];
        const double obs = static_cast<double>(hist[x]);
        check(expect >= 5.0, "expected count per state >= 5 (chi-square is valid)");
        chi2 += (obs - expect) * (obs - expect) / expect;
        tv += std::fabs(obs / static_cast<double>(samples) - pi[x]);
    }
    tv *= 0.5;
    const int df = static_cast<int>(states) - 1;
    const double p = chi2_sf(chi2, df);
    std::printf("  [boltzmann] samples=%llu chi2=%.3f df=%d p=%.4f TV=%.5f\n",
                static_cast<unsigned long long>(samples), chi2, df, p, tv);
    check(p > 1e-3, "sampler matches the exact Boltzmann distribution (chi-square p > 1e-3)");
    check(tv < 0.02, "total variation distance < 0.02");

    /* Non-vacuity: the same statistic against a wrong beta must be rejected. */
    std::vector<double> pi_wrong;
    std::vector<int64_t> e_wrong;
    exact_boltzmann(m, 1.6, pi_wrong, e_wrong);
    double chi2_wrong = 0.0;
    for (uint32_t x = 0; x < states; ++x) {
        const double expect = static_cast<double>(samples) * pi_wrong[x];
        const double obs = static_cast<double>(hist[x]);
        chi2_wrong += (obs - expect) * (obs - expect) / expect;
    }
    const double p_wrong = chi2_sf(chi2_wrong, df);
    std::printf("  [boltzmann] wrong-beta control chi2=%.1f p=%.3g\n", chi2_wrong, p_wrong);
    check(p_wrong < 1e-9, "a wrong-beta distribution is rejected (test is sensitive)");
}

/* ------------------------------------------------------------------------- */
/* 5. Escape from a constructed local minimum.                               */
/* ------------------------------------------------------------------------- */
/* Greedy descent (best-improvement) until no strictly improving flip. */
static std::vector<uint64_t> greedy_descent(const TemperModel& m,
                                            const std::vector<uint64_t>& start) {
    TemperReplica r;
    temper_replica_init(m, r, &start, 1);
    for (;;) {
        int64_t best_delta = 0;
        uint32_t best_spin = 0;
        for (uint32_t i = 0; i < m.num_spins; ++i) {
            const int64_t d = temper_flip_delta(m, r.clause_parity.data(), i);
            if (d < best_delta) { best_delta = d; best_spin = i; }
        }
        if (best_delta == 0) break;
        /* Apply the chosen strictly-improving flip (delta < 0 is always
         * accepted by the Metropolis kernel, so this is the exact greedy
         * limit of the real move). */
        const uint32_t word = best_spin / kTemperSpinsPerWord;
        const uint32_t bit = best_spin % kTemperSpinsPerWord;
        r.spins[word] ^= (1ull << bit);
        for (uint32_t k = m.spin_clause_ptr[best_spin]; k < m.spin_clause_ptr[best_spin + 1]; ++k)
            r.clause_parity[m.spin_clause_idx[k]] ^= 1u;
        r.energy += best_delta;
    }
    check(r.energy == temper_energy_scalar(m, r.spins.data()),
          "greedy descent energy is exact");
    return r.spins;
}

static void test_escape() {
    std::printf("[escape] constructed trap: PT vs greedy vs cold chain\n");
    TemperModel m;
    temper_model_init(m, 6);
    add_clause(m, {{0, 0b111111u}}, 8, 0); /* global parity even */
    for (uint32_t i = 0; i < 6; ++i) add_clause(m, {{0, 1ull << i}}, 3, 0); /* field: 0s */
    for (uint32_t i = 0; i < 6; ++i)
        for (uint32_t j = i + 1; j < 6; ++j) add_clause(m, {{0, (1ull << i) | (1ull << j)}}, 1, 0);
    check(temper_model_finalize(m), "trap model finalizes");

    /* E(w) = 8*[w odd] + 3*w + w*(6-w): the all-ones state sits in a local
     * minimum (18) behind a barrier (28) while the all-zeros state is the
     * global minimum (0).  Structural facts come from the kernel below. */
    const uint32_t states = 1u << 6;
    int64_t best = std::numeric_limits<int64_t>::max();
    for (uint32_t x = 0; x < states; ++x) {
        std::vector<uint64_t> s(m.num_words, 0);
        s[0] = x;
        best = std::min(best, temper_energy_scalar(m, s.data()));
    }
    const std::vector<uint64_t> trap{0b111111u};
    const int64_t trap_energy = temper_energy_scalar(m, trap.data());
    int64_t lowest_neighbour = std::numeric_limits<int64_t>::max();
    for (uint32_t i = 0; i < 6; ++i) {
        std::vector<uint64_t> nb = trap;
        nb[0] ^= (1ull << i);
        lowest_neighbour = std::min(lowest_neighbour, temper_energy_scalar(m, nb.data()));
    }
    std::printf("  [escape] global=%lld trap=%lld best-neighbour=%lld\n",
                static_cast<long long>(best), static_cast<long long>(trap_energy),
                static_cast<long long>(lowest_neighbour));
    check(trap_energy > best, "the trap is not the global minimum");
    check(lowest_neighbour > trap_energy, "every single flip from the trap goes uphill");

    /* Negative control 1: greedy descent. */
    const std::vector<uint64_t> greedy_end = greedy_descent(m, trap);
    const int64_t greedy_energy = temper_energy_scalar(m, greedy_end.data());
    std::printf("  [escape] greedy ends at %lld\n", static_cast<long long>(greedy_energy));
    check(greedy_energy == trap_energy, "greedy descent is stuck at the trap (negative control)");

    /* Negative control 2: single-temperature Metropolis, same flip budget. */
    constexpr uint32_t kSweeps = 300;
    constexpr uint32_t kFlipsPerSweep = 6;
    const uint64_t budget = static_cast<uint64_t>(kSweeps) * kFlipsPerSweep;
    const TemperChainResult cold = temper_metropolis_run(m, 0.25, 7, budget, &trap);
    std::printf("  [escape] cold chain (T=0.25, %llu flips) best=%lld\n",
                static_cast<unsigned long long>(budget), static_cast<long long>(cold.best_energy));
    check(cold.best_energy == trap_energy, "cold single-temperature chain is stuck (negative control)");

    /* Control 3: degenerate ladder (all replicas cold) reproduces the failure. */
    TemperParams degenerate;
    degenerate.num_replicas = 8;
    degenerate.t_min = 0.25;
    degenerate.t_max = 0.25;
    degenerate.sweeps = kSweeps;
    degenerate.flips_per_sweep = kFlipsPerSweep;
    degenerate.start_spins = trap;
    degenerate.seed = 7;
    const TemperResult deg = temper_run(m, degenerate);
    std::printf("  [escape] PT degenerate ladder best=%lld\n", static_cast<long long>(deg.best_energy));
    check(deg.ok && deg.best_energy == trap_energy,
          "PT with a degenerate ladder cannot escape (the ladder is the mechanism)");

    /* The real sampler: PT with a geometric ladder. */
    int pt_success = 0;
    int pt_runs = 0;
    for (uint64_t seed = 1; seed <= 5; ++seed) {
        TemperParams p;
        p.num_replicas = 8;
        p.t_min = 0.25;
        p.t_max = 16.0;
        p.sweeps = kSweeps;
        p.flips_per_sweep = kFlipsPerSweep;
        p.start_spins = trap;
        p.seed = seed;
        const TemperResult res = temper_run(m, p);
        ++pt_runs;
        if (res.ok && res.best_energy == best) ++pt_success;
        std::printf("  [escape] PT seed=%llu best=%lld swaps=%llu/%llu\n",
                    static_cast<unsigned long long>(seed),
                    static_cast<long long>(res.best_energy),
                    static_cast<unsigned long long>(std::accumulate(res.swap_accepts.begin(),
                                                                   res.swap_accepts.end(), 0ull)),
                    static_cast<unsigned long long>(std::accumulate(res.swap_proposals.begin(),
                                                                   res.swap_proposals.end(), 0ull)));
    }
    std::printf("  [escape] PT found the global minimum in %d/%d runs\n", pt_success, pt_runs);
    check(pt_success == pt_runs, "PT escapes the trap and finds the global minimum every run");

    /* Hot-start annealing is reported honestly, not asserted. */
    int anneal_success = 0;
    for (uint64_t seed = 1; seed <= 5; ++seed) {
        const TemperChainResult an = temper_anneal_run(m, 16.0, 0.25, seed, budget, &trap);
        if (an.best_energy == best) ++anneal_success;
    }
    std::printf("  [escape] hot-start annealing found the global minimum in %d/5 runs (reported)\n",
                anneal_success);
}

/* ------------------------------------------------------------------------- */
/* 6. Determinism and receipt.                                               */
/* ------------------------------------------------------------------------- */
static void test_receipt() {
    std::printf("[receipt] determinism and content addressing\n");
    TemperModel m = make_mixed_model(96, 2024, 20);
    TemperParams p;
    p.num_replicas = 6;
    p.sweeps = 40;
    p.seed = 0xABCDEF;
    const TemperResult a = temper_run(m, p);
    const TemperResult b = temper_run(m, p);
    check(a.ok && b.ok, "runs are valid");
    check(a.receipt_sha256 == b.receipt_sha256, "same seed -> identical receipt");
    check(a.best_spins == b.best_spins, "same seed -> identical best configuration");
    check(!a.receipt_sha256.empty() && a.receipt_sha256.size() == 64,
          "receipt is a 64-hex sha256");
    check(a.canonical_payload.find("\"quantum_speedup\":false") != std::string::npos,
          "receipt records that no quantum speedup is claimed");
    const std::string& pl = a.canonical_payload;
    check(std::count(pl.begin(), pl.end(), '{') == std::count(pl.begin(), pl.end(), '}') &&
              std::count(pl.begin(), pl.end(), '[') == std::count(pl.begin(), pl.end(), ']'),
          "receipt payload has balanced JSON delimiters");
    check(pl.front() == '{' && pl.back() == '}', "receipt payload is a JSON object");
    std::printf("  [receipt] payload=%s\n  [receipt] sha256=%s\n", pl.c_str(),
                a.receipt_sha256.c_str());
    TemperParams p2 = p;
    p2.seed += 1;
    const TemperResult c = temper_run(m, p2);
    check(c.receipt_sha256 != a.receipt_sha256, "different seed -> different receipt");
    check(!temper_model_digest(m).empty(), "model digest is non-empty");

    /* Typed refusal, never a silent pass. */
    TemperParams bad = p;
    bad.num_replicas = 0;
    const TemperResult r = temper_run(m, bad);
    check(!r.ok && r.detail.rfind("NODATA:", 0) == 0, "zero replicas -> typed NODATA");
    check(r.receipt_sha256.empty(), "NODATA carries no receipt");
}

/* ------------------------------------------------------------------------- */
/* 7. Benchmark: 1000 spins / 100 clauses.                                    */
/* ------------------------------------------------------------------------- */
static void bench_one(const char* label, const TemperModel& m, uint64_t budget) {
    constexpr int kSeeds = 3;
    std::printf("  [bench %s] K  sweeps/rep  flips/s      best(mean)  best(min)  swap-acc\n", label);
    for (uint32_t k : {1u, 4u, 8u, 16u}) {
        uint64_t flips = 0;
        int64_t sum = 0;
        int64_t mn = std::numeric_limits<int64_t>::max();
        uint64_t swap_acc = 0, swap_prop = 0;
        double seconds = 0.0;
        for (int s = 0; s < kSeeds; ++s) {
            TemperParams p;
            p.num_replicas = k;
            p.t_min = 0.5;
            p.t_max = 20.0;
            p.flips_per_sweep = m.num_spins;
            p.sweeps = static_cast<uint32_t>(budget / (static_cast<uint64_t>(k) * m.num_spins));
            p.seed = 100 + static_cast<uint64_t>(s);
            const auto t0 = std::chrono::steady_clock::now();
            const TemperResult r = temper_run(m, p);
            const auto t1 = std::chrono::steady_clock::now();
            seconds += std::chrono::duration<double>(t1 - t0).count();
            check(r.ok, "benchmark run is valid");
            flips += r.flip_proposals;
            sum += r.best_energy;
            mn = std::min(mn, r.best_energy);
            for (std::size_t i = 0; i < r.swap_accepts.size(); ++i) {
                swap_acc += r.swap_accepts[i];
                swap_prop += r.swap_proposals[i];
            }
        }
        const double rate = seconds > 0 ? static_cast<double>(flips) / seconds : 0.0;
        std::printf("  [bench %s] %2u %9u %12.0f %10.1f %10lld %8.3f\n", label, k,
                    static_cast<uint32_t>(budget / (static_cast<uint64_t>(k) * m.num_spins)),
                    rate, static_cast<double>(sum) / kSeeds, static_cast<long long>(mn),
                    swap_prop ? static_cast<double>(swap_acc) / static_cast<double>(swap_prop) : 0.0);
    }
    /* Single-temperature annealing over the same total budget. */
    int64_t an_sum = 0;
    int64_t an_min = std::numeric_limits<int64_t>::max();
    uint64_t an_flips = 0;
    double an_seconds = 0.0;
    for (int s = 0; s < kSeeds; ++s) {
        const auto t0 = std::chrono::steady_clock::now();
        const TemperChainResult r = temper_anneal_run(m, 20.0, 0.1, 100 + static_cast<uint64_t>(s),
                                                      budget);
        const auto t1 = std::chrono::steady_clock::now();
        an_seconds += std::chrono::duration<double>(t1 - t0).count();
        an_flips += r.proposals;
        an_sum += r.best_energy;
        an_min = std::min(an_min, r.best_energy);
    }
    std::printf("  [bench %s] anneal   flips/s=%.0f best(mean)=%.1f best(min)=%lld\n", label,
                an_seconds > 0 ? static_cast<double>(an_flips) / an_seconds : 0.0,
                static_cast<double>(an_sum) / kSeeds, static_cast<long long>(an_min));
    check(an_flips > 0, "annealing control actually ran");
}

static void test_benchmark() {
    std::printf("[bench] 1000 spins\n");
    constexpr uint64_t kBudget = 5000000; /* total flip proposals per run */
    /* The specified 1000 spins / 100 clauses: underconstrained (2^900 solutions
     * exist), so every method reaches E=0 - reported, not spun as a win. */
    const TemperModel easy = make_bench_model(1000, 100, 777);
    check(temper_model_valid(easy), "benchmark model is valid");
    bench_one("100c", easy, kBudget);
    /* Saturated variant (one clause per spin) where the landscape is rugged and
     * the methods actually separate. */
    const TemperModel hard = make_bench_model(1000, 1000, 777);
    check(temper_model_valid(hard), "saturated benchmark model is valid");
    bench_one("1000c", hard, kBudget);
}

/* ------------------------------------------------------------------------- */
int main() {
    test_energy_kernels();
    test_detailed_balance();
    test_ergodicity();
    test_boltzmann();
    test_escape();
    test_receipt();
    test_benchmark();
    std::printf("SUMMARY checks=%d failures=%d\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
