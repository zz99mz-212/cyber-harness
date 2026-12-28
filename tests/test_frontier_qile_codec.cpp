/* Standalone tests for Plan 31 Wave 12, lane P31-L12.5:
 *   E11 (CW_31_31): copy-ring recall law, Equilibrium Propagation BIBO bound,
 *                   Learning Ladder L0-L4.
 *   E12 (CW_31_32): KulischI128 exact accumulation, wire-strict receipt,
 *                   AVX2 FWHT vs scalar, deterministic rANS round-trip.
 *
 * Build (only through the 8 GiB memory cap):
 *   scripts/verify/mem_capped.sh g++ -std=c++23 -O3 -mavx2 -mfma \
 *       -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -Iinclude \
 *       tests/test_frontier_qile_codec.cpp \
 *       src/cognitive/frontier_qile_eqprop.cpp \
 *       src/cognitive/frontier_spectral_codec.cpp -o /tmp/opencode/p31l125_test
 *   scripts/verify/mem_capped.sh /tmp/opencode/p31l125_test
 */

#include "cyber/frontier_qile_eqprop.hpp"
#include "cyber/frontier_spectral_codec.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <numeric>
#include <random>
#include <unordered_map>
#include <vector>

using namespace cyber::frontier;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

bool nearly(double a, double b, double tol) { return std::fabs(a - b) <= tol; }

double l2_distance(const std::vector<float>& a, const std::vector<float>& b) {
    double sum = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const double d = static_cast<double>(a[i]) - static_cast<double>(b[i]);
        sum += d * d;
    }
    return std::sqrt(sum);
}

/* ========================================================================== */
/* 1. Copy-ring recall law: measured matches the law, collapses past capacity */
/* ========================================================================== */

void test_copy_ring_recall_law() {
    constexpr std::size_t kCapacity = 64;
    const std::vector<std::uint32_t> distances{0, 8, 16, 32, 64, 128, 256, 512};
    constexpr std::uint32_t kTrials = 4096;

    const CopyRingRecallCurve uniform = measure_copy_ring_recall(
        kCapacity, distances, kTrials, 0xC0FFEEULL, CopyRingPolicy::UniformReplace);

    CHECK(uniform.points.size() == distances.size());
    CHECK(uniform.unbounded_control_recalls);
    CHECK(uniform.collapses_past_capacity);
    CHECK(uniform.points.front().measured > 0.999);

    for (const CopyRingRecallPoint& p : uniform.points) {
        const double sigma = std::sqrt(std::max(p.analytic * (1.0 - p.analytic), 1e-12) /
                                       static_cast<double>(kTrials));
        const double tolerance = std::max(5.0 * sigma, 0.01);
        CHECK(nearly(p.measured, p.analytic, tolerance));
        /* The published exponential shape exp(-a D/K) with a = 1. */
        CHECK(nearly(p.measured, p.predicted, 0.02));
        CHECK(p.control_measured >= 1.0);
    }

    /* The published empirical a = 3.63 from the source corpus is much steeper
     * than this ring; it must never be presented as reproduced here. */
    CHECK(kTesseraPublishedDecay == 3.63);
    const double dk1 = 1.0;
    const double measured_at_1 = uniform.points[4].measured; /* D/K = 1 */
    CHECK(measured_at_1 > copy_ring_recall_law(dk1, kTesseraPublishedDecay) + 0.2);

    /* FIFO is the hard capacity cliff, not an exponential. */
    const std::vector<std::uint32_t> fifo_distances{0, 63, 64, 65};
    const CopyRingRecallCurve fifo = measure_copy_ring_recall(
        kCapacity, fifo_distances, 64, 0x1234ULL, CopyRingPolicy::Fifo);
    CHECK(fifo.points[0].measured == 1.0);
    CHECK(fifo.points[1].measured == 1.0); /* D = K-1 */
    CHECK(fifo.points[2].measured == 0.0); /* D = K   */
    CHECK(fifo.points[3].measured == 0.0);
    CHECK(1.0 - copy_ring_analytic_recall(63.0, kCapacity, CopyRingPolicy::UniformReplace) > 0.5);
}

void test_copy_ring_exactness() {
    ExactCopyRing ring(4);
    CHECK(ring.write(1, "one"));
    CHECK(ring.recall_exact(1) == std::optional<std::string>("one"));
    CHECK(!ring.recall_exact(2));

    /* Duplicate key updates in place. */
    CHECK(ring.write(1, "uno"));
    CHECK(ring.recall_exact(1) == std::optional<std::string>("uno"));
    CHECK(ring.size() == 1);

    /* Over-subscription: a bounded ring must evict, and a hit must always be
     * the right key's payload - never a colliding key's. */
    ExactCopyRing small(4);
    for (std::uint64_t k = 0; k < 200; ++k) {
        CHECK(small.write(k, "payload-" + std::to_string(k)));
    }
    CHECK(small.evictions() > 0);
    std::size_t present = 0;
    for (std::uint64_t k = 0; k < 200; ++k) {
        const std::optional<std::string> got = small.recall_exact(k);
        if (got) {
            ++present;
            CHECK(*got == "payload-" + std::to_string(k));
        }
    }
    CHECK(present <= 4);

    /* Zero capacity is a typed absence, never a silent success. */
    ExactCopyRing empty(0);
    CHECK(!empty.write(1, "x"));
    CHECK(!empty.recall_exact(1));
}

/* ========================================================================== */
/* 2. Equilibrium Propagation: bounded updates, no NaN, contraction          */
/* ========================================================================== */

void test_eqprop_bounded() {
    constexpr std::uint32_t kN = 24;
    std::mt19937_64 rng(0xE9B0B5EEDULL);
    std::uniform_real_distribution<double> uni(-1.0, 1.0);
    std::uniform_real_distribution<double> unit(0.0, 1.0);

    EqPropConfig config;
    config.n = kN;
    config.eta = 0.05f;
    config.beta = 0.1f;
    config.bibo_radius = 0.9f;
    config.weight_clamp = 4.0f;

    /* Contraction of the settling map: ||F(a) - F(b)|| <= ||W||_F ||a - b||. */
    std::vector<float> w(kN * kN);
    for (float& v : w) v = static_cast<float>(0.5 * uni(rng));
    const double fro0 = eqprop_frobenius_norm(w.data(), kN);
    for (float& v : w) v = static_cast<float>(static_cast<double>(v) * 0.8 / fro0);

    std::vector<float> s1(kN), s2(kN), zero_x(kN, 0.0f);
    for (std::uint32_t i = 0; i < kN; ++i) {
        s1[i] = static_cast<float>(uni(rng));
        s2[i] = static_cast<float>(uni(rng));
    }
    const double before = l2_distance(s1, s2);
    const EqPropPhase p1 = eqprop_settle(w.data(), zero_x.data(), kN, 1, 0.0f, nullptr, s1.data());
    const EqPropPhase p2 = eqprop_settle(w.data(), zero_x.data(), kN, 1, 0.0f, nullptr, s2.data());
    const double after = l2_distance(p1.state, p2.state);
    CHECK(before > 1e-6);
    CHECK(after <= 0.9 * before * (1.0 + 1e-5));

    /* Lyapunov V(s) = 1/2 ||s||^2 contracts by rho^2 per unforced step. */
    const double v0 = eqprop_lyapunov_energy(s1.data(), kN);
    const EqPropPhase settled = eqprop_settle(w.data(), zero_x.data(), kN, 8, 0.0f, nullptr, s1.data());
    CHECK(v0 > 1e-6);
    CHECK(settled.lyapunov <= v0 * std::pow(0.9 * 0.9, 8.0) * (1.0 + 1e-5));
    CHECK(settled.finite);
    CHECK(settled.bounded);

    /* Adversarial local updates never leave the BIBO ball. */
    constexpr std::uint32_t kTrials = 2000;
    std::uint32_t projected = 0;
    std::uint32_t bibo_failures = 0;
    std::uint32_t non_finite_reports = 0;
    for (std::uint32_t t = 0; t < kTrials; ++t) {
        std::vector<float> wt(kN * kN);
        for (float& v : wt) v = static_cast<float>(2.0 * uni(rng));

        std::vector<float> s_free(kN), s_nudged(kN);
        const double state_scale = std::pow(10.0, -6.0 + 12.0 * unit(rng));
        for (std::uint32_t i = 0; i < kN; ++i) {
            s_free[i] = static_cast<float>(state_scale * uni(rng));
            s_nudged[i] = static_cast<float>(state_scale * uni(rng));
        }
        config.beta = static_cast<float>(std::pow(10.0, -8.0 * unit(rng)));
        config.eta = static_cast<float>(std::pow(10.0, -3.0 + 4.0 * unit(rng)));

        const EqPropUpdateReport report =
            eqprop_local_update(wt.data(), kN, s_free.data(), s_nudged.data(), config);
        if (!report.finite) ++non_finite_reports;
        if (!report.bibo_ok) ++bibo_failures;
        if (report.spectral_projected) ++projected;
        CHECK(report.weight_frobenius <= config.bibo_radius * (1.0 + 1e-4));
        CHECK(report.weight_spectral_estimate <= report.weight_frobenius + 1e-3);
        for (float v : wt) {
            CHECK(std::isfinite(v));
            CHECK(std::fabs(v) <= config.weight_clamp + 1e-5f);
        }

        std::vector<float> x(kN);
        for (float& v : x) v = static_cast<float>(10.0 * uni(rng));
        const EqPropPhase phase = eqprop_settle(wt.data(), x.data(), kN, 20);
        CHECK(phase.finite);
        CHECK(phase.bounded);
    }
    CHECK(projected > 0);          /* non-vacuity: the projection really ran */
    CHECK(bibo_failures == 0);     /* zero BIBO divergence */
    CHECK(non_finite_reports == 0); /* finite inputs never produce a NaN path */

    /* A NaN input is reported and never written into W. */
    std::vector<float> wt(kN * kN, 0.0f);
    std::vector<float> bad(kN, 0.0f);
    bad[0] = std::numeric_limits<float>::quiet_NaN();
    const EqPropUpdateReport nan_report =
        eqprop_local_update(wt.data(), kN, bad.data(), bad.data(), config);
    CHECK(!nan_report.finite);
    for (float v : wt) CHECK(std::isfinite(v));

    /* The Hopfield energy is finite at both endpoints |s| = 1. */
    std::vector<float> ones(kN, 1.0f);
    CHECK(std::isfinite(eqprop_hopfield_energy(w.data(), zero_x.data(), ones.data(), kN)));
}

/* ========================================================================== */
/* 3. Learning Ladder: L0 is retrieval, L2 needs a holdout gain               */
/* ========================================================================== */

void test_learning_ladder() {
    LadderMeasurement m;

    /* Retrieval alone, however large, is L0 and never learning. */
    m.retrieval_accuracy_gain = 0.9;
    LadderVerdict v = classify_learning_ladder(m);
    CHECK(v.highest == LearningLadderLevel::L0_Retrieval);
    CHECK(!v.is_learning);
    CHECK(v.l0_retrieval_only);
    CHECK(v.claim.find("retrieval") != std::string::npos);
    CHECK(v.nodata == "NODATA:no-bare-model-holdout");

    /* Train-only movement is L1, not learning. */
    m = LadderMeasurement{};
    m.train_bpb_before = 2.0;
    m.train_bpb_after = 1.5;
    v = classify_learning_ladder(m);
    CHECK(v.highest == LearningLadderLevel::L1_Plasticity);
    CHECK(!v.is_learning);
    CHECK(v.nodata == "NODATA:no-bare-model-holdout");

    /* A holdout with no gain over the frozen control is NODATA, never L2. */
    m = LadderMeasurement{};
    m.has_bare_model_holdout = true;
    m.holdout_bpb_frozen_control = 2.0;
    m.holdout_bpb_candidate = 2.0;
    v = classify_learning_ladder(m);
    CHECK(!v.is_learning);
    CHECK(v.highest != LearningLadderLevel::L2_Holdout);
    CHECK(v.nodata == "NODATA:no-holdout-bpb-gain-vs-frozen-control");

    /* A sub-SESOI gain is still NODATA. */
    m.holdout_bpb_candidate = 1.995; /* gain 0.005 < 0.01 */
    v = classify_learning_ladder(m);
    CHECK(!v.is_learning);
    CHECK(v.highest != LearningLadderLevel::L2_Holdout);

    /* A real holdout gain over the frozen control is L2. */
    m.holdout_bpb_candidate = 1.95; /* gain 0.05 */
    v = classify_learning_ladder(m);
    CHECK(v.highest == LearningLadderLevel::L2_Holdout);
    CHECK(v.is_learning);
    CHECK(nearly(v.holdout_bpb_gain, 0.05, 1e-12));
    CHECK(v.nodata.empty());

    /* Transfer and metacognitive gains extend it to L3/L4. */
    m.has_second_task_holdout = true;
    m.transfer_holdout_gain = 0.02;
    v = classify_learning_ladder(m);
    CHECK(v.highest == LearningLadderLevel::L3_Transfer);

    m.meta_control_present = true;
    m.meta_gain_over_control = 0.02;
    v = classify_learning_ladder(m);
    CHECK(v.highest == LearningLadderLevel::L4_Metacognitive);

    CHECK(ladder_level_is_learning(LearningLadderLevel::L2_Holdout));
    CHECK(!ladder_level_is_learning(LearningLadderLevel::L1_Plasticity));
    CHECK(std::strcmp(learning_ladder_level_name(LearningLadderLevel::L0_Retrieval),
                      "L0_retrieval") == 0);
}

/* ========================================================================== */
/* 4. KulischI128: permutation invariant where float/double are not          */
/* ========================================================================== */

void test_kulisch() {
    /* Terms are exact Q16.16 products; the accumulator is exact Q32.32. */
    std::vector<double> a;
    std::vector<double> b;
    for (int i = 0; i < 256; ++i) {
        a.push_back(1.0);
        b.push_back(1.0);
    }
    for (int i = 0; i < 4096; ++i) {
        a.push_back(1.0 / 65536.0);
        b.push_back(1.0 / 65536.0);
    }
    a.push_back(4096.0);  /* +2^24 */
    b.push_back(4096.0);
    a.push_back(4096.0);  /* -2^24 */
    b.push_back(-4096.0);

    KulischI128 reference;
    for (std::size_t i = 0; i < a.size(); ++i) {
        CHECK(reference.add_product_q16_16(a[i], b[i]));
    }
    const double exact = 256.0 + 4096.0 / 4294967296.0;
    CHECK(nearly(reference.to_double(), exact, 1e-12));

    std::vector<std::size_t> perm(a.size());
    std::iota(perm.begin(), perm.end(), 0);
    std::mt19937_64 rng(0x4B015C4ULL);
    std::vector<float> float_sums;
    for (int trial = 0; trial < 64; ++trial) {
        std::shuffle(perm.begin(), perm.end(), rng);
        KulischI128 acc;
        float fsum = 0.0f;
        for (std::size_t idx : perm) {
            CHECK(acc.add_product_q16_16(a[idx], b[idx]));
            fsum += static_cast<float>(a[idx] * b[idx]);
        }
        CHECK(acc == reference);
        CHECK(acc.abs_ulp_distance(reference) == 0);
        float_sums.push_back(fsum);
    }
    std::sort(float_sums.begin(), float_sums.end());
    float_sums.erase(std::unique(float_sums.begin(), float_sums.end()), float_sums.end());
    CHECK(float_sums.size() >= 2); /* the float sum is NOT permutation invariant */

    /* An explicit catastrophic-cancellation triple: all 6 float orders do not
     * agree, while every Kulisch order is identical. */
    const double terms_a[3] = {4096.0, 1.0, 4096.0};
    const double terms_b[3] = {4096.0, 1.0, -4096.0};
    const int orders[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                             {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    float sums[6];
    KulischI128 exact_sum;
    for (int o = 0; o < 6; ++o) {
        float f = 0.0f;
        KulischI128 acc;
        for (int j = 0; j < 3; ++j) {
            const int idx = orders[o][j];
            f += static_cast<float>(terms_a[idx] * terms_b[idx]);
            CHECK(acc.add_product_q16_16(terms_a[idx], terms_b[idx]));
        }
        sums[o] = f;
        if (o == 0) exact_sum = acc;
        CHECK(acc == exact_sum);
    }
    bool float_differs = false;
    for (int i = 0; i < 6; ++i) {
        for (int j = i + 1; j < 6; ++j) {
            if (sums[i] != sums[j]) float_differs = true;
        }
    }
    CHECK(float_differs);

    /* Q32.32 addends: __int128 order-free, double order-dependent (2^53 + 1). */
    const double q32_terms[3] = {9007199254740992.0, 1.0, -9007199254740992.0};
    std::vector<float> unused;
    (void)unused;
    double double_sums[6];
    KulischI128 q32_reference;
    for (int o = 0; o < 6; ++o) {
        double d = 0.0;
        KulischI128 acc;
        for (int j = 0; j < 3; ++j) {
            const int idx = orders[o][j];
            d += q32_terms[idx];
            CHECK(acc.add_q32_32(q32_terms[idx]));
        }
        double_sums[o] = d;
        if (o == 0) q32_reference = acc;
        CHECK(acc == q32_reference);
    }
    bool double_differs = false;
    for (int i = 0; i < 6; ++i) {
        for (int j = i + 1; j < 6; ++j) {
            if (double_sums[i] != double_sums[j]) double_differs = true;
        }
    }
    CHECK(double_differs);
    CHECK(q32_reference.to_double() == 1.0);
}

/* ========================================================================== */
/* 5. FWHT: AVX2 twin is bit-identical to the scalar twin                     */
/* ========================================================================== */

void test_fwht() {
    constexpr std::size_t kN = 4096;
    std::mt19937_64 rng(0xF7F7ULL);
    std::uniform_real_distribution<float> uni(-1.0f, 1.0f);

    std::vector<float> x(kN);
    for (float& v : x) v = uni(rng);

    std::vector<float> scalar = x;
    std::vector<float> avx = x;
    fwht_scalar(scalar.data(), kN);
    const bool ran_avx2 = fwht_avx2(avx.data(), kN);
    if (ran_avx2) {
        CHECK(fwht_max_abs_diff(scalar.data(), avx.data(), kN) == 0.0);
        CHECK(std::memcmp(scalar.data(), avx.data(), kN * sizeof(float)) == 0);
    } else {
        std::printf("NODATA:avx2-unavailable (host baseline is not AVX2)\n");
    }

    /* Involution on exact small integers: H(H x) = n x bit-exactly. */
    std::vector<float> y(kN);
    for (float& v : y) v = static_cast<float>(static_cast<int>(rng() % 31) - 15);
    std::vector<float> twice = y;
    fwht_scalar(twice.data(), kN);
    fwht_scalar(twice.data(), kN);
    for (std::size_t i = 0; i < kN; ++i) {
        CHECK(twice[i] == static_cast<float>(kN) * y[i]);
    }

    /* Rejection is typed and leaves the buffer untouched. */
    float small[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    const float saved[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    const bool rejected = fwht_avx2(small, 4);
    CHECK(!rejected);
    for (int i = 0; i < 4; ++i) CHECK(small[i] == saved[i]);
    CHECK(fwht_is_power_of_two(4096));
    CHECK(!fwht_is_power_of_two(4095));
}

/* ========================================================================== */
/* 5b. Mixed-radix radix-4/2 SoA FFT: DFT parity, determinism, AVX2 twin     */
/* ========================================================================== */

void test_fft() {
    using cyber::frontier::fft_dispatch_counters;
    using cyber::frontier::fft_max_abs_error_vs_dft;
    using cyber::frontier::fft_reset_dispatch_counters;
    using cyber::frontier::fft_soa;
    using cyber::frontier::fft_soa_scalar;

    constexpr double kPi = 3.14159265358979323846;
    std::mt19937_64 rng(0xFF7A11ULL);
    std::uniform_real_distribution<float> uni(-1.0f, 1.0f);

    /* Parity against the O(n^2) double-precision DFT oracle for every shape,
     * including odd log2 (radix-2 leftover) and even log2 (pure radix-4). */
    for (std::size_t n : {2u, 4u, 8u, 16u, 32u, 64u, 128u, 256u, 512u}) {
        std::vector<float> re(n);
        std::vector<float> im(n);
        for (std::size_t i = 0; i < n; ++i) {
            re[i] = uni(rng);
            im[i] = uni(rng);
        }
        const double err = fft_max_abs_error_vs_dft(re.data(), im.data(), n);
        CHECK(std::isfinite(err));
        CHECK(err < 1e-5);
    }

    /* Impulse: DFT of delta_0 is the all-ones vector. */
    constexpr std::size_t kN = 128;
    std::vector<float> re(kN, 0.0f);
    std::vector<float> im(kN, 0.0f);
    re[0] = 1.0f;
    CHECK(fft_soa_scalar(re.data(), im.data(), kN));
    for (std::size_t k = 0; k < kN; ++k) {
        CHECK(nearly(re[k], 1.0, 1e-6));
        CHECK(nearly(im[k], 0.0, 1e-6));
    }

    /* Single tone e^{+2 pi i m j / n} peaks at bin m with magnitude n. */
    const std::size_t tone = 9;
    for (std::size_t j = 0; j < kN; ++j) {
        const double ang = 2.0 * kPi * static_cast<double>(tone * j) / static_cast<double>(kN);
        re[j] = static_cast<float>(std::cos(ang));
        im[j] = static_cast<float>(std::sin(ang));
    }
    CHECK(fft_soa_scalar(re.data(), im.data(), kN));
    for (std::size_t k = 0; k < kN; ++k) {
        if (k == tone) {
            CHECK(nearly(re[k], static_cast<double>(kN), 1e-2));
            CHECK(nearly(im[k], 0.0, 1e-2));
        } else {
            CHECK(std::hypot(re[k], im[k]) < 1e-2);
        }
    }

    /* Inverse round-trip: ifft(fft(x)) == n * x; Parseval: |X|^2 sums to n |x|^2. */
    std::vector<float> orig_re(kN);
    std::vector<float> orig_im(kN);
    for (std::size_t i = 0; i < kN; ++i) {
        orig_re[i] = uni(rng);
        orig_im[i] = uni(rng);
        re[i] = orig_re[i];
        im[i] = orig_im[i];
    }
    CHECK(fft_soa(re.data(), im.data(), kN, /*inverse=*/false));
    double spec_energy = 0.0;
    for (std::size_t k = 0; k < kN; ++k) {
        spec_energy += static_cast<double>(re[k]) * re[k] + static_cast<double>(im[k]) * im[k];
    }
    CHECK(fft_soa(re.data(), im.data(), kN, /*inverse=*/true));
    double time_energy = 0.0;
    for (std::size_t k = 0; k < kN; ++k) {
        CHECK(nearly(static_cast<double>(re[k]) / kN, orig_re[k], 1e-5));
        CHECK(nearly(static_cast<double>(im[k]) / kN, orig_im[k], 1e-5));
        time_energy += static_cast<double>(orig_re[k]) * orig_re[k] +
                       static_cast<double>(orig_im[k]) * orig_im[k];
    }
    CHECK(nearly(spec_energy, static_cast<double>(kN) * time_energy,
                 1e-4 * static_cast<double>(kN) * time_energy));

    /* AVX2 twin is bit-identical to the scalar twin; dispatch counters exact. */
    std::vector<float> avx_re = orig_re;
    std::vector<float> avx_im = orig_im;
    std::vector<float> sc_re = orig_re;
    std::vector<float> sc_im = orig_im;
    fft_reset_dispatch_counters();
    CHECK(fft_soa(avx_re.data(), avx_im.data(), kN, false));
    CHECK(fft_soa_scalar(sc_re.data(), sc_im.data(), kN, false));
    const auto counters = fft_dispatch_counters();
    CHECK(counters.scalar_calls == 1);
    if (counters.avx2_calls > 0) {
        CHECK(std::memcmp(avx_re.data(), sc_re.data(), kN * sizeof(float)) == 0);
        CHECK(std::memcmp(avx_im.data(), sc_im.data(), kN * sizeof(float)) == 0);
    } else {
        std::printf("NODATA:avx2-unavailable (host baseline is not AVX2)\n");
    }

    /* Determinism: repeated call is bit-identical. */
    std::vector<float> again_re = orig_re;
    std::vector<float> again_im = orig_im;
    CHECK(fft_soa(again_re.data(), again_im.data(), kN, false));
    CHECK(again_re == avx_re && again_im == avx_im);

    /* Fail-closed: non-power-of-two and null pointers return false untouched. */
    float bad_re[6] = {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f};
    float bad_im[6] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    const float saved_re[6] = {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f};
    CHECK(!fft_soa(bad_re, bad_im, 6));
    for (int i = 0; i < 6; ++i) CHECK(bad_re[i] == saved_re[i]);
    CHECK(!fft_soa(nullptr, bad_im, 4));
    CHECK(!fft_soa(bad_re, nullptr, 4));
    CHECK(std::isnan(fft_max_abs_error_vs_dft(bad_re, bad_im, 6)));
}

/* ========================================================================== */
/* 6. rANS: deterministic exact round-trip + wire-strict receipt              */
/* ========================================================================== */

void test_rans() {
    std::mt19937_64 rng(0x5A115ULL);
    std::vector<std::uint8_t> data(65536);
    for (std::uint8_t& v : data) {
        const std::uint64_t r = rng() % 100;
        if (r < 70) {
            v = 'a';
        } else if (r < 85) {
            v = ' ';
        } else {
            v = static_cast<std::uint8_t>(rng() % 256);
        }
    }

    const RansModel model = build_rans_model(data.data(), data.size());
    CHECK(model.valid());

    const RansEncoded e1 = rans_encode(data.data(), data.size(), model);
    const RansEncoded e2 = rans_encode(data.data(), data.size(), model);
    CHECK(e1.ok);
    CHECK(e2.ok);
    CHECK(e1.wire == e2.wire); /* deterministic */

    /* Wire-strict receipt: every header byte is counted. */
    const CodecByteReceipt& r = e1.receipt;
    CHECK(r.wire_strict());
    CHECK(r.header_bytes == kRansHeaderBytes);
    CHECK(r.header_bytes == 530);
    CHECK(r.payload_bytes == e1.wire.size() - kRansHeaderBytes);
    CHECK(r.trailer_bytes == 0);
    CHECK(r.exact_wire_bytes == e1.wire.size());
    CHECK(r.accounted_bytes() == e1.wire.size());
    CHECK(r.raw_input_bytes == data.size());
    CHECK(r.wire_ratio() == static_cast<double>(data.size()) /
                                 static_cast<double>(e1.wire.size()));
    CHECK(r.wire_ratio() > 1.0);
    /* Ignoring the header would change the ratio: it is not optional. */
    CHECK(r.wire_ratio() != static_cast<double>(data.size()) /
                                 static_cast<double>(e1.wire.size() - kRansHeaderBytes));

    std::vector<std::uint8_t> decoded(data.size(), 0);
    CHECK(rans_decode(e1.wire.data(), e1.wire.size(), decoded.data(), decoded.size(), model));
    CHECK(decoded == data);

    /* A corrupted wire byte is rejected by the checksum/state, never silently
     * decoded. */
    std::vector<std::uint8_t> corrupt = e1.wire;
    corrupt[kRansHeaderBytes + 1] ^= 0xFF;
    CHECK(!rans_decode(corrupt.data(), corrupt.size(), decoded.data(), decoded.size(), model));

    /* A mismatched model is rejected by the header. */
    std::vector<std::uint8_t> other_data(1024);
    for (std::uint8_t& v : other_data) v = static_cast<std::uint8_t>(rng() % 256);
    const RansModel other = build_rans_model(other_data.data(), other_data.size());
    CHECK(!rans_decode(e1.wire.data(), e1.wire.size(), decoded.data(), decoded.size(), other));

    /* Empty input round-trips with a header-only wire. */
    const RansModel empty_model = build_rans_model(nullptr, 0);
    CHECK(empty_model.valid());
    const RansEncoded empty = rans_encode(nullptr, 0, empty_model);
    CHECK(empty.ok);
    CHECK(empty.receipt.raw_input_bytes == 0);
    CHECK(empty.receipt.wire_strict());
    CHECK(empty.receipt.exact_wire_bytes == kRansHeaderBytes + 4);
    CHECK(rans_decode(empty.wire.data(), empty.wire.size(), nullptr, 0, empty_model));

    /* Single-symbol input. */
    std::vector<std::uint8_t> zeros(1000, 0);
    const RansModel zero_model = build_rans_model(zeros.data(), zeros.size());
    const RansEncoded zero_enc = rans_encode(zeros.data(), zeros.size(), zero_model);
    std::vector<std::uint8_t> zero_out(zeros.size(), 0xFF);
    CHECK(zero_enc.ok);
    CHECK(rans_decode(zero_enc.wire.data(), zero_enc.wire.size(), zero_out.data(),
                      zero_out.size(), zero_model));
    CHECK(zero_out == zeros);

    /* A receipt that omits a byte or inflates the wire is not wire-strict. */
    CodecByteReceipt tampered = r;
    tampered.header_bytes -= 1;
    CHECK(!tampered.wire_strict());
    tampered = r;
    tampered.exact_wire_bytes += 1;
    CHECK(!tampered.wire_strict());
}

/* ========================================================================== */
/* 7. Registration hooks + in-process self-checks                            */
/* ========================================================================== */

void test_registration_hooks() {
    const cyber::capability::Capability qile = qile_eqprop_capability();
    CHECK(qile.id == "cognitive.frontier.qile_eqprop");
    CHECK(qile.state == cyber::capability::CapState::NoData);
    CHECK(qile.probe == cyber::capability::ProbeKind::CallPath);
    CHECK(!qile.nodata_reason.empty());
    CHECK(!qile.telemetry.empty());

    const cyber::capability::Capability codec = spectral_codec_capability();
    CHECK(codec.id == "cognitive.frontier.spectral_codec");
    CHECK(codec.state == cyber::capability::CapState::NoData);
    CHECK(codec.probe == cyber::capability::ProbeKind::CallPath);
    CHECK(!codec.nodata_reason.empty());

    double law_error = -1.0;
    CHECK(qile_eqprop_self_check(&law_error));
    CHECK(law_error >= 0.0);

    double fwht_diff = -1.0;
    CHECK(spectral_codec_self_check(&fwht_diff));
    CHECK(fwht_diff == 0.0);
}

} // namespace

int main() {
    test_copy_ring_recall_law();
    test_copy_ring_exactness();
    test_eqprop_bounded();
    test_learning_ladder();
    test_kulisch();
    test_fwht();
    test_fft();
    test_rans();
    test_registration_hooks();

    if (g_failures != 0) {
        std::printf("test_frontier_qile_codec: %d FAILURE(S)\n", g_failures);
        return 1;
    }
    std::printf("test_frontier_qile_codec: all checks passed\n");
    return 0;
}
