/* Standalone tests for the classical mutual-information coupling tensor kernel.
 * (Explicitly classical statistics -- NOT quantum entanglement.)
 *
 * Build (private, never the shared build/):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude tests/test_frontier_mi_coupling.cpp \
 *       src/cognitive/frontier_mi_coupling.cpp -o <scratch>/mi_coupling_test \
 *       && <scratch>/mi_coupling_test
 *
 * Covers: independent null, identical == entropy, XOR == 1 bit, constant
 * variable, continuous relation vs shuffle, coupling matrix symmetry/nnz/
 * determinism, verifier agreement + correlated blind spot, cut-wire and
 * fail-closed argument validation.
 */

#include "cyber/frontier_mi_coupling.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string_view>
#include <vector>

using namespace cyber::frontier;

static int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

namespace {

struct Lcg {
    uint64_t s;
    explicit Lcg(uint64_t seed) : s(seed != 0 ? seed : 0x9e3779b97f4a7c15ull) {}
    uint64_t next() noexcept {
        s = s * 6364136223846793005ull + 1442695040888963407ull;
        return s;
    }
    uint32_t below(uint32_t bound) noexcept {
        return static_cast<uint32_t>((next() >> 32) % bound);
    }
    double unit() noexcept {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);
    }
};

bool near(double a, double b, double tol) {
    return std::fabs(a - b) <= tol && std::isfinite(a) && std::isfinite(b);
}

/* ---------------------------------------------------------------------------
 * 1. Independent uniform arrays -> MI ~ 0.
 * ------------------------------------------------------------------------ */
void test_independent_null() {
    const size_t n = 400000;
    const uint32_t card = 8;
    std::vector<int32_t> a(n), b(n);
    Lcg ra(0x1111ull), rb(0x2222ull);
    for (size_t i = 0; i < n; ++i) {
        a[i] = static_cast<int32_t>(ra.below(card));
        b[i] = static_cast<int32_t>(rb.below(card));
    }
    double mi = -1.0, nmi = -1.0;
    CHECK(mutual_information_discrete(a.data(), b.data(), n, card, card, &mi, &nmi) == 0);
    std::printf("independent uniform: MI = %.6f bits, NMI = %.6f\n", mi, nmi);
    CHECK(std::isfinite(mi) && std::isfinite(nmi));
    CHECK(mi >= 0.0 && mi < 1.0e-3);
    CHECK(nmi >= 0.0 && nmi < 1.0e-3);

    /* Order independence of the pair (symmetry at the estimator level). */
    double mi_rev = -1.0, nmi_rev = -1.0;
    CHECK(mutual_information_discrete(b.data(), a.data(), n, card, card, &mi_rev, &nmi_rev) == 0);
    CHECK(near(mi, mi_rev, 1.0e-12));
    CHECK(near(nmi, nmi_rev, 1.0e-12));
}

/* ---------------------------------------------------------------------------
 * 2. Identical arrays -> MI == entropy, NMI == 1.
 * ------------------------------------------------------------------------ */
void test_identical_entropy() {
    const size_t n = 8000;
    const uint32_t card = 8;
    std::vector<int32_t> a(n), b(n);
    for (size_t i = 0; i < n; ++i) {
        a[i] = static_cast<int32_t>(i % card);
        b[i] = a[i];
    }
    double mi = -1.0, nmi = -1.0;
    CHECK(mutual_information_discrete(a.data(), b.data(), n, card, card, &mi, &nmi) == 0);
    std::printf("identical 8-class uniform: MI = %.9f (H=3), NMI = %.9f\n", mi, nmi);
    CHECK(near(mi, 3.0, 1.0e-9));
    CHECK(near(nmi, 1.0, 1.0e-9));
}

/* ---------------------------------------------------------------------------
 * 3. XOR relation -> MI == 1 bit, NMI == 1.
 * ------------------------------------------------------------------------ */
void test_xor_relation() {
    const size_t n = 200000;
    std::vector<int32_t> a(n), b(n);
    Lcg rx(0x3333ull);
    /* Two-variable deterministic XOR relation with a fixed mask bit:
     * b = a XOR 1 is a bijection on {0,1}, so MI == H(a) == 1 bit and
     * NMI = 1 / sqrt(1 * 1) = 1. */
    for (size_t i = 0; i < n; ++i) {
        const int32_t x = static_cast<int32_t>(rx.below(2));
        a[i] = x;
        b[i] = x ^ 1;
    }
    double mi = -1.0, nmi = -1.0;
    CHECK(mutual_information_discrete(a.data(), b.data(), n, 2, 2, &mi, &nmi) == 0);
    std::printf("XOR complement: MI = %.6f bits (expect 1.0), NMI = %.6f\n", mi, nmi);
    CHECK(near(mi, 1.0, 1.0e-2));
    CHECK(near(nmi, 1.0, 1.0e-2));

    /* Three-variable XOR: x,y independent uniform bits, z = x XOR y.
     * Pairwise MI(x,z) = 0 (z is independent of x alone), while treating the
     * pair (x,y) as one 4-valued variable gives MI((x,y), z) = 1 bit with
     * NMI = 1 / sqrt(2 * 1) = 0.7071. */
    std::vector<int32_t> px(n), x(n), z(n);
    Lcg ry(0x4444ull);
    for (size_t i = 0; i < n; ++i) {
        const int32_t xv = static_cast<int32_t>(rx.below(2));
        const int32_t yv = static_cast<int32_t>(ry.below(2));
        x[i] = xv;
        z[i] = xv ^ yv;
        px[i] = 2 * xv + yv;
    }
    double mi_xz = -1.0, nmi_xz = -1.0;
    CHECK(mutual_information_discrete(x.data(), z.data(), n, 2, 2, &mi_xz, &nmi_xz) == 0);
    std::printf("XOR three-var: MI(x,z) = %.6f bits (pairwise independent)\n", mi_xz);
    CHECK(mi_xz < 1.0e-2);

    double mi_pair = -1.0, nmi_pair = -1.0;
    CHECK(mutual_information_discrete(px.data(), z.data(), n, 4, 2, &mi_pair, &nmi_pair) == 0);
    std::printf("XOR three-var: MI((x,y),z) = %.6f bits (expect 1.0), NMI = %.6f\n", mi_pair,
                nmi_pair);
    CHECK(near(mi_pair, 1.0, 1.0e-2));
    CHECK(near(nmi_pair, 1.0 / std::sqrt(2.0), 1.0e-2));
}

/* ---------------------------------------------------------------------------
 * 4. Constant variable -> MI 0, no NaN.
 * ------------------------------------------------------------------------ */
void test_constant_variable() {
    const size_t n = 4096;
    const uint32_t card = 8;
    std::vector<int32_t> a(n), b(n);
    Lcg rb(0x5555ull);
    for (size_t i = 0; i < n; ++i) {
        a[i] = 5; // constant
        b[i] = static_cast<int32_t>(rb.below(card));
    }
    double mi = -1.0, nmi = -1.0;
    CHECK(mutual_information_discrete(a.data(), b.data(), n, card, card, &mi, &nmi) == 0);
    CHECK(std::isfinite(mi) && std::isfinite(nmi));
    CHECK(mi == 0.0);
    CHECK(nmi == 0.0);

    /* Both constant. */
    std::fill(a.begin(), a.end(), 3);
    std::fill(b.begin(), b.end(), 3);
    CHECK(mutual_information_discrete(a.data(), b.data(), n, card, card, &mi, &nmi) == 0);
    CHECK(mi == 0.0 && nmi == 0.0);

    /* Continuous constant stream. */
    std::vector<double> ca(n, 2.5), cb(n);
    Lcg rc(0x6666ull);
    for (size_t i = 0; i < n; ++i) cb[i] = rc.unit();
    double cmi = -1.0, cnmi = -1.0;
    CHECK(mutual_information_continuous(ca.data(), cb.data(), n, 8, &cmi, &cnmi) == 0);
    CHECK(std::isfinite(cmi) && std::isfinite(cnmi));
    CHECK(cmi == 0.0 && cnmi == 0.0);
}

/* ---------------------------------------------------------------------------
 * 5. Continuous perfect linear relation vs shuffled.
 * ------------------------------------------------------------------------ */
void test_continuous_relation() {
    const size_t n = 4096;
    const uint32_t bins = 8;
    std::vector<double> a(n), b(n), shuffled(n);
    for (size_t i = 0; i < n; ++i) {
        a[i] = static_cast<double>(i) / static_cast<double>(n);
        b[i] = 2.0 * a[i] + 1.0;
    }
    shuffled = b;
    Lcg rng(0x7777ull);
    for (size_t i = n - 1; i > 0; --i) {
        const size_t j = static_cast<size_t>(rng.next() % (i + 1));
        std::swap(shuffled[i], shuffled[j]);
    }

    double mi_aligned = -1.0, nmi_aligned = -1.0;
    double mi_shuf = -1.0, nmi_shuf = -1.0;
    CHECK(mutual_information_continuous(a.data(), b.data(), n, bins, &mi_aligned,
                                        &nmi_aligned) == 0);
    CHECK(mutual_information_continuous(a.data(), shuffled.data(), n, bins, &mi_shuf,
                                        &nmi_shuf) == 0);
    std::printf("continuous linear: aligned MI = %.6f NMI = %.6f; shuffled MI = %.6f NMI = %.6f\n",
                mi_aligned, nmi_aligned, mi_shuf, nmi_shuf);
    CHECK(std::isfinite(mi_aligned) && std::isfinite(mi_shuf));
    CHECK(mi_aligned > 2.0);
    CHECK(nmi_aligned > 0.95);
    CHECK(mi_shuf < 0.15);
    CHECK(mi_shuf < 0.25 * mi_aligned);
    CHECK(mi_aligned > mi_shuf + 1.0);
}

/* ---------------------------------------------------------------------------
 * 6. Coupling matrix: symmetry, nnz, determinism.
 * ------------------------------------------------------------------------ */
void test_coupling_matrix() {
    const size_t n = 2048;
    const uint32_t nf = 5;
    std::vector<double> features(n * nf);
    Lcg rng(0x8888ull);
    for (size_t s = 0; s < n; ++s) {
        const double x = static_cast<double>(s) / static_cast<double>(n);
        features[s * nf + 0] = x;
        features[s * nf + 1] = 3.0 * x - 2.0;      // affine -> identical ranks
        features[s * nf + 2] = rng.unit();         // independent noise
        features[s * nf + 3] = x * x;              // monotone -> identical ranks
        features[s * nf + 4] = 0.25;               // constant
    }

    MiCouplingConfig cfg;
    cfg.bins = 8;
    cfg.max_features = 64;
    cfg.normalize = true;
    cfg.zero_epsilon = 0.5; // isolate the 3 strong monotone pairs as nnz

    MiCouplingResult r1, r2;
    CHECK(compute_mi_coupling(features.data(), n, nf, cfg, &r1) == 0);
    CHECK(compute_mi_coupling(features.data(), n, nf, cfg, &r2) == 0);
    std::printf("coupling: pairs=%zu nnz=%u mean_mi=%.6f max_mi=%.6f\n", r1.pairs.size(),
                r1.nnz, r1.mean_mi, r1.max_mi);

    CHECK(r1.finite && r2.finite);
    CHECK(r1.n_features == nf && r1.n_samples == n);
    CHECK(r1.pairs.size() == static_cast<size_t>(nf * (nf - 1) / 2));
    CHECK(r1.nnz == 3); // (0,1), (0,3), (1,3)

    /* Symmetry: canonical upper-triangle order, estimator symmetric under swap,
     * and each pair matches the standalone continuous estimator. */
    std::vector<double> cols[5];
    for (uint32_t f = 0; f < nf; ++f) {
        cols[f].resize(n);
        double mean = 0.0;
        for (size_t s = 0; s < n; ++s) {
            cols[f][s] = features[s * nf + f];
            mean += cols[f][s];
        }
        mean /= static_cast<double>(n);
        double var = 0.0;
        for (size_t s = 0; s < n; ++s) {
            const double d = cols[f][s] - mean;
            var += d * d;
        }
        var /= static_cast<double>(n);
        const double sd = std::sqrt(var);
        for (size_t s = 0; s < n; ++s) {
            cols[f][s] = (sd > 0.0) ? (cols[f][s] - mean) / sd : 0.0;
        }
    }
    size_t idx = 0;
    double sum = 0.0;
    double mx = 0.0;
    uint32_t nnz_manual = 0;
    for (uint32_t i = 0; i < nf; ++i) {
        for (uint32_t j = i + 1; j < nf; ++j) {
            const MiPair& p = r1.pairs[idx];
            CHECK(p.i == i && p.j == j && p.i < p.j);
            double direct_mi = -1.0, direct_nmi = -1.0;
            double swap_mi = -1.0, swap_nmi = -1.0;
            CHECK(mutual_information_continuous(cols[i].data(), cols[j].data(), n, cfg.bins,
                                                &direct_mi, &direct_nmi) == 0);
            CHECK(mutual_information_continuous(cols[j].data(), cols[i].data(), n, cfg.bins,
                                                &swap_mi, &swap_nmi) == 0);
            CHECK(near(p.mi, direct_mi, 1.0e-12));
            CHECK(near(p.nmi, direct_nmi, 1.0e-12));
            CHECK(near(p.mi, swap_mi, 1.0e-12)); // symmetric coupling entry
            CHECK(near(p.nmi, swap_nmi, 1.0e-12));
            CHECK(std::isfinite(p.pmi) && p.pmi >= 0.0);
            CHECK(p.mi >= 0.0 && p.nmi >= 0.0 && p.nmi <= 1.0);
            if (p.mi > cfg.zero_epsilon) ++nnz_manual;
            sum += p.mi;
            if (p.mi > mx) mx = p.mi;
            ++idx;
        }
    }
    CHECK(nnz_manual == r1.nnz);
    CHECK(near(r1.mean_mi, sum / static_cast<double>(r1.pairs.size()), 1.0e-12));
    CHECK(near(r1.max_mi, mx, 1.0e-12));

    // Strong monotone pairs: (0,1), (0,3), (1,3).
    CHECK(r1.pairs[0].mi > 2.0); // (0,1)
    CHECK(r1.pairs[1].mi < 0.5); // (0,2) noise
    CHECK(near(r1.pairs[0].nmi, 1.0, 1.0e-6));

    /* Constant feature column -> zero MI with every other feature. */
    for (const MiPair& p : r1.pairs) {
        if (p.i == 4 || p.j == 4) CHECK(p.mi == 0.0 && p.nmi == 0.0);
    }

    /* Determinism: bit-identical result across runs. */
    CHECK(r1.nnz == r2.nnz);
    CHECK(r1.n_features == r2.n_features && r1.n_samples == r2.n_samples);
    CHECK(r1.mean_mi == r2.mean_mi && r1.max_mi == r2.max_mi && r1.finite == r2.finite);
    CHECK(r1.pairs.size() == r2.pairs.size());
    for (size_t k = 0; k < r1.pairs.size() && k < r2.pairs.size(); ++k) {
        CHECK(r1.pairs[k].i == r2.pairs[k].i && r1.pairs[k].j == r2.pairs[k].j);
        CHECK(r1.pairs[k].mi == r2.pairs[k].mi);
        CHECK(r1.pairs[k].nmi == r2.pairs[k].nmi);
        CHECK(r1.pairs[k].pmi == r2.pairs[k].pmi);
    }
}

/* ---------------------------------------------------------------------------
 * 7. Verifier agreement score + correlated blind spot.
 * ------------------------------------------------------------------------ */
void test_verifier_agreement() {
    const size_t n = 4000;
    const uint32_t classes = 4;

    /* Identical verdict streams. */
    std::vector<int32_t> a(n), b(n);
    for (size_t i = 0; i < n; ++i) a[i] = b[i] = static_cast<int32_t>(i % classes);
    double agree = -1.0, mi = -1.0;
    CHECK(verifier_agreement_score(a.data(), b.data(), n, classes, &agree, &mi) == 0);
    std::printf("verifier identical: agreement = %.6f, MI = %.6f bits\n", agree, mi);
    CHECK(near(agree, 1.0, 1.0e-12));
    CHECK(near(mi, 2.0, 1.0e-9));

    /* Independent uniform verdicts -> low agreement and low MI. */
    Lcg ra(0x9999ull), rb(0xAAAAull);
    for (size_t i = 0; i < n; ++i) {
        a[i] = static_cast<int32_t>(ra.below(classes));
        b[i] = static_cast<int32_t>(rb.below(classes));
    }
    CHECK(verifier_agreement_score(a.data(), b.data(), n, classes, &agree, &mi) == 0);
    std::printf("verifier independent: agreement = %.6f, MI = %.6f bits\n", agree, mi);
    CHECK(agree > 0.15 && agree < 0.35);
    CHECK(mi >= 0.0 && mi < 0.05);

    /* Anti-correlated verdicts always disagree: agreement 0. */
    for (size_t i = 0; i < n; ++i) b[i] = (a[i] + 1) % static_cast<int32_t>(classes);
    CHECK(verifier_agreement_score(a.data(), b.data(), n, classes, &agree, &mi) == 0);
    std::printf("verifier anti: agreement = %.6f, MI = %.6f bits\n", agree, mi);
    CHECK(agree == 0.0);
    CHECK(near(mi, 2.0, 1.0e-2)); // bijection preserves full empirical information

    /* Correlated blind spot: both verifiers map truth class 3 -> 0 (25% error,
     * 75% accuracy) identically.  Detect via high agreement + high MI. */
    std::vector<int32_t> truth(n), va(n), vb(n);
    for (size_t i = 0; i < n; ++i) {
        const int32_t t = static_cast<int32_t>(i % classes);
        truth[i] = t;
        va[i] = (truth[i] == 3) ? 0 : truth[i];
        vb[i] = va[i]; // same systematic blind spot
    }
    double agree_blind = -1.0, mi_blind = -1.0;
    CHECK(verifier_agreement_score(va.data(), vb.data(), n, classes, &agree_blind,
                                   &mi_blind) == 0);
    std::printf("verifier blind-spot pair: agreement = %.6f, MI = %.6f bits\n", agree_blind,
                mi_blind);
    CHECK(near(agree_blind, 1.0, 1.0e-12));
    CHECK(mi_blind > 1.0); // H of the corrupted output distribution = 1.5 bits

    /* Compare against an independent random verifier: low agreement, low MI. */
    std::vector<int32_t> vc(n);
    Lcg rn(0xBBBBull);
    for (size_t i = 0; i < n; ++i) {
        vc[i] = static_cast<int32_t>(rn.below(classes));
    }
    double agree_indep = -1.0, mi_indep = -1.0;
    CHECK(verifier_agreement_score(va.data(), vc.data(), n, classes, &agree_indep,
                                   &mi_indep) == 0);
    std::printf("verifier blind-spot vs independent: agreement = %.6f, MI = %.6f bits\n",
                agree_indep, mi_indep);
    CHECK(agree_blind > agree_indep + 0.10);
    CHECK(mi_blind > mi_indep + 0.30);

    CHECK(std::string_view(mi_coupling_execution_class()) ==
          "CLASSICAL-ANALOG:mutual-information-coupling");
}

/* ---------------------------------------------------------------------------
 * 8. Cut-wire: zeroed feature / threshold removes signal; invalid args fail
 *    closed.
 * ------------------------------------------------------------------------ */
void test_cut_wire_and_fail_closed() {
    const size_t n = 1024;
    const uint32_t nf = 3;
    std::vector<double> features(n * nf);
    for (size_t s = 0; s < n; ++s) {
        const double x = static_cast<double>(s) / static_cast<double>(n);
        features[s * nf + 0] = x;
        features[s * nf + 1] = 2.0 * x + 1.0;
        features[s * nf + 2] = x;
    }
    MiCouplingConfig cfg;
    MiCouplingResult base;
    CHECK(compute_mi_coupling(features.data(), n, nf, cfg, &base) == 0);
    CHECK(base.nnz == 3 && base.max_mi > 2.0);

    /* Cut-wire 1: zero a coupled column -> all its pairs collapse to 0. */
    std::vector<double> zeroed = features;
    for (size_t s = 0; s < n; ++s) zeroed[s * nf + 1] = 0.0;
    MiCouplingResult cut;
    CHECK(compute_mi_coupling(zeroed.data(), n, nf, cfg, &cut) == 0);
    CHECK(cut.finite);
    for (const MiPair& p : cut.pairs) {
        if (p.i == 1 || p.j == 1) CHECK(p.mi == 0.0 && p.nmi == 0.0);
    }
    CHECK(cut.nnz < base.nnz); // pairs (0,1) and (1,2) removed
    CHECK(cut.nnz == 1);       // only (0,2) survives
    CHECK(cut.max_mi > 2.0);

    /* Cut-wire 2: threshold above all MI removes the nnz signal, while the raw
     * pair MI values are still present for audit. */
    MiCouplingConfig thresh_cfg = cfg;
    thresh_cfg.zero_epsilon = 1.0e9;
    MiCouplingResult thresh;
    CHECK(compute_mi_coupling(features.data(), n, nf, thresh_cfg, &thresh) == 0);
    CHECK(thresh.finite);
    CHECK(thresh.nnz == 0);
    CHECK(thresh.pairs.size() == base.pairs.size());
    CHECK(thresh.max_mi == base.max_mi);

    /* Fail-closed: discrete validation. */
    std::vector<int32_t> da = {0, 1, 2, 3};
    std::vector<int32_t> db = {0, 1, 2, 3};
    double mi = 123.0, nmi = 123.0;
    CHECK(mutual_information_discrete(nullptr, db.data(), 4, 4, 4, &mi, &nmi) < 0);
    CHECK(mi == 0.0 && nmi == 0.0);
    mi = 123.0;
    nmi = 123.0;
    CHECK(mutual_information_discrete(da.data(), db.data(), 0, 4, 4, &mi, &nmi) < 0);
    CHECK(mi == 0.0 && nmi == 0.0);
    da[2] = 4; // out of range for card 4
    CHECK(mutual_information_discrete(da.data(), db.data(), 4, 4, 4, &mi, &nmi) < 0);
    CHECK(mi == 0.0 && nmi == 0.0);
    da[2] = -1;
    CHECK(mutual_information_discrete(da.data(), db.data(), 4, 4, 4, &mi, &nmi) < 0);
    CHECK(mutual_information_discrete(da.data(), db.data(), 4, 0, 4, &mi, &nmi) < 0);
    CHECK(mutual_information_discrete(da.data(), db.data(), 4, 4, 4, nullptr, &nmi) < 0);

    /* Fail-closed: continuous validation (bins, NaN, null). */
    std::vector<double> ca = {0.0, 1.0, 2.0, 3.0};
    std::vector<double> cb = {0.0, 1.0, 2.0, 3.0};
    mi = 123.0;
    nmi = 123.0;
    CHECK(mutual_information_continuous(ca.data(), cb.data(), 4, 1, &mi, &nmi) < 0);
    CHECK(mi == 0.0 && nmi == 0.0);
    ca[1] = std::numeric_limits<double>::quiet_NaN();
    CHECK(mutual_information_continuous(ca.data(), cb.data(), 4, 4, &mi, &nmi) < 0);
    CHECK(mi == 0.0 && nmi == 0.0);
    ca[1] = std::numeric_limits<double>::infinity();
    CHECK(mutual_information_continuous(ca.data(), cb.data(), 4, 4, &mi, &nmi) < 0);
    CHECK(mutual_information_continuous(nullptr, cb.data(), 4, 4, &mi, &nmi) < 0);
    CHECK(mutual_information_continuous(ca.data(), cb.data(), 0, 4, &mi, &nmi) < 0);

    /* Fail-closed: coupling config / input validation. */
    MiCouplingResult bad;
    CHECK(compute_mi_coupling(nullptr, n, nf, cfg, &bad) < 0);
    CHECK(!bad.finite);
    CHECK(compute_mi_coupling(features.data(), 0, nf, cfg, &bad) < 0);
    CHECK(!bad.finite);
    CHECK(compute_mi_coupling(features.data(), n, 0, cfg, &bad) < 0);
    CHECK(!bad.finite);
    CHECK(compute_mi_coupling(features.data(), n, nf, cfg, nullptr) < 0);

    MiCouplingConfig bad_cfg = cfg;
    bad_cfg.max_features = 2; // nf = 3 exceeds cap
    CHECK(compute_mi_coupling(features.data(), n, nf, bad_cfg, &bad) < 0);
    CHECK(!bad.finite);
    bad_cfg = cfg;
    bad_cfg.bins = 1;
    CHECK(compute_mi_coupling(features.data(), n, nf, bad_cfg, &bad) < 0);
    CHECK(!bad.finite);
    bad_cfg = cfg;
    bad_cfg.zero_epsilon = -1.0;
    CHECK(compute_mi_coupling(features.data(), n, nf, bad_cfg, &bad) < 0);

    std::vector<double> nan_feat = features;
    nan_feat[5] = std::numeric_limits<double>::quiet_NaN();
    CHECK(compute_mi_coupling(nan_feat.data(), n, nf, cfg, &bad) < 0);
    CHECK(!bad.finite);

    /* Fail-closed: verifier agreement validation. */
    double agree = 123.0;
    mi = 123.0;
    CHECK(verifier_agreement_score(nullptr, db.data(), 4, 4, &agree, &mi) < 0);
    CHECK(agree == 0.0 && mi == 0.0);
    agree = 123.0;
    mi = 123.0;
    CHECK(verifier_agreement_score(da.data(), db.data(), 0, 4, &agree, &mi) < 0);
    CHECK(agree == 0.0 && mi == 0.0);
    agree = 123.0;
    mi = 123.0;
    CHECK(verifier_agreement_score(da.data(), db.data(), 4, 0, &agree, &mi) < 0);
    CHECK(agree == 0.0 && mi == 0.0);
    std::vector<int32_t> okv = {0, 1, 2, 0};
    std::vector<int32_t> badv = {0, 1, 5, 0};
    CHECK(verifier_agreement_score(okv.data(), badv.data(), 4, 4, &agree, &mi) < 0);
    CHECK(agree == 0.0 && mi == 0.0);
    CHECK(verifier_agreement_score(okv.data(), okv.data(), 4, 4, nullptr, &mi) < 0);
}

} // namespace

int main() {
    test_independent_null();
    test_identical_entropy();
    test_xor_relation();
    test_constant_variable();
    test_continuous_relation();
    test_coupling_matrix();
    test_verifier_agreement();
    test_cut_wire_and_fail_closed();

    if (g_failures == 0) {
        std::printf("frontier_mi_coupling: ALL TESTS PASSED\n");
        return 0;
    }
    std::printf("frontier_mi_coupling: %d FAILURE(S)\n", g_failures);
    return 1;
}
