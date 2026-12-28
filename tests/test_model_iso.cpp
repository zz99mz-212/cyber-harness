/*
 * test_model_iso.cpp - W19 cross-model behavioral isomorphism certification
 * (Plan 31 §7.6, Appendix R W19, lane P31-MODELISO).
 *
 * Cases:
 *   1. matched candidate   -> ISOMORPHIC_CERTIFIED, ECE ~0, coverage >= 0.90;
 *   2. degraded candidate  -> 30% failures against a reference, INFERIOR;
 *   3. few samples         -> NODATA:uncalibrated (never a silent pass);
 *   4. ECE calculator      -> perfectly calibrated stream ~0, miscalibrated
 *                             stream large, invalid input is typed absence;
 *   5. ECE bin table       -> every bin's count / confidence / accuracy / gap
 *                             is printed and matches an independent long-double
 *                             reference implementation to 1e-12;
 *   6. conformal coverage  -> hand-computed q_hat and held-out coverage, the
 *                             exact coverage at alpha=0.10, and a mis-sized
 *                             quantile that falls below the 0.90 bar;
 *   7. paired TOST         -> symmetric discordance is non-inferior, a
 *                             one-sided loss is not, empty is invalid; p, CI
 *                             and MDE are reported;
 *   8. mock model matrix   -> equivalent mock certifies, a 30% schema-failure
 *                             mock is INFERIOR, an uncalibrated one is
 *                             NODATA:uncalibrated;
 *   9. determinism         -> same input gives the same verdict and receipt
 *                             SHA-256, a changed sample changes the receipt;
 *  10. producer == judge   -> RED:PRODUCER_IS_JUDGE;
 *  11. ECE gate is load bearing -> a candidate that clears coverage and TOST
 *      but is badly miscalibrated is INFERIOR, not certified.
 *
 * No clock, no randomness, no network, no filesystem.
 */

#include "cyber/model_iso.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

using namespace cyber::fleet;

namespace {

int g_failed = 0;
int g_checks = 0;

void expect(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        std::fprintf(stderr, "  [FAIL] %s\n", what.c_str());
        ++g_failed;
    }
}

bool nearly_equal(double a, double b, double eps = 1e-12) {
    const double scale = std::max(1.0, std::max(std::abs(a), std::abs(b)));
    return std::abs(a - b) <= eps * scale;
}

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char ch : s) {
        const bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        if (!hex) return false;
    }
    return true;
}

/* b = 10 candidate-only passes, c = 10 reference-only passes, 180 both pass:
 * 95% for both arms, symmetric discordance, TOST p ~= 0.0139. */
std::vector<ModelIsoSample> symmetric_panel(double predicted_prob_for_pass,
                                           double predicted_prob_for_fail) {
    std::vector<ModelIsoSample> samples;
    samples.reserve(200);
    for (int i = 0; i < 200; ++i) {
        ModelIsoSample s{};
        if (i < 10) {
            s.candidate_pass = true;
            s.reference_pass = false;
        } else if (i < 20) {
            s.candidate_pass = false;
            s.reference_pass = true;
        } else {
            s.candidate_pass = true;
            s.reference_pass = true;
        }
        s.candidate_predicted_prob =
            s.candidate_pass ? predicted_prob_for_pass : predicted_prob_for_fail;
        samples.push_back(s);
    }
    return samples;
}

ModelIsoRequest base_request(std::vector<ModelIsoSample> samples) {
    ModelIsoRequest r{};
    r.candidate_provider = "local";
    r.candidate_model = "gemma-4-12b-qat";
    r.reference_provider = "subq";
    r.reference_model = "subq-snap-1.3";
    r.task_class = "patch";
    r.samples = std::move(samples);
    return r;
}

/* ------------------------------------------------------------------ */
/* Independent ECE reference (long double, reverse-order accumulation) */
/* ------------------------------------------------------------------ */

constexpr std::size_t kRefBins = 10;

struct RefBin {
    std::size_t count = 0;
    long double sum_confidence = 0.0L;
    long double sum_outcome = 0.0L;
};

/* Deliberately written differently from the library: std::floor on the scaled
 * probability, long double accumulation, reverse bin order for the final sum. */
long double reference_ece(const std::vector<CalibrationSample>& samples,
                          RefBin (&bins)[kRefBins]) {
    for (std::size_t i = 0; i < samples.size(); ++i) {
        std::size_t idx = static_cast<std::size_t>(
            std::floor(samples[i].predicted_prob * static_cast<double>(kRefBins)));
        if (idx >= kRefBins) idx = kRefBins - 1;
        ++bins[idx].count;
        bins[idx].sum_confidence += static_cast<long double>(samples[i].predicted_prob);
        bins[idx].sum_outcome += samples[i].outcome ? 1.0L : 0.0L;
    }
    const long double n = static_cast<long double>(samples.size());
    long double ece = 0.0L;
    for (std::size_t b = kRefBins; b-- > 0;) {
        if (bins[b].count == 0) continue;
        const long double c = static_cast<long double>(bins[b].count);
        const long double gap =
            std::fabs(bins[b].sum_outcome / c - bins[b].sum_confidence / c);
        ece += (c / n) * gap;
    }
    return ece;
}

/* Varied-count fixture: bin b holds b+1 samples at confidence (b+0.5)/10 with a
 * deliberately non-round accuracy, so the per-bin gaps differ. */
std::vector<CalibrationSample> mixed_ece_fixture() {
    std::vector<CalibrationSample> s;
    for (int b = 0; b < 10; ++b) {
        const int count = b + 1;
        const double conf = (b + 0.5) / 10.0;
        const int successes = (b * count) / 10;
        for (int i = 0; i < count; ++i) {
            s.push_back(CalibrationSample{conf, i < successes});
        }
    }
    return s;
}

/* In every bin the empirical accuracy equals the mean confidence, so the ECE is
 * exactly zero up to floating-point rounding. */
std::vector<CalibrationSample> perfectly_calibrated_fixture() {
    std::vector<CalibrationSample> s;
    for (int b = 0; b < 10; ++b) {
        const double conf = (b + 0.5) / 10.0;
        const int successes = 5 * (2 * b + 1); /* conf * 100 */
        for (int i = 0; i < 100; ++i) {
            s.push_back(CalibrationSample{conf, i < successes});
        }
    }
    return s;
}

/* Always 0.9 confident, only 60% correct -> ECE = 0.3. */
std::vector<CalibrationSample> overconfident_fixture() {
    std::vector<CalibrationSample> s;
    for (int i = 0; i < 100; ++i) s.push_back(CalibrationSample{0.9, i < 60});
    return s;
}

double paired_diff_sd(const std::vector<bool>& candidate,
                      const std::vector<bool>& reference) {
    const std::size_t n = candidate.size();
    double mean = 0.0;
    double m2 = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double d = (candidate[i] ? 1.0 : 0.0) - (reference[i] ? 1.0 : 0.0);
        const double delta = d - mean;
        mean += delta / static_cast<double>(i + 1);
        m2 += delta * (d - mean);
    }
    return n < 2 ? 0.0 : std::sqrt(m2 / static_cast<double>(n - 1));
}

/* 1. A candidate that behaves like the reference certifies. */
void test_matched_candidate_certifies() {
    std::printf("matched_candidate_certifies\n");
    const ModelIsoRequest request = base_request(symmetric_panel(1.0, 0.0));
    const ModelIsoCertificate cert = certify_model_isomorphism(request);

    expect(cert.verdict == std::string(kModelIsoCertified),
           "matched candidate must certify");
    expect(cert.ece <= 0.05, "perfectly calibrated predictions must clear ECE");
    expect(nearly_equal(cert.ece, 0.0, 1e-12), "ECE of p == y is exactly 0");
    expect(cert.conformal_coverage >= 0.90,
           "zero residuals must reach full conformal coverage");
    expect(cert.non_inferior_tost_ok, "symmetric discordance must be non-inferior");
    expect(cert.tost_p_value <= 0.05, "TOST p must clear alpha");
    expect(cert.candidate_pass_rate == cert.reference_pass_rate,
           "both arms pass at the same rate");
    expect(cert.samples == 200 && cert.discordant == 20,
           "measured sample and discordant counts");
    expect(is_hex64(cert.receipt_sha256), "receipt is a 64-char SHA-256");

    /* Receipt is content-addressed: same input -> same receipt, and a changed
     * verdict changes it. */
    const ModelIsoCertificate again = certify_model_isomorphism(request);
    expect(again.receipt_sha256 == cert.receipt_sha256,
           "receipt must be deterministic for equal input");
    ModelIsoCertificate tampered = cert;
    tampered.verdict = std::string(kModelIsoInferior);
    expect(compute_model_iso_receipt_sha256(tampered) != cert.receipt_sha256,
           "receipt must bind the verdict");
}

/* 2. A degraded candidate (30% failures) against a clean reference is
 *    INFERIOR even though its own confidence is perfectly calibrated. */
void test_degraded_candidate_inferior() {
    std::printf("degraded_candidate_inferior\n");
    std::vector<ModelIsoSample> samples;
    samples.reserve(100);
    for (int i = 0; i < 100; ++i) {
        ModelIsoSample s{};
        s.reference_pass = true;
        s.candidate_pass = (i < 70);
        s.candidate_predicted_prob = s.candidate_pass ? 1.0 : 0.0;
        samples.push_back(s);
    }
    const ModelIsoCertificate cert =
        certify_model_isomorphism(base_request(std::move(samples)));

    expect(nearly_equal(cert.candidate_pass_rate, 0.70), "candidate pass rate is 70%");
    expect(nearly_equal(cert.reference_pass_rate, 1.0), "reference pass rate is 100%");
    expect(cert.ece_ok, "calibrated confidence clears the ECE gate");
    expect(cert.coverage_ok, "zero residuals clear the coverage gate");
    expect(!cert.non_inferior_tost_ok, "30% loss must fail non-inferiority");
    expect(cert.tost_p_value > 0.05, "TOST p must exceed alpha");
    expect(cert.verdict == std::string(kModelIsoInferior),
           "degraded candidate must be INFERIOR");
    expect(cert.calibrated, "degraded candidate is calibrated, just worse");
}

/* 3. Too few samples is typed absence, never a pass. */
void test_few_samples_uncalibrated() {
    std::printf("few_samples_uncalibrated\n");
    std::vector<ModelIsoSample> samples;
    for (int i = 0; i < 10; ++i) {
        ModelIsoSample s{};
        s.candidate_pass = true;
        s.reference_pass = true;
        s.candidate_predicted_prob = 1.0;
        samples.push_back(s);
    }
    const ModelIsoCertificate cert =
        certify_model_isomorphism(base_request(std::move(samples)));

    expect(cert.verdict == std::string(kModelIsoUncalibrated),
           "few samples must be NODATA:uncalibrated");
    expect(!cert.calibrated, "few samples are not calibrated");
    expect(cert.reason == "insufficient-samples", "typed reason names the absence");
    expect(cert.verdict != std::string(kModelIsoCertified), "never a silent pass");
}

/* 4. ECE: perfectly calibrated stream ~0, miscalibrated stream large, invalid
 *    input is typed absence (worst case 1.0, not 0.0). */
void test_ece_calculator() {
    std::printf("ece_calculator\n");
    std::vector<CalibrationSample> perfect;
    for (int i = 0; i < 100; ++i) {
        const bool pass = (i % 2) == 0;
        perfect.push_back(CalibrationSample{pass ? 1.0 : 0.0, pass});
    }
    const EceResult good = compute_ece(perfect);
    expect(good.valid, "perfect stream is valid");
    expect(good.ece <= 1e-12, "perfectly calibrated stream has ECE ~ 0");
    expect(good.n == 100 && good.bins == kModelIsoEceBins, "ten bins over 100 samples");

    std::vector<CalibrationSample> bad;
    for (int i = 0; i < 100; ++i) {
        bad.push_back(CalibrationSample{0.9, (i % 2) == 0});
    }
    const EceResult wrong = compute_ece(bad);
    expect(wrong.valid, "miscalibrated stream is still measured");
    expect(nearly_equal(wrong.ece, 0.4, 1e-12),
           "always-0.9 confidence at 50% accuracy has ECE 0.4");

    const EceResult empty = compute_ece(std::vector<CalibrationSample>{});
    expect(!empty.valid && empty.ece == 1.0,
           "empty input is typed absence with worst-case ECE");

    const std::vector<CalibrationSample> outside{CalibrationSample{1.5, true}};
    expect(!compute_ece(outside).valid, "out-of-range probability is invalid");

    /* Multi-bin synthetic sets: perfectly calibrated ~ 0, overconfident > 0.05
     * (so the certification ECE gate fails). */
    const EceResult calibrated = compute_ece(perfectly_calibrated_fixture());
    std::printf("  perfectly_calibrated ece=%.12f n=%zu\n", calibrated.ece,
                calibrated.n);
    expect(calibrated.valid && calibrated.n == 1000, "1000 calibrated samples");
    expect(calibrated.ece <= 1e-12, "perfectly calibrated multi-bin set has ECE ~ 0");

    const EceResult over = compute_ece(overconfident_fixture());
    std::printf("  overconfident ece=%.12f (bar %.2f)\n", over.ece, kModelIsoEceMax);
    expect(over.valid, "overconfident set is measured");
    expect(over.ece > kModelIsoEceMax,
           "overconfident set exceeds the ECE certification bar");
    expect(!(over.ece <= kModelIsoEceMax), "certification would fail on ECE");

    /* The shared statistics foundation must agree on the same data. */
    std::vector<double> probs;
    std::vector<uint8_t> outcomes;
    for (const CalibrationSample& s : bad) {
        probs.push_back(s.predicted_prob);
        outcomes.push_back(s.outcome ? 1u : 0u);
    }
    const double shared =
        cyber::stats::ece(probs.data(), outcomes.data(), probs.size(), kModelIsoEceBins);
    expect(nearly_equal(shared, wrong.ece, 1e-12),
           "model_iso ECE agrees with cyber::stats::ece");
}

/* 5. ECE bin table vs an independent reference implementation. */
void test_ece_bin_table() {
    std::printf("ece_bin_table\n");
    const std::vector<CalibrationSample> samples = mixed_ece_fixture();
    const EceResult ece = compute_ece(samples);

    RefBin ref[kRefBins];
    const long double ref_ece = reference_ece(samples, ref);

    expect(ece.valid, "mixed fixture is valid");
    expect(ece.n == samples.size(), "sample count is measured");
    expect(ece.detail_bins == kModelIsoEceBins, "ten bins of detail are present");

    std::size_t total = 0;
    for (std::size_t b = 0; b < kModelIsoEceBins; ++b) {
        const EceBin& bin = ece.detail[b];
        total += bin.count;
        std::printf("  ece_bin[%zu] count=%zu conf=%.6f acc=%.6f gap=%.6f\n", b,
                    bin.count, bin.avg_confidence, bin.accuracy, bin.gap);
        expect(bin.count == ref[b].count, "bin count matches the reference");
        if (bin.count == 0) continue;
        const double c = static_cast<double>(bin.count);
        const double ref_gap = std::abs(
            static_cast<double>(ref[b].sum_outcome) / c -
            static_cast<double>(ref[b].sum_confidence) / c);
        expect(nearly_equal(bin.gap, ref_gap, 1e-12),
               "bin |acc-conf| matches the reference to 1e-12");
    }
    expect(total == samples.size(), "bin counts sum to n");

    const double delta = std::abs(ece.ece - static_cast<double>(ref_ece));
    std::printf("  ece=%.17g reference=%.17Lf delta=%.3e\n", ece.ece, ref_ece, delta);
    expect(delta <= 1e-12, "ECE matches the independent reference to 1e-12");
}

/* 6. Split conformal: deterministic first-half calibration, held-out coverage,
 *    exact coverage at alpha=0.10 and a mis-sized quantile that is rejected. */
void test_conformal_coverage() {
    std::printf("conformal_coverage\n");
    std::vector<double> residuals(100, 0.0);
    for (int i = 0; i < 4; ++i) residuals[96 + i] = 10.0; /* 96 zeros, 4 tens */

    const ConformalCoverage c = split_conformal_coverage(residuals);
    expect(c.valid, "well-formed residuals are valid");
    expect(c.n_calibration == 50 && c.n_test == 50, "deterministic half split");
    /* Rank = ceil(51 * 0.9) = 46 -> index 45 of the sorted calibration half,
     * which is 0.0 (48 zeros precede the two tens). */
    expect(c.q_hat == 0.0, "q_hat is the 46th smallest calibration residual");
    /* The four tens sit in the held-out half, so 46 of 50 are covered. */
    expect(nearly_equal(c.coverage, 0.92), "46 of 50 held-out residuals covered");
    expect(c.coverage >= 0.90, "coverage clears the certification bar");

    /* Exact-coverage fixture: 50 calibration and 50 held-out residuals both
     * 0..49.  alpha=0.10 -> rank ceil(51*0.9)=46, q_hat=45, 46/50 covered. */
    std::vector<double> exact(100);
    for (int i = 0; i < 100; ++i) exact[static_cast<std::size_t>(i)] = i % 50;
    const ConformalCoverage ten = split_conformal_coverage(exact, 0.10);
    expect(ten.valid && ten.q_hat == 45.0, "alpha=0.10 q_hat is the 46th residual");
    expect(ten.n_calibration == 50 && ten.n_test == 50, "half split on 100");
    expect(nearly_equal(ten.nominal_coverage, 0.90), "nominal coverage is 1-alpha");
    std::printf("  conformal alpha=0.10 q_hat=%.1f calibration_coverage=%.4f "
                "test_coverage=%.4f (46/50)\n",
                ten.q_hat, ten.calibration_coverage, ten.coverage);
    expect(ten.calibration_coverage >= 1.0 - 0.10 - 1e-12,
           "calibration-set coverage is >= 1-alpha");
    expect(nearly_equal(ten.coverage, 0.92), "exact held-out coverage is 0.92");
    expect(ten.coverage >= 0.90, "exact fixture is accepted at alpha=0.10");

    /* Deliberately mis-sized quantile: the same residuals at alpha=0.25 ask
     * for the 39th order statistic (q_hat=38), which covers only 39/50. */
    const ConformalCoverage mis = split_conformal_coverage(exact, 0.25);
    std::printf("  conformal alpha=0.25 q_hat=%.1f test_coverage=%.4f (39/50) -> "
                "%s\n",
                mis.q_hat, mis.coverage, mis.coverage >= 0.90 ? "accepted" : "rejected");
    expect(mis.valid && mis.q_hat == 38.0, "mis-sized quantile is the 39th residual");
    expect(mis.coverage < 0.90, "mis-sized quantile gives coverage < 0.90 (rejected)");

    const ConformalCoverage empty = split_conformal_coverage(std::vector<double>{});
    expect(!empty.valid && empty.coverage == 0.0,
           "empty residuals are typed absence");

    const std::vector<double> negative{-1.0, 0.0};
    expect(!split_conformal_coverage(negative).valid, "negative residual is invalid");
}

/* 7. Paired-proportion TOST helper: p, CI and MDE. */
void test_tost_helper() {
    std::printf("tost_helper\n");
    PairedCounts symmetric{};
    symmetric.both_pass = 180;
    symmetric.candidate_only_pass = 10;
    symmetric.reference_only_pass = 10;
    const PairedTostResult ok = paired_proportion_tost(symmetric);
    std::printf("  tost_equivalent p=%.6f ci=[%.6f, %.6f] diff=%.6f\n", ok.p_tost,
                ok.ci_low, ok.ci_high, ok.diff);
    expect(ok.valid, "symmetric table is valid");
    expect(ok.n == 200 && ok.discordant == 20, "counts are measured");
    expect(ok.non_inferior, "symmetric discordance is non-inferior");
    expect(ok.p_tost <= 0.05, "TOST p clears alpha");
    expect(nearly_equal(ok.diff, 0.0), "symmetric table has zero difference");
    expect(ok.ci_low < ok.diff && ok.diff < ok.ci_high, "CI brackets the difference");
    expect(ok.ci_low >= -kModelIsoTostMargin && ok.ci_high <= kModelIsoTostMargin,
           "95% CI lies inside the equivalence margin");

    PairedCounts worse{};
    worse.both_pass = 70;
    worse.reference_only_pass = 30;
    const PairedTostResult bad = paired_proportion_tost(worse);
    expect(bad.valid, "one-sided loss is still measured");
    expect(!bad.non_inferior, "one-sided loss is not non-inferior");
    expect(bad.p_lower > 0.05, "lower one-sided p is large");
    expect(bad.diff < 0.0, "candidate is behind");

    /* 10 percentage points worse: b=0, c=10, n=100. */
    PairedCounts ten_pp{};
    ten_pp.both_pass = 90;
    ten_pp.reference_only_pass = 10;
    const PairedTostResult inferior = paired_proportion_tost(ten_pp);
    std::printf("  tost_inferior(10pp) p=%.6f ci=[%.6f, %.6f] diff=%.6f\n",
                inferior.p_tost, inferior.ci_low, inferior.ci_high, inferior.diff);
    expect(inferior.valid && nearly_equal(inferior.diff, -0.10),
           "10pp-worse difference is measured");
    expect(!inferior.non_inferior, "10pp-worse candidate fails TOST");
    expect(inferior.p_tost > 0.05, "10pp-worse TOST p exceeds alpha");
    expect(inferior.ci_high > -kModelIsoTostMargin,
           "CI is not contained in the margin");
    expect(inferior.ci_low < inferior.ci_high, "CI is ordered");

    const PairedTostResult none = paired_proportion_tost(PairedCounts{});
    expect(!none.valid && none.p_tost == 1.0,
           "empty table is typed absence with worst-case p");
    expect(std::isnan(none.ci_low) && std::isnan(none.ci_high),
           "empty table has a NaN CI (typed absence)");

    /* Vector overload agrees with the count overload, including the CI. */
    std::vector<bool> cand;
    std::vector<bool> ref;
    for (int i = 0; i < 200; ++i) {
        if (i < 10) {
            cand.push_back(true);
            ref.push_back(false);
        } else if (i < 20) {
            cand.push_back(false);
            ref.push_back(true);
        } else {
            cand.push_back(true);
            ref.push_back(true);
        }
    }
    const PairedTostResult from_vec = paired_proportion_tost(cand, ref);
    expect(nearly_equal(from_vec.p_tost, ok.p_tost, 1e-12),
           "vector and count overloads agree on p");
    expect(nearly_equal(from_vec.ci_low, ok.ci_low, 1e-12) &&
               nearly_equal(from_vec.ci_high, ok.ci_high, 1e-12),
           "vector and count overloads agree on the CI");

    /* MDE: the equivalent difference is inside it, the 10pp loss is not. */
    const double mde_equiv = cyber::stats::mde_paired(200, paired_diff_sd(cand, ref));
    std::vector<bool> ten_cand(100, false);
    std::vector<bool> ten_ref(100, true);
    for (std::size_t i = 0; i < 90; ++i) {
        ten_cand[i] = true;
        ten_ref[i] = true;
    }
    const double mde_ten = cyber::stats::mde_paired(100, paired_diff_sd(ten_cand, ten_ref));
    std::printf("  mde_equivalent=%.6f mde_10pp=%.6f\n", mde_equiv, mde_ten);
    expect(std::isfinite(mde_equiv) && mde_equiv > 0.0, "equivalent MDE is measured");
    expect(std::abs(ok.diff) <= mde_equiv, "equivalent difference is within MDE");
    expect(std::isfinite(mde_ten) && std::abs(inferior.diff) > mde_ten,
           "10pp loss exceeds MDE");
}

/* 8. Mock model matrix: equivalent certifies, degraded does not, uncalibrated
 *    is typed absence. */
void test_mock_model_matrix() {
    std::printf("mock_model_matrix\n");
    const ModelIsoCertificate equivalent =
        certify_model_isomorphism(base_request(symmetric_panel(1.0, 0.0)));
    std::printf("  equivalent verdict=%s\n", equivalent.verdict.c_str());
    expect(equivalent.verdict == std::string(kModelIsoCertified),
           "equivalent mock is ISOMORPHIC_CERTIFIED");

    /* 30% schema failure: the mock returns a malformed result on 30 of 100
     * tasks the reference handles. */
    std::vector<ModelIsoSample> degraded;
    for (int i = 0; i < 100; ++i) {
        ModelIsoSample s{};
        s.reference_pass = true;
        s.candidate_pass = (i < 70);
        s.candidate_predicted_prob = s.candidate_pass ? 1.0 : 0.0;
        degraded.push_back(s);
    }
    const ModelIsoCertificate failed =
        certify_model_isomorphism(base_request(std::move(degraded)));
    std::printf("  degraded(30%% schema failure) verdict=%s reason=%s\n",
                failed.verdict.c_str(), failed.reason.c_str());
    expect(failed.verdict != std::string(kModelIsoCertified),
           "degraded mock is NOT certified");
    expect(failed.verdict == std::string(kModelIsoInferior),
           "degraded mock is INFERIOR");

    std::vector<ModelIsoSample> few;
    for (int i = 0; i < 10; ++i) {
        ModelIsoSample s{};
        s.candidate_pass = true;
        s.reference_pass = true;
        s.candidate_predicted_prob = 0.5; /* no calibration evidence */
        few.push_back(s);
    }
    const ModelIsoCertificate uncalibrated =
        certify_model_isomorphism(base_request(std::move(few)));
    std::printf("  uncalibrated verdict=%s reason=%s\n", uncalibrated.verdict.c_str(),
                uncalibrated.reason.c_str());
    expect(uncalibrated.verdict == std::string(kModelIsoUncalibrated),
           "uncalibrated mock is NODATA:uncalibrated");
}

/* 9. Determinism: same input -> same verdict and receipt SHA-256. */
void test_determinism() {
    std::printf("determinism\n");
    ModelIsoRequest request = base_request(symmetric_panel(1.0, 0.0));
    const ModelIsoCertificate a = certify_model_isomorphism(request);
    const ModelIsoCertificate b = certify_model_isomorphism(request);
    expect(a.verdict == b.verdict, "repeated run has the same verdict");
    expect(a.receipt_sha256 == b.receipt_sha256, "repeated run has the same receipt");
    expect(is_hex64(a.receipt_sha256), "receipt is a 64-char SHA-256");
    expect(canonical_model_iso_payload(a) == canonical_model_iso_payload(b),
           "canonical payload is stable");
    std::printf("  receipt=%s verdict=%s\n", a.receipt_sha256.c_str(),
                a.verdict.c_str());

    request.samples[0].candidate_pass = !request.samples[0].candidate_pass;
    const ModelIsoCertificate changed = certify_model_isomorphism(request);
    expect(changed.receipt_sha256 != a.receipt_sha256,
           "a changed sample changes the receipt");
}

/* 10. producer == judge is refused before any statistic. */
void test_producer_is_judge_refused() {
    std::printf("producer_is_judge_refused\n");
    ModelIsoRequest request = base_request(symmetric_panel(1.0, 0.0));
    request.judge_plane = request.producer_plane;
    const ModelIsoCertificate cert = certify_model_isomorphism(request);

    expect(cert.verdict == std::string(kModelIsoProducerIsJudge),
           "same plane must be RED:PRODUCER_IS_JUDGE");
    expect(cert.verdict != std::string(kModelIsoCertified),
           "same plane can never certify");
    expect(cert.ece == 1.0 && cert.conformal_coverage == 0.0,
           "no statistic is manufactured on a refused request");
    expect(is_hex64(cert.receipt_sha256), "refusal still carries a receipt");
}

/* 11. The ECE gate is load bearing: this candidate clears coverage and TOST
 *     but is badly miscalibrated.  With the ECE gate removed it would certify
 *     (see the non-vacuity checks below). */
void test_ece_gate_is_load_bearing() {
    std::printf("ece_gate_is_load_bearing\n");
    const ModelIsoRequest request = base_request(symmetric_panel(0.70, 0.70));
    const ModelIsoCertificate cert = certify_model_isomorphism(request);

    expect(cert.calibrated, "200 samples are calibrated");
    expect(!cert.ece_ok, "always-0.70 confidence at 95% accuracy fails ECE");
    expect(cert.ece > 0.05, "ECE is above the certification bar");
    expect(cert.coverage_ok, "coverage still clears its bar");
    expect(cert.non_inferior_tost_ok, "TOST still clears its bar");
    expect(cert.verdict == std::string(kModelIsoInferior),
           "a miscalibrated candidate is not certified");

    /* Non-vacuity: the other two gates alone would have certified. */
    expect(cert.coverage_ok && cert.non_inferior_tost_ok,
           "without the ECE gate this candidate would certify");
}

} // namespace

int main(int argc, char** argv) {
    std::string_view mode = "all";
    if (argc > 1) {
        if (argc == 3 && std::string_view(argv[1]) == "--case") {
            mode = std::string_view(argv[2]);
        } else {
            std::fprintf(stderr,
                         "usage: %s [--case all|matched|degraded|uncalibrated|"
                         "ece|ece_bins|conformal|tost|mock|determinism|"
                         "producer_judge|ece_gate]\n",
                         argv[0]);
            return 2;
        }
    }

    if (mode == "all" || mode == "matched") test_matched_candidate_certifies();
    if (mode == "all" || mode == "degraded") test_degraded_candidate_inferior();
    if (mode == "all" || mode == "uncalibrated") test_few_samples_uncalibrated();
    if (mode == "all" || mode == "ece") test_ece_calculator();
    if (mode == "all" || mode == "ece_bins") test_ece_bin_table();
    if (mode == "all" || mode == "conformal") test_conformal_coverage();
    if (mode == "all" || mode == "tost") test_tost_helper();
    if (mode == "all" || mode == "mock") test_mock_model_matrix();
    if (mode == "all" || mode == "determinism") test_determinism();
    if (mode == "all" || mode == "producer_judge") test_producer_is_judge_refused();
    if (mode == "all" || mode == "ece_gate") test_ece_gate_is_load_bearing();

    if (mode != "all" && mode != "matched" && mode != "degraded" &&
        mode != "uncalibrated" && mode != "ece" && mode != "ece_bins" &&
        mode != "conformal" && mode != "tost" && mode != "mock" &&
        mode != "determinism" && mode != "producer_judge" && mode != "ece_gate") {
        std::fprintf(stderr, "unknown case: %.*s\n",
                     static_cast<int>(mode.size()), mode.data());
        return 2;
    }

    if (g_failed == 0) {
        std::printf("TEST_MODEL_ISO_PASS checks=%d\n", g_checks);
        return 0;
    }
    std::printf("TEST_MODEL_ISO_FAIL failures=%d checks=%d\n", g_failed, g_checks);
    return 1;
}
