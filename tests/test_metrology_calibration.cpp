/*
 * Tests for the calibrated/selective Eye (cyber::metrology calibration
 * section).  Build:
 *   make BUILD_DIR=build/subMC2 build/subMC2/test_metrology_calibration
 */

#include "cyber/metrology.hpp"

#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const char* detail = "") {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s%s%s\n", name, *detail ? " (" : "", detail);
        if (*detail) std::printf(")\n");
    } else {
        ++g_fail;
        std::printf("[FAIL] %s%s%s\n", name, *detail ? " (" : "", detail);
        if (*detail) std::printf(")\n");
    }
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

uint64_t bits(double x) { return std::bit_cast<uint64_t>(x); }

/* Deterministic 64-bit LCG; no platform RNG. */
struct Lcg {
    uint64_t state;
    explicit Lcg(uint64_t seed) : state(seed) {}
    double next() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<double>(state >> 11) * (1.0 / 9007199254740992.0);
    }
};

struct Dataset {
    std::vector<double>  scores;
    std::vector<uint8_t> labels;
};

/* Calibrated synthetic stream: score is the true P(finding), label ~
 * Bernoulli(score).  This is exchangeable and perfectly calibrated in
 * expectation, so it exercises conformal coverage and selective risk. */
Dataset calibrated_stream(size_t n, uint64_t seed) {
    Dataset d;
    Lcg rng(seed);
    d.scores.reserve(n);
    d.labels.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const double p = rng.next();
        d.scores.push_back(p);
        d.labels.push_back(rng.next() < p ? 1 : 0);
    }
    return d;
}

void print_reliability(const char* title, const cyber::metrology::CalibrationReport& r) {
    std::printf("  %s: n=%llu bins=%u ECE=%.4f MCE=%.4f Brier=%.4f usable=%d %s\n",
                title, static_cast<unsigned long long>(r.n), r.bins, r.ece, r.mce,
                r.brier, static_cast<int>(r.usable_as_probability), r.verdict.c_str());
    std::printf("    %-13s %8s %8s %8s %8s\n", "bin", "n", "mean_p", "frac_y", "gap");
    for (const auto& b : r.table) {
        if (b.n == 0) continue;
        std::printf("    [%.2f,%.2f)  %8llu %8.4f %8.4f %8.4f\n", b.lo, b.hi,
                    static_cast<unsigned long long>(b.n), b.mean_prob,
                    b.frac_positive, b.gap);
    }
}

} // namespace

int main() {
    using namespace cyber::metrology;

    /* ---------------- Perfect calibration ---------------- */
    {
        std::vector<double>  probs;
        std::vector<uint8_t> labels;
        double expected_brier = 0.0;
        for (int g = 0; g < 10; ++g) {
            const double p = 0.05 + 0.1 * static_cast<double>(g);
            const int positives = static_cast<int>(std::lround(p * 200.0));
            expected_brier += p * (1.0 - p);
            for (int k = 0; k < 200; ++k) {
                probs.push_back(p);
                labels.push_back(k < positives ? 1 : 0);
            }
        }
        expected_brier /= 10.0;
        const CalibrationReport r =
            evaluate_calibration(probs, labels, 10, kEyeEceGate);
        print_reliability("perfect", r);
        check(r.valid && r.n == 2000, "perfect calibration is valid");
        check(near(r.ece, 0.0, 1e-12), "perfectly calibrated ECE ~ 0");
        check(near(r.mce, 0.0, 1e-12), "perfectly calibrated MCE ~ 0");
        check(near(r.brier, expected_brier, 1e-12), "Brier matches mean p(1-p)");
        check(r.usable_as_probability && r.verdict == "CALIBRATED",
              "perfect calibration passes the gate");
    }

    /* ---------------- Miscalibration is refused ---------------- */
    {
        std::vector<double>  probs(1000, 0.9);
        std::vector<uint8_t> labels(1000, 0);
        for (size_t i = 0; i < labels.size(); i += 10) labels[i] = 1; /* 10 % observed */
        const CalibrationReport r =
            evaluate_calibration(probs, labels, 10, kEyeEceGate);
        print_reliability("miscalibrated", r);
        check(r.valid, "miscalibrated report is valid");
        check(near(r.ece, 0.8, 1e-12), "miscalibrated ECE = 0.8");
        check(r.ece > kEyeEceGate, "miscalibrated ECE exceeds the gate");
        check(!r.usable_as_probability &&
                  r.verdict == "NODATA:uncalibrated-ranking-score",
              "gate refuses miscalibrated score (typed NODATA)");
    }

    /* ---------------- Isotonic map ---------------- */
    {
        const std::vector<double>  scores = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
        const std::vector<uint8_t> labels = {0, 0, 1, 0, 1, 1, 0, 1};
        const IsotonicMap m = fit_isotonic(scores, labels);
        check(m.valid && !m.upper.empty(), "isotonic map fits");
        bool monotone = true;
        for (size_t i = 1; i < m.value.size(); ++i) {
            if (m.value[i] < m.value[i - 1]) monotone = false;
        }
        check(monotone, "isotonic values are nondecreasing");
        check(near(m.predict(0.05), m.value.front(), 0.0),
              "predict below range clamps to first block");
        check(near(m.predict(0.95), m.value.back(), 0.0),
              "predict above range clamps to last block");
        check(std::isnan(IsotonicMap{}.predict(0.5)), "unfitted map -> NODATA (NaN)");
    }

    /* ---------------- Conformal coverage ---------------- */
    {
        const Dataset cal = calibrated_stream(1000, 0xC0FFEEULL);
        const Dataset test = calibrated_stream(2000, 0xBADC0DEULL);
        for (double alpha : {0.10, 0.05}) {
            const ConformalReport r = evaluate_conformal(
                cal.scores, cal.labels, test.scores, test.labels, alpha);
            std::printf("  conformal alpha=%.2f nominal=%.3f empirical=%.4f gap=%+.4f "
                        "tol=%.4f set_size=%.4f [empty=%llu single=%llu double=%llu] %s\n",
                        alpha, r.nominal_coverage, r.empirical_coverage, r.coverage_gap,
                        r.tolerance, r.mean_set_size,
                        static_cast<unsigned long long>(r.empty_sets),
                        static_cast<unsigned long long>(r.singleton_sets),
                        static_cast<unsigned long long>(r.doubleton_sets),
                        r.verdict.c_str());
            check(r.valid, "conformal report is valid");
            check(std::abs(r.coverage_gap) <= r.tolerance,
                  "conformal coverage within measured tolerance of nominal");
            check(r.empirical_coverage >= r.nominal_coverage - r.tolerance,
                  "conformal coverage does not undershoot nominal beyond tolerance");
            check(r.mean_set_size >= 1.0 && r.mean_set_size <= 2.0,
                  "conformal mean set size in [1,2]");
        }
    }

    /* ---------------- Selective risk-coverage ---------------- */
    {
        const Dataset test = calibrated_stream(2000, 0xBADC0DEULL);
        const SelectiveReport r =
            risk_coverage_curve(test.scores, test.labels, 11, kEyeAbstainConfidence);
        std::printf("  risk-coverage (%s):\n", r.policy.c_str());
        std::printf("    %-10s %8s %8s\n", "coverage", "kept", "risk");
        for (const auto& p : r.curve) {
            std::printf("    %-10.3f %8llu %8.4f\n", p.coverage,
                        static_cast<unsigned long long>(p.kept), p.risk);
        }
        check(r.valid && r.curve.size() == 11, "risk-coverage curve has 11 points");
        check(r.curve.front().coverage == 1.0, "curve starts at full coverage");
        check(r.curve.back().risk <= r.curve.front().risk,
              "risk decreases (or holds) with abstention");
        check(r.curve.back().risk < r.curve.front().risk,
              "risk strictly decreases at the minimum coverage");
    }

    /* ---------------- Selective policy ---------------- */
    {
        const SelectiveDecision high = selective_decision(0.95, 0.6);
        check(!high.abstain && high.label == 1 && high.verdict == "FINDING:positive",
              "confident finding is not abstained");
        const SelectiveDecision low = selective_decision(0.55, 0.6);
        check(low.abstain && low.label == -1 && low.verdict == "NODATA:abstain",
              "low confidence abstains with typed NODATA");
        const SelectiveDecision neg = selective_decision(0.02, 0.6);
        check(!neg.abstain && neg.label == 0 && neg.verdict == "FINDING:negative",
              "confident negative is a finding");
    }

    /* ---------------- EyeEngine integration ---------------- */
    {
        EyeEngine eye({"L"}, {"F"});
        const SelectiveDecision uncal = eye.decide(0.99);
        check(uncal.abstain && uncal.verdict == "NODATA:uncalibrated",
              "uncalibrated Eye abstains instead of guessing");
        check(std::isnan(eye.calibrated_probability(0.99)),
              "uncalibrated Eye probability is NODATA (NaN)");

        const Dataset cal = calibrated_stream(1000, 0xC0FFEEULL);
        const Dataset hold = calibrated_stream(500, 0x5EEDULL);
        const bool usable = eye.fit_calibration(cal.scores, cal.labels,
                                                hold.scores, hold.labels);
        const CalibrationReport& rep = eye.calibration_report();
        std::printf("  EyeEngine held-out: ECE=%.4f MCE=%.4f Brier=%.4f %s\n",
                    rep.ece, rep.mce, rep.brier, rep.verdict.c_str());
        check(usable && rep.usable_as_probability,
              "calibrated Eye passes the held-out gate");
        const double p = eye.calibrated_probability(0.99);
        check(std::isfinite(p) && p > 0.9, "calibrated probability is finite and high");
        const SelectiveDecision d = eye.decide(0.99);
        check(!d.abstain && d.label == 1, "calibrated Eye makes a confident finding");
        const SelectiveDecision mid = eye.decide(0.5);
        check(mid.abstain, "calibrated Eye abstains at ambiguous confidence");
    }

    /* ---------------- Goal-kind classification ---------------- */
    {
        check(classify_goal_kind("fix the off-by-one bug in the parser", "PLAN-07") ==
                  GoalKind::Correctness,
              "goal kind: bug fix is Correctness");
        check(classify_goal_kind("reduce latency of the hot loop", "PLAN-07") ==
                  GoalKind::Performance,
              "goal kind: latency is Performance");
        check(classify_goal_kind("add support for the new manifest format", "PLAN-07") ==
                  GoalKind::Feature,
              "goal kind: new support is Feature");
        check(classify_goal_kind("refactor the storage layer, no behavior change", "PLAN-07") ==
                  GoalKind::Refactor,
              "goal kind: refactor is Refactor");
        check(classify_goal_kind("harden against a buffer overflow", "PLAN-07") ==
                  GoalKind::Safety,
              "goal kind: overflow hardening is Safety");
        check(classify_goal_kind("", "") == GoalKind::Correctness,
              "goal kind: empty goal defaults to Correctness");
        check(classify_goal_kind("", "PLAN-PERF-07") == GoalKind::Performance,
              "goal kind: plan id alone can select Performance");
        check(std::string(to_string(GoalKind::Feature)) == "feature",
              "goal kind: to_string is stable");
    }

    /* ---------------- Goal-aware TOST adoption ---------------- */
    {
        AxisSamples near;
        near.axis_name = "latency_ns";
        near.baseline  = {100.0, 101.0, 99.0, 100.5, 100.2, 99.8};
        near.candidate = {100.2, 100.8, 99.4, 100.3, 100.1, 99.7};
        near.mde = 5.0;
        near.higher_is_better = false; /* ns: lower is better */
        near.is_target_axis = true;

        const TostDecision corr = evaluate_tost_dial({near}, 1.0, 0.05, 42, 2000, true,
                                                     GoalKind::Correctness);
        check(corr.goal_kind == GoalKind::Correctness &&
                  corr.verdict == "ADOPTED" && corr.non_inferior,
              "goal-aware TOST: correctness adopts a non-inferior candidate");
        check(corr.rule_applied.find("non-inferiority") != std::string::npos,
              "goal-aware TOST: the non-inferiority rule is recorded");

        const TostDecision perf = evaluate_tost_dial({near}, 1.0, 0.05, 42, 2000, true,
                                                     GoalKind::Performance);
        check(perf.verdict == "UNRESOLVED",
              "goal-aware TOST: the same candidate under Performance stays UNRESOLVED");

        AxisSamples worse = near;
        worse.candidate = {112.0, 113.0, 111.0, 112.5, 112.2, 111.8};
        const TostDecision regressed = evaluate_tost_dial({worse}, 1.0, 0.05, 42, 2000,
                                                          true, GoalKind::Correctness);
        check(regressed.verdict.rfind("HELD:", 0) == 0,
              "goal-aware TOST: correctness refuses a regression beyond MDE");

        const TostDecision no_rb = evaluate_tost_dial({near}, 1.0, 0.05, 42, 2000, false,
                                                      GoalKind::Correctness);
        check(no_rb.verdict == "UNRESOLVED" &&
                  no_rb.rule_applied.find("rollback-unverified") != std::string::npos,
              "goal-aware TOST: unverified rollback never adopts");
    }

    /* ---------------- Determinism ---------------- */
    {
        const Dataset d = calibrated_stream(500, 0xABCDEFULL);
        const CalibrationReport a = evaluate_calibration(d.scores, d.labels, 15);
        const CalibrationReport b = evaluate_calibration(d.scores, d.labels, 15);
        const SelectiveReport s1 = risk_coverage_curve(d.scores, d.labels, 10);
        const SelectiveReport s2 = risk_coverage_curve(d.scores, d.labels, 10);
        check(bits(a.ece) == bits(b.ece) && bits(a.mce) == bits(b.mce) &&
                  bits(a.brier) == bits(b.brier),
              "calibration is bit-identical across runs");
        check(bits(s1.curve.back().risk) == bits(s2.curve.back().risk),
              "risk-coverage is bit-identical across runs");
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
