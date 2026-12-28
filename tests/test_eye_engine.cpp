/*
 * Lane W2-EYE - characterisation of the Eye metrology (src/metrology/
 * eye_engine.cpp) and of the 7 permanent G0 anti-regression ratchets
 * (src/metrology/gan_gsn_ratchets.cpp).
 *
 * Anti-smokescreen Rule 1: every metric is first proven to be a real function
 * of its input - two clearly different inputs must move it in the expected
 * direction - and the SAME predicate is then applied to a deliberately
 * constant "fake" implementation, which it must reject.  A metric that does
 * not move when its input changes is FAKE and is rejected here, including the
 * historical "Eye" whose 32 cells all counted files in src/.
 *
 * Build (the Makefile TEST_BINS registration is pending; the pattern rule
 * already builds any tests/test_<name>.cpp):
 *   make BUILD_DIR=build/w2_eye -j1 build/w2_eye/test_eye_engine
 */

#include "cyber/assurance.hpp"
#include "cyber/core.hpp"
#include "cyber/metrology.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = "") {
    if (cond) {
        ++g_pass;
        std::cout << "[PASS] " << name;
    } else {
        ++g_fail;
        std::cerr << "[FAIL] " << name;
    }
    if (!detail.empty()) std::cout << " (" << detail << ")";
    std::cout << '\n';
}

uint64_t rng_next(uint64_t& st) noexcept {
    uint64_t z = (st += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double rng_unit(uint64_t& st) noexcept {
    return static_cast<double>(rng_next(st) >> 11) * (1.0 / 9007199254740992.0);
}

uint64_t bits(double x) noexcept {
    return std::bit_cast<uint64_t>(x);
}

struct Dataset {
    std::vector<double>  scores;
    std::vector<uint8_t> labels;
};

/* Calibrated stream: score is the true P(finding) and the label is drawn
 * Bernoulli(score), so the score is honest, informative and exchangeable. */
Dataset calibrated_stream(size_t n, uint64_t seed) {
    Dataset d;
    uint64_t st = seed;
    d.scores.reserve(n);
    d.labels.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const double p = rng_unit(st);
        d.scores.push_back(p);
        d.labels.push_back(rng_unit(st) < p ? 1 : 0);
    }
    return d;
}

/* Miscalibrated set: every score claims 0.9 while only 10 % are positives. */
Dataset miscalibrated_stream(size_t n) {
    Dataset d;
    d.scores.assign(n, 0.9);
    d.labels.assign(n, 0);
    for (size_t i = 0; i < n; i += 10) d.labels[i] = 1;
    return d;
}

/* =========================================================================
 * A. Eye cell coverage matrix - the "32 identical cells" anti-pattern.
 * ========================================================================= */
void test_eye_cell_matrix() {
    using namespace cyber::metrology;
    const std::vector<std::string> layers = {"L0", "L1"};
    const std::vector<std::string> families = {"accuracy", "latency", "memory"};
    EyeEngine eye(layers, families);
    check(eye.total_cells() == 6, "Eye builds one cell per layer x family",
          "cells=" + std::to_string(eye.total_cells()));

    double v = 10.0;
    size_t recorded = 0;
    for (const auto& l : layers) {
        for (const auto& f : families) {
            MetricRow row;
            row.metric = l + "." + f;
            row.stat = v;
            row.n = 7;
            row.verdict = "OK";
            if (eye.record_metric(l, f, row)) ++recorded;
            v += 5.0;
        }
    }

    /* The anti-smokescreen predicate: the number of distinct measured values
     * must equal the number of cells.  One shared value for every cell is
     * exactly the old fake Eye and collapses this to 1. */
    auto distinct_values = [](const std::vector<EyeCell>& cells) {
        std::set<double> s;
        for (const auto& c : cells) s.insert(c.row.stat);
        return s.size();
    };
    check(recorded == 6 && distinct_values(eye.cells()) == 6,
          "every Eye cell carries its own measured value",
          "distinct=" + std::to_string(distinct_values(eye.cells())) + "/6");
    check(eye.cells()[0].row.metric == "L0.accuracy" &&
              eye.cells()[5].row.metric == "L1.memory",
          "cell metric names are per-cell, not a shared constant");

    /* Fake engine: the same cell interface but one constant for every cell. */
    auto fake_cells = [&]() {
        std::vector<EyeCell> out;
        for (size_t i = 0; i < 6; ++i) {
            EyeCell c;
            c.row.stat = 1.0;
            out.push_back(c);
        }
        return out;
    };
    check(distinct_values(fake_cells()) != 6,
          "constant fake cell matrix is rejected by the same predicate",
          "distinct=" + std::to_string(distinct_values(fake_cells())));

    MetricRow unknown;
    unknown.verdict = "OK";
    check(!eye.record_metric("L9", "nope", unknown), "an unknown cell is refused");

    MetricRow stale;
    stale.verdict = "OK";
    const bool stale_accepted = eye.record_metric("L0", "accuracy", stale, "old-git-rev");
    check(!stale_accepted && eye.cells()[0].row.verdict == "NODATA:stale-binary",
          "a stale collector revision is typed NODATA, never LIVE",
          eye.cells()[0].row.verdict);
}

/* =========================================================================
 * B. NODATA accounting must move with the input.
 * ========================================================================= */
void test_eye_nodata_accounting() {
    using namespace cyber::metrology;
    EyeEngine eye({"L"}, {"a", "b", "c"});
    const size_t missing = eye.unscheduled_nodata_count();
    check(missing == 3 && !eye.can_converge(),
          "unproduced cells are counted as unscheduled NODATA",
          "count=" + std::to_string(missing));

    const auto minted = eye.mint_nodata_repair_tasks();
    check(minted.size() == 3 && eye.unscheduled_nodata_count() == 0 && eye.can_converge(),
          "minting repair tasks closes the unscheduled NODATA count",
          "minted=" + std::to_string(minted.size()));
    check(eye.mint_nodata_repair_tasks().empty(),
          "minting is idempotent (no duplicate repair tasks)");

    /* A fake mint that does nothing leaves the count unchanged; the same
     * "count must drop" predicate rejects it. */
    auto fake_mint = [](size_t before) { return before; };
    check(!(fake_mint(missing) < missing),
          "no-op fake mint is rejected by the count-drop predicate");

    EyeEngine e2({"L"}, {"a", "b"});
    MetricRow live;
    live.verdict = "OK";
    live.stat = 1.5;
    e2.record_metric("L", "a", live);
    check(e2.unscheduled_nodata_count() == 1,
          "a live producer removes exactly its own cell from the NODATA count",
          "count=" + std::to_string(e2.unscheduled_nodata_count()));

    MetricRow nodata;
    nodata.verdict = "NODATA:rapl-unprivileged";
    e2.record_metric("L", "b", nodata);
    const auto tasks = e2.mint_nodata_repair_tasks();
    bool has_rapl_kind = false;
    for (const auto& t : tasks) {
        if (t.kind == "RAPL_UNPRIVILEGED") has_rapl_kind = true;
    }
    check(has_rapl_kind, "repair task kind follows the cell's typed verdict");
}

/* =========================================================================
 * C. Isotonic calibration map.
 * ========================================================================= */
void test_isotonic_map() {
    using namespace cyber::metrology;
    std::vector<double> scores;
    for (int i = 0; i < 10; ++i) scores.push_back(0.05 + 0.1 * static_cast<double>(i));
    const std::vector<uint8_t> ascending = {0, 0, 0, 0, 0, 1, 1, 1, 1, 1};
    const std::vector<uint8_t> descending = {1, 1, 1, 1, 1, 0, 0, 0, 0, 0};

    const IsotonicMap up = fit_isotonic(scores, ascending);
    const IsotonicMap down = fit_isotonic(scores, descending);

    /* The predicate: a high score must be predicted above a low score by a
     * clear margin. */
    auto rises = [](const std::function<double(double)>& fn) { return fn(0.9) - fn(0.1) > 0.3; };

    check(rises([&](double s) { return up.predict(s); }),
          "isotonic map rises when the labels rise with the score");

    const std::function<double(double)> fake = [](double) { return 0.5; };
    check(!rises(fake), "constant fake isotonic map is rejected by the same predicate");

    /* Isotonic regression is monotone non-decreasing by construction: a
     * reversed signal is pooled to its mean, never turned into a decreasing
     * map.  That is the honest characterisation of this metric. */
    bool pooled_flat = down.valid;
    for (size_t i = 1; i < down.value.size(); ++i) {
        if (down.value[i] != down.value[0]) pooled_flat = false;
    }
    check(pooled_flat && std::abs(down.predict(0.1) - 0.5) < 1e-12,
          "reversed labels are pooled to the mean (the map never decreases)",
          "value=" + std::to_string(down.predict(0.5)));

    /* A clearly different dataset must move the map: all-negative vs
     * all-positive labels pin it to 0 and 1 respectively. */
    const IsotonicMap all_neg = fit_isotonic(scores, std::vector<uint8_t>(scores.size(), 0));
    const IsotonicMap all_pos = fit_isotonic(scores, std::vector<uint8_t>(scores.size(), 1));
    auto pinned = [](const IsotonicMap& m, double expected) {
        return m.valid && std::abs(m.predict(0.5) - expected) < 1e-12;
    };
    check(pinned(all_neg, 0.0) && pinned(all_pos, 1.0),
          "all-negative vs all-positive labels pin the map to 0 and 1");

    bool monotone = true;
    for (size_t i = 1; i < up.value.size(); ++i) {
        if (up.value[i] < up.value[i - 1]) monotone = false;
    }
    check(up.valid && monotone, "fitted isotonic values are nondecreasing");

    check(std::isnan(IsotonicMap{}.predict(0.5)),
          "an unfitted map is typed NODATA (NaN), never a guess");
    check(!fit_isotonic({0.1, 0.2}, {1}).valid,
          "a size-mismatched dataset is refused instead of silently truncated");
}

/* =========================================================================
 * D. Calibration (ECE / MCE / Brier) and the probability gate.
 * ========================================================================= */
void test_calibration_metrics() {
    using namespace cyber::metrology;
    const Dataset good = calibrated_stream(2000, 0xC0FFEEULL);
    const Dataset bad = miscalibrated_stream(1000);

    const CalibrationReport rg = evaluate_calibration(good.scores, good.labels, 15);
    const CalibrationReport rb = evaluate_calibration(bad.scores, bad.labels, 15);

    auto worse = [](double good_v, double bad_v) { return bad_v > good_v + 0.05; };
    auto real = [&](int which) { return which == 0 ? rg.ece : rb.ece; };
    auto fake = [](int) { return 0.0; };

    check(worse(real(0), real(1)) && worse(rg.mce, rb.mce) && worse(rg.brier, rb.brier),
          "ECE, MCE and Brier are worse for the miscalibrated set",
          "ece " + std::to_string(rg.ece) + " -> " + std::to_string(rb.ece));

    /* The reliability table and the headline ECE must be the same
     * measurement: the bin-weighted table gaps reconstruct ECE exactly. */
    double reconstructed = 0.0;
    for (const auto& bin : rb.table) {
        reconstructed += (static_cast<double>(bin.n) / static_cast<double>(rb.n)) * bin.gap;
    }
    check(std::abs(reconstructed - rb.ece) < 1e-12,
          "ECE equals the bin-weighted reliability-table gaps");
    check(!worse(fake(0), fake(1)),
          "constant fake ECE is rejected by the same predicate");

    check(rg.usable_as_probability && rg.verdict == "CALIBRATED",
          "the gate accepts the calibrated set", rg.verdict);
    check(!rb.usable_as_probability && rb.verdict.rfind("NODATA", 0) == 0,
          "the gate refuses the miscalibrated set with a typed NODATA", rb.verdict);

    const CalibrationReport invalid = evaluate_calibration({0.5}, {}, 10);
    check(!invalid.valid && invalid.verdict == "NODATA:no-data" && std::isnan(invalid.ece),
          "invalid input is typed NODATA with a NaN metric, never a zero");

    /* Determinism: identical inputs give bit-identical metrics. */
    const CalibrationReport rg2 = evaluate_calibration(good.scores, good.labels, 15);
    check(bits(rg.ece) == bits(rg2.ece) && bits(rg.mce) == bits(rg2.mce) &&
              bits(rg.brier) == bits(rg2.brier),
          "calibration metrics are bit-identical across runs");
}

/* =========================================================================
 * E. Split conformal prediction.
 * ========================================================================= */
void test_conformal() {
    using namespace cyber::metrology;
    const Dataset cal = calibrated_stream(1000, 0x1111ULL);
    const Dataset test = calibrated_stream(1000, 0x2222ULL);

    const ConformalReport r50 =
        evaluate_conformal(cal.scores, cal.labels, test.scores, test.labels, 0.50);
    const ConformalReport r01 =
        evaluate_conformal(cal.scores, cal.labels, test.scores, test.labels, 0.01);

    /* Smaller alpha demands more coverage, so sets grow and coverage rises:
     * the metric is a real function of alpha. */
    auto alpha_moves = [](const ConformalReport& wide, const ConformalReport& narrow) {
        return wide.mean_set_size > narrow.mean_set_size &&
               wide.empirical_coverage >= narrow.empirical_coverage;
    };
    check(alpha_moves(r01, r50),
          "smaller alpha widens the conformal sets",
          "set " + std::to_string(r50.mean_set_size) + " -> " + std::to_string(r01.mean_set_size));

    auto fake_size = [](int) { return 1.0; };
    check(!(fake_size(1) > fake_size(0)),
          "constant fake set size is rejected by the same predicate");

    /* Uninformative scores (all 0.5) force doubletons for every point. */
    std::vector<double> flat(400, 0.5);
    std::vector<uint8_t> alternating(400);
    for (size_t i = 0; i < alternating.size(); ++i) alternating[i] = static_cast<uint8_t>(i % 2);
    const ConformalReport rflat =
        evaluate_conformal(flat, alternating, flat, alternating, 0.1);
    check(rflat.mean_set_size > r50.mean_set_size + 0.1,
          "uninformative scores produce larger sets than informative ones",
          "flat=" + std::to_string(rflat.mean_set_size) +
              " informative=" + std::to_string(r50.mean_set_size));
    check(rflat.doubleton_sets == rflat.test_n && r50.doubleton_sets < r50.test_n,
          "set-type counts follow the data (all doubletons when uninformative)",
          "flat=" + std::to_string(rflat.doubleton_sets) + "/" +
              std::to_string(rflat.test_n) + " informative=" +
              std::to_string(r50.doubleton_sets) + "/" + std::to_string(r50.test_n));

    const ConformalReport bad_alpha =
        evaluate_conformal(cal.scores, cal.labels, test.scores, test.labels, 1.5);
    check(!bad_alpha.valid && bad_alpha.verdict == "NODATA:invalid-alpha",
          "an out-of-range alpha is typed NODATA, never silently clamped");

    const ConformalReport r50b =
        evaluate_conformal(cal.scores, cal.labels, test.scores, test.labels, 0.50);
    check(bits(r50.empirical_coverage) == bits(r50b.empirical_coverage),
          "conformal coverage is bit-identical across runs");
}

/* =========================================================================
 * F. Risk-coverage curve.
 * ========================================================================= */
void test_risk_coverage() {
    using namespace cyber::metrology;
    const Dataset useful = calibrated_stream(2000, 0x3333ULL);
    const SelectiveReport rc = risk_coverage_curve(useful.scores, useful.labels, 11, 0.6);

    check(rc.valid && rc.curve.size() == 11,
          "risk-coverage curve has the requested number of points");
    check(rc.curve.back().risk < rc.curve.front().risk - 0.1,
          "risk falls as coverage falls for a useful score",
          "risk " + std::to_string(rc.curve.front().risk) + " -> " +
              std::to_string(rc.curve.back().risk));

    bool kept_monotone = true;
    for (size_t i = 1; i < rc.curve.size(); ++i) {
        if (rc.curve[i].kept > rc.curve[i - 1].kept) kept_monotone = false;
    }
    check(kept_monotone, "kept count never increases as coverage falls");

    /* Useless score (constant 0.5) with exactly balanced labels: at full and
     * half coverage the risk is exactly 0.5, so it does not improve. */
    std::vector<double> flat(2000, 0.5);
    std::vector<uint8_t> alternating(2000);
    for (size_t i = 0; i < alternating.size(); ++i) alternating[i] = static_cast<uint8_t>(i % 2);
    const SelectiveReport rflat = risk_coverage_curve(flat, alternating, 11, 0.6);
    const double mid_risk = rflat.curve[5].risk; // coverage 0.5
    check(std::abs(rflat.curve.front().risk - 0.5) < 1e-12 &&
              std::abs(mid_risk - 0.5) < 1e-12,
          "risk is exactly 0.5 for a useless score (no fake improvement)",
          "full=" + std::to_string(rflat.curve.front().risk) +
              " half=" + std::to_string(mid_risk));

    auto fake_risk = [](int) { return 0.5; };
    check(!(fake_risk(1) < fake_risk(0) - 0.1),
          "constant fake risk curve is rejected by the same predicate");
}

/* =========================================================================
 * G. Selective decision policy.
 * ========================================================================= */
void test_selective_decision() {
    using namespace cyber::metrology;
    const SelectiveDecision hi = selective_decision(0.95, 0.6);
    const SelectiveDecision lo = selective_decision(0.05, 0.6);
    const SelectiveDecision mid = selective_decision(0.55, 0.6);

    check(hi.verdict == "FINDING:positive" && lo.verdict == "FINDING:negative" &&
              mid.verdict == "NODATA:abstain",
          "the policy yields three distinct typed outcomes",
          hi.verdict + " | " + mid.verdict + " | " + lo.verdict);
    check(hi.verdict != lo.verdict, "the decision is a function of the probability");

    auto fake_abstain = [](double) {
        SelectiveDecision d;
        d.abstain = true;
        d.label = -1;
        d.verdict = "NODATA:abstain";
        return d;
    };
    check(!(!fake_abstain(0.95).abstain && fake_abstain(0.95).label == 1),
          "constant fake abstain policy is rejected by the same predicate");
    check(selective_decision(0.5, 0.6).abstain,
          "0.5 is maximally ambiguous and abstains");
    check(selective_decision(std::nan(""), 0.6).verdict == "NODATA:invalid-probability",
          "a NaN probability is typed NODATA");
}

/* =========================================================================
 * H. Eye calibration gate (fit_calibration / calibrated_probability).
 * ========================================================================= */
void test_eye_calibration_gate() {
    using namespace cyber::metrology;
    EyeEngine eye({"L"}, {"F"});
    check(std::isnan(eye.calibrated_probability(0.9)),
          "an unfitted Eye is typed NODATA (NaN)");

    const Dataset cal = calibrated_stream(1000, 0x4444ULL);
    const Dataset hold = calibrated_stream(500, 0x5555ULL);
    check(eye.fit_calibration(cal.scores, cal.labels, hold.scores, hold.labels),
          "well-calibrated held-out data passes the gate",
          eye.calibration_report().verdict);

    auto separates = [](const std::function<double(double)>& fn) {
        return fn(0.95) - fn(0.05) > 0.3;
    };
    check(separates([&](double s) { return eye.calibrated_probability(s); }),
          "calibrated probability is monotone in the score");
    const std::function<double(double)> fake = [](double) { return 0.5; };
    check(!separates(fake),
          "constant fake calibrated probability is rejected by the same predicate");

    EyeEngine bad({"L"}, {"F"});
    const Dataset bad_hold = miscalibrated_stream(500);
    check(!bad.fit_calibration(cal.scores, cal.labels, bad_hold.scores, bad_hold.labels) &&
              bad.calibration_report().verdict.rfind("NODATA", 0) == 0 &&
              std::isnan(bad.calibrated_probability(0.5)),
          "miscalibrated held-out data is refused with typed NODATA",
          bad.calibration_report().verdict);
}

/* =========================================================================
 * I. The 7 permanent G0 ratchets: monotone metric, typed refusal.
 * ========================================================================= */
struct RatchetObs {
    double      badness = 0.0;
    bool        passed = false;
    std::string status;
    std::string detail;
};

RatchetObs observe(const cyber::assurance::RatchetResult& r) {
    return RatchetObs{r.measured_value, r.passed, r.status, r.detail};
}

/* The ratchet contract: a worsening step must be REFUSED with a typed
 * non-GREEN status, the ratchet must have reacted (badness up or GREEN lost),
 * and a worse metric must never be silently accepted as GREEN. */
bool ratchet_refuses(const RatchetObs& clean, const RatchetObs& worse) {
    const bool reacted = (worse.badness > clean.badness) || (clean.passed && !worse.passed);
    const bool typed_refusal =
        !worse.passed && (worse.status == "RED" || worse.status.rfind("NODATA", 0) == 0);
    const bool not_silently_accepted = !(worse.passed && worse.badness > clean.badness);
    return reacted && typed_refusal && not_silently_accepted;
}

void test_gsn_ratchets() {
    using namespace cyber::assurance;

    /* Sanity: the contract accepts a real refusal and rejects a constant
     * fake ratchet that reports GREEN forever. */
    const RatchetObs real_clean{0.0, true, "GREEN", "ok"};
    const RatchetObs real_worse{2.0, false, "RED", "violation"};
    auto fake_ratchet = [](int) { return RatchetObs{0.0, true, "GREEN", "fake"}; };
    check(ratchet_refuses(real_clean, real_worse),
          "the ratchet contract accepts a typed refusal");
    check(!ratchet_refuses(fake_ratchet(0), fake_ratchet(1)),
          "constant fake ratchet is rejected by the same contract");

    /* Each real ratchet: clean input vs a seeded defect. */
    struct Pair {
        const char* name;
        RatchetObs  clean;
        RatchetObs  worse;
    };
    std::vector<Pair> pairs;

    pairs.push_back({"ZERO_REGEX_KG",
                     observe(G0RatchetSuite::check_zero_regex_kg({"int x = 0;"})),
                     observe(G0RatchetSuite::check_zero_regex_kg(
                         {"#include <regex>\nstd::regex re;"}))});
    pairs.push_back({"ZERO_FAKE_WO_STUBS",
                     observe(G0RatchetSuite::check_zero_fake_wo_stubs({"bool f() { return g(); }"})),
                     observe(G0RatchetSuite::check_zero_fake_wo_stubs(
                         {"return true; // fake stub"}))});
    pairs.push_back({"ZERO_BANNED_DEFAULTS",
                     observe(G0RatchetSuite::check_zero_banned_defaults({"-fno-fast-math"})),
                     observe(G0RatchetSuite::check_zero_banned_defaults({"-ffast-math"}))});
    pairs.push_back({"GUI_PURE_SOFTWARE_CLEAN",
                     observe(G0RatchetSuite::check_gui_pure_software_clean({"// software blit"})),
                     observe(G0RatchetSuite::check_gui_pure_software_clean(
                         {"vkCreateInstance(&ci, 0, &inst);"}))});
    pairs.push_back({"REWARD_EYE_NODATA",
                     observe(G0RatchetSuite::check_reward_eye_nodata(
                         {{"cell.ok", "OK", 1.0, true, true}})),
                     observe(G0RatchetSuite::check_reward_eye_nodata(
                         {{"cell.bad", "NODATA:missing", 0.0, true, false}}))});

    /* Harness sprawl: two planted fixtures of different size, same cap. */
    {
        namespace fs = std::filesystem;
        std::error_code ec;
        const fs::path small = fs::temp_directory_path(ec) / "cyber_eye_sprawl_small";
        const fs::path big = fs::temp_directory_path(ec) / "cyber_eye_sprawl_big";
        fs::remove_all(small, ec);
        fs::remove_all(big, ec);
        fs::create_directories(small, ec);
        fs::create_directories(big, ec);
        for (int i = 0; i < 5; ++i) std::ofstream(small / ("f" + std::to_string(i))) << "x";
        for (int i = 0; i < 17; ++i) std::ofstream(big / ("f" + std::to_string(i))) << "x";
        pairs.push_back({"HARNESS_FILE_SPRAWL",
                         observe(G0RatchetSuite::check_harness_file_sprawl(small.string(), 10)),
                         observe(G0RatchetSuite::check_harness_file_sprawl(big.string(), 10))});
        fs::remove_all(small, ec);
        fs::remove_all(big, ec);
    }

    for (const auto& p : pairs) {
        check(ratchet_refuses(p.clean, p.worse),
              (std::string("ratchet refuses a worsening step: ") + p.name).c_str(),
              "clean=" + p.clean.status + "(" + p.clean.detail + ") worse=" + p.worse.status +
                  "(" + p.worse.detail + ")");
        check(p.worse.detail.rfind("NODATA", 0) != 0 || p.worse.status == "NODATA",
              (std::string("refusal is typed, not a silent GREEN: ") + p.name).c_str());
    }

    /* Monotone sequence: badness never decreases as more violations arrive. */
    {
        const std::vector<std::vector<EyeCellAuditSample>> ladder = {
            {{"c0", "OK", 1.0, true, true}},
            {{"c0", "OK", 1.0, true, true}, {"c1", "NODATA:a", 0.0, true, false}},
            {{"c0", "OK", 1.0, true, true}, {"c1", "NODATA:a", 0.0, true, false},
             {"c2", "NODATA:b", 0.0, true, false}},
        };
        double prev = -1.0;
        bool monotone = true;
        bool refused_once_red = true;
        for (const auto& samples : ladder) {
            const RatchetObs o = observe(G0RatchetSuite::check_reward_eye_nodata(samples));
            if (prev >= 0.0 && o.badness < prev) monotone = false;
            if (prev > 0.0 && o.passed) refused_once_red = false;
            prev = o.badness;
        }
        check(monotone && refused_once_red,
              "ratchet badness is monotone across accepted steps and never goes slack",
              "final_badness=" + std::to_string(prev));
    }

    /* Quadratic scaling ratchet. Timing-based, so a noisy host is a typed
     * NODATA rather than a false verdict. */
    {
        volatile uint64_t sink = 0;
        auto nlogn = [&sink](size_t n) {
            std::vector<uint32_t> data(n);
            for (size_t i = 0; i < n; ++i) data[i] = static_cast<uint32_t>(i * 2654435761u);
            std::stable_sort(data.begin(), data.end());
            sink ^= data[n / 2];
        };
        auto quad = [&sink](size_t n) {
            uint64_t acc = 0;
            for (size_t i = 0; i < n; ++i) {
                for (size_t j = 0; j < n; ++j) acc += (i ^ j) & 7u;
            }
            sink ^= acc;
        };
        const RatchetObs q_clean = observe(G0RatchetSuite::check_no_quadratic_regression(nlogn, 1.25));
        const RatchetObs q_worse = observe(G0RatchetSuite::check_no_quadratic_regression(quad, 1.25));
        if (q_clean.status == "NODATA" || q_worse.status == "NODATA") {
            std::cout << "[NODATA] NO_QUADRATIC_REGRESSION (noisy host): clean="
                      << q_clean.detail << " worse=" << q_worse.detail << "\n";
        } else {
            check(ratchet_refuses(q_clean, q_worse),
                  "ratchet refuses a quadratic regression",
                  "clean=" + q_clean.detail + " worse=" + q_worse.detail);
        }
    }
}

} // namespace

int main() {
    test_eye_cell_matrix();
    test_eye_nodata_accounting();
    test_isotonic_map();
    test_calibration_metrics();
    test_conformal();
    test_risk_coverage();
    test_selective_decision();
    test_eye_calibration_gate();
    test_gsn_ratchets();

    std::cout << "\n=== Eye/ratchet characterisation summary ===\n"
              << "Checks passed: " << g_pass << "\n"
              << "Checks failed: " << g_fail << "\n";
    return g_fail == 0 ? 0 : 1;
}
