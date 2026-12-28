/*
 * Plan 30 F04 / REQ-30-16: paired TOST gate, Holm family control, and the
 * CW_NO_SYNTHETIC_TOST_FALLBACK + PmuScope typed-absence paths.
 */

#include "cyber/tost_pmu.hpp"

#include "cyber/pmu_feedback.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

using cyber::metrology::AxisSamples;
using cyber::metrology::TostGateReport;
using cyber::metrology::TostMeasurementContext;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
    }
}

AxisSamples arm(std::string name, std::vector<double> baseline,
                std::vector<double> candidate, double mde, bool higher_is_better = true) {
    AxisSamples ax;
    ax.axis_name        = std::move(name);
    ax.baseline         = std::move(baseline);
    ax.candidate        = std::move(candidate);
    ax.mde              = mde;
    ax.higher_is_better = higher_is_better;
    ax.is_target_axis   = true;
    return ax;
}

std::vector<double> repeat(double value, std::size_t n) {
    return std::vector<double>(n, value);
}

/* ---------------- (a) real CI / p-values / verdicts ---------------- */

void test_improved_arm_passes() {
    const AxisSamples ax = arm("throughput", repeat(100.0, 20), repeat(110.0, 20), 5.0);
    const TostGateReport report = cyber::metrology::evaluate_tost_gate({ax});

    check(report.verdict == "PASS", "improved arm -> PASS (got " + report.verdict + ")");
    check(report.axes.size() == 1, "one hypothesis reported");
    const auto& r = report.axes.front();
    check(r.verdict == "PASS", "axis verdict PASS");
    check(r.pairs == 20, "pairs counted from the samples");
    check(r.mean_delta == 10.0, "oriented improvement is the measured delta");
    check(r.ci_lo > 0.0 && r.ci_hi >= r.ci_lo, "paired-t CI is strictly clear of 0");
    check(r.p_value < 0.05, "improvement p-value is real and significant");
    check(r.p_holm < 0.05, "single-hypothesis Holm equals the raw p");

    /* The CI and TOST p come from the shared exact paired t test. */
    const auto direct = cyber::stats::tost_paired(ax.baseline.data(), ax.candidate.data(),
                                                 ax.baseline.size(), ax.mde, 0.05);
    check(direct.valid, "shared paired TOST is valid on the fixture");
    check(std::abs(r.p_tost - std::max(direct.p_lower, direct.p_upper)) <= 1e-12,
          "gate p_tost is the shared exact paired test");

    /* Lower-is-better orientation must flip the same evidence, not the verdict. */
    const AxisSamples faster = arm("latency_ns", repeat(110.0, 20), repeat(100.0, 20),
                                   5.0, /*higher_is_better=*/false);
    const TostGateReport lower = cyber::metrology::evaluate_tost_gate({faster});
    check(lower.verdict == "PASS" && lower.axes.front().mean_delta == 10.0,
          "lower-is-better improvement passes with a positive oriented delta");
}

void test_tied_and_regressed_fail() {
    const AxisSamples tied =
        arm("tied", repeat(100.0, 20), repeat(100.0, 20), 5.0);
    const TostGateReport tied_report = cyber::metrology::evaluate_tost_gate({tied});
    check(tied_report.verdict == "FAIL", "tied arm -> FAIL");
    check(tied_report.axes.front().verdict == "FAIL:tied", "tied reason is typed");
    check(!(tied_report.axes.front().mean_delta >= 5.0), "tied arm is below MDE");

    const AxisSamples regressed =
        arm("regressed", repeat(100.0, 20), repeat(90.0, 20), 5.0);
    const TostGateReport reg_report = cyber::metrology::evaluate_tost_gate({regressed});
    check(reg_report.verdict == "FAIL", "regressed arm -> FAIL");
    check(reg_report.axes.front().verdict == "FAIL:regressed", "regressed reason is typed");
    check(reg_report.axes.front().mean_delta < 0.0, "regression has a negative delta");
}

void test_high_variance_too_few_samples_is_nodata() {
    /* 4 pairs with a huge spread: no power, so no PASS. */
    const AxisSamples few = arm("noisy", {10.0, 100.0, 10.0, 100.0},
                                {100.0, 10.0, 100.0, 10.0}, 5.0);
    const TostGateReport few_report = cyber::metrology::evaluate_tost_gate({few});
    check(few_report.axes.front().verdict == "NODATA:insufficient-power",
          "few noisy pairs -> NODATA:insufficient-power");
    check(few_report.verdict == "NODATA:insufficient-power",
          "family verdict is the typed NODATA, not PASS");

    /* Enough pairs but the achievable MDE is far above the declared one. */
    std::vector<double> base(20, 100.0);
    std::vector<double> cand(20, 100.0);
    for (std::size_t i = 0; i < cand.size(); ++i) cand[i] += (i % 2 == 0) ? 50.0 : -50.0;
    const AxisSamples noisy = arm("noisy20", base, cand, 5.0);
    const TostGateReport noisy_report = cyber::metrology::evaluate_tost_gate({noisy});
    check(noisy_report.axes.front().verdict == "NODATA:insufficient-power",
          "high variance with 20 pairs is still underpowered for the declared MDE");
}

void test_holm_family_control() {
    /* Five hypotheses: the smallest raw p is significant on its own but the
     * family-corrected p is not. */
    const std::vector<double> raw = {0.02, 0.2, 0.3, 0.4, 0.5};
    const std::vector<double> adjusted = cyber::metrology::holm_adjust(raw);
    check(raw[0] < 0.05, "rank-0 raw p is significant alone");
    check(adjusted[0] >= 0.05, "rank-0 p is rejected after Holm correction");
    check(std::abs(adjusted[0] - 0.10) < 1e-12, "Holm multiplies by the family size");

    /* Control: a genuinely strong hypothesis survives the same family. */
    const std::vector<double> strong = cyber::metrology::holm_adjust(
        {0.001, 0.2, 0.3, 0.4, 0.5});
    check(strong[0] < 0.05, "a strong hypothesis survives Holm");

    /* The gate applies that same adjustment to its family. */
    std::vector<AxisSamples> family;
    family.push_back(arm("improved", repeat(100.0, 20), repeat(110.0, 20), 5.0));
    family.push_back(arm("tied1", repeat(50.0, 20), repeat(50.0, 20), 5.0));
    family.push_back(arm("tied2", repeat(60.0, 20), repeat(60.0, 20), 5.0));
    family.push_back(arm("worse", repeat(70.0, 20), repeat(60.0, 20), 5.0));
    family.push_back(arm("tied3", repeat(80.0, 20), repeat(80.0, 20), 5.0));
    const TostGateReport report = cyber::metrology::evaluate_tost_gate(family);
    std::vector<double> raws;
    for (const auto& r : report.axes) raws.push_back(r.p_value);
    const std::vector<double> family_adjusted = cyber::metrology::holm_adjust(raws);
    bool consistent = report.axes.size() == family_adjusted.size();
    for (std::size_t i = 0; consistent && i < report.axes.size(); ++i) {
        consistent = std::abs(report.axes[i].p_holm - family_adjusted[i]) <= 1e-12;
    }
    check(consistent, "gate p_holm is the Holm adjustment of the family's raw p-values");
    for (const auto& r : report.axes) {
        if (r.verdict == "PASS") check(r.p_holm < 0.05, "PASS requires Holm significance");
    }
}

/* ---------------- (b) no synthetic TOST fallback ---------------- */

void test_no_synthetic_fallback() {
    const AxisSamples good = arm("throughput", repeat(100.0, 20), repeat(110.0, 20), 5.0);

    TostMeasurementContext unavailable;
    unavailable.source     = TostMeasurementContext::Source::Unavailable;
    unavailable.pmu_status = "NODATA:no-measurement";
    const TostGateReport no_data =
        cyber::metrology::evaluate_tost_gate({good}, unavailable);
    check(no_data.verdict == "NODATA:no-measurement",
          "no measurement -> NODATA:no-measurement");
    check(no_data.axes.empty(), "no axis is graded without a measurement");
    check(!no_data.pmu_cycles.has_value(), "no cycle value is invented");
    check(std::find(no_data.cutwire_proofs.begin(), no_data.cutwire_proofs.end(),
                    "CW_NO_SYNTHETIC_TOST_FALLBACK") != no_data.cutwire_proofs.end(),
          "CW_NO_SYNTHETIC_TOST_FALLBACK is recorded");

    const TostGateReport empty = cyber::metrology::evaluate_tost_gate({});
    check(empty.verdict == "NODATA:no-measurement", "no axes -> NODATA:no-measurement");

    AxisSamples empty_arm = good;
    empty_arm.candidate.clear();
    const TostGateReport partial = cyber::metrology::evaluate_tost_gate({empty_arm});
    check(partial.verdict == "NODATA:no-measurement",
          "an arm with an empty side is a typed absence");
    check(partial.axes.front().verdict == "NODATA:no-measurement",
          "the empty arm is never graded PASS");

    /* The production dial has the same rule: empty samples must not become a
     * fabricated non-inferiority (the old path adopted a 0.0 mean delta). */
    const auto decision = cyber::metrology::evaluate_tost_dial(
        {empty_arm}, 1.0, 0.05, 42, 1000, true,
        cyber::metrology::GoalKind::Correctness);
    check(decision.verdict.rfind("NODATA:no-measurement", 0) == 0,
          "evaluate_tost_dial reports NODATA:no-measurement for empty samples (got " +
              decision.verdict + ")");
    check(decision.verdict != "ADOPTED", "empty samples are never adopted");
}

/* ---------------- (c) PmuScope-blocked host ---------------- */

void test_pmu_blocked_is_typed_absence() {
    const AxisSamples good = arm("throughput", repeat(100.0, 20), repeat(110.0, 20), 5.0);

    /* Inject a blocked context carrying a bogus 0: the gate must discard it. */
    TostMeasurementContext blocked;
    blocked.source     = TostMeasurementContext::Source::PmuBlocked;
    blocked.pmu_cycles = std::uint64_t{0};
    blocked.pmu_status = "NODATA:pmu-paranoid";
    const TostGateReport report = cyber::metrology::evaluate_tost_gate({good}, blocked);
    check(report.verdict == "NODATA:pmu-paranoid", "blocked PMU -> NODATA:pmu-paranoid");
    check(report.pmu_status == "NODATA:pmu-paranoid", "status is the typed reason");
    check(!report.pmu_cycles.has_value(), "a blocked PMU is never reported as 0 cycles");

    /* Real host: honour whatever the kernel actually allows. */
    const TostMeasurementContext host = cyber::metrology::probe_tost_measurement_context();
    if (host.source == TostMeasurementContext::Source::PmuBlocked) {
        check(host.pmu_status == "NODATA:pmu-paranoid",
              "blocked host probe reports NODATA:pmu-paranoid");
        check(!host.pmu_cycles.has_value(), "blocked host probe has no cycle value");
        const TostGateReport host_report =
            cyber::metrology::evaluate_tost_gate({good}, host);
        check(host_report.verdict == "NODATA:pmu-paranoid",
              "TOST on a blocked host emits NODATA:pmu-paranoid");
        check(!host_report.pmu_cycles.has_value(), "TOST never fabricates 0 cycles");
    } else {
        check(host.source == TostMeasurementContext::Source::Unavailable ||
                  host.pmu_cycles.has_value(),
              "a non-blocked probe either has cycles or is typed unavailable");
        const TostGateReport host_report =
            cyber::metrology::evaluate_tost_gate({good}, host);
        check(host_report.verdict == "PASS",
              "permitted host: measured arm still passes (got " + host_report.verdict + ")");
    }
}

/* ---------------- (d) PMU known-count validation ---------------- */

void test_pmu_known_count_validation() {
    using cyber::metrology::validate_pmu_known_count;

    auto v = validate_pmu_known_count(1000, 1000);
    std::printf("[pmu] exact status=%s rel=%.6f receipt=%s\n", v.status.c_str(),
                v.relative_error, v.receipt_sha256.c_str());
    check(v.validated && !v.quarantined && v.status == "OK:pmu-validated",
          "a counter matching the known count is validated");
    check(v.relative_error == 0.0, "an exact match has zero relative error");
    check(v.cutwire == "CW_PMU_UNVALIDATED", "the row answers CW_PMU_UNVALIDATED");
    check(v.receipt_sha256.size() == 64, "the receipt is a SHA-256 hex digest");

    v = validate_pmu_known_count(1000, 1020);
    check(v.validated && !v.quarantined,
          "exactly 2% disagreement is still within tolerance");
    v = validate_pmu_known_count(1000, 1021);
    check(!v.validated && v.quarantined &&
              v.status == "QUARANTINED:pmu-known-count-mismatch",
          "2.1% over-count is quarantined");
    v = validate_pmu_known_count(1000, 979);
    check(!v.validated && v.quarantined, "2.1% under-count is quarantined");

    v = validate_pmu_known_count(0, 0);
    check(!v.validated && !v.quarantined && v.status == "NODATA:pmu-no-known-count",
          "no known count is NODATA, never a vacuous pass");
    v = validate_pmu_known_count(1000, 0);
    check(!v.validated && v.quarantined, "a zero reading never passes a known count");
    check(!v.measured, "synthetic counts are not marked as a hardware measurement");

    const auto r1 = validate_pmu_known_count(1000, 1010);
    const auto r2 = validate_pmu_known_count(1000, 1010);
    const auto r3 = validate_pmu_known_count(1000, 990);
    check(!r1.receipt_sha256.empty() && r1.receipt_sha256 == r2.receipt_sha256,
          "the same counts yield the same receipt");
    check(r1.receipt_sha256 != r3.receipt_sha256,
          "different counts yield different receipts");

    /* Real host probe: a real within-tolerance counter, a quarantined one, or
     * typed NODATA - never a fabricated pass and never a 0 measurement. */
    const auto host = cyber::metrology::probe_pmu_known_count();
    std::printf("[pmu] host status=%s expected=%llu observed=%llu rel=%.6f measured=%d\n",
                host.status.c_str(),
                static_cast<unsigned long long>(host.expected),
                static_cast<unsigned long long>(host.observed), host.relative_error,
                host.measured ? 1 : 0);
    if (host.validated) {
        check(host.measured && host.expected > 0 &&
                  host.relative_error <= cyber::metrology::kPmuKnownCountTolerance,
              "a validated host counter is a real within-tolerance measurement");
    } else if (host.quarantined) {
        check(host.measured, "a quarantined host counter was still a real reading");
        check(host.status != "OK:pmu-validated",
              "a quarantined counter never claims validation");
    } else {
        check(!host.measured, "no counter means the row is not a measurement");
        check(host.status.rfind("NODATA:", 0) == 0, "absent counters are typed NODATA");
        check(host.observed == 0, "an absent counter carries no invented value");
    }

    /* RAPL: readable energy, or NODATA:rapl-unprivileged - never 0 J. */
    const auto rapl = cyber::metrology::probe_rapl_energy();
    std::printf("[pmu] rapl readable=%d energy_uj=%.3f status=%s\n", rapl.readable ? 1 : 0,
                rapl.energy_uj, rapl.status.c_str());
    check(rapl.receipt_sha256.size() == 64, "the RAPL probe carries a receipt SHA-256");
    if (rapl.readable) {
        check(rapl.status == "OK" && rapl.energy_uj >= 0.0,
              "a readable RAPL row carries real microjoules");
    } else {
        check(rapl.status == "NODATA:rapl-unprivileged",
              "unreadable RAPL is NODATA:rapl-unprivileged");
        check(rapl.energy_uj < 0.0, "unreadable RAPL is never a fabricated 0 J");
    }
}

/* ---------------- (e) TOST design power receipt ---------------- */

void test_tost_power_receipt() {
    using cyber::metrology::tost_power_receipt;

    /* n=12 with sd 20 cannot detect the declared MDE 5 at 80% power. */
    const auto weak = tost_power_receipt(12, 20.0, 5.0);
    std::printf("[power] weak status=%s detectable=%.4f power=%.4f receipt=%s\n",
                weak.status.c_str(), weak.detectable_mde, weak.power_at_mde,
                weak.receipt_sha256.c_str());
    check(!weak.admissible && weak.status == "NODATA:underpowered",
          "an underpowered design is typed NODATA:underpowered, never a pass");
    check(weak.cutwire == "CW_TOST_UNPOWERED", "the receipt answers CW_TOST_UNPOWERED");

    const auto strong = tost_power_receipt(200, 20.0, 5.0);
    check(strong.admissible && strong.status == "OK:powered",
          "n=200, sd=20 detects MDE 5 at 80% power");
    check(strong.power_at_mde >= 0.80,
          "an admissible design has at least the target power at its MDE");

    const double expected_mde = cyber::stats::mde_paired(200, 20.0, 0.05, 0.80);
    check(std::abs(strong.detectable_mde - expected_mde) <= 1e-12,
          "the detectable MDE is the shared mde_paired() value");

    /* Monotone in n, anti-monotone in sigma. */
    const auto more_pairs = tost_power_receipt(400, 20.0, 5.0);
    check(more_pairs.power_at_mde >= strong.power_at_mde,
          "more pairs never reduce the power at the same MDE");
    const auto noisier = tost_power_receipt(200, 40.0, 5.0);
    check(noisier.power_at_mde <= strong.power_at_mde,
          "a noisier arm never increases the power at the same MDE");

    /* Exactly at the detectable boundary is admissible (>= 0.80). */
    const auto boundary = tost_power_receipt(200, 20.0, expected_mde);
    check(boundary.admissible, "an MDE exactly at the detectable value is admissible");

    /* Invalid designs are typed, never a 0-power pass. */
    for (const auto& bad : {tost_power_receipt(1, 20.0, 5.0),
                            tost_power_receipt(20, -1.0, 5.0),
                            tost_power_receipt(20, 20.0, 0.0),
                            tost_power_receipt(20, 20.0, 5.0, 0.6),
                            tost_power_receipt(20, 20.0, 5.0, 0.05, 1.0)}) {
        check(!bad.admissible && bad.status == "NODATA:invalid-design",
              "an invalid power design is NODATA:invalid-design");
    }

    /* Zero observed variance is the exact degenerate limit (documented).
     * It is admissible, but only because a positive MDE is then detectable. */
    const auto zero_variance = tost_power_receipt(20, 0.0, 5.0);
    check(zero_variance.admissible && zero_variance.power_at_mde == 1.0 &&
              zero_variance.detectable_mde == 0.0,
          "zero variance is the exact degenerate limit, not an invented CI");

    /* Deterministic and bound to its inputs. */
    check(tost_power_receipt(200, 20.0, 5.0).receipt_sha256 == strong.receipt_sha256,
          "the same design yields the same power receipt");
    check(tost_power_receipt(201, 20.0, 5.0).receipt_sha256 != strong.receipt_sha256,
          "a different n yields a different power receipt");

    /* The gate attaches the receipt to its axis rows without changing the
     * verdict rule: a zero-variance improvement is powered, a noisy arm is not. */
    const AxisSamples improved = arm("improved", repeat(100.0, 20), repeat(110.0, 20), 5.0);
    const TostGateReport improved_report = cyber::metrology::evaluate_tost_gate({improved});
    check(improved_report.axes.front().power_status == "OK:powered",
          "the gate row carries an OK:powered receipt");
    check(improved_report.axes.front().detectable_mde == 0.0 &&
              improved_report.axes.front().power_at_mde == 1.0,
          "a zero-variance arm reports the degenerate power");

    std::vector<double> base(20, 100.0);
    std::vector<double> cand(20, 100.0);
    for (std::size_t i = 0; i < cand.size(); ++i) cand[i] += (i % 2 == 0) ? 50.0 : -50.0;
    const TostGateReport noisy_report =
        cyber::metrology::evaluate_tost_gate({arm("noisy20", base, cand, 5.0)});
    check(noisy_report.axes.front().power_status == "NODATA:underpowered",
          "a high-variance arm's row is typed underpowered, not silently powered");
}

/* ---------------- (f) multi-point PMU known-count calibration ---------------- */

void test_pmu_multi_point_calibration() {
    using cyber::metrology::calibrate_pmu_known_counts;
    using cyber::metrology::PmuKnownCountPoint;

    const std::vector<PmuKnownCountPoint> good = {
        {1000, 1000}, {10000, 10050}, {100000, 99900}};
    const auto ok = calibrate_pmu_known_counts(good);
    std::printf("[pmu-cal] status=%s points=%zu validated=%zu max_rel=%.6f receipt=%s\n",
                ok.status.c_str(), ok.points, ok.validated_points, ok.max_relative_error,
                ok.receipt_sha256.c_str());
    check(ok.calibrated && !ok.quarantined && ok.status == "OK:pmu-calibrated",
          "every point within tolerance calibrates the counter");
    check(ok.points == 3 && ok.validated_points == 3 && ok.quarantined_points == 0 &&
              ok.nodata_points == 0,
          "the calibration tallies every point");
    check(ok.max_relative_error > 0.004 && ok.max_relative_error < 0.006,
          "the worst relative error is the 0.5% point");
    check(ok.cutwire == "CW_PMU_UNVALIDATED", "the calibration answers CW_PMU_UNVALIDATED");
    check(ok.receipt_sha256.size() == 64, "the calibration carries a SHA-256 receipt");

    /* One bad scale quarantines the whole counter. */
    const auto bad = calibrate_pmu_known_counts({{1000, 1000}, {10000, 11000}});
    check(!bad.calibrated && bad.quarantined &&
              bad.status == "QUARANTINED:pmu-known-count-mismatch",
          "a counter 10% off at one scale is quarantined");
    check(bad.validated_points == 1 && bad.quarantined_points == 1,
          "the quarantine keeps the per-point tallies");

    /* An incomplete or empty ladder is typed absence, never a pass. */
    const auto mixed = calibrate_pmu_known_counts({{0, 0}, {1000, 1000}});
    check(!mixed.calibrated && mixed.status == "NODATA:pmu-incomplete-known-count",
          "a point with no known count makes the ladder incomplete");
    const auto none = calibrate_pmu_known_counts({});
    check(!none.calibrated && none.status == "NODATA:pmu-no-known-count",
          "an empty ladder is NODATA, never a vacuous calibration");

    /* Deterministic and bound to every point. */
    check(calibrate_pmu_known_counts(good).receipt_sha256 == ok.receipt_sha256,
          "the same ladder yields the same calibration receipt");
    check(calibrate_pmu_known_counts({{1000, 1000}, {10000, 10051}, {100000, 99900}})
                .receipt_sha256 != ok.receipt_sha256,
          "a changed counter value changes the calibration receipt");

    /* Real host: calibrated, quarantined or typed NODATA - each honest. */
    const auto host = cyber::metrology::probe_pmu_known_count_calibration();
    std::printf("[pmu-cal] host status=%s measured=%d points=%zu validated=%zu max_rel=%.6f\n",
                host.status.c_str(), host.measured ? 1 : 0, host.points, host.validated_points,
                host.max_relative_error);
    for (const auto& row : host.rows) {
        std::printf("[pmu-cal] host row expected=%llu observed=%llu status=%s\n",
                    static_cast<unsigned long long>(row.expected),
                    static_cast<unsigned long long>(row.observed), row.status.c_str());
    }
    if (host.calibrated) {
        check(host.measured && host.points == 3 && host.rows.size() == 3,
              "a calibrated host counter came from three real readings");
        check(host.validated_points == 3, "a calibrated ladder validates every point");
    } else if (host.quarantined) {
        check(host.measured, "a quarantined host counter was still a real reading");
    } else {
        check(!host.measured, "an unavailable PMU is never reported as measured");
        check(host.status.rfind("NODATA:", 0) == 0, "an unavailable PMU is typed NODATA");
    }
}

} // namespace

int main() {
    std::printf("== tost_pmu gate ==\n");
    test_improved_arm_passes();
    test_tied_and_regressed_fail();
    test_high_variance_too_few_samples_is_nodata();
    test_holm_family_control();
    test_no_synthetic_fallback();
    test_pmu_blocked_is_typed_absence();
    test_pmu_known_count_validation();
    test_tost_power_receipt();
    test_pmu_multi_point_calibration();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
