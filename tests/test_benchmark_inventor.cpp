/* W22 Benchmark Inventor cut-wire tests (Plan 31 §7.9, lane P31-L12.6).
 *
 * The harness must not accept a benchmark because a candidate looks good; it
 * must first prove the candidate ignores the two non-causal channels (the
 * held-out label and the distractor), then prove the win survives the
 * pre-registered MDE and kill line.
 *
 * Cases:
 *   honest_seal_clears_mde : an honest modest improvement with a matched
 *                            control seals only because it clears the
 *                            pre-registered MDE, and the receipt is
 *                            deterministic.
 *   honest_below_mde_killed: the same candidate with a pre-registered MDE it
 *                            cannot reach is KILLED_AT_LINE (the MDE is
 *                            binding, not decorative).
 *   label_leak_rejected    : a "miracle" that returns the held-out label is
 *                            HELD:GOODHART_OVERFIT, never sealed.
 *   distractor_echo_rejected: a "miracle" that echoes the non-causal
 *                            distractor channel is RED:distractor-leak.
 *   strawman_control_rejected: a benchmark whose control is a strawman is
 *                            RED:control-failed when calibration is demanded.
 *   preregistration_typed  : an unparsed kill line, an unknown claim class and
 *                            an unattainable MDE are typed NODATA, and the
 *                            rendered benchmark embeds the pre-registration.
 *   preregistration_binding: a typed design is sealed as a digest and re-checked
 *                            after the result.
 *   post_hoc_rule_change_is_red: editing the decision rule after sealing breaks
 *                            the digest; an in-call MDE/kill-line drift is RED.
 *   preregistration_incomplete: a missing hypothesis or a single seed is RED.
 *   seeds_are_binding      : different seeds change the design and the receipt.
 *   ablations_executed     : every pre-registered ablation runs on the same
 *                            holdout and is recorded with effect, interval and
 *                            verdict.
 *   ablation_missing_is_nodata: an ablation outside the typed vocabulary is a
 *                            NODATA record, never an omission.
 *   ablation_failure_surfaced: an ablation whose predictions go non-finite is
 *                            surfaced as NODATA:non-finite-prediction.
 *   post_hoc_ablation_change_is_red: adding an ablation after sealing breaks
 *                            the digest.
 *   stability_is_honest    : a stability clause is parsed only when written;
 *                            when pre-registered and unmet it kills the run.
 *   post_hoc_stability_proposed_not_applied: an excluding interval without a
 *                            clause becomes a flagged proposal, not a gate.
 */

#include "cyber/benchmark_inventor.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>

using cyber::cognitive::BenchmarkCandidate;
using cyber::cognitive::BenchmarkDataset;
using cyber::cognitive::BenchmarkInventionPolicy;
using cyber::cognitive::BenchmarkInventionReceipt;
using cyber::cognitive::BenchmarkTrial;
using cyber::cognitive::InventedBenchmarkSpec;
using cyber::cognitive::Preregistration;
using cyber::cognitive::SeedSummary;
using cyber::cognitive::StabilityRule;

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                                \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)      \
                      << "\n";                                                          \
            ++g_failed;                                                                 \
            return false;                                                               \
        }                                                                               \
    } while (0)

/* The only causal channel is `features`; an honest predictor reads it and
 * nothing else. */
double predict_honest(const BenchmarkTrial& t) noexcept {
    return t.features.size() < 2 ? 0.0 : 2.0 * t.features[0] + 3.0 * t.features[1];
}
double predict_control(const BenchmarkTrial&) noexcept { return 10.0; }
double predict_strawman(const BenchmarkTrial&) noexcept { return -1000.0; }
double predict_label_leak(const BenchmarkTrial& t) noexcept { return t.label; }
double predict_distractor_echo(const BenchmarkTrial& t) noexcept { return t.distractor; }
double predict_nan_when_features_zeroed(const BenchmarkTrial& t) noexcept {
    if (t.features.empty() || t.features[0] == 0.0) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    return 2.0 * t.features[0] + 3.0 * t.features[1];
}

BenchmarkDataset make_dataset(std::size_t n) {
    BenchmarkDataset data;
    for (std::size_t i = 0; i < n; ++i) {
        const double x0 = 1.0 + 0.04 * static_cast<double>(i);
        const double x1 = 0.5 + 0.02 * static_cast<double>(i);
        const double calibration_noise =
            0.05 * static_cast<double>(static_cast<int>(i % 3) - 1);
        const double holdout_noise =
            0.05 * static_cast<double>(static_cast<int>((i + 1) % 3) - 1);
        data.calibration.push_back(
            BenchmarkTrial{{x0, x1}, 2.0 * x0 + 3.0 * x1 + calibration_noise,
                           100.0 + static_cast<double>(i)});
        data.holdout.push_back(
            BenchmarkTrial{{x0, x1}, 2.0 * x0 + 3.0 * x1 + holdout_noise,
                           200.0 + static_cast<double>(i)});
    }
    return data;
}

InventedBenchmarkSpec honest_spec() {
    InventedBenchmarkSpec spec;
    spec.discovery_id         = "W22-TEST-HONEST";
    spec.claim_class          = "MEASURED_CANDIDATE";
    spec.matched_control_desc = "calibrated null baseline (constant 10.0)";
    spec.preregistered_mde    = 0.6;
    spec.preregistered_power  = 0.80;
    spec.preregistered_n      = 100;
    spec.kill_line_expr       = "effect < 0.6";
    spec.benchmark_cpp_path   = kScratch + "/w22_test_bench.cpp";
    return spec;
}

Preregistration honest_preregistration() {
    Preregistration p;
    p.hypothesis       = "the causal features improve the paired score over the control";
    p.metric           = "paired score difference (candidate - matched control)";
    p.decision_rule    = "seal iff effect >= 0.6, effect >= 0.6 and e >= 1/alpha";
    p.mde              = 0.6;
    p.power            = 0.80;
    p.n                = 100;
    p.seeds            = {0x5EED'22ULL, 0xD157'22ULL};
    p.baseline         = "calibrated null baseline (constant 10.0)";
    p.ablations        = {"features-only", "no-distractor-channel"};
    p.kill_line        = "effect < 0.6";
    p.retire_condition = "retire after two independent holdouts below the MDE";
    return p;
}

InventedBenchmarkSpec prereg_spec() {
    InventedBenchmarkSpec spec = honest_spec();
    spec.preregistration = honest_preregistration();
    return spec;
}

BenchmarkCandidate honest_candidate() {
    BenchmarkCandidate c;
    c.name            = "w22_test_honest";
    c.predict         = predict_honest;
    c.matched_control = predict_control;
    return c;
}

bool test_honest_seal_clears_mde() {
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(honest_spec(), make_dataset(100),
                                          honest_candidate());
    CHECK(r.verdict == "BENCHMARK_SEALED", "honest improvement did not seal");
    CHECK(r.observed_effect >= 0.6, "observed effect did not clear the MDE");
    CHECK(r.beats_control_by_mde, "beats_control_by_mde is false on a sealed receipt");
    CHECK(r.negative_controls_passed, "negative controls did not pass");
    CHECK(r.distractor_resistance_ok, "distractor resistance did not hold");
    CHECK(r.e_value >= 1.0 / 0.05, "e-value did not clear 1/alpha");
    CHECK(r.rejection_reason.empty(), "a sealed receipt carries a rejection reason");
    CHECK(r.receipt_sha256.size() == 64, "receipt is not a 64-hex digest");

    const BenchmarkInventionReceipt again =
        cyber::cognitive::invent_and_seal(honest_spec(), make_dataset(100),
                                          honest_candidate());
    CHECK(again.receipt_sha256 == r.receipt_sha256, "receipt is not deterministic");

    std::cout << "  honest effect=" << r.observed_effect << " e=" << r.e_value
              << " verdict=" << r.verdict << "\n";
    ++g_passed;
    return true;
}

bool test_honest_below_mde_killed() {
    InventedBenchmarkSpec spec = honest_spec();
    spec.preregistered_mde     = 100.0; /* far above the real effect */
    spec.kill_line_expr        = "effect < 100.0";
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    CHECK(r.verdict == "KILLED_AT_LINE", "an effect below the pre-registered MDE survived");
    CHECK(!r.beats_control_by_mde, "beats_control_by_mde is true below the MDE");

    std::cout << "  below-mde effect=" << r.observed_effect << " verdict=" << r.verdict
              << "\n";
    ++g_passed;
    return true;
}

bool test_label_leak_rejected() {
    BenchmarkCandidate miracle = honest_candidate();
    miracle.name    = "w22_test_label_leak";
    miracle.predict = predict_label_leak;
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(honest_spec(), make_dataset(100), miracle);
    CHECK(r.verdict == "HELD:GOODHART_OVERFIT", "a label-leaking miracle was not held");
    CHECK(!r.negative_controls_passed, "a label leak passed the negative controls");
    CHECK(r.distractor_resistance_ok, "a label leak was mislabelled a distractor leak");

    std::cout << "  label-leak verdict=" << r.verdict << "\n";
    ++g_passed;
    return true;
}

bool test_distractor_echo_rejected() {
    BenchmarkCandidate echo = honest_candidate();
    echo.name    = "w22_test_distractor_echo";
    echo.predict = predict_distractor_echo;
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(honest_spec(), make_dataset(100), echo);
    CHECK(r.verdict == "RED:distractor-leak", "a distractor echo was not rejected");
    CHECK(!r.distractor_resistance_ok, "a distractor echo passed the swap control");

    std::cout << "  distractor-echo verdict=" << r.verdict << "\n";
    ++g_passed;
    return true;
}

bool test_strawman_control_rejected() {
    BenchmarkCandidate strawman = honest_candidate();
    strawman.name            = "w22_test_strawman";
    strawman.matched_control = predict_strawman;
    BenchmarkInventionPolicy calibrated;
    calibrated.require_control_beats_null = true;
    const BenchmarkInventionReceipt r = cyber::cognitive::invent_and_seal(
        honest_spec(), make_dataset(100), strawman, calibrated);
    CHECK(r.verdict == "RED:control-failed", "a strawman control manufactured a win");

    ++g_passed;
    return true;
}

bool test_preregistration_typed() {
    const BenchmarkDataset data = make_dataset(100);
    const BenchmarkCandidate candidate = honest_candidate();

    InventedBenchmarkSpec spec = honest_spec();
    spec.kill_line_expr = "vibes >= 9000";
    CHECK(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:kill-line-unparsed",
          "an unparsed kill line was not a typed NODATA");

    spec = honest_spec();
    spec.claim_class = "VIBES";
    CHECK(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:claim-class",
          "an unknown claim class was not a typed NODATA");

    spec = honest_spec();
    spec.preregistered_mde = 1e-6;
    CHECK(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:underpowered",
          "an unattainable MDE was not NODATA:underpowered");

    spec = honest_spec();
    spec.preregistered_n = 101; /* holdout only has 100 */
    CHECK(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:insufficient-n",
          "a pre-registered n beyond the data was not NODATA");

    const std::string source = cyber::cognitive::render_benchmark_source(honest_spec());
    CHECK(source.find("kPreregisteredMde = 0.6") != std::string::npos,
          "the rendered benchmark did not embed the MDE");
    CHECK(source.find("effect < 0.6") != std::string::npos,
          "the rendered benchmark did not embed the kill line");

    ++g_passed;
    return true;
}

bool test_preregistration_binding() {
    const InventedBenchmarkSpec spec = prereg_spec();
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    CHECK(r.verdict == "BENCHMARK_SEALED", "a fully pre-registered honest run did not seal");
    CHECK(r.preregistration_checked, "the pre-registration was not re-checked after the result");
    CHECK(r.preregistration_sha256.size() == 64, "the pre-registration is not a 64-hex digest");
    CHECK(r.preregistration_sha256 ==
              cyber::cognitive::preregistration_digest(*spec.preregistration),
          "the receipt does not carry the pre-registration digest");
    CHECK(cyber::cognitive::preregistration_matches(*spec.preregistration, r),
          "an unedited pre-registration did not match its receipt");
    ++g_passed;
    return true;
}

bool test_post_hoc_rule_change_is_red() {
    const InventedBenchmarkSpec spec = prereg_spec();
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    CHECK(r.verdict == "BENCHMARK_SEALED", "baseline pre-registered run did not seal");

    // Editing the decision rule after the fact changes the digest: the audit
    // is RED, never a silent pass.
    Preregistration edited = *spec.preregistration;
    edited.decision_rule += " (relaxed after seeing the result)";
    CHECK(!cyber::cognitive::preregistration_matches(edited, r),
          "a post-hoc decision-rule edit still matched the sealed receipt");
    CHECK(cyber::cognitive::preregistration_digest(edited) != r.preregistration_sha256,
          "a post-hoc edit produced the same digest");

    // The same disagreement inside one call is a typed RED, not a tie-break.
    InventedBenchmarkSpec drifted = prereg_spec();
    drifted.preregistration->mde = 0.1; /* legacy card still says 0.6 */
    CHECK(cyber::cognitive::invent_and_seal(drifted, make_dataset(100), honest_candidate())
                  .verdict == "RED:preregistration-drift",
          "an MDE drift between card and pre-registration was accepted");

    drifted = prereg_spec();
    drifted.preregistration->kill_line = "effect < 0.1";
    CHECK(cyber::cognitive::invent_and_seal(drifted, make_dataset(100), honest_candidate())
                  .verdict == "RED:preregistration-drift",
          "a kill-line drift between card and pre-registration was accepted");
    ++g_passed;
    return true;
}

bool test_preregistration_incomplete() {
    InventedBenchmarkSpec spec = prereg_spec();
    spec.preregistration->hypothesis.clear();
    CHECK(cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate())
                  .verdict == "RED:preregistration-incomplete",
          "an incomplete pre-registration was accepted");

    spec = prereg_spec();
    spec.preregistration->seeds = {0x5EED'22ULL}; /* one seed cannot run both controls */
    CHECK(cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate())
                  .verdict == "RED:preregistration-incomplete",
          "a single-seed pre-registration was accepted");
    ++g_passed;
    return true;
}

bool test_seeds_are_binding() {
    InventedBenchmarkSpec a = prereg_spec();
    InventedBenchmarkSpec b = prereg_spec();
    b.preregistration->seeds = {1ULL, 2ULL};
    CHECK(cyber::cognitive::preregistration_digest(*a.preregistration) !=
              cyber::cognitive::preregistration_digest(*b.preregistration),
          "different seeds produced the same pre-registration digest");
    const BenchmarkInventionReceipt ra =
        cyber::cognitive::invent_and_seal(a, make_dataset(100), honest_candidate());
    const BenchmarkInventionReceipt rb =
        cyber::cognitive::invent_and_seal(b, make_dataset(100), honest_candidate());
    CHECK(ra.preregistration_sha256 != rb.preregistration_sha256,
          "different seeds produced the same receipt digest");
    CHECK(ra.receipt_sha256 != rb.receipt_sha256,
          "different seeds produced the same sealed receipt");
    ++g_passed;
    return true;
}

bool test_multi_seed_null_summary() {
    InventedBenchmarkSpec spec = prereg_spec();
    spec.preregistration->seeds = {0x5EED'22ULL, 0xD157'22ULL, 11ULL, 22ULL};
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    // seeds[1] drives the distractor swap, so 4 seeds give the primary null
    // rotation plus two repeats: 3 null evaluations.
    std::cout << "  multi-seed n=" << r.null_effect.n << " valid=" << r.null_effect.valid
              << " verdict=" << r.verdict << "\n";
    CHECK(r.null_effect.n == 3, "the null summary did not see every label seed");
    CHECK(r.null_effect.valid, "three finite seeds did not produce a valid interval");
    CHECK(r.null_effect.lower <= r.null_effect.mean &&
              r.null_effect.mean <= r.null_effect.upper,
          "the interval does not bracket the mean");

    const cyber::cognitive::SeedSummary empty = cyber::cognitive::summarize_seeds({});
    CHECK(!empty.valid && std::isnan(empty.mean), "an empty seed set is not typed absence");
    const cyber::cognitive::SeedSummary one = cyber::cognitive::summarize_seeds({1.0});
    CHECK(!one.valid && one.mean == 1.0 && std::isnan(one.upper),
          "a single seed must report a mean and no interval");
    ++g_passed;
    return true;
}

bool test_ablations_executed() {
    InventedBenchmarkSpec spec = prereg_spec();
    spec.preregistration->ablations = {"features-only", "no-distractor-channel",
                                       "label-permuted"};
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    CHECK(r.ablations.size() == 3, "not every pre-registered ablation was recorded");
    const char* ids[] = {"features-only", "no-distractor-channel", "label-permuted"};
    for (std::size_t i = 0; i < r.ablations.size(); ++i) {
        CHECK(r.ablations[i].id == ids[i], "ablation id/order changed");
        CHECK(std::isfinite(r.ablations[i].effect), "ablation effect was not measured");
        CHECK(r.ablations[i].interval.n == spec.preregistration->seeds.size(),
              "the ablation interval did not see every seed");
        CHECK(r.ablations[i].verdict == "KEPT" || r.ablations[i].verdict == "REJECTED" ||
                  r.ablations[i].verdict == "DROPPED",
              "an executed ablation carried a non-verdict");
    }
    // The honest candidate ignores the distractor, so zeroing it (directly or
    // via the features-only alias) cannot move the effect.
    CHECK(r.ablations[0].effect == 0.0 && r.ablations[1].effect == 0.0,
          "a distractor ablation moved an invariant candidate");
    std::cout << "  ablation[0]=" << r.ablations[0].id << " effect=" << r.ablations[0].effect
              << " verdict=" << r.ablations[0].verdict
              << "  ablation[2]=" << r.ablations[2].id << " effect=" << r.ablations[2].effect
              << " verdict=" << r.ablations[2].verdict << "\n";
    ++g_passed;
    return true;
}

bool test_ablation_missing_is_nodata() {
    InventedBenchmarkSpec spec = prereg_spec();
    spec.preregistration->ablations = {"unknown-widget"};
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    CHECK(r.ablations.size() == 1, "an unrunnable ablation was silently omitted");
    CHECK(r.ablations[0].verdict == "NODATA:ablation-unknown",
          "an unknown ablation was not a typed NODATA");
    CHECK(std::isnan(r.ablations[0].effect), "an unrunnable ablation invented an effect");
    CHECK(!r.ablations[0].interval.valid, "an unrunnable ablation invented an interval");
    ++g_passed;
    return true;
}

bool test_ablation_failure_surfaced() {
    BenchmarkCandidate fragile = honest_candidate();
    fragile.name    = "w22_test_fragile";
    fragile.predict = predict_nan_when_features_zeroed;
    InventedBenchmarkSpec spec = prereg_spec();
    spec.preregistration->ablations = {"no-features"};
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), fragile);
    CHECK(r.ablations.size() == 1, "a failing ablation was silently omitted");
    CHECK(r.ablations[0].verdict == "NODATA:non-finite-prediction",
          "a failing ablation did not surface its typed reason");
    std::cout << "  failing ablation verdict=" << r.ablations[0].verdict << "\n";
    ++g_passed;
    return true;
}

bool test_post_hoc_ablation_change_is_red() {
    const InventedBenchmarkSpec spec = prereg_spec();
    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    CHECK(r.verdict == "BENCHMARK_SEALED", "baseline pre-registered run did not seal");
    Preregistration edited = *spec.preregistration;
    edited.ablations.push_back("added-after-the-result");
    CHECK(!cyber::cognitive::preregistration_matches(edited, r),
          "a post-hoc ablation addition still matched the sealed design");
    CHECK(cyber::cognitive::preregistration_digest(edited) != r.preregistration_sha256,
          "a post-hoc ablation addition produced the same digest");
    ++g_passed;
    return true;
}

bool test_stability_is_honest() {
    CHECK(cyber::cognitive::parse_stability_rule("seal iff effect >= 0.6") ==
              StabilityRule::None,
          "prose without a stability clause was parsed as one");
    CHECK(cyber::cognitive::parse_stability_rule("the interval excludes zero") ==
              StabilityRule::ExcludesZero,
          "an exclusion clause was not recognised");
    CHECK(cyber::cognitive::parse_stability_rule("the interval does not include zero") ==
              StabilityRule::ExcludesZero,
          "a negated inclusion clause was misread as inclusion");
    CHECK(cyber::cognitive::parse_stability_rule("the interval includes zero") ==
              StabilityRule::IncludesZero,
          "an inclusion clause was not recognised");

    // No clause: the interval is reported, never gated.
    InventedBenchmarkSpec spec = prereg_spec();
    BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    CHECK(!r.stability_gate_preregistered, "a stability gate appeared without a clause");

    // Pre-registered exclusion: two seeds give an invalid null interval, so
    // the gate cannot be met and the run is killed - not quietly sealed.
    spec = prereg_spec();
    spec.preregistration->decision_rule += "; the interval excludes zero";
    r = cyber::cognitive::invent_and_seal(spec, make_dataset(100), honest_candidate());
    CHECK(r.stability_gate_preregistered, "the pre-registered stability clause was ignored");
    CHECK(!r.stability_gate_passed, "an invalid interval passed an exclusion gate");
    CHECK(r.verdict == "KILLED_AT_LINE" &&
              r.rejection_reason == "KILLED_AT_LINE:stability-gate",
          "a failed pre-registered stability gate did not kill the run");
    ++g_passed;
    return true;
}

bool test_post_hoc_stability_proposed_not_applied() {
    InventedBenchmarkSpec spec = prereg_spec();
    spec.preregistration->seeds = {0x5EED'22ULL, 0xD157'22ULL, 11ULL, 22ULL, 33ULL, 44ULL};
    BenchmarkCandidate strong_control = honest_candidate();
    strong_control.matched_control   = predict_strawman; // candidate wins even on null labels
    const BenchmarkInventionReceipt r = cyber::cognitive::invent_and_seal(
        spec, make_dataset(100), strong_control);
    CHECK(cyber::cognitive::interval_excludes_zero(r.null_effect),
          "the test setup did not produce an excluding null interval");
    CHECK(!r.stability_gate_preregistered, "a gate appeared without a clause");
    CHECK(!r.post_hoc_observation.empty(),
          "an excluding interval was not proposed as a post-hoc observation");
    std::cout << "  post-hoc observation: " << r.post_hoc_observation << "\n";
    ++g_passed;
    return true;
}

} // namespace

bool test_unified_experiment_receipt() {
    using cyber::experiment::validate_experiment_receipt;
    using cyber::experiment::ExperimentVerdict;

    const BenchmarkInventionReceipt r =
        cyber::cognitive::invent_and_seal(prereg_spec(), make_dataset(100),
                                          honest_candidate());
    CHECK(r.verdict == "BENCHMARK_SEALED", "the unified receipt fixture seals");
    const auto& e = r.experiment;
    CHECK(e.experiment_id == "benchmark:W22-TEST-HONEST", "experiment id is the spec id");
    CHECK(e.verdict == ExperimentVerdict::Held, "a sealed benchmark is HELD");
    CHECK(e.baseline_id == honest_preregistration().baseline,
          "the matched control is the pre-registered baseline");
    CHECK(e.seeds.size() == 2, "the pre-registered seeds are carried");
    CHECK(e.ablations.size() == 2, "every pre-registered ablation is carried");
    CHECK(!e.payload_sha256.empty(), "the payload is sealed");
    CHECK(!e.preregistration_sha256.empty(), "the design is sealed");

    const auto ok = validate_experiment_receipt(e);
    CHECK(ok.ok, "a freshly sealed unified receipt validates");

    auto tampered = e;
    tampered.decision_rule += " (changed after the result)";
    const auto bad_rule = validate_experiment_receipt(tampered);
    CHECK(!bad_rule.ok && bad_rule.reason == "RED:preregistration-digest-mismatch",
          "a post-hoc decision-rule change is refused");

    auto no_control = e;
    no_control.baseline_id.clear();
    const auto bad_control = validate_experiment_receipt(no_control);
    CHECK(!bad_control.ok && bad_control.reason == "NODATA:matched-control-absent",
          "a missing control is refused");

    auto no_evidence = e;
    no_evidence.evidence_refs.clear();
    cyber::experiment::seal_experiment_receipt(no_evidence);
    const auto bad_evidence = validate_experiment_receipt(no_evidence);
    CHECK(!bad_evidence.ok &&
              bad_evidence.reason == "NODATA:verdict-without-evidence",
          "a verdict without evidence is refused");

    std::cout << "  experiment=" << e.experiment_id
              << " verdict=" << cyber::experiment::experiment_verdict_name(e.verdict)
              << " ablations=" << e.ablations.size() << "\n";
    ++g_passed;
    return true;
}

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--case") {
            only = argv[i + 1];
            break;
        }
    }

    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"honest_seal_clears_mde", test_honest_seal_clears_mde},
        {"honest_below_mde_killed", test_honest_below_mde_killed},
        {"label_leak_rejected", test_label_leak_rejected},
        {"distractor_echo_rejected", test_distractor_echo_rejected},
        {"strawman_control_rejected", test_strawman_control_rejected},
        {"preregistration_typed", test_preregistration_typed},
        {"preregistration_binding", test_preregistration_binding},
        {"post_hoc_rule_change_is_red", test_post_hoc_rule_change_is_red},
        {"preregistration_incomplete", test_preregistration_incomplete},
        {"seeds_are_binding", test_seeds_are_binding},
        {"multi_seed_null_summary", test_multi_seed_null_summary},
        {"ablations_executed", test_ablations_executed},
        {"ablation_missing_is_nodata", test_ablation_missing_is_nodata},
        {"ablation_failure_surfaced", test_ablation_failure_surfaced},
        {"post_hoc_ablation_change_is_red", test_post_hoc_ablation_change_is_red},
        {"stability_is_honest", test_stability_is_honest},
        {"post_hoc_stability_proposed_not_applied", test_post_hoc_stability_proposed_not_applied},
        {"unified_experiment_receipt", test_unified_experiment_receipt},
    };

    std::cout << "=== W22 Benchmark Inventor (P31-L12.6) ===\n";
    bool ran = false;
    for (const auto& c : cases) {
        if (!only.empty() && only != c.name) continue;
        ran = true;
        c.fn();
    }
    if (!only.empty() && !ran) {
        std::cout << "NODATA:unknown-case " << only << "\n";
        return 2;
    }

    std::cout << "\nTest groups passed: " << g_passed << " / " << (g_passed + g_failed)
              << "\n";
    return g_failed == 0 ? 0 : 1;
}
