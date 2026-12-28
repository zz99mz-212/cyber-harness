#include "cyber/rd_experiment_loop.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace cyber::rd;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";            \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

std::string make_valid_sha(uint32_t seed) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    uint64_t x = static_cast<uint64_t>(seed) * 0x9e3779b97f4a7c15ULL + 0xbf58476d1ce4e5b9ULL;
    for (int i = 0; i < 64; ++i) {
        x ^= (x >> 12);
        x ^= (x << 25);
        x ^= (x >> 27);
        const uint64_t v = x * 0x2545f4914f6cdd1dULL;
        out.push_back(kHex[v & 0x0fU]);
    }
    return out;
}

TrialObservation make_trial(
    const std::string& family,
    uint32_t idx,
    bool on_pass,
    bool off_pass,
    bool truncated = false) {
    TrialObservation t;
    t.family         = family;
    t.task_id        = family + "_" + std::to_string(idx);
    t.on_pass        = on_pass;
    t.off_pass       = off_pass;
    t.latency_on_ms  = 12.5 + static_cast<double>(idx % 5);
    t.latency_off_ms = 10.0 + static_cast<double>(idx % 3);
    t.truncated      = truncated;
    t.receipt_sha256 = make_valid_sha(idx + 1);
    return t;
}

PreRegisteredHypothesis default_hyp(const std::string& id) {
    PreRegisteredHypothesis h;
    h.id                = id;
    h.knob_name         = "sheaf_gate";
    h.matched_control   = "sheaf_gate=off";
    h.min_lift_pp       = 2.0;
    h.kill_line_pp      = -5.0;
    h.min_trials        = 20;
    h.alpha_e_threshold = 10.0;
    h.max_truncated     = 0;
    return h;
}

void test_promote_clean_lift() {
    /* 50 paired trials across 5 families:
     * 12 discordant wins, 0 losses -> lift = +24.0 pp, e-value = (1.44)^12 ≈ 79.4 >= 10.0 */
    std::vector<TrialObservation> trials;
    const std::vector<std::string> fams = {
        "sheaf_conflict", "symbol_trace", "reversal_hop", "long_context", "physics_eq"
    };
    uint32_t idx = 0;
    for (uint32_t i = 0; i < 50; ++i) {
        const bool is_win = (i < 12);
        const bool base_pass = !is_win && (i < 30);
        trials.push_back(make_trial(fams[i % fams.size()], ++idx,
                                    is_win || base_pass, base_pass));
    }

    const CampaignReport r = evaluate_campaign(default_hyp("H-PROMOTE-01"), trials);
    CHECK(r.verdict == CampaignVerdict::PROMOTE);
    CHECK(std::string(campaign_verdict_name(r.verdict)) == "PROMOTE");
    CHECK(r.n_trials == 50);
    CHECK(r.n_truncated == 0);
    CHECK(r.n_invalid_sha == 0);
    CHECK(std::fabs(r.lift_pp - 24.0) < 1e-9);
    CHECK(r.discordant_wins == 12);
    CHECK(r.discordant_losses == 0);
    CHECK(r.vetoed_families.empty());
    CHECK(r.e_value_passed);
    CHECK(r.sequential_e_value > 10.0);
    CHECK(r.wilson_on.lo <= r.wilson_on.rate && r.wilson_on.rate <= r.wilson_on.hi);
    CHECK(r.wilson_off.lo <= r.wilson_off.rate && r.wilson_off.rate <= r.wilson_off.hi);
    CHECK(r.wilson_on.rate > r.wilson_off.rate);
    CHECK(r.families.size() == 5);
}

void test_kill_and_retire_flat_and_negative() {
    /* Flat: 10 concordant passes, 10 concordant fails -> lift = 0.0 pp */
    std::vector<TrialObservation> flat;
    for (uint32_t i = 0; i < 20; ++i) {
        const bool p = (i < 10);
        flat.push_back(make_trial("general", i + 1, p, p));
    }
    const CampaignReport r_flat = evaluate_campaign(default_hyp("H-FLAT"), flat);
    CHECK(r_flat.verdict == CampaignVerdict::KILL_AND_RETIRE);
    CHECK(std::fabs(r_flat.lift_pp) < 1e-9);
    CHECK(std::fabs(r_flat.sequential_e_value - 1.0) < 1e-12);
    CHECK(!r_flat.e_value_passed);

    /* Negative: 2 wins, 6 losses out of 24 -> lift = -16.67 pp */
    std::vector<TrialObservation> neg;
    for (uint32_t i = 0; i < 24; ++i) {
        bool on_p = false;
        bool off_p = false;
        if (i < 2) { on_p = true; off_p = false; }
        else if (i < 8) { on_p = false; off_p = true; }
        else if (i < 16) { on_p = true; off_p = true; }
        neg.push_back(make_trial("physics_ode", i + 1, on_p, off_p));
    }
    const CampaignReport r_neg = evaluate_campaign(default_hyp("H-NEG"), neg);
    CHECK(r_neg.verdict == CampaignVerdict::KILL_AND_RETIRE);
    CHECK(r_neg.lift_pp < 0.0);
    CHECK(r_neg.sequential_e_value < 1.0);
    CHECK(!r_neg.vetoed_families.empty());
}

void test_per_family_regression_veto() {
    /* Overall positive lift (+32 pp) with huge e-value, but one family (n=4)
     * regresses by -25 pp (below kill_line_pp = -5.0). Must NOT promote! */
    std::vector<TrialObservation> trials;
    uint32_t idx = 0;
    for (uint32_t i = 0; i < 16; ++i) {
        const bool is_win = (i < 9);
        trials.push_back(make_trial("symbol_trace", ++idx, is_win, false));
    }
    /* Regressed family: 1 regression out of 4 = -25.0 pp */
    trials.push_back(make_trial("reversal_hop", ++idx, false, true));
    for (uint32_t i = 0; i < 3; ++i) {
        trials.push_back(make_trial("reversal_hop", ++idx, true, true));
    }

    const CampaignReport r_hold = evaluate_campaign(default_hyp("H-VETO-HOLD"), trials);
    CHECK(r_hold.lift_pp > 2.0);
    CHECK(r_hold.e_value_passed);
    CHECK(r_hold.verdict == CampaignVerdict::HOLD_NEED_DATA);
    CHECK(r_hold.verdict != CampaignVerdict::PROMOTE);
    CHECK(r_hold.vetoed_families.size() == 1);
    CHECK(r_hold.vetoed_families[0] == "reversal_hop");
    CHECK(r_hold.worst_family == "reversal_hop");
    CHECK(std::fabs(r_hold.min_family_delta_pp - (-25.0)) < 1e-9);

    /* Same regression veto when overall lift is positive but < min_lift_pp -> KILL_AND_RETIRE */
    std::vector<TrialObservation> marginal;
    idx = 0;
    for (uint32_t i = 0; i < 16; ++i) {
        const bool is_win = (i < 2);
        marginal.push_back(make_trial("symbol_trace", ++idx, is_win, false));
    }
    marginal.push_back(make_trial("reversal_hop", ++idx, false, true));
    for (uint32_t i = 0; i < 3; ++i) {
        marginal.push_back(make_trial("reversal_hop", ++idx, true, true));
    }
    auto hyp_high = default_hyp("H-VETO-KILL");
    hyp_high.min_lift_pp = 10.0;
    const CampaignReport r_kill = evaluate_campaign(hyp_high, marginal);
    CHECK(r_kill.lift_pp > 0.0 && r_kill.lift_pp < hyp_high.min_lift_pp);
    CHECK(!r_kill.vetoed_families.empty());
    CHECK(r_kill.verdict == CampaignVerdict::KILL_AND_RETIRE);

    /* Small family (n=3 < 4) must NOT trigger regression veto */
    std::vector<TrialObservation> small_fam;
    idx = 0;
    for (uint32_t i = 0; i < 20; ++i) {
        small_fam.push_back(make_trial("symbol_trace", ++idx, i < 10, false));
    }
    small_fam.push_back(make_trial("tiny_fam", ++idx, false, true));
    small_fam.push_back(make_trial("tiny_fam", ++idx, true, true));
    small_fam.push_back(make_trial("tiny_fam", ++idx, true, true));
    const CampaignReport r_small = evaluate_campaign(default_hyp("H-SMALL-FAM"), small_fam);
    CHECK(r_small.vetoed_families.empty());
    CHECK(r_small.verdict == CampaignVerdict::PROMOTE);
}

void test_nodata_fail_closed() {
    /* 1. Empty trials */
    const CampaignReport r_empty = evaluate_campaign(default_hyp("H-EMPTY"), {});
    CHECK(r_empty.verdict == CampaignVerdict::NODATA_UNMEASURED);
    CHECK(r_empty.n_trials == 0);
    CHECK(!r_empty.e_value_passed);

    /* Build otherwise-promotable trials */
    std::vector<TrialObservation> base;
    for (uint32_t i = 0; i < 24; ++i) {
        base.push_back(make_trial("sheaf_gate", i + 1, i < 12, false));
    }

    /* 2. Bad SHA: uppercase hex rejected */
    auto bad_upper = base;
    bad_upper[3].receipt_sha256[0] = 'A';
    const CampaignReport r_upper = evaluate_campaign(default_hyp("H-BAD-UPPER"), bad_upper);
    CHECK(r_upper.verdict == CampaignVerdict::NODATA_UNMEASURED);
    CHECK(r_upper.n_invalid_sha == 1);
    CHECK(!r_upper.e_value_passed);

    /* 3. Bad SHA: short string rejected */
    auto bad_short = base;
    bad_short[0].receipt_sha256 = "deadbeef";
    bad_short[1].receipt_sha256 = "";
    const CampaignReport r_short = evaluate_campaign(default_hyp("H-BAD-SHORT"), bad_short);
    CHECK(r_short.verdict == CampaignVerdict::NODATA_UNMEASURED);
    CHECK(r_short.n_invalid_sha == 2);
    CHECK(!r_short.e_value_passed);

    /* 4. Truncation breach */
    auto trunc = base;
    trunc[5].truncated = true;
    const CampaignReport r_trunc = evaluate_campaign(default_hyp("H-TRUNC"), trunc);
    CHECK(r_trunc.verdict == CampaignVerdict::NODATA_UNMEASURED);
    CHECK(r_trunc.n_truncated == 1);
    CHECK(!r_trunc.e_value_passed);

    /* Allowing max_truncated = 1 permits promotion again (differential knob!) */
    auto hyp_allow = default_hyp("H-TRUNC-ALLOW");
    hyp_allow.max_truncated = 1;
    const CampaignReport r_allow = evaluate_campaign(hyp_allow, trunc);
    CHECK(r_allow.verdict == CampaignVerdict::PROMOTE);
    CHECK(r_allow.n_truncated == 1);
}

void test_e_value_properties_and_hold() {
    /* Zero discordant pairs -> e-value == 1.0 */
    std::vector<TrialObservation> concordant;
    for (uint32_t i = 0; i < 10; ++i) {
        concordant.push_back(make_trial("math", i + 1, (i % 2) == 0, (i % 2) == 0));
    }
    const double e_zero = compute_paired_sequential_e_value(concordant);
    CHECK(std::fabs(e_zero - 1.0) < 1e-12);

    /* Monotonicity: wins > ties > losses */
    auto wins = concordant;
    wins.push_back(make_trial("math", 101, true, false));
    wins.push_back(make_trial("math", 102, true, false));
    const double e_win1 = compute_paired_sequential_e_value({wins.back()});
    const double e_win2 = compute_paired_sequential_e_value(wins);

    auto losses = concordant;
    losses.push_back(make_trial("math", 201, false, true));
    losses.push_back(make_trial("math", 202, false, true));
    const double e_loss2 = compute_paired_sequential_e_value(losses);

    CHECK(e_win2 > e_win1);
    CHECK(e_win1 > e_zero);
    CHECK(e_zero > e_loss2);
    CHECK(e_loss2 > 0.0);

    /* Cap at 1e12 without overflow */
    std::vector<TrialObservation> many_wins;
    for (uint32_t i = 0; i < 200; ++i) {
        many_wins.push_back(make_trial("math", i + 1, true, false));
    }
    const double e_cap = compute_paired_sequential_e_value(many_wins);
    CHECK(std::isfinite(e_cap));
    CHECK(e_cap == 1.0e12);

    /* Extreme losses do not underflow to NaN/negative */
    std::vector<TrialObservation> many_losses;
    for (uint32_t i = 0; i < 2000; ++i) {
        many_losses.push_back(make_trial("math", i + 1, false, true));
    }
    const double e_floor = compute_paired_sequential_e_value(many_losses);
    CHECK(std::isfinite(e_floor));
    CHECK(e_floor >= 0.0 && e_floor < 1e-12);

    /* Underpowered campaign -> HOLD_NEED_DATA */
    std::vector<TrialObservation> few_wins;
    for (uint32_t i = 0; i < 10; ++i) {
        few_wins.push_back(make_trial("sheaf", i + 1, true, false));
    }
    const CampaignReport r_hold = evaluate_campaign(default_hyp("H-HOLD"), few_wins);
    CHECK(r_hold.verdict == CampaignVerdict::HOLD_NEED_DATA);
    CHECK(r_hold.e_value_passed);

    /* Wilson edge cases */
    const WilsonInterval w0 = wilson_ci_95(0, 0);
    CHECK(w0.rate == 0.0 && w0.lo == 0.0 && w0.hi == 0.0);
    const WilsonInterval w_bad = wilson_ci_95(5, 4);
    CHECK(std::isnan(w_bad.rate));
}

void test_matched_control_gate() {
    /* Promotable paired trials: 12 discordant wins, 0 losses across 2 families. */
    std::vector<TrialObservation> trials;
    const std::vector<std::string> fams = {"sheaf_conflict", "symbol_trace"};
    uint32_t idx = 0;
    for (uint32_t i = 0; i < 50; ++i) {
        const bool is_win    = (i < 12);
        const bool base_pass = !is_win && (i < 30);
        trials.push_back(make_trial(fams[i % fams.size()], ++idx,
                                    is_win || base_pass, base_pass));
    }

    /* Sanity: the same trials promote when a matched control is registered,
     * and the report echoes it. */
    const CampaignReport r_ok = evaluate_campaign(default_hyp("H-CTRL-OK"), trials);
    CHECK(r_ok.verdict == CampaignVerdict::PROMOTE);
    CHECK(r_ok.matched_control == "sheaf_gate=off");
    CHECK(r_ok.matched_control_valid);

    /* Empty matched control -> fail closed, never accepted as a positive result. */
    auto hyp_empty = default_hyp("H-CTRL-EMPTY");
    hyp_empty.matched_control.clear();
    const CampaignReport r_empty = evaluate_campaign(hyp_empty, trials);
    CHECK(r_empty.verdict == CampaignVerdict::INVALID_DESIGN);
    CHECK(r_empty.verdict != CampaignVerdict::PROMOTE);
    CHECK(r_empty.verdict != CampaignVerdict::HOLD_NEED_DATA);
    CHECK(!r_empty.e_value_passed);
    CHECK(r_empty.matched_control.empty());
    CHECK(!r_empty.matched_control_valid);
    CHECK(r_empty.reason == "NODATA:missing-matched-control");
    CHECK(std::string(campaign_verdict_name(r_empty.verdict)) == "INVALID_DESIGN");

    /* Whitespace-only is equivalent to empty. */
    auto hyp_ws = default_hyp("H-CTRL-WS");
    hyp_ws.matched_control = " \t\n ";
    const CampaignReport r_ws = evaluate_campaign(hyp_ws, trials);
    CHECK(r_ws.verdict == CampaignVerdict::INVALID_DESIGN);
    CHECK(!r_ws.matched_control_valid);
    CHECK(r_ws.reason == "NODATA:missing-matched-control");

    /* The design gate precedes the empty-trials check: an unregistered design
     * is reported as such even with no observations. */
    const CampaignReport r_no_trials = evaluate_campaign(hyp_empty, {});
    CHECK(r_no_trials.verdict == CampaignVerdict::INVALID_DESIGN);
    CHECK(r_no_trials.reason == "NODATA:missing-matched-control");

    /* A control arm identical to the treatment arm is not a control. */
    auto hyp_same = default_hyp("H-CTRL-SAME");
    hyp_same.matched_control = hyp_same.knob_name;
    const CampaignReport r_same = evaluate_campaign(hyp_same, trials);
    CHECK(r_same.verdict == CampaignVerdict::INVALID_DESIGN);
    CHECK(!r_same.matched_control_valid);
    CHECK(r_same.reason == "NODATA:matched-control-equals-treatment");

    /* JSON receipt: typed reason, verdict, and control echo. */
    const std::string json_bad = serialize_campaign_report_json(r_empty);
    CHECK(json_bad.find("\"matched_control\":\"\"") != std::string::npos);
    CHECK(json_bad.find("\"matched_control_valid\":false") != std::string::npos);
    CHECK(json_bad.find("\"verdict\":\"INVALID_DESIGN\"") != std::string::npos);
    CHECK(json_bad.find("\"reason\":\"NODATA:missing-matched-control\"") != std::string::npos);

    const std::string json_ok = serialize_campaign_report_json(r_ok);
    CHECK(json_ok.find("\"matched_control\":\"sheaf_gate=off\"") != std::string::npos);
    CHECK(json_ok.find("\"matched_control_valid\":true") != std::string::npos);

    /* Determinism: repeated evaluation and serialization are byte-identical. */
    const CampaignReport r_ok2 = evaluate_campaign(default_hyp("H-CTRL-OK"), trials);
    CHECK(serialize_campaign_report_json(r_ok2) == json_ok);
    CHECK(serialize_campaign_report_json(r_ok) == json_ok);
}

void test_failure_clusters_and_json() {
    std::vector<TrialObservation> trials;
    uint32_t idx = 0;
    /* sheaf_conflict: 2 on_fails, 0 regressions -> score = 2.0 */
    trials.push_back(make_trial("sheaf_conflict", ++idx, false, false));
    trials.push_back(make_trial("sheaf_conflict", ++idx, false, false));
    trials.push_back(make_trial("sheaf_conflict", ++idx, true, true));

    /* symbol_trace: 2 on_fails, 2 regressions -> score = 2 + 5 = 7.0 (must rank #1!) */
    trials.push_back(make_trial("symbol_trace", ++idx, false, true));
    trials.push_back(make_trial("symbol_trace", ++idx, false, true));
    trials.push_back(make_trial("symbol_trace", ++idx, true, true));

    /* long_context_needle: 3 on_fails, 0 regressions -> score = 3.0 (#2) */
    for (int i = 0; i < 3; ++i) {
        trials.push_back(make_trial("long_context_needle", ++idx, false, false));
    }
    /* cross_domain: 1 on_fail, 0 regressions -> score = 1.0 */
    trials.push_back(make_trial("cross_domain", ++idx, false, false));
    /* clean_pass: 0 on_fails -> omitted */
    trials.push_back(make_trial("clean_pass", ++idx, true, true));

    const auto clusters = diagnose_failure_clusters(trials);
    CHECK(clusters.size() == 4);
    CHECK(clusters[0].family == "symbol_trace");
    CHECK(std::fabs(clusters[0].priority_score - 7.0) < 1e-9);
    CHECK(clusters[0].n_regressions == 2);
    CHECK(!clusters[0].recommended_action.empty());
    CHECK(clusters[0].kill_line_pp == -5.0);

    CHECK(clusters[1].family == "long_context_needle");
    CHECK(std::fabs(clusters[1].priority_score - 3.0) < 1e-9);
    CHECK(clusters[1].recommended_action != clusters[0].recommended_action);

    CHECK(clusters[2].family == "sheaf_conflict");
    CHECK(std::fabs(clusters[2].priority_score - 2.0) < 1e-9);
    CHECK(clusters[2].recommended_action != clusters[1].recommended_action);

    CHECK(clusters[3].family == "cross_domain");
    CHECK(std::fabs(clusters[3].priority_score - 1.0) < 1e-9);

    /* JSON serialization checks (including quote escaping) */
    auto hyp = default_hyp("H\"JSON\\TEST");
    const CampaignReport r = evaluate_campaign(hyp, trials);
    const std::string json = serialize_campaign_report_json(r);
    CHECK(!json.empty());
    CHECK(json.front() == '{' && json.back() == '}');
    CHECK(json.find("\"hypothesis_id\":\"H\\\"JSON\\\\TEST\"") != std::string::npos);
    CHECK(json.find("\"matched_control\":\"sheaf_gate=off\"") != std::string::npos);
    CHECK(json.find("\"matched_control_valid\":true") != std::string::npos);
    CHECK(json.find("\"verdict\":\"") != std::string::npos);
    CHECK(json.find("\"wilson_on\":{\"rate\":") != std::string::npos);
    CHECK(json.find("\"wilson_off\":{\"rate\":") != std::string::npos);
    CHECK(json.find("\"sequential_e_value\":") != std::string::npos);
    CHECK(json.find("\"e_value_passed\":") != std::string::npos);
    CHECK(json.find("\"vetoed_families\":[") != std::string::npos);
    CHECK(json.find("\"families\":[") != std::string::npos);
    CHECK(json.find("\"regressed_below_kill_line\":") != std::string::npos);
}

} // namespace

/* ------------------------------------------------------------------ */
/* Plan 29 D5: external-oracle strength calibration                    */
/* ------------------------------------------------------------------ */
void test_oracle_calibration_deterministic_and_sealed() {
    OracleCalibrationConfig cfg;
    cfg.seeds = 16;

    const OracleCalibration a = calibrate_external_oracle(cfg);
    const OracleCalibration b = calibrate_external_oracle(cfg);
    CHECK(a.payload_sha256 == b.payload_sha256);
    CHECK(a.payload_sha256.size() == 64);
    CHECK(a.evidence_class == "MODEL-CONTROLLED");

    const std::string json = serialize_oracle_calibration_json(a);
    OracleCalibration parsed;
    std::string why;
    CHECK(verify_oracle_calibration_json(json, &parsed, &why));
    CHECK(parsed.payload_sha256 == a.payload_sha256);

    /* 1-field tamper is detected by the fresh-process verifier. */
    std::string tampered = json;
    const std::string from = "\"evidence_class\":\"MODEL-CONTROLLED\"";
    const std::size_t pos = tampered.find(from);
    CHECK(pos != std::string::npos);
    tampered.replace(pos, from.size(), "\"evidence_class\":\"EXTERNAL-PROOF\"");
    CHECK(!verify_oracle_calibration_json(tampered, nullptr, &why));
    CHECK(why == "RED:payload-sha-mismatch");
}

void test_oracle_calibration_strength() {
    OracleCalibrationConfig cfg;
    cfg.seeds = 32;
    const OracleCalibration cal = calibrate_external_oracle(cfg);

    const OracleClassCalibration* metric =
        find_oracle_class(cal, ClaimClass::MetricLift);
    CHECK(metric != nullptr);
    CHECK(metric->verdict == "CALIBRATED");
    CHECK(std::isfinite(metric->measured_mde));
    CHECK(metric->false_positive_rate <= cfg.alpha);
    CHECK(metric->positives == cfg.seeds);
    CHECK(metric->negatives == 2 * cfg.seeds);
    CHECK(metric->bar_powered == (metric->power_at_bar >= cfg.power_target));

    const OracleClassCalibration* pass =
        find_oracle_class(cal, ClaimClass::PassRateLift);
    CHECK(pass != nullptr);
    CHECK(pass->verdict == "CALIBRATED");
    CHECK(std::isfinite(pass->measured_mde));

    const OracleClassCalibration* rank =
        find_oracle_class(cal, ClaimClass::RankingLift);
    CHECK(rank != nullptr);
    CHECK(rank->verdict == "CALIBRATED");
    CHECK(rank->sensitivity == 1.0);
    CHECK(rank->false_positive_rate == 0.0);

    /* No caller-observed chain fixtures and no fixture for the recall /
     * turnover classes: typed absence, never a guessed pass. */
    const OracleClassCalibration* chain =
        find_oracle_class(cal, ClaimClass::ChainIntegrity);
    CHECK(chain != nullptr && chain->verdict == "NODATA:no-chain-probe");
    const OracleClassCalibration* recall =
        find_oracle_class(cal, ClaimClass::RecallAtEqualBytes);
    CHECK(recall != nullptr && recall->verdict == "NODATA:no-deterministic-fixture");
    const OracleClassCalibration* turnover =
        find_oracle_class(cal, ClaimClass::SearchTurnover);
    CHECK(turnover != nullptr && turnover->verdict == "NODATA:no-deterministic-fixture");

    CHECK(oracle_strength_token(*metric).rfind("STRONG:", 0) == 0);
    CHECK(oracle_strength_token(*chain).rfind("NODATA:", 0) == 0);
}

void test_oracle_calibration_faults_two_sided() {
    OracleCalibrationConfig cfg;
    cfg.seeds = 32;
    const OracleCalibration honest = calibrate_external_oracle(cfg);
    const OracleClassCalibration* h =
        find_oracle_class(honest, ClaimClass::MetricLift);
    CHECK(h != nullptr && h->verdict == "CALIBRATED");

    /* Removing the power gate must not lower the measured MDE. */
    const OracleCalibration blind =
        calibrate_external_oracle(cfg, {}, OracleFault::DisablePowerGate);
    const OracleClassCalibration* m =
        find_oracle_class(blind, ClaimClass::MetricLift);
    CHECK(m != nullptr);
    CHECK(std::isfinite(m->measured_mde));
    CHECK(m->measured_mde <= h->measured_mde);

    /* Inflating acceptance trips the false-positive guard. */
    const OracleCalibration inflated =
        calibrate_external_oracle(cfg, {}, OracleFault::InflateAcceptance);
    const OracleClassCalibration* f =
        find_oracle_class(inflated, ClaimClass::MetricLift);
    CHECK(f != nullptr);
    CHECK(f->false_positive_rate > cfg.alpha);
    CHECK(f->verdict.rfind("RED:oracle-false-positive", 0) == 0);

    /* Real chain fixtures (supplied through the judge) calibrate the class;
     * blinding or misnaming the tamper makes it insensitive. */
    std::vector<ChainIntegrityObservation> chain;
    for (uint32_t s = 0; s < 4; ++s) {
        chain.push_back({s, false, true, "", 0});
        chain.push_back({s, true, false, "chain broken at epoch 3", 3});
    }
    const OracleCalibration chain_ok = calibrate_external_oracle(cfg, chain);
    const OracleClassCalibration* c =
        find_oracle_class(chain_ok, ClaimClass::ChainIntegrity);
    CHECK(c != nullptr && c->verdict == "CALIBRATED");
    CHECK(c->sensitivity == 1.0);

    const OracleCalibration chain_blind =
        calibrate_external_oracle(cfg, chain, OracleFault::BlindChainVerify);
    const OracleClassCalibration* cb =
        find_oracle_class(chain_blind, ClaimClass::ChainIntegrity);
    CHECK(cb != nullptr && cb->verdict != "CALIBRATED");

    const OracleCalibration chain_misnamed =
        calibrate_external_oracle(cfg, chain, OracleFault::MisnameTamperEpoch);
    const OracleClassCalibration* cm =
        find_oracle_class(chain_misnamed, ClaimClass::ChainIntegrity);
    CHECK(cm != nullptr && cm->verdict != "CALIBRATED");
}

void test_min_improvement_policy_from_calibration() {
    OracleCalibrationConfig cfg;
    cfg.seeds = 32;
    const OracleCalibration cal = calibrate_external_oracle(cfg);
    const OracleClassCalibration* metric =
        find_oracle_class(cal, ClaimClass::MetricLift);
    CHECK(metric != nullptr && std::isfinite(metric->measured_mde));

    const cyber::tour::MinImprovementPolicy policy =
        min_improvement_policy_from_calibration(cal);
    CHECK(policy.source == cyber::tour::MinImprovementSource::Calibrated);
    CHECK(policy.measured());
    CHECK(policy.value == metric->measured_mde);
    CHECK(policy.calibration_sha256 == cal.payload_sha256);
    CHECK(policy.describe().rfind("CALIBRATED:", 0) == 0);

    /* An unsealed calibration cannot produce measured evidence. */
    OracleCalibration unsealed = cal;
    unsealed.payload_sha256.clear();
    CHECK(!min_improvement_policy_from_calibration(unsealed).measured());
}

int main() {
    test_promote_clean_lift();
    test_kill_and_retire_flat_and_negative();
    test_per_family_regression_veto();
    test_nodata_fail_closed();
    test_e_value_properties_and_hold();
    test_matched_control_gate();
    test_failure_clusters_and_json();
    test_oracle_calibration_deterministic_and_sealed();
    test_oracle_calibration_strength();
    test_oracle_calibration_faults_two_sided();
    test_min_improvement_policy_from_calibration();

    std::cout << "test_rd_experiment_loop: " << (g_checks - g_failures)
              << "/" << g_checks << " checks passed\n";
    return (g_failures == 0) ? 0 : 1;
}
