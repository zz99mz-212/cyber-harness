// Plan 38 canary/EV deterministic probe: prints JSON evidence of power
// calculations, sequential e-value validation and negative controls.
#include "cyber/experiment_validation.hpp"
#include "cyber/frontier_planner.hpp"

#include <cmath>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>

namespace {
using namespace cyber::validation;

std::string js(const std::string& s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) out += ' ';
        else out.push_back(static_cast<char>(c));
    }
    out.push_back('"');
    return out;
}

std::string pw(const EvPowerCalculation& p) {
    std::ostringstream o;
    o << "{\"status\":" << js(p.status)
      << ",\"n\":" << p.n
      << ",\"mde\":" << p.mde
      << ",\"sigma_delta\":" << p.sigma_delta
      << ",\"required_n\":" << p.required_n
      << ",\"achieved_power\":" << (std::isfinite(p.achieved_power) ? p.achieved_power : 0.0)
      << ",\"power_met\":" << (p.power_met ? "true" : "false")
      << ",\"detail\":" << js(p.detail) << "}";
    return o.str();
}

std::string dec(const EvDecision& d) {
    return "{\"ok\":" + std::string(d.ok ? "true" : "false") +
           ",\"verdict\":" + js(d.verdict) + ",\"reason\":" + js(d.reason) + "}";
}

std::string seq_summary(const EvSequentialValidation& r) {
    std::ostringstream o;
    o << "{\"ok\":" << (r.ok ? "true" : "false")
      << ",\"status\":" << js(r.status)
      << ",\"result_sha256\":" << js(r.result_sha256)
      << ",\"exact_paths\":" << r.exact_paths
      << ",\"exact_max_expected_e\":" << r.exact_max_expected_e
      << ",\"exact_false_stop_prob\":" << r.exact_false_stop_prob
      << ",\"supermartingale_bound_holds\":" << (r.supermartingale_bound_holds ? "true" : "false")
      << ",\"ville_bound_holds\":" << (r.ville_bound_holds ? "true" : "false")
      << ",\"null_rejects\":" << r.null_rejects
      << ",\"null_trials\":" << r.null_trials
      << ",\"null_stop_rate\":" << r.null_stop_rate
      << ",\"null_ci_lo\":" << r.null_ci_lo
      << ",\"null_ci_hi\":" << r.null_ci_hi
      << ",\"alt_rejects\":" << r.alt_rejects
      << ",\"alt_power\":" << r.alt_power
      << ",\"alt_mean_stop_time\":" << r.alt_mean_stop_time
      << ",\"token_savings\":" << r.token_savings
      << ",\"token_savings_alt\":" << r.token_savings_alt
      << ",\"negative_control_rejects\":" << r.negative_control_rejects
      << ",\"negative_control_trials\":" << r.negative_control_trials
      << ",\"negative_control_ok\":" << (r.negative_control_ok ? "true" : "false")
      << ",\"decision_verdict\":" << js(r.decision_verdict)
      << ",\"decision_reason\":" << js(r.decision_reason)
      << ",\"detail\":" << js(r.detail) << "}";
    return o.str();
}
} // namespace

int main() {
    const EvDesign v1 = default_ev_design("E-V1");
    const EvDesign v14 = default_ev_design("E-V14");
    const auto audit_ok = audit_ev_design_registry("benchmarks/eval_v2/prereg");
    const auto audit_bad = audit_ev_design_registry("benchmarks/eval_v2/prereg", 0.20);

    const auto seq = run_ev13_sequential_evalue_validation();
    EvSequentialConfig bad_cfg = seq.config;
    bad_cfg.alpha = 0.0;
    const auto seq_bad = run_ev13_sequential_evalue_validation(bad_cfg);
    std::string seq_json = serialize_ev_sequential_validation_json(seq);
    std::string seq_tampered = seq_json;
    const auto pos = seq_tampered.find("\"null_rejects\":");
    if (pos != std::string::npos) {
        const auto digit = seq_tampered.find_first_of("0123456789", pos);
        if (digit != std::string::npos)
            seq_tampered[digit] = seq_tampered[digit] == '9' ? '8' : '9';
    }
    EvSequentialValidation parsed_seq;
    std::string seq_why;
    const bool seq_json_ok = verify_ev_sequential_validation_json(
        seq_json, &parsed_seq, &seq_why);
    std::string seq_tamper_why;
    const bool seq_tamper_ok = verify_ev_sequential_validation_json(
        seq_tampered, nullptr, &seq_tamper_why);

    const EvDesign ev13 = default_ev_design("E-V13");
    EvObservation obs;
    obs.seeds_present = ev13.min_seeds;
    obs.miscoverage_delta = ev13.mde;
    obs.token_savings = 0.2;
    obs.miscoverage = 0.09;
    obs.miscoverage_ci_lo = 0.06;
    obs.miscoverage_ci_hi = 0.13;
    const auto dec_kill = evaluate_ev_decision(ev13, obs);
    obs.miscoverage = 0.045;
    obs.miscoverage_ci_lo = 0.03;
    obs.miscoverage_ci_hi = 0.06;
    const auto dec_inconclusive = evaluate_ev_decision(ev13, obs);
    obs.miscoverage_ci_hi = 0.045;
    obs.token_savings = 0.0;
    const auto dec_no_savings = evaluate_ev_decision(ev13, obs);
    obs.token_savings = 0.2;
    obs.miscoverage_ci_lo = std::numeric_limits<double>::quiet_NaN();
    obs.miscoverage_ci_hi = std::numeric_limits<double>::quiet_NaN();
    const auto dec_no_ci = evaluate_ev_decision(ev13, obs);

    std::cout << "{\"schema\":\"cyber.plan38.canary_ev_probe.v1\""
              << ",\"model_label\":\"MODEL:deterministic-synthetic-fixture\""
              << ",\"power\":{"
              << "\"e_v1_default\":" << pw(validate_ev_design_power(v1, kEvPowerFixtureSigmaDelta))
              << ",\"e_v1_negative_sigma\":" << pw(validate_ev_design_power(v1, 0.20))
              << ",\"e_v14_default\":" << pw(validate_ev_design_power(v14, kEvPowerFixtureSigmaDelta))
              << ",\"e_v10_zero_mde\":" << pw(compute_ev_power(30, 0.0, 0.05, 0.80, 0.03))
              << ",\"audit_default\":{\"power_checked\":" << audit_ok.power_checked
              << ",\"power_met_count\":" << audit_ok.power_met_count
              << ",\"power_not_applicable\":" << audit_ok.power_not_applicable
              << ",\"power_red\":" << audit_ok.power_red << "}"
              << ",\"audit_negative_sigma\":{\"power_checked\":" << audit_bad.power_checked
              << ",\"power_met_count\":" << audit_bad.power_met_count
              << ",\"power_not_applicable\":" << audit_bad.power_not_applicable
              << ",\"power_red\":" << audit_bad.power_red << "}"
              << ",\"fixture_sigma_delta\":" << kEvPowerFixtureSigmaDelta
              << ",\"fixture_label\":" << js(kEvPowerFixtureLabel)
              << "}"
              << ",\"sequential\":{\"valid\":" << seq_summary(seq)
              << ",\"invalid_config\":" << seq_summary(seq_bad)
              << ",\"json_verify_ok\":" << (seq_json_ok ? "true" : "false")
              << ",\"json_verify_reason\":" << js(seq_why)
              << ",\"tamper_rejected\":" << (seq_tamper_ok ? "false" : "true")
              << ",\"tamper_reason\":" << js(seq_tamper_why)
              << "}"
              << ",\"ev13_decision_controls\":{"
              << "\"ci_lower_gt_delta\":" << dec(dec_kill)
              << ",\"ci_crosses_delta\":" << dec(dec_inconclusive)
              << ",\"zero_token_savings\":" << dec(dec_no_savings)
              << ",\"missing_ci\":" << dec(dec_no_ci)
              << "}"
              << ",\"canary_controls\":{";
    const auto proofs = run_canary_nontautology_battery();
    std::size_t non_taut = 0;
    std::size_t clean_ok = 0;
    for (const auto& p : proofs) {
        if (p.nontautological) ++non_taut;
        if (p.clean_control_passed) ++clean_ok;
    }
    const auto unknown = probe_canary_gate("CW_38_99");
    std::cout << "\"proofs\":" << proofs.size()
              << ",\"non_tautological\":" << non_taut
              << ",\"clean_control_passed\":" << clean_ok
              << ",\"unknown_canary_tripped\":" << (unknown.tripped ? "true" : "false")
              << ",\"unknown_canary_clean_passed\":"
              << (unknown.clean_control_passed ? "true" : "false")
              << "}}\n";
    return 0;
}
