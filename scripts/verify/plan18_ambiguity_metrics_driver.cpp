/*
 * plan18_ambiguity_metrics_driver.cpp - emits the Plan 18 ambiguity metrics
 * study and its negative/tamper controls as one JSON document.
 *
 * Consumed by scripts/verify/plan18_ambiguity_metrics_gate.py.
 */

#include "cyber/plan18_ambiguity_metrics.hpp"

#include <cstdint>
#include <cstdio>
#include <sstream>
#include <string>

using namespace cyber::control;

namespace {

std::string json_bool(bool v) { return v ? "true" : "false"; }

} // namespace

int main() {
    const AmbiguityMetricsReport first = run_ambiguity_metrics_study();
    const AmbiguityMetricsReport second = run_ambiguity_metrics_study();
    std::string verify_reason;
    const bool verified = verify_ambiguity_metrics_receipt(first, &verify_reason);

    /* Negative controls. */
    AmbiguityMetricsConfig always_config;
    always_config.policy.force_clarify = true;
    const AmbiguityMetricsReport always =
        run_ambiguity_metrics_study(always_config);

    AmbiguityMetricsConfig never_config;
    never_config.policy.margin_threshold = 0.0;
    never_config.policy.use_mission_questions = false;
    const AmbiguityMetricsReport never = run_ambiguity_metrics_study(never_config);

    AmbiguityMetricsConfig trunc_config;
    trunc_config.policy.max_candidates = 1;
    const AmbiguityMetricsReport trunc =
        run_ambiguity_metrics_study(trunc_config);

    AmbiguityMetricsConfig cal_config;
    cal_config.calibration_thresholds = {1.10};
    const AmbiguityMetricsReport cal = run_ambiguity_metrics_study(cal_config);

    /* Tamper controls on the sealed receipt view. */
    std::string tamper_count_reason;
    AmbiguityMetricsReport tamper_count = first;
    tamper_count.ambiguous_missed += 1;
    const bool tamper_count_rejected =
        !verify_ambiguity_metrics_receipt(tamper_count, &tamper_count_reason);

    std::string tamper_digest_reason;
    AmbiguityMetricsReport tamper_digest = first;
    tamper_digest.receipt_body.push_back(' ');
    const bool tamper_digest_rejected =
        !verify_ambiguity_metrics_receipt(tamper_digest, &tamper_digest_reason);

    std::string tamper_missing_reason;
    AmbiguityMetricsReport tamper_missing = first;
    tamper_missing.receipt_sha256.clear();
    const bool tamper_missing_rejected =
        !verify_ambiguity_metrics_receipt(tamper_missing, &tamper_missing_reason);

    std::string tamper_cal_reason;
    AmbiguityMetricsReport tamper_cal = first;
    tamper_cal.calibration_selected = !first.calibration_selected;
    const bool tamper_cal_rejected =
        !verify_ambiguity_metrics_receipt(tamper_cal, &tamper_cal_reason);

    std::ostringstream out;
    out << "{\"schema\":\"cyber.plan18_ambiguity_metrics_driver.v1\""
        << ",\"metrics_receipt\":" << first.receipt_json
        << ",\"metrics_verify\":\"" << verify_reason << "\""
        << ",\"metrics_verified\":" << json_bool(verified)
        << ",\"determinism\":{\"run1_receipt_sha256\":\""
        << first.receipt_sha256 << "\""
        << ",\"run2_receipt_sha256\":\"" << second.receipt_sha256 << "\""
        << ",\"body_identical\":"
        << json_bool(first.receipt_body == second.receipt_body)
        << ",\"identical\":"
        << json_bool(first.receipt_sha256 == second.receipt_sha256) << "}"
        << ",\"negative_controls\":{"
        << "\"always_ask\":{\"unnecessary_verdict\":\""
        << always.verdict_unnecessary_clarification
        << "\",\"class_verdict\":\"" << always.verdict_class_taxonomy
        << "\",\"unambiguous_flagged\":" << always.unambiguous_flagged
        << ",\"unambiguous_total\":" << always.unambiguous_total
        << ",\"clarifying_turns\":" << always.total_clarifying_turns
        << ",\"operator_turns\":" << always.total_operator_turns << "}"
        << ",\"never_ask\":{\"recall_verdict\":\""
        << never.verdict_ambiguity_recall
        << "\",\"class_verdict\":\"" << never.verdict_class_taxonomy
        << "\",\"candidate_verdict\":\"" << never.verdict_candidate_completeness
        << "\",\"ambiguous_missed\":" << never.ambiguous_missed
        << ",\"clarifying_turns\":" << never.total_clarifying_turns << "}"
        << ",\"truncated_candidates\":{\"candidate_verdict\":\""
        << trunc.verdict_candidate_completeness
        << "\",\"candidate_misses\":" << trunc.candidate_misses
        << ",\"ambiguous_missed\":" << trunc.ambiguous_missed << "}"
        << ",\"impossible_calibration_threshold\":{\"selected\":"
        << json_bool(cal.calibration_selected)
        << ",\"calibration_verdict\":\"" << cal.verdict_calibration
        << "\",\"calibration_tp\":" << cal.calibration_split.tp
        << ",\"calibration_fn\":" << cal.calibration_split.fn
        << ",\"holdout_tp\":" << cal.holdout_split.tp
        << ",\"holdout_fn\":" << cal.holdout_split.fn << "}"
        << "},\"tamper_controls\":{"
        << "\"count_rejected\":" << json_bool(tamper_count_rejected)
        << ",\"count_reason\":\"" << tamper_count_reason << "\""
        << ",\"digest_rejected\":" << json_bool(tamper_digest_rejected)
        << ",\"digest_reason\":\"" << tamper_digest_reason << "\""
        << ",\"missing_rejected\":" << json_bool(tamper_missing_rejected)
        << ",\"missing_reason\":\"" << tamper_missing_reason << "\""
        << ",\"calibration_flag_rejected\":" << json_bool(tamper_cal_rejected)
        << ",\"calibration_flag_reason\":\"" << tamper_cal_reason << "\""
        << "}}\n";
    std::printf("%s", out.str().c_str());
    return 0;
}
