/*
 * test_plan18_ambiguity_metrics.cpp - Plan 18 ambiguity metrics closure tests.
 *
 * Covers:
 *   1. Pre-registered 50-task fixture set and class/split counts.
 *   2. Genuine measured recall, unnecessary-clarification, candidate and class
 *      taxonomy counts on the real router/controller/store.
 *   3. Clarification rate and turns-to-resolution distributions with honest
 *      NODATA:not-yet-calibrated bars.
 *   4. Transcript-only reconstruction proxy + Cohen's kappa; human study stays
 *      NODATA:human-subjects-absent.
 *   5. Threshold calibration on the pre-registered calibration/holdout split.
 *   6. Negative controls: always-ask, never-ask, truncated candidate list,
 *      impossible calibration threshold, insufficient fixtures.
 *   7. Receipt seal, field binding and tamper rejection (CW_CHAT_SILENT_GUESS
 *      and seal tamper controls).
 */

#include "cyber/plan18_ambiguity_metrics.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace cyber::control;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)   \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

#define CHECK_MSG(cond, msg, detail)                                                  \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)   \
                      << " :: " << (detail) << "\n";                                  \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

bool near(double a, double b, double eps = 1e-9) {
    return std::fabs(a - b) <= eps;
}

const AmbiguityClassCount* find_class(const AmbiguityMetricsReport& report,
                                      AmbiguityClass cls) {
    for (const AmbiguityClassCount& c : report.class_counts) {
        if (c.cls == cls) return &c;
    }
    return nullptr;
}

bool is_verdict_vocabulary(const std::string& verdict) {
    if (verdict == "OBSERVED" || verdict == "TARGET") return true;
    return verdict.rfind("NODATA:", 0) == 0;
}

bool test_fixture_set_preregistered() {
    const auto& fixtures = ambiguity_metric_fixtures();
    CHECK(fixtures.size() == 50, "pre-registered set has exactly 50 tasks");
    uint64_t ambiguous = 0;
    uint64_t unambiguous = 0;
    uint64_t calibration = 0;
    uint64_t holdout = 0;
    uint64_t multi = 0;
    uint64_t mission = 0;
    uint64_t meta = 0;
    for (const AmbiguityMetricFixture& f : fixtures) {
        CHECK(!f.id.empty(), "fixture id present");
        CHECK(!f.input.empty(), "fixture input present");
        CHECK(!f.expected.empty(), "fixture expected present");
        if (f.ambiguous) ++ambiguous; else ++unambiguous;
        if (f.split == AmbiguitySplit::Calibration) ++calibration; else ++holdout;
        if (f.ambiguous) {
            if (f.expected_class == AmbiguityClass::MultiIntent) ++multi;
            if (f.expected_class == AmbiguityClass::MissionSlot) ++mission;
            if (f.expected_class == AmbiguityClass::MetaAction) ++meta;
        } else {
            CHECK(f.expected_class == AmbiguityClass::Unambiguous,
                  "unambiguous fixture has unambiguous class");
        }
    }
    CHECK(ambiguous == 30, "30 ambiguous tasks");
    CHECK(unambiguous == 20, "20 unambiguous tasks");
    CHECK(calibration == 25 && holdout == 25, "25/25 calibration/holdout split");
    CHECK(multi == 14, "14 multi-intent tasks");
    CHECK(mission == 12, "12 mission-slot tasks");
    CHECK(meta == 4, "4 meta-action tasks");
    return true;
}

bool test_detector_classes_and_empty_input() {
    const AmbiguityDecision multi = detect_ambiguity("status and pause");
    CHECK(multi.ambiguous, "two intents are ambiguous");
    CHECK(classify_ambiguity_class("status and pause", multi) ==
              AmbiguityClass::MultiIntent,
          "multi-intent class");

    const AmbiguityDecision mission =
        detect_ambiguity("build the parser or the lexer");
    CHECK(mission.ambiguous, "mission disjunction is ambiguous");
    CHECK(classify_ambiguity_class("build the parser or the lexer", mission) ==
              AmbiguityClass::MissionSlot,
          "mission-slot class");

    const AmbiguityDecision meta = detect_ambiguity("help me pause");
    CHECK(meta.ambiguous, "help naming an action is ambiguous");
    CHECK(classify_ambiguity_class("help me pause", meta) ==
              AmbiguityClass::MetaAction,
          "meta-action class");

    const AmbiguityDecision plain = detect_ambiguity("status");
    CHECK(!plain.ambiguous, "one intent is unambiguous");
    CHECK(classify_ambiguity_class("status", plain) ==
              AmbiguityClass::Unambiguous,
          "unambiguous class");

    const AmbiguityDecision empty = detect_ambiguity("   ");
    CHECK(!empty.ambiguous, "empty input is not routed");
    CHECK(empty.reason == "NODATA:empty-input", "empty input typed NODATA");
    CHECK(classify_ambiguity_class("   ", empty) == AmbiguityClass::EmptyInput,
          "empty-input class");

    CHECK(std::string(ambiguity_class_name(AmbiguityClass::MetaAction)) ==
              "meta_action",
          "class name stable");
    CHECK(std::string(ambiguity_split_name(AmbiguitySplit::Holdout)) == "holdout",
          "split name stable");
    return true;
}

bool test_default_metrics_measured() {
    const AmbiguityMetricsReport report = run_ambiguity_metrics_study();
    CHECK(report.fixtures == 50, "50 fixtures measured");
    CHECK(report.ambiguous_total == 30, "30 ambiguous fixtures measured");
    CHECK(report.unambiguous_total == 20, "20 unambiguous fixtures measured");
    CHECK(report.ambiguous_missed == 0,
          "CW_CHAT_SILENT_GUESS: no ambiguous fixture silently guessed");
    CHECK(report.ambiguous_flagged == report.ambiguous_total,
          "ambiguity recall is 100%");
    CHECK(report.unambiguous_flagged * 100 <= report.unambiguous_total * 10,
          "unnecessary clarification <= 10%");
    CHECK(report.candidate_misses == 0,
          "every intended decision is in the candidate list");
    CHECK(near(report.ambiguity_recall, 1.0), "recall value 1.0");
    CHECK(near(report.unnecessary_clarification_rate, 0.0),
          "unnecessary clarification rate 0.0");

    CHECK(report.class_total == 50, "50 class labels");
    CHECK(report.class_correct == 50, "all fixtures classified correctly");
    const AmbiguityClassCount* un = find_class(report, AmbiguityClass::Unambiguous);
    const AmbiguityClassCount* mi = find_class(report, AmbiguityClass::MultiIntent);
    const AmbiguityClassCount* ms = find_class(report, AmbiguityClass::MissionSlot);
    const AmbiguityClassCount* ma = find_class(report, AmbiguityClass::MetaAction);
    const AmbiguityClassCount* em = find_class(report, AmbiguityClass::EmptyInput);
    const AmbiguityClassCount* fc = find_class(report, AmbiguityClass::ForcedControl);
    CHECK(un && un->ground_truth == 20 && un->detected == 20 && un->correct == 20,
          "unambiguous class counts");
    CHECK(mi && mi->ground_truth == 14 && mi->detected == 14 && mi->correct == 14,
          "multi-intent class counts");
    CHECK(ms && ms->ground_truth == 12 && ms->detected == 12 && ms->correct == 12,
          "mission-slot class counts");
    CHECK(ma && ma->ground_truth == 4 && ma->detected == 4 && ma->correct == 4,
          "meta-action class counts");
    CHECK(em && em->ground_truth == 0 && em->detected == 0, "empty-input count zero");
    CHECK(fc && fc->ground_truth == 0 && fc->detected == 0,
          "forced-control count zero");

    CHECK(report.total_operator_turns > 0, "operator turns counted");
    CHECK(report.total_clarifying_turns > 0, "clarifying turns counted");
    CHECK(report.clarification_rate > 0.0 && report.clarification_rate < 1.0,
          "clarification rate is a bounded fraction");
    CHECK(report.clarification_rate_ambiguous.n == 30,
          "per-ambiguous-scenario rate n=30");
    CHECK(report.clarification_rate_ambiguous.q1 <=
              report.clarification_rate_ambiguous.median &&
          report.clarification_rate_ambiguous.median <=
              report.clarification_rate_ambiguous.q3,
          "clarification rate quartiles ordered");

    CHECK(report.resolved == 30, "all 30 ambiguous tasks resolved");
    CHECK(report.unresolved == 0, "no unresolved scenario");
    CHECK(report.turns_to_resolution.n == 30, "turns-to-resolution n=30");
    CHECK(report.turns_to_resolution.min >= 1.0,
          "turns-to-resolution at least one operator turn");
    CHECK(report.turns_to_resolution.median >= 2.0,
          "clarification costs at least the ambiguous turn plus an answer");
    CHECK(report.turns_to_resolution.q1 <= report.turns_to_resolution.median &&
          report.turns_to_resolution.median <= report.turns_to_resolution.q3,
          "turns-to-resolution quartiles ordered");

    CHECK(report.reconstruction_total == 50, "every fixture reconstructed");
    CHECK(report.reconstruction_accuracy >= 0.95,
          "reconstruction proxy accuracy >= 95%");
    CHECK(report.kappa_defined, "kappa is defined");
    CHECK(report.cohen_kappa >= 0.80, "Cohen's kappa >= 0.80");
    CHECK(report.human_study == "NODATA:human-subjects-absent",
          "human study typed NODATA");
    CHECK(report.verdict_reconstruction_human == "NODATA:human-subjects-absent",
          "human reconstruction verdict NODATA");

    CHECK(report.verdict_ambiguity_recall == "OBSERVED", "recall OBSERVED");
    CHECK(report.verdict_unnecessary_clarification == "OBSERVED",
          "unnecessary clarification OBSERVED");
    CHECK(report.verdict_candidate_completeness == "OBSERVED",
          "candidate completeness OBSERVED");
    CHECK(report.verdict_class_taxonomy == "OBSERVED", "class taxonomy OBSERVED");
    CHECK(report.verdict_clarification_rate == "NODATA:not-yet-calibrated",
          "clarification rate bar not calibrated");
    CHECK(report.verdict_turns_to_resolution == "NODATA:not-yet-calibrated",
          "turns-to-resolution bar not calibrated");
    CHECK(report.verdict_reconstruction_proxy == "OBSERVED",
          "reconstruction proxy OBSERVED");
    CHECK(report.verdict_calibration == "OBSERVED", "calibration OBSERVED");

    const std::vector<std::string> verdicts = {
        report.verdict_ambiguity_recall,
        report.verdict_unnecessary_clarification,
        report.verdict_candidate_completeness,
        report.verdict_class_taxonomy,
        report.verdict_clarification_rate,
        report.verdict_turns_to_resolution,
        report.verdict_reconstruction_proxy,
        report.verdict_reconstruction_human,
        report.verdict_calibration};
    for (const std::string& verdict : verdicts) {
        CHECK_MSG(is_verdict_vocabulary(verdict), "verdict vocabulary", verdict);
    }
    CHECK(report.receipt_json.find("GREEN") == std::string::npos,
          "receipt never emits a bare GREEN");
    CHECK(report.fixture_sha256.size() == 64, "fixture sha sealed");
    CHECK(report.receipt_sha256.size() == 64, "receipt sha sealed");
    return true;
}

bool test_threshold_calibration() {
    const AmbiguityMetricsReport report = run_ambiguity_metrics_study();
    CHECK(report.calibration_selected, "calibration selected a threshold");
    CHECK(near(report.calibrated_threshold_score, 0.50),
          "selected threshold is 0.50 from the fixed sweep/rule");
    CHECK(report.threshold_sweep.size() == 5, "five pre-registered thresholds");
    CHECK(report.calibration_split.tp == 15 && report.calibration_split.fp == 0 &&
              report.calibration_split.fn == 0 && report.calibration_split.tn == 10,
          "calibration split confusion counts");
    CHECK(report.holdout_split.tp == 15 && report.holdout_split.fp == 0 &&
              report.holdout_split.fn == 0 && report.holdout_split.tn == 10,
          "holdout split confusion counts");
    CHECK(near(report.holdout_split.recall, 1.0), "holdout recall 1.0");
    CHECK(near(report.holdout_split.unnecessary_clarification_rate, 0.0),
          "holdout unnecessary clarification 0.0");
    CHECK(report.holdout_split.brier_score >= 0.0 &&
              report.holdout_split.brier_score <= 1.0,
          "brier score in [0,1]");

    bool low_threshold_ok = false;
    bool high_threshold_misses = false;
    for (const AmbiguityCalibrationPoint& p : report.threshold_sweep) {
        if (near(p.score_threshold, 0.25) && near(p.recall, 1.0) &&
            near(p.unnecessary_clarification_rate, 0.0)) {
            low_threshold_ok = true;
        }
        if (near(p.score_threshold, 0.75) && p.recall < 1.0 && p.fn > 0 &&
            p.unnecessary_clarification_rate == 0.0) {
            high_threshold_misses = true;
        }
    }
    CHECK(low_threshold_ok, "low threshold achieves recall 1.0");
    CHECK(high_threshold_misses, "high threshold trades recall away");
    return true;
}

bool test_receipt_verify_and_tamper() {
    const AmbiguityMetricsReport report = run_ambiguity_metrics_study();
    const AmbiguityMetricsReport second = run_ambiguity_metrics_study();
    CHECK(report.receipt_sha256 == second.receipt_sha256,
          "deterministic receipt seal across runs");
    CHECK(report.receipt_body == second.receipt_body,
          "deterministic receipt body across runs");

    std::string reason;
    CHECK(verify_ambiguity_metrics_receipt(report, &reason),
          "valid receipt verifies");
    CHECK(reason == "OBSERVED", "verify reason OBSERVED");

    AmbiguityMetricsReport tampered = report;
    tampered.ambiguous_missed += 1;
    CHECK(!verify_ambiguity_metrics_receipt(tampered, &reason),
          "tampered count is rejected");
    CHECK(reason == "NODATA:receipt-field-mismatch", "typed field tamper reason");

    tampered = report;
    tampered.receipt_body.push_back(' ');
    CHECK(!verify_ambiguity_metrics_receipt(tampered, &reason),
          "tampered body is rejected");
    CHECK(reason == "NODATA:receipt-digest-mismatch", "typed digest tamper reason");

    tampered = report;
    tampered.receipt_sha256.clear();
    CHECK(!verify_ambiguity_metrics_receipt(tampered, &reason),
          "missing seal is rejected");
    CHECK(reason == "NODATA:receipt-missing", "typed missing seal reason");

    tampered = report;
    tampered.receipt_json = "{}";
    CHECK(!verify_ambiguity_metrics_receipt(tampered, &reason),
          "missing receipt json binding is rejected");
    CHECK(reason == "NODATA:receipt-json-mismatch", "typed json tamper reason");

    tampered = report;
    tampered.calibration_selected = !report.calibration_selected;
    CHECK(!verify_ambiguity_metrics_receipt(tampered, &reason),
          "tampered calibration flag is rejected");
    CHECK(reason == "NODATA:receipt-field-mismatch",
          "typed calibration tamper reason");
    return true;
}

bool test_negative_control_always_ask() {
    AmbiguityMetricsConfig config;
    config.policy.force_clarify = true;
    const AmbiguityMetricsReport report = run_ambiguity_metrics_study(config);
    CHECK(report.unambiguous_flagged == report.unambiguous_total,
          "always-ask flags every unambiguous fixture");
    CHECK(report.verdict_unnecessary_clarification == "TARGET",
          "always-ask unnecessary-clarification verdict is TARGET");
    CHECK(report.verdict_class_taxonomy == "TARGET",
          "always-ask fails the class taxonomy via forced_control");
    const AmbiguityClassCount* fc = find_class(report, AmbiguityClass::ForcedControl);
    CHECK(fc && fc->detected == report.unambiguous_total,
          "forced-control class counts the false clarifications");
    CHECK(report.total_clarifying_turns >= report.fixtures,
          "always-ask asks on every fixture turn");
    CHECK(report.total_clarifying_turns > report.ambiguous_total,
          "always-ask clarifies beyond the truly ambiguous set");
    return true;
}

bool test_negative_control_never_ask() {
    AmbiguityMetricsConfig config;
    config.policy.margin_threshold = 0.0;
    config.policy.use_mission_questions = false;
    const AmbiguityMetricsReport report = run_ambiguity_metrics_study(config);
    CHECK(report.ambiguous_missed > 0,
          "CW_CHAT_SILENT_GUESS: never-ask misses ambiguous fixtures");
    CHECK(report.ambiguous_flagged < report.ambiguous_total,
          "never-ask recall is below 100%");
    CHECK(report.verdict_ambiguity_recall == "TARGET",
          "never-ask recall verdict is TARGET");
    CHECK(report.verdict_class_taxonomy == "TARGET",
          "never-ask misclassifies ambiguous fixtures as unambiguous");
    CHECK(report.total_clarifying_turns == 0,
          "never-ask asks no clarifying turn");
    CHECK(report.verdict_candidate_completeness == "TARGET",
          "never-ask drops mission-slot candidates");
    return true;
}

bool test_negative_control_truncated_candidates() {
    AmbiguityMetricsConfig config;
    config.policy.max_candidates = 1;
    const AmbiguityMetricsReport report = run_ambiguity_metrics_study(config);
    CHECK(report.candidate_misses > 0,
          "truncated candidate list misses intended decisions");
    CHECK(report.verdict_candidate_completeness == "TARGET",
          "truncated candidate list fails candidate completeness");
    CHECK(report.ambiguous_missed == 0,
          "truncation control still flags ambiguity (not a silent guess)");
    return true;
}

bool test_negative_control_impossible_calibration_threshold() {
    AmbiguityMetricsConfig config;
    config.calibration_thresholds = {1.10};
    const AmbiguityMetricsReport report = run_ambiguity_metrics_study(config);
    CHECK(!report.calibration_selected,
          "impossible threshold selects nothing");
    CHECK(report.threshold_sweep.size() == 1, "sweep carries the single threshold");
    CHECK(report.calibration_split.tp == 0 &&
              report.calibration_split.fn == 15,
          "impossible threshold misses every calibration positive");
    CHECK(report.holdout_split.tp == 0 && report.holdout_split.fn == 15,
          "impossible threshold misses every holdout positive");
    CHECK(report.verdict_calibration == "TARGET",
          "impossible threshold calibration verdict is TARGET");
    return true;
}

bool test_insufficient_fixtures_typed_nodata() {
    AmbiguityMetricsConfig config;
    config.min_fixtures_for_bars = 51;
    const AmbiguityMetricsReport report = run_ambiguity_metrics_study(config);
    CHECK(report.verdict_ambiguity_recall == "NODATA:insufficient-fixtures",
          "recall is NODATA below fixture floor");
    CHECK(report.verdict_unnecessary_clarification ==
              "NODATA:insufficient-fixtures",
          "unnecessary clarification is NODATA below fixture floor");
    CHECK(report.verdict_class_taxonomy == "NODATA:insufficient-fixtures",
          "class taxonomy is NODATA below fixture floor");
    CHECK(report.verdict_reconstruction_proxy == "NODATA:insufficient-fixtures",
          "reconstruction is NODATA below fixture floor");
    CHECK(report.verdict_calibration == "NODATA:insufficient-fixtures",
          "calibration is NODATA below fixture floor");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"fixture_set_preregistered", test_fixture_set_preregistered},
        {"detector_classes_and_empty_input", test_detector_classes_and_empty_input},
        {"default_metrics_measured", test_default_metrics_measured},
        {"threshold_calibration", test_threshold_calibration},
        {"receipt_verify_and_tamper", test_receipt_verify_and_tamper},
        {"negative_control_always_ask", test_negative_control_always_ask},
        {"negative_control_never_ask", test_negative_control_never_ask},
        {"negative_control_truncated_candidates",
         test_negative_control_truncated_candidates},
        {"negative_control_impossible_calibration_threshold",
         test_negative_control_impossible_calibration_threshold},
        {"insufficient_fixtures_typed_nodata",
         test_insufficient_fixtures_typed_nodata},
    };
    for (const Case& c : cases) {
        if (c.fn()) {
            ++g_passed;
            std::cout << "[PASS] " << c.name << "\n";
        } else {
            std::cerr << "[FAIL] " << c.name << "\n";
        }
    }
    std::cout << "test_plan18_ambiguity_metrics: " << g_passed << " passed, "
              << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
