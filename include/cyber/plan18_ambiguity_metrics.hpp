#pragma once

/*
 * Plan 18 ambiguity metrics (REQ-A18-07/08/09, CW_CHAT_SILENT_GUESS).
 *
 * Deterministic measurement over the real router (classify), mission compiler
 * (compile_narrative), controller execute() path and ConversationStore. It
 * extends the ambiguity study with:
 *   - a pre-registered 50-task fixture set with explicit ambiguity classes
 *     (multi-intent, mission-slot, meta-action, unambiguous);
 *   - class counts/confusion (ground truth vs detected) and candidate
 *     completeness;
 *   - clarification rate = clarifying turns / operator turns, with the
 *     per-ambiguous-scenario distribution (median/IQR);
 *   - turns-to-resolution from the first ambiguous operator turn to the
 *     resolved action (median/IQR), measured on the real controller path;
 *   - blind-operator reconstruction proxy (transcript-only parser) with
 *     Cohen's kappa; the human study remains NODATA:human-subjects-absent;
 *   - threshold calibration over a deterministic ambiguity-margin score on a
 *     pre-registered calibration/holdout split, selected by a fixed rule.
 *
 * Bars fixed by an independent operator pre-registration (clarification rate
 * and turns-to-resolution) stay typed NODATA:not-yet-calibrated: the
 * deterministic 50-task distribution is reported, not promoted to a bar.
 */

#include "cyber/conversation_slo.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {

inline constexpr std::string_view kPlan18AmbiguityMetricsSchema =
    "cyber.chat.ambiguity.metrics.v1";

enum class AmbiguityClass : uint8_t {
    Unambiguous = 0,
    MultiIntent,
    MissionSlot,
    MetaAction,
    EmptyInput,
    ForcedControl
};

const char* ambiguity_class_name(AmbiguityClass cls) noexcept;

/* Classifies a decision using the real detector's reason/primary/candidates.
 * ForcedControl is the matched-control class (policy.force_clarify). */
AmbiguityClass classify_ambiguity_class(std::string_view input,
                                        const AmbiguityDecision& decision);

enum class AmbiguitySplit : uint8_t { Calibration = 0, Holdout = 1 };
const char* ambiguity_split_name(AmbiguitySplit split) noexcept;

struct AmbiguityMetricFixture {
    std::string     id;
    std::string     input;
    bool            ambiguous      = false; /* pre-registered ground truth */
    std::string     expected;               /* intended resolved decision */
    AmbiguityClass  expected_class = AmbiguityClass::Unambiguous;
    AmbiguitySplit  split          = AmbiguitySplit::Calibration;
};

/* The fixed pre-registered 50-task operator set (30 ambiguous, 20
 * unambiguous; 25 calibration, 25 holdout). */
const std::vector<AmbiguityMetricFixture>& ambiguity_metric_fixtures();

struct AmbiguityClassCount {
    AmbiguityClass cls            = AmbiguityClass::Unambiguous;
    uint64_t       ground_truth   = 0;
    uint64_t       detected       = 0;
    uint64_t       correct        = 0;
};

struct AmbiguityCalibrationPoint {
    double   score_threshold = 0.0;
    uint64_t tp = 0;
    uint64_t fp = 0;
    uint64_t fn = 0;
    uint64_t tn = 0;
    double   recall = 0.0;
    double   unnecessary_clarification_rate = 0.0;
    double   precision = 0.0;
    double   balanced_accuracy = 0.0;
    double   brier_score = 0.0;
};

struct AmbiguityMetricsConfig {
    AmbiguityPolicy policy;
    uint32_t min_fixtures_for_bars             = 20;
    uint32_t ambiguity_recall_min_pct          = 100;
    uint32_t unnecessary_clarification_max_pct = 10;
    uint32_t reconstruction_min_pct            = 95;
    double   cohen_kappa_min                   = 0.80;
    std::vector<double> calibration_thresholds = {0.10, 0.25, 0.50, 0.75, 0.90};
};

struct AmbiguityMetricsReport {
    uint64_t fixtures           = 0;
    uint64_t ambiguous_total    = 0;
    uint64_t ambiguous_flagged  = 0;
    uint64_t ambiguous_missed   = 0; /* CW_CHAT_SILENT_GUESS */
    uint64_t unambiguous_total  = 0;
    uint64_t unambiguous_flagged = 0; /* unnecessary clarification */
    uint64_t candidate_misses   = 0;
    double   ambiguity_recall   = 0.0;
    double   unnecessary_clarification_rate = 0.0;

    std::vector<AmbiguityClassCount> class_counts;
    uint64_t class_total   = 0;
    uint64_t class_correct = 0;

    /* Clarification and resolution over the real controller/store path. */
    uint64_t       total_clarifying_turns = 0;
    uint64_t       total_operator_turns   = 0;
    double         clarification_rate     = 0.0;
    QuartileSummary clarification_rate_ambiguous; /* per ambiguous scenario */
    QuartileSummary turns_to_resolution;
    uint64_t       resolved   = 0;
    uint64_t       unresolved = 0;

    /* Transcript-only deterministic reconstruction proxy. */
    uint64_t    reconstruction_total   = 0;
    uint64_t    reconstruction_correct = 0;
    double      reconstruction_accuracy = 0.0;
    double      cohen_kappa             = 0.0;
    bool        kappa_defined           = false;
    std::string reconstruction_method;
    std::string human_study;

    /* Threshold calibration on the pre-registered split. */
    std::string calibration_selection_rule;
    bool        calibration_selected = false;
    double      calibrated_threshold_score = 0.0;
    AmbiguityCalibrationPoint calibration_split;
    AmbiguityCalibrationPoint holdout_split;
    std::vector<AmbiguityCalibrationPoint> threshold_sweep;

    std::string fixture_sha256;

    std::string verdict_ambiguity_recall;
    std::string verdict_unnecessary_clarification;
    std::string verdict_candidate_completeness;
    std::string verdict_class_taxonomy;
    std::string verdict_clarification_rate;
    std::string verdict_turns_to_resolution;
    std::string verdict_reconstruction_proxy;
    std::string verdict_reconstruction_human;
    std::string verdict_calibration;

    std::string receipt_sha256;
    std::string receipt_body;
    std::string receipt_json;
};

AmbiguityMetricsReport run_ambiguity_metrics_study(
    const AmbiguityMetricsConfig& config = {});

bool verify_ambiguity_metrics_receipt(const AmbiguityMetricsReport& report,
                                     std::string* reason = nullptr);

} // namespace cyber::control
