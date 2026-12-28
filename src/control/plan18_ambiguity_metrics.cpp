/*
 * plan18_ambiguity_metrics.cpp - genuine measured Plan 18 ambiguity metrics.
 *
 * All measurements run over the real deterministic router (classify), mission
 * compiler (compile_narrative), controller execute() and ConversationStore.
 * Fixtures are pre-registered in this translation unit (50 tasks, 25/25
 * calibration/holdout split). No wall-clock data enters the sealed receipt.
 */

#include "cyber/plan18_ambiguity_metrics.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {
namespace {

std::string trim_copy(std::string_view s) {
    size_t begin = 0;
    size_t end   = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return std::string(s.substr(begin, end - begin));
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20U) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(
                                      static_cast<unsigned char>(c)));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

std::string fixed(double value, int precision) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(precision) << value;
    return os.str();
}

std::string fixed_ratio(uint64_t num, uint64_t den) {
    if (den == 0) return "NODATA";
    return fixed(static_cast<double>(num) / static_cast<double>(den), 6);
}

std::vector<std::string> candidate_labels(const AmbiguityDecision& decision) {
    std::vector<std::string> out;
    for (const AmbiguityCandidate& candidate : decision.candidates) {
        if (std::find(out.begin(), out.end(), candidate.label) == out.end()) {
            out.push_back(candidate.label);
        }
    }
    return out;
}

std::vector<std::string> parse_question_candidates(std::string_view question) {
    std::vector<std::string> out;
    const size_t marker = question.find("candidates: [");
    if (marker == std::string_view::npos) return out;
    const size_t start = marker + std::string_view("candidates: [").size();
    const size_t end   = question.find(']', start);
    if (end == std::string_view::npos) return out;
    std::string_view list = question.substr(start, end - start);
    while (!list.empty()) {
        const size_t comma = list.find(',');
        const std::string item =
            trim_copy(comma == std::string_view::npos ? list : list.substr(0, comma));
        if (!item.empty() && std::find(out.begin(), out.end(), item) == out.end()) {
            out.push_back(item);
        }
        if (comma == std::string_view::npos) break;
        list.remove_prefix(comma + 1);
    }
    return out;
}

Intent intent_from_label(std::string_view label) {
    for (uint8_t i = 0; i <= static_cast<uint8_t>(Intent::Unknown); ++i) {
        const Intent intent = static_cast<Intent>(i);
        if (label == intent_name(intent)) return intent;
    }
    return Intent::Unknown;
}

double percentile_double(const std::vector<double>& sorted, double p) {
    if (sorted.empty()) return 0.0;
    const double pos = p * static_cast<double>(sorted.size() - 1);
    const auto lo = static_cast<size_t>(pos);
    const size_t hi = std::min(sorted.size() - 1, lo + 1);
    const double frac = pos - static_cast<double>(lo);
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

QuartileSummary summarize_quartiles(std::vector<double> values) {
    QuartileSummary out;
    out.n = values.size();
    if (values.empty()) return out;
    std::sort(values.begin(), values.end());
    out.min    = values.front();
    out.q1     = percentile_double(values, 0.25);
    out.median = percentile_double(values, 0.50);
    out.q3     = percentile_double(values, 0.75);
    out.max    = values.back();
    return out;
}

double cohen_kappa(const std::vector<std::pair<std::string, std::string>>& pairs,
                   bool* kappa_defined) {
    if (kappa_defined != nullptr) *kappa_defined = false;
    if (pairs.empty()) return 0.0;
    std::map<std::string, uint64_t> truth;
    std::map<std::string, uint64_t> predicted;
    uint64_t agree = 0;
    for (const auto& [actual, guessed] : pairs) {
        ++truth[actual];
        ++predicted[guessed];
        if (actual == guessed) ++agree;
    }
    const double n = static_cast<double>(pairs.size());
    double expected = 0.0;
    for (const auto& [label, count] : truth) {
        const auto it = predicted.find(label);
        if (it == predicted.end()) continue;
        expected += (static_cast<double>(count) / n) *
                    (static_cast<double>(it->second) / n);
    }
    if (expected >= 1.0) return 0.0;
    if (kappa_defined != nullptr) *kappa_defined = true;
    const double observed = static_cast<double>(agree) / n;
    return (observed - expected) / (1.0 - expected);
}

std::string blind_reconstruct(const std::vector<Turn>& transcript) {
    for (size_t i = 0; i < transcript.size(); ++i) {
        if (transcript[i].role != Role::Controller ||
            transcript[i].intent != "clarify") {
            continue;
        }
        const std::vector<std::string> candidates =
            parse_question_candidates(transcript[i].text);
        for (size_t j = i + 1; j < transcript.size(); ++j) {
            if (transcript[j].role != Role::Operator) continue;
            const std::string& answer = transcript[j].text;
            for (const std::string& candidate : candidates) {
                if (answer == candidate) return candidate;
            }
            const size_t meant = answer.find("meant ");
            if (meant != std::string::npos) {
                return trim_copy(answer.substr(meant + 6));
            }
            return "unresolved";
        }
    }
    for (const Turn& turn : transcript) {
        if (turn.role == Role::Controller && !turn.intent.empty() &&
            turn.intent != "resolved" && turn.intent != "clarify") {
            return turn.intent;
        }
    }
    for (const Turn& turn : transcript) {
        if (turn.role != Role::Operator) continue;
        const Intent routed = classify(turn.text);
        return routed == Intent::Unknown ? "free-form" : intent_name(routed);
    }
    return "unresolved";
}

struct ScenarioResult {
    bool         resolved         = false;
    std::string  reconstructed;
    uint32_t     operator_turns   = 0;
    uint32_t     clarifying_turns = 0;
};

ScenarioResult run_scenario(const AmbiguityMetricFixture& fixture,
                            const AmbiguityPolicy& policy) {
    ScenarioResult out;
    ConversationStore store(":memory:");
    const std::string conversation =
        store.create_conversation("plan18-amb-metrics:" + fixture.id);
    std::string parent;

    auto append = [&](Role role, const std::string& text, const std::string& intent) {
        const Turn turn = store.append_turn(conversation, parent, role, text, intent, {},
                                            RenderClass::NoData);
        parent = turn.id;
        return turn;
    };

    append(Role::Operator, fixture.input, "operator");
    ++out.operator_turns;

    const AmbiguityDecision decision = detect_ambiguity(fixture.input, policy);
    const std::string chosen = fixture.expected;
    if (decision.ambiguous) {
        append(Role::Controller, decision.question, "clarify");
        ++out.clarifying_turns;
        const std::vector<std::string> candidates = candidate_labels(decision);
        const bool hit = std::find(candidates.begin(), candidates.end(),
                                   fixture.expected) != candidates.end();
        append(Role::Operator,
               hit ? fixture.expected : ("none of these; I meant " + fixture.expected),
               "operator");
        ++out.operator_turns;
    }

    std::string initial_arg;
    if (!decision.ambiguous) {
        const std::string trimmed_input = trim_copy(fixture.input);
        std::string_view rest = trimmed_input;
        while (!rest.empty() && rest.front() == '/') rest.remove_prefix(1);
        const size_t space = rest.find(' ');
        if (space != std::string_view::npos) {
            initial_arg = trim_copy(rest.substr(space + 1));
        }
    }

    const Intent intent = intent_from_label(chosen);
    IntentContext ctx;
    ctx.store           = &store;
    ctx.conversation_id = conversation;
    ctx.parent_turn_id  = parent;
    std::string card;
    if (intent != Intent::Unknown) {
        card = execute(intent, ctx, initial_arg);
        if (card.rfind("NODATA:arg-absent", 0) == 0) {
            append(Role::Controller, "argument required: " + card, "clarify");
            ++out.clarifying_turns;
            append(Role::Operator, "TASK-plan18-50", "operator");
            ++out.operator_turns;
            ctx.parent_turn_id = parent;
            card = execute(intent, ctx, "TASK-plan18-50");
        }
        out.resolved = !card.empty() && card.rfind("NODATA:arg-absent", 0) != 0;
    } else if (chosen == "free-form") {
        card = execute(Intent::Unknown, ctx, fixture.input);
        out.resolved = !card.empty();
    } else {
        /* Mission-slot candidate: no actuator; resolution is explicit. */
        card = "NODATA:mission-slot-resolved:" + chosen;
        out.resolved = !chosen.empty();
    }
    parent = ctx.parent_turn_id;
    append(Role::Controller,
           "resolution: " + (card.empty() ? chosen : card), "resolved");
    const std::vector<Turn> transcript = store.history(conversation);
    out.reconstructed = blind_reconstruct(transcript);
    return out;
}

/* Deterministic ambiguity-margin score, derived from the detector's own
 * candidate shares: router score = 1 - top_share when >=2 intents vote;
 * a genuine mission-slot question scores 1.0. It is a rule score, not a
 * learned probability; calibration is threshold calibration on this score. */
double ambiguity_margin_score(const AmbiguityDecision& decision) {
    if (decision.reason == "NODATA:empty-input") return 0.0;
    std::set<std::string> router_labels;
    double top_share = 0.0;
    bool mission = false;
    for (const AmbiguityCandidate& candidate : decision.candidates) {
        if (candidate.source == "router") {
            router_labels.insert(candidate.label);
            top_share = std::max(top_share, candidate.share);
        } else if (candidate.source.rfind("mission:", 0) == 0) {
            mission = true;
        }
    }
    double score = 0.0;
    if (router_labels.size() >= 2) {
        score = std::max(score, 1.0 - top_share);
    }
    if (mission) score = std::max(score, 1.0);
    return std::max(0.0, std::min(1.0, score));
}

struct ScoredFixture {
    bool           ambiguous = false;
    double         score     = 0.0;
    AmbiguitySplit split     = AmbiguitySplit::Calibration;
};

AmbiguityCalibrationPoint evaluate_point(const std::vector<ScoredFixture>& scored,
                                         AmbiguitySplit split,
                                         double threshold) {
    AmbiguityCalibrationPoint point;
    point.score_threshold = threshold;
    double squared_error = 0.0;
    uint64_t n = 0;
    for (const ScoredFixture& item : scored) {
        if (item.split != split) continue;
        ++n;
        const bool predicted = item.score >= threshold;
        const double target  = item.ambiguous ? 1.0 : 0.0;
        const double diff    = item.score - target;
        squared_error += diff * diff;
        if (item.ambiguous && predicted) ++point.tp;
        else if (!item.ambiguous && predicted) ++point.fp;
        else if (item.ambiguous && !predicted) ++point.fn;
        else ++point.tn;
    }
    const uint64_t positives = point.tp + point.fn;
    const uint64_t negatives = point.fp + point.tn;
    const uint64_t predicted_positives = point.tp + point.fp;
    point.recall = positives == 0 ? 0.0
                                  : static_cast<double>(point.tp) /
                                        static_cast<double>(positives);
    point.unnecessary_clarification_rate =
        negatives == 0 ? 0.0
                       : static_cast<double>(point.fp) /
                             static_cast<double>(negatives);
    point.precision = predicted_positives == 0
                          ? 0.0
                          : static_cast<double>(point.tp) /
                                static_cast<double>(predicted_positives);
    const double specificity = negatives == 0
                                   ? 0.0
                                   : static_cast<double>(point.tn) /
                                         static_cast<double>(negatives);
    point.balanced_accuracy = 0.5 * (point.recall + specificity);
    point.brier_score = n == 0 ? 0.0 : squared_error / static_cast<double>(n);
    return point;
}

bool meets_bars(const AmbiguityCalibrationPoint& point,
                const AmbiguityMetricsConfig& config) {
    const double recall_floor =
        static_cast<double>(config.ambiguity_recall_min_pct) / 100.0;
    const double unnecessary_ceiling =
        static_cast<double>(config.unnecessary_clarification_max_pct) / 100.0;
    return point.recall + 1e-12 >= recall_floor &&
           point.unnecessary_clarification_rate <= unnecessary_ceiling + 1e-12;
}

AmbiguityClassCount* class_count_for(std::vector<AmbiguityClassCount>& counts,
                                     AmbiguityClass cls) {
    for (AmbiguityClassCount& entry : counts) {
        if (entry.cls == cls) return &entry;
    }
    return nullptr;
}

std::string verdict_rate(uint64_t num, uint64_t den, uint32_t min_pct,
                         bool enough_fixtures) {
    if (!enough_fixtures) return "NODATA:insufficient-fixtures";
    if (den == 0) return "NODATA:no-evidence";
    return (num * 100U) >= (den * static_cast<uint64_t>(min_pct)) ? "OBSERVED"
                                                                  : "TARGET";
}

} // namespace

const char* ambiguity_class_name(AmbiguityClass cls) noexcept {
    switch (cls) {
        case AmbiguityClass::Unambiguous:  return "unambiguous";
        case AmbiguityClass::MultiIntent:  return "multi_intent";
        case AmbiguityClass::MissionSlot:  return "mission_slot";
        case AmbiguityClass::MetaAction:   return "meta_action";
        case AmbiguityClass::EmptyInput:   return "empty_input";
        case AmbiguityClass::ForcedControl:return "forced_control";
    }
    return "unknown";
}

AmbiguityClass classify_ambiguity_class(std::string_view /*input*/,
                                        const AmbiguityDecision& decision) {
    if (decision.reason == "NODATA:empty-input") return AmbiguityClass::EmptyInput;
    if (decision.reason == "AMBIGUOUS:forced-control") {
        return AmbiguityClass::ForcedControl;
    }
    if (decision.reason == "AMBIGUOUS:mission-slot") return AmbiguityClass::MissionSlot;
    if (decision.ambiguous) {
        bool has_other_router = false;
        const std::string primary = intent_name(decision.primary);
        for (const AmbiguityCandidate& candidate : decision.candidates) {
            if (candidate.source == "router" && candidate.label != primary) {
                has_other_router = true;
            }
        }
        if ((decision.primary == Intent::Help || decision.primary == Intent::Unknown) &&
            has_other_router) {
            return AmbiguityClass::MetaAction;
        }
        return AmbiguityClass::MultiIntent;
    }
    return AmbiguityClass::Unambiguous;
}

const char* ambiguity_split_name(AmbiguitySplit split) noexcept {
    switch (split) {
        case AmbiguitySplit::Calibration: return "calibration";
        case AmbiguitySplit::Holdout:     return "holdout";
    }
    return "unknown";
}

const std::vector<AmbiguityMetricFixture>& ambiguity_metric_fixtures() {
    static const std::vector<AmbiguityMetricFixture> fixtures = {
        /* Multi-intent: two competing routed intents (7 calibration / 7 holdout). */
        {"mi-status-pause", "status and pause", true, "pause", AmbiguityClass::MultiIntent, AmbiguitySplit::Calibration},
        {"mi-sealed-failures", "sealed or failures", true, "failures", AmbiguityClass::MultiIntent, AmbiguitySplit::Calibration},
        {"mi-task-dispatch", "task TASK-42 and dispatch the fix", true, "dispatch", AmbiguityClass::MultiIntent, AmbiguitySplit::Calibration},
        {"mi-approve-resume", "approve the change then resume", true, "resume", AmbiguityClass::MultiIntent, AmbiguitySplit::Calibration},
        {"mi-steer-dispatch", "steer the lane and dispatch it", true, "steer", AmbiguityClass::MultiIntent, AmbiguitySplit::Calibration},
        {"mi-failures-resume", "why did it fail and resume the run", true, "failures", AmbiguityClass::MultiIntent, AmbiguitySplit::Calibration},
        {"mi-pause-status", "pause then status", true, "pause", AmbiguityClass::MultiIntent, AmbiguitySplit::Calibration},
        {"mi-sealed-help", "sealed and help", true, "sealed", AmbiguityClass::MultiIntent, AmbiguitySplit::Holdout},
        {"mi-sealed-show-failures", "sealed and show failures", true, "sealed", AmbiguityClass::MultiIntent, AmbiguitySplit::Holdout},
        {"mi-task-approve", "task TASK-9 then approve", true, "task_lookup", AmbiguityClass::MultiIntent, AmbiguitySplit::Holdout},
        {"mi-resume-pause", "resume the run or pause it", true, "pause", AmbiguityClass::MultiIntent, AmbiguitySplit::Holdout},
        {"mi-steer-dispatch2", "steer left then dispatch", true, "dispatch", AmbiguityClass::MultiIntent, AmbiguitySplit::Holdout},
        {"mi-approve-resume2", "approve and resume", true, "resume", AmbiguityClass::MultiIntent, AmbiguitySplit::Holdout},
        {"mi-failures-sealed", "failures or sealed", true, "sealed", AmbiguityClass::MultiIntent, AmbiguitySplit::Holdout},

        /* Meta-action: a help/unknown utterance that also names a concrete action. */
        {"ma-help-pause", "help me pause", true, "pause", AmbiguityClass::MetaAction, AmbiguitySplit::Calibration},
        {"ma-help-failures", "help me understand why it failed", true, "failures", AmbiguityClass::MetaAction, AmbiguitySplit::Calibration},
        {"ma-help-dispatch", "help dispatch the fix", true, "dispatch", AmbiguityClass::MetaAction, AmbiguitySplit::Holdout},
        {"ma-help-resume", "help me resume the run", true, "resume", AmbiguityClass::MetaAction, AmbiguitySplit::Holdout},

        /* Mission-slot: genuine "X or Y" deliverable disjunction. */
        {"ms-parser-lexer", "build the parser or the lexer", true, "lexer", AmbiguityClass::MissionSlot, AmbiguitySplit::Calibration},
        {"ms-splice-tost", "audit the splice or TOST failure", true, "TOST failure", AmbiguityClass::MissionSlot, AmbiguitySplit::Calibration},
        {"ms-status-dispatch", "check status or dispatch the patch", true, "dispatch the patch", AmbiguityClass::MissionSlot, AmbiguitySplit::Calibration},
        {"ms-audit-simulation", "run the audit or the simulation", true, "simulation", AmbiguityClass::MissionSlot, AmbiguitySplit::Calibration},
        {"ms-research-parser-lexer", "research the parser or the lexer", true, "parser", AmbiguityClass::MissionSlot, AmbiguitySplit::Calibration},
        {"ms-audit-parser-ledger", "audit the parser or the ledger", true, "ledger", AmbiguityClass::MissionSlot, AmbiguitySplit::Calibration},
        {"ms-plan-migration-rollback", "plan the migration or the rollback", true, "rollback", AmbiguityClass::MissionSlot, AmbiguitySplit::Holdout},
        {"ms-build-parser-lexer", "build the parser or lexer", true, "parser", AmbiguityClass::MissionSlot, AmbiguitySplit::Holdout},
        {"ms-check-sealed-dispatch", "check sealed status or dispatch the patch", true, "dispatch the patch", AmbiguityClass::MissionSlot, AmbiguitySplit::Holdout},
        {"ms-audit-cache-index", "audit the cache or the index", true, "index", AmbiguityClass::MissionSlot, AmbiguitySplit::Holdout},
        {"ms-research-kv-fp8", "research the kv cache or fp8 path", true, "fp8 path", AmbiguityClass::MissionSlot, AmbiguitySplit::Holdout},
        {"ms-plan-ledger-schema", "plan the ledger or the schema", true, "schema", AmbiguityClass::MissionSlot, AmbiguitySplit::Holdout},

        /* Unambiguous: exactly one decision (10 calibration / 10 holdout). */
        {"un-status", "status", false, "status", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-sealed", "sealed", false, "sealed", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-failures", "failures", false, "failures", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-help", "help", false, "help", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-pause", "pause", false, "pause", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-resume", "resume", false, "resume", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-task", "task TASK-42", false, "task_lookup", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-dispatch", "dispatch the fix", false, "dispatch", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-approve", "approve card 7", false, "approve", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-failures-why", "why did TASK-7 fail", false, "failures", AmbiguityClass::Unambiguous, AmbiguitySplit::Calibration},
        {"un-free-research", "research the ring buffer", false, "free-form", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-free-plan", "plan the next experiment", false, "free-form", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-steer", "steer the lane to low risk", false, "steer", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-slash-status", "/status", false, "status", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-status-question", "what is the status", false, "status", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-unknown-free", "unknown gibberish xyz", false, "free-form", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-pause-lanes", "pause all lanes", false, "pause", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-resume-lane", "resume lane 7", false, "resume", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-sealed-status", "show sealed status", false, "status", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
        {"un-failures-build", "why did the build fail", false, "failures", AmbiguityClass::Unambiguous, AmbiguitySplit::Holdout},
    };
    return fixtures;
}

AmbiguityMetricsReport run_ambiguity_metrics_study(const AmbiguityMetricsConfig& config) {
    AmbiguityMetricsReport report;
    const std::vector<AmbiguityMetricFixture>& fixtures = ambiguity_metric_fixtures();
    report.fixtures = fixtures.size();
    report.reconstruction_method =
        "transcript-only deterministic parser (proxy; not a human study)";
    report.human_study = "NODATA:human-subjects-absent";
    report.calibration_selection_rule =
        "highest threshold in the pre-registered sweep meeting recall>=min and "
        "unnecessary-clarification<=max on the calibration split";

    const AmbiguityClass all_classes[] = {
        AmbiguityClass::Unambiguous,  AmbiguityClass::MultiIntent,
        AmbiguityClass::MissionSlot,  AmbiguityClass::MetaAction,
        AmbiguityClass::EmptyInput,   AmbiguityClass::ForcedControl};
    for (AmbiguityClass cls : all_classes) {
        report.class_counts.push_back({cls, 0, 0, 0});
    }

    std::vector<std::pair<std::string, std::string>> reconstruction_pairs;
    std::vector<double> ttr_values;
    std::vector<double> ambiguous_rate_values;
    std::vector<ScoredFixture> scored;
    std::string fixture_material;

    for (const AmbiguityMetricFixture& fixture : fixtures) {
        const AmbiguityDecision decision = detect_ambiguity(fixture.input, config.policy);
        const AmbiguityClass detected_class =
            classify_ambiguity_class(fixture.input, decision);
        const std::vector<std::string> labels = candidate_labels(decision);
        const bool candidate_hit =
            std::find(labels.begin(), labels.end(), fixture.expected) != labels.end();

        AmbiguityClassCount* truth_count =
            class_count_for(report.class_counts, fixture.expected_class);
        AmbiguityClassCount* detected_count =
            class_count_for(report.class_counts, detected_class);
        if (truth_count != nullptr) ++truth_count->ground_truth;
        if (detected_count != nullptr) ++detected_count->detected;
        ++report.class_total;
        if (detected_class == fixture.expected_class) {
            ++report.class_correct;
            if (truth_count != nullptr) ++truth_count->correct;
        }

        const ScenarioResult scenario = run_scenario(fixture, config.policy);
        report.total_operator_turns += scenario.operator_turns;
        report.total_clarifying_turns += scenario.clarifying_turns;
        ++report.reconstruction_total;
        if (scenario.reconstructed == fixture.expected) {
            ++report.reconstruction_correct;
        }
        reconstruction_pairs.emplace_back(fixture.expected, scenario.reconstructed);

        if (fixture.ambiguous) {
            ++report.ambiguous_total;
            if (decision.ambiguous) {
                ++report.ambiguous_flagged;
            } else {
                ++report.ambiguous_missed; /* CW_CHAT_SILENT_GUESS */
            }
            if (!candidate_hit) ++report.candidate_misses;
            if (scenario.resolved) {
                ++report.resolved;
                ttr_values.push_back(static_cast<double>(scenario.operator_turns));
            } else {
                ++report.unresolved;
            }
            ambiguous_rate_values.push_back(
                scenario.operator_turns == 0
                    ? 0.0
                    : static_cast<double>(scenario.clarifying_turns) /
                          static_cast<double>(scenario.operator_turns));
        } else {
            ++report.unambiguous_total;
            if (decision.ambiguous) ++report.unambiguous_flagged;
        }

        scored.push_back({fixture.ambiguous, ambiguity_margin_score(decision),
                          fixture.split});

        fixture_material += fixture.id;
        fixture_material.push_back('\x1f');
        fixture_material += fixture.input;
        fixture_material.push_back('\x1f');
        fixture_material += fixture.ambiguous ? "ambiguous" : "unambiguous";
        fixture_material.push_back('\x1f');
        fixture_material += fixture.expected;
        fixture_material.push_back('\x1f');
        fixture_material += ambiguity_class_name(fixture.expected_class);
        fixture_material.push_back('\x1f');
        fixture_material += ambiguity_split_name(fixture.split);
        fixture_material.push_back('\x1e');
    }

    report.fixture_sha256 = cyber::core::sha256_hex(
        fixture_material + "|fixtures=" + std::to_string(report.fixtures));

    report.ambiguity_recall =
        report.ambiguous_total == 0
            ? 0.0
            : static_cast<double>(report.ambiguous_flagged) /
                  static_cast<double>(report.ambiguous_total);
    report.unnecessary_clarification_rate =
        report.unambiguous_total == 0
            ? 0.0
            : static_cast<double>(report.unambiguous_flagged) /
                  static_cast<double>(report.unambiguous_total);
    report.clarification_rate =
        report.total_operator_turns == 0
            ? 0.0
            : static_cast<double>(report.total_clarifying_turns) /
                  static_cast<double>(report.total_operator_turns);
    report.clarification_rate_ambiguous = summarize_quartiles(ambiguous_rate_values);
    report.turns_to_resolution = summarize_quartiles(ttr_values);

    report.cohen_kappa = cohen_kappa(reconstruction_pairs, &report.kappa_defined);
    report.reconstruction_accuracy =
        report.reconstruction_total == 0
            ? 0.0
            : static_cast<double>(report.reconstruction_correct) /
                  static_cast<double>(report.reconstruction_total);

    /* Threshold calibration on the pre-registered split. */
    std::vector<double> thresholds = config.calibration_thresholds;
    std::sort(thresholds.begin(), thresholds.end());
    thresholds.erase(std::unique(thresholds.begin(), thresholds.end()), thresholds.end());
    double selected = 0.0;
    bool selected_set = false;
    AmbiguityCalibrationPoint first_point;
    bool first_point_set = false;
    for (double threshold : thresholds) {
        const AmbiguityCalibrationPoint point =
            evaluate_point(scored, AmbiguitySplit::Calibration, threshold);
        report.threshold_sweep.push_back(point);
        if (!first_point_set) {
            first_point = point;
            first_point_set = true;
        }
        if (meets_bars(point, config)) {
            if (!selected_set || threshold > selected) {
                selected = threshold;
                selected_set = true;
            }
        }
    }
    report.calibration_selected = selected_set;
    if (selected_set) {
        report.calibrated_threshold_score = selected;
        report.calibration_split =
            evaluate_point(scored, AmbiguitySplit::Calibration, selected);
        report.holdout_split =
            evaluate_point(scored, AmbiguitySplit::Holdout, selected);
    } else if (!thresholds.empty()) {
        report.calibration_split = first_point;
        report.holdout_split = evaluate_point(scored, AmbiguitySplit::Holdout,
                                              thresholds.back());
    }
    const bool calibration_ok =
        selected_set && meets_bars(report.holdout_split, config);

    const bool enough = report.fixtures >= config.min_fixtures_for_bars;
    report.verdict_ambiguity_recall =
        verdict_rate(report.ambiguous_flagged, report.ambiguous_total,
                     config.ambiguity_recall_min_pct, enough);
    if (!enough) {
        report.verdict_unnecessary_clarification = "NODATA:insufficient-fixtures";
    } else if (report.unambiguous_total == 0) {
        report.verdict_unnecessary_clarification = "NODATA:no-evidence";
    } else {
        report.verdict_unnecessary_clarification =
            (report.unambiguous_flagged * 100U) <=
                    (report.unambiguous_total *
                     static_cast<uint64_t>(config.unnecessary_clarification_max_pct))
                ? "OBSERVED"
                : "TARGET";
    }
    if (!enough) {
        report.verdict_candidate_completeness = "NODATA:insufficient-fixtures";
    } else if (report.ambiguous_total == 0) {
        report.verdict_candidate_completeness = "NODATA:no-evidence";
    } else {
        report.verdict_candidate_completeness =
            report.candidate_misses == 0 ? "OBSERVED" : "TARGET";
    }
    if (!enough) {
        report.verdict_class_taxonomy = "NODATA:insufficient-fixtures";
    } else if (report.class_total == 0) {
        report.verdict_class_taxonomy = "NODATA:no-evidence";
    } else {
        report.verdict_class_taxonomy =
            report.class_correct == report.class_total ? "OBSERVED" : "TARGET";
    }

    /* REQ-A18-08: the clarifying-rate and turns-to-resolution bars require
     * independent operator pre-registration/calibration; the deterministic
     * distributions are measured, the bars stay typed NODATA. */
    report.verdict_clarification_rate =
        report.total_operator_turns == 0 ? "NODATA:no-turn-samples"
                                         : "NODATA:not-yet-calibrated";
    report.verdict_turns_to_resolution =
        report.turns_to_resolution.n == 0 ? "NODATA:no-resolution-samples"
                                          : "NODATA:not-yet-calibrated";

    const bool reconstruction_meets =
        report.reconstruction_accuracy * 100.0 >=
            static_cast<double>(config.reconstruction_min_pct) &&
        report.kappa_defined && report.cohen_kappa >= config.cohen_kappa_min;
    if (!enough) {
        report.verdict_reconstruction_proxy = "NODATA:insufficient-fixtures";
    } else if (report.reconstruction_total == 0) {
        report.verdict_reconstruction_proxy = "NODATA:no-evidence";
    } else if (!report.kappa_defined) {
        report.verdict_reconstruction_proxy = "NODATA:kappa-undefined";
    } else {
        report.verdict_reconstruction_proxy =
            reconstruction_meets ? "OBSERVED" : "TARGET";
    }
    report.verdict_reconstruction_human = report.human_study;
    if (!enough) {
        report.verdict_calibration = "NODATA:insufficient-fixtures";
    } else {
        report.verdict_calibration = calibration_ok ? "OBSERVED" : "TARGET";
    }

    const auto append_quartiles = [](std::ostringstream& os,
                                     const QuartileSummary& q) {
        os << "{\"n\":" << q.n
           << ",\"min\":\"" << fixed(q.min, 6) << "\""
           << ",\"q1\":\"" << fixed(q.q1, 6) << "\""
           << ",\"median\":\"" << fixed(q.median, 6) << "\""
           << ",\"q3\":\"" << fixed(q.q3, 6) << "\""
           << ",\"max\":\"" << fixed(q.max, 6) << "\"}";
    };
    const auto append_point = [](std::ostringstream& os,
                                 const AmbiguityCalibrationPoint& p) {
        os << "{\"threshold\":\"" << fixed(p.score_threshold, 2) << "\""
           << ",\"tp\":" << p.tp << ",\"fp\":" << p.fp
           << ",\"fn\":" << p.fn << ",\"tn\":" << p.tn
           << ",\"recall\":\"" << fixed(p.recall, 6) << "\""
           << ",\"unnecessary_clarification_rate\":\""
           << fixed(p.unnecessary_clarification_rate, 6) << "\""
           << ",\"precision\":\"" << fixed(p.precision, 6) << "\""
           << ",\"balanced_accuracy\":\"" << fixed(p.balanced_accuracy, 6)
           << "\""
           << ",\"brier_score\":\"" << fixed(p.brier_score, 6) << "\"}";
    };

    std::ostringstream body;
    body << '{'
         << "\"schema\":\"" << kPlan18AmbiguityMetricsSchema << "\""
         << ",\"producer_plane\":\"control.conversation\""
         << ",\"judge_plane\":\"metrology.plan18_ambiguity\""
         << ",\"producer\":\"cyber::control::run_ambiguity_metrics_study\""
         << ",\"judge\":\"independent deterministic fixture/bar evaluation\""
         << ",\"fixtures\":" << report.fixtures
         << ",\"fixture_sha256\":\"" << report.fixture_sha256 << "\""
         << ",\"measurements\":{"
         << "\"ambiguous_total\":" << report.ambiguous_total
         << ",\"ambiguous_flagged\":" << report.ambiguous_flagged
         << ",\"ambiguous_missed\":" << report.ambiguous_missed
         << ",\"unambiguous_total\":" << report.unambiguous_total
         << ",\"unambiguous_flagged\":" << report.unambiguous_flagged
         << ",\"candidate_misses\":" << report.candidate_misses
         << ",\"ambiguity_recall\":\""
         << fixed_ratio(report.ambiguous_flagged, report.ambiguous_total) << "\""
         << ",\"unnecessary_clarification_rate\":\""
         << fixed_ratio(report.unambiguous_flagged, report.unambiguous_total) << "\""
         << ",\"class_counts\":[";
    for (size_t i = 0; i < report.class_counts.size(); ++i) {
        if (i != 0) body << ',';
        const AmbiguityClassCount& c = report.class_counts[i];
        body << "{\"class\":\"" << ambiguity_class_name(c.cls) << "\""
             << ",\"ground_truth\":" << c.ground_truth
             << ",\"detected\":" << c.detected
             << ",\"correct\":" << c.correct << "}";
    }
    body << "],\"class_total\":" << report.class_total
         << ",\"class_correct\":" << report.class_correct
         << ",\"clarification\":{"
         << "\"clarifying_turns\":" << report.total_clarifying_turns
         << ",\"operator_turns\":" << report.total_operator_turns
         << ",\"rate\":\"" << fixed(report.clarification_rate, 6) << "\""
         << ",\"ambiguous_scenario_rate\":";
    append_quartiles(body, report.clarification_rate_ambiguous);
    body << "},\"resolution\":{"
         << "\"resolved\":" << report.resolved
         << ",\"unresolved\":" << report.unresolved
         << ",\"turns_to_resolution\":";
    append_quartiles(body, report.turns_to_resolution);
    body << "},\"reconstruction\":{"
         << "\"total\":" << report.reconstruction_total
         << ",\"correct\":" << report.reconstruction_correct
         << ",\"accuracy\":\""
         << fixed_ratio(report.reconstruction_correct, report.reconstruction_total)
         << "\""
         << ",\"cohen_kappa\":" << fixed(report.cohen_kappa, 6)
         << ",\"kappa_defined\":" << (report.kappa_defined ? "true" : "false")
         << ",\"method\":\"" << json_escape(report.reconstruction_method) << "\""
         << ",\"human_study\":\"" << json_escape(report.human_study) << "\""
         << "},\"calibration\":{"
         << "\"selection_rule\":\""
         << json_escape(report.calibration_selection_rule) << "\""
         << ",\"selected\":" << (report.calibration_selected ? "true" : "false")
         << ",\"threshold_score\":\""
         << fixed(report.calibrated_threshold_score, 2) << "\""
         << ",\"calibration_split\":";
    append_point(body, report.calibration_split);
    body << ",\"holdout_split\":";
    append_point(body, report.holdout_split);
    body << ",\"threshold_sweep\":[";
    for (size_t i = 0; i < report.threshold_sweep.size(); ++i) {
        if (i != 0) body << ',';
        append_point(body, report.threshold_sweep[i]);
    }
    body << "]}},\"targets\":{"
         << "\"min_fixtures_for_bars\":" << config.min_fixtures_for_bars
         << ",\"ambiguity_recall_min\":\""
         << fixed_ratio(config.ambiguity_recall_min_pct, 100) << "\""
         << ",\"unnecessary_clarification_max\":\""
         << fixed_ratio(config.unnecessary_clarification_max_pct, 100) << "\""
         << ",\"reconstruction_min\":\""
         << fixed_ratio(config.reconstruction_min_pct, 100) << "\""
         << ",\"cohen_kappa_min\":" << fixed(config.cohen_kappa_min, 6)
         << "},\"verdicts\":{"
         << "\"ambiguity_recall\":\"" << report.verdict_ambiguity_recall << "\""
         << ",\"unnecessary_clarification\":\""
         << report.verdict_unnecessary_clarification << "\""
         << ",\"candidate_completeness\":\""
         << report.verdict_candidate_completeness << "\""
         << ",\"class_taxonomy\":\"" << report.verdict_class_taxonomy << "\""
         << ",\"clarification_rate\":\"" << report.verdict_clarification_rate << "\""
         << ",\"turns_to_resolution\":\""
         << report.verdict_turns_to_resolution << "\""
         << ",\"reconstruction_proxy\":\""
         << report.verdict_reconstruction_proxy << "\""
         << ",\"reconstruction_human\":\""
         << report.verdict_reconstruction_human << "\""
         << ",\"calibration\":\"" << report.verdict_calibration << "\""
         << "}}";

    report.receipt_body   = body.str();
    report.receipt_sha256 = cyber::core::sha256_hex(report.receipt_body);
    report.receipt_json =
        std::string("{\"schema\":\"") +
        std::string(kPlan18AmbiguityMetricsSchema) +
        "\",\"receipt_sha256\":\"" + report.receipt_sha256 + "\",\"body\":" +
        report.receipt_body + "}";
    return report;
}

bool verify_ambiguity_metrics_receipt(const AmbiguityMetricsReport& report,
                                      std::string* reason) {
    if (report.receipt_sha256.size() != 64) {
        if (reason != nullptr) *reason = "NODATA:receipt-missing";
        return false;
    }
    const std::string recomputed = cyber::core::sha256_hex(report.receipt_body);
    if (recomputed != report.receipt_sha256) {
        if (reason != nullptr) *reason = "NODATA:receipt-digest-mismatch";
        return false;
    }
    if (report.receipt_json.find(report.receipt_sha256) == std::string::npos ||
        report.receipt_json.find(std::string(kPlan18AmbiguityMetricsSchema)) ==
            std::string::npos) {
        if (reason != nullptr) *reason = "NODATA:receipt-json-mismatch";
        return false;
    }
    const auto body_has = [&report](const char* key, uint64_t value) {
        return report.receipt_body.find(std::string("\"") + key + "\":" +
                                        std::to_string(value)) != std::string::npos;
    };
    const auto body_has_bool = [&report](const char* key, bool value) {
        return report.receipt_body.find(std::string("\"") + key + "\":" +
                                        (value ? "true" : "false")) !=
               std::string::npos;
    };
    if (!body_has("fixtures", report.fixtures) ||
        !body_has("ambiguous_total", report.ambiguous_total) ||
        !body_has("ambiguous_flagged", report.ambiguous_flagged) ||
        !body_has("ambiguous_missed", report.ambiguous_missed) ||
        !body_has("unambiguous_total", report.unambiguous_total) ||
        !body_has("unambiguous_flagged", report.unambiguous_flagged) ||
        !body_has("candidate_misses", report.candidate_misses) ||
        !body_has("class_total", report.class_total) ||
        !body_has("class_correct", report.class_correct) ||
        !body_has("clarifying_turns", report.total_clarifying_turns) ||
        !body_has("operator_turns", report.total_operator_turns) ||
        !body_has("resolved", report.resolved) ||
        !body_has("unresolved", report.unresolved) ||
        !body_has("correct", report.reconstruction_correct) ||
        !body_has_bool("selected", report.calibration_selected)) {
        if (reason != nullptr) *reason = "NODATA:receipt-field-mismatch";
        return false;
    }
    if (reason != nullptr) *reason = "OBSERVED";
    return true;
}

} // namespace cyber::control
