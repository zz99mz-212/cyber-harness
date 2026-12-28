/*
 * test_conversation_slo.cpp - Plan 18 conversational SLO harness (R35).
 *
 * Covers:
 *   1. The default 1,000-turn run completes bounded, meets every bar and
 *      emits a sealed receipt with n-bearing latency and retention metrics.
 *   2. Grounding invariant: an unanchored claim is counted as a rejection or
 *      typed NODATA, never as a fabricated FACT; every answer is either
 *      grounded or typed NODATA.
 *   3. Determinism: same seed seals identically; a different seed does not.
 *   4. Tamper/shortcount: zero turns, over-limit turns, below-evidence turns
 *      and a mutated receipt body are all rejected, never promoted.
 *   5. Honest statuses: a below-bar target yields TARGET (ok=false), never a
 *      bare GREEN, and every verdict uses the OBSERVED/TARGET/NODATA vocabulary.
 */

#include "cyber/conversation_slo.hpp"
#include "cyber/core.hpp"

#include <chrono>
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

bool is_verdict_vocabulary(const std::string& verdict) {
    return verdict == "OBSERVED" || verdict == "TARGET" ||
           verdict.rfind("NODATA:", 0) == 0;
}

bool test_default_1000_turns_meets_bars() {
    const ConversationSloConfig config;
    const auto start = std::chrono::steady_clock::now();
    const ConversationSloReport report = run_conversation_slo(config);
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start)
            .count();
    CHECK_MSG(elapsed_ms < 5000, "1,000-turn SLO harness under 5 s",
              "elapsed_ms=" + std::to_string(elapsed_ms));

    CHECK(report.turns_requested == 1000, "requested 1,000 turns");
    CHECK(report.turns_executed == 1000, "executed 1,000 turns");
    CHECK(report.stored_turns == 2000, "1,000 turns x 2 roles persisted");
    CHECK(report.ok, "default harness meets every bar");
    CHECK(report.deterministic_ok, "deterministic bars hold");
    CHECK(report.deterministic_failures == 0, "zero deterministic failures");

    CHECK(report.turns_verdict == "OBSERVED", "turn-count verdict OBSERVED");
    CHECK(report.grounding_verdict == "OBSERVED", "grounding verdict OBSERVED");
    CHECK(report.pinned_verdict == "OBSERVED", "pinned verdict OBSERVED");
    CHECK(report.retention_verdict == "OBSERVED", "retention verdict OBSERVED");
    CHECK(report.spill_verdict == "OBSERVED", "spill verdict OBSERVED");
    CHECK(report.budget_verdict == "OBSERVED", "budget verdict OBSERVED");

    CHECK(report.grounding.fact_unanchored == 0, "zero unanchored FACTs");
    CHECK(report.fact_without_anchor == 0, "zero rendered FACTs without anchors");
    CHECK(report.grounding.citation_violations == 0, "zero citation violations");
    CHECK(report.fabrication_escapes == 0, "zero fabrication escapes");
    CHECK(report.grounding.grounding_rate() >= 0.95, "grounding rate >= 95%");
    CHECK(report.answers > 0, "answers measured");
    CHECK(report.answers_grounded + report.answers_typed_nodata == report.answers,
          "every answer is grounded or typed NODATA");

    CHECK(report.seeded_unanchored > 0, "seeded unanchored claims exist");
    CHECK(report.seeded_unanchored_rejected == report.seeded_unanchored,
          "every seeded unanchored claim was rejected");
    CHECK(report.seeded_dangling > 0, "seeded dangling anchors exist");
    CHECK(report.seeded_dangling_rejected == report.seeded_dangling,
          "every seeded dangling claim was rejected");
    CHECK(report.seeded_fabricated_fact > 0, "seeded fabricated FACTs exist");
    CHECK(report.seeded_fabricated_fact_rejected == report.seeded_fabricated_fact,
          "every seeded fabricated FACT was rejected");

    CHECK(report.compaction_runs == 50, "50 compaction audits for 1,000 turns");
    CHECK(report.pinned_expected > 0, "pinned evidence exists");
    CHECK(report.pinned_missing == 0, "no pinned turn missing");
    CHECK(report.pinned_recalled == report.pinned_expected, "pinned recall 100%");
    CHECK(report.pinned_byte_identical == report.pinned_expected,
          "pinned turns byte-identical");
    CHECK(report.tracked_context_total > 0, "task context evidence exists");
    CHECK(report.tracked_context_retained * 100 >= report.tracked_context_total * 90,
          "task context retention >= 90%");
    CHECK(report.full_history_within_budget, "full history within budget");
    CHECK(report.budget_violations == 0, "zero budget violations");
    CHECK(report.over_budget_events == 0, "zero over-budget events");

    CHECK(report.spill_total > 0, "spill archive has evicted turns");
    CHECK(report.spill_samples == 64, "64 spill recall samples");
    CHECK(report.spill_recalled == report.spill_samples, "spill recall 100%");
    CHECK(report.spill_tamper_rejected == 2,
          "unknown and active turn ids rejected");
    CHECK(report.archive_integrity_ok, "spill archive integrity verified");
    CHECK(report.zone_b_pinned_expected > 0, "zone B pinned invariants exist");
    CHECK(report.zone_b_pinned_recalled == report.zone_b_pinned_expected,
          "zone B pinned invariants intact");

    CHECK(report.turn_latency.n == 1000, "1,000 latency samples");
    CHECK(report.turn_latency.status == "OBSERVED", "latency status OBSERVED");
    CHECK(report.turn_latency.p50_ns > 0, "p50 measured");
    CHECK(report.turn_latency.p50_ns <= report.turn_latency.p95_ns,
          "p50 <= p95");
    CHECK(report.turn_latency.p95_ns <= report.turn_latency.p99_ns,
          "p95 <= p99");
    CHECK(report.turn_latency.p99_ns <= report.turn_latency.max_ns,
          "p99 <= max");

    CHECK(report.receipt_sha256.size() == 64, "receipt sha is 64 hex");
    CHECK(cyber::core::sha256_hex(report.receipt_body) == report.receipt_sha256,
          "receipt seals the deterministic body");
    CHECK(report.receipt_json.find("\"schema\":\"cyber.chat.slo.receipt.v1\"") !=
              std::string::npos,
          "schema present");
    CHECK(report.receipt_json.find("\"producer_plane\":\"control.conversation\"") !=
              std::string::npos,
          "producer plane present");
    CHECK(report.receipt_json.find("\"judge_plane\":\"metrology.conversation_slo\"") !=
              std::string::npos,
          "judge plane present");
    CHECK(report.receipt_json.find("\"volatile\":true") != std::string::npos,
          "latency marked volatile");
    CHECK(report.receipt_json.find("\"n\":1000") != std::string::npos,
          "latency n present in receipt");
    CHECK(report.receipt_json.find("\"p99_ns\":") != std::string::npos,
          "p99 present in receipt");
    CHECK(report.receipt_json.find("GREEN") == std::string::npos,
          "never emits a bare GREEN");

    std::string reason;
    CHECK(verify_conversation_slo_receipt(report, &reason),
          "receipt verifies");
    CHECK(reason == "OBSERVED", "verify reason OBSERVED");
    return true;
}

bool test_grounding_invariant_never_fabricates() {
    ConversationSloConfig config;
    config.turns = 200;
    const ConversationSloReport report = run_conversation_slo(config);

    CHECK(report.turns_executed == 200, "200 turns executed");
    CHECK(report.grounding.fact_unanchored == 0,
          "no unanchored claim is ever rendered FACT");
    CHECK(report.fact_without_anchor == 0, "every FACT carries an anchor");
    CHECK(report.fabrication_escapes == 0, "no seeded non-fact becomes FACT");
    CHECK(report.seeded_fabricated_fact > 0, "fabricated-FACT probes ran");
    CHECK(report.seeded_fabricated_fact_rejected == report.seeded_fabricated_fact,
          "fabricated-FACT probes all rejected");

    /* Rejections are visible in the independent sentence audit, not only in
     * the harness's own counters. */
    CHECK(report.grounding.unanchored_rejected >= report.seeded_unanchored,
          "unanchored rejections audited");
    CHECK(report.grounding.dangling_rejected >= report.seeded_dangling,
          "dangling rejections audited");
    CHECK(report.answers == 200, "one answer per turn");
    CHECK(report.answers_grounded + report.answers_typed_nodata == report.answers,
          "every answer is grounded or typed NODATA");
    CHECK(report.answers_typed_nodata > 0, "typed-NODATA answers exist");
    CHECK(report.deterministic_failures == 0, "zero deterministic failures");
    return true;
}

bool test_determinism_same_seed() {
    ConversationSloConfig config;
    config.turns = 300;
    config.seed = 0x1122334455667788ULL;
    const ConversationSloReport first = run_conversation_slo(config);
    const ConversationSloReport second = run_conversation_slo(config);
    CHECK(first.receipt_sha256 == second.receipt_sha256,
          "same seed seals identically");
    CHECK(first.receipt_body == second.receipt_body,
          "same seed has an identical receipt body");
    CHECK(first.turn_latency.p95_ns != 0 && second.turn_latency.p95_ns != 0,
          "both runs measured latency");

    ConversationSloConfig other = config;
    other.seed = 0x8877665544332211ULL;
    const ConversationSloReport different = run_conversation_slo(other);
    CHECK(different.receipt_sha256 != first.receipt_sha256,
          "different seed changes the seal");
    CHECK(different.fixture_sha256 != first.fixture_sha256,
          "different seed changes the fixture");
    return true;
}

bool test_tamper_and_shortcount_rejected() {
    ConversationSloConfig zero;
    zero.turns = 0;
    const ConversationSloReport empty = run_conversation_slo(zero);
    CHECK(!empty.ok, "zero turns is not ok");
    CHECK(empty.turns_verdict == "NODATA:no-turns", "zero turns is typed NODATA");
    CHECK(empty.turn_latency.status == "NODATA:no-latency-samples",
          "zero turns has no latency samples");
    CHECK(empty.receipt_sha256.size() == 64, "zero-turn receipt is still sealed");

    ConversationSloConfig over;
    over.turns = kConversationSloMaxTurns + 1;
    const ConversationSloReport too_many = run_conversation_slo(over);
    CHECK(!too_many.ok, "over-limit turns is not ok");
    CHECK(too_many.turns_verdict == "NODATA:turn-limit", "over-limit is typed NODATA");

    ConversationSloConfig tiny;
    tiny.turns = 3;
    const ConversationSloReport short_run = run_conversation_slo(tiny);
    CHECK(short_run.turns_executed == 3, "three turns executed");
    CHECK(!short_run.ok, "three turns cannot meet the bars");
    CHECK(short_run.grounding_verdict == "NODATA:insufficient-turns",
          "short run grounding is NODATA, not a fake pass");
    CHECK(short_run.retention_verdict == "NODATA:insufficient-turns",
          "short run retention is NODATA");
    CHECK(short_run.turn_latency.n == 3, "short run reports its honest n");

    ConversationSloConfig small;
    small.turns = 50;
    const ConversationSloReport valid = run_conversation_slo(small);
    CHECK(valid.receipt_sha256.size() == 64, "valid receipt exists");
    ConversationSloReport tampered = valid;
    tampered.receipt_body.push_back(' ');
    std::string reason;
    CHECK(!verify_conversation_slo_receipt(tampered, &reason),
          "tampered body fails verification");
    CHECK(reason == "NODATA:receipt-digest-mismatch", "typed tamper reason");
    tampered.receipt_sha256.clear();
    CHECK(!verify_conversation_slo_receipt(tampered, &reason),
          "missing seal fails verification");
    CHECK(reason == "NODATA:receipt-missing", "typed missing-seal reason");
    return true;
}

bool test_ambiguity_study_measured() {
    const AmbiguityStudyReport report = run_ambiguity_study();

    CHECK(report.fixtures >= 20, "pre-registered fixture set has enough cases");
    CHECK(report.ambiguous_total >= 10, "ambiguous set is populated");
    CHECK(report.unambiguous_total >= 10, "unambiguous set is populated");
    CHECK(report.ambiguous_missed == 0,
          "CW_CHAT_SILENT_GUESS: no ambiguous turn is silently guessed");
    CHECK(report.ambiguity_recall == 1.0, "ambiguity recall is 100%");
    CHECK(report.unambiguous_flagged * 100 <= report.unambiguous_total * 10,
          "unnecessary clarification <= 10%");
    CHECK(report.candidate_misses == 0,
          "every intended decision appears in its candidate list");

    CHECK(report.turns_to_resolution.n == report.ambiguous_total,
          "every ambiguous fixture resolves");
    CHECK(report.resolved == report.ambiguous_total, "resolved count matches");
    CHECK(report.unresolved == 0, "no unresolved scenario");
    CHECK(report.turns_to_resolution.median >= 2.0,
          "a clarification costs at least one operator answer");
    CHECK(report.turns_to_resolution.q1 <= report.turns_to_resolution.median,
          "q1 <= median");
    CHECK(report.turns_to_resolution.median <= report.turns_to_resolution.q3,
          "median <= q3");

    CHECK(report.reconstruction_total == report.fixtures,
          "every fixture is reconstructed");
    CHECK(report.reconstruction_accuracy >= 0.95,
          "blind reconstruction accuracy >= 95%");
    CHECK(report.cohen_kappa >= 0.80, "Cohen's kappa >= 0.80");
    CHECK(report.human_study == "NODATA:human-subjects-absent",
          "the human study is typed NODATA, never claimed");

    CHECK(report.ambiguity_recall_verdict == "OBSERVED", "recall verdict OBSERVED");
    CHECK(report.unnecessary_clarification_verdict == "OBSERVED",
          "unnecessary-clarification verdict OBSERVED");
    CHECK(report.turns_to_resolution_verdict == "NODATA:not-yet-calibrated",
          "turns-to-resolution bar is not calibrated");
    CHECK(report.reconstruction_verdict == "OBSERVED",
          "reconstruction proxy verdict OBSERVED");
    CHECK(report.human_reconstruction_verdict == "NODATA:human-subjects-absent",
          "human reconstruction verdict is NODATA");

    std::string reason;
    CHECK(verify_ambiguity_study_receipt(report, &reason), "ambiguity receipt verifies");
    CHECK(reason == "OBSERVED", "ambiguity verify reason OBSERVED");
    CHECK(report.receipt_json.find("GREEN") == std::string::npos,
          "ambiguity receipt never emits a bare GREEN");

    AmbiguityStudyReport tampered = report;
    tampered.ambiguous_missed += 1;
    CHECK(!verify_ambiguity_study_receipt(tampered, &reason),
          "tampered ambiguity receipt is rejected");
    CHECK(reason == "NODATA:receipt-field-mismatch", "typed tamper reason");
    tampered = report;
    tampered.receipt_body.push_back(' ');
    CHECK(!verify_ambiguity_study_receipt(tampered, &reason),
          "tampered ambiguity body is rejected");
    CHECK(reason == "NODATA:receipt-digest-mismatch", "typed body tamper reason");
    return true;
}

bool test_ambiguity_detector() {
    const AmbiguityDecision multi = detect_ambiguity("status and pause");
    CHECK(multi.ambiguous, "two competing intents are ambiguous");
    CHECK(multi.reason == "AMBIGUOUS:multi-intent", "multi-intent reason");
    CHECK(multi.question.find("candidates:") != std::string::npos,
          "question lists candidates");
    CHECK(multi.question.find("default:") != std::string::npos,
          "question carries a default");
    bool has_status = false;
    bool has_pause  = false;
    for (const AmbiguityCandidate& candidate : multi.candidates) {
        if (candidate.label == "status") has_status = true;
        if (candidate.label == "pause") has_pause = true;
    }
    CHECK(has_status && has_pause, "both readings are candidates");

    CHECK(!detect_ambiguity("status").ambiguous, "one intent is unambiguous");
    CHECK(!detect_ambiguity("why did TASK-7 fail").ambiguous,
          "a single failure question is unambiguous");
    CHECK(detect_ambiguity("sealed or failures").ambiguous,
          "explicit disjunction is ambiguous");
    CHECK(detect_ambiguity("help me pause").ambiguous,
          "help naming a concrete action is ambiguous");
    CHECK(detect_ambiguity("audit the splice or TOST failure").ambiguous,
          "mission-slot disjunction is ambiguous");

    const AmbiguityDecision empty = detect_ambiguity("   ");
    CHECK(!empty.ambiguous, "empty input is not routed");
    CHECK(empty.reason == "NODATA:empty-input", "empty input is typed NODATA");
    return true;
}

bool test_ambiguity_controls_can_fail() {
    /* Matched control: a detector that always asks must fail the
     * unnecessary-clarification bar. */
    AmbiguityStudyConfig always;
    always.policy.force_clarify = true;
    const AmbiguityStudyReport over = run_ambiguity_study(always);
    CHECK(over.unambiguous_flagged == over.unambiguous_total,
          "always-ask control flags every unambiguous turn");
    CHECK(over.unnecessary_clarification_verdict == "TARGET",
          "always-ask control is TARGET, never OBSERVED");

    /* Matched control: a detector that never asks must fail the recall bar. */
    AmbiguityStudyConfig silent;
    silent.policy.margin_threshold = 0.0;
    silent.policy.use_mission_questions = false;
    const AmbiguityStudyReport mute = run_ambiguity_study(silent);
    CHECK(mute.ambiguous_missed > 0, "never-ask control misses ambiguous turns");
    CHECK(mute.ambiguity_recall_verdict == "TARGET",
          "never-ask control is TARGET, never OBSERVED");
    return true;
}

bool test_slo_receipt_binds_ambiguity() {
    ConversationSloConfig config;
    config.turns = 120;
    const ConversationSloReport first = run_conversation_slo(config);
    const ConversationSloReport second = run_conversation_slo(config);
    CHECK(first.receipt_sha256 == second.receipt_sha256,
          "same seed seals the SLO receipt identically");
    CHECK(first.ambiguity.receipt_sha256.size() == 64,
          "ambiguity receipt is sealed");
    CHECK(first.receipt_body.find(first.ambiguity.receipt_sha256) != std::string::npos,
          "ambiguity seal is bound into the SLO seal");
    CHECK(first.receipt_json.find("\"ambiguity\":{") != std::string::npos,
          "ambiguity block present in the SLO receipt");
    CHECK(first.receipt_json.find("\"human_study\":\"NODATA:human-subjects-absent\"") !=
              std::string::npos,
          "human study stays NODATA in the SLO receipt");
    std::string reason;
    CHECK(verify_conversation_slo_receipt(first, &reason), "SLO receipt verifies");
    return true;
}

bool test_metrics_present_with_honest_status() {
    ConversationSloConfig below;
    below.turns = 100;
    below.grounding_min_pct = 100; /* the seeded rejects make 100% unattainable */
    const ConversationSloReport report = run_conversation_slo(below);
    CHECK(!report.ok, "below-bar target is not ok");
    CHECK(report.grounding_verdict == "TARGET",
          "below-bar grounding is TARGET, not OBSERVED");
    CHECK(report.receipt_json.find("GREEN") == std::string::npos,
          "below-bar receipt has no bare GREEN");
    CHECK(report.receipt_json.find("\"grounding\":\"TARGET\"") != std::string::npos,
          "TARGET verdict is in the receipt");

    const std::vector<std::string> verdicts = {
        report.turns_verdict,      report.grounding_verdict,
        report.pinned_verdict,     report.retention_verdict,
        report.spill_verdict,      report.budget_verdict,
        report.turn_latency.status};
    for (const std::string& verdict : verdicts) {
        CHECK_MSG(is_verdict_vocabulary(verdict),
                  "verdict uses the honest vocabulary", verdict);
    }
    CHECK(report.turn_latency.n == 100, "latency reports n=100");
    CHECK(report.pinned_expected > 0, "pinned metric present with n");
    CHECK(report.spill_samples > 0, "spill metric present with n");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"default_1000_turns_meets_bars", test_default_1000_turns_meets_bars},
        {"grounding_invariant_never_fabricates",
         test_grounding_invariant_never_fabricates},
        {"determinism_same_seed", test_determinism_same_seed},
        {"tamper_and_shortcount_rejected", test_tamper_and_shortcount_rejected},
        {"ambiguity_study_measured", test_ambiguity_study_measured},
        {"ambiguity_detector", test_ambiguity_detector},
        {"ambiguity_controls_can_fail", test_ambiguity_controls_can_fail},
        {"slo_receipt_binds_ambiguity", test_slo_receipt_binds_ambiguity},
        {"metrics_present_with_honest_status",
         test_metrics_present_with_honest_status},
    };
    for (const Case& c : cases) {
        if (c.fn()) {
            ++g_passed;
            std::cout << "[PASS] " << c.name << "\n";
        } else {
            std::cerr << "[FAIL] " << c.name << "\n";
        }
    }
    std::cout << "test_conversation_slo: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
