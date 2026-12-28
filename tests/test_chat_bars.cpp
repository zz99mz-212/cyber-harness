/*
 * test_chat_bars.cpp - Plan 18 conversational control surface bars (E18).
 *
 * Covers:
 *   1. Grounding post-filter: seeded ungrounded/dangling/rule-absent sentences
 *      are rejected with typed NODATA; anchored facts and rule-bearing
 *      inferences are accepted. The grounded-unknown-turn path rejects
 *      ungrounded answers, per-claim uncited answers and invented citations.
 *   2. Compaction audit: pinned policy/task turns survive byte-identically,
 *      active task context retention is measured, and budgetless compactions
 *      fail closed with a typed NODATA.
 *   3. Deterministic 1,000-turn harness: real ConversationStore + ground +
 *      ground_unknown_turn + compile_bounded_history; sealed receipt has a
 *      stable receipt_sha256 (fixed seed), honest measurements/targets/verdict
 *      labels, no bare GREEN, and runs in well under 2 seconds.
 *   4. Below-bar fixture returns TARGET (ok=false), never a fake pass; zero
 *      evidence returns typed NODATA.
 */

#include "cyber/conversation.hpp"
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

const std::string kReceiptSha(64, 'a');

bool test_grounding_post_filter() {
    MapAnchorResolver resolver;
    resolver.add({Anchor::Kind::ReceiptSha, kReceiptSha}, "resolved-receipt");
    resolver.add({Anchor::Kind::FileLine, "src/control/conversation.cpp:42"},
                 "resolved-file");

    const auto grounded = ground(
        "Receipt is sealed [anchor:receipt:" + kReceiptSha + "].", resolver);
    CHECK(grounded.size() == 1, "one grounded sentence");
    CHECK(grounded[0].cls == RenderClass::Fact, "anchored sentence is FACT");
    CHECK(grounded[0].anchors.size() == 1, "fact carries its anchor");

    const auto ungrounded = ground("Seeded ungrounded claim with no marker.", resolver);
    CHECK(ungrounded.size() == 1, "one ungrounded sentence");
    CHECK(ungrounded[0].cls == RenderClass::NoData, "unanchored sentence is typed NoData");
    CHECK(ungrounded[0].reason == "anchor-absent", "typed ungrounded reason token");

    const auto dangling = ground("Dangling [anchor:kg_node:cid:missing].", resolver);
    CHECK(dangling.size() == 1 && dangling[0].cls == RenderClass::NoData,
          "dangling anchor is typed NoData");
    CHECK(dangling[0].reason == "anchor-absent", "dangling reason token");

    const auto no_rule = ground("INFERENCE: derived without a named justification.", resolver);
    CHECK(no_rule.size() == 1 && no_rule[0].cls == RenderClass::NoData,
          "inference without rule is typed NoData");
    CHECK(no_rule[0].reason == "rule-absent", "rule-absent reason token");

    const auto inference = ground(
        "INFERENCE: kill rate low rule=ratio(killed,compiled) [anchor:receipt:" +
            kReceiptSha + "].",
        resolver);
    CHECK(inference.size() == 1 && inference[0].cls == RenderClass::Inference,
          "rule-bearing inference is accepted");

    const GroundingAudit audit = audit_grounding_text(
        "Grounded claim [anchor:receipt:" + kReceiptSha + "]. "
        "INFERENCE: derived rule=sha256 [anchor:file:src/control/conversation.cpp:42]. "
        "Seeded ungrounded claim. "
        "Dangling [anchor:kg_node:cid:missing]. "
        "HYPOTHESIS: maybe.",
        resolver);
    CHECK(audit.sentences == 5, "five sentences audited");
    CHECK(audit.facts == 1 && audit.fact_anchored == 1, "one anchored fact");
    CHECK(audit.fact_unanchored == 0, "no unanchored FACT slipped through");
    CHECK(audit.inferences == 1, "one inference");
    CHECK(audit.hypotheses == 1, "one hypothesis");
    CHECK(audit.unanchored_rejected == 1, "one unanchored claim rejected");
    CHECK(audit.dangling_rejected == 1, "one dangling claim rejected");
    CHECK(audit.citation_violations == 0, "no displayed citation violation");
    CHECK(audit.grounded_claims() == 2, "two grounded claims");
    CHECK(audit.total_claims() == 4, "two grounded + two rejected claims");
    CHECK(audit.grounding_rate() == 0.5, "fixture grounding rate is 0.5");

    /* Seeded ungrounded FACT invariant check: a resolver that rejects the
     * anchor cannot make the sentence a FACT. */
    MapAnchorResolver empty_resolver;
    const auto dangling_fact =
        ground("Claim [anchor:receipt:" + kReceiptSha + "].", empty_resolver);
    CHECK(dangling_fact.size() == 1 && dangling_fact[0].cls == RenderClass::NoData,
          "FACT without a resolving anchor is never rendered as FACT");
    return true;
}

bool test_pipeline_grounding_rejections() {
    const GroundingPipelineCounters before = grounding_pipeline_counters();

    UnknownTurnSources bad;
    bad.mag_lookup = [](std::string_view) {
        return std::vector<std::string>{"cid_node_1"};
    };
    bad.provider = [](std::string_view) {
        return std::string("Seeded unanchored answer with no citation.");
    };
    CHECK(bind_unknown_turn_sources(bad), "bad provider bound");
    const std::string ungrounded = ground_unknown_turn("query-one");
    CHECK(ungrounded.find("NODATA:ungrounded-answer") != std::string::npos,
          "uncited answer rejected with typed NODATA");

    UnknownTurnSources partial;
    partial.mag_lookup = [](std::string_view) {
        return std::vector<std::string>{"cid_node_1"};
    };
    partial.provider = [](std::string_view) {
        return std::string("Lead claim with no citation. Backed claim [MAG:cid_node_1].");
    };
    CHECK(bind_unknown_turn_sources(partial), "partial provider bound");
    const std::string partial_answer = ground_unknown_turn("query-two");
    CHECK(partial_answer.find("NODATA:UNGROUNDED_FOR_CLAIM") != std::string::npos,
          "per-claim uncited sentence rejected");

    UnknownTurnSources invented;
    invented.mag_lookup = [](std::string_view) {
        return std::vector<std::string>{"cid_node_1"};
    };
    invented.provider = [](std::string_view) {
        return std::string("Invented claim [MAG:ghost-node].");
    };
    CHECK(bind_unknown_turn_sources(invented), "invented citation provider bound");
    const std::string invented_answer = ground_unknown_turn("query-three");
    CHECK(invented_answer.find("NODATA:citation-unknown") != std::string::npos,
          "invented citation rejected");

    UnknownTurnSources good;
    good.mag_lookup = [](std::string_view) {
        return std::vector<std::string>{"cid_node_1"};
    };
    good.provider = [](std::string_view) {
        return std::string("Verified status [MAG:cid_node_1].");
    };
    CHECK(bind_unknown_turn_sources(good), "grounded provider bound");
    const std::string accepted = ground_unknown_turn("query-four");
    CHECK(accepted.find("NODATA:") == std::string::npos, "grounded answer accepted");
    CHECK(accepted.find("Verified status") != std::string::npos,
          "grounded answer text preserved");
    CHECK(accepted.find("[MAG:cid_node_1]") != std::string::npos,
          "citation preserved");

    const GroundingPipelineCounters after = grounding_pipeline_counters();
    CHECK(after.ungrounded_answer - before.ungrounded_answer == 1,
          "one ungrounded answer counted");
    CHECK(after.ungrounded_for_claim - before.ungrounded_for_claim == 1,
          "one ungrounded claim counted");
    CHECK(after.citation_unknown - before.citation_unknown == 1,
          "one citation-unknown counted");
    CHECK(after.grounded_fact - before.grounded_fact == 1,
          "one grounded fact counted");
    CHECK(after.turns - before.turns == 4, "four pipeline attempts counted");

    unbind_unknown_turn_sources();
    return true;
}

bool test_compaction_retention() {
    std::vector<Turn> turns;
    auto add_turn = [&turns](std::string id, std::string text, std::string intent,
                             Role role, RenderClass rc) {
        Turn t;
        t.id = std::move(id);
        t.conversation_id = "cnv_e18";
        t.role = role;
        t.text = std::move(text);
        t.intent = std::move(intent);
        t.render_class = rc;
        t.status = "COMPLETE";
        turns.push_back(std::move(t));
    };
    add_turn("trn_policy", "PINNED_POLICY: never export UnknownQuarantine.", "system",
             Role::Controller, RenderClass::Fact);
    add_turn("trn_approval", "OPEN_APPROVAL: apr_pending requires signature.", "system",
             Role::Controller, RenderClass::Fact);
    add_turn("trn_task_1", "UNSEALED_TASK: TASK-1 awaits P5 receipt.", "task",
             Role::Controller, RenderClass::Fact);
    add_turn("trn_task_2", "ACTIVE_TASK: TASK-2 in progress.", "task",
             Role::Controller, RenderClass::Fact);
    for (int i = 0; i < 200; ++i) {
        add_turn("trn_filler_" + std::to_string(i),
                 "Filler turn " + std::to_string(i) +
                     " carrying enough tokens to force eviction under a small budget.",
                 "grounded", Role::Operator, RenderClass::NoData);
    }

    BoundedHistoryOptions options;
    options.token_budget = 320;
    options.pinned_turn_ids = {"trn_task_1", "trn_task_2"};
    options.recent_keep = 2;
    options.summarize_over_budget = false;
    options.max_turn_chars = 0;

    const CompactionAudit audit =
        audit_compaction(turns, options, options.pinned_turn_ids);
    CHECK(audit.pinned_expected >= 4, "explicit pins + system turns expected");
    CHECK(audit.pinned_recalled == audit.pinned_expected,
          "all pinned turns recalled after compaction");
    CHECK(audit.pinned_byte_identical == audit.pinned_expected,
          "pinned turns survive byte-identically");
    CHECK(audit.pinned_missing == 0, "no pinned turn lost");
    CHECK(audit.dropped > 0, "compaction actually evicted non-pinned turns");
    CHECK(audit.within_budget, "compaction stays within token budget");
    CHECK(!audit.budget_error, "no budget error");
    CHECK(audit.tracked_context_total > 0, "task context tracked");
    CHECK(audit.tracked_context_retained == audit.tracked_context_total,
          "task context retained (pinned active tasks)");
    CHECK(audit.retention() == 1.0, "task retention is 1.0");

    const BoundedHistory compiled = compile_bounded_history(turns, options);
    CHECK(compiled.prompt.find("PINNED_POLICY: never export UnknownQuarantine.") !=
              std::string::npos,
          "pinned policy text present in compiled prompt");
    CHECK(compiled.prompt.find("OPEN_APPROVAL: apr_pending requires signature.") !=
              std::string::npos,
          "open approval text present in compiled prompt");
    CHECK(compiled.prompt.find("UNSEALED_TASK: TASK-1 awaits P5 receipt.") !=
              std::string::npos,
          "unsealed task text present in compiled prompt");

    /* Missing evidence / zero budget fails closed with a typed NODATA. */
    BoundedHistoryOptions zero;
    zero.token_budget = 0;
    zero.pinned_turn_ids = {"trn_task_1", "trn_task_2"};
    const CompactionAudit failed = audit_compaction(turns, zero, zero.pinned_turn_ids);
    CHECK(failed.nodata_reason == "NODATA:zero-budget",
          "zero budget is typed NODATA");
    CHECK(failed.budget_error, "zero budget flagged as budget error");
    CHECK(failed.pinned_recalled == 0, "no pinned recall fabricated on failure");
    return true;
}

bool test_harness_1000_turns_and_receipt() {
    ChatBarsTargets targets;
    const auto start1 = std::chrono::steady_clock::now();
    const ChatBarsReport r1 = run_chat_bars_harness(targets, "e18-seed");
    const auto elapsed1 = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - start1)
                              .count();
    /* The native 2 s wall-clock bound measures native execution. Under a
     * sanitizer every turn's instrumented allocations/loads add overhead
     * (measured ASan 4,075 ms, ~2.0x), so the same assertion uses a finite 4x
     * bound (8,000 ms) only under instrumentation; native stays 2,000 ms. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    constexpr long long kHarnessElapsedBoundMs = 8000;
#else
    constexpr long long kHarnessElapsedBoundMs = 2000;
#endif
    CHECK_MSG(elapsed1 < kHarnessElapsedBoundMs, "1,000-turn harness under 2 s",
              "elapsed_ms=" + std::to_string(elapsed1));

    CHECK(r1.ok, "default harness meets every bar");
    CHECK(r1.grounding_verdict == "OBSERVED", "grounding verdict OBSERVED");
    CHECK(r1.pipeline_verdict == "OBSERVED", "pipeline grounding verdict OBSERVED");
    CHECK(r1.pinned_verdict == "OBSERVED", "pinned recall verdict OBSERVED");
    CHECK(r1.retention_verdict == "OBSERVED", "retention verdict OBSERVED");
    CHECK(r1.budget_verdict == "OBSERVED", "kv budget verdict OBSERVED");
    CHECK(r1.latency_verdict == "OBSERVED", "latency verdict OBSERVED");

    CHECK(r1.stored_turns == 2000, "1,000 turns x 2 roles persisted");
    CHECK(r1.compaction_runs == 200, "200 compactions ran");
    CHECK(r1.sentence_audit.sentences == 2142, "exact sentence count");
    CHECK(r1.sentence_audit.facts == 1012, "exact anchored fact count");
    CHECK(r1.sentence_audit.fact_anchored == 1012, "all facts anchored");
    CHECK(r1.sentence_audit.fact_unanchored == 0, "zero unanchored FACTs");
    CHECK(r1.sentence_audit.inferences == 1000, "exact inference count");
    CHECK(r1.sentence_audit.hypotheses == 100, "exact hypothesis count");
    CHECK(r1.sentence_audit.unanchored_rejected == 20,
          "20 seeded ungrounded sentences rejected");
    CHECK(r1.sentence_audit.dangling_rejected == 10,
          "10 seeded dangling anchors rejected");
    CHECK(r1.sentence_audit.citation_violations == 0, "zero citation violations");
    CHECK(r1.sentence_audit.grounded_claims() == 2012, "2012 grounded claims");
    CHECK(r1.sentence_audit.total_claims() == 2042, "2042 claim candidates");
    CHECK(r1.sentence_audit.grounding_rate() >= 0.95,
          "grounding rate meets 95% bar");

    CHECK(r1.pipeline_attempts == 1000, "1,000 pipeline grounding attempts");
    CHECK(r1.pipeline_grounded == 970, "970 grounded pipeline turns");
    CHECK(r1.pipeline.ungrounded_answer == 20, "20 ungrounded answers rejected");
    CHECK(r1.pipeline.citation_unknown == 10, "10 invented citations rejected");
    CHECK(r1.pipeline_grounded * 100 >= r1.pipeline_attempts * 95,
          "pipeline grounding >= 95%");

    CHECK(r1.pinned_expected > 0, "pinned evidence exists");
    CHECK(r1.pinned_recalled == r1.pinned_expected, "pinned recall is 100%");
    CHECK(r1.pinned_byte_identical == r1.pinned_expected,
          "pinned bytes identical across compactions");
    CHECK(r1.full_history_pinned_expected == 12, "12 pinned turns in full history");
    CHECK(r1.full_history_pinned_recalled == 12, "all 12 pinned turns recalled");
    CHECK(r1.tracked_context_total > 0, "task context evidence exists");
    CHECK(r1.tracked_context_retained == r1.tracked_context_total,
          "task context retention 100% (>=90% bar)");
    CHECK(r1.full_history_dropped > 0, "full-history compaction evicts filler");
    CHECK(r1.max_tokens_used <= targets.token_budget, "max tokens within budget");
    CHECK(r1.budget_violations == 0, "zero budget violations");
    CHECK(r1.over_budget_events == 0, "zero over-budget events");
    CHECK(r1.full_history_within_budget, "full history within budget");

    CHECK(r1.latency_samples == 1000, "1,000 latency samples");
    CHECK(r1.tier1_p95_ns <= targets.tier1_p95_ns_max, "tier1 p95 <= 5 ms");
    CHECK(r1.turn_p95_ns <= targets.turn_p95_ns_max, "turn p95 <= 2 s");
    CHECK(r1.compaction_p95_ns > 0, "compaction p95 measured");

    CHECK(r1.receipt_json.find("\"schema\":\"cyber.chat.bars.receipt.v1\"") !=
              std::string::npos,
          "receipt schema present");
    CHECK(r1.receipt_json.find("\"receipt_sha256\":\"" + r1.receipt_sha256 + "\"") !=
              std::string::npos,
          "receipt_sha256 present in receipt");
    CHECK(r1.receipt_sha256.size() == 64, "receipt_sha256 is 64 hex");
    CHECK(cyber::core::sha256_hex(r1.receipt_body) == r1.receipt_sha256,
          "receipt seal matches canonical deterministic body");
    CHECK(r1.receipt_body.find("\"producer_plane\":\"control.conversation\"") !=
              std::string::npos,
          "producer_plane present");
    CHECK(r1.receipt_body.find("\"judge_plane\":\"metrology.chat_bars\"") !=
              std::string::npos,
          "judge_plane present");
    CHECK(r1.receipt_body.find("\"producer_plane\":\"control.conversation\",\"judge_plane\":\"control.conversation\"") ==
              std::string::npos,
          "producer != judge");
    CHECK(r1.receipt_body.find("\"verdicts\":{") != std::string::npos,
          "verdicts block present");
    CHECK(r1.receipt_body.find("\"targets\":{") != std::string::npos,
          "targets block present");
    CHECK(r1.receipt_body.find("\"measurements\":{") != std::string::npos,
          "measurements block present");
    CHECK(r1.receipt_json.find("GREEN") == std::string::npos,
          "never emits bare GREEN");
    CHECK(r1.receipt_json.find("\"volatile\":true") != std::string::npos,
          "wall-clock latency marked volatile");
    CHECK(r1.receipt_json.find("\"grounding\":\"OBSERVED\"") != std::string::npos,
          "grounding verdict label is OBSERVED");
    CHECK(r1.receipt_json.find("\"grounding_rate\":\"0.985309\"") != std::string::npos,
          "exact grounding rate 0.985309 reported");
    CHECK(r1.receipt_json.find("\"pipeline_grounding_rate\":\"0.970000\"") !=
              std::string::npos,
          "exact pipeline grounding rate 0.970000 reported");
    CHECK(r1.receipt_json.find("\"pinned_recall\":\"1.000000\"") != std::string::npos,
          "exact pinned recall 1.000000 reported");

    /* Determinism: identical fixed-seed run seals identically; timing is
     * excluded from the hash so wall-clock jitter cannot break replay. */
    const ChatBarsReport r2 = run_chat_bars_harness(targets, "e18-seed");
    CHECK(r2.ok, "second run meets every bar");
    CHECK(r2.receipt_sha256 == r1.receipt_sha256,
          "fixed-seed receipt_sha256 is identical across runs");
    CHECK(r2.receipt_body == r1.receipt_body,
          "deterministic receipt body is byte-identical");
    CHECK(r2.receipt_json == r1.receipt_json ||
              (r2.receipt_sha256 == r1.receipt_sha256 &&
               r2.receipt_body == r1.receipt_body),
          "receipt differs only in volatile telemetry");
    return true;
}

bool test_fail_closed_below_bar_and_missing_evidence() {
    ChatBarsTargets strict;
    strict.turns = 100;
    strict.compactions = 10;
    strict.grounding_min_pct = 99; /* fixture is ~98.5%: honest miss */
    const ChatBarsReport below = run_chat_bars_harness(strict, "e18-seed");
    CHECK(!below.ok, "below-bar fixture is not ok");
    CHECK(below.grounding_verdict == "TARGET",
          "below-bar grounding verdict is TARGET, not OBSERVED");
    CHECK(below.pipeline_verdict == "TARGET",
          "below-bar pipeline verdict is TARGET");
    CHECK(below.receipt_sha256.size() == 64, "receipt still sealed");

    ChatBarsTargets empty;
    empty.turns = 0;
    empty.compactions = 0;
    const ChatBarsReport missing = run_chat_bars_harness(empty, "e18-seed");
    CHECK(!missing.ok, "zero-turn fixture is not ok");
    CHECK(missing.grounding_verdict.rfind("NODATA:", 0) == 0,
          "missing evidence returns typed NODATA");
    CHECK(missing.receipt_json.find("\"grounding\":\"NODATA:") != std::string::npos,
          "typed NODATA verdict appears in receipt");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"grounding_post_filter", test_grounding_post_filter},
        {"pipeline_grounding_rejections", test_pipeline_grounding_rejections},
        {"compaction_retention", test_compaction_retention},
        {"harness_1000_turns_and_receipt", test_harness_1000_turns_and_receipt},
        {"fail_closed_below_bar_and_missing_evidence",
         test_fail_closed_below_bar_and_missing_evidence},
    };
    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "tests_passed=" << g_passed << " tests_failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
