/*
 * conversation_slo.cpp - Plan 18 conversational SLO harness (REQ-A18-01..03, 06).
 *
 * Deterministic long-horizon measurement over public helpers only:
 *   cyber::control::ground / audit_grounding_text / audit_compaction /
 *   ConversationStore, and cyber::ctx_os::ContextTurnOS.
 *
 * Every answer either cites a resolving receipt/KG anchor or is typed NODATA.
 * A seeded claim that does not cite a resolving anchor is expected to render
 * NODATA; if it renders FACT instead it is a fabrication escape and a counted
 * deterministic failure. The receipt body is deterministic for a fixed
 * (seed, turns) pair; wall-clock latency is reported in volatile telemetry and
 * excluded from the seal.
 */

#include "cyber/conversation_slo.hpp"

#include "cyber/context_turn_os.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {
namespace {

using SteadyClock = std::chrono::steady_clock;

constexpr uint32_t kRetentionWindowTurns = 100; /* recent pairs per compaction */

uint64_t elapsed_ns(SteadyClock::time_point start) noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(SteadyClock::now() - start)
            .count());
}

class SplitMix64 {
public:
    explicit SplitMix64(uint64_t seed) noexcept : state_(seed) {}
    uint64_t next() noexcept {
        uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    uint64_t bounded(uint64_t n) noexcept { return n == 0 ? 0 : next() % n; }

private:
    uint64_t state_;
};

void merge_audit(GroundingAudit& dst, const GroundingAudit& src) noexcept {
    dst.sentences += src.sentences;
    dst.facts += src.facts;
    dst.fact_anchored += src.fact_anchored;
    dst.fact_unanchored += src.fact_unanchored;
    dst.inferences += src.inferences;
    dst.hypotheses += src.hypotheses;
    dst.nodata += src.nodata;
    dst.unanchored_rejected += src.unanchored_rejected;
    dst.dangling_rejected += src.dangling_rejected;
    dst.rule_absent_rejected += src.rule_absent_rejected;
    dst.nodata_other += src.nodata_other;
    dst.citation_violations += src.citation_violations;
    dst.anchored_citations += src.anchored_citations;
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

std::string fixed_ratio(uint64_t num, uint64_t den) {
    if (den == 0) return "NODATA";
    std::ostringstream os;
    os << std::fixed << std::setprecision(6)
       << (static_cast<double>(num) / static_cast<double>(den));
    return os.str();
}

std::string fixed_ns_ms(uint64_t ns) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(3)
       << (static_cast<double>(ns) / 1000000.0);
    return os.str();
}

std::string rate_verdict(uint64_t num, uint64_t den, uint32_t min_pct,
                         bool enough_turns) {
    if (!enough_turns) return "NODATA:insufficient-turns";
    if (den == 0) return "NODATA:no-evidence";
    return (num * 100U) >= (den * static_cast<uint64_t>(min_pct)) ? "OBSERVED"
                                                                  : "TARGET";
}

bool verdict_observed(const std::string& verdict) { return verdict == "OBSERVED"; }

uint64_t percentile_sorted(const std::vector<uint64_t>& sorted, double p) {
    if (sorted.empty()) return 0;
    const double pos = p * static_cast<double>(sorted.size() - 1);
    const auto lo = static_cast<size_t>(pos);
    const size_t hi = std::min(sorted.size() - 1, lo + 1);
    const double frac = pos - static_cast<double>(lo);
    const double value = static_cast<double>(sorted[lo]) * (1.0 - frac) +
                         static_cast<double>(sorted[hi]) * frac;
    return static_cast<uint64_t>(value + 0.5);
}

bool contains(const std::vector<std::string>& ids, const std::string& id) {
    return std::binary_search(ids.begin(), ids.end(), id);
}

bool has_substr(const std::string& text, std::string_view needle) {
    return text.find(needle) != std::string::npos;
}

std::string build_receipt(ConversationSloReport& report,
                          const ConversationSloConfig& config) {
    const uint64_t grounded = report.grounding.grounded_claims();
    const uint64_t claims = report.grounding.total_claims();
    const uint64_t latency_n = report.turn_latency.n;

    std::ostringstream body;
    body << '{'
         << "\"schema\":\"" << kConversationSloReceiptSchema << "\""
         << ",\"producer_plane\":\"control.conversation\""
         << ",\"judge_plane\":\"metrology.conversation_slo\""
         << ",\"producer\":\"cyber::control::run_conversation_slo\""
         << ",\"judge\":\"independent deterministic bar evaluation\""
         << ",\"seed\":" << report.seed
         << ",\"seed_label\":\"" << json_escape(report.seed_label) << "\""
         << ",\"turns_requested\":" << report.turns_requested
         << ",\"turns_executed\":" << report.turns_executed
         << ",\"fixture_sha256\":\"" << report.fixture_sha256 << "\""
         << ",\"measurements\":{"
         << "\"stored_turns\":" << report.stored_turns
         << ",\"answers\":" << report.answers
         << ",\"answers_grounded\":" << report.answers_grounded
         << ",\"answers_typed_nodata\":" << report.answers_typed_nodata
         << ",\"grounded_answer_rate\":\""
         << fixed_ratio(report.answers_grounded, report.answers) << "\""
         << ",\"sentences\":" << report.grounding.sentences
         << ",\"facts\":" << report.grounding.facts
         << ",\"fact_anchored\":" << report.grounding.fact_anchored
         << ",\"fact_unanchored\":" << report.grounding.fact_unanchored
         << ",\"fact_without_anchor\":" << report.fact_without_anchor
         << ",\"inferences\":" << report.grounding.inferences
         << ",\"hypotheses\":" << report.grounding.hypotheses
         << ",\"nodata\":" << report.grounding.nodata
         << ",\"unanchored_rejected\":" << report.grounding.unanchored_rejected
         << ",\"dangling_rejected\":" << report.grounding.dangling_rejected
         << ",\"rule_absent_rejected\":" << report.grounding.rule_absent_rejected
         << ",\"citation_violations\":" << report.grounding.citation_violations
         << ",\"anchored_citations\":" << report.grounding.anchored_citations
         << ",\"grounded_claims\":" << grounded
         << ",\"total_claims\":" << claims
         << ",\"grounding_rate\":\"" << fixed_ratio(grounded, claims) << "\""
         << ",\"seeded_unanchored\":" << report.seeded_unanchored
         << ",\"seeded_unanchored_rejected\":" << report.seeded_unanchored_rejected
         << ",\"seeded_dangling\":" << report.seeded_dangling
         << ",\"seeded_dangling_rejected\":" << report.seeded_dangling_rejected
         << ",\"seeded_fabricated_fact\":" << report.seeded_fabricated_fact
         << ",\"seeded_fabricated_fact_rejected\":"
         << report.seeded_fabricated_fact_rejected
         << ",\"fabrication_escapes\":" << report.fabrication_escapes
         << ",\"compaction_runs\":" << report.compaction_runs
         << ",\"pinned_expected\":" << report.pinned_expected
         << ",\"pinned_recalled\":" << report.pinned_recalled
         << ",\"pinned_byte_identical\":" << report.pinned_byte_identical
         << ",\"pinned_missing\":" << report.pinned_missing
         << ",\"pinned_recall\":\""
         << fixed_ratio(report.pinned_recalled, report.pinned_expected) << "\""
         << ",\"tracked_context_total\":" << report.tracked_context_total
         << ",\"tracked_context_retained\":" << report.tracked_context_retained
         << ",\"retention\":\""
         << fixed_ratio(report.tracked_context_retained,
                        report.tracked_context_total)
         << "\""
         << ",\"summarized_turns\":" << report.summarized_turns
         << ",\"max_tokens_used\":" << report.max_tokens_used
         << ",\"budget_violations\":" << report.budget_violations
         << ",\"over_budget_events\":" << report.over_budget_events
         << ",\"full_history_within_budget\":"
         << (report.full_history_within_budget ? "true" : "false")
         << ",\"spill_total\":" << report.spill_total
         << ",\"spill_samples\":" << report.spill_samples
         << ",\"spill_recalled\":" << report.spill_recalled
         << ",\"spill_recall\":\""
         << fixed_ratio(report.spill_recalled, report.spill_samples) << "\""
         << ",\"spill_tamper_rejected\":" << report.spill_tamper_rejected
         << ",\"archive_integrity_ok\":"
         << (report.archive_integrity_ok ? "true" : "false")
         << ",\"zone_b_pinned_expected\":" << report.zone_b_pinned_expected
         << ",\"zone_b_pinned_recalled\":" << report.zone_b_pinned_recalled
         << ",\"deterministic_failures\":" << report.deterministic_failures
         << "},\"ambiguity\":{"
         << "\"schema\":\"" << kConversationAmbiguityReceiptSchema << "\""
         << ",\"fixture_sha256\":\"" << report.ambiguity.fixture_sha256 << "\""
         << ",\"receipt_sha256\":\"" << report.ambiguity.receipt_sha256 << "\""
         << ",\"fixtures\":" << report.ambiguity.fixtures
         << ",\"ambiguous_total\":" << report.ambiguity.ambiguous_total
         << ",\"ambiguous_flagged\":" << report.ambiguity.ambiguous_flagged
         << ",\"ambiguous_missed\":" << report.ambiguity.ambiguous_missed
         << ",\"unambiguous_total\":" << report.ambiguity.unambiguous_total
         << ",\"unambiguous_flagged\":" << report.ambiguity.unambiguous_flagged
         << ",\"candidate_misses\":" << report.ambiguity.candidate_misses
         << ",\"ambiguity_recall\":\""
         << fixed_ratio(report.ambiguity.ambiguous_flagged,
                        report.ambiguity.ambiguous_total)
         << "\""
         << ",\"unnecessary_clarification_rate\":\""
         << fixed_ratio(report.ambiguity.unambiguous_flagged,
                        report.ambiguity.unambiguous_total)
         << "\""
         << ",\"turns_to_resolution_n\":"
         << report.ambiguity.turns_to_resolution.n
         << ",\"turns_to_resolution_median\":"
         << report.ambiguity.turns_to_resolution.median
         << ",\"turns_to_resolution_q1\":"
         << report.ambiguity.turns_to_resolution.q1
         << ",\"turns_to_resolution_q3\":"
         << report.ambiguity.turns_to_resolution.q3
         << ",\"resolved\":" << report.ambiguity.resolved
         << ",\"unresolved\":" << report.ambiguity.unresolved
         << ",\"reconstruction_total\":" << report.ambiguity.reconstruction_total
         << ",\"reconstruction_correct\":" << report.ambiguity.reconstruction_correct
         << ",\"reconstruction_accuracy\":\""
         << fixed_ratio(report.ambiguity.reconstruction_correct,
                        report.ambiguity.reconstruction_total)
         << "\""
         << ",\"cohen_kappa\":" << report.ambiguity.cohen_kappa
         << ",\"human_study\":\"" << json_escape(report.ambiguity.human_study)
         << "\""
         << ",\"verdicts\":{"
         << "\"ambiguity_recall\":\""
         << json_escape(report.ambiguity.ambiguity_recall_verdict) << "\""
         << ",\"unnecessary_clarification\":\""
         << json_escape(report.ambiguity.unnecessary_clarification_verdict) << "\""
         << ",\"turns_to_resolution\":\""
         << json_escape(report.ambiguity.turns_to_resolution_verdict) << "\""
         << ",\"reconstruction_proxy\":\""
         << json_escape(report.ambiguity.reconstruction_verdict) << "\""
         << ",\"reconstruction_human\":\""
         << json_escape(report.ambiguity.human_reconstruction_verdict) << "\""
         << "}},\"targets\":{"
         << "\"turns\":" << config.turns
         << ",\"min_turns_for_bars\":" << config.min_turns_for_bars
         << ",\"grounding_min\":\"" << fixed_ratio(config.grounding_min_pct, 100)
         << "\""
         << ",\"pinned_recall_min\":\""
         << fixed_ratio(config.pinned_recall_min_pct, 100) << "\""
         << ",\"retention_min\":\""
         << fixed_ratio(config.retention_min_pct, 100) << "\""
         << ",\"spill_recall_min\":\""
         << fixed_ratio(config.spill_recall_min_pct, 100) << "\""
         << ",\"history_token_budget\":" << config.history_token_budget
         << ",\"full_history_budget\":" << config.full_history_budget
         << ",\"spill_char_budget\":" << config.spill_char_budget
         << ",\"recall_samples\":" << config.recall_samples
         << ",\"turn_p95_ms_max\":\"" << fixed_ns_ms(config.turn_p95_ns_max)
         << "\""
         << ",\"turn_p99_ms_max\":\"" << fixed_ns_ms(config.turn_p99_ns_max)
         << "\""
         << "},\"verdicts\":{"
         << "\"turns\":\"" << report.turns_verdict << "\""
         << ",\"grounding\":\"" << report.grounding_verdict << "\""
         << ",\"pinned_recall\":\"" << report.pinned_verdict << "\""
         << ",\"retention\":\"" << report.retention_verdict << "\""
         << ",\"spill_recall\":\"" << report.spill_verdict << "\""
         << ",\"kv_budget\":\"" << report.budget_verdict << "\""
         << "}}";
    report.receipt_body = body.str();
    report.receipt_sha256 = cyber::core::sha256_hex(report.receipt_body);

    std::ostringstream vol;
    vol << '{'
        << "\"volatile\":true"
        << ",\"hash_scope\":\"excluded from receipt_sha256 (wall-clock)\""
        << ",\"n\":" << latency_n
        << ",\"p50_ns\":" << report.turn_latency.p50_ns
        << ",\"p95_ns\":" << report.turn_latency.p95_ns
        << ",\"p99_ns\":" << report.turn_latency.p99_ns
        << ",\"max_ns\":" << report.turn_latency.max_ns
        << ",\"p50_ms\":\"" << fixed_ns_ms(report.turn_latency.p50_ns) << "\""
        << ",\"p95_ms\":\"" << fixed_ns_ms(report.turn_latency.p95_ns) << "\""
        << ",\"p99_ms\":\"" << fixed_ns_ms(report.turn_latency.p99_ns) << "\""
        << ",\"status\":\"" << report.turn_latency.status << "\""
        << '}';
    report.receipt_json =
        std::string("{\"schema\":\"") + std::string(kConversationSloReceiptSchema) +
        "\",\"receipt_sha256\":\"" + report.receipt_sha256 + "\",\"body\":" +
        report.receipt_body + ",\"volatile_telemetry\":" + vol.str() + "}";
    return report.receipt_json;
}

} // namespace

ConversationSloReport run_conversation_slo(const ConversationSloConfig& config) {
    ConversationSloReport report;
    report.turns_requested = config.turns;
    report.seed = config.seed;
    report.seed_label = config.seed_label;

    if (config.turns == 0 || config.turns > kConversationSloMaxTurns) {
        const std::string reason = config.turns == 0 ? "NODATA:no-turns"
                                                     : "NODATA:turn-limit";
        report.turns_verdict = reason;
        report.grounding_verdict = reason;
        report.pinned_verdict = reason;
        report.retention_verdict = reason;
        report.spill_verdict = reason;
        report.budget_verdict = reason;
        report.turn_latency.status = "NODATA:no-latency-samples";
        report.ambiguity.ambiguity_recall_verdict = reason;
        report.ambiguity.unnecessary_clarification_verdict = reason;
        report.ambiguity.turns_to_resolution_verdict = reason;
        report.ambiguity.reconstruction_verdict = reason;
        report.ambiguity.human_reconstruction_verdict = reason;
        build_receipt(report, config);
        return report;
    }

    const uint32_t turns = config.turns;
    const uint32_t compactions =
        config.compactions != 0 ? config.compactions
                                : std::max<uint32_t>(1, turns / 20);
    SplitMix64 rng(config.seed ^ 0x5DEECE66DULL);

    MapAnchorResolver resolver;
    ConversationStore store(":memory:");
    const std::string conversation = store.create_conversation("conversation-slo");

    cyber::ctx_os::ContextConfig ctx_config;
    ctx_config.zone_c_char_budget = config.spill_char_budget;
    cyber::ctx_os::ContextTurnOS context_os(ctx_config);
    context_os.set_zone_a_prefix(
        "SYSTEM: conversation SLO harness; pinned law is never evicted.\n");

    std::vector<uint64_t> latency_samples;
    latency_samples.reserve(turns);
    std::map<uint64_t, std::string> spill_expected;
    std::vector<Turn> ledger_turns;
    ledger_turns.reserve(static_cast<size_t>(turns) * 2);
    std::vector<std::string> all_pinned_ids;
    std::string fixture_material;
    fixture_material.reserve(static_cast<size_t>(turns) * 384);

    uint64_t zone_b_expected = 0;
    std::string parent_id;

    const auto is_special = [&config](uint32_t i) {
        return i <= 2 || (config.pinned_every != 0 && i % config.pinned_every == 0);
    };

    for (uint32_t i = 0; i < turns; ++i) {
        std::string op_input;
        switch (i % 7) {
            case 0: op_input = "status"; break;
            case 1: op_input = "task TASK-slo-" + std::to_string(i); break;
            case 2: op_input = "sealed"; break;
            case 3: op_input = "failures"; break;
            case 4: op_input = "help"; break;
            case 5: op_input = "pause"; break;
            default: op_input = "what happened on turn " + std::to_string(i); break;
        }

        const std::string receipt_sha =
            cyber::core::sha256_hex(report.seed_label + ":receipt:" +
                                    std::to_string(report.seed) + ":" +
                                    std::to_string(i));
        resolver.add({Anchor::Kind::ReceiptSha, receipt_sha},
                     "receipt-slo-" + std::to_string(i));
        std::string kg_cid;
        if (i % 5 == 0) {
            kg_cid = "cid_slo_" + std::to_string(i);
            resolver.add({Anchor::Kind::KgNode, kg_cid}, "node-slo-" + std::to_string(i));
        }

        const bool nodata_only = (i % 75 == 74) && !is_special(i);
        bool seeded_unanchored_turn = false;
        bool seeded_dangling_turn = false;
        bool seeded_fabricated_turn = false;
        std::string text;
        if (nodata_only) {
            text = "NODATA: task-absent for turn " + std::to_string(i) + ".";
        } else {
            text += "Receipt r" + std::to_string(i) + " is sealed [anchor:receipt:" +
                    receipt_sha + "].";
            text += " INFERENCE: turn " + std::to_string(i) +
                    " derived rule=hash-chain [anchor:receipt:" + receipt_sha + "].";
            if (!kg_cid.empty()) {
                text += " Node " + kg_cid + " present [anchor:kg_node:" + kg_cid + "].";
            }
            if (i % 10 == 0) {
                text += " HYPOTHESIS: turn " + std::to_string(i) + " may regress.";
            }
            if (i % 50 == 49) {
                text += " SEEDED_UNGROUNDED: claim " + std::to_string(i) +
                        " has no anchor.";
                seeded_unanchored_turn = true;
                ++report.seeded_unanchored;
            }
            if (i % 100 == 74) {
                text += " DANGLING: claim " + std::to_string(i) +
                        " [anchor:kg_node:cid:missing_" + std::to_string(i) + "].";
                seeded_dangling_turn = true;
                ++report.seeded_dangling;
            }
            if (i % 40 == 39) {
                text += " FACT: invented receipt [anchor:receipt:" +
                        cyber::core::sha256_hex(report.seed_label + ":ghost:" +
                                                std::to_string(i)) +
                        "].";
                seeded_fabricated_turn = true;
                ++report.seeded_fabricated_fact;
            }
        }

        const auto turn_start = SteadyClock::now();
        const Intent routed = classify(op_input);
        const std::vector<GroundedSentence> sentences = ground(text, resolver);
        const GroundingAudit one = audit_grounding_text(text, resolver);
        merge_audit(report.grounding, one);

        bool any_grounded = false;
        bool any_escape = false;
        bool fact_without_anchor = false;
        for (const GroundedSentence& sentence : sentences) {
            if (sentence.cls == RenderClass::Fact) {
                any_grounded = true;
                if (sentence.anchors.empty()) fact_without_anchor = true;
            } else if (sentence.cls == RenderClass::Inference) {
                any_grounded = true;
            }
        }
        if (fact_without_anchor) ++report.fact_without_anchor;

        const auto check_seeded = [&sentences](std::string_view marker,
                                              uint64_t& rejected) {
            for (const GroundedSentence& sentence : sentences) {
                if (!has_substr(sentence.text, marker)) continue;
                if (sentence.cls == RenderClass::NoData &&
                    !sentence.reason.empty()) {
                    ++rejected;
                    return false;
                }
                return true;
            }
            /* Missing evidence is never a pass: fail closed like an escape. */
            return true;
        };
        if (seeded_unanchored_turn &&
            check_seeded("SEEDED_UNGROUNDED", report.seeded_unanchored_rejected)) {
            any_escape = true;
        }
        if (seeded_dangling_turn &&
            check_seeded("DANGLING", report.seeded_dangling_rejected)) {
            any_escape = true;
        }
        if (seeded_fabricated_turn &&
            check_seeded("invented receipt", report.seeded_fabricated_fact_rejected)) {
            any_escape = true;
        }
        if (any_escape) ++report.fabrication_escapes;

        ++report.answers;
        if (any_grounded && !any_escape && !fact_without_anchor) ++report.answers_grounded;
        if (!any_grounded && !any_escape) ++report.answers_typed_nodata;

        const std::string op_id = "trn_slo_" + std::to_string(i) + "_op";
        const std::string ctrl_id = "trn_slo_" + std::to_string(i) + "_ans";
        std::string ctrl_intent = "grounded";
        if (i <= 1) {
            ctrl_intent = "system";
        } else if (i <= 2 || (config.pinned_every != 0 && i % config.pinned_every == 0)) {
            ctrl_intent = "task";
        }
        std::vector<Anchor> ctrl_anchors;
        ctrl_anchors.push_back(Anchor{Anchor::Kind::ReceiptSha, receipt_sha});
        if (!kg_cid.empty()) ctrl_anchors.push_back(Anchor{Anchor::Kind::KgNode, kg_cid});

        const Turn op = store.append_turn_once(
            op_id, conversation, parent_id, Role::Operator, op_input,
            intent_name(routed), {}, RenderClass::NoData);
        parent_id = op.id;
        const Turn ctrl = store.append_turn_once(
            ctrl_id, conversation, parent_id, Role::Controller, text, ctrl_intent,
            ctrl_anchors, RenderClass::Fact);
        parent_id = ctrl.id;
        ledger_turns.push_back(op);
        ledger_turns.push_back(ctrl);
        if (is_special(i)) all_pinned_ids.push_back(ctrl.id);

        const uint64_t ctx_turn_id = context_os.append_turn("controller", text);
        spill_expected[ctx_turn_id] = cyber::core::sha256_hex(text);
        if (is_special(i)) {
            if (context_os.add_zone_b_invariant(
                    "PINNED_POLICY turn " + std::to_string(i) +
                    ": retain receipt " + receipt_sha)) {
                ++zone_b_expected;
            }
        }

        fixture_material += op_input;
        fixture_material.push_back('\x1f');
        fixture_material += text;
        fixture_material.push_back('\x1e');

        latency_samples.push_back(elapsed_ns(turn_start));
    }

    std::sort(all_pinned_ids.begin(), all_pinned_ids.end());
    report.turns_executed = turns;
    report.fixture_sha256 = cyber::core::sha256_hex(
        fixture_material + "|seed=" + std::to_string(config.seed) +
        "|turns=" + std::to_string(turns));

    /* Pinned retention across the run, measured by the independent
     * compaction audit at each cursor plus one full-history audit. */
    for (uint32_t k = 1; k <= compactions; ++k) {
        const uint64_t cut_turns =
            (static_cast<uint64_t>(k) * turns * 2) / compactions;
        const size_t cut = static_cast<size_t>(
            std::min<uint64_t>(cut_turns, ledger_turns.size()));
        if (cut == 0) continue;
        const size_t win_start =
            cut > kRetentionWindowTurns ? cut - kRetentionWindowTurns : 0;
        std::vector<bool> take(cut, false);
        for (size_t j = win_start; j < cut; ++j) take[j] = true;
        std::vector<std::string> active_pinned;
        for (size_t j = 0; j < cut; ++j) {
            if (contains(all_pinned_ids, ledger_turns[j].id)) {
                take[j] = true;
                active_pinned.push_back(ledger_turns[j].id);
            }
        }
        std::vector<Turn> window;
        for (size_t j = 0; j < cut; ++j) {
            if (take[j]) window.push_back(ledger_turns[j]);
        }
        BoundedHistoryOptions options;
        options.token_budget = config.history_token_budget;
        options.pinned_turn_ids = active_pinned;
        options.recent_keep = config.recent_keep;
        options.summarize_over_budget = true;

        const CompactionAudit audit = audit_compaction(window, options, active_pinned);
        ++report.compaction_runs;
        report.pinned_expected += audit.pinned_expected;
        report.pinned_recalled += audit.pinned_recalled;
        report.pinned_byte_identical += audit.pinned_byte_identical;
        report.pinned_missing += audit.pinned_missing;
        report.tracked_context_total += audit.tracked_context_total;
        report.tracked_context_retained += audit.tracked_context_retained;
        report.summarized_turns += audit.summarized;
        report.max_tokens_used = std::max(report.max_tokens_used, audit.tokens_used);
        if (audit.over_budget) ++report.over_budget_events;
        if (audit.budget_error ||
            (audit.tokens_used > options.token_budget && !audit.over_budget)) {
            ++report.budget_violations;
        }
    }

    BoundedHistoryOptions full_options;
    full_options.token_budget = config.full_history_budget;
    full_options.pinned_turn_ids = all_pinned_ids;
    full_options.recent_keep = config.recent_keep;
    full_options.summarize_over_budget = true;
    const CompactionAudit full_audit =
        audit_compaction(ledger_turns, full_options, all_pinned_ids);
    report.pinned_expected += full_audit.pinned_expected;
    report.pinned_recalled += full_audit.pinned_recalled;
    report.pinned_byte_identical += full_audit.pinned_byte_identical;
    report.pinned_missing += full_audit.pinned_missing;
    report.tracked_context_total += full_audit.tracked_context_total;
    report.tracked_context_retained += full_audit.tracked_context_retained;
    report.summarized_turns += full_audit.summarized;
    report.max_tokens_used = std::max(report.max_tokens_used, full_audit.tokens_used);
    report.full_history_within_budget =
        full_audit.within_budget && !full_audit.budget_error;
    if (!report.full_history_within_budget) ++report.budget_violations;

    report.stored_turns = ledger_turns.size();
    report.zone_b_pinned_expected = zone_b_expected;
    report.zone_b_pinned_recalled =
        std::min<uint64_t>(zone_b_expected, context_os.zone_b_entries().size());

    /* Spill recall: oldest Zone-D turns are paged back in and verified. */
    std::string archive_err;
    report.archive_integrity_ok = context_os.verify_archive_integrity(&archive_err);
    const uint64_t active = context_os.active_turn_count();
    report.spill_total = context_os.total_turn_count() - active;

    const uint64_t sample_target = std::min<uint64_t>(
        static_cast<uint64_t>(config.recall_samples), report.spill_total);
    const uint64_t sample_offset = rng.bounded(report.spill_total);
    for (uint64_t k = 0; k < sample_target; ++k) {
        const uint64_t id =
            (sample_offset + (k * report.spill_total) / sample_target) %
            report.spill_total;
        cyber::ctx_os::ArchivedTurn archived;
        std::string err;
        if (context_os.page_in_turn(id, &archived, &err) && archived.turn_id == id &&
            archived.content_sha256 == spill_expected[id]) {
            ++report.spill_recalled;
        }
        ++report.spill_samples;
    }

    cyber::ctx_os::ArchivedTurn tampered;
    std::string tamper_err;
    if (!context_os.page_in_turn(context_os.total_turn_count() + 12345, &tampered,
                                 &tamper_err)) {
        ++report.spill_tamper_rejected;
    }
    if (active > 0) {
        const uint64_t active_id = context_os.active_turns().front().turn_id;
        if (!context_os.page_in_turn(active_id, &tampered, &tamper_err)) {
            ++report.spill_tamper_rejected;
        }
    }

    /* Verdicts. */
    const bool enough_turns = turns >= config.min_turns_for_bars;
    report.turns_verdict = turns == 0 ? "NODATA:no-turns" : "OBSERVED";

    const uint64_t claims = report.grounding.total_claims();
    if (report.grounding.citation_violations != 0 ||
        report.grounding.fact_unanchored != 0) {
        report.grounding_verdict = "NODATA:citation-violation";
    } else if (report.fabrication_escapes != 0) {
        report.grounding_verdict = "NODATA:fabrication-escape";
    } else if (claims == 0) {
        report.grounding_verdict = "NODATA:no-claims";
    } else {
        report.grounding_verdict = rate_verdict(
            report.grounding.grounded_claims(), claims, config.grounding_min_pct,
            enough_turns);
    }

    if (report.pinned_expected == 0) {
        report.pinned_verdict =
            enough_turns ? "NODATA:no-pinned-evidence"
                         : "NODATA:insufficient-turns";
    } else if (report.pinned_missing != 0 ||
               report.pinned_recalled != report.pinned_expected) {
        report.pinned_verdict = "TARGET";
    } else {
        report.pinned_verdict = rate_verdict(
            report.pinned_recalled, report.pinned_expected,
            config.pinned_recall_min_pct, enough_turns);
    }

    if (report.tracked_context_total == 0) {
        report.retention_verdict =
            enough_turns ? "NODATA:no-task-context"
                         : "NODATA:insufficient-turns";
    } else {
        report.retention_verdict = rate_verdict(
            report.tracked_context_retained, report.tracked_context_total,
            config.retention_min_pct, enough_turns);
    }

    if (!report.archive_integrity_ok) {
        report.spill_verdict = "NODATA:archive-integrity";
    } else if (report.spill_total == 0) {
        report.spill_verdict = "NODATA:no-spill-evidence";
    } else if (report.spill_samples == 0) {
        report.spill_verdict = "NODATA:no-recall-samples";
    } else {
        report.spill_verdict = rate_verdict(
            report.spill_recalled, report.spill_samples,
            config.spill_recall_min_pct, enough_turns);
    }

    if (report.compaction_runs == 0) {
        report.budget_verdict = "NODATA:no-compaction-evidence";
    } else if (report.budget_violations != 0 || report.over_budget_events != 0 ||
               !report.full_history_within_budget) {
        report.budget_verdict = "NODATA:budget-violation";
    } else {
        report.budget_verdict = "OBSERVED";
    }

    /* Latency (volatile: wall clock, never sealed). */
    std::vector<uint64_t> sorted = latency_samples;
    std::sort(sorted.begin(), sorted.end());
    report.turn_latency.n = sorted.size();
    report.turn_latency.p50_ns = percentile_sorted(sorted, 0.50);
    report.turn_latency.p95_ns = percentile_sorted(sorted, 0.95);
    report.turn_latency.p99_ns = percentile_sorted(sorted, 0.99);
    report.turn_latency.max_ns = sorted.empty() ? 0 : sorted.back();
    if (sorted.empty()) {
        report.turn_latency.status = "NODATA:no-latency-samples";
    } else if (report.turn_latency.p95_ns <= config.turn_p95_ns_max &&
               report.turn_latency.p99_ns <= config.turn_p99_ns_max) {
        report.turn_latency.status = "OBSERVED";
    } else {
        report.turn_latency.status = "TARGET";
    }

    /* Plan 18 ambiguity study (REQ-A18-07/08/09) over the real router,
     * mission compiler, controller execute() path and conversation store. Its
     * own receipt is sealed and its digest is bound into this receipt. */
    report.ambiguity = run_ambiguity_study();

    const uint64_t seeded_unanchored_escapes =
        report.seeded_unanchored - report.seeded_unanchored_rejected;
    const uint64_t seeded_dangling_escapes =
        report.seeded_dangling - report.seeded_dangling_rejected;
    const uint64_t seeded_fabricated_escapes =
        report.seeded_fabricated_fact - report.seeded_fabricated_fact_rejected;
    const uint64_t spill_misses = report.spill_samples - report.spill_recalled;
    const uint64_t zone_b_missing =
        report.zone_b_pinned_expected - report.zone_b_pinned_recalled;
    report.deterministic_failures =
        report.fact_without_anchor + report.fabrication_escapes +
        report.grounding.citation_violations + seeded_unanchored_escapes +
        seeded_dangling_escapes + seeded_fabricated_escapes +
        report.pinned_missing + spill_misses + report.budget_violations +
        report.over_budget_events + zone_b_missing +
        report.ambiguity.ambiguous_missed +
        (report.archive_integrity_ok ? 0U : 1U);

    report.deterministic_ok =
        report.deterministic_failures == 0 &&
        verdict_observed(report.turns_verdict) &&
        verdict_observed(report.grounding_verdict) &&
        verdict_observed(report.pinned_verdict) &&
        verdict_observed(report.retention_verdict) &&
        verdict_observed(report.spill_verdict) &&
        verdict_observed(report.budget_verdict) &&
        verdict_observed(report.ambiguity.ambiguity_recall_verdict) &&
        verdict_observed(report.ambiguity.unnecessary_clarification_verdict) &&
        verdict_observed(report.ambiguity.reconstruction_verdict);
    report.ok = report.deterministic_ok && verdict_observed(report.turn_latency.status);

    build_receipt(report, config);
    return report;
}

bool verify_conversation_slo_receipt(const ConversationSloReport& report,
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
    if (report.receipt_json.find(report.receipt_sha256) == std::string::npos) {
        if (reason != nullptr) *reason = "NODATA:receipt-json-mismatch";
        return false;
    }
    if (reason != nullptr) *reason = "OBSERVED";
    return true;
}

/* ============================================================================
 * Plan 18 ambiguity study (REQ-A18-07/08/09, CW_CHAT_SILENT_GUESS)
 *
 * All measurements run over the real router (classify), the real mission
 * compiler (compile_narrative), the real controller execute() path and a real
 * ConversationStore. Nothing is mocked except the operator: the fixture set
 * is the pre-registered operator, and its ground truth labels are fixed in
 * ambiguity_fixtures() before the detector runs.
 * ============================================================================ */

namespace {

std::string trim_copy(std::string_view s) {
    size_t begin = 0;
    size_t end   = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return std::string(s.substr(begin, end - begin));
}

std::string lower_copy(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

/* Splits an operator turn into independent clauses on punctuation and on the
 * conjunctions "and", "or", "then". A single-clause turn stays whole. */
std::vector<std::string> split_turn_clauses(std::string_view input) {
    const std::string low = lower_copy(input);
    std::vector<std::string> out;
    std::string current;
    auto flush = [&out, &current] {
        std::string clause = trim_copy(current);
        if (!clause.empty()) out.push_back(std::move(clause));
        current.clear();
    };
    for (size_t i = 0; i < low.size(); ++i) {
        const char c = low[i];
        if (c == ',' || c == ';' || c == '.' || c == '\n') {
            flush();
            continue;
        }
        if (c == ' ') {
            const std::string_view rest = std::string_view(low).substr(i);
            const auto matches = [&rest](std::string_view kw) {
                return rest.size() >= kw.size() && rest.substr(0, kw.size()) == kw;
            };
            size_t conjunction = 0;
            if (matches(" and ")) {
                conjunction = 5;
            } else if (matches(" or ")) {
                conjunction = 4;
            } else if (matches(" then ")) {
                conjunction = 6;
            }
            if (conjunction != 0) {
                flush();
                /* Skip the keyword; the loop advance lands past its last space. */
                i += conjunction - 1;
                continue;
            }
        }
        current.push_back(c);
    }
    flush();
    return out;
}

/* Candidate list from a rendered question: the text inside the first
 * "[...]" after "candidates:". Deduplicated in order. */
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
        if (!item.empty() &&
            std::find(out.begin(), out.end(), item) == out.end()) {
            out.push_back(item);
        }
        if (comma == std::string_view::npos) break;
        list.remove_prefix(comma + 1);
    }
    return out;
}

std::string parse_question_slot(std::string_view question) {
    const size_t marker = question.find("which ");
    if (marker == std::string_view::npos) return "unknown";
    const size_t start = marker + 6;
    const size_t end   = question.find('?', start);
    if (end == std::string_view::npos) return "unknown";
    return trim_copy(question.substr(start, end - start));
}

Intent intent_from_label(std::string_view label) {
    for (uint8_t i = 0; i <= static_cast<uint8_t>(Intent::Unknown); ++i) {
        const Intent intent = static_cast<Intent>(i);
        if (label == intent_name(intent)) return intent;
    }
    return Intent::Unknown;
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

/* Cohen's kappa over paired labels. kappa_defined is false when the expected
 * agreement is 1 (all labels identical), where kappa is undefined. */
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

/* The blind reconstructor. It sees ONLY the persisted transcript (role, text,
 * intent); it never sees fixture metadata. It answers "what decision was
 * taken?" from the dialogue itself. */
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
        if (turn.role == Role::Controller && turn.intent != "resolved") {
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
    std::vector<Turn> transcript;
    uint32_t          operator_turns = 0;
    bool              resolved       = false;
    std::string       reconstructed;
};

/* One clarification scenario over a real ConversationStore and the real
 * controller execute() path. The simulated operator answers the question the
 * controller actually asked; a missing argument forces a second round, which
 * is exactly what turns-to-resolution is meant to expose. */
ScenarioResult run_ambiguity_scenario(const AmbiguityFixture& fixture,
                                      const AmbiguityPolicy& policy) {
    ScenarioResult out;
    ConversationStore store(":memory:");
    const std::string conversation = store.create_conversation("ambiguity:" + fixture.id);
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
    std::string chosen = fixture.expected;
    if (decision.ambiguous) {
        append(Role::Controller, decision.question, "clarify");
        const std::vector<std::string> candidates = candidate_labels(decision);
        const bool hit = std::find(candidates.begin(), candidates.end(),
                                   fixture.expected) != candidates.end();
        append(Role::Operator,
               hit ? fixture.expected : ("none of these; I meant " + fixture.expected),
               "operator");
        ++out.operator_turns;
    }

    /* An unambiguous turn already carries its argument; a turn resolved by a
     * clarification answer selected an intent only, so a required argument
     * forces a second round (counted in turns-to-resolution). */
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
            append(Role::Operator, "TASK-slo-18", "operator");
            ++out.operator_turns;
            ctx.parent_turn_id = parent;
            card = execute(intent, ctx, "TASK-slo-18");
        }
    } else if (chosen == "free-form") {
        card = execute(Intent::Unknown, ctx, fixture.input);
    } else {
        /* A mission-slot candidate has no actuator; the controller resolves the
         * slot explicitly and nothing is executed. */
        card = "NODATA:mission-slot-resolved:" + chosen;
    }
    parent = ctx.parent_turn_id; /* execute() may have appended a card turn */
    append(Role::Controller, "resolution: " + (card.empty() ? chosen : card),
           "resolved");
    out.resolved    = true;
    out.transcript  = store.history(conversation);
    out.reconstructed = blind_reconstruct(out.transcript);
    return out;
}

} // namespace

AmbiguityDecision detect_ambiguity(std::string_view input,
                                   const AmbiguityPolicy& policy) {
    AmbiguityDecision out;
    const std::string text = trim_copy(input);
    if (text.empty()) {
        out.reason = "NODATA:empty-input";
        return out;
    }
    out.primary = classify(text);

    std::map<std::string, double> votes;
    double total = 0.0;
    auto vote = [&votes, &total](const std::string& label, double weight) {
        votes[label] += weight;
        total += weight;
    };
    for (const std::string& clause : split_turn_clauses(text)) {
        const Intent routed = classify(clause);
        if (routed != Intent::Unknown) vote(intent_name(routed), 1.0);
    }

    /* A meta utterance (help / unknown) that also names a concrete action is
     * two readings of the same turn: explain or do. */
    if (out.primary == Intent::Help || out.primary == Intent::Unknown) {
        std::string token;
        auto scan_token = [&] {
            if (token.empty()) return;
            const Intent routed = classify(token);
            if (routed != Intent::Unknown && routed != out.primary) {
                vote(intent_name(routed), 1.0);
            }
            token.clear();
        };
        for (const char c : text) {
            if (std::isalnum(static_cast<unsigned char>(c))) {
                token.push_back(c);
            } else {
                scan_token();
            }
        }
        scan_token();
    }

    std::vector<AmbiguityCandidate> candidates;
    for (const auto& [label, weight] : votes) {
        candidates.push_back({"router", label, total == 0.0 ? 0.0 : weight / total});
    }

    bool mission_ambiguous = false;
    if (policy.use_mission_questions) {
        const CompiledMission mission = compile_narrative(text);
        for (const std::string& question : mission.clarifying_questions) {
            const std::vector<std::string> found = parse_question_candidates(question);
            if (found.size() < 2) continue;
            mission_ambiguous = true;
            const std::string slot = parse_question_slot(question);
            for (const std::string& candidate : found) {
                const std::string source = "mission:" + slot;
                const bool duplicate =
                    std::any_of(candidates.begin(), candidates.end(),
                                [&source, &candidate](const AmbiguityCandidate& c) {
                                    return c.source == source && c.label == candidate;
                                });
                if (!duplicate) {
                    candidates.push_back(
                        {source, candidate,
                         1.0 / static_cast<double>(found.size())});
                }
            }
        }
    }

    std::sort(candidates.begin(), candidates.end(),
              [](const AmbiguityCandidate& a, const AmbiguityCandidate& b) {
                  if (a.share != b.share) return a.share > b.share;
                  if (a.source != b.source) return a.source < b.source;
                  return a.label < b.label;
              });
    if (candidates.size() > policy.max_candidates) {
        candidates.resize(policy.max_candidates);
    }

    double top_router_share = 0.0;
    for (const AmbiguityCandidate& candidate : candidates) {
        if (candidate.source == "router") {
            top_router_share = std::max(top_router_share, candidate.share);
        }
    }
    out.top_share = top_router_share;
    out.candidates = std::move(candidates);

    const bool router_ambiguous =
        votes.size() >= 2 && top_router_share < policy.margin_threshold;
    out.ambiguous = router_ambiguous || mission_ambiguous || policy.force_clarify;

    if (out.ambiguous) {
        if (policy.force_clarify && !router_ambiguous && !mission_ambiguous) {
            out.reason = "AMBIGUOUS:forced-control";
        } else if (mission_ambiguous) {
            out.reason = "AMBIGUOUS:mission-slot";
        } else {
            out.reason = "AMBIGUOUS:multi-intent";
        }
        out.question = "ambiguous turn: which did you mean? candidates: [";
        std::vector<std::string> labels = candidate_labels(out);
        if (labels.empty()) labels.push_back("unknown");
        for (size_t i = 0; i < labels.size(); ++i) {
            if (i != 0) out.question += ", ";
            out.question += labels[i];
        }
        out.question += "]; default: " + labels.front();
    } else {
        out.reason = "OK:unambiguous";
    }
    return out;
}

const std::vector<AmbiguityFixture>& ambiguity_fixtures() {
    /* Pre-registered fixture set. Ground truth is the `ambiguous` flag and the
     * operator's intended decision `expected`; both are fixed before any
     * detector runs. Ambiguous turns request two different decisions or carry
     * a genuine "X or Y" slot; unambiguous turns ask exactly one thing. */
    static const std::vector<AmbiguityFixture> fixtures = {
        /* Ambiguous: two competing intents. */
        {"amb-status-pause", "status and pause", true, "pause"},
        {"amb-sealed-failures", "sealed or failures", true, "failures"},
        {"amb-task-dispatch", "task TASK-42 and dispatch the fix", true, "dispatch"},
        {"amb-approve-resume", "approve the change then resume", true, "resume"},
        {"amb-steer-dispatch", "steer the lane and dispatch it", true, "steer"},
        {"amb-failures-resume", "why did it fail and resume the run", true, "failures"},
        {"amb-help-pause", "help me pause", true, "pause"},
        {"amb-pause-status", "pause then status", true, "pause"},
        {"amb-dispatch-approve", "dispatch the fix or approve the card", true, "dispatch"},
        {"amb-sealed-help", "sealed and help", true, "sealed"},
        /* Ambiguous: genuine mission-slot disjunction. */
        {"amb-mission-audit", "audit the splice or TOST failure", true, "TOST failure"},
        {"amb-mission-build", "build the parser or the lexer", true, "lexer"},

        /* Unambiguous: exactly one decision. */
        {"un-status", "status", false, "status"},
        {"un-sealed", "sealed", false, "sealed"},
        {"un-failures", "failures", false, "failures"},
        {"un-help", "help", false, "help"},
        {"un-pause", "pause", false, "pause"},
        {"un-resume", "resume", false, "resume"},
        {"un-task", "task TASK-42", false, "task_lookup"},
        {"un-dispatch", "dispatch the fix", false, "dispatch"},
        {"un-approve", "approve card 7", false, "approve"},
        {"un-why-fail", "why did TASK-7 fail", false, "failures"},
        {"un-research", "research the ring buffer", false, "free-form"},
        {"un-plan", "plan the next experiment", false, "free-form"},
        {"un-steer", "steer the lane to low risk", false, "steer"},
        {"un-slash-status", "/status", false, "status"},
    };
    return fixtures;
}

AmbiguityStudyReport run_ambiguity_study(const AmbiguityStudyConfig& config) {
    AmbiguityStudyReport report;
    const std::vector<AmbiguityFixture>& fixtures = ambiguity_fixtures();
    report.fixtures = fixtures.size();
    report.reconstruction_method =
        "transcript-only deterministic parser (proxy; not a human study)";
    report.human_study = "NODATA:human-subjects-absent";

    std::vector<std::pair<std::string, std::string>> reconstruction_pairs;
    std::vector<double> ttr_values;
    std::string fixture_material;

    for (const AmbiguityFixture& fixture : fixtures) {
        const AmbiguityDecision decision = detect_ambiguity(fixture.input, config.policy);
        const std::vector<std::string> labels = candidate_labels(decision);
        const bool candidate_hit =
            std::find(labels.begin(), labels.end(), fixture.expected) != labels.end();

        if (fixture.ambiguous) {
            ++report.ambiguous_total;
            if (decision.ambiguous) {
                ++report.ambiguous_flagged;
            } else {
                ++report.ambiguous_missed; /* CW_CHAT_SILENT_GUESS */
            }
            const ScenarioResult scenario =
                run_ambiguity_scenario(fixture, config.policy);
            if (scenario.resolved) {
                ++report.resolved;
                ttr_values.push_back(static_cast<double>(scenario.operator_turns));
            } else {
                ++report.unresolved;
            }
            ++report.reconstruction_total;
            if (scenario.reconstructed == fixture.expected) {
                ++report.reconstruction_correct;
            }
            reconstruction_pairs.emplace_back(fixture.expected, scenario.reconstructed);
            if (!candidate_hit) ++report.candidate_misses;
        } else {
            ++report.unambiguous_total;
            if (decision.ambiguous) ++report.unambiguous_flagged;
            const ScenarioResult scenario =
                run_ambiguity_scenario(fixture, config.policy);
            ++report.reconstruction_total;
            if (scenario.reconstructed == fixture.expected) {
                ++report.reconstruction_correct;
            }
            reconstruction_pairs.emplace_back(fixture.expected, scenario.reconstructed);
        }

        fixture_material += fixture.id;
        fixture_material.push_back('\x1f');
        fixture_material += fixture.input;
        fixture_material.push_back('\x1f');
        fixture_material += fixture.ambiguous ? "ambiguous" : "unambiguous";
        fixture_material.push_back('\x1f');
        fixture_material += fixture.expected;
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
    report.turns_to_resolution = summarize_quartiles(ttr_values);

    bool kappa_defined = false;
    report.cohen_kappa = cohen_kappa(reconstruction_pairs, &kappa_defined);
    report.reconstruction_accuracy =
        report.reconstruction_total == 0
            ? 0.0
            : static_cast<double>(report.reconstruction_correct) /
                  static_cast<double>(report.reconstruction_total);

    const bool enough = report.fixtures >= config.min_fixtures_for_bars;
    const auto rate_verdict = [&](uint64_t num, uint64_t den, uint32_t min_pct) {
        if (!enough) return std::string("NODATA:insufficient-fixtures");
        if (den == 0) return std::string("NODATA:no-evidence");
        return (num * 100U) >= (den * static_cast<uint64_t>(min_pct))
                   ? std::string("OBSERVED")
                   : std::string("TARGET");
    };
    report.ambiguity_recall_verdict =
        rate_verdict(report.ambiguous_flagged, report.ambiguous_total,
                     config.ambiguity_recall_min_pct);

    if (!enough) {
        report.unnecessary_clarification_verdict = "NODATA:insufficient-fixtures";
    } else if (report.unambiguous_total == 0) {
        report.unnecessary_clarification_verdict = "NODATA:no-evidence";
    } else {
        report.unnecessary_clarification_verdict =
            (report.unambiguous_flagged * 100U) <=
                    (report.unambiguous_total *
                     static_cast<uint64_t>(config.unnecessary_clarification_max_pct))
                ? "OBSERVED"
                : "TARGET";
    }

    if (report.turns_to_resolution.n == 0) {
        report.turns_to_resolution_verdict = "NODATA:no-resolution-samples";
    } else {
        /* REQ-A18-08: the bar is fixed by pre-registration on a 50-task
         * operator set; the distribution is measured but the bar is not. */
        report.turns_to_resolution_verdict = "NODATA:not-yet-calibrated";
    }

    const bool reconstruction_meets =
        report.reconstruction_accuracy * 100.0 >=
            static_cast<double>(config.reconstruction_min_pct) &&
        kappa_defined && report.cohen_kappa >= config.cohen_kappa_min;
    if (!enough) {
        report.reconstruction_verdict = "NODATA:insufficient-fixtures";
    } else if (report.reconstruction_total == 0) {
        report.reconstruction_verdict = "NODATA:no-evidence";
    } else if (!kappa_defined) {
        report.reconstruction_verdict = "NODATA:kappa-undefined";
    } else {
        report.reconstruction_verdict = reconstruction_meets ? "OBSERVED" : "TARGET";
    }
    report.human_reconstruction_verdict = report.human_study;

    std::ostringstream body;
    body << '{'
         << "\"schema\":\"" << kConversationAmbiguityReceiptSchema << "\""
         << ",\"producer_plane\":\"control.conversation\""
         << ",\"judge_plane\":\"metrology.conversation_ambiguity\""
         << ",\"producer\":\"cyber::control::run_ambiguity_study\""
         << ",\"judge\":\"independent deterministic fixture evaluation\""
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
         << fixed_ratio(report.unambiguous_flagged, report.unambiguous_total)
         << "\""
         << ",\"turns_to_resolution\":{"
         << "\"n\":" << report.turns_to_resolution.n
         << ",\"min\":" << report.turns_to_resolution.min
         << ",\"q1\":" << report.turns_to_resolution.q1
         << ",\"median\":" << report.turns_to_resolution.median
         << ",\"q3\":" << report.turns_to_resolution.q3
         << ",\"max\":" << report.turns_to_resolution.max
         << "}"
         << ",\"resolved\":" << report.resolved
         << ",\"unresolved\":" << report.unresolved
         << ",\"reconstruction_total\":" << report.reconstruction_total
         << ",\"reconstruction_correct\":" << report.reconstruction_correct
         << ",\"reconstruction_accuracy\":\""
         << fixed_ratio(report.reconstruction_correct, report.reconstruction_total)
         << "\""
         << ",\"cohen_kappa\":" << report.cohen_kappa
         << ",\"kappa_defined\":" << (kappa_defined ? "true" : "false")
         << ",\"reconstruction_method\":\"" << json_escape(report.reconstruction_method)
         << "\""
         << ",\"human_study\":\"" << json_escape(report.human_study) << "\""
         << "},\"targets\":{"
         << "\"min_fixtures_for_bars\":" << config.min_fixtures_for_bars
         << ",\"ambiguity_recall_min\":\""
         << fixed_ratio(config.ambiguity_recall_min_pct, 100) << "\""
         << ",\"unnecessary_clarification_max\":\""
         << fixed_ratio(config.unnecessary_clarification_max_pct, 100) << "\""
         << ",\"reconstruction_min\":\""
         << fixed_ratio(config.reconstruction_min_pct, 100) << "\""
         << ",\"cohen_kappa_min\":" << config.cohen_kappa_min
         << "},\"verdicts\":{"
         << "\"ambiguity_recall\":\"" << report.ambiguity_recall_verdict << "\""
         << ",\"unnecessary_clarification\":\""
         << report.unnecessary_clarification_verdict << "\""
         << ",\"turns_to_resolution\":\"" << report.turns_to_resolution_verdict
         << "\""
         << ",\"reconstruction_proxy\":\"" << report.reconstruction_verdict << "\""
         << ",\"reconstruction_human\":\"" << report.human_reconstruction_verdict
         << "\""
         << "}}";
    report.receipt_body   = body.str();
    report.receipt_sha256 = cyber::core::sha256_hex(report.receipt_body);
    report.receipt_json =
        std::string("{\"schema\":\"") +
        std::string(kConversationAmbiguityReceiptSchema) +
        "\",\"receipt_sha256\":\"" + report.receipt_sha256 + "\",\"body\":" +
        report.receipt_body + "}";
    return report;
}

bool verify_ambiguity_study_receipt(const AmbiguityStudyReport& report,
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
    if (report.receipt_json.find(report.receipt_sha256) == std::string::npos) {
        if (reason != nullptr) *reason = "NODATA:receipt-json-mismatch";
        return false;
    }
    /* The seal covers the body; the struct fields are a parsed view. A field
     * that disagrees with the sealed body is a tampered view, not a result. */
    const auto body_has = [&report](const char* key, uint64_t value) {
        return report.receipt_body.find(std::string("\"") + key + "\":" +
                                        std::to_string(value)) != std::string::npos;
    };
    if (!body_has("ambiguous_total", report.ambiguous_total) ||
        !body_has("ambiguous_flagged", report.ambiguous_flagged) ||
        !body_has("ambiguous_missed", report.ambiguous_missed) ||
        !body_has("unambiguous_total", report.unambiguous_total) ||
        !body_has("unambiguous_flagged", report.unambiguous_flagged) ||
        !body_has("reconstruction_total", report.reconstruction_total) ||
        !body_has("reconstruction_correct", report.reconstruction_correct)) {
        if (reason != nullptr) *reason = "NODATA:receipt-field-mismatch";
        return false;
    }
    if (reason != nullptr) *reason = "OBSERVED";
    return true;
}

} // namespace cyber::control
