#pragma once

/*
 * Plan 18 conversational SLO harness (REQ-A18-01..03, 06).
 *
 * A deterministic long-horizon harness over the public conversation,
 * grounding and compaction helpers plus ContextTurnOS. It measures:
 *   - grounded-answer rate: every answer carries a resolving receipt/KG
 *     anchor, or is typed NODATA; a fabricated FACT is a counted failure;
 *   - turn latency p50/p95/p99 (steady_clock, volatile telemetry);
 *   - pinned-fact retention across the configured turn count;
 *   - compaction summary/spill recall;
 *   - deterministic failure counts.
 *
 * The receipt body is deterministic for a fixed (seed, turns) pair and is
 * sealed with SHA-256. Wall-clock latency lives in a separate
 * `volatile_telemetry` block and is excluded from the seal, so repeated runs
 * with the same seed seal identically.
 *
 * Verdict vocabulary is exactly OBSERVED / TARGET / NODATA:<reason>. A bare
 * GREEN is never emitted. A violation fails closed: `ok` is false and the
 * affected verdict is TARGET or a typed NODATA.
 */

#include "cyber/conversation.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {

inline constexpr std::string_view kConversationSloReceiptSchema =
    "cyber.chat.slo.receipt.v1";
inline constexpr std::string_view kConversationAmbiguityReceiptSchema =
    "cyber.chat.ambiguity.receipt.v1";
inline constexpr uint32_t kConversationSloDefaultTurns = 1000;
inline constexpr uint32_t kConversationSloMaxTurns = 100000;

struct ConversationSloConfig {
    uint32_t turns = kConversationSloDefaultTurns;
    uint64_t seed = 0x53514241564F4C31ULL; /* "SQAVOL1" */
    std::string seed_label = "conversation-slo-v1";

    uint32_t pinned_every = 100;   /* every Nth turn is a pinned invariant */
    uint32_t recent_keep = 8;      /* newest turns always retained */
    uint64_t history_token_budget = 2048;
    uint64_t full_history_budget = 4096;
    uint32_t compactions = 0;      /* 0 => turns / 20 (at least 1) */

    uint32_t spill_char_budget = 1024; /* ContextTurnOS Zone C budget */
    uint32_t recall_samples = 64;      /* spilled turns paged back in */

    uint32_t min_turns_for_bars = 100; /* below this every bar is NODATA */
    uint32_t grounding_min_pct = 95;
    uint32_t pinned_recall_min_pct = 100;
    uint32_t retention_min_pct = 90;
    uint32_t spill_recall_min_pct = 100;

    uint64_t turn_p95_ns_max = 2000000000ULL; /* 2 s */
    uint64_t turn_p99_ns_max = 5000000000ULL; /* 5 s */
};

/* Wall-clock summary. Always carries its sample count so a small n is visible
 * rather than implied. */
struct ConversationLatencySummary {
    uint64_t n = 0;
    uint64_t p50_ns = 0;
    uint64_t p95_ns = 0;
    uint64_t p99_ns = 0;
    uint64_t max_ns = 0;
    std::string status; /* OBSERVED | TARGET | NODATA:<reason> */
};

/* ============================================================================
 * Plan 18 ambiguity study (REQ-A18-07/08/09, CW_CHAT_SILENT_GUESS)
 *
 * Deterministic measurement over the REAL router (classify) and the REAL
 * mission compiler (compile_narrative), plus the REAL controller execute()
 * path and ConversationStore:
 *   - ambiguity recall on a pre-registered ambiguous fixture set;
 *   - unnecessary-clarification rate on the unambiguous set (<=10%);
 *   - turns-to-resolution (operator turns from first ambiguity to a resolved
 *     action), reported as median and IQR (bar: NODATA:not-yet-calibrated);
 *   - blind-operator reconstruction: a transcript-only deterministic proxy
 *     reports accuracy and Cohen's kappa. It is a proxy, not a human study;
 *     the human bar stays NODATA:human-subjects-absent.
 * ============================================================================ */

/* Deterministic ambiguity policy. A turn is ambiguous when independent clauses
 * route to two or more intents and the top share is below `margin_threshold`,
 * when a Help/Unknown utterance also names a concrete action, or when the
 * mission compiler surfaces a slot with two or more genuine candidates.
 * `force_clarify` is a matched-control switch (always ask) used by tests to
 * prove the unnecessary-clarification metric can fail; production leaves it
 * false. */
struct AmbiguityPolicy {
    double      margin_threshold       = 0.75;
    std::size_t max_candidates         = 8;
    bool        use_mission_questions  = true;
    bool        force_clarify          = false;
};

struct AmbiguityCandidate {
    std::string source; /* "router" | "mission:<slot>" */
    std::string label;  /* intent_name() or a mission candidate phrase */
    double      share = 0.0;
};

struct AmbiguityDecision {
    bool   ambiguous = false;
    Intent primary   = Intent::Unknown;
    double top_share = 0.0;
    std::vector<AmbiguityCandidate> candidates;
    std::string question; /* non-empty iff ambiguous; always lists a default */
    /* AMBIGUOUS:multi-intent | AMBIGUOUS:mission-slot |
     * AMBIGUOUS:forced-control | OK:unambiguous | NODATA:empty-input */
    std::string reason;
};

AmbiguityDecision detect_ambiguity(std::string_view input,
                                   const AmbiguityPolicy& policy = {});

/* One pre-registered fixture. `ambiguous` is the ground truth label fixed
 * before the detector runs; `expected` is the decision the operator intended
 * (an intent_name(), a mission candidate phrase, or "free-form"). */
struct AmbiguityFixture {
    std::string id;
    std::string input;
    bool        ambiguous = false;
    std::string expected;
};

const std::vector<AmbiguityFixture>& ambiguity_fixtures();

/* Deterministic distribution summary (linear interpolation percentiles). */
struct QuartileSummary {
    uint64_t n      = 0;
    double   min    = 0.0;
    double   q1     = 0.0;
    double   median = 0.0;
    double   q3     = 0.0;
    double   max    = 0.0;
};

struct AmbiguityStudyConfig {
    AmbiguityPolicy policy; /* production default; tests inject controls */
    uint32_t min_fixtures_for_bars             = 20;
    uint32_t ambiguity_recall_min_pct          = 100;
    uint32_t unnecessary_clarification_max_pct = 10;
    uint32_t reconstruction_min_pct           = 95;
    double   cohen_kappa_min                  = 0.80;
};

struct AmbiguityStudyReport {
    uint64_t fixtures           = 0;
    uint64_t ambiguous_total    = 0;
    uint64_t ambiguous_flagged  = 0;
    uint64_t ambiguous_missed   = 0; /* CW_CHAT_SILENT_GUESS */
    uint64_t unambiguous_total  = 0;
    uint64_t unambiguous_flagged = 0; /* unnecessary clarification */
    uint64_t candidate_misses   = 0; /* intended decision absent from candidates */
    double   ambiguity_recall   = 0.0;
    double   unnecessary_clarification_rate = 0.0;

    /* Turns-to-resolution over the ambiguous fixtures, on the real controller
     * execute() path and a real ConversationStore. */
    QuartileSummary turns_to_resolution;
    uint64_t        resolved   = 0;
    uint64_t        unresolved = 0;

    /* Blind-operator reconstruction (transcript-only deterministic proxy). */
    uint64_t    reconstruction_total   = 0;
    uint64_t    reconstruction_correct = 0;
    double      reconstruction_accuracy = 0.0;
    double      cohen_kappa             = 0.0;
    std::string reconstruction_method;
    std::string human_study;

    std::string fixture_sha256;
    std::string ambiguity_recall_verdict;
    std::string unnecessary_clarification_verdict;
    std::string turns_to_resolution_verdict;
    std::string reconstruction_verdict;
    std::string human_reconstruction_verdict;

    std::string receipt_sha256;
    std::string receipt_body;
    std::string receipt_json;
};

struct ConversationSloReport {
    bool ok = false;            /* every deterministic bar plus latency OBSERVED */
    bool deterministic_ok = false; /* latency excluded */
    uint32_t turns_requested = 0;
    uint32_t turns_executed = 0;
    uint64_t seed = 0;
    std::string seed_label;
    std::string fixture_sha256;

    /* Grounding. */
    GroundingAudit grounding;
    uint64_t answers = 0;
    uint64_t answers_grounded = 0;
    uint64_t answers_typed_nodata = 0;
    uint64_t fact_without_anchor = 0; /* rendered FACT with no anchor: must stay 0 */
    uint64_t seeded_unanchored = 0;
    uint64_t seeded_unanchored_rejected = 0;
    uint64_t seeded_dangling = 0;
    uint64_t seeded_dangling_rejected = 0;
    uint64_t seeded_fabricated_fact = 0;
    uint64_t seeded_fabricated_fact_rejected = 0;
    uint64_t fabrication_escapes = 0; /* seeded non-fact rendered as FACT: must stay 0 */

    /* Pinned retention / compaction. */
    uint64_t stored_turns = 0;
    uint64_t compaction_runs = 0;
    uint64_t pinned_expected = 0;
    uint64_t pinned_recalled = 0;
    uint64_t pinned_byte_identical = 0;
    uint64_t pinned_missing = 0;
    uint64_t tracked_context_total = 0;
    uint64_t tracked_context_retained = 0;
    uint64_t summarized_turns = 0;
    uint64_t budget_violations = 0;
    uint64_t over_budget_events = 0;
    uint64_t max_tokens_used = 0;
    bool full_history_within_budget = false;

    /* Spill archive recall. */
    uint64_t spill_total = 0;      /* turns archived in Zone D */
    uint64_t spill_samples = 0;
    uint64_t spill_recalled = 0;    /* paged in and content-verified */
    uint64_t spill_tamper_rejected = 0;
    bool archive_integrity_ok = false;
    uint64_t zone_b_pinned_expected = 0;
    uint64_t zone_b_pinned_recalled = 0;

    uint64_t deterministic_failures = 0;

    std::string turns_verdict;
    std::string grounding_verdict;
    std::string pinned_verdict;
    std::string retention_verdict;
    std::string spill_verdict;
    std::string budget_verdict;

    ConversationLatencySummary turn_latency;

    /* Plan 18 ambiguity study (REQ-A18-07/08/09), sealed into this receipt. */
    AmbiguityStudyReport ambiguity;

    std::string receipt_sha256;
    std::string receipt_body; /* canonical deterministic body that was hashed */
    std::string receipt_json; /* sealed receipt including volatile telemetry */
};

ConversationSloReport run_conversation_slo(const ConversationSloConfig& config = {});

/* Recomputes sha256(report.receipt_body) and compares it with
 * report.receipt_sha256. Returns false with a typed reason on mismatch. */
bool verify_conversation_slo_receipt(const ConversationSloReport& report,
                                    std::string* reason = nullptr);

AmbiguityStudyReport run_ambiguity_study(const AmbiguityStudyConfig& config = {});

/* Recomputes sha256(report.receipt_body) and compares it with
 * report.receipt_sha256. Returns false with a typed reason on mismatch. */
bool verify_ambiguity_study_receipt(const AmbiguityStudyReport& report,
                                   std::string* reason = nullptr);

} // namespace cyber::control
