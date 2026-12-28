#pragma once

/* ============================================================================
 * Plan 02 §23/§24 - FailureDisposition and NarrativeDecomposition.
 *
 * Doctrine (Plan 02 §23): there is no failure in R&D, only a new baseline.
 * The verdict itself is not relabelled - a RED/NODATA stays RED/NODATA - but
 * every non-sealed verdict must derive work and extend a recorded baseline
 * chain.  A failure with no derived path is a defect, not a closure
 * (CW_A02_FAILURE_NO_PATH).
 *
 * Everything here is deterministic and content-addressed: identical inputs
 * produce identical ids, receipts and JSON.  There is no wall clock and no
 * randomness, so a disposition is replayable from its source receipt alone.
 *
 * Honesty rules:
 *   - a failure narrative step is FACT only when it is anchored to an
 *     evidence ref whose span hash matches the narrative text; otherwise it is
 *     NODATA:unanchored and counted as open, never reported done;
 *   - an intent slot is never guessed: a Value that was not taken from the
 *     narrative must carry a recorded reversible assumption;
 *   - unclassifiable failures are class Unclassified and still derive an
 *     audit path (CW_A02_FAILURE_CLASS_MISLABELED is checked by re-deriving
 *     the class from the verdict + evidence on validation).
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {

/* Plan-local cut-wire tokens (Plan 02 §26).  The contract registry is owned by
 * another surface; these constants keep the names typed and greppable. */
inline constexpr std::string_view kCwFailureNoPath = "CW_A02_FAILURE_NO_PATH";
inline constexpr std::string_view kCwFailureDispositionUnreceipted =
    "CW_A02_FAILURE_DISPOSITION_UNRECEIPTED";
inline constexpr std::string_view kCwFailureClassMislabeled =
    "CW_A02_FAILURE_CLASS_MISLABELED";
inline constexpr std::string_view kCwBaselineChainBroken =
    "CW_A02_BASELINE_CHAIN_BROKEN";
inline constexpr std::string_view kCwNarrativeUntraceable =
    "CW_A02_NARRATIVE_UNTRACEABLE";
inline constexpr std::string_view kCwIntentSlotFabricated =
    "CW_A02_INTENT_SLOT_FABRICATED";
inline constexpr std::string_view kCwAmbiguityUnresolved =
    "CW_A02_AMBIGUITY_UNRESOLVED";
inline constexpr std::string_view kCwUnwiredLoop = "CW_A02_UNWIRED_LOOP";

/* ---------------------------------------------------------------------------
 * §23.2 Failure taxonomy (total: every verdict maps to exactly one class).
 * ------------------------------------------------------------------------- */
enum class FailureClass : uint8_t {
    Compile = 0,       /* artifact does not build */
    Splice,            /* candidate cannot be spliced into the tree */
    Mutation,          /* tests do not discriminate the change */
    Tost,              /* effect not established (non-inferiority/MDE) */
    Rights,            /* material may not be used (rights/egress) */
    ControlHeld,       /* action unsafe now (viability/Lyapunov/quench) */
    Exception,         /* unexpected runtime fault */
    MissingData,       /* typed NODATA: evidence/input missing */
    AuthorityDenied,   /* unsigned/unauthorised/refused by authority */
    BudgetExhausted,   /* loop/quota/capacity exhausted */
    Unclassified,      /* no class derivable; audit derivation mandatory */
    Count,
};

const char* failure_class_name(FailureClass klass) noexcept;
std::optional<FailureClass> parse_failure_class(std::string_view name) noexcept;

/* True for every verdict that must carry a disposition: RED:* or NODATA:*. */
bool is_non_sealed_verdict(std::string_view verdict) noexcept;

/* Total classification.  Deterministic substring precedence over
 * verdict+evidence; NODATA with no stronger signal is MissingData, RED with no
 * signal is Unclassified (which then requires an audit derivation). */
FailureClass classify_failure(std::string_view verdict,
                              std::string_view evidence = {});

/* ---------------------------------------------------------------------------
 * §23.3 Derivation operators.
 * ------------------------------------------------------------------------- */
enum class DerivationOperator : uint8_t {
    Repair = 0,
    Narrow,
    NewOracle,
    NewAxis,
    Simulation,
    Audit,
    Count,
};

const char* derivation_operator_name(DerivationOperator op) noexcept;
std::optional<DerivationOperator> parse_derivation_operator(
    std::string_view name) noexcept;

struct DerivationPath {
    DerivationOperator op = DerivationOperator::Audit;
    std::string target_work_item;   /* work item id that would be enqueued */
    std::string expected_receipt;   /* receipt that would retire the path */
    std::string retire_condition;   /* what makes this path a dead end */
    int32_t     priority = 0;       /* higher = sooner; weights are TARGET */
};

/* Default derivations for a class (Plan 02 §23.2), deterministically named
 * from `failure_id`.  Priority is a rank, not a measurement of §23.4. */
std::vector<DerivationPath> default_derivations(FailureClass klass,
                                               std::string_view failure_id);

/* ---------------------------------------------------------------------------
 * §23.1 Formal disposition record.
 * ------------------------------------------------------------------------- */
struct FailureDisposition {
    std::string failure_id;           /* content-addressed, replayable id */
    std::string source_receipt_sha;    /* P5/P0 receipt (or turn digest) */
    std::string verdict;              /* RED:* | NODATA:* */
    FailureClass klass = FailureClass::Unclassified;
    std::string evidence;             /* failing symbol/cid/log span digest */
    std::vector<DerivationPath> candidate_paths;
    std::vector<std::string> chosen_experiments; /* enqueued work item ids */
    std::string baseline_parent;      /* previous baseline this extends */
    std::string baseline_child;       /* new baseline hash */
    std::string disposition_receipt_sha; /* seal over every field above */
};

struct FailureDispositionInput {
    std::string source_receipt_sha;
    std::string verdict;
    std::string evidence;
    std::string baseline_parent = "baseline:genesis";
    /* Optional caller-supplied paths; merged with the class defaults. */
    std::vector<DerivationPath> extra_paths;
};

/* Build a complete, sealed disposition: class from verdict+evidence, default
 * derivations, at least one chosen experiment, baseline child hash and seal. */
FailureDisposition make_failure_disposition(const FailureDispositionInput& in);

/* Valid when: verdict is non-sealed, source receipt present, exactly one class,
 * candidate_paths non-empty, >=1 chosen experiment matching a candidate path,
 * Unclassified carries an audit path, parent->child present and distinct,
 * class == classify_failure(verdict, evidence), and the seal verifies. */
bool validate_failure_disposition(const FailureDisposition& d,
                                  std::string* reason = nullptr);

std::string compute_failure_disposition_sha256(const FailureDisposition& d);

/* Seal (set disposition_receipt_sha) only when the record validates. */
bool seal_failure_disposition(FailureDisposition& d);

bool verify_failure_disposition(const FailureDisposition& d);

std::string failure_disposition_to_json(const FailureDisposition& d);

/* Baseline chain (§23.5): child hash covers parent + verdict + evidence +
 * class + sorted derived path ids, so a dropped parent is detectable. */
std::string compute_baseline_child(std::string_view parent,
                                   const FailureDisposition& d);

/* Replay a chain from dispositions alone: every record verifies, every child
 * hash recomputes, and every parent equals the previous child. */
bool replay_baseline_chain(const std::vector<FailureDisposition>& chain,
                           std::string* reason = nullptr);

/* Honest loop status: the cognitive turn executes a single bounded pass.
 * A mobilizer recommendation above one loop is unwired and says so instead of
 * reporting silent success (CW_A02_UNWIRED_LOOP). */
std::string classify_loop_execution(int32_t recommended_loop_depth) noexcept;

/* ---------------------------------------------------------------------------
 * §24 Narrative decomposition.
 * ------------------------------------------------------------------------- */
enum class SlotState : uint8_t { Value = 0, Unknown, Ambiguous, Count };

const char* slot_state_name(SlotState state) noexcept;
std::optional<SlotState> parse_slot_state(std::string_view name) noexcept;

struct IntentSlot {
    std::string name; /* what|why|subject|scope|constraint|success|rights|horizon */
    SlotState state = SlotState::Unknown;
    std::string value;
    std::vector<std::string> candidates; /* AMBIGUOUS candidate readings */
    std::string question;               /* candidate-list question, if asked */
    std::string assumption;             /* recorded reversible default */
    bool from_narrative = false;        /* value is literally in the narrative */
};

/* Deterministic slot inference.  Only "what" (the narrative itself) and an
 * explicit subject token can be grounded; everything else is UNKNOWN with a
 * recorded reversible default - never a guessed value. */
std::vector<IntentSlot> infer_intent_slots(std::string_view narrative);

/* A slot is valid when it never silently resolves ambiguity or fabricates a
 * value: Value must be grounded in the narrative or carry an assumption;
 * Ambiguous must list candidates (>=2) or a candidate-list question and must
 * not hold a silent value; Unknown must not hold a value. */
bool validate_intent_slot(const IntentSlot& slot, std::string* reason = nullptr);

struct NarrativeAnchor {
    std::size_t begin = 0;
    std::size_t end = 0;
    std::string span_sha256;   /* sha256(narrative[begin,end)) */
    std::string evidence_ref; /* receipt sha / KG node / file:line */
};

NarrativeAnchor make_narrative_anchor(std::string_view narrative,
                                      std::size_t begin, std::size_t end,
                                      std::string_view evidence_ref);

struct NarrativeClaim {
    std::size_t begin = 0;
    std::size_t end = 0;
    std::string text;
    std::string span_sha256;
    bool anchored = false;
    std::string evidence_ref; /* joined sorted refs of contained anchors */
    std::string status;       /* "FACT" | "NODATA:unanchored" */
};

struct NarrativeDecomposition {
    std::string narrative;
    std::string narrative_sha256;
    std::vector<IntentSlot> slots;
    std::vector<NarrativeClaim> claims;
    std::vector<std::string> rejected_anchors; /* typed reasons, sorted */
    std::size_t anchored_claims = 0;
    std::size_t open_claims = 0; /* counted, never reported done */
    bool all_claims_traceable = false;
    std::string verdict;      /* OK | NODATA:<reason> */
    std::string trace_sha256; /* seal over the whole decomposition */
};

/* Split the narrative into sentence/clause spans and anchor each span to the
 * contained anchors whose span hash matches.  A mismatched anchor is rejected
 * with a typed reason and its claim stays NODATA:unanchored. */
NarrativeDecomposition decompose_narrative(
    std::string_view narrative, const std::vector<NarrativeAnchor>& anchors);

std::string compute_narrative_trace_sha256(const NarrativeDecomposition& d);

/* Recomputes the narrative hash and every claim's span hash from the stored
 * narrative, re-checks counts/verdict consistency and the trace seal. */
bool verify_narrative_decomposition(const NarrativeDecomposition& d);

std::string narrative_decomposition_to_json(const NarrativeDecomposition& d);

} // namespace cyber::control
