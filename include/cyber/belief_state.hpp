#pragma once

/*
 * Belief-state memory (B290): bounded, typed, hash-chained test-time memory.
 *
 * A BeliefState is a set of clauses, each in exactly one typed state:
 *   VERIFIED     - receipt-backed fact (a verifier receipt justifies it)
 *   OPEN         - an issued clause not yet decided
 *   CONTRADICTED - receipt-backed counter-evidence flipped the clause
 *   NODATA       - a typed absence slot (never a zero, never a pass)
 *
 * Every admitted transition is appended to a hash chain: entry i commits to
 * prev_hash (the previous entry hash, genesis = 64 zeros) and to its own
 * length-framed canonical payload, so tampering is detected at the exact
 * index. The chain is the durable write log a caller persists; rejected
 * proposals are never appended (surprise without evidence is not memory).
 *
 * SURPRISE GATE (durable-write admission, `apply`):
 *   1. Structural validity (id/text shape, capacity).
 *   2. Surprise: the proposal must FLIP the clause state (absent counts as
 *      no slot, so creating a slot is a flip; re-asserting the current
 *      state - even with new text or a new receipt - is not).
 *   3. Justification: the flip must cite typed evidence sufficient for the
 *      target state. VERIFIED and CONTRADICTED require a verifier receipt
 *      (EvidenceKind::VerifierReceipt with a non-empty reference); OPEN
 *      requires a clause issuance / source observation (or a receipt);
 *      NODATA requires a typed reason or a receipt.
 * A write that changes nothing, or a flip without its receipt, is rejected
 * with a typed NODATA reason and is not persisted.
 *
 * Prompt conditioning: `render_prompt_section` renders a compact,
 * provenance-marked section (contradictions first, then verified facts,
 * open clauses, NODATA slots) within a caller budget, deterministically.
 * `condition_context(raw, budget, use_belief_state)` returns the belief
 * section when the caller opts in and the state is non-empty; otherwise it
 * returns `raw` unchanged - the cut-wire reproduces the old prompt exactly.
 *
 * Honesty floor: this module never mints a receipt. Evidence references are
 * cited, not verified, here; `NODATA:belief-state-not-wired-to-kg` marks
 * that on-disk KG persistence is the caller's path (see serialize note in
 * the report), not this in-core record.
 */

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control::belief {

enum class ClauseState { Verified, Open, Contradicted, NoData };

const char* clause_state_name(ClauseState state) noexcept;
std::optional<ClauseState> parse_clause_state(std::string_view name) noexcept;

enum class EvidenceKind { None, VerifierReceipt, ClauseIssued, SourceObservation, NoDataReason };

const char* evidence_kind_name(EvidenceKind kind) noexcept;
std::optional<EvidenceKind> parse_evidence_kind(std::string_view name) noexcept;

struct BeliefProposal {
    std::string  clause_id;
    std::string  text; /* the claim carried by this transition */
    ClauseState  target          = ClauseState::Open;
    EvidenceKind evidence_kind   = EvidenceKind::None;
    /* Receipt id/sha for VerifierReceipt, clause id for ClauseIssued,
     * source reference for SourceObservation. Required non-empty by the
     * gate for every evidence kind except NoDataReason-with-reason. */
    std::string  evidence_ref;
    std::string  reason; /* typed reason, required for a bare NODATA slot */
};

enum class GateDecision {
    Admitted,
    RejectedNoSurprise,
    RejectedUnjustifiedFlip,
    RejectedInvalidProposal,
    RejectedCapacity,
};

const char* gate_decision_name(GateDecision decision) noexcept;

struct GateResult {
    bool          admitted = false;
    GateDecision  decision = GateDecision::RejectedInvalidProposal;
    std::string   reason;       /* typed NODATA:... on rejection, empty on admit */
    size_t        entry_index = 0; /* valid only when admitted */
};

struct BeliefEntry {
    size_t       seq = 0;
    std::string  clause_id;
    bool         from_present = false;
    ClauseState  from_state   = ClauseState::NoData; /* meaningful iff from_present */
    ClauseState  to_state     = ClauseState::Open;
    std::string  text;
    EvidenceKind evidence_kind = EvidenceKind::None;
    std::string  evidence_ref;
    std::string  reason;
    std::string  prev_hash;  /* 64 hex chars; genesis is 64 zeros */
    std::string  entry_hash; /* 64 hex chars over the canonical payload */
};

struct BeliefRecord {
    std::string  clause_id;
    ClauseState  state = ClauseState::NoData;
    std::string  text;
    EvidenceKind evidence_kind = EvidenceKind::None;
    std::string  evidence_ref;
    std::string  reason;
    size_t       entry_index = 0; /* index of the entry that set this state */
};

struct ChainVerify {
    bool        ok = true;
    size_t      first_bad_index = 0; /* valid only when !ok */
    std::string reason;              /* typed NODATA:... when !ok */
};

class BeliefState {
public:
    static constexpr size_t kDefaultMaxClauses = 1024;
    static constexpr size_t kMaxClauseIdChars  = 128;
    static constexpr size_t kMaxTextChars      = 4096;

    explicit BeliefState(size_t max_clauses = kDefaultMaxClauses);

    /* The surprise gate. On admission the transition is appended to the
     * hash chain and the clause record is updated; on rejection nothing
     * changes and nothing is persisted. */
    GateResult apply(const BeliefProposal& proposal);

    std::optional<ClauseState>  clause_state(std::string_view clause_id) const;
    std::optional<BeliefRecord> record(std::string_view clause_id) const;
    /* All current records, clause_id ascending (deterministic). */
    std::vector<BeliefRecord> records() const;

    const std::vector<BeliefEntry>& entries() const noexcept { return entries_; }
    size_t                          clause_count() const noexcept { return records_.size(); }
    size_t                          max_clauses() const noexcept { return max_clauses_; }
    std::string                     head_hash() const;

    ChainVerify verify_chain() const;
    /* Re-derives every hash/linkage over an arbitrary entry list (the
     * tamper-detection surface; tests copy entries, mutate, re-verify). */
    static ChainVerify verify_entries(const std::vector<BeliefEntry>& entries);
    static std::string entry_hash_for(const BeliefEntry& entry);

    /* Compact provenance-marked prompt section within `budget_chars`.
     * Priority: CONTRADICTED, VERIFIED, OPEN, NODATA; clause_id ascending
     * within a group. Deterministic for a given state and budget. */
    std::string render_prompt_section(size_t budget_chars) const;

    /* Opt-in conditioning: with use_belief_state and a non-empty belief
     * state, returns the belief section INSTEAD of the raw transcript;
     * otherwise (cut-wire, or empty state) returns `raw_transcript`
     * byte-for-byte, reproducing the old prompt. */
    std::string condition_context(std::string_view raw_transcript, size_t budget_chars,
                                  bool use_belief_state) const;

private:
    size_t                      max_clauses_;
    std::vector<BeliefEntry>    entries_;
    std::vector<BeliefRecord>   records_; /* sorted by clause_id */
};

} // namespace cyber::control::belief
