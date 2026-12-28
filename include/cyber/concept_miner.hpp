#pragma once

/*
 * Plan 20 §5: cross-repository concept-isomorphism candidate miner.
 *
 * The miner is advisory. It ranks pairs of concepts/nodes from two repositories
 * and emits *proposal candidates only*; it never promotes a candidate and it
 * never writes a transfer ledger row. Promotion stays behind the Plan 20 §4
 * clean-room review and the CW_A20_MINER_PROMOTION cut-wire.
 *
 * Corroboration rule
 * ------------------
 * No single signal is sufficient. A pair is proposed only when at least TWO
 * independent signals fire:
 *
 *   1. Lexical          normalised identifier token Jaccard or edit similarity
 *   2. GraphNeighborhood Jaccard over the neighbours' canonical name labels
 *   3. TypeArity        identical type signature, edge-label signature, arity
 *   4. Evidence         at least one shared, independently hashed evidence ref
 *
 * Optional signals (type/evidence) never fire on absent data: an empty field
 * contributes zero, never a match. A pair whose shared evidence ref id carries
 * two different SHA-256 digests is rejected as tampered (fail-closed).
 *
 * Determinism and fail-closed behaviour
 * -------------------------------------
 * - Missing, empty or malformed input is a typed `NODATA:<reason>` status with
 *   zero candidates, never a partial pass.
 * - Every candidate carries all four `SignalEvidence` rows in fixed order, a
 *   deterministic quantised score (parts per million), a rationale, and a
 *   length-framed SHA-256 `evidence_sha256` binding its content.
 * - Candidates are ordered by score DESC, then source_id ASC, target_id ASC.
 * - `verify_candidate()` recomputes the binding and the signal arithmetic; a
 *   tampered candidate is `RED:candidate-tampered`, a promoted candidate is
 *   `RED:candidate-promoted`.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::kg {

enum class SignalKind : uint8_t {
    Lexical = 0,
    GraphNeighborhood = 1,
    TypeArity = 2,
    Evidence = 3,
};

inline constexpr std::size_t kSignalKindCount = 4;

const char* signal_kind_name(SignalKind kind) noexcept;
SignalKind  signal_kind_at(std::size_t index) noexcept;

/*
 * One independently hashed evidence reference. `sha256` must be exactly 64
 * hexadecimal characters (case-insensitive; normalised to lowercase). It is
 * the digest of the evidence content, not of the concept name.
 */
struct EvidenceRef {
    std::string id;
    std::string sha256;
};

/*
 * A concept/node supplied to the miner.
 *
 * `neighbors` are ids of other nodes in the union of the source and target
 * corpora. They are resolved to canonical neighbour name labels before the
 * Jaccard comparison so structurally isomorphic subgraphs in two repositories
 * can match even though their node ids differ.
 */
struct ConceptNode {
    std::string id;
    std::string repo_uid;
    std::string name;
    std::vector<std::string> tokens;       /* optional extra tokens */
    std::vector<std::string> neighbors;    /* graph adjacency ids */
    std::string type_signature;            /* optional, e.g. "fn(i32)->i32" */
    std::string edge_label_signature;      /* optional, e.g. "calls:calls" */
    uint32_t arity = 0;                    /* optional parameter/child count */
    std::vector<EvidenceRef> evidence_refs;/* optional independent refs */
};

struct SignalEvidence {
    SignalKind kind = SignalKind::Lexical;
    bool fired = false;
    double score = 0.0;
    uint32_t score_permille = 0; /* 0..1000, integer-deterministic */
    std::string detail;
};

enum class PromotionState : uint8_t {
    Proposed = 0,
    Promoted = 1,
};

const char* promotion_state_name(PromotionState state) noexcept;

struct ConceptCandidate {
    std::string source_id;
    std::string target_id;
    std::string source_repo;
    std::string target_repo;
    double score = 0.0;
    uint32_t score_ppm = 0; /* 0..1,000,000, integer-deterministic */
    uint32_t corroborating_signals = 0;
    std::vector<SignalEvidence> signals; /* always 4, fixed order */
    std::string rationale;
    PromotionState state = PromotionState::Proposed; /* never Promoted */
    std::string evidence_sha256;
};

/* A pair with at least one signal that did not reach the >=2 threshold, or a
 * pair rejected for conflicting evidence. Never a proposed candidate. */
struct SuppressedCandidate {
    std::string source_id;
    std::string target_id;
    uint32_t corroborating_signals = 0;
    std::vector<SignalEvidence> signals;
    std::string reason; /* "NODATA:insufficient-corroboration" | "...-tamper" */
};

struct MiningConfig {
    double lexical_min = 0.55;       /* (0, 1] token/edit threshold */
    double graph_jaccard_min = 0.50; /* (0, 1] neighbourhood Jaccard threshold */
    uint32_t min_corroborating_signals = 2; /* must be >= 2 */
    uint64_t max_suppressed_details = 1024; /* first N in input order */
};

struct MiningResult {
    std::string status = "NODATA:not-run";
    bool ok() const noexcept { return status == "OK"; }

    std::vector<ConceptCandidate> candidates; /* proposed only */
    std::vector<SuppressedCandidate> suppressed;

    uint64_t pairs_evaluated = 0;
    uint64_t same_repo_pairs_skipped = 0;
    uint64_t suppressed_total = 0;
    uint64_t rejected_tampered = 0;
    uint64_t proposed = 0;
    uint64_t promoted = 0; /* always 0: the miner never promotes */

    std::string digest; /* deterministic over status, counts and candidates */
};

MiningResult mine_concept_isomorphisms(const std::vector<ConceptNode>& source_nodes,
                                       const std::vector<ConceptNode>& target_nodes,
                                       const MiningConfig& config = {});

/* Canonical length-framed SHA-256 of a candidate's content. */
std::string candidate_digest(const ConceptCandidate& candidate);

enum class CandidateIntegrity : uint8_t {
    Ok = 0,
    Tampered = 1,
};

struct CandidateVerification {
    CandidateIntegrity integrity = CandidateIntegrity::Tampered;
    std::string detail = "NODATA:not-checked";
    bool ok() const noexcept { return integrity == CandidateIntegrity::Ok; }
};

/* Recompute the candidate binding and check signal arithmetic / invariants. */
CandidateVerification verify_candidate(const ConceptCandidate& candidate);

struct PromotionAudit {
    std::string status = "NODATA:not-run";
    uint64_t proposed = 0;
    uint64_t promoted = 0;
    uint64_t suppressed = 0;
    std::string verdict = "NODATA:not-run";
    std::string row; /* "status=..;proposed=..;promoted=0;suppressed=..;verdict=.." */

    /* True only when the audit has a valid status and zero promotions. */
    bool ok() const noexcept { return status == "OK" && promoted == 0; }
    bool no_auto_promotion() const noexcept { return promoted == 0; }
};

PromotionAudit promotion_audit(const MiningResult& result);

} // namespace cyber::kg
