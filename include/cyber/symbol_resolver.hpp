#pragma once

/*
 * Plan 20 §2-§3 core: path-free symbol identity and cross-repository
 * resolution with a confidence lattice and a hard no-false-merge rule.
 *
 * Identity is two keys, never one (Plan 20 §2.2):
 *
 *   usr         semantic identity (Clang USR, SCIP moniker, Roslyn doc id, ...)
 *   symbol_uid  H(repo_uid | unit_id | language | usr)   -- NO path
 *
 * A file move, a repo move or a second checkout therefore does not rename a
 * symbol.  A repo is an administrative boundary, a build unit is the semantic
 * namespace, and the same qualified name in two repos is always two symbols.
 *
 * Resolution is evidence, not naming:
 *
 *   EXACT   same usr and repo+unit (or LSP identity), or same usr reached
 *           through a declared dependency
 *   HIGH    declared build dependency + unique matching qname
 *   MEDIUM  dependency-reachable import path + unique qualified-name suffix
 *   LOW     unique name only inside a declared dependency  -> proposal only
 *   NODATA  ambiguous or name-only across repos            -> proposal only
 *
 * A name-only match NEVER becomes an edge.  LOW and NODATA live in the
 * proposal table so a query can answer "N candidates, unresolved".
 *
 * Migration (Plan 04 §7.1, Plan 17 §2.4): the locator (`file`, `line`) is
 * stored beside the identity, never inside it.  A path-bearing predecessor
 * identity is carried in `SymbolDecl::aliased_from_uid` and migrated through
 * the `iri_alias` table as RENAME/MOVE -- never re-minted in place.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/concept_miner.hpp"

namespace cyber::kg {

enum class SymbolKind {
    Function,
    Method,
    Type,
    Field,
    Module,
    Macro,
    Unknown
};

struct SymbolDecl {
    std::string symbol_uid;
    std::string repo_uid;
    std::string unit_id;
    std::string language;
    std::string usr;
    std::string qname;
    std::string signature_sha256;
    /* Locator only.  Neither `file` nor `line` participates in symbol_uid. */
    std::string file;
    uint32_t    line = 0;
    SymbolKind  kind = SymbolKind::Unknown;
    /* Path-bearing predecessor identity, if any.  A RENAME/MOVE keeps
     * `symbol_uid` and records this alias; it is never re-minted in place. */
    std::string aliased_from_uid;
};

enum class Confidence {
    Exact,
    High,
    Medium,
    Low,
    NoData
};

struct SymbolRef {
    std::string from_uid;
    std::string name;
    std::string file;
    uint32_t    line = 0;
};

struct ResolvedEdge {
    std::string from_uid;
    std::string to_uid;
    std::string relation;
    Confidence  confidence = Confidence::NoData;
    std::string evidence;
};

/*
 * One immutable symbol edge assertion (Plan 04 §7.1, Plan 20 §2.5).  A row
 * without a producer or an evidence_sha256 is NODATA:provenance-absent, never
 * a fact.
 *
 * Naming note: `include/cyber/kg.hpp` already defines the persisted
 * `cyber::kg::EdgeAssertion` (producer/confidence/evidence_sha256/generation
 * attached to a KgEdge).  Redefining that name here would break every TU that
 * includes both headers, so the resolver's uid-level assertion is distinct.
 */
struct SymbolEdgeAssertion {
    std::string from_uid;
    std::string to_uid;
    std::string relation;
    Confidence  confidence = Confidence::NoData;
    std::string producer;
    std::string evidence_sha256;
    uint64_t    generation = 0;
};

enum class LedgerAppend {
    Appended,
    RejectedEmptyProducer,
    RejectedMissingEvidence,
    RejectedInvalidEvidence
};

/* Outcome of EvidenceLedger::verify_chain(). */
enum class ChainStatus : uint8_t {
    Ok     = 0,
    Broken = 1, /* a record no longer hashes to its stored chain value */
    Gap    = 2, /* a record is missing: never a silent skip */
};

struct EvidenceChainReport {
    ChainStatus status = ChainStatus::Ok;
    /* 0-based index of the first failing record (the missing index for a gap). */
    std::size_t index = 0;
    /* "OK" | "RED:chain-broken:<i>" | "NODATA:chain-gap:<i>" */
    std::string detail = "OK";

    bool ok() const noexcept { return status == ChainStatus::Ok; }
};

/*
 * Append-only evidence ledger.  Rows are never mutated or erased; a later
 * generation for the same (from_uid, to_uid, relation) supersedes an earlier
 * one only in the `current()` view.  `digest()` is a deterministic SHA-256 over
 * the canonical append log, so two ledgers built from the same append sequence
 * agree byte for byte.
 *
 * Every row also carries a SHA-256 chain value
 * H(prev_chain | seq | canonical row), so a persisted log proves integrity and
 * completeness: a tampered record is RED:chain-broken:<i>, a removed one is
 * NODATA:chain-gap:<i> (see verify_chain()).
 */
class EvidenceLedger {
public:
    LedgerAppend append(SymbolEdgeAssertion assertion);

    const std::vector<SymbolEdgeAssertion>& rows() const noexcept { return rows_; }
    size_t size() const noexcept { return rows_.size(); }

    /* Latest generation per (from_uid, to_uid, relation), sorted by key. */
    std::vector<SymbolEdgeAssertion> current() const;
    /* True when a later generation for the same key exists in the log. */
    bool superseded(size_t index) const;

    /* Deterministic digest of the whole append log (superseded rows included). */
    std::string digest() const;

    static bool has_required_evidence(const SymbolEdgeAssertion& assertion) noexcept;

    /* Stored chain value of one row; empty when index is out of range. */
    std::string chain_sha256(std::size_t index) const;

    /* Canonical append log: "EVL1 <count>\n" then one
     * "<seq> <chain_sha256> <row_hex>\n" line per row.  Deterministic. */
    std::string serialize_chain() const;

    /* Restore a ledger (rows, sequence numbers and stored chain values) from
     * serialize_chain() output.  A malformed log is a typed NODATA:<reason> in
     * `err` and returns false; a truncated log still loads, so verify_chain()
     * can report the gap instead of load_chain() hiding it. */
    static bool load_chain(std::string_view log, EvidenceLedger* out, std::string* err);

    /* Recompute the chain over rows_ and compare it with the stored values and
     * sequence numbers: the first mismatch is RED:chain-broken:<i>; a missing
     * record (sequence jump or truncated tail) is NODATA:chain-gap:<i>. */
    EvidenceChainReport verify_chain() const;

private:
    std::vector<SymbolEdgeAssertion> rows_;
    std::vector<std::string>         chain_; /* parallel to rows_ */
    std::vector<uint64_t>            seq_;   /* parallel to rows_ */
    std::size_t                      declared_count_ = 0; /* from load_chain() */
};

struct Proposal {
    SymbolRef               ref;
    std::vector<std::string> candidate_uids;
    Confidence              max_confidence = Confidence::NoData;
};

struct ResolutionResult {
    std::vector<ResolvedEdge> edges;
    std::vector<Proposal>     proposals;
    size_t                    unresolved = 0;
};

struct SemanticCandidate;

/* Plan 26 §6 / REQ-A26-12 production seam: hand the resolver's own resolved
 * edges to the semantic-edge honesty harness.  Each edge is mapped through
 * `semantic_candidate_from_resolved` (semantic_edge_eval.hpp), which preserves
 * the evidence tier: only an Exact edge with lsp/usr evidence is evidence-
 * backed; High/Medium stay structural proposals, and a Low/NoData edge is
 * weak or absent and can never be counted as a resolved function edge.  A
 * name-only reference stays in `proposals` and never enters this vector.
 * Deterministic for a fixed ResolutionResult; the header declares the return
 * type with SemanticCandidate incomplete so the two headers stay acyclic. */
std::vector<SemanticCandidate> semantic_candidates_from_resolution(
    const ResolutionResult& result);

/* ---------------------------------------------------------------------------
 * W13 / DSC-06 promotion precision audit.
 *
 * The triage queue is a producer: it stamps a basis label and a
 * Clopper-Pearson bound on every promoted edge.  The audit is the independent
 * judge: `correct` is a verifier's ground truth per promoted edge (never the
 * triage's own opinion).  It computes the one-sided 95% Clopper-Pearson lower
 * bound of precision over a deterministic, basis-stratified sample and returns
 * PASS:promotion-precision-certified only when that bound reaches 0.99; below
 * it the verdict is RED:promotion-precision-below-0.99, and an empty sample is
 * NODATA:no-promotions-sampled (never a silent pass).
 *
 * `sample_limit` 0 means the 200-row default.  With all-correct samples the
 * bound is 0.05^(1/n), so 299 rows are the minimum that can certify; 200 is a
 * floor, not a certification size.
 *
 * The vectors are parallel, one entry per promoted edge:
 *   from_uids / to_uids  the promoted edge identity (locator-free uids)
 *   bases                the triage basis label ("exact-usr",
 *                        "build-dep-unique-qname", "import-path-unique-suffix")
 *   correct              the verifier's verdict for that promotion
 *
 * `receipt_row` (optional) receives one receipt row:
 *   sampled;promoted;cp95_lower;verdict;sha256
 * The SHA-256 is over the canonical sampled rows plus the summary, so the same
 * input always produces the same row.
 * ------------------------------------------------------------------------- */
std::string audit_promotion_precision(const std::vector<std::string>& from_uids,
                                      const std::vector<std::string>& to_uids,
                                      const std::vector<std::string>& bases,
                                      const std::vector<bool>& correct,
                                      uint64_t sample_limit,
                                      std::string* receipt_row);

/* Structured form of the audit for a drain/precheck call site. */
struct PromotionBatchPrecheck {
    bool        allowed = false; /* true only for a certified PASS */
    std::string verdict;         /* PASS / RED / NODATA typed verdict */
    std::string receipt_row;     /* the audit receipt row */
    uint64_t    sampled = 0;
    uint64_t    promoted = 0;
    /* Window rows the independent judge marked incorrect.  A non-zero count
     * is a per-row veto: the batch is refused even when CP95 passes. */
    uint64_t    contradictions = 0;
    /* Contradicted rows whose committed edge was retracted this pass.  Only
     * a receipt field; the audit window itself is never shortened by it. */
    uint64_t    retracted = 0;
    double      cp95_lower = 0.0;
};

/* Gate one promotion batch before it is drained/committed.  `allowed` is true
 * only when the audit certifies CP95 >= 0.99; a RED or NODATA verdict is a
 * refusal, never an implicit pass. */
PromotionBatchPrecheck promotion_batch_precheck(
    const std::vector<std::string>& from_uids,
    const std::vector<std::string>& to_uids,
    const std::vector<std::string>& bases,
    const std::vector<bool>& correct,
    uint64_t sample_limit = 0);

/* ---------------------------------------------------------------------------
 * W13 / DSC-06 persisted rolling audit window.
 *
 * A per-batch audit cannot certify a small batch: with n all-correct rows the
 * CP95 lower bound is 0.05^(1/n), so fewer than 299 rows is always below 0.99.
 * Refusing every small batch forever is honest but stalls the backlog.  The
 * rolling window instead certifies from evidence accumulated across passes:
 * every promotion pass appends its verifier-judged rows to the audit store and
 * the precheck measures the most recent `window_limit` rows.
 *
 * `correct` still comes from the independent judge (exact USR agreement or a
 * build dependency plus a globally unique qualified name), never from the
 * triage queue's own verdict.  A row is one judge decision:
 *   from_uid / to_uid  the promoted edge identity
 *   basis              the judge's basis label
 *   correct            the judge's verdict
 *   pass_seq           the promotion pass that produced it (recency key)
 *
 * The window is pruned deterministically by (pass_seq, insertion order): the
 * oldest rows fall out first.  Within the window the CP bound is measured over
 * every row (the audit is basis-stratified; with the whole window in the sample
 * every basis is represented).  `allowed` is true only when the window holds at
 * least `min_rows` rows AND CP95 >= 0.99 AND no row was judged incorrect.
 *
 * The CP bound is statistical, not a per-row veto: one wrong row inside a
 * 2000-row window can still leave CP95 >= 0.99.  So a wrong row is also a hard
 * veto on its own (RED:promotion-contradicted:<n>), independent of the bound.
 * Fewer than `min_rows` rows is NODATA:insufficient-sample; a CP shortfall is
 * RED:promotion-precision-below-0.99.  The receipt records the pre-prune row
 * count, the window size, sampled/promoted counts, contradictions, retracted,
 * cp95_lower and the verdict, hashed with SHA-256.
 *
 * `retracted` is the number of contradicted rows whose already-committed edge
 * was retracted this pass (see the workspace index drain).  It is a receipt
 * field only: retraction never removes a row from the window before the bound
 * is measured, so the CP is not silently repaired.
 * ------------------------------------------------------------------------- */

struct PromotionAuditRow {
    std::string from_uid;
    std::string to_uid;
    std::string basis;
    bool        correct = false;
    uint64_t    pass_seq = 0;
};

inline constexpr uint64_t kPromotionWindowLimit  = 2000; /* most recent rows */
inline constexpr uint64_t kPromotionWindowMinRows = 299;  /* CP95 0.99 floor */

PromotionBatchPrecheck promotion_window_precheck(
    const std::vector<PromotionAuditRow>& window_rows,
    uint64_t window_limit = kPromotionWindowLimit,
    uint64_t min_rows = kPromotionWindowMinRows,
    uint64_t retracted = 0);

/* Workspace identity: H(repo_uid | unit_id | language | usr).  No path. */
std::string make_symbol_uid(std::string_view repo_uid,
                            std::string_view unit_id,
                            std::string_view language,
                            std::string_view usr);

std::string_view symbol_kind_name(SymbolKind kind) noexcept;
std::string_view confidence_name(Confidence confidence) noexcept;

class CrossRepoResolver {
public:
    CrossRepoResolver() = default;

    void add_decl(SymbolDecl decl);
    void add_ref(SymbolRef ref);
    void add_build_edge(std::string_view from_repo,
                        std::string_view to_repo,
                        std::string_view evidence);

    ResolutionResult resolve();

private:
    struct BuildEdge {
        std::string from_repo;
        std::string to_repo;
        std::string evidence;
    };

    std::vector<SymbolDecl> decls_;
    std::vector<SymbolRef>  refs_;
    std::vector<BuildEdge>  build_edges_;
};

/* ---------------------------------------------------------------------------
 * Plan 20 §5 production seam: concept-isomorphism proposal mining.
 *
 * Runs the advisory concept miner over two node corpora, independently
 * re-verifies every emitted candidate (digest, signal arithmetic, >=2
 * corroboration, Proposal state) and audits that nothing was promoted. It
 * NEVER promotes: `result.promoted` and `audit.promoted` stay 0, and a forged
 * or tampered candidate or tampered evidence turns the outcome RED instead of
 * returning a proposal.
 *
 *   status  "OK" | "NODATA:<reason>" | "RED:<reason>"
 *   verdict "OK:proposal-only" on success, otherwise the same typed failure
 * ------------------------------------------------------------------------- */
struct ConceptMiningOutcome {
    std::string  status = "NODATA:not-run";
    std::string  verdict = "NODATA:not-run";
    MiningResult result;
    PromotionAudit audit;
    uint64_t verified_candidates = 0;
    uint64_t rejected_candidates = 0;

    bool ok() const noexcept {
        return status == "OK" && rejected_candidates == 0 && audit.promoted == 0;
    }
};

ConceptMiningOutcome mine_concept_proposals(
    const std::vector<ConceptNode>& source_nodes,
    const std::vector<ConceptNode>& target_nodes,
    const MiningConfig& config = {});

} // namespace cyber::kg
