#pragma once

/*
 * Plan 26 §6 / REQ-A26-12 semantic-edge honesty.
 *
 * The workspace index currently produces file-level include/import edges and
 * zero function-to-function semantic edges (R17: 13,936 path-resolved
 * include/import edges, 0 function edges; no LSP session pool in the shipped
 * pipeline).  This module is the honest baseline/measurement harness for that
 * gap.  It never invents edges: it classifies candidate edges by evidence,
 * refuses to count a name-only (or path/heuristic) match as a precise
 * function semantic edge, and measures precision/recall against a labelled
 * set with a one-sided 95% Clopper-Pearson lower bound.
 *
 * Evidence tiers (the whole point of the module):
 *
 *   Precise      LSP definition/reference with a matching usr, compile_commands
 *                build context, resolved call site.  The only tier that may
 *                become a RESOLVED function-to-function edge.
 *   Structural   declared dependency / build-graph reachability.  Kept as a
 *                HIGH/MEDIUM *proposal* for function edges (a build edge is not
 *                a call), though it resolves a file-level include/import.
 *   Weak         unique name only, path heuristic, no evidence.  LOW or
 *                NODATA; never resolved, never in the precision denominator.
 *
 * Typed absence is mandatory: with no function-level evidence the baseline is
 * `NODATA:semantic-graph-empty`; with no labelled set it is
 * `NODATA:no-labelled-edge-set`.  A producer that *claims* a weak edge resolved
 * is a cut-wire violation (`RED:semantic-edge-unearned`), never a promotion.
 *
 * Every resolved edge carries provenance (producer + 64-hex evidence_sha256).
 * Missing provenance is `NODATA:provenance-absent`; a malformed digest is
 * `RED:evidence-sha-invalid`.
 *
 * The report is canonical JSON with a deterministic SHA-256 receipt, so two
 * runs over the same fixture agree byte for byte and a tampered fixture does
 * not.
 */

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/symbol_resolver.hpp"

namespace cyber::kg {

/* What an edge connects.  A file include/import edge is not a function
 * semantic edge and never enters the function precision denominator. */
enum class SemanticEdgeScope : uint8_t {
    FileInclude = 0,
    FunctionSemantic,
};

/* How the edge was established.  Ordered: the first four are precise, the
 * next two structural, the last three weak. */
enum class SemanticEvidenceClass : uint8_t {
    LspDefinition = 0,
    LspReference,
    CompileCommands,
    CallSite,
    DeclaredDependency,
    BuildGraph,
    UniqueName,
    PathHeuristic,
    None,
};

const char* semantic_edge_scope_name(SemanticEdgeScope scope) noexcept;
const char* semantic_evidence_class_name(SemanticEvidenceClass cls) noexcept;

/* Precise tier: the only evidence that can resolve a function-to-function
 * semantic edge. */
bool evidence_backed(SemanticEvidenceClass cls) noexcept;
/* Structural tier: declared dependency / build reachability. */
bool structural_evidence(SemanticEvidenceClass cls) noexcept;
/* Weak tier: name-only, path heuristic or no evidence at all. */
bool weak_evidence(SemanticEvidenceClass cls) noexcept;

/* One candidate edge as a producer asserts it.  Nothing in it is trusted:
 * `claimed_resolved` is recorded, re-derived and, when unearned, reported. */
struct SemanticCandidate {
    std::string           from_uid;
    std::string           to_uid;
    std::string           relation; /* calls, references, includes, imports, ... */
    SemanticEdgeScope    scope = SemanticEdgeScope::FunctionSemantic;
    SemanticEvidenceClass evidence = SemanticEvidenceClass::None;
    std::string           producer;
    /* 64-hex digest binding the assertion to its evidence text.  Required for
     * any resolved edge. */
    std::string           evidence_sha256;
    /* Free-form label, e.g. "lsp-definition-usr", "compdb-unit", "call-ast". */
    std::string           basis;
    /* The producer's own claim.  Re-derived, never trusted. */
    bool                  claimed_resolved = false;
};

/* Ground truth for one pair.  The evaluator is the independent judge; a pair
 * absent from the labelled set is not assumed correct. */
struct LabelledEdge {
    std::string from_uid;
    std::string to_uid;
    bool        is_true_edge = false;
};

enum class SemanticEdgeVerdict : uint8_t {
    Resolved = 0,  /* precise function semantic edge (counted) */
    ResolvedFile,  /* file-level include/import edge (counted separately) */
    Proposal,      /* structural HIGH/MEDIUM proposal, not precise */
    ProposalLow,   /* name-only / path heuristic: LOW, unresolved */
    NoData,        /* typed absence */
    Red,           /* cut-wire violation or invalid evidence */
};

const char* semantic_edge_verdict_name(SemanticEdgeVerdict verdict) noexcept;

struct EvaluatedSemanticEdge {
    SemanticCandidate     edge;
    SemanticEdgeVerdict   verdict = SemanticEdgeVerdict::NoData;
    Confidence            confidence = Confidence::NoData;
    /* "RESOLVED:EXACT" | "RESOLVED_FILE:HIGH" | "PROPOSAL:HIGH:..." |
     * "LOW:name-only" | "NODATA:<reason>" | "RED:<reason>" */
    std::string           state;
    /* True only for a precise, evidence-backed, provenance-complete
     * function-to-function edge. */
    bool                  counted_precise = false;
};

/* What the corpus actually offers.  `compile_commands_supplied` and
 * `lsp_session_available` are facts supplied by the caller, never inferred
 * from a candidate's label alone. */
struct SemanticCorpusFacts {
    bool     lsp_session_available = false;
    bool     compile_commands_supplied = false;
    uint64_t repos_with_compile_commands = 0;
    uint64_t repos_seen = 0;
};

inline constexpr double kSemanticEdgePrecisionTarget = 0.99;
inline constexpr double kSemanticEdgeAlpha = 0.05;

struct SemanticEdgeCounts {
    uint64_t candidates = 0;
    uint64_t file_include_candidates = 0;
    uint64_t file_include_resolved = 0;
    uint64_t file_include_low = 0;
    uint64_t function_candidates = 0;
    uint64_t function_resolved = 0;         /* precise edges */
    uint64_t function_resolved_pairs = 0;   /* unique pairs in the denominator */
    uint64_t function_structural = 0;       /* HIGH/MEDIUM proposals */
    uint64_t function_low = 0;              /* name-only / path heuristic */
    uint64_t function_nodata = 0;
    uint64_t function_red = 0;
    uint64_t unearned_resolved = 0;         /* weak evidence claimed resolved */
    uint64_t demoted_claims = 0;            /* structural evidence claimed precise */
    uint64_t provenance_rejected = 0;
};

struct SemanticEdgeBaseline {
    /* Overall: "PASS:..." | "RED:..." | "NODATA:..." */
    std::string state = "NODATA:not-run";
    /* Precision verdict only. */
    std::string verdict = "NODATA:not-run";
    SemanticCorpusFacts corpus;
    SemanticEdgeCounts counts;
    uint64_t labelled_pairs = 0;
    uint64_t labelled_true = 0;
    uint64_t true_positives = 0;
    uint64_t false_positives = 0;
    uint64_t false_negatives = 0;
    /* Resolved pairs with no labelled row (counted as false positives). */
    uint64_t unlabelled_resolved = 0;
    double precision = 0.0;          /* 0 when undefined */
    double recall = 0.0;             /* 0 when undefined */
    double precision_cp95_lower = 0.0;
    double recall_cp95_lower = 0.0;
    /* "MEASURED:cp95=...;n=...;k=..." | "NODATA:<reason>" */
    std::string precision_state = "NODATA:not-run";
    std::string recall_state = "NODATA:not-run";
    std::vector<EvaluatedSemanticEdge> edges;
    std::string fixture_sha256;
    /* Canonical JSON (fixed field order) and its deterministic receipt. */
    std::string report_json;
    std::string receipt_sha256;

    bool ok() const noexcept { return state.rfind("PASS:", 0) == 0; }
};

struct SemanticEdgeRequest {
    SemanticCorpusFacts corpus;
    std::vector<SemanticCandidate> candidates;
    std::vector<LabelledEdge> labelled;
    /* Optional: when non-empty and it differs from the computed fixture
     * digest, the baseline is `RED:fixture-tampered` and nothing is measured. */
    std::string expected_fixture_sha256;
};

/* The whole harness: classify, count, measure, render.  Pure and
 * deterministic for a fixed request. */
SemanticEdgeBaseline evaluate_semantic_edges(const SemanticEdgeRequest& request);

/* Canonical fixture digest.  Order-independent: rows are sorted internally,
 * fields are length-prefixed, so two runs over the same set (in any input
 * order) produce one digest. */
std::string semantic_fixture_sha256(const std::vector<SemanticCandidate>& candidates,
                                    const std::vector<LabelledEdge>& labelled);

/* One-sided Clopper-Pearson lower bound at `alpha` (0.05 => 95%).  Exposed for
 * reuse; `successes == 0` or `trials == 0` is 0, all-success is
 * alpha^(1/trials). */
double semantic_clopper_pearson_lower(uint64_t successes, uint64_t trials,
                                      double alpha = kSemanticEdgeAlpha);

/* ---------------------------------------------------------- production seam
 * Adapters so a workspace index / symbol resolver call site can hand its own
 * edges to the harness without this module editing those files.
 *
 * A resolver edge maps by its confidence and evidence text:
 *   Exact  + lsp/usr evidence -> LspDefinition (precise)
 *   Exact  otherwise         -> DeclaredDependency (structural)
 *   High                     -> DeclaredDependency
 *   Medium                   -> BuildGraph
 *   Low                      -> UniqueName (LOW proposal)
 *   NoData                   -> None (NODATA)
 * The evidence digest is H(evidence text) when the text is non-empty and
 * empty otherwise (which then reports NODATA:provenance-absent).
 */
SemanticCandidate semantic_candidate_from_resolved(const ResolvedEdge& edge);

/* Workspace-index adapter.  `relation` decides the scope: includes/imports
 * are file-level; every other relation is treated as a function edge. */
SemanticCandidate semantic_candidate_from_workspace(std::string from_uid,
                                                    std::string to_uid,
                                                    std::string relation,
                                                    Confidence confidence,
                                                    std::string evidence,
                                                    std::string producer = "workspace_index");

/* Deterministic one-line receipt for logs and self-check output. */
std::string render_semantic_edge_receipt(const SemanticEdgeBaseline& baseline);

/* Re-derive the receipt of a report produced by evaluate_semantic_edges():
 * true only when the embedded receipt_sha256 equals the SHA-256 of the report
 * body without it (a truncated or edited report is false, never a pass). */
bool verify_semantic_edge_receipt(std::string_view report_json);

} // namespace cyber::kg
