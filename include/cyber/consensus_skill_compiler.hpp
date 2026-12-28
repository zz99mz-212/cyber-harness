#pragma once

/* ============================================================================
 * L10.5 - Plan 31 Wave 10, §5.5 / §7.3 (W16) / Appendix E (U26) / CW_31_04.
 *
 * `cyber::iso::ConsensusEscalator`
 *   - `detect_barrier()` fires ONLY on measured barriers (logprob entropy,
 *     repetition abort, hallucinated symbol, localized compile failure,
 *     sheaf H^1 obstruction, conformal uncertainty).  An absent measurement is
 *     typed absence, never a trigger.
 *   - `slice_minimal_subhole()` cuts the minimal failing AST sub-hole (target
 *     20..120 tokens) instead of re-sending the whole task.
 *   - `resolve_consensus()` scores candidates through the compile/test hard
 *     gate, an e-graph equivalence hook and ASTInterferometer chimera
 *     crossover.  It never tallies text votes (sycophancy is not consensus).
 *
 * `cyber::iso::ProceduralSkillRegistry` (U26)
 *   - indexes a compiled micro-skill by exact diagnostic class + exact AST
 *     signature + 8192-bit HDC Hamming similarity;
 *   - ingests a P6-sealed trace only when rights are cleared, no secret is
 *     present, producer != judge, and the commit belongs to the train side of
 *     the commit_hash % 5 split (holdout commits only ever evaluate);
 *   - promotes to an active Rung-3 (zero-LLM) skill only after >= 5 distinct
 *     P6 confirmations, 0 holdout failures and an exact Clopper-Pearson 95%
 *     lower bound >= 0.90 over the disjoint holdout outcomes (Plan 31 R05), and
 *     auto-retires after 2 failures.  A single holdout failure keeps a skill
 *     inactive; no evidence is ever a fabricated pass.
 *
 * The header intentionally does not depend on `universal_ir.hpp` or
 * `cognitive_core.hpp`: those files are owned by sibling lanes, so they are
 * included when present and replaced by the minimal local fallbacks below
 * otherwise.
 * ========================================================================== */

#include "cyber/cognitive.hpp"          /* cyber::hdc::Hv (8192-bit) */
#include "cyber/trajectory_distill.hpp" /* cyber::distill::DistillTuple */

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#if __has_include("cyber/cognitive_core.hpp")
#include "cyber/cognitive_core.hpp"
#endif

namespace cyber::ann {
class HnswIndex;
}
namespace cyber::umem {
class UniversalMemory;
}
namespace cyber::cognitive {
class EGraphArena;
}
namespace cyber::fleet {
struct ChatCompletionStreamResult;
struct CandidatePatch;
class ProviderPool;
} // namespace cyber::fleet

namespace cyber::iso {

#if !__has_include("cyber/cognitive_core.hpp")
/* Minimal local fallbacks for the sibling-owned CognitiveCore header.  Only
 * the scope whitelist and the precheck verdict are consumed by this lane. */
struct ScopeSymbolTable {
    std::string              target_file;
    std::string              target_symbol;
    std::vector<std::string> legal_identifiers;
    std::vector<std::string> legal_headers;
    std::vector<std::string> immutable_contracts;
    std::string              scope_sha256;
};

struct PrecheckVerdict {
    bool                     ok = false;
    std::vector<std::string> hallucinated_symbols;
    std::vector<std::string> violated_nogoods;
    std::string              diagnostic;
};
#endif

/* ---------------------------------------------------------------------------
 * Measured barriers
 * ------------------------------------------------------------------------- */

enum class BarrierKind : uint8_t {
    None                 = 0,
    HighLogprobEntropy   = 1,
    RepetitionLoopAbort  = 2,
    HallucinatedSymbol   = 3,
    LocalizedCompileFail = 4,
    SheafObstructionH1   = 5,
    ConformalUncertain   = 6,
};

const char* barrier_kind_name(BarrierKind kind) noexcept;

/* A barrier is a measurement, not an opinion: `measured` is true only when the
 * underlying signal was actually observed and crossed its threshold. */
struct BarrierSignal {
    BarrierKind kind      = BarrierKind::None;
    bool        measured  = false;
    double      value     = 0.0;
    double      threshold = 0.0;
    std::string evidence; /* e.g. "max_entropy_bits=4.20 > 3.50 (logprobs seen)" */
};

/* Everything the detector may inspect.  Optional measurements stay absent
 * (nullopt / default stream) instead of being replaced by a safe-looking 0. */
struct BarrierInputs {
    const cyber::fleet::ChatCompletionStreamResult* stream = nullptr;
    PrecheckVerdict                  precheck{};
    std::string                                     hole_source;
    std::string                                     rejected_code;
    std::string                                     causal_diagnostic;
    ScopeSymbolTable                                symbols;
    std::optional<double>                           conformal_q_hat;
    double                                          conformal_threshold = 0.5;
    std::optional<double>                           sheaf_dim_h1;
    double                                          sheaf_h1_threshold = 0.0;
    double                                          entropy_threshold_bits = 3.5;
};

/* Barrier priority is fixed and documented: repetition abort, entropy,
 * hallucinated symbol, sheaf H1, localized compile failure, conformal.  The
 * first measured barrier wins so the slice, and therefore the escalation, is
 * deterministic. */
BarrierSignal detect_barrier_signal(const BarrierInputs& in);

/* The minimal failing AST sub-hole plus everything the escalated model needs.
 * `minimal_hole_source` is a bounded slice of the task, never the whole task
 * when the task is larger than the cap. */
struct EscalationSlice {
    BarrierKind             barrier            = BarrierKind::None;
    std::string             target_file;
    std::string             target_symbol;
    uint32_t                failing_hole_index = 0;
    std::string             minimal_hole_source; /* bounded 20..120 tokens */
    std::string             rejected_attempt;    /* DPO hard negative if sealed */
    std::string             causal_diagnostic;
    std::vector<std::string> legal_symbols;
    uint64_t                slice_tokens = 0;
    std::string             origin_provider;
    std::string             origin_model;
};

inline constexpr uint32_t kMinSubholeTokens   = 20;
inline constexpr uint32_t kMaxSubholeTokens   = 120;
inline constexpr uint32_t kMaxLegalSymbols    = 64;
inline constexpr uint32_t kMaxSlicedSymbols   = 64;

/* Token count used by the slicing contract (code tokens, not bytes). */
uint64_t count_code_tokens(std::string_view source) noexcept;

/* Cuts a minimal sub-hole around the causal focus.  Deterministic:
 *   1. tokenize into byte ranges;
 *   2. focus = the symbol named in the diagnostic when it occurs in the
 *      source, else the token on the line named in the diagnostic, else the
 *      middle token;
 *   3. grow symmetrically up to kMaxSubholeTokens, stopping at a statement
 *      boundary once at least kMinSubholeTokens are covered;
 *   4. return the exact source byte span (spacing preserved).
 * A source at or below kMinSubholeTokens is returned whole. */
std::string slice_minimal_subhole(std::string_view hole_source,
                                  std::string_view causal_diagnostic,
                                  uint64_t*         slice_tokens_out = nullptr);

std::optional<EscalationSlice> detect_barrier(
    const cyber::fleet::ChatCompletionStreamResult* stream_opt,
    const PrecheckVerdict&           precheck,
    const std::string&                             hole_source,
    const std::string&                             rejected_code,
    const std::string&                             causal_diag,
    const ScopeSymbolTable&                        symbols,
    double                                         conformal_q_hat);

/* ---------------------------------------------------------------------------
 * Minimal-subhole shadow escalation (the producer of escalated_subhole)
 *
 * The audit of REQ-31-28 found `escalated_subhole` was only ever READ (the L5
 * CMBEI judge in iso_benchmark.cpp) and never SET.  This is the missing seam:
 * a measured barrier -> the minimal slice -> one dispatch through the existing
 * ProviderPool ranking (highest-capability available sibling first) -> the fix
 * spliced back into the surrounding source -> the evidence that sets
 * `escalated_subhole = true`.
 *
 * The transport is injected exactly like cyber::fleet::PoolExecutor: the pool
 * decides provider/model, the executor performs the call.  No new network path
 * is introduced here.
 * ------------------------------------------------------------------------- */

/* One surgical request.  Provider and model are assigned by ProviderPool, not
 * by this struct. */
struct SubholeDispatch {
    std::string              id;
    std::string              task_class;
    std::string              prompt;
    std::string              prompt_sha;
    std::string              hole_source;      /* the minimal slice */
    std::string              causal_diagnostic;
    std::string              rejected_attempt; /* DPO hard negative */
    std::vector<std::string> legal_symbols;
    BarrierKind              barrier      = BarrierKind::None;
    uint64_t                 context_tokens = 0;
};

struct SubholeReply {
    bool        ok = false;
    std::string content; /* the returned fix */
    std::string reason;
    uint64_t    elapsed_ms = 0;
};

using SubholeExecutor = std::function<SubholeReply(
    const SubholeDispatch& dispatch, const std::string& provider, const std::string& model)>;

/* Escalation evidence.  `escalated_subhole` is true ONLY when a measured
 * barrier fired, the slice was minimal and within the bound, the pool served a
 * dispatch, and the returned fix was spliced back.  Every other outcome is a
 * typed `nodata_reason` with `escalated_subhole == false`. */
struct SubholeEscalation {
    bool        escalated_subhole = false;
    BarrierKind barrier            = BarrierKind::None;
    std::string nodata_reason;
    uint64_t    task_tokens       = 0; /* tokens of surrounding_source */
    uint64_t    slice_tokens      = 0; /* tokens of the minimal sub-hole */
    std::size_t slice_begin       = 0; /* byte span inside surrounding_source */
    std::size_t slice_end         = 0;
    std::string slice_sha256;
    std::string escalated_provider;
    std::string escalated_model;
    uint64_t    escalated_tokens  = 0; /* tokens returned by the sibling */
    std::string model_result;         /* PoolResult::reason of the served attempt */
    std::string returned_fix;
    std::string spliced_source;       /* surrounding_source with the fix spliced */
};

/* Slices, dispatches, splices and records one escalation.
 *
 * Refuses (escalated_subhole == false) with:
 *   NODATA:no-barrier           slice.barrier == None (no measured barrier)
 *   NODATA:empty-subhole        nothing to slice
 *   NODATA:subhole-too-large    slice_tokens > max_subhole_tokens
 *   NODATA:subhole-not-minimal  the slice is the whole surrounding task
 *   NODATA:subhole-not-locatable / -ambiguous
 *                               the slice does not occur exactly once
 *   NODATA:<pool reason>        the pool served no attempt (U17, no provider,
 *                               all models failed, ...)
 *   NODATA:empty-fix            the sibling returned ok with no text
 *
 * On success the provider/model are exactly the pool's assignment and
 * `spliced_source` is the surrounding source with the slice byte span replaced
 * by the returned fix. */
SubholeEscalation escalate_minimal_subhole(const EscalationSlice&      slice,
                                           std::string_view            surrounding_source,
                                           cyber::fleet::ProviderPool& pool,
                                           SubholeExecutor             executor,
                                           uint64_t max_subhole_tokens = kMaxSubholeTokens);

/* ---------------------------------------------------------------------------
 * Cross-model semantic consensus
 * ------------------------------------------------------------------------- */

/* Optional independent verifiers.  A hook that is absent is typed absence:
 * the corresponding claim is simply not made. */
struct ConsensusHooks {
    std::function<bool(std::string_view)> compiles;
    std::function<bool(std::string_view)> tests_pass;
    /* E-graph equivalence hook: lowers two candidates and answers whether they
     * are provably equivalent.  Only a `true` answer merges classes. */
    std::function<bool(std::string_view, std::string_view)> equivalent;
};

struct ConsensusResult {
    bool        selected              = false;
    std::string winning_code;
    std::string winning_origin; /* candidate id or "chimera:<id1>+<id2>" */
    bool        egraph_equiv_verified = false;
    bool        chimera_used          = false;
    double      score                = 0.0;
    std::string receipt_sha256;
    std::string nodata_reason;
};

/* Scores every candidate by:
 *   1. hard gate  - candidate.compiles && candidate.tests_pass (and the
 *                   independent hooks when supplied);
 *   2. score      - 0.70 * prm_score (only when prm_measured) +
 *                   0.30 * mutation_kill_rate;
 *   3. equivalence- merges provably equivalent candidates, keeping the best
 *      representative (never adds votes);
 *   4. chimera    - ASTInterferometer::chimera_crossover() of the two best
 *                   distinct-class candidates, admitted only when a verifier
 *                   hook accepts the merged code.
 * Ties break on candidate id, so the result is deterministic. */
ConsensusResult resolve_consensus(const std::vector<cyber::fleet::CandidatePatch>& candidates,
                                  cyber::cognitive::EGraphArena* egraph = nullptr,
                                  const ConsensusHooks&          hooks  = {});

/* ---------------------------------------------------------------------------
 * U26 ProceduralSkillRegistry
 * ------------------------------------------------------------------------- */

inline constexpr uint32_t kPromotionConfirmations = 5; /* Plan 31 R05: >= 5 P6 seals */
inline constexpr double   kPromotionCp95Floor    = 0.90; /* disjoint-holdout CP95 */
inline constexpr uint32_t kAutoRetireFailures     = 2; /* Plan 31 R05 */
inline constexpr double   kDefaultMinSimilarity   = 0.88;

/* 8192-bit binary HDC signature over the diagnostic class and the normalized
 * AST signature.  Pure function: the same input always yields the same Hv.
 * An empty input pair yields the zero hypervector (typed absence), which a
 * matcher must never accept as a real key. */
cyber::hdc::Hv structural_hypervector(std::string_view diagnostic_class,
                                     std::string_view ast_signature);

/* Stable normalization used for exact matching (never for display). */
std::string normalize_diagnostic(std::string_view diagnostic);
std::string normalize_ast_signature(std::string_view code);

struct CompiledMicroSkill {
    std::string             skill_id;
    std::string             diagnostic_class;
    cyber::hdc::Hv          structural_hv{}; /* 8192-bit retrieval key */
    std::string             pre_pattern_ast; /* normalized structural pattern */
    std::string             patch_template;  /* parameterized patch */
    std::string             z3_guard_smt2;   /* optional SMT invariant guard */
    uint32_t                sealed_confirmations = 0;
    uint32_t                holdout_passes       = 0;
    uint32_t                holdout_failures     = 0;
    double                  cp95_lower_bound     = 0.0; /* exact CP 95% lower bound */
    bool                    active_rung3         = false;
    std::vector<std::string> source_receipt_shas; /* P6 provenance chain */
    std::string             skill_sha256;
    /* Runtime counters; not part of the compiled identity. */
    uint32_t                ood_fallbacks   = 0;
    uint32_t                runtime_failures = 0;
    bool                    retired         = false;
};

/* Recomputes the canonical skill digest and compares it with the stored one.
 * A one-byte tamper of `skill_sha256` (or of any identity field) is refused. */
bool verify_skill_integrity(const CompiledMicroSkill& skill);

struct SkillLookup {
    bool               matched = false;
    CompiledMicroSkill skill;
    double             similarity    = 0.0;
    std::string        nodata_reason; /* "NODATA:skill-ood-fallback" when unmatched */
};

struct SkillDispatch {
    bool        matched   = false;
    std::string skill_id;
    std::string patch_template;
    uint64_t    llm_tokens = 0; /* exactly 0 on the compiled-skill path */
    std::string nodata_reason;
};

struct CompileOutcome {
    bool        compiled_skill     = false;
    bool        promoted_rung3     = false;
    std::string skill_id;
    std::string reason; /* COMPILED | PROMOTED | HOLDOUT-PASS | HOLDOUT-FAIL |
                           RETIRED | DUPLICATE | NODATA:<reason> */
    std::string export_nodata;
    uint32_t    sealed_confirmations = 0;
    uint32_t    holdout_failures     = 0;
};

class ProceduralSkillRegistry {
public:
    ProceduralSkillRegistry() = default;

    /* Opens (creating if needed) the registry file.  Returns false with `err`
     * set on an unwritable path or a malformed store. */
    bool open(const std::string& db_path, std::string* err = nullptr);
    bool is_open() const noexcept { return !db_path_.empty(); }
    const std::string& db_path() const noexcept { return db_path_; }

    bool save(std::string* err = nullptr) const;

    /* Plan-compatible 3-argument match: exact diagnostic class + HDC Hamming
     * similarity (the AST signature is part of the query hypervector). */
    std::optional<CompiledMicroSkill> match_active(std::string_view diagnostic_class,
                                                   const cyber::hdc::Hv& query_hv,
                                                   double min_similarity = kDefaultMinSimilarity) const;

    /* Full match: exact diagnostic class + exact AST signature + HDC floor. */
    std::optional<CompiledMicroSkill> match_active(std::string_view diagnostic_class,
                                                   std::string_view ast_signature,
                                                   const cyber::hdc::Hv& query_hv,
                                                   double min_similarity = kDefaultMinSimilarity) const;

    /* Typed variant: an out-of-distribution query returns
     * nodata_reason == "NODATA:skill-ood-fallback". */
    SkillLookup match_active_typed(std::string_view diagnostic_class,
                                   std::string_view ast_signature,
                                   const cyber::hdc::Hv& query_hv,
                                   double min_similarity = kDefaultMinSimilarity) const;

    /* Zero-LLM dispatch: on a match llm_tokens is exactly 0; otherwise the
     * typed OOD fallback is returned for ProviderPool. */
    SkillDispatch dispatch_zero_token(std::string_view diagnostic_class,
                                      std::string_view ast_signature,
                                      const cyber::hdc::Hv& query_hv,
                                      double min_similarity = kDefaultMinSimilarity);

    /* Ingests one P6-sealed trajectory.
     * Rejected (typed NODATA, nothing changed) when:
     *   - rights_class is not OwnerAuthorized/Permissive (UnknownQuarantine);
     *   - any text field carries a secret (cyber::distill::has_secret);
     *   - the receipt is not 64-hex or commit_hash is empty (unsealed);
     *   - producer_plane == judge_plane (both non-empty).
     * A holdout commit (commit_hash % 5 == 0) never trains and never exports:
     * it only evaluates an existing skill.  Train tuples are exported through
     * cyber::distill::export_and_index() into the three self-distillation
     * tiers. */
    CompileOutcome ingest_sealed_trace(const cyber::distill::DistillTuple& tuple,
                                       cyber::umem::UniversalMemory&      umem,
                                       cyber::ann::HnswIndex&             recipe_hnsw,
                                       const std::filesystem::path&       distill_dir);

    /* Runtime feedback.  A failure increments holdout_failures; at
     * kAutoRetireFailures the skill is retired and deactivated. */
    bool record_outcome(std::string_view skill_id, bool verified_ok);

    std::vector<CompiledMicroSkill> skills() const; /* sorted by skill_id */
    std::size_t                    active_count() const noexcept;

    /* Clears the in-memory store (does not touch the file). */
    void clear() noexcept;

private:
    CompiledMicroSkill* find_by_id(std::string_view id);
    const CompiledMicroSkill* find_by_id(std::string_view id) const;
    CompiledMicroSkill* find_by_class_and_pattern(std::string_view diagnostic_class,
                                                  std::string_view pre_pattern_ast);

    std::string                      db_path_;
    std::vector<CompiledMicroSkill>   skills_;
    std::vector<cyber::distill::DistillTuple> pending_export_;
};

} // namespace cyber::iso
