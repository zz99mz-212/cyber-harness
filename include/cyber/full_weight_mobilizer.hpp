#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::mobilize {

/* Full-Weight Parametric Knowledge Mobilizer
 *
 * Designed to unlock a frozen model's full parametric weight capacity across
 * every task rather than collapsing to surface prompt-basin instruction
 * following, while keeping verified grounded facts strictly authoritative on
 * conflicts and recommending dynamic cyber-llama ABI v7 loop depth K in [1, 4].
 *
 * Collision note: cyber::mobilize::MobilizationPlan already exists in
 * include/cyber/knowledge_mobilizer.hpp (used by workflow_engine.cpp). The
 * unified output type here is therefore named FullWeightMobilizationPlan so
 * both headers coexist in the same translation unit without ODR conflict. */

/* ============================================================================
 * 1. StepBackAbstractor
 * ========================================================================== */

struct StepBackFrame {
    std::string              abstract_principle;
    std::vector<std::string> structural_invariants;
    std::vector<std::string> key_entities;
    std::string              domain_tag;
    std::string              prompt_block;
};

class StepBackAbstractor {
public:
    static StepBackFrame abstract(std::string_view query,
                                  std::string_view domain_hint = {});
};

/* ============================================================================
 * 2. OrthogonalMultiProbePlanner
 * ========================================================================== */

enum class ProbeLens : uint8_t {
    FORWARD_DIRECT         = 0,
    REVERSE_CONTRAPOSITIVE = 1,
    CROSS_DOMAIN_ANALOGY   = 2,
};

const char* probe_lens_name(ProbeLens lens) noexcept;

struct OrthogonalProbe {
    ProbeLens   lens = ProbeLens::FORWARD_DIRECT;
    std::string header;
    std::string instruction;
};

struct OrthogonalProbeSet {
    std::vector<OrthogonalProbe> probes;
    std::string                  prompt_block;

    /* Verifies 3 distinct lenses, distinct non-empty headers, non-empty
     * non-trivial instructions, and pairwise token Jaccard similarity < 0.85. */
    bool has_non_trivial_diversity() const noexcept;
};

class OrthogonalMultiProbePlanner {
public:
    static OrthogonalProbeSet plan(std::string_view query,
                                   const StepBackFrame& step_back);
};

/* ============================================================================
 * 3. GenReadParametricAnchor
 * ========================================================================== */

struct GroundedFact {
    std::string id;
    std::string content;
    std::string provenance;
    bool        verified = true;
};

struct GenReadAnchor {
    std::string parametric_prior_block;
    std::string grounded_fact_block;
    std::string conflict_resolution_rule_block;
    std::string combined_block;
    bool        has_grounded_facts   = false;
    bool        has_verified_facts   = false;
    bool        delimiters_sanitized = false;
};

class GenReadParametricAnchor {
public:
    static GenReadAnchor build(std::string_view query,
                               const StepBackFrame& step_back,
                               const std::vector<GroundedFact>& grounded_facts,
                               std::string_view session_nonce = {});
};

/* ============================================================================
 * 4. CoVeAntiEchoVerifier
 * ========================================================================== */

struct CoveQuestion {
    std::string id;
    std::string question;
    std::string target_claim_type;
    double      echo_overlap_ratio = 0.0;
};

struct CoveVerificationPlan {
    std::vector<CoveQuestion> questions;
    double                    max_echo_overlap_ratio = 0.0;
    bool                      anti_echo_ok           = true;
    std::string               prompt_block;
};

class CoVeAntiEchoVerifier {
public:
    static constexpr double kMaxAllowedEchoOverlap = 0.15;

    static CoveVerificationPlan build(std::string_view query,
                                      std::string_view draft_answer,
                                      const std::vector<GroundedFact>& grounded_facts);

    /* Un-clamped fraction of non-stopword, non-query content tokens in
     * `question` that appear in `draft_answer` (strictly in [0.0, 1.0]). */
    static double compute_echo_overlap_ratio(std::string_view question,
                                             std::string_view draft_answer,
                                             std::string_view query);
};

/* ============================================================================
 * 5. LoopDepthBudgetPlanner (cyber-llama ABI v7)
 * ========================================================================== */

struct TaskComplexitySignal {
    int32_t hop_count             = 1;
    int32_t sheaf_h1_obstructions = 0;
    int32_t symbol_depth          = 0;
    double  prev_entropy          = 0.0;
    double  basin_trap_score      = 0.0; /* valid range: [0.0, 1.0] */
    int32_t context_tokens        = 0;
    bool    is_interactive        = false;
};

struct LoopBudget {
    int32_t     recommended_n_loops = 1;    /* in [1, 4] */
    int32_t     mode                = 0;    /* 0=off, 1=banach, 2=rk2 */
    double      alpha_0             = 0.0;
    double      decay_gamma         = 0.0;
    double      contrast_beta       = 0.0;
    bool        valid               = true; /* false on NaN/Inf/negative/out-of-range */
    std::string rationale;
};

class LoopDepthBudgetPlanner {
public:
    static LoopBudget plan(const TaskComplexitySignal& sig);
};

/* ============================================================================
 * 6. Unified Entry Point
 * ========================================================================== */

struct MobilizationRequest {
    std::string               query;
    std::string               domain_hint;
    std::vector<GroundedFact> grounded_facts;
    std::string               draft_answer;
    std::string               session_nonce;
    TaskComplexitySignal      complexity;
};

struct FullWeightMobilizationPlan {
    StepBackFrame        step_back;
    OrthogonalProbeSet   orthogonal_probes;
    GenReadAnchor        gen_read_anchor;
    CoveVerificationPlan cove_verifier;
    LoopBudget           loop_budget;
    std::string          rendered_block;
    std::string          plan_sha256;
};

FullWeightMobilizationPlan build_mobilization_plan(const MobilizationRequest& req);

} // namespace cyber::mobilize
