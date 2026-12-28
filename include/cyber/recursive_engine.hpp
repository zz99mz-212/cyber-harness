#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::recursive {

// Hard safety ceilings shared across all five bounded recursive architectures.
inline constexpr std::uint32_t kHardMaxDepth          = 6;
inline constexpr std::uint32_t kDefaultMaxNodes       = 256;
inline constexpr std::uint64_t kDefaultMaxTokens      = 131072;
inline constexpr std::uint64_t kDefaultMaxWallMs      = 30000;
inline constexpr double        kDefaultContractionTol = 1e-3;
inline constexpr double        kDefaultMaxRho         = 0.999999;
inline constexpr double        kDefaultEdflAlpha      = 0.05;
inline constexpr double        kDefaultEdflThreshold  = 20.0; // 1.0 / kDefaultEdflAlpha

// Shared recursion budget accepted by every bounded recursive subsystem.
// Setting max_depth == 0 selects the exact flat control path for matched-control
// ablations (no recursive refinement, partitioning, spawning, merging, or compression).
struct RecursionBudget {
    std::uint32_t max_depth           = 3; // hard capped to <= kHardMaxDepth (6)
    std::uint32_t max_nodes           = kDefaultMaxNodes;
    std::uint64_t max_tokens          = kDefaultMaxTokens;
    std::uint64_t max_wall_ms         = kDefaultMaxWallMs;
    double        contraction_tol     = kDefaultContractionTol;
    double        max_rho             = kDefaultMaxRho;
    double        edfl_alpha          = kDefaultEdflAlpha;
    double        edfl_stop_threshold = kDefaultEdflThreshold; // defaults to 1.0 / edfl_alpha

    [[nodiscard]] std::uint32_t effective_max_depth() const noexcept;
    [[nodiscard]] double        effective_edfl_threshold() const noexcept;
    [[nodiscard]] double        effective_max_rho() const noexcept;
    [[nodiscard]] double        effective_contraction_tol() const noexcept;
};

// Shared telemetry and SHA-256 receipt emitted by every recursive subsystem call.
struct RecursionTelemetry {
    std::uint32_t depth_reached           = 0;
    std::uint32_t nodes_visited           = 0;
    std::uint64_t tokens_used             = 0;
    std::uint32_t cycles_blocked          = 0;
    bool          aborted_non_contractive = false;
    bool          stopped_edfl            = false;
    bool          stopped_budget          = false;
    bool          flat_control            = false;
    double        elapsed_ms              = 0.0;
    double        final_delta             = 0.0;
    double        last_rho                = 0.0;
    double        last_e_value            = 0.0;
    std::string   nodata_reason;
    std::string   receipt_sha256; // 64-hex lowercase FIPS 180-4 SHA-256
};

// Self-contained FIPS 180-4 SHA-256 (lowercase 64-hex digest).
[[nodiscard]] std::string sha256_hex(std::string_view data);

// Exact one-sided Clopper-Pearson lower bound at significance alpha (default 0.05 -> CP95).
// Returns 0.0 when trials == 0 or successes == 0.
[[nodiscard]] double clopper_pearson_lower_bound(std::uint64_t successes,
                                                 std::uint64_t trials,
                                                 double        alpha = 0.05);

// ---------------------------------------------------------------------------
// Subsystem 1: Bounded Recursive Latent Settlement
// ---------------------------------------------------------------------------
using LatentState    = std::vector<double>;
using LatentStepFn   = std::function<LatentState(const LatentState& prev, std::uint32_t round)>;
using LatentEValueFn = std::function<double(const LatentState& prev,
                                            const LatentState& next,
                                            std::uint32_t      round)>;

struct LatentSettleResult {
    LatentState         final_state;
    bool                converged  = false;
    bool                ok         = true;
    std::uint32_t       rounds_run = 0;
    std::vector<double> step_norms;      // d_r = ||z_r - z_{r-1}||_2
    std::vector<double> rho_history;     // d_r / d_{r-1} for r >= 2
    std::vector<double> e_value_history; // Sequential-EDFL e-values per round
    RecursionTelemetry  telemetry;
};

[[nodiscard]] LatentSettleResult run_recursive_latent_settle(
    const LatentState&     init_state,
    const RecursionBudget& budget,
    const LatentStepFn&    step_fn,
    const LatentEValueFn&  e_value_fn = {});

// ---------------------------------------------------------------------------
// Subsystem 2: Fractal Sheaf Decomposition (zero silent truncation)
// ---------------------------------------------------------------------------
struct RepoFileUnit {
    std::string path;
    std::string content;
    std::string module_key;
    std::string sha256; // computed automatically if empty
};

struct SymbolSignature {
    std::string name;
    std::string kind;      // "struct", "class", "enum", "func"
    std::string signature; // normalized ABI/body fingerprint
    std::string file_path;
};

struct SheafLeafCertificate {
    std::string                  node_id;
    std::string                  module_key;
    std::vector<std::string>     files;
    std::uint64_t                total_bytes    = 0;
    std::uint64_t                token_estimate = 0;
    std::string                  sha256;
    std::string                  summary;
    std::vector<SymbolSignature> definitions;
    std::vector<std::string>     references;
    std::vector<std::string>     unresolved_symbols;
};

struct SheafConflict {
    std::string symbol_name;
    std::string kind; // e.g. "struct-abi-mismatch", "function-abi-mismatch", "glue-obstruction"
    std::string left_file;
    std::string left_sig;
    std::string right_file;
    std::string right_sig;
    std::string detail;
};

struct MaskedSubtreeHandle {
    std::string              id;
    std::vector<std::string> files;
    std::uint64_t            bytes = 0;
    std::string              sha256_16;
    std::string              handle_text; // "[MASKED_SUBTREE id=... files=... bytes=... sha256=<16hex>]"
    bool                     expanded = false;
    std::string              expanded_reason;
};

using SheafLeafExtractFn =
    std::function<SheafLeafCertificate(const std::vector<RepoFileUnit>& files,
                                       const std::string&               query)>;
using SheafGlueCheckFn =
    std::function<std::vector<SheafConflict>(const SheafLeafCertificate& left,
                                             const SheafLeafCertificate& right)>;

struct FractalSheafResult {
    std::string                      active_context;
    std::vector<MaskedSubtreeHandle> masked_handles;
    std::vector<SheafConflict>       conflicts;
    std::uint32_t                    total_h1_obstructions = 0;
    std::uint32_t                    subtrees_expanded     = 0;
    std::uint32_t                    subtrees_masked       = 0;
    bool                             any_truncated         = false;
    std::vector<std::string>         expanded_files;
    std::vector<std::string>         masked_files;
    RecursionTelemetry               telemetry;
};

[[nodiscard]] FractalSheafResult run_fractal_sheaf_decompose(
    const std::vector<RepoFileUnit>& files,
    const std::string&               query,
    const RecursionBudget&           budget,
    const SheafLeafExtractFn&        leaf_extract_fn      = {},
    const SheafGlueCheckFn&          glue_check_fn        = {},
    std::size_t                      leaf_file_threshold  = 2,
    std::uint64_t                    leaf_token_threshold = 2048);

// ---------------------------------------------------------------------------
// Subsystem 3: Bounded Recursive Abduction and Verification
// ---------------------------------------------------------------------------
enum class AbductionStatus {
    Verified,
    MissingPremise,
    Conflict,
    CycleBlocked,
    BudgetExhausted,
    DepthExhausted,
    Failed
};

struct ResolutionOutcome {
    AbductionStatus          status     = AbductionStatus::Failed;
    double                   confidence = 0.0;
    std::vector<std::string> missing_premises;
    std::string              evidence;
};

struct AbductionTraceNode {
    std::string                     goal;
    std::string                     goal_sha256;
    std::uint32_t                   depth      = 0;
    AbductionStatus                 status     = AbductionStatus::Failed;
    double                          confidence = 0.0;
    std::string                     evidence;
    std::vector<std::string>        missing_premises;
    std::vector<AbductionTraceNode> children;
};

using AbductResolveFn =
    std::function<ResolutionOutcome(const std::string& goal, std::uint32_t depth)>;
using AbductDiscoverFn =
    std::function<std::vector<std::string>(const std::string&              goal,
                                           const std::vector<std::string>& missing_premises,
                                           std::uint32_t                   depth)>;

struct AbductionResult {
    bool               verified        = false;
    double             root_confidence = 0.0;
    AbductionTraceNode root;
    RecursionTelemetry telemetry;
};

[[nodiscard]] AbductionResult recursive_abduct_and_verify(
    const std::string&      root_goal,
    const RecursionBudget&  budget,
    const AbductResolveFn&  resolve_fn,
    const AbductDiscoverFn& discover_fn = {});

// ---------------------------------------------------------------------------
// Subsystem 4: Bounded Recursive Tournament (PDR / RTV, producer != judge)
// ---------------------------------------------------------------------------
struct TournamentCandidate {
    std::string id;
    std::string content;
    double      judge_score = 0.0;
    bool        judge_pass  = false;
    std::string judge_notes;
    std::string sha256;
};

struct JudgeVerdict {
    double      score = 0.0;
    bool        pass  = false;
    std::string notes;
};

using TournamentJudgeFn =
    std::function<JudgeVerdict(const TournamentCandidate& candidate)>;
using TournamentDistillFn =
    std::function<TournamentCandidate(const TournamentCandidate& left,
                                      const TournamentCandidate& right,
                                      std::uint32_t              depth)>;

struct TournamentResult {
    bool                             ok = true;
    TournamentCandidate              winner;
    std::vector<TournamentCandidate> judged_inputs;
    std::uint32_t                    distill_calls     = 0;
    std::uint32_t                    judge_calls       = 0;
    double                           consensus_entropy = 0.0;
    RecursionTelemetry               telemetry;
};

[[nodiscard]] TournamentResult run_recursive_tournament_pdr(
    const std::vector<TournamentCandidate>& candidates,
    const RecursionBudget&                  budget,
    const TournamentJudgeFn&                judge_fn,
    const TournamentDistillFn&              distill_fn,
    double                                  entropy_threshold = 0.3);

// ---------------------------------------------------------------------------
// Subsystem 5: Recursive Skill Trace Compilation & Meta-Composition
// ---------------------------------------------------------------------------
struct SkillStep {
    std::string name;
    std::string action;
    std::string precondition;
    std::string postcondition;
    std::string evidence_sha256;
    bool        verified = false;
};

struct RecursiveSkillArtifact {
    std::string              trace_id;
    std::uint32_t            recursion_depth    = 0;
    std::vector<SkillStep>   steps;
    std::uint64_t            holdout_pass_count = 0;
    std::uint64_t            holdout_total      = 0;
    double                   cp95_lb            = 0.0;
    bool                     verified           = false;
    std::string              content_sha256;
    std::vector<std::string> parent_skill_hashes;
    RecursionTelemetry       telemetry;
};

[[nodiscard]] RecursiveSkillArtifact compile_recursive_skill_trace(
    const std::string&            trace_id,
    const std::vector<SkillStep>& steps,
    std::uint64_t                 holdout_pass_count,
    std::uint64_t                 holdout_total,
    const RecursionBudget&        budget,
    double                        min_cp95_floor = 0.0);

[[nodiscard]] RecursiveSkillArtifact compose_recursive_skills(
    const std::string&            composite_trace_id,
    const RecursiveSkillArtifact& left,
    const RecursiveSkillArtifact& right,
    std::uint64_t                 composite_holdout_pass,
    std::uint64_t                 composite_holdout_total,
    const RecursionBudget&        budget,
    double                        min_cp95_floor = 0.0);

} // namespace cyber::recursive
