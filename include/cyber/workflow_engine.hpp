#pragma once

/* ============================================================================
 * Canonical Workflow Dispatcher W-01..W-11 (cyber::workflow)
 *
 * Typed, deterministic, receipt-bound dispatcher for the 11 canonical R&D and
 * reasoning workflows. Every workflow accepts clean injectable callbacks so
 * production callers (cyberd / cyber_cli) supply live transports and tests
 * inject deterministic mocks. Every run emits a SHA-256-sealed WorkflowReceipt.
 *
 * Workflows:
 *   W-01  Epistemic-First Answer & Synthesis
 *   W-02  Plan-Then-Generate PostStateContract Build
 *   W-03  Parallel-Distill-Refine (PDR) & Recursive Tournament Voting (RTV)
 *   W-04  Blind VeriHarness Disagreement Resolver + Consensus Challenger
 *   W-05  Speculative Local->Cloud Cascade (with Cisco difficulty control)
 *   W-06  Counterfactual Debugging & Worktree Bisection
 *   W-07  Episodic-to-Procedural Skill Compilation (SkillCompiler/SIGIL check)
 *   W-08  Grammar-Constrained Fast Path + Mandatory CodeShield/Fortress Gate
 *   W-09  Anytime-Valid Sequential-EDFL Empirical-Bernstein E-Process Early Stop
 *         (arXiv:2510.06478)
 *   W-10  Partially Correlated Multi-Plane Verifier Cascade (rho_ij ceiling)
 *   W-11  MinionS Asymmetric Cloud-Plan / Local Private-Filter / Cloud-Aggregate
 *         (cut-wire: RED:minions-private-egress)
 * ========================================================================== */

#include "cyber/conversation.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::workflow {

enum class WorkflowId : uint8_t {
    W01_EpistemicSynthesis = 1,
    W02_PostStateContractBuild,
    W03_PdrRtv,
    W04_VeriHarnessDisagreement,
    W05_SpeculativeCascade,
    W06_CounterfactualBisect,
    W07_SkillCompilation,
    W08_GrammarFastPathShield,
    W09_SequentialEdflEarlyStop,
    W10_CorrelatedVerifierCascade,
    W11_MinionsPrivateFilter,
};

const char* workflow_id_name(WorkflowId id) noexcept;
const char* workflow_id_title(WorkflowId id) noexcept;
std::optional<WorkflowId> parse_workflow_id(std::string_view name) noexcept;

struct WorkflowReceipt {
    WorkflowId               id = WorkflowId::W01_EpistemicSynthesis;
    std::string              workflow_code;  /* "W-01" .. "W-11" */
    bool                     ok = false;
    std::string              verdict;        /* "OK"|"STOPPED"|"BLOCKED"|"RED:..."|"NODATA:..." */
    std::string              summary;
    std::string              detail_json;
    std::vector<std::string> warnings;
    std::string              receipt_sha256; /* sealed canonical SHA-256 */
    /* Plan 02 §23/§24 failure artifacts (additive).  These are populated only
     * for non-sealed verdicts by attach_workflow_failure_artifacts() and are
     * deliberately NOT part of receipt_sha256: each artifact carries its own
     * SHA-256 seal so old receipts stay byte-identical. */
    std::string              failure_disposition_json;
    std::string              failure_disposition_sha256;
    std::string              narrative_decomposition_json;
    std::string              narrative_verdict;
};

std::string compute_workflow_receipt_sha256(const WorkflowReceipt& receipt);
bool        verify_workflow_receipt(const WorkflowReceipt& receipt);

/* ---------------------------------------------------------------------------
 * W-01: Epistemic-First Answer & Synthesis
 * ------------------------------------------------------------------------- */
struct EpistemicClaim {
    std::string text;
    bool        anchored = false;
    std::string evidence_ref;
    bool        is_hypothesis = false;
};

struct W01EpistemicInput {
    std::string                 query;
    std::vector<EpistemicClaim> claims;
    std::function<std::string(std::string_view query,
                              const std::vector<std::string>& verified_evidence)>
        synthesize;
};

WorkflowReceipt run_w01_epistemic_synthesis(const W01EpistemicInput& in);

/* ---------------------------------------------------------------------------
 * W-02: Plan-Then-Generate PostStateContract Build
 * ------------------------------------------------------------------------- */
struct PostStateContract {
    std::vector<std::string> expected_files;
    std::vector<std::string> expected_clauses;
    std::vector<std::string> expected_tests;
};

struct PostStateObserved {
    bool                     build_ok = false;
    std::vector<std::string> actual_files;
    std::vector<std::string> actual_clauses;
    std::vector<std::string> actual_tests;
    std::string              diagnostic;
};

struct W02PostStateInput {
    PostStateContract                  contract;
    std::function<PostStateObserved()> execute_build;
};

WorkflowReceipt run_w02_post_state_build(const W02PostStateInput& in);

/* ---------------------------------------------------------------------------
 * W-03: Parallel-Distill-Refine (PDR) & Recursive Tournament Voting (RTV)
 * ------------------------------------------------------------------------- */
struct W03PdrRtvInput {
    std::string prompt;
    size_t      num_branches = 4;
    std::function<std::string(size_t branch_idx, std::string_view prompt)> generate;
    std::function<std::string(const std::vector<std::string>& candidates)> distill;
    std::function<std::string(std::string_view prompt, std::string_view distilled)> refine;
    /* Returns >0 if `a` beats `b`, <0 if `b` beats `a`, 0 on tie. */
    std::function<int(std::string_view a, std::string_view b)> score_vote;
};

WorkflowReceipt run_w03_pdr_rtv(const W03PdrRtvInput& in);

/* ---------------------------------------------------------------------------
 * W-04: Blind VeriHarness Disagreement Resolver + Consensus Challenger
 * ------------------------------------------------------------------------- */
struct PeerClaim {
    std::string peer_label;
    std::string claim_text;
};

struct W04VeriHarnessInput {
    std::vector<PeerClaim> claims;
    std::string            seed = "veriharness-v1";
    std::function<std::string(std::string_view blinded_prompt)> judge;
    std::function<std::string(std::string_view flipped_prompt)> challenge;
};

WorkflowReceipt run_w04_veriharness_disagreement(const W04VeriHarnessInput& in);

/* ---------------------------------------------------------------------------
 * W-05: Speculative Local->Cloud Cascade (Cisco difficulty control)
 * ------------------------------------------------------------------------- */
struct CascadeAttempt {
    bool        valid = false;
    double      confidence = 0.0; /* [0, 1] */
    std::string text;
};

struct W05SpeculativeCascadeInput {
    std::string prompt;
    double      difficulty_score = 0.5; /* [0, 1] */
    double      confidence_threshold = 0.80;
    double      difficulty_gate = 0.40;
    bool        cisco_difficulty_control = true;
    std::function<CascadeAttempt(std::string_view prompt)> local_attempt;
    std::function<CascadeAttempt(std::string_view prompt)> cloud_attempt;
};

WorkflowReceipt run_w05_speculative_cascade(const W05SpeculativeCascadeInput& in);

/* ---------------------------------------------------------------------------
 * W-06: Counterfactual Debugging & Worktree Bisection
 * ------------------------------------------------------------------------- */
struct W06BisectInput {
    std::vector<std::string>                         revisions; /* [0]=good, [n-1]=bad */
    std::function<bool(std::string_view revision)>   predicate; /* true=pass, false=fail */
    std::function<bool(std::string_view culprit)>    counterfactual_check; /* true=fix confirmed */
};

WorkflowReceipt run_w06_counterfactual_bisect(const W06BisectInput& in);

/* ---------------------------------------------------------------------------
 * W-07: Episodic-to-Procedural Skill Compilation (SkillCompiler / SIGIL)
 * ------------------------------------------------------------------------- */
struct W07SkillCompileInput {
    std::string              skill_id;
    std::vector<std::string> trace_steps;
    bool                     rights_cleared = false;
    std::string              producer_id;
    std::string              judge_id;
    uint32_t                 holdout_passed = 0;
    uint32_t                 holdout_total = 0;
    std::string              expected_sigil_sha256; /* optional capsule verification */
    std::function<std::string(const std::vector<std::string>& trace)> compile;
};

std::string compute_sigil_capsule_sha256(std::string_view skill_id,
                                         std::string_view compiled_body);

WorkflowReceipt run_w07_skill_compilation(const W07SkillCompileInput& in);

/* ---------------------------------------------------------------------------
 * W-08: Grammar-Constrained Fast Path + Mandatory CodeShield/Fortress Gate
 * ------------------------------------------------------------------------- */
struct FortressGateVerdict {
    bool        blocked = false;
    uint32_t    findings_count = 0;
    std::string reason;
};

struct W08GrammarShieldInput {
    std::string prompt;
    std::string grammar_id;
    std::function<std::string(std::string_view prompt, std::string_view grammar_id)>
        generate_constrained;
    std::function<FortressGateVerdict(std::string_view artifact)> fortress_scan;
};

WorkflowReceipt run_w08_grammar_fast_path_shield(const W08GrammarShieldInput& in);

/* ---------------------------------------------------------------------------
 * W-09: Anytime-Valid Sequential-EDFL Empirical-Bernstein E-Process Early Stop
 *       (arXiv:2510.06478)
 * ------------------------------------------------------------------------- */
struct W09EdflInput {
    double               alpha = 0.05;
    double               null_mean = 0.5;
    double               lambda_cap = 0.5;
    bool                 test_lower_tail = false; /* false: H1 mu > mu0, true: H1 mu < mu0 */
    size_t               max_steps = 0;           /* 0 = samples.size() */
    std::vector<double>  samples;                 /* bounded [0, 1] */
    std::function<std::optional<double>(size_t step)> sample_stream;
};

struct W09EdflResult {
    bool        stopped_early = false;
    bool        rejected_null = false;
    size_t      steps_run = 0;
    size_t      stop_step = 0; /* 1-based when stopped_early */
    double      final_e_value = 1.0;
    double      final_log_e = 0.0;
    double      threshold_e = 20.0;
    double      running_mean = 0.0;
    double      running_var = 0.0;
    std::string verdict;
};

W09EdflResult   evaluate_sequential_edfl(const W09EdflInput& in);
WorkflowReceipt run_w09_sequential_edfl(const W09EdflInput& in);

/* ---------------------------------------------------------------------------
 * W-10: Partially Correlated Multi-Plane Verifier Cascade
 * ------------------------------------------------------------------------- */
struct W10CorrelatedCascadeInput {
    std::vector<double>              plane_error_rates; /* each in (0, 1) */
    std::vector<std::vector<double>> corr_matrix;       /* k x k symmetric, diag=1 */
    double                           warn_rho_threshold = 0.05;
};

struct W10CorrelatedCascadeResult {
    bool        ok = false;
    size_t      k = 0;
    double      mean_positive_rho = 0.0;
    double      effective_k = 0.0;
    double      asymptotic_k_ceiling = 0.0; /* 1 / mean_positive_rho when > 0 */
    double      independent_error = 1.0;    /* prod(e_i) */
    double      correlated_error = 1.0;     /* prod(e_i)^(k_eff / k) */
    double      inflation_ratio = 1.0;      /* correlated_error / independent_error */
    bool        independence_refuted = false;
    std::string reason;
};

W10CorrelatedCascadeResult evaluate_correlated_verifier_cascade(
    const W10CorrelatedCascadeInput& in);
WorkflowReceipt run_w10_correlated_verifier_cascade(
    const W10CorrelatedCascadeInput& in);

/* ---------------------------------------------------------------------------
 * W-11: MinionS Asymmetric Cloud-Plan / Local Private-Filter / Cloud-Aggregate
 * ------------------------------------------------------------------------- */
struct PrivateChunk {
    std::string              chunk_id;
    std::string              text;
    std::vector<std::string> sensitive_tokens; /* raw secrets/PII/paths forbidden on cloud */
};

struct W11MinionsInput {
    std::string               task_prompt;
    std::vector<PrivateChunk> private_chunks;
    std::function<std::vector<std::string>(std::string_view task_prompt)> cloud_plan;
    std::function<std::string(std::string_view plan_item, const PrivateChunk& chunk)>
        local_filter;
    std::function<std::string(std::string_view task_prompt,
                              const std::vector<std::string>& sanitized_summaries)>
        cloud_aggregate;
};

/* Cut-wire leak check: returns true if `payload` contains any raw sensitive
 * token or verbatim private chunk body (len >= 12). */
bool minions_egress_leak_check(std::string_view payload,
                               const std::vector<PrivateChunk>& private_chunks,
                               std::string* matched_token = nullptr);

WorkflowReceipt run_w11_minions_private_filter(const W11MinionsInput& in);

/* ---------------------------------------------------------------------------
 * Unified typed dispatcher
 * ------------------------------------------------------------------------- */
struct WorkflowRequest {
    WorkflowId                  id = WorkflowId::W01_EpistemicSynthesis;
    W01EpistemicInput           w01;
    W02PostStateInput           w02;
    W03PdrRtvInput              w03;
    W04VeriHarnessInput         w04;
    W05SpeculativeCascadeInput  w05;
    W06BisectInput              w06;
    W07SkillCompileInput        w07;
    W08GrammarShieldInput       w08;
    W09EdflInput                w09;
    W10CorrelatedCascadeInput   w10;
    W11MinionsInput             w11;
};

WorkflowReceipt dispatch_workflow(const WorkflowRequest& req);

/* Attach a sealed Plan 02 FailureDisposition + NarrativeDecomposition to a
 * non-sealed workflow receipt (a RED or NODATA verdict).  No-op for sealed
 * receipts.  `source_receipt_sha` falls back to the receipt's own SHA when
 * empty. */
void attach_workflow_failure_artifacts(
    WorkflowReceipt& receipt,
    std::string_view source_receipt_sha = {},
    std::string_view baseline_parent = "baseline:genesis");

} // namespace cyber::workflow

namespace cyber::ctx_os {
class ContextTurnOS;
}

namespace cyber::horizon {
class LongHorizonLedger;
}

namespace cyber::control {

/* ---------------------------------------------------------------------------
 * Unified Unlabeled Production Cognitive Turn Pipeline
 *
 * Orchestrates progressive, model-agnostic stages with zero task/family
 * hardcoding:
 *   L0  Raw passthrough control (no harness transforms)
 *   L1  Context OS: 3-zone prompt + zero-truncation foraging + Fortress Vault
 *       secret isolation + exact math/physics oracles + W-02 verifier repair
 *   L2  + ReasoningEngine (NL/graph deduction, abduction, defeasible rules,
 *       certificate verification) + DiscoveryRouter + PerspectiveSynth +
 *       [DISPARATE_BRIDGE] cross-domain hints
 *   L3  + Non-backtracking chiral CTQW ranking + GHRR 4x4 unitary binding &
 *       Wilson plaquette holonomy + Syntergic multigrid field settling
 *   L4  + Bounded recursive fractal sheaf decomposition (multi-file ABI H^1),
 *       recursive abduction & verify, recursive latent settle
 *       (controlled by enable_recursion -> max_depth=0 matched flat control)
 *   L5  Identical to L4 plus Tier-A Vulkan latent steering hints
 * ------------------------------------------------------------------------- */
enum class AblationStage : uint8_t {
    L0_RawNaive          = 0,
    L1_ContextOs         = 1,
    L2_ReasoningEngine   = 2,
    L3_QuantumSyntergic  = 3,
    L4_Recursive         = 4,
    L5_TierAVulkanLatent = 5,
};

const char* ablation_stage_name(AblationStage stage) noexcept;

struct CognitiveTurnRequest {
    std::string   system_policy;
    std::string   raw_context;
    std::string   untrusted_tool_output;
    std::string   user_query;
    std::string   session_id;
    uint32_t      model_context_window = 0;
    bool          compact_small_model = true;
    bool          enable_verifier_repair = true;
    AblationStage ablation_stage = AblationStage::L4_Recursive;
    bool          enable_recursion = true;
    bool          enable_pdr_challenger = false;
    /* Full-Weight Parametric Mobilizer selection:
     *   std::nullopt (default) => AUTO: derived from staged task complexity
     *                             and query/context presence.
     *   true                   => forced ON.
     *   false                  => explicit matched OFF control (legacy prompt:
     *                             no mobilizer segment, loop_depth=1, empty sha).
     * Production callers that do not set this get the adaptive path. */
    std::optional<bool> enable_full_weight_mobilizer;

    /* ContextTurnOS multi-turn context management. Default ON when a
     * session_id is present; false is the explicit matched OFF control.
     * When `context_turn_os` is null a per-call in-memory instance is used
     * (no hidden filesystem state); when supplied, the caller owns the state
     * across turns. Result telemetry is deterministic for identical inputs. */
    bool          enable_context_turn_os = true;
    cyber::ctx_os::ContextTurnOS* context_turn_os = nullptr;

    /* Long-Horizon Ledger per-executed-turn recording. In-memory by default;
     * pass `long_horizon_ledger` for a caller-owned chain and/or
     * `long_horizon_ledger_path` to opt in to JSONL persistence. */
    bool          enable_long_horizon_ledger = true;
    cyber::horizon::LongHorizonLedger* long_horizon_ledger = nullptr;
    std::string   long_horizon_ledger_path;

    /* Plan 43 production loop guards (REQ-43-03/06/07/08/09). Safe defaults
     * keep the legacy single-shot path unchanged until a caller opts into
     * multi-round repair, supplies verifier identities, scopes a tool menu,
     * enables role relabeling, or attaches a Zone-A prefix epoch guard. */
    bool          enable_delta_breaker = true;
    uint32_t      delta_breaker_threshold = kDefaultDeltaBreakerThreshold;
    uint32_t      max_repair_rounds = 1; /* 0 = no repair retry, 1 = legacy */
    bool          enable_verifier_independence_gate = false;
    VerifierIdentity producer_identity;
    VerifierIdentity verifier_identity;
    bool          verifier_role_flipped = false;
    bool          enable_role_relabel = false;
    AuditRelabelOptions role_relabel_options;
    PinnedPolicy  audit_policy;
    std::vector<ScopedToolDefinition> tool_catalog;
    std::vector<std::string> tool_allowlist;
    TaskToolMenuOptions tool_menu_options;
    PrefixEpochGuard* prefix_epoch_guard = nullptr;
    std::string   zone_a_bump_reason;
    ConversationStore* conversation_store = nullptr;
    std::string   conversation_id;
    std::string   turn_id;
};

/* Deterministic Plan 43 guard telemetry recorded on every cognitive turn so a
 * guard decision is observed in the result/receipt, never merely implied. */
struct CognitiveGuardTelemetry {
    /* REQ-43-07 state-delta convergence breaker */
    bool        delta_breaker_consulted = false;
    uint32_t    delta_breaker_observations = 0;
    bool        delta_breaker_tripped = false;
    uint32_t    delta_n_stagnant = 0;
    uint32_t    delta_threshold = kDefaultDeltaBreakerThreshold;
    std::string delta_sha256;
    std::string delta_breaker_reason = "NODATA:delta-breaker-not-consulted";

    /* REQ-43-09 verifier independence gate */
    bool        verifier_gate_evaluated = false;
    bool        verifier_adopt_allowed = false;
    bool        verifier_adopted = false;
    bool        verifier_independent = false;
    std::string verifier_independence_class;
    std::string verifier_gate_reason = "NODATA:verifier-identity-not-configured";
    std::string verifier_transition_reason;

    /* REQ-43-08 role-relabel audit (candidate is data only) */
    bool        role_relabel_used = false;
    std::string role_relabel_label;
    std::vector<std::string> role_relabel_candidate_sha256s;
    std::vector<std::string> role_relabel_rendered_sha256s;
    std::vector<std::string> role_relabel_reasons;
    bool        role_relabel_quarantined = false;
    bool        role_relabel_grants_authority = false; /* invariant: false */
    uint32_t    role_relabel_escaped_role_lines = 0;
    std::string role_relabel_policy_sha256;
    bool        role_relabel_policy_unchanged = true;

    /* REQ-43-06 / REQ-39-20 task-scoped tool menu inside Zone A */
    bool        tool_menu_compiled = false;
    TaskToolMenu tool_menu;

    /* REQ-43-03 Zone-A prefix immutability + PREFIX_EPOCH_BUMP */
    std::string zone_a_sha256;
    PrefixMutationResult prefix_mutation;
    bool        prefix_epoch_bumped = false;
    uint64_t    prefix_epoch = 0;
    std::string prefix_old_sha256;
    std::string prefix_new_sha256;
    std::string prefix_epoch_event; /* rendered PREFIX_EPOCH_BUMP event */
    std::string prefix_epoch_reason;
    bool        prefix_epoch_persisted = false;
    bool        prefix_epoch_ledger_recorded = false;
    std::string prefix_epoch_persist_error;
};

struct CognitiveTurnResult {
    std::string final_reply;
    std::string system_prompt;
    std::string user_prompt;
    std::string firewall_verdict = "NONE";
    bool        firewall_rejected = false;
    bool        tripwire_ok = true;
    bool        repair_triggered = false;
    bool        long_context_foraged = false;
    bool        pdr_disagreement_detected = false;
    uint32_t    pdr_leaf_calls = 0;
    uint32_t    edges_expired = 0;
    uint32_t    edges_decoy_pruned = 0;
    uint32_t    raw_context_chars = 0;
    uint32_t    curated_context_chars = 0;
    uint32_t    unselected_chunks_masked = 0;
    /* Staged cognitive telemetry (L1..L5) */
    uint32_t    vault_secrets_redacted = 0;
    std::string reason_verdict = "NONE";
    bool        reason_derivation_used = false;
    uint32_t    disparate_bridges_found = 0;
    uint32_t    sheaf_h1_obstructions = 0;
    uint32_t    recursive_depth_reached = 0;
    double      plaquette_holonomy = 0.0;
    double      syntergic_dirichlet_energy = 0.0;
    std::string ablation_stage_name = "L4_Recursive";
    /* L5 Tier-A Vulkan latent steering hints */
    std::string bridge_steering_hint;
    bool        basin_escape_recommended = false;
    /* ContextTurnOS multi-turn telemetry */
    bool        context_turn_os_used = false;
    uint32_t    context_turn_index = 0;        /* 0-based turn_id assigned */
    uint32_t    context_turn_total = 0;        /* active + archived turns */
    uint32_t    context_turns_archived = 0;    /* Zone D spilled turns */
    uint32_t    context_turns_active = 0;      /* Zone C active turns */
    uint32_t    context_compiled_tokens = 0;   /* estimate_tokens(compiled window) */
    bool        context_zero_silent_drops = true;
    bool        context_archive_integrity_ok = true;
    /* Full-Weight Parametric Mobilizer telemetry */
    int32_t     recommended_loop_depth = 1;
    std::string mobilization_plan_sha256;
    bool        full_weight_mobilizer_used = false;
    std::string mobilization_mode = "OFF"; /* AUTO_ON|AUTO_OFF|ON|OFF */
    /* Long-Horizon Ledger telemetry (populated by execute_cognitive_turn) */
    bool        ledger_recorded = false;
    bool        ledger_persisted = false;
    uint64_t    ledger_epoch_index = 0;
    std::string ledger_entry_id;
    std::string ledger_branch_id;
    std::string ledger_parent_hash;
    std::string ledger_chain_hash;
    std::string ledger_error;
    /* Plan 01 §15 reusable pipeline-template telemetry */
    std::string template_id;
    std::string template_status = "NODATA:template-store-unconfigured";
    std::string template_outcome; /* selection | success | failure-retired */
    /* Plan 02 §23/§24 failure disposition + narrative decomposition.
     * Populated only for non-sealed outcomes (or an unwired loop); empty
     * means no failure artifacts were produced. */
    std::string failure_disposition_json;
    std::string failure_disposition_sha256;
    std::string narrative_decomposition_json;
    std::string narrative_verdict;
    /* "single-shot" when the executed turn matches the mobilizer budget, or
     * "NODATA:unwired-loop" when more bounded loops were recommended than the
     * production path executes (CW_A02_UNWIRED_LOOP). */
    std::string loop_execution_status = "single-shot";
    /* Plan 43 loop-guard telemetry (consulted decisions + receipts). */
    CognitiveGuardTelemetry guards;
};

CognitiveTurnResult prepare_cognitive_turn(const CognitiveTurnRequest& req);
CognitiveTurnResult execute_cognitive_turn(
    const CognitiveTurnRequest& req,
    const std::function<std::string(std::string_view system_prompt,
                                    std::string_view user_prompt)>& leaf_fn);

/* Task-scoped tool dispatch surface (REQ-43-06). Compiles the request's
 * scoped menu and refuses any tool that is not offered there; there is no
 * monolithic fallback. Unknown/unavailable/out-of-scope ids return the typed
 * menu denial and never invoke `handler`. */
struct CognitiveToolDispatchResult {
    bool        dispatched = false;
    std::string tool_id;
    std::string output;
    std::string reason; /* OK:dispatched | typed NODATA denial */
    TaskToolMenu menu;
};

CognitiveToolDispatchResult dispatch_cognitive_tool(
    const CognitiveTurnRequest& req,
    std::string_view tool_id,
    std::string_view args,
    const std::function<std::string(std::string_view tool_id,
                                    std::string_view args)>& handler);

/* Attach a sealed Plan 02 FailureDisposition + NarrativeDecomposition to a
 * turn result for a non-sealed verdict.  No-op for sealed verdicts.  The
 * narrative's leading verdict span is anchored to `source_receipt_sha`; every
 * other span stays typed NODATA:unanchored and is counted open, never FACT. */
void attach_turn_failure_artifacts(
    CognitiveTurnResult& result,
    std::string_view verdict,
    std::string_view evidence,
    std::string_view source_receipt_sha,
    std::string_view baseline_parent = "baseline:genesis");

} // namespace cyber::control
