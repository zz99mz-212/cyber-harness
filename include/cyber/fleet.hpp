#pragma once

#include "cyber/adaptive_granularity.hpp"
#include "cyber/model_iso_profile.hpp"
#include "cyber/provider_registry.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fleet {

/* ============================================================================
 * Bounded context assembly & layered compaction (R40 G1/G2)
 *
 * A model request is assembled against a HARD token budget with
 * cyber::context::estimate_tokens() as the measured estimator. When the
 * conversation exceeds the budget the OLDEST unpinned messages are folded
 * into one digest message that carries provenance (replaced id range, count,
 * original token total). The originals are removed, so the message vector
 * itself shrinks -- a counter is never treated as evidence.
 *
 * Pinned messages (system prompt, active task/goal/plan digest, open
 * approvals, unsealed work, operator constraints) are never evicted or
 * summarised. If pinned content alone exceeds the budget the assembly is a
 * typed refusal: "NODATA:budget-too-small-for-pinned".
 *
 * Digests nest in bounded layers: depth 0 is an original message, depth 1 is
 * a digest of originals, depth 2 is a digest of digests, ... At
 * kMaxCompactionDepth a digest absorbs further material by unioning its
 * provenance range instead of increasing depth. Because eviction is always
 * the oldest contiguous prefix, a digest's provenance is exactly one id
 * range, so its text stays O(1) in size.
 * ========================================================================== */

enum class ContextRole : uint8_t {
    SYSTEM    = 0,
    USER      = 1,
    ASSISTANT = 2,
    TOOL      = 3,
    DIGEST    = 4,
};

struct ContextMessage {
    std::string id;     // stable provenance id (unique within a session)
    ContextRole role = ContextRole::USER;
    std::string content;

    /* Optional caller-supplied measured token cost. 0 means
     * cyber::context::estimate_tokens(content). Used by NativeSession where
     * the client already measured the turn; the synthetic budget tests leave
     * it 0 so the estimator is what is exercised. */
    uint64_t tokens = 0;

    /* Pinned invariants: never evicted or summarised. */
    bool        pinned = false;
    std::string pinned_reason;

    /* Digest provenance. depth == 0 for originals. */
    uint32_t    depth = 0;
    uint32_t    replaced_count = 0;
    uint64_t    replaced_tokens = 0;
    std::string replaced_first_id;
    std::string replaced_last_id;
};

struct ContextAccounting {
    uint64_t tokens_in_estimate   = 0; // sum before assembly
    uint64_t tokens_after_estimate = 0; // sum after assembly (<= budget unless NODATA)
    uint64_t pinned_tokens        = 0;
    size_t   messages_before      = 0;
    size_t   messages_after       = 0;
    size_t   summarized           = 0; // original messages represented by digests
    size_t   dropped              = 0; // messages neither kept nor summarized
    size_t   pinned               = 0;
    uint32_t max_depth            = 0;
    bool     compacted            = false; // true only with a measured shrink
    std::string nodata_reason;            // empty on success

    /* BrainFog partition of the configured model window. All zero when the
     * budget is a fixed token count (legacy mode), so a caller can tell the
     * two regimes apart instead of assuming a fixed cap. */
    uint32_t window_tokens         = 0;
    uint32_t output_reserve_tokens = 0;
    uint32_t usable_tokens         = 0;
    uint32_t hot_tokens            = 0;
    uint32_t warm_tokens           = 0;
    uint32_t cold_citation_cap     = 0;
    uint64_t effective_budget      = 0; // min(token_budget, usable) in window mode
    size_t   hot_messages          = 0; // unpinned messages kept verbatim (hot)
    size_t   cold_messages         = 0; // pinned facts kept in cold
    bool     cold_overflow         = false; // pinned set exceeded its region/budget
    /* Citation ids of the cold (pinned) facts, in input order. */
    std::vector<std::string> cold_citations;
};

struct ContextAssembly {
    std::vector<ContextMessage> messages;
    ContextAccounting           accounting;

    bool ok() const noexcept { return accounting.nodata_reason.empty(); }
};

/* BrainFog partition of a model window W (the same partition
 * context_manager.cpp computes for the prompt side):
 *   output_reserve = clamp(W/8, 1024, 65536)
 *   usable         = W - reserve   (W/2 when reserve >= W)
 *   hot            = min(usable * 0.15, 24000)   verbatim recent material
 *   warm           = usable * 0.05                compacted cues
 *   cold slots     = 128                         bounded pinned citations
 *   scaled_down    = W <= 16384                  8k/16k local models
 * Model window 0 is "unknown": every field is zero and callers keep the
 * fixed-budget behaviour. */
struct BrainFogPartition {
    uint32_t model_window_tokens   = 0;
    uint32_t output_reserve_tokens = 0;
    uint32_t usable_tokens         = 0;
    uint32_t hot_tokens            = 0;
    uint32_t warm_tokens           = 0;
    uint32_t cold_citation_cap     = 128;
    bool     scaled_down_for_small = false;
};

BrainFogPartition compute_brainfog_partition(uint32_t model_window_tokens) noexcept;

class ContextBudget {
public:
    static constexpr uint32_t kMaxCompactionDepth = 3;

    /* 0 = DERIVE: with a model window the budget is the BrainFog usable
     * partition of that window; without one there is nothing to derive from,
     * so assemble() reports the typed NODATA:zero-budget instead of silently
     * assuming a fixed 32k. */
    explicit ContextBudget(uint64_t token_budget = 0) noexcept
        : token_budget_(token_budget) {}

    /* BrainFog mode: the model window partitions the request into hot / warm /
     * cold regions instead of one fixed token count. token_budget remains a
     * hard upper bound; the partition can only tighten it. A token_budget of 0
     * derives the bound from the partition, so a 4M window is not clipped to a
     * legacy 32k default.
     *
     * The derivation is LAZY: nothing derived is stored, assemble() recomputes
     * it from the current window. A later set_model_window() therefore can
     * never leave a stale derived value behind. */
    ContextBudget(uint64_t token_budget, uint32_t model_window_tokens) noexcept
        : token_budget_(token_budget), model_window_tokens_(model_window_tokens) {}

    uint64_t budget() const noexcept {
        if (token_budget_ != 0) return token_budget_;
        if (model_window_tokens_ != 0) return partition().usable_tokens;
        return 0;
    }
    /* Sets the explicit hard bound. 0 returns to the derive-from-window mode. */
    void     set_budget(uint64_t budget) noexcept { token_budget_ = budget; }

    uint32_t        model_window() const noexcept { return model_window_tokens_; }
    /* Replaces the model window. Because the budget is derived at use time,
     * the next assemble() partitions the NEW window: a stale 0 (never derived)
     * or a stale small value (derived from an 8k window) cannot survive. An
     * explicitly set token_budget stays a hard upper bound by contract; it is
     * the caller's pin, not a stale derivation. */
    void            set_model_window(uint32_t window) noexcept { model_window_tokens_ = window; }
    BrainFogPartition partition() const noexcept {
        return compute_brainfog_partition(model_window_tokens_);
    }

    static uint64_t estimate_message_tokens(const ContextMessage& message) noexcept;

    /* Assemble messages under the budget. On success messages is the request
     * to send and tokens_after_estimate <= budget. On the pinned-overflow
     * refusal messages is empty and nodata_reason is set: no request may be
     * built from a refusal.
     *
     * BrainFog mode (model window configured) is the one documented exception:
     * the pinned facts are ALWAYS returned, their ids are reported in
     * accounting.cold_citations and cold_overflow is set, while nodata_reason
     * still records that the pinned set alone exceeds the budget. The caller
     * must treat that as a typed refusal of a normal request while still
     * being able to report which cold facts caused it. */
    ContextAssembly assemble(std::vector<ContextMessage> messages) const;

private:
    /* Explicit hard bound only. 0 = derive from model_window_tokens_ at use
     * time (assemble()/budget()), so no derived value is ever cached here. */
    uint64_t token_budget_ = 0;
    uint32_t model_window_tokens_ = 0; // 0 = fixed-budget (legacy) mode
};


/* Native hns_<ulid> Session & KG-Anchored Compaction (Plan 05 §1) */
struct NetCallReceipt {
    uint64_t    turn_index = 0;
    std::string req_sha256;
    std::string resp_sha256;
    std::string tls_cert_sha256;
    std::string route_id;
    std::string prev_sha256;
    std::string receipt_sha256;
};

struct KgCompactionAnchor {
    std::string              tag = "KG_VERIFIED_STATE_ANCHOR";
    std::vector<std::string> owned_symbols;
    std::vector<std::string> caller_chains;
    std::vector<std::string> active_traces;
    size_t                   tokens_before = 0;
    size_t                   tokens_after = 0;
    size_t                   messages_before = 0;
    size_t                   messages_after = 0;
    size_t                   summarized = 0;
    uint32_t                 max_depth = 0;
};

class NativeSession {
public:
    explicit NativeSession(size_t effective_window_tokens = 32768);

    const std::string& hns_id() const noexcept { return hns_id_; }
    uint64_t           cli_subprocesses_spawned() const noexcept { return 0; }
    size_t             used_tokens() const noexcept { return used_tokens_; }
    size_t             effective_window() const noexcept { return effective_window_; }
    size_t             compaction_count() const noexcept { return compactions_.size(); }

    /* The real, compacted message vector (never a bare counter). */
    const std::vector<ContextMessage>& context() const noexcept { return context_; }
    uint64_t                           context_budget() const noexcept { return context_budget_.budget(); }

    NetCallReceipt record_turn(std::string_view req_payload,
                               std::string_view resp_payload,
                               std::string_view tls_cert_sha256,
                               std::string_view route_id,
                               size_t turn_tokens,
                               const std::vector<std::string>& owned_symbols = {},
                               const std::vector<std::string>& caller_chains = {},
                               const std::vector<std::string>& active_traces = {});

    bool verify_receipt_chain_avx2_parity() const;
    const std::vector<NetCallReceipt>&     receipts() const noexcept { return receipts_; }
    const std::vector<KgCompactionAnchor>& compactions() const noexcept { return compactions_; }

private:
    std::string                     hns_id_;
    size_t                          effective_window_ = 32768;
    size_t                          used_tokens_ = 0;
    std::vector<NetCallReceipt>     receipts_;
    std::vector<KgCompactionAnchor> compactions_;
    ContextBudget                   context_budget_;
    std::vector<ContextMessage>     context_;
};

/* Two-Stage Constrained Decoding FSM (Plan 05 §2 Stage 3) */
enum class DecoderStage : uint8_t {
    STAGE_3A_UNCONSTRAINED_THINK = 0,
    STAGE_3B_CFG_LOCKED = 1,
    COMPLETED = 2,
    ERROR_ABORT = 3,
};

struct DecoderTransitionResult {
    bool         accepted = false;
    DecoderStage stage = DecoderStage::STAGE_3A_UNCONSTRAINED_THINK;
    bool         grammar_mask_active = false;
    std::string  diagnostic;
};

/* Reasoning budget derivation for the two-stage decoder.
 *
 * A fixed 512-token think cap aborts a reasoning model mid-thought. The budget
 * is derived from the model window and the model's reasoning ratio (reasoning
 * tokens / total tokens, calibrated per model; the default half is the
 * documented conservative prior). A window of 0 keeps a conservative fallback
 * window, so even a caller that does not know its window never aborts at 512.
 * The result is bounded to [min(window, kMinThinkTokens), window]. */
inline constexpr std::size_t kMinThinkTokens = 1024;
inline constexpr std::size_t kConservativeWindowTokens = 32768;
inline constexpr double      kDefaultReasoningRatio = 0.5;

inline std::size_t derive_max_think_tokens(
    std::size_t window_tokens, double reasoning_ratio = kDefaultReasoningRatio) noexcept {
    if (window_tokens == 0) window_tokens = kConservativeWindowTokens;
    double ratio = reasoning_ratio;
    if (!(ratio > 0.0)) ratio = kDefaultReasoningRatio; /* NaN, 0 or negative */
    if (ratio < 0.05) ratio = 0.05;
    if (ratio > 0.95) ratio = 0.95;
    const std::size_t derived =
        static_cast<std::size_t>(static_cast<double>(window_tokens) * ratio);
    const std::size_t floor = window_tokens < kMinThinkTokens ? window_tokens : kMinThinkTokens;
    if (derived < floor) return floor;
    if (derived > window_tokens) return window_tokens;
    return derived;
}

class TwoStageDecoderFSM {
public:
    /* Legacy form: expect_think_tags selects the old two-stage behaviour.
     * true maps to ReasoningChannel::InlineThinkTags (the only channel that
     * can emit a closing tag); false maps to ReasoningChannel::None.
     * max_think_tokens == 0 means DERIVE (see ThinkBudget). */
    explicit TwoStageDecoderFSM(size_t max_think_tokens = 0, bool expect_think_tags = true);

    /* Channel-parameterised form. ReasoningChannel::None starts in the answer
     * stage and never waits for a closing think tag; InlineThinkTags starts in
     * the unconstrained reasoning stage and splits on the tags; SeparateField
     * starts in the answer stage and takes its reasoning through
     * ingest_reasoning(). max_think_tokens == 0 means DERIVE. */
    TwoStageDecoderFSM(size_t max_think_tokens, cyber::iso::ReasoningChannel channel);

    /* Window-aware form: max_think_tokens == 0 derives the reasoning budget
     * from the discovered window and the model's reasoning ratio, so a
     * reasoning model is sized by its window, not by a 512-token constant. */
    TwoStageDecoderFSM(size_t max_think_tokens, size_t window_tokens,
                       double reasoning_ratio, cyber::iso::ReasoningChannel channel)
        : TwoStageDecoderFSM(max_think_tokens, channel) {
        max_think_tokens_.window_tokens = window_tokens;
        max_think_tokens_.reasoning_ratio = reasoning_ratio;
    }

    DecoderTransitionResult ingest_token(std::string_view token);

    /* Separate-field reasoning channels only: appends the provider's
     * reasoning field to the reasoning buffer. It never requires an inline
     * tag and never aborts. On any other channel it is a typed no-op. */
    DecoderTransitionResult ingest_reasoning(std::string_view reasoning_field);

    bool                    finalize_and_validate_ast_hole(std::string* err_out = nullptr);

    DecoderStage stage() const noexcept { return stage_; }
    bool         grammar_mask_active() const noexcept { return stage_ == DecoderStage::STAGE_3B_CFG_LOCKED; }
    bool         stage_3a_was_unconstrained() const noexcept { return stage_3a_unconstrained_proven_; }
    size_t       think_tokens_used() const noexcept { return think_tokens_; }
    const std::string& think_buffer() const noexcept { return think_buf_; }
    const std::string& code_buffer() const noexcept { return code_buf_; }
    cyber::iso::ReasoningChannel reasoning_channel() const noexcept { return reasoning_channel_; }
    bool close_think_tag_required() const noexcept {
        return reasoning_channel_ == cyber::iso::ReasoningChannel::InlineThinkTags;
    }

private:
    /* A think budget that distinguishes an explicit count from "derive".
     * 0 means derive from (window, reasoning ratio); the legacy constructor
     * carries no window, so the conversion uses the conservative fallback
     * window instead of the old 512-token abort. */
    struct ThinkBudget {
        size_t explicit_tokens = 0;
        size_t window_tokens = 0;
        double reasoning_ratio = kDefaultReasoningRatio;

        ThinkBudget() = default;
        ThinkBudget(size_t tokens) noexcept : explicit_tokens(tokens) {}

        operator size_t() const noexcept {
            return explicit_tokens != 0
                       ? explicit_tokens
                       : derive_max_think_tokens(window_tokens, reasoning_ratio);
        }
        friend bool operator>(size_t used, const ThinkBudget& budget) noexcept {
            return used > static_cast<size_t>(budget);
        }
    };
    ThinkBudget  max_think_tokens_;
    size_t       think_tokens_ = 0;
    DecoderStage stage_ = DecoderStage::STAGE_3A_UNCONSTRAINED_THINK;
    bool         seen_think_open_ = false;
    cyber::iso::ReasoningChannel reasoning_channel_ =
        cyber::iso::ReasoningChannel::InlineThinkTags;
    bool         stage_3a_unconstrained_proven_ = false;
    std::string  think_buf_;
    std::string  code_buf_;
};

/* Stage 5 Holo-Swarm: LogprobPhaseTrap, EDEN, EntropyLoopGuard, DeltaResiduePruner, InterferometricTTCEngine */
struct EntropyTrapResult {
    double shannon_entropy_bits = 0.0;
    bool   fork_triggered = false;
    int    fork_branches = 1;
};

class LogprobPhaseTrap {
public:
    explicit LogprobPhaseTrap(double threshold_bits = 1.6) noexcept
        : threshold_bits_(threshold_bits) {}

    EntropyTrapResult evaluate(const std::vector<double>& token_logprobs,
                               bool is_substantive_code_line = true) const;

private:
    double threshold_bits_ = 1.6;
};

struct EdenBranchResult {
    double shannon_entropy_bits = 0.0;
    double normalized_entropy = 0.0;
    int    branch_width = 1; // B_t = max(1, floor(B_max * H_t))
    bool   fork_triggered = false;
};

int eden_branch_width(double h_t, int b_max = 4) noexcept;
EdenBranchResult evaluate_eden_branching(const std::vector<double>& token_logprobs,
                                         int b_max = 4,
                                         double threshold_bits = 1.6,
                                         bool is_substantive_code_line = true);

class EntropyLoopGuard {
public:
    explicit EntropyLoopGuard(size_t window_chars = 512,
                              size_t min_pattern_len = 12,
                              size_t max_repeats = 4) noexcept;

    bool ingest(std::string_view chunk);
    bool loop_detected() const noexcept { return loop_detected_; }
    const std::string& repeated_pattern() const noexcept { return repeated_pattern_; }
    void reset() noexcept;

private:
    size_t      window_chars_ = 512;
    size_t      min_pattern_len_ = 12;
    size_t      max_repeats_ = 4;
    std::string window_;
    bool        loop_detected_ = false;
    std::string repeated_pattern_;
};

struct DiffHunk {
    std::string file_path;
    int         start_line = 0;
    int         end_line = 0;
    std::string content;
};

class DeltaResiduePruner {
public:
    static std::vector<DiffHunk> prune(const std::vector<DiffHunk>& hunks,
                                       const std::string& target_file,
                                       int allowed_start_line,
                                       int allowed_end_line);
};

struct CandidatePatch {
    std::string id;
    std::string code;
    bool        compiles = false;
    bool        tests_pass = false;
    double      prm_score = 0.0;
    double      mutation_kill_rate = 0.0;

    /* `prm_score` is a process-reward-model score. It is a MEASUREMENT only
     * when prm_measured is true; otherwise it is a MODEL prior (or absent) and
     * prm_state types which: "MEASURED", "MODEL:<source>(prior=<v>)" or
     * "NODATA:<reason>". The defaults can never read as measured, and a
     * consumer that weights prm_score must gate on prm_measured.
     * Declared last so positional aggregate initialization of the older
     * fields keeps its meaning. */
    bool        prm_measured = false;
    std::string prm_state = "NODATA:unset";
};

struct TtcSelection {
    bool        found = false;
    std::string winning_id;
    double      winning_score = 0.0;
    std::string merged_code;
    std::string winning_state; // PRM provenance of the winner (see CandidatePatch::prm_state)
};

class InterferometricTTCEngine {
public:
    static TtcSelection select_best(const std::vector<CandidatePatch>& candidates);
};

/* AdaEdit Format Selector.
 *
 * Legacy mode (<300 tokens -> WHOLE_UNIT_REWRITE; >=300 -> AST_BLOCK_DIFF) is
 * kept ONLY when no DispatchContract is supplied. With a contract the choice
 * follows the model's calibrated hole width and capability-derived edit mode,
 * so the static 300-token threshold no longer decides. */
enum class AdaEditFormat : uint8_t {
    WHOLE_UNIT_REWRITE = 0,
    AST_BLOCK_DIFF = 1,
    AST_HOLE_MICRO_FILL = 2,
    ANCHORED_BLOCK_PATCH = 3,
    MULTI_FILE_CHANGESET = 4,
};

std::string_view ada_edit_format_name(AdaEditFormat fmt) noexcept;

struct AdaEditSelection {
    AdaEditFormat format = AdaEditFormat::WHOLE_UNIT_REWRITE;
    size_t        estimated_tokens = 0;
    /* The per-hole width this decision was made against: the model's
     * calibrated hole cap when a DispatchContract was supplied, the legacy
     * kThresholdTokens otherwise. 0 means "no cap resolved". */
    size_t        hole_cap_tokens = 0;
    /* ceil(estimated_tokens / hole_cap_tokens), at least 1. This is how many
     * AST holes the target must be decomposed into: a 450-token body with a
     * 180-token contract hole is 3 holes, with a 900-token hole it is 1, and
     * under the legacy 300-token threshold it is 2. */
    uint32_t      planned_holes = 1;
    std::string   reason;
};

struct AdaEditApplyResult {
    bool        ok = false;
    std::string patched_source;
    std::string error_code;
    std::string diagnostic;
};

class AdaEditSelector {
public:
    /* Legacy fallback for the no-contract overload only. Whenever a
     * DispatchContract is supplied the threshold is threshold_tokens(contract)
     * - the model's calibrated hole width - so a wider model is not held to a
     * 300-token constant. 0 = derive (see threshold_tokens). */
    static constexpr size_t kThresholdTokens = 300;
    static constexpr size_t kDeriveThresholdTokens = 0;

    /* Contract-derived threshold: the calibrated max hole width (1 when the
     * contract carries no hole cap). Monotone in max_hole_tokens: a contract
     * with a wider hole gets a wider whole-unit threshold. */
    static size_t threshold_tokens(const cyber::iso::DispatchContract& contract) noexcept {
        return contract.max_hole_tokens == 0 ? 1 : contract.max_hole_tokens;
    }

    static size_t estimate_tokens(std::string_view code) noexcept;

    /* Hole count for a target of `tokens` against a per-hole cap: ceil division,
     * clamped to at least 1. cap == 0 means "uncapped" -> 1. */
    static uint32_t plan_holes(size_t tokens, size_t cap) noexcept {
        if (cap == 0) return 1;
        const size_t holes = (tokens + cap - 1) / cap;
        return holes == 0 ? 1 : static_cast<uint32_t>(holes);
    }

    /* Legacy overload (no contract): the static threshold decides. */
    static AdaEditSelection select_format(std::string_view unit_code);

    /* Contract-aware overload: a target larger than the contract's calibrated
     * hole cap is decomposed into AST-hole micro-fills; a target that fits one
     * hole widens to the contract's capability-derived edit mode. */
    static AdaEditSelection select_format(std::string_view unit_code,
                                          const cyber::iso::DispatchContract& contract);

    static AdaEditApplyResult apply_block_diff(std::string_view source,
                                               std::string_view search_span,
                                               std::string_view replace_span);
};

/* ASTInterferometer::chimera_crossover() — Statement-role classification + CFG def-before-use */
enum class StmtRole : uint8_t {
    INIT = 0,
    GUARD = 1,
    LOOP = 2,
    COMPUTE = 3,
    RETURN = 4,
};

std::string_view stmt_role_name(StmtRole role) noexcept;

struct ClassifiedStatement {
    std::string              text;
    StmtRole                 role = StmtRole::COMPUTE;
    std::vector<std::string> defs;
    std::vector<std::string> uses;
    double                   score = 0.0;
    std::string              source_candidate_id;
};

struct ChimeraCrossoverResult {
    bool                             merged = false;
    std::string                      chimera_code;
    std::vector<ClassifiedStatement> selected_statements;
    std::vector<std::string>         contributing_candidates;
    std::string                      diagnostic;
};

class ASTInterferometer {
public:
    static StmtRole classify_statement(std::string_view stmt) noexcept;
    static std::vector<ClassifiedStatement> parse_statements(std::string_view body,
                                                             double candidate_score,
                                                             std::string_view candidate_id);
    static ChimeraCrossoverResult chimera_crossover(const std::vector<CandidatePatch>& candidates);
};

/* GrammarEvolutionEngine — Mutates GBNF/JSON grammar rules to ban observed failure tokens */
class GrammarEvolutionEngine {
public:
    explicit GrammarEvolutionEngine(std::string base_grammar = "");

    void ban_token(std::string_view token);
    void observe_failure(std::string_view error_output);

    const std::vector<std::string>& banned_tokens() const noexcept { return banned_tokens_; }
    size_t                          generation() const noexcept { return generation_; }
    std::string                     current_gbnf() const;
    std::string                     current_json_schema_constraints() const;

private:
    std::string              base_grammar_;
    std::vector<std::string> banned_tokens_;
    size_t                   generation_ = 0;
};

/* LEVI 90/10 CVT-MAP-Elites Router, VRAM KV-Cliff Guard, Quiet-Hours Guard, AIMD Governor */
struct VramAllocationRequest {
    std::string model_name;
    double      weights_mib = 0.0;
    double      kv_cache_mib = 0.0;
    double      overhead_mib = 256.0;
    bool        kv_quantized = true;
    int         gpu_layers_requested = 32;
    int         gpu_layers_total = 32;
};

struct VramGuardDecision {
    bool        allowed = false;
    std::string verdict; // "GREEN:RESIDENT" or "RED:VRAM_KV_SPILL"
    double      total_required_mib = 0.0;
    double      budget_mib = 8192.0;
};

class VramKvCliffGuard {
public:
    explicit VramKvCliffGuard(double vram_budget_mib = 8192.0,
                              double safety_reserve_mib = 384.0) noexcept
        : vram_budget_mib_(vram_budget_mib), safety_reserve_mib_(safety_reserve_mib) {}

    VramGuardDecision check(const VramAllocationRequest& req) const;

private:
    double vram_budget_mib_ = 8192.0;
    double safety_reserve_mib_ = 384.0;
};

class AimdGovernor {
public:
    AimdGovernor(int initial_concurrency = 8, int max_concurrency = 64) noexcept
        : concurrency_(initial_concurrency), max_concurrency_(max_concurrency) {}

    void on_success() noexcept;
    void on_rate_limit_429() noexcept;

    int concurrency() const noexcept { return concurrency_; }
    int clean_streak() const noexcept { return clean_streak_; }

private:
    int concurrency_ = 8;
    int max_concurrency_ = 64;
    int clean_streak_ = 0;
};

struct RouteCandidate {
    std::string route_id;
    bool        is_local_small = true;
    bool        requires_gpu = true;
    uint32_t    successes = 0;
    uint32_t    trials = 0;
};

struct RoutingContext {
    /* -1 / <0 are NODATA sentinels: is_quiet_or_hot() resolves them from the
     * live clock and hwmon rather than pretending it is "14:00, 62 C". */
    int      local_hour_24 = -1;         // 0..23; quiet hours 21:00-09:00
    double   gpu_temp_celsius = -1.0;    // >=76.0 triggers thermal guard
    int      stalled_cycles = 0;         // >= stall_threshold triggers 10% frontier escalation
    int      stall_threshold = 5;
    bool     structural_escalation = false;
    uint64_t cycle_index = 0;
};

struct RoutingDecision {
    std::string chosen_route_id;
    std::string lane; // "LOCAL_90" or "FRONTIER_10"
    double      wilson_lb = 0.0;
    bool        quiet_or_thermal_blocked_gpu = false;
    std::string reason;
};

double wilson_lower_bound(uint32_t successes, uint32_t trials, double z = 1.96) noexcept;

class LeviFleetRouter {
public:
    static bool is_quiet_or_hot(int local_hour_24, double gpu_temp_celsius) noexcept;
    static RoutingDecision route(const std::vector<RouteCandidate>& candidates,
                                 const RoutingContext& ctx);
};

/* ===================== Live provider discovery =========================
 *
 * Startup discovery is an ENRICHMENT, never a gate: a provider that cannot
 * be reached keeps its declared models/windows and the failure is a typed
 * NODATA the caller records.  No path here retries forever or throws.
 *
 * provider_https_get performs one GET through the verified transport
 * (TLS peer verified, the URL's own host is the allowlist, plaintext only to
 * loopback).  Headers are forwarded except transport-owned ones; an
 * Authorization value is never logged or returned.
 *
 * make_provider_http_client adapts that primitive to ProviderRegistry's
 * injected HttpClient so ProviderRegistry::discover_all() can run live.
 *
 * discover_provider_models runs discover_all() and additionally parses the
 * nested `limit.context` window some OpenAI-compatible surfaces publish
 * (opencode.ai returns {"data":[{"id":...,"limit":{"context":200000}}]}).
 * Per-model windows are merged into whatever discover_all already learned;
 * a model with no published window stays NODATA:window-unknown.
 * ====================================================================== */
bool provider_https_get(const std::string&                      url,
                        const std::map<std::string, std::string>& headers,
                        int*                                    status,
                        std::string*                            body,
                        std::string*                            err);

HttpClient make_provider_http_client();

bool discover_provider_models(ProviderRegistry& registry,
                              const HttpClient& http,
                              std::string*      err,
                              std::vector<WindowDiscovery>* report = nullptr);

/* ===================== G06 provider-pool runtime registry ==============
 *
 * "How many LLM call sites dispatch through ProviderPool" is a runtime fact,
 * never a grep over the source tree: a source-level count cannot tell a live
 * call site from a comment, a dead function or a test-only path.
 *
 * Every production call-site producer therefore registers ONE stable id with
 * this process-wide registry (idempotent, thread-safe). The ids are the
 * producers that are actually linked and reached in this process; a binary
 * that never reaches a producer registers nothing. registered_llm_site_count()
 * is what the G06 provider.json producer reports.
 *
 * sibling_retry_verified() is evidence, not configuration: it becomes true
 * only after ProviderPool observed a FAILED attempt on one provider followed
 * by a SUCCESSFUL retry on a different model of the SAME provider. A
 * cross-provider failover or a first-try success never sets it.
 *
 * ProviderPool lives in provider_pool.hpp; the accessors are declared here
 * because this header is the shared fleet surface. They are process-global
 * (one registry per process), matching the pool's own process-wide role.
 * ====================================================================== */
struct ProviderPoolRuntime {
    /* Registers the stable id of one LLM call-site producer that dispatches
     * through ProviderPool. Empty ids are ignored; repeats are idempotent. */
    static void register_llm_site(std::string_view site_id);

    /* Distinct registered site ids, sorted. */
    static std::vector<std::string> registered_llm_sites();

    /* registered_llm_sites().size(). */
    static size_t registered_llm_site_count();

    /* True only after a real sibling retry was exercised in this process
     * (see the contract above). */
    static bool sibling_retry_verified();

    /* Records the evidence behind sibling_retry_verified(). Called by
     * ProviderPool; exposed so an embedder can forward an equivalent
     * observation it made itself. */
    static void note_sibling_retry();

    /* Test isolation: forget every registration and the retry evidence. */
    static void reset_for_test();
};

/* Normalises a model reply that is exactly one outer Markdown fenced block
 * (``` ... ``` or ```json/lang ... ```) around JSON. The input is trimmed of
 * leading/trailing whitespace for inspection. If and ONLY if the entire
 * trimmed reply is one fenced block -- opening fence on the first line, a
 * matching closing ``` on its own final line, no non-whitespace before the
 * opening or after the closing, and no fence line inside the body -- the
 * trimmed inner block is returned. Otherwise an unchanged copy of the original
 * string is returned. CRLF line endings and info strings are handled. Prose
 * mixed with a fence, multiple fences, and arbitrary JSON embedded in prose are
 * never extracted. */
std::string strip_single_json_fence(std::string_view content);

} // namespace cyber::fleet
