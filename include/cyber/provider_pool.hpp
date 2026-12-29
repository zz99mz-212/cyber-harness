#pragma once

#include "cyber/model_router.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/subq_client.hpp" /* SubqUsage presence flags, SubqFinishReason */
#include "cyber/tunables.hpp"
#include "cyber/universal_ir.hpp" /* cyber::iso::UToolSchema (U-Tool-IR) */

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

/* ===================== Multi-provider dispatch pool ===================
 *
 * Uses every provider concurrently instead of picking one per request. Each
 * dispatch is ranked by ModelRouter (context fit, task affinity, optional
 * ledger cost); the pool then assigns it to the best-ranked provider/model
 * that is alive and has free capacity, so a saturated top choice does not
 * stop work that can be served elsewhere.
 *
 * Concurrency is dynamic, keyed per (provider, model):
 *
 *   - Every model starts from a tunable (pool.<provider>.<model>.max_concurrency,
 *     bounds [1,64]) and adapts with AIMD while the run proceeds: a successful
 *     low-latency dispatch adds 1 (up to the bound); a 429/rate-limit, timeout,
 *     OOM or error halves it (floor 1). EWMA latency and success rate are kept
 *     per model. Adapted values are written back to the registry and, when a
 *     tunables path is configured, persisted as TSV so they survive restarts.
 *   - A provider-level ceiling (pool.<provider>.max_concurrency, seeded from
 *     PoolLimits::max_concurrent_per_provider) bounds the sum over its models;
 *     PoolLimits::max_total bounds the whole run.
 *   - A provider marked unavailable (hard error) is excluded from selection,
 *     but its models' adapted values are retained.
 *
 * Start limit per model (documented rule):
 *   base from the provider context window:  >=1M -> 4, >=256k -> 3,
 *     >=32k -> 2, else 1;
 *   size-class adjustment from a "<n>b" parameter token in the model id:
 *     <=4B -> +1, >=9B -> -1, >=30B -> -2, unknown -> 0;
 *   clamped to [1,64] and to the provider ceiling.  So a small 4B model
 *   starts higher than a 9B one on the same provider.
 *
 * Results are ordered by dispatch id. A rejected dispatch (any non-ok result)
 * is RETRIED on a different (provider, model) choice: each choice is tried at
 * most once per dispatch, and the retry keeps going while another ranked
 * choice is viable, so the work is not lost to one refusing or rate-limited
 * model. Exhausting every choice ends as NODATA:all-models-failed with the
 * full attempt log in the result. The ranking receipt is deterministic
 * given a fixed executor: it records each dispatch's ranked choices plus,
 * per model, start/final limit, signals and EWMA latency.
 * ===================================================================== */

namespace cyber::fleet {

/* ===================== Speculative decoding seam (SYN-06) ===============
 *
 * Plan 30 REQ-30-50. Speculative decoding is OPT-IN per dispatch and OFF by
 * default, so every existing caller keeps today's path exactly:
 *
 *   - SpeculativeConfig rides on PoolDispatch. enabled=false (or no drafter /
 *     draft_k=0) means no speculation: the dispatch is decoded target-only and
 *     the result's SpeculativeReport says so with a typed reason. The pool
 *     never silently pretends speculation ran.
 *   - dispatch_speculative() reuses the ranking / retry / capacity / AIMD
 *     machinery of dispatch_all() but executes each attempt at the TOKEN
 *     level through the speculative library: the drafter proposes draft_k
 *     tokens, the target verifies the whole window in one call, and only the
 *     longest target-equal prefix is accepted. The emitted stream is
 *     therefore identical to target-only decoding.
 *   - The collapse retire gate is the library's own. Once acceptance is
 *     measured below the speedup breakeven the drafter stops being called and
 *     the dispatch finishes target-only; SpeculativeReport::retired is the
 *     library's exact verdict (SpecResult::retired), not a re-derivation.
 *     Retirement is scoped to the dispatch - one task-class instance - and the
 *     report carries that task class so the verdict is attributable. With
 *     SpeculativeConfig::sticky_retire the collapse is remembered per task
 *     class on this pool, so a later dispatch of the same class falls straight
 *     back to target-only with the same typed reason.
 * ===================================================================== */

/* Opt-in speculative configuration for one dispatch. */
struct SpeculativeConfig {
    bool        enabled = false;
    std::string drafter_provider;
    std::string drafter_model;
    /* Draft window: proposals per round. 0 = no speculation. */
    uint32_t    draft_k = 0;
    /* Keep the collapse retire gate armed (default). false keeps drafting even
     * after acceptance collapses; it changes no output token and exists so a
     * test can show the gate is what stops the drafter. */
    bool        retire_on_collapse = true;
    /* Remember a collapse per task class: later dispatches of the same class
     * on this pool skip the drafter with "NODATA:speculative-retired" instead
     * of re-measuring it. Opt-in (default off) because a caller may prefer to
     * re-probe a class with a different drafter or prompt. */
    bool        sticky_retire = false;
};

struct PoolDispatch {
    std::string id;
    std::string task_class;
    std::string prompt_sha;
    uint64_t    context_tokens = 0;
    bool        needs_tools    = false;
    /* Constrained-decoding grammar (GBNF text) forwarded to every LlmCall
     * this dispatch makes. Empty = unconstrained. See LlmCall in
     * provider_transport.hpp for where each provider kind enforces it. */
    std::string json_schema_grammar;

    /* Optional explicit operator/affinity model. The pool still owns ranking
     * and every gate (context fit, capabilities, privacy/ZDR, hybrid/LEVI,
     * cross-model exclusion, U17 rung, sleep zone); this only moves a matching
     * model to the front of the choices that survived all of them. Empty is
     * the cut-wire: ranking is unchanged. */
    std::string preferred_model;
    /* Strict model override (escalated work): after every routing gate the
     * preferred model is the only surviving choice. Unlike preferred_model it
     * overrides a task-class model affinity; if the model is unavailable or
     * does not fit the dispatch fails with a typed NODATA instead of silently
     * falling back to the original model. */
    bool strict_preferred_model = false;

    /* The judgment to ask when this dispatch is a decision task, forwarded to
     * the router. Empty is a typed refusal there, never a guess. */
    std::string              decision_question;
    DecisionOptions          decision_options{};

    /* ===================== Router policy request surface ==================
     * Forwarded verbatim to the ModelRouter RouteRequest. Defaults are the
     * cut-wire, so existing callers keep today's routing byte-for-byte.
     * data_class carries structural privacy labels (e.g. "public",
     * "internal", "restricted", "UnknownQuarantine"); a quarantine class
     * forbids cloud egress once hybrid routing is enforced. The hybrid
     * verifier/depth fields drive the verifier-gated escalation path.
     * ==================================================================== */
    std::string data_class;
    bool        privacy_strict         = false;
    bool        require_zdr            = false;
    bool        prev_verifier_ran      = false;
    bool        prev_verifier_passed   = false;
    uint32_t    hop_count              = 0;
    uint32_t    sheaf_h1_obstructions  = 0;
    bool        is_interactive         = true;

    /* ===================== Transport request surface =====================
     *
     * These ride on the dispatch so a production dispatch can populate them
     * for the dialects that consume them. They are forwarded VERBATIM to
     * every LlmCall this dispatch makes (every attempt, every provider) by
     * apply_dispatch_request() below; the transport - not the pool - decides
     * what the assigned provider's DECLARED dialect supports. Empty means the
     * field is omitted entirely, never sent as an empty value.
     * ==================================================================== */

    /* Declared tool surface (U-Tool-IR). Anthropic lowers it to
     * `tools:[{name,input_schema}]`, Gemini to
     * `tools:[{functionDeclarations}]`; a dialect with no native tool channel
     * never receives it on the wire. Empty omits the tools field. */
    std::vector<cyber::iso::UToolSchema> tools;

    /* Optional JSON Schema for structured output. Gemini carries it as
     * generationConfig.responseSchema (+ responseMimeType); Anthropic has no
     * schema field and validates harness-side. Empty omits the schema pair. */
    std::string response_schema_json;

    /* Optional requested reasoning effort (low|medium|high|max). The
     * transport resolves it against the assigned provider's DECLARED
     * capability: honoured only when support was declared and the effort is
     * in the allowed set, otherwise the call is REFUSED with
     * NODATA:reasoning-effort-unsupported:<effort> - never silently clipped or
     * put on the wire. Empty keeps the provider's declared default. */
    std::string reasoning_effort;

    /* Optional caller-requested completion token ceiling. 0 means the
     * transport derives its governed bound from the model window; a positive
     * value is honored (clamped by the provider client to its effective
     * bound) so a synthesis/repair turn cannot ramble to the whole window. */
    int         max_tokens = 0;

    /* Optional provider pin for fan-out producers (for example the ideation
     * proposer's one-dispatch-per-provider sweep). When set, the pool keeps
     * only that provider's choices for this dispatch instead of re-routing
     * every sweep slot onto the primary provider; sibling models of the same
     * provider remain fallback choices. Empty keeps normal ranked routing. */
    std::string preferred_provider;

    /* Speculative decoding for this dispatch (Plan 30 REQ-30-50). Default
     * OFF: the dispatch follows the legacy target-only path. */
    SpeculativeConfig speculative;

    /* A dispatch that declares a tool surface needs tools even when the
     * caller did not set the flag: routing and the transport call must never
     * be told "no tools" while tools are carried. */
    bool wants_tools() const noexcept { return needs_tools || !tools.empty(); }
};

/* Applies every request field a dispatch carries to a transport call with the
 * same member names - cyber::fleet::LlmCall in provider_transport.hpp. It is a
 * template so this header stays independent of the transport header (which
 * itself includes this one):
 *
 *   LlmCall call;
 *   call.spec   = spec;      // the ASSIGNED provider's declared spec
 *   call.model  = model;
 *   call.messages = messages;
 *   apply_dispatch_request(dispatch, call);
 *
 * Needs tools is the union of the explicit flag and a non-empty declared tool
 * surface, so a tools-carrying dispatch is never advertised as tool-free. */
template <typename Call>
void apply_dispatch_request(const PoolDispatch& dispatch, Call& call) {
    call.task_class           = dispatch.task_class;
    call.context_tokens       = dispatch.context_tokens;
    call.needs_tools          = dispatch.wants_tools();
    call.json_schema_grammar  = dispatch.json_schema_grammar;
    call.tools                = dispatch.tools;
    call.response_schema_json = dispatch.response_schema_json;
    call.reasoning_effort     = dispatch.reasoning_effort;
    call.max_tokens           = dispatch.max_tokens;
    /* Plan 36 privacy propagation: the structural data class and a strict
     * retention request must reach the transport egress gate, not only the
     * router. privacy_strict is a hard-gate request, so it also demands
     * zero retention at egress. */
    call.data_class             = dispatch.data_class;
    call.require_zero_retention = dispatch.require_zdr || dispatch.privacy_strict;
}

/* Speculative accounting for one dispatch. Defaults describe the legacy
 * target-only path (nothing was speculated). reason is typed:
 *   "NODATA:speculative-disabled"    config off, no drafter, or draft_k == 0
 *   "NODATA:drafter-failed:<detail>"  the drafter refused/errored; fell back
 *   "NODATA:speculative-retired"     the collapse gate retired the drafter
 *   "MODEL:speculative-accepted"     speculation ran and stayed active
 * target_calls are actual target invocations; baseline_target_calls is what
 * plain greedy target decoding needs for the same stream (one call per
 * emitted token). No counter is an estimate. */
struct SpeculativeReport {
    bool        ran             = false;
    bool        retired         = false;
    /* The dispatch's task class: retirement is scoped to it. */
    std::string task_class;
    std::string reason          = "NODATA:speculative-disabled";
    size_t      draft_proposed  = 0;
    size_t      draft_accepted  = 0;
    /* proposed - accepted: the invariant accepted + rejected == proposed. */
    size_t      draft_rejected  = 0;
    size_t      target_calls    = 0;
    size_t      baseline_target_calls = 0;
    double      acceptance_rate = 0.0;
};

struct PoolResult {
    std::string id;
    std::string provider;
    std::string model;
    std::string output_sha;
    std::string reason;
    bool        ok         = false;
    uint64_t    elapsed_ms = 0;
    /* Every attempt made for this dispatch (a rejected task is retried on a
     * different provider/model). 0 when it was never executed. */
    size_t      attempts = 0;
    /* Deterministic record of each attempt: "provider/model:reason" joined by
     * ';'. The final provider/model/reason above are the last attempt's. */
    std::string attempt_log;
    /* Speculative accounting for this dispatch (SYN-06). Always present; the
     * legacy path leaves the documented defaults. */
    SpeculativeReport speculative;
    /* Reply metadata of the attempt that produced this result (the last
     * attempt, matching provider/model/reason): canonical finish reason (or a
     * typed NODATA token), its kind, and token usage with per-field presence
     * flags. Defaults are typed absence - never a fabricated "stop" or 0. A
     * pool that does not report them leaves the defaults, and a consumer must
     * print the typed absence instead of a zero. */
    std::string      finish_reason = "NODATA:finish-reason-not-reported";
    SubqFinishReason finish_kind   = SubqFinishReason::NotReported;
    SubqUsage        usage;
    /* Decision receipt (Snap gate). has_decision is true ONLY when the
     * dispatched answer is a firm decision. decision always carries the
     * receipt the router produced for this dispatch - a firm one, or the
     * escalated one that was deliberately NOT dispatched as a certain
     * answer - so an escalation is recorded instead of disappearing. */
    bool             has_decision = false;
    DecisionResult   decision;
};

/* One token counter as it must be printed: the measured value when the
 * provider reported the field (a genuinely measured 0 prints "0"), typed
 * absence otherwise. A non-zero value without its flag is still a
 * measurement - an absent field can only ever be 0 - so a legacy caller that
 * sets the value alone keeps its real count; 0 without a flag is never
 * presented as one. */
inline std::string format_token_counter(uint32_t value, bool reported) {
    if (reported || value != 0) return std::to_string(value);
    return "NODATA:not-reported";
}

/* Per-field counters for a diagnosis line, space-joined and in a fixed order:
 * "prompt_tokens=<v> content_tokens=<v> reasoning_tokens=<v>". Each field is
 * rendered independently, so one absent counter never hides a reported one. */
inline std::string format_usage_counters(const SubqUsage& usage) {
    return "prompt_tokens=" +
           format_token_counter(usage.prompt_tokens, usage.prompt_tokens_reported) +
           " content_tokens=" +
           format_token_counter(usage.completion_tokens, usage.completion_tokens_reported) +
           " reasoning_tokens=" +
           format_token_counter(usage.reasoning_tokens, usage.reasoning_tokens_reported);
}

/* provider/model are the assignment the pool made; the executor must not
 * pick a different one. A non-zero elapsed_ms reported by the executor is
 * kept (useful for deterministic fakes); otherwise the pool measures it. */
using PoolExecutor = std::function<PoolResult(const PoolDispatch&,
                                             const std::string& provider,
                                             const std::string& model)>;

/* One speculative attempt's assignment: the target the pool ranked plus the
 * configured drafter. */
struct SpeculativeCall {
    std::string provider;
    std::string model;
    std::string drafter_provider;
    std::string drafter_model;
};

/* Target: the assigned target model's greedy continuation for prefix. */
using SpecTargetFn = std::function<std::vector<uint32_t>(const SpeculativeCall&,
                                                         const std::vector<uint32_t>& prefix)>;

/* Draft: up to n proposals continuing prefix from the configured drafter. */
using SpecDraftFn = std::function<std::vector<uint32_t>(const SpeculativeCall&,
                                                       const std::vector<uint32_t>& prefix,
                                                       size_t n)>;

/* max_concurrent_per_provider seeds the provider-level ceiling (a sum bound
 * across that provider's models). max_total is the total in-flight cap (0 is
 * clamped to 1). tunables_path enables TSV load at construction and save
 * after a run. */
struct PoolLimits {
    std::map<std::string, size_t> max_concurrent_per_provider;
    size_t                       max_total     = 8;
    bool                         spread        = true;
    std::string                  tunables_path;
    /* Declared AIMD envelope for every model's adapted concurrency.  The
     * limit starts inside [aimd_min, aimd_max], an additive success step
     * never exceeds aimd_max and a multiplicative backoff never goes below
     * aimd_min.  Both are clamped to [1,64] (the registry tunable bounds). */
    size_t                       aimd_min      = 1;
    size_t                       aimd_max      = 64;
    /* Injectable local hour (0..23) for the sleep-zone filter; -1 keeps the
     * existing behaviour (the registry/clock decides).  22 proves the
     * 21:00-09:00 exclusion without touching the process clock. */
    int                          local_hour_override = -1;
};

/* ===================== E10 batch assignment seam ======================
 *
 * The deterministic planning half of Plan 31 E10 (CW_31_30): given a cost
 * per (task, slot) it returns a task -> slot assignment.  It is the exact
 * integer plan extracted from the log-domain unbalanced Sinkhorn-Knopp
 * solution in cyber::frontier (frontier_sinkhorn_conformal.hpp), so the
 * mathematics is not re-derived here.
 *
 * Contract:
 *   - cost[i][j] is finite for a feasible slot and +inf (or NaN) for a hard
 *     floor (context over budget, VRAM floor, rung-forbidden, ...).  A +inf
 *     slot is NEVER assigned to that task.
 *   - slot.capacity bounds how many tasks a slot holds.
 *   - a task whose every slot is +inf is shed, never forced onto a slot.
 *   - tasks are canonicalised by id and slots by (provider, model), so the
 *     assignment keyed by task id is identical across runs and invariant
 *     under input permutation.
 * ===================================================================== */

struct BatchSlot {
    std::string provider;
    std::string model;
    size_t      capacity = 1;
};

struct BatchTaskCost {
    std::string         id;
    std::vector<double> cost; /* one entry per slot, in the slots order */
};

struct BatchAssignment {
    std::string id;
    int         slot   = -1; /* index into the caller's slots vector, -1 = shed */
    std::string reason;      /* "MODEL:assigned" | "NODATA:capacity-shed" */
};

struct BatchPlan {
    std::vector<BatchAssignment> assignments; /* sorted by task id */
    size_t                       assigned      = 0;
    size_t                       shed          = 0;
    bool                         converged     = false;
    bool                         overflow_free = true;
    double                       primal_dual_gap = 0.0;
};

/* Plans a batch onto capacity-bounded slots.  Never assigns a +inf entry,
 * never exceeds a slot's capacity, and reports an infeasible task as
 * NODATA:capacity-shed. */
BatchPlan plan_batch_assignment(const std::vector<BatchTaskCost>& tasks,
                                const std::vector<BatchSlot>&     slots);

/* One row per (provider, model). */
struct ProviderStats {
    std::string provider;
    std::string model;
    size_t      start_limit = 0;
    size_t      final_limit = 0;
    size_t      successes   = 0;
    size_t      rate_limits = 0;
    size_t      timeouts    = 0;
    size_t      errors      = 0;
    size_t      oom         = 0;
    double      latency_ewma_ms   = 0.0;
    double      success_rate_ewma = 0.0;
};

class ProviderPool {
public:
    /* tunables defaults to the process harness_tunables(); tests inject their
     * own registry for isolation. */
    ProviderPool(ProviderRegistry& registry, cyber::control::ModelRouter& router,
                 PoolLimits limits, cyber::tune::TunableRegistry* tunables = nullptr);

    /* Runs every dispatch through executor with dynamic bounded concurrency
     * and returns one result per dispatch, ordered by dispatch id. Not
     * reentrant. */
    std::vector<PoolResult> dispatch_all(const std::vector<PoolDispatch>& dispatches,
                                         PoolExecutor                     executor);

    /* Same ranking / retry / capacity / AIMD machinery as dispatch_all(), but
     * each attempt is executed at the token level (SYN-06, REQ-30-50).
     *
     * prompt is the shared token prefix for the batch (this seam serves a
     * single prompt; a per-dispatch prompt can ride on PoolDispatch later
     * without touching the default path) and max_new bounds the emitted
     * tokens per dispatch.
     *
     * A dispatch with SpeculativeConfig::enabled and a configured drafter
     * decodes speculatively. Otherwise it is decoded target-only and
     * SpeculativeReport::reason is "NODATA:speculative-disabled". A drafter
     * refusal/error only stops drafting for that dispatch (target-only
     * completes it, the reason is "NODATA:drafter-failed:<detail>") and never
     * retires the provider.
     *
     * output_sha is the content identity of the emitted token stream (uint32
     * little-endian -> SHA-256), identical between the speculative and the
     * target-only path for the same output. Like PoolExecutor, target and
     * draft may be invoked concurrently for a batch and must be safe to call
     * from multiple workers. */
    std::vector<PoolResult> dispatch_speculative(const std::vector<PoolDispatch>& dispatches,
                                                 const std::vector<uint32_t>&     prompt,
                                                 size_t                          max_new,
                                                 SpecTargetFn                    target,
                                                 SpecDraftFn                     draft);

    /* Deterministic JSON: per dispatch (id order) the ranked choices, and per
     * model the start/final limit, signals and EWMA latency. No key, no
     * timing, no runtime scheduling decision. */
    std::string ranking_receipt() const;

    /* Adapted state per model, sorted by provider then model. */
    std::vector<ProviderStats> provider_stats() const;

private:
    struct Choice {
        std::string provider;
        std::string model;
        double      score = 0.0;
        /* The router's route reason for this row (fit/affinity/tune/cost and
         * any decision annotation). */
        std::string reason;
        /* Snap decision receipt. Only the row that answered the decision
         * call carries has_decision == true; the DecisionResult itself may
         * be a firm verdict or an escalation. A row with has_decision ==
         * true but !decision.firm() is never dispatched as a certain
         * answer. */
        bool            has_decision = false;
        DecisionResult  decision;
    };

    struct PlanEntry {
        PoolDispatch        dispatch;
        std::vector<Choice> choices;
        PoolResult          result;
        /* The decision receipt observed while ranking (firm or escalated),
         * retained even when its row is skipped, so the result can record
         * an escalation instead of silently serving ordinary chat. */
        bool                decision_seen = false;
        DecisionResult      decision;
        bool                assigned = false;
        /* Retry state: choices already attempted for THIS dispatch, in
         * attempt order, and their deterministic log. */
        std::vector<std::string> tried;
        std::string              attempt_log;
        size_t                   attempts = 0;
        /* Every attempt's own result, replayed in attempt order by the
         * deterministic AIMD adaptation (a failed attempt still teaches). */
        std::vector<PoolResult>  attempt_results;
    };

    struct Adaptation {
        std::string provider;
        std::string model;
        size_t      start_limit = 0;
        size_t      limit       = 0;
        size_t      successes   = 0;
        size_t      rate_limits = 0;
        size_t      timeouts    = 0;
        size_t      errors      = 0;
        size_t      oom         = 0;
        double      latency_ewma_ms   = 0.0;
        double      success_rate_ewma = 0.0;
        bool        latency_seen     = false;
        bool        success_seen     = false;
    };

    static std::string model_key(const std::string& provider, const std::string& model);
    static std::string provider_knob(const std::string& provider);
    static std::string model_knob(const std::string& provider, const std::string& model);
    static size_t      default_model_limit(const ProviderSpec& spec, const std::string& model);

    void declare_knobs();
    void ensure_choice_knob(const std::string& provider, const std::string& model);
    size_t ceiling_of(const std::string& provider) const;
    size_t limit_of(const std::string& key) const;
    void adapt_locked(const PlanEntry& entry);

    ProviderRegistry&            registry_;
    cyber::control::ModelRouter& router_;
    PoolLimits                   limits_;
    cyber::tune::TunableRegistry& tunables_;
    double                       low_latency_ms_ = 1000.0;

    mutable std::mutex        mutex_;
    std::condition_variable   cv_;

    std::vector<PlanEntry>             entries_;
    std::vector<size_t>               pending_;
    std::map<std::string, Adaptation>  adaptation_; /* "provider/model" */
    std::map<std::string, size_t>      provider_ceiling_;
    std::map<std::string, size_t>      in_flight_per_provider_;
    std::map<std::string, size_t>      in_flight_per_model_;
    std::map<std::string, std::string> dead_; /* provider -> failure reason */
    /* sticky_retire: task class -> collapse reason. Guarded by mutex_. */
    std::map<std::string, std::string> retired_task_classes_;
    size_t                            in_flight_total_ = 0;

    /* Deterministic adaptation replay: completions are applied in dispatch-id
     * order even when workers finish out of order. */
    std::vector<size_t> seq_order_;
    std::vector<char>   done_;
    size_t              next_seq_ = 0;
};

} // namespace cyber::fleet
