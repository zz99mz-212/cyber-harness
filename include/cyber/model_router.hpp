#pragma once

#include "cyber/provider_registry.hpp"
#include "cyber/subq_client.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/*
 * Model router - deterministic provider/model selection for one request.
 *
 * The harness drives the model: the router is a pure scoring function over a
 * declarative provider table (config/providers.toml) plus optional observed
 * cost from the dispatch ledger.  It never calls a provider and never reads a
 * key.
 *
 * A provider is a candidate only when it is enabled, its lease is unexpired
 * and its context window can hold the request.  A window of 0 is
 * NODATA:window-unknown and cannot prove that it fits a non-empty request, so
 * it is skipped rather than guessed.  Scoring is:
 *
 *   score = priority
 *         + task-class affinity          (documented table, see .cpp)
 *         + goal-kind affinity           (documented table, see .cpp)
 *         + context headroom             (0..10, more room is better)
 *         + tool-surface affinity        (openai_compatible / subq only)
 *         - observed cost penalty        (0..15, only when a ledger supplied)
 *
 * Ties break deterministically: score desc, priority desc, provider name asc,
 * model id asc.  When no provider fits, the choice is the typed absence
 * NODATA:no-provider-fits:<tokens> - never a fallback to a too-small model.
 */

namespace cyber::control {

class DispatchLedger;
} // namespace cyber::control

namespace cyber::fleet {
class ProviderRegistry;
class CapabilityMatrix;
class ModelPortfolio;
} // namespace cyber::fleet

namespace cyber::tune {
class ModelTuner;
} // namespace cyber::tune

namespace cyber::control {

struct RouteRequest {
    std::string goal_kind;
    std::string task_class;
    std::string target;
    uint64_t    context_tokens = 0;
    bool        needs_tools    = false;
    /* Capability requirements beyond tools. Unknown capabilities are never
     * assumed present: they are annotated (or excluded, per policy) with a
     * typed NODATA reason. */
    bool        needs_streaming     = false;
    bool        needs_json_mode     = false;
    bool        needs_system_prompt = false;
    /* Generic requirement names: "tools", "streaming", "json_mode",
     * "system_prompt", "reasoning", "reasoning:<effort>",
     * "locality:local", "locality:cloud", "context", "logit_contrast",
     * "zdr_compliant". */
    std::vector<std::string> required_capabilities;
    /* Hard ZDR/privacy gates (Plan 36): when true, non-local and non-ZDR
     * endpoints are hard-excluded instead of only receiving a soft score penalty. */
    bool                     privacy_strict = false;
    bool                     require_zdr    = false;
    /* Structural data class ("public", "internal", "confidential",
     * "restricted", ...). Restricted classes are fail-closed under the ZDR
     * privacy gate even when privacy_strict/require_zdr are false. */
    std::string              data_class;
    /* Explicit escalation control (Plan 36 §3, arXiv:2610.07354). Defaults
     * are the cut-wire: no escalation is evaluated and provider selection is
     * unchanged. When requested, rights are default-deny if rights_enforced,
     * a restricted class is re-checked against the chosen provider, and the
     * outcome is recorded on the choice and in the routing receipt. */
    bool                     escalation_requested       = false;
    uint32_t                 escalation_level           = 0;
    uint32_t                 escalation_max_level       = 1;
    bool                     escalation_verifier_failed = false;
    double                   escalation_confidence      = 1.0;
    double                   escalation_threshold       = 0.5;
    double                   task_difficulty             = 0.0;
    double                   escalation_difficulty_margin = 0.0;
    /* Rights allowlist. rights_enforced=false is the cut-wire; true means
     * default-deny: an empty allowlist denies every provider. */
    bool                     rights_enforced            = false;
    std::vector<std::string> rights_allowed_providers;
    /* Untrusted content attached to the request (e.g. user text, file snippet,
     * tool output). Structural router guardrails (arXiv:2601.21380) guarantee
     * this field can NEVER influence provider/model selection or policy flags. */
    std::string              untrusted_payload;
    /* Optional hyperflare hierarchical depth index for calibration lookup. */
    uint32_t                 reasoning_depth = 0;
    /* The judgment to ask when task_class maps to a decision task
     * (classify/summar/extract). Empty is a typed refusal, never a guess. */
    std::string              decision_question;
    cyber::fleet::DecisionOptions decision_options{};
    /* Hybrid sleep-gated routing inputs (Plan 43 REQ-43-10/11). Defaults are
     * the cut-wire: no verifier history, no hop pressure, interactive. */
    bool        prev_verifier_ran     = false;
    bool        prev_verifier_passed  = false;
    uint32_t    hop_count             = 0;
    uint32_t    sheaf_h1_obstructions = 0;
    bool        is_interactive       = true;
    /* P2-H5 optional trusted observable prompt-feature vector for the opt-in
     * homeostatic route seam (max 16 values; never derived from
     * untrusted_payload). Default empty => seam uses family priors unchanged. */
    std::vector<double> prompt_features;
    double      remaining_time_budget_ms = -1.0;
};

/* Report emitted by deterministic structural router guardrails (arXiv:2601.21380). */
struct RouteGuardrailReport {
    bool                     sanitized = false;
    std::vector<std::string> flags;
};

/* Strips control characters and neutralizes embedded routing-override markers
 * from untrusted request fields, validating task_class / goal_kind against a
 * strict ASCII identifier allowlist. */
RouteRequest sanitize_route_request(const RouteRequest& raw,
                                    RouteGuardrailReport* report = nullptr);

/* ===================== Hyperflare hierarchical calibration ============= */

struct CalibrationBucket {
    double      ewma_mean  = 0.0;
    double      ewma_var   = 0.0;
    uint64_t    samples    = 0;
    bool        initialized = false;

    void observe(double value, double alpha = 0.2) noexcept;
    double hoeffding_margin(double delta = 0.05, double value_range = 1.0) const noexcept;
    double lower_confidence_bound(double delta = 0.05, double value_range = 1.0) const noexcept;
};

struct DepthCalibration {
    uint32_t          depth = 0;
    CalibrationBucket bucket;
};

struct RequestCalibration {
    std::string       task_class;
    CalibrationBucket bucket;
};

struct HyperflareEstimate {
    double   blended_ewma    = 0.0;
    double   hoeffding_margin = 1.0;
    double   lcb             = 0.0;
    uint64_t depth_samples   = 0;
    uint64_t request_samples = 0;
    bool     has_data        = false;
};

class HyperflareCalibrator {
public:
    void observe(std::string_view task_class, uint32_t depth, double value,
                 double alpha = 0.2);
    HyperflareEstimate estimate(std::string_view task_class, uint32_t depth,
                                double delta = 0.05, double value_range = 1.0) const;
    const DepthCalibration* depth_bucket(uint32_t depth) const noexcept;
    const RequestCalibration* request_bucket(std::string_view task_class) const noexcept;

private:
    std::map<uint32_t, DepthCalibration>      by_depth_;
    std::map<std::string, RequestCalibration> by_request_;
};

/* One model removed from ranking by a capability requirement, with the typed
 * reason ("NODATA:capability-absent:<cap>" or
 * "NODATA:capability-unknown:<cap>"). */
struct RouteExclusion {
    std::string provider;
    std::string model;
    std::string reason;
};

/* How the router breaks a capability tie between a local and a cloud model.
 * None is the cut-wire: ranking is byte-identical to the pre-policy router. */
enum class LocalityPolicyMode { None, Cost, Privacy, Latency };

struct LocalityPolicy {
    LocalityPolicyMode mode = LocalityPolicyMode::None;
    /* Score deltas for privacy/latency. Ignored by Cost (which uses declared
     * cost) and None. */
    double local_bonus = 0.0;
    double cloud_bonus = 0.0;
    /* Cost mode: score -= cost_weight * (in + out $/Mtok). */
    double cost_weight = 1.0;
    /* "annotate" keeps a model whose capability is unknown but records the
     * typed NODATA in its reason; "exclude" drops it. A KNOWN-absent
     * capability is always excluded. */
    std::string unknown_policy = "annotate";
    /* Hard ZDR/privacy block gate: excludes non-local / non-ZDR endpoints
     * rather than only applying a soft local_bonus. */
    bool privacy_strict = false;
    bool require_zdr    = false;
};

struct RouteChoice {
    std::string provider;
    std::string model;
    double      score  = 0.0;
    std::string reason;

    /* A decision receipt is attached ONLY to the model that answered the
     * decision call. It is never a verdict unless DecisionResult::firm().
     * A fallback row has has_decision == false and carries the typed reason
     * in `reason` instead. */
    bool                    has_decision = false;
    cyber::fleet::DecisionResult decision;

    /* Plan 36 escalation control: "allow" | "escalate" once evaluated, empty
     * when the request did not ask for escalation. A denied escalation has no
     * row (the typed refusal is returned instead). */
    std::string escalation_action;
    std::string escalation_reason;

    /* False for a typed absence (empty provider). */
    bool ok() const { return !provider.empty(); }
};

/* One routing-decision receipt (Plan 36 §6 routing_receipts row). The router
 * builds it from signed task metadata + matrix rows only; no untrusted payload
 * is included. */
struct RoutingReceipt {
    std::string           task_sha256;
    std::string           data_class;
    std::string           chosen_provider;
    std::string           chosen_model;
    std::string           gates_json;
    std::string           exclusions_json;
    uint64_t              est_tokens = 0;
    std::optional<double> est_cost_usd;
    bool                  stream_terminal_seen = false;
    std::string           finish_reason;
    int64_t               ts_epoch_s = 0;
    std::string           payload_json;
    std::string           receipt_sha256;
};

/* Injectable sink for routing receipts (tests inject a fake; production can
 * call set_routing_receipt_wal_path() to append into the frontier WAL's
 * routing_receipts table). A receipt is emitted for every rank()/choose()
 * call when a sink is installed, and never changes the ranking. */
using RoutingReceiptSink =
    std::function<bool(const RoutingReceipt& receipt, std::string* err)>;

/* Injected decision transport. Production wires it to
 * SubqClient::decide(); tests install a mock. The router never constructs a
 * client and never reads a key. An empty function means "no decision
 * capability", which is typed NODATA - not a silent Savant answer. */
using DecisionFn = std::function<cyber::fleet::DecisionResult(
    std::string_view question, const cyber::fleet::DecisionOptions& options)>;

class ModelRouter {
public:
    ModelRouter();
    ~ModelRouter();
    ModelRouter(const ModelRouter&)            = delete;
    ModelRouter& operator=(const ModelRouter&) = delete;
    ModelRouter(ModelRouter&&) noexcept;
    ModelRouter& operator=(ModelRouter&&) noexcept;

    /* Loads the provider table (TOML subset, same parser as the fleet
     * registry).  On failure err carries a typed reason. */
    bool load(const std::string& provider_config, std::string& err);

    bool loaded() const;
    std::size_t provider_count() const;

    /* Replaces the router's provider table with the registry's CURRENT specs.
     * Use after live discovery changed model ids or windows, so ranking sees
     * reality without re-reading the config file. */
    void refresh_from(const cyber::fleet::ProviderRegistry& registry);

    /* Reference time for lease checks.  0 (default) means the wall clock.
     * Tests set a fixed instant for determinism. */
    void set_now(int64_t epoch_s);
    int64_t now() const;

    /* Non-owning optional cost source.  Must outlive the router. */
    void set_dispatch_ledger(const DispatchLedger* ledger);

    /* Runtime-unavailable provider (a real call failed): excluded from
     * ranking until the router is refreshed. */
    void mark_unavailable(const std::string& provider);

    /* Non-owning adaptive tuner (cooldowns, success rate, latency).  Must
     * outlive the router.  nullptr detaches. */
    void set_model_tuner(const cyber::tune::ModelTuner* tuner);

    /* Optional non-owning model portfolio (operator catalog + live
     * observations). Must outlive the router. nullptr detaches and restores
     * the byte-identical static ranking. When attached AND loaded it ranks
     * fitting models inside each provider per request task_class; decision
     * tasks keep the existing decision-gate pick. A portfolio whose catalog
     * failed to load is disabled and the router falls back to static picks. */
    void set_model_portfolio(const cyber::fleet::ModelPortfolio* portfolio);

    /* Injected Snap decision transport (see DecisionFn). Empty detaches: a
     * decision task then falls back typed, never as if it had decided. */
    void set_decision_fn(DecisionFn fn);

    /* Documented task-class model hint for a task class, or empty when the
     * class has no model-specific affinity. Used by the pool so an explicit
     * preferred model never overrides a task-class-pinned model. */
    std::string task_model_hint(std::string_view task_class) const;

    /* Best choice, or a typed NODATA choice when nothing fits. */
    RouteChoice choose(const RouteRequest& request) const;

    /* Every fitting candidate, best first (same order and scores as
     * choose()).  Empty when nothing fits. When excluded is non-null it
     * receives every model dropped by a capability requirement, with its
     * typed reason. */
    std::vector<RouteChoice> rank(const RouteRequest& request,
                                  std::vector<RouteExclusion>* excluded = nullptr) const;

    /* The capability matrix the router ranks against (built from the loaded
     * provider table; refresh_from() rebuilds it). */
    const cyber::fleet::CapabilityMatrix& capability_matrix() const;
    void set_capability_matrix(const cyber::fleet::CapabilityMatrix& matrix);

    /* Locality tie-break policy. None is the cut-wire default. */
    LocalityPolicy locality_policy() const;
    void set_locality_policy(const LocalityPolicy& policy);

    /* Non-owning optional hyperflare hierarchical calibrator. */
    void set_hyperflare_calibrator(const HyperflareCalibrator* calibrator);

    /* Opt-in WAL mirroring of routing receipts into the companion frontier DB
     * (routing_receipts table). Empty path detaches. The router opens its own
     * FrontierWalStore; a failure to open leaves the sink detached and
     * routing_receipt_open_error() reports the typed reason. */
    void set_routing_receipt_wal_path(const std::string& frontier_db_path);
    void set_routing_receipt_sink(RoutingReceiptSink sink);
    std::string routing_receipt_open_error() const;

    /* LIDAR behavioral drift (Plan 36 §4). A drifted (provider, model) row
     * emits RED:provider-model-drift and is excluded with
     * NODATA:model-replaced-unverified until re-probed and cleared. */
    void apply_lidar_check(const std::string& provider, const std::string& model,
                           const cyber::fleet::LidarCheckResult& result);
    void mark_lidar_drift(const std::string& provider, const std::string& model,
                          const std::string& reason = "RED:provider-model-drift");
    void clear_lidar_drift(const std::string& provider = std::string(),
                           const std::string& model = std::string());
    bool lidar_drift_detected(const std::string& provider,
                              const std::string& model) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;

    /* rank() with the sleep-zone filter optionally suspended for the
     * quiet-hours dev-mode override. The public rank() always passes false,
     * so default ranking is unchanged. */
    std::vector<RouteChoice> rank_impl(const RouteRequest& request,
                                       std::vector<RouteExclusion>* excluded,
                                       bool allow_local_in_sleep_zone) const;
};

} // namespace cyber::control
