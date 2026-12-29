#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/* ===================== Provider registry ==============================
 *
 * The harness owns the session: it selects a provider from a declarative
 * registry (config/providers.toml), draws the authorized key from the
 * environment at call time, and keeps every session artifact (id, headers,
 * model) in the harness. No vendor SDK/client holds session state, and no key
 * is ever written to a file, a receipt or a log.
 *
 * A provider is a lease, not a permanent fact: it can be disabled, marked
 * unavailable at runtime, or expire (expires_iso8601). Selection is
 * deterministic and every skip is recorded in the receipt.
 * ===================================================================== */

namespace cyber::ctxm {
class LimitRegistry;
} // namespace cyber::ctxm

namespace cyber::fleet {

enum class ThinkingMaskPolicy { Unknown, Raw, AgeMask, ValueMask };
const char* thinking_mask_policy_name(ThinkingMaskPolicy policy) noexcept;
ThinkingMaskPolicy parse_thinking_mask_policy(std::string_view text) noexcept;

enum class EmbeddingBridgeTier {
    Unknown,
    TierAWhitebox,
    TierBGraybox,
    TierCBlackbox,
};
const char* embedding_bridge_tier_name(EmbeddingBridgeTier tier) noexcept;
EmbeddingBridgeTier parse_embedding_bridge_tier(std::string_view text) noexcept;

/* Prefix-cache divergence classification (arXiv:2609.04748): Q4_K_M quantization
 * introduces measurable KV prefix divergence across batch/chunk boundaries. */
enum class KvCacheDivergenceClass {
    Unknown,
    Stable,
    Q4KMDivergenceRisk,
    DynamicUnstable,
};
const char* kv_cache_divergence_class_name(KvCacheDivergenceClass cls) noexcept;
KvCacheDivergenceClass parse_kv_cache_divergence_class(std::string_view text) noexcept;
KvCacheDivergenceClass kv_cache_divergence_for_quant(std::string_view quant) noexcept;

/* 5-class HTTP 429 error taxonomy. */
enum class RateLimit429Class {
    RateLimitRpm,
    RateLimitTpm,
    QuotaExhausted,
    OverloadedTransient,
    Unknown429,
};
const char* rate_limit_429_class_name(RateLimit429Class cls) noexcept;

/* One capability declaration. Every field is optional: an absent key is
 * typed absence (NODATA), never a fabricated capability. The same shape is
 * used for provider-wide declarations and per-model overrides
 * (model_caps."<id>".<key>). */
struct CapabilityDecl {
    std::optional<bool>                     supports_tools;
    std::optional<bool>                     supports_streaming;
    std::optional<bool>                     supports_json_mode;
    std::optional<bool>                     supports_system_prompt;
    std::optional<std::vector<std::string>>  reasoning_efforts;
    /* "", "local" or "cloud". Empty leaves locality to the structural
     * classifier (kind/name/loopback), which may still answer Unknown. */
    std::string                             locality;
    std::optional<double>                   cost_per_mtok_in;
    std::optional<double>                   cost_per_mtok_out;
    std::optional<uint32_t>                 rpm;
    /* Plan 36 capability declarations (3-state optional; absence = NODATA). */
    std::optional<bool>                     logit_contrast;
    std::optional<bool>                     zdr_compliant;
    std::optional<KvCacheDivergenceClass>   kv_cache_divergence_class;
    std::optional<ThinkingMaskPolicy>       thinking_mask_policy;
    std::optional<EmbeddingBridgeTier>      embedding_bridge_tier;
};

/* One provider entry. kind is openai_compatible | lmstudio | subq. The key is
 * NOT stored: api_key_env names the environment variable to read at call
 * time. model_ids and headers are the operator's declared surface. */
struct ProviderSpec {
    std::string                        name;
    std::string                        kind;
    std::string                        base_url;
    std::string                        api_key_env;
    std::vector<std::string>           model_ids;
    /* Per-model context windows learned by discovery (model id -> tokens).
     * Empty until discover_all() runs; model_ids windows are never guessed. */
    std::map<std::string, uint64_t>     model_windows;
    /* Resident/loaded model id reported by discovery (LM Studio). When set,
     * context_window_tokens follows ITS window, never a larger idle model's
     * maximum. Empty means "no resident evidence". */
    std::string                        loaded_model;
    std::map<std::string, std::string>  headers;
    /* Declared capabilities (config). Absence is NODATA, never a default
     * true. Per-model entries override the provider-wide declaration. */
    CapabilityDecl                     caps;
    std::map<std::string, CapabilityDecl> model_caps;
    /* Probe evidence per model ("" is the provider-wide row): capability ->
     * token such as "http-200" or "NODATA:probe-inconclusive:rate-limit:http-429".
     * Empty until discover_capabilities() runs. */
    std::map<std::string, std::map<std::string, std::string>> model_evidence;
    /* Probe-discovered capabilities. They fill ONLY fields the operator left
     * undeclared: a declaration is never overwritten by a probe. */
    std::map<std::string, CapabilityDecl> model_probes;
    uint64_t                           context_window_tokens = 0;
    int                                priority = 0;
    bool                               enabled = true;
    /* Keep only zero-price models when the provider publishes pricing
     * metadata. Without pricing metadata every discovered model is kept and
     * the result is marked NODATA:free-tier-unknown. */
    bool                               free_only = false;
    /* Empty means "never expires". ISO-8601: YYYY-MM-DD or
     * YYYY-MM-DDTHH:MM:SS with optional Z / +/-HH:MM offset (UTC assumed when
     * no offset is given). An unparseable expiry fails closed (treated as
     * expired) and is reported as such. */
    std::string                        expires_iso8601;
};

/* True when expires_iso8601 is set and is in the past (or unparseable).
 * invalid is set when the string could not be parsed. now_epoch_s is the
 * reference time (0 means "use the wall clock"). */
bool provider_expired(const ProviderSpec& spec,
                      int64_t            now_epoch_s = 0,
                      bool*              invalid = nullptr);

/* Parses an ISO-8601 instant/date to Unix epoch seconds (UTC). Returns false
 * when the string is not a recognized form. */
bool parse_iso8601_epoch(std::string_view text, int64_t* out_epoch_s);

/* ===================== Runtime capability matrix =====================
 *
 * The harness must work identically against cloud and local models; the
 * difference between them is this matrix, not a code path. Every field is an
 * optional: a capability that was neither declared in config nor discovered
 * is typed absence (NODATA:capability-unknown:<cap>), never assumed true.
 *
 * The matrix is per (provider, model). The companion frontier WAL
 * (provider_capabilities KV table) is its authority; a deterministic JSON view
 * (provider_capabilities.json, schema id + head/version) is kept beside the
 * control DB for legacy readers and as a one-time import source. A reader
 * rejects a stale or foreign document instead of merging it.
 * ===================================================================== */

enum class ModelLocality { Unknown, Local, Cloud };
const char* model_locality_name(ModelLocality locality);

struct ModelCapabilities {
    std::string                                  provider;
    std::string                                  model;
    std::optional<uint64_t>                      context_window;
    std::optional<bool>                          supports_tools;
    std::optional<bool>                          supports_streaming;
    std::optional<bool>                          supports_json_mode;
    std::optional<std::vector<std::string>>       reasoning_efforts;
    std::optional<bool>                          supports_system_prompt;
    ModelLocality                                locality = ModelLocality::Unknown;
    std::optional<double>                        cost_per_mtok_in;
    std::optional<double>                        cost_per_mtok_out;
    std::optional<uint32_t>                      rpm;
    /* Plan 36 3-state capability fields (nullopt = NODATA unknown). */
    std::optional<bool>                          logit_contrast;
    std::optional<bool>                          zdr_compliant;
    std::optional<KvCacheDivergenceClass>        kv_cache_divergence_class;
    std::optional<ThinkingMaskPolicy>            thinking_mask_policy;
    std::optional<EmbeddingBridgeTier>           embedding_bridge_tier;
    /* Evidence behind a probed capability (capability -> token). A capability
     * with no value but a NODATA token reports that token from state(), so an
     * inconclusive probe stays typed absence instead of becoming "false". */
    std::map<std::string, std::string>            evidence;

    /* "true"/"false" for a known boolean, a typed value for a known scalar,
     * else NODATA:capability-unknown:<capability>. Never a guess. */
    std::string state(std::string_view capability) const;

    /* True only when `requirement` is known to be satisfied. On false,
     * *reason is NODATA:capability-absent:<cap> (known not to hold) or
     * NODATA:capability-unknown:<cap> (no evidence either way). */
    bool satisfies(std::string_view requirement, std::string* reason) const;

    /* Sorted names of every capability that is still typed absence. */
    std::vector<std::string> unknown_capabilities() const;
};

class CapabilityMatrix {
public:
    static constexpr std::string_view kSchema = "cyber.provider_capabilities/1";

    void set(ModelCapabilities caps);
    const ModelCapabilities* find(std::string_view provider,
                                  std::string_view model) const;
    std::vector<ModelCapabilities> entries() const;
    std::size_t size() const;
    uint64_t version() const;
    void set_version(uint64_t version);

    /* Deterministic JSON: schema, head{version,entries}, models[...] sorted by
     * (provider, model). Unknown fields are null and named in "unknown". */
    std::string to_json() const;
    /* Validates the schema id and head.version, then replaces this matrix.
     * A malformed/foreign document is refused with a typed reason. */
    bool from_json(std::string_view text, std::string* err);

private:
    std::map<std::pair<std::string, std::string>, ModelCapabilities> entries_;
    uint64_t version_ = 1;
};

/* Legacy JSON view path beside the control DB (provider_capabilities.json).
 * The companion frontier WAL is the authority; this file is only a derived,
 * read-only view kept for older readers, or a migrated import when no WAL
 * rows exist yet. */
std::string capability_matrix_path(const std::string& control_db_path);

/* Capability-matrix persistence mode.
 *
 *   wal_authoritative = false (default): the WAL is written FIRST and must
 *     succeed; the JSON sidecar is then written as a derived view so legacy
 *     readers keep working. A WAL failure is a typed persistence failure and
 *     the sidecar is never written (the two stores cannot silently diverge).
 *   wal_authoritative = true: the WAL is the single authority and no JSON
 *     sidecar is created at all.
 */
struct CapabilityPersistOptions {
    bool        wal_authoritative = false;
    /* Explicit frontier DB path. Empty derives it beside the control DB. */
    std::string frontier_db_path;
};

bool persist_capability_matrix(const CapabilityMatrix&         matrix,
                               const std::string&              control_db_path,
                               const CapabilityPersistOptions& options,
                               std::string*                    err = nullptr);
/* Legacy overload: CapabilityPersistOptions{} (WAL first, sidecar view). */
bool persist_capability_matrix(const CapabilityMatrix& matrix,
                               const std::string&      control_db_path,
                               std::string*            err = nullptr);
/* Reads the authority: when the companion WAL has provider_capabilities rows
 * they are verified (per-row sha256, embedded matrix_row_sha256, stable key
 * identity, single-snapshot timestamp) and returned. A verification failure
 * is a typed RED: error, never a silent fallback to the JSON view. Only when
 * the WAL holds no rows is the legacy sidecar read as a migrated import. */
bool load_capability_matrix(const std::string& control_db_path,
                            CapabilityMatrix*  out,
                            std::string*       err = nullptr);

/* Canonical deterministic JSON for one matrix row. This is the exact object
 * stored in the sidecar's "models" array and mirrored as the WAL value. */
std::string capability_row_json(const ModelCapabilities& row);
/* Stable WAL KV key for a matrix row: sha256(provider U+001F model). A stable
 * identity key means a re-probe/update overwrites the same row instead of
 * leaving an unbounded history of stale matrix-looking rows. */
std::string capability_wal_key(const ModelCapabilities& row);
/* WAL value JSON: {provider, model, matrix_row_sha256, row}. */
std::string capability_wal_value_json(const ModelCapabilities& row);

/* Explicit opt-in mirror into a companion frontier WAL database path. */
bool mirror_capability_matrix_to_wal(const CapabilityMatrix& matrix,
                                     const std::string&      frontier_db_path,
                                     int64_t                 now_ns = 0,
                                     std::string*            err = nullptr);


/* ===================== Dynamic discovery =============================
 *
 * Model ids and context windows are discovered from the provider, never
 * invented. The HTTP call is injected so tests use a fake and production can
 * use the harness transport.
 * ===================================================================== */

struct HttpResponse {
    int         status = 0;
    std::string body;
};

/* Sends a GET and returns the response. Implementations must not log the
 * Authorization header. */
using HttpClient = std::function<HttpResponse(const std::string& url,
                                             const std::map<std::string, std::string>& headers)>;

/* One model parsed from GET {base_url}/models.
 * window_tokens == 0 means the provider exposed no window (typed absence,
 * never a guessed value). pricing_known is true only when the provider
 * published a pricing object/number. */
struct DiscoveredModel {
    std::string id;
    bool        pricing_known = false;
    bool        free = false;
    uint64_t    window_tokens = 0;
    /* "models:<field>" when a window was found, else
     * "NODATA:window-unknown". */
    std::string window_source;
    /* Largest declared output/completion cap, when the provider published
     * one. 0 is typed absence (output_source "NODATA:output-unknown"),
     * never a guess, and an output cap is never treated as a context
     * window. */
    uint64_t    max_output_tokens = 0;
    std::string output_source;
    /* True only when the provider marked this model loaded (LM Studio
     * state/status). The loaded window is what a request can actually use,
     * so it outranks the model maximum for the provider-wide window. */
    bool        loaded = false;
};

/* Case-insensitive label match against a discovered id. Both sides are
 * normalized (lowercase, non-alphanumerics removed), so the operator label
 * "Muse ember" matches "muse-ember-mini" but never invents an id. */
bool label_matches(std::string_view label, std::string_view model_id);

/* First discovered model whose id matches the operator label, or nullptr. */
const DiscoveredModel* find_by_label(const std::vector<DiscoveredModel>& models,
                                     std::string_view                   label);

/* One row of a startup window-discovery pass. status is
 * "MODEL:<field>" when a window was found, otherwise a typed reason
 * ("NODATA:window-unknown", "EHttp:...", ...). */
struct WindowDiscovery {
    std::string provider;
    std::string model;
    uint64_t    window_tokens = 0;
    std::string status;
};

/* ===================== Bounded capability probing ====================
 *
 * Declarations are claims; a probe is a measurement. A probe is the smallest
 * legal request that can distinguish supported from unsupported for ONE
 * capability, and its outcome is recorded with its evidence. It never runs
 * unless the operator enabled it ([routing] probe_capabilities = true) or a
 * caller passes force.
 *
 * Failure taxonomy: only a provider's explicit rejection is "unsupported".
 * Auth, rate-limit, timeout, transport and server errors are INCONCLUSIVE and
 * stay typed absence (NODATA:probe-inconclusive:<reason>), never "false".
 * ===================================================================== */

/* One probe request. The transport is POST-capable (the discovery HttpClient
 * is GET-only) and is injected, so tests use a mock and never the network. */
struct ProbeRequest {
    std::string                       method = "POST";
    std::string                       url;
    std::map<std::string, std::string> headers;
    std::string                       body;
    /* Streaming probes read only the response head: the transport must abort
     * the connection as soon as the headers arrive. */
    bool                              abort_after_headers = false;
};

using ProbeTransport = std::function<HttpResponse(const ProbeRequest&)>;

/* One probe outcome. state is "supported", "unsupported" or "inconclusive".
 * evidence is a machine token: "http-200", "http-400:invalid_request_error",
 * "NODATA:probe-inconclusive:rate-limit:http-429", ... */
struct CapabilityProbe {
    std::string provider;
    std::string model;
    std::string capability;
    std::string state;
    std::string evidence;
};

struct CapabilityProbeOptions {
    /* Probe even when the config switch is off (tests, operator override). */
    bool        force = false;
    /* Hard bound on transport requests for the whole call. */
    std::size_t max_requests = 16;
    /* When non-empty, persist the updated matrix beside this control DB. */
    std::string persist_db_path;
};

/* Deterministic registry over a loaded provider table. */
class ProviderRegistry {
public:
    ProviderRegistry() = default;

    /* Parses a TOML subset ([[provider]] array of tables; string, string
     * array, integer and bool values; headers.<name> dotted keys). On a read
     * error returns false and sets err to a typed reason
     * (NODATA:providers-config-missing:<path>). When limits is non-null each
     * provider's context_window_tokens is registered through
     * LimitRegistry::apply_discovered_window. */
    bool load(const std::string&        path,
              std::string*              err,
              cyber::ctxm::LimitRegistry* limits = nullptr,
              const std::string&        limits_path = {});

    /* load(), then discover_all() with the supplied transport. The overload
     * keeps the original four-argument signature ABI-stable. */
    bool load(const std::string&        path,
              std::string*              err,
              cyber::ctxm::LimitRegistry* limits,
              const std::string&        limits_path,
              const HttpClient&         http,
              std::vector<WindowDiscovery>* report = nullptr);

    /* Startup discovery: GET each enabled provider's model list, replace its
     * model_ids with the discovered ones, record each detected window in
     * model_windows and (when a LimitRegistry was supplied to load) register
     * it per (provider, model). LM Studio is queried through its native
     * /api/v0/models surface, which reports max_context_length. A provider
     * that publishes no window keeps the policy default and is reported as
     * NODATA:window-unknown - never a guessed value. Returns true when every
     * enabled provider answered; err carries the last typed failure. */
    bool discover_all(const HttpClient&            http,
                      std::string*                 err,
                      std::vector<WindowDiscovery>* report = nullptr);

    /* Focused local discovery for the primary local engine (cyber_llama):
     * when it is enabled with no declared model ids or no known window, query
     * its /models and /props surfaces and register the loaded model's real
     * window. This is offline-safe like discover_all(): a failed probe leaves
     * the declared table untouched and reports a typed reason. Other providers
     * are never contacted. Returns true when no local discovery was needed or
     * every needed local provider answered. */
    bool discover_local_models(const HttpClient&            http,
                               std::string*                 err,
                               std::vector<WindowDiscovery>* report = nullptr);

    /* The [routing] probe_capabilities switch (default false: no probes). */
    bool probe_capabilities_enabled() const;
    void set_probe_capabilities(bool enabled);

    /* Bounded capability discovery for every declared (provider, model).
     * Only UNKNOWN capabilities are probed; declarations are never
     * overwritten. Context windows come from discover_all() metadata (a
     * probe cannot measure one cheaply), and cost/rpm are config-only facts
     * (never guessed). Each outcome is stored as evidence on the spec, so
     * capability_matrix() and persistence carry it. Returns false only when
     * no provider/model could be probed at all (e.g. probing disabled). */
    bool discover_capabilities(const ProbeTransport&         transport,
                               const CapabilityProbeOptions& options = {},
                               std::vector<CapabilityProbe>* report = nullptr,
                               std::string*                  err = nullptr);

    /* The same bounded probe set for one provider/model. */
    bool discover_capabilities(const std::string&            provider,
                               const std::string&            model,
                               const ProbeTransport&         transport,
                               const CapabilityProbeOptions& options = {},
                               std::vector<CapabilityProbe>* report = nullptr,
                               std::string*                  err = nullptr);

    /* Every loaded spec, in file order (including unavailable ones). */
    std::vector<ProviderSpec> providers() const;

    /* The runtime capability matrix for every declared (provider, model):
     * config declarations first, per-model overrides next, discovered windows
     * last. Undeclared/undiscovered capabilities stay typed absence. */
    CapabilityMatrix capability_matrix() const;

    /* One matrix row. The provider/model pair is echoed even when unknown, so
     * a caller always has the typed identity (never an empty guess). */
    ModelCapabilities capability(const std::string& provider,
                                 const std::string& model) const;

    /* GET {base_url}/models through http, parse id + window + pricing, and
     * replace spec.model_ids with the kept ids. When spec.free_only and the
     * provider published pricing, only zero-price models are kept. Without
     * pricing metadata every model is kept and err is set to
     * NODATA:free-tier-unknown (the call still succeeds). out, when non-null,
     * receives the full parsed list (including dropped paid models) so the
     * caller can apply windows. */
    bool discover_models(ProviderSpec&                   spec,
                         const HttpClient&               http,
                         std::string*                    err,
                         std::vector<DiscoveredModel>*    out = nullptr) const;

    /* Registers a discovered window for (provider, model) in the limit
     * registry supplied to load(). Never invents a window: 0 is refused with
     * a typed NODATA reason. */
    bool apply_window(const std::string& provider,
                      const std::string& model,
                      uint64_t           discovered_window,
                      std::string*       err = nullptr) const;

    /* Replaces a provider's model list and per-model windows with what a live
     * discovery actually observed (never guessed). An unknown provider or an
     * empty id list is refused. context_window_tokens becomes the resident
     * (loaded) model's window when discovery identified one, else the largest
     * known per-model window, so a stale hardcoded value can never outlive
     * reality; a 0 window stays "unknown" and is never promoted. */
    bool set_models(const std::string&                    provider,
                    const std::vector<std::string>&        model_ids,
                    const std::map<std::string, uint64_t>& model_windows);

    /* Shrinks (never grows) the usable window after a context rejection:
     * safe = floor(observed_rejection_tokens * 0.9), persisted through
     * LimitRegistry::save_limits(limits_path). A safe value not below the
     * current window is refused with a typed reason. */
    bool tune_window(const std::string& provider,
                     const std::string& model,
                     uint64_t           observed_rejection_tokens,
                     std::string*       err = nullptr) const;

    /* requested wins when it exists, is enabled, unexpired and available;
     * otherwise the configured [routing] default_provider when available;
     * otherwise the highest-priority available provider. Returns nullptr when
     * none is available. The decision (and any skip reason) is recorded for
     * receipt(). */
    const ProviderSpec* select(const std::string& requested = "") const;

    /* Enabled, unexpired, available providers: priority descending, then name
     * ascending as the total tie-break. Local-GPU providers are excluded in
     * the 21:00-09:00 sleep zone (see failover_order_at_hour). */
    std::vector<ProviderSpec> failover_order() const;

    /* The same ordering at an explicit local hour (0..23). -1 is an
     * unreadable clock and is never treated as quiet. This is the injectable
     * form: tests and operators can prove the sleep-zone filter without
     * waiting for 21:00. */
    std::vector<ProviderSpec> failover_order_at_hour(int local_hour_24) const;

    /* Removes a provider from selection at runtime and records why. */
    void mark_unavailable(const std::string& name, const std::string& reason);

    /* Deterministic JSON receipt: per-provider state plus the last selection
     * decision. Never contains a key. */
    std::string receipt() const;

private:
    const ProviderSpec* find(const std::string& name) const;
    /* nullptr when selectable; otherwise "disabled" / "expired" /
     * "unavailable". */
    const char* skip_reason(const ProviderSpec& spec, int64_t now) const;

    std::vector<ProviderSpec>               providers_;
    std::map<std::string, std::string>      unavailable_; /* name -> reason */

    /* Non-owning; supplied to load(). Used by apply_window/tune_window. */
    cyber::ctxm::LimitRegistry*            limits_ = nullptr;
    std::string                            limits_path_;

    bool                                   probe_capabilities_ = false;
    /* [routing] default_provider (empty or "auto" = highest priority). */
    std::string                            default_provider_;

    mutable std::string                    last_requested_;
    mutable std::string                    last_selected_;
    mutable std::string                    last_reason_;
    mutable std::string                    last_skipped_;
};

/* ===================== Provider capability accessors =================
 *
 * A capability is only what the provider table declared. An absent key is
 * the typed default (false / empty), never a fabricated capability.
 * ===================================================================== */
bool                     provider_supports_reasoning_effort(const ProviderSpec& spec);
std::vector<std::string> provider_allowed_reasoning_efforts(const ProviderSpec& spec);
std::string              provider_default_reasoning_effort(const ProviderSpec& spec);
/* The default when it is allowed, else the first allowed effort. Empty when
 * the provider declared no support (or enumerated nothing to choose from). */
std::string              provider_reasoning_effort(const ProviderSpec& spec);
bool                     provider_is_local(const ProviderSpec& spec);

/* Deterministic failover ordering at an explicit local hour. A local-GPU
 * provider is not woken inside the 21:00-09:00 sleep zone; cloud providers
 * are unaffected. local_hour_24 < 0 is an unreadable clock and is never
 * treated as quiet. */
std::vector<ProviderSpec> provider_failover_order_at_hour(
    const std::vector<ProviderSpec>& specs, int local_hour_24);

/* ===================== Harness-owned session ========================= */

struct OwnedSession {
    std::string                       id;
    std::string                       provider;
    std::string                       model;
    std::map<std::string, std::string> headers;
    uint64_t                          created_ns = 0;
};

/* Builds a session in the harness: a ULID-style id, the spec's vendor headers
 * plus the harness session headers, and the chosen model. Never stores or
 * copies the key. */
OwnedSession begin_session(const ProviderSpec& spec, const std::string& model);

/* Reads the key from spec.api_key_env at call time and returns
 * "Authorization: Bearer <key>". Returns "" when the variable is unset. The
 * value is never logged. */
std::string auth_header(const ProviderSpec& spec);

/* ===================== Request assembly ============================== */

struct ProviderMessage {
    std::string role;
    std::string content;
};

struct ChatRequest {
    std::string                   model;
    std::vector<ProviderMessage>  messages;
    bool                          stream = false;
    /* 0 means "derive from the context budget". */
    uint64_t                      max_tokens = 0;
};

/* window - reserve, clamped at 0. */
uint64_t context_budget_tokens(const ProviderSpec& spec,
                              uint64_t            reserve_tokens = 32'768) noexcept;

/* Deterministic OpenAI-compatible chat-completion body. Pure: no I/O, no
 * secret. Field order is fixed (model, messages, stream, max_tokens). */
std::string to_request_json(const ProviderSpec& spec, const ChatRequest& request);

/* ===================== Plan 36 transport helpers ======================= */

/* Prefix-cache equivalence gate: a matrix row whose quantization is classified
 * Q4_K_M divergence risk (or dynamic unstable) must not silently reuse a
 * quantized prefix cache. False with reason
 * "NODATA:kv-cache-divergent:Q4_K_M" (or :dynamic_unstable) refuses reuse. */
bool prefix_cache_equivalence_allowed(const ProviderSpec& spec,
                                      const std::string& model,
                                      std::string*       reason = nullptr);

/* 5-class HTTP 429 error classifier using body text and headers. */
RateLimit429Class classify_http_429(
    std::string_view body,
    const std::map<std::string, std::string>& headers = {});

/* Retry decision for an HTTP 429 built from the 5-class taxonomy:
 *   QuotaExhausted        -> never retry (billing/spend caps do not heal);
 *   x-should-retry: false -> never retry (the provider's explicit veto);
 *   every other class     -> retry with the caller's seeded exponential
 *                            backoff, unless a valid Retry-After header is
 *                            present, in which case delay_ms must be honored.
 * With no Retry-After header the decision is byte-identical to the
 * pre-policy retry path (matched control). */
struct RateLimit429Decision {
    RateLimit429Class cls = RateLimit429Class::Unknown429;
    bool              retry = true;
    bool              honor_retry_after = false;
    uint64_t          delay_ms = 0;
    std::string       reason;
};
RateLimit429Decision decide_http_429_retry(
    std::string_view body,
    const std::map<std::string, std::string>& headers = {});

/* Native Anthropic /v1/messages formatting (top-level system field). */
struct AnthropicMessagesRequest {
    std::string                  model;
    std::vector<ProviderMessage> messages;
    uint64_t                     max_tokens = 1024;
    bool                         stream = false;
    bool                         enable_thinking = false;
    uint64_t                     thinking_budget_tokens = 0;
};

std::string format_anthropic_messages_request(const AnthropicMessagesRequest& req);

/* Native OpenAI /v1/responses formatting. */
struct OpenAiResponsesRequest {
    std::string                  model;
    std::string                  instructions;
    std::vector<ProviderMessage> input;
    uint64_t                     max_output_tokens = 1024;
    bool                         stream = false;
    std::string                  reasoning_effort;
};

std::string format_openai_responses_request(const OpenAiResponsesRequest& req);

struct DialectParsedReply {
    bool        ok = false;
    std::string reason;
    std::string content;
    std::string reasoning;
    std::string finish_reason;
    uint64_t    input_tokens = 0;
    uint64_t    output_tokens = 0;
    bool        usage_reported = false;
};

DialectParsedReply parse_anthropic_messages_response(std::string_view body);
DialectParsedReply parse_openai_responses_response(std::string_view body);

/* Offline SSE byte-split torture parser. */
struct SseEvent {
    std::string event;
    std::string data;
    bool operator==(const SseEvent& other) const noexcept {
        return event == other.event && data == other.data;
    }
};

struct SseParseResult {
    bool                  ok = true;
    bool                  done = false;
    std::vector<SseEvent> events;
    std::string           remainder;
    std::string           error;
};

class SseStreamParser {
public:
    void feed(std::string_view chunk);
    SseParseResult finish();
    const std::vector<SseEvent>& events() const noexcept { return events_; }
    bool done() const noexcept { return done_; }

private:
    void process_line(std::string_view line);
    void flush_event();

    std::string           line_buf_;
    std::string           cur_event_;
    std::string           cur_data_;
    bool                  has_data_ = false;
    bool                  done_ = false;
    std::vector<SseEvent> events_;
};

/* Feeds full_stream in repeating chunk sizes specified by split_sizes.
 * If split_sizes is empty, feeds the whole buffer at once. */
SseParseResult parse_sse_chunked(std::string_view full_stream,
                                 const std::vector<std::size_t>& split_sizes);

/* ===================== LIDAR behavioral probe suite ==================== */

struct LidarProbeCase {
    std::string id;
    std::string category;  /* "post_edit" | "recovery" | "conflict" */
    std::string prompt;
    std::vector<std::string> expected_markers;
    std::vector<std::string> forbidden_markers;
};

struct LidarProbeResponse {
    std::string id;
    std::string output;
    double      latency_ms = 0.0;
};

struct LidarProbeSignature {
    std::string              suite_sha256;
    std::vector<double>      case_scores;
    std::vector<std::string> case_hashes;
    double                   pass_rate = 0.0;
};

struct LidarCheckResult {
    bool                     drift_detected = false;
    std::string              status;
    double                   max_score_delta = 0.0;
    double                   pass_rate_delta = 0.0;
    std::size_t              hash_mismatches = 0;
    std::vector<std::string> drifted_case_ids;
};

std::vector<LidarProbeCase> build_lidar_probe_suite();
LidarProbeSignature compute_lidar_signature(
    const std::vector<LidarProbeCase>& suite,
    const std::vector<LidarProbeResponse>& responses);
LidarCheckResult run_lidar_fingerprint_check(
    const LidarProbeSignature& baseline,
    const LidarProbeSignature& candidate,
    double max_drift = 0.15);

} // namespace cyber::fleet
