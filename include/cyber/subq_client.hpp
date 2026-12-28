#pragma once

#include "cyber/fleet.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cyber::fleet {

/* ===================== Status ========================================= */

enum class SubqStatus : uint8_t {
    OK = 0,
    NoApiKey,
    EgressDenied,
    ETls,
    ETransport,
    EHttp,
    EProtocol,
    EBudget,
    ERateLimited,
    /* Local context assembly refused (pinned overflow / zero budget). No
     * request was built and nothing left the process. */
    EContext,
    /* The provider lease/key expired. Typed as "lease-expired"; refused
     * before any connect and never retried. */
    ELeaseExpired,
};

const char* subq_status_name(SubqStatus status) noexcept;

/* SubQ model provider (OpenAI-compatible, TLS-only egress).
 *
 * Official surface (docs.subq.ai):
 *   base URL  https://api.subq.ai/v1
 *   key env   SUBQ_API_KEY
 *   models    subq-savant-1.4 (alias subq-savant-latest) and subq-snap-1.3
 *
 * Savant always reasons: temperature is fixed at 1 and must be omitted, and
 * reasoning_effort accepts only low|high|max ("none" is rejected server-side
 * with HTTP 400 unsupported_value). This client enforces those restrictions
 * before any bytes leave the process. An empty effort omits the field (an
 * OpenAI-compatible surface that has no such extension); "medium" is accepted
 * by validate_chat_options() for compatible surfaces that do support it, but
 * SubqClient refuses it for a SubQ Savant model (typed unsupported_value)
 * before any bytes leave the process.
 */
/* Testable transport seam. Production leaves SubqConfig::transport empty and
 * the verified TLS socket transport is used. A caller (tests) may install a
 * transport to exercise the rails with NO network: it receives the fully
 * serialized request (transport-owned headers included) and returns a canned
 * response. It is never populated from TOML. */
struct SubqTransportRequest {
    std::string                       method;
    std::string                       url;   /* scheme://host[:port]/path */
    std::string                       host;
    uint16_t                          port = 0;
    std::string                       path;
    std::string                       body;
    std::map<std::string, std::string> headers; /* includes Authorization when a key is set */
};

struct SubqTransportResponse {
    SubqStatus  status = SubqStatus::OK; /* non-OK = typed transport failure */
    int         http_status = 0;
    std::string body;
    std::string error_code;
    std::string error_message;
    std::string tls_cert_sha256;
};

using SubqTransportFn = std::function<SubqTransportResponse(const SubqTransportRequest&)>;

struct SubqConfig {
    std::string              base_url = "https://api.subq.ai/v1";
    std::string              api_key_env = "SUBQ_API_KEY";
    std::string              model = "subq-savant-1.4";
    std::string              snap_model = "subq-snap-1.3";
    uint32_t                 connect_timeout_ms = 5000;
    /* Savant always reasons before answering; 120 s was measured too short
     * for a synthesis turn (ETransport read_timeout). 10 min is a bound, not
     * an expectation - a fast answer returns immediately.
     *
     * OPERATOR OVERRIDE: CYBER_SUBQ_READ_TIMEOUT_MS (positive decimal ms)
     * replaces this value for every SubqClient when set; an unset or invalid
     * value leaves it unchanged. It exists so a bounded campaign can set the
     * per-read bound WELL BELOW its own outer timeout: a stuck provider call
     * then ends as a typed ETransport (read_timeout) and the retry/failover
     * loop continues, instead of one call consuming the whole budget. */
    uint32_t                 read_timeout_ms = 600000;
    std::vector<std::string> allowed_hosts = {"api.subq.ai"};
    bool                     allow_network = true;

    /* ---- bounded HTTP retry ------------------------------------------- */
    /* A 429 is retried with deterministic exponential backoff, bounded to
     * max_http_attempts total attempts. Any other status (401 included) is
     * returned immediately. 0 max attempts is treated as 1. */
    uint32_t                 max_http_attempts = 3;
    uint32_t                 retry_backoff_base_ms = 250;
    uint32_t                 retry_backoff_max_ms = 4000;

    /* ---- provider lease ----------------------------------------------- */
    /* Unix epoch (seconds) at which the provider lease/key expires. 0 = no
     * lease. Checked BEFORE any connect: an expired lease is the typed
     * refusal "lease-expired" and is never retried. */
    int64_t                  lease_expires_at_unix = 0;

    /* TEST SEAM: empty in production. See SubqTransportFn. */
    SubqTransportFn         transport;

    /* Extra request headers forwarded verbatim (the provider registry's
     * headers.<name> entries). Transport-owned headers (Host, Authorization,
     * Content-Type, Content-Length, Connection) are never overridden. */
    std::map<std::string, std::string> extra_headers;

    /* ---- governed output contract (R40 U6) ---------------------------- */
    /* Operator-declared hard upper bound on completion tokens. 0 (the
     * default) means DERIVE the bound from the selected model's discovered
     * limits (context window, declared max output) and the task's need - see
     * derive_token_caps(). A non-zero value is the operator's explicit bound
     * and is honoured verbatim. The client never sends more than the
     * effective bound even if a caller asks for more. */
    int                      max_output_tokens = 0;
    /* The selected model's DECLARED maximum output, when the provider
     * publishes one. 0 = not declared: the bound is then context-derived and
     * labelled NODATA:model-output-limit-undeclared, never silently 0. */
    uint64_t                 model_max_output_tokens = 0;
    /* Stop sequences appended to every request. EMPTY by default: a plain
     * substring stop cannot tell an opening fence from a closing one, so
     * "\n```" truncates the answer at the OPENING fence whenever the model
     * puts it on its own line (measured: fenced=1 but no complete block).
     * Extraction takes the last complete block instead, which needs the
     * full answer. A caller may still set an explicit stop. */
    std::vector<std::string> stop_sequences = {};

    /* ---- prefix reuse (R40 U3) ---------------------------------------- */
    /* When true the client keeps the stable prefix in a SubQ conversation
     * (create once, add the varying turn per call). When false the full
     * request is sent every time and the reusable prefix is only measured
     * and reported. */
    bool                     enable_prefix_elision = false;
    size_t                   prefix_cache_entries = 8;
    size_t                   prefix_cache_max_bytes = 64u * 1024u;

    /* ---- provider context window --------------------------------------- */
    /* 0 means "use the documented SubQ provider row" (4,000,000 window). A
     * non-zero value overrides only the window for this client instance; the
     * reserve and high-water mark still come from the same provider table.
     * Overrides exist for tests and for a future provider renegotiation; they
     * are never a silent global default. */
    uint64_t                 context_window_override_tokens = 0;
};

/* ===================== Derived output / thinking caps =====================
 *
 * A cap is a CEILING derived from the selected model's discovered limits and
 * the task's need - never a provider-wide constant:
 *
 *   context_cap = window / kOutputContextShareDivisor          (1/4)
 *   ceiling     = model_max_output > 0
 *                     ? min(model_max_output, context_cap)
 *                     : min(context_cap, kUndeclaredOutputDefaultTokens)
 *   floor       = min(floor_tokens, ceiling)
 *   out_cap     = task_need > 0 ? clamp(task_need, floor, ceiling) : ceiling
 *   think_cap   = clamp(out_cap / kReasoningShareDivisor,
 *                       min(kMinThinkingTokens, out_cap), out_cap)
 *
 * Properties, each covered by a differential test:
 *   - a small 4B local model keeps a small safe floor (its window binds);
 *   - a 4M-context Savant gets tens of thousands of output/thinking tokens,
 *     strictly more than the retired 8,192 / 16,384 / 512 ceilings;
 *   - lowering a model's declared output limit lowers the cap monotonically;
 *   - a model declaring no output limit is context-derived and labelled
 *     NODATA:model-output-limit-undeclared; an unknown window is labelled
 *     NODATA:window-unknown. out_cap is NEVER 0.
 *
 * The cap is a ceiling, never a target: generation still stops at the answer.
 * The reasoning share is reserved INSIDE out_cap (think_cap is a partition of
 * it, not something added on top), so a reasoning model never gets a tiny
 * max_tokens that reasoning alone would consume (CW_TOKEN_CAP_BAN).
 * ========================================================================= */
inline constexpr uint64_t kOutputContextShareDivisor     = 4;
/* Documented context-derived default for a model that declares no output
 * limit. It is not a provider ceiling: an operator-declared limit or a larger
 * task need raises it up to window/4. */
inline constexpr uint64_t kUndeclaredOutputDefaultTokens  = 65'536;
/* Never an artificially tiny cap (CW_TOKEN_CAP_BAN). */
inline constexpr uint64_t kMinSafeOutputTokens            = 1'024;
inline constexpr uint64_t kMinThinkingTokens              = 512;
inline constexpr uint64_t kReasoningShareDivisor          = 2;

struct TokenCapInputs {
    /* Effective context window of the SELECTED model. 0 = unknown. */
    uint64_t context_window_tokens   = 0;
    /* The model's declared max output. 0 = not declared. */
    uint64_t model_max_output_tokens = 0;
    /* What this task actually needs (0 = no specific need: use the ceiling). */
    uint64_t task_need_tokens        = 0;
    /* Smallest safe cap for the smallest model this route serves. */
    uint64_t floor_tokens            = kMinSafeOutputTokens;
};

struct TokenCapDecision {
    uint64_t    out_cap_tokens      = 0;
    uint64_t    thinking_cap_tokens = 0;
    uint64_t    ceiling_tokens      = 0;
    /* "model-declared" or "context-derived". */
    std::string source;
    /* Typed absence; empty only when window and declared limit are known. */
    std::string nodata;
};

TokenCapDecision derive_token_caps(const TokenCapInputs& inputs) noexcept;

/* Effective output cap for a SubqConfig: the explicit operator bound when
 * set, else the derived cap for its window/declared limit. */
uint64_t subq_output_cap_tokens(const SubqConfig& cfg) noexcept;

/* Parses config/subq.toml. Unknown keys are ignored; on a read error the
 * documented defaults are returned unchanged. */
SubqConfig load_subq_config(const std::string& toml_path);

/* ===================== TLS policy =====================================
 *
 * The policy the HTTPS transport applies. It is NOT a knob: certificate
 * verification and hostname checking are always on and the system trust
 * store is always loaded. subq_tls_verify_mode() is the exact OpenSSL value
 * passed to SSL_CTX_set_verify: peer verification, never the disabled mode.
 * verify_none exists only so a test can assert it is false; the transport
 * fails closed and never consults it to weaken verification.
 * ===================================================================== */
struct SubqTlsPolicy {
    bool verify_peer = true;
    bool verify_none = false;
    bool hostname_check = true;
    bool system_trust_store = true;
};

SubqTlsPolicy subq_tls_policy() noexcept;
int           subq_tls_verify_mode() noexcept;

struct SubqMessage {
    std::string role;
    std::string content;
};

struct SubqChatOptions {
    /* Empty OMITS the field entirely (a provider/model that does not support
     * it, or an OpenAI-compatible surface without the extension). Otherwise
     * low|medium|high|max; Savant accepts low|high|max. */
    std::string              reasoning_effort = "high";
    int                      max_tokens = 0;   /* 0 => governed from config */
    double                   top_p = -1;       /* < 0 => omitted */
    int                      seed = -1;        /* < 0 => omitted */
    std::vector<std::string> stop;              /* appended from config */
};

/* Typed provider finish reason. The raw provider token is MAPPED, never
 * flattened: a value this client does not know stays Unknown and its canonical
 * string is "NODATA:finish-reason-unknown:<raw>". An absent/null field is
 * NotReported ("NODATA:finish-reason-not-reported"), never an empty string. */
enum class SubqFinishReason : uint8_t {
    NotReported = 0,
    Stop,
    Length,
    ContentFilter,
    ToolCalls,
    FunctionCall,
    Unknown,
};

const char* subq_finish_reason_name(SubqFinishReason reason) noexcept;

/* Maps a provider finish token (OpenAI/SubQ, Anthropic and Gemini spellings)
 * to the canonical SubqChatResult::finish_reason string. Never returns empty:
 *   ""/null                  -> "NODATA:finish-reason-not-reported"
 *   stop/end_turn/STOP       -> "stop"
 *   length/max_tokens/...    -> "length"
 *   content_filter/SAFETY    -> "content_filter"
 *   tool_calls/tool_use      -> "tool_calls"
 *   function_call            -> "function_call"
 *   anything else            -> "NODATA:finish-reason-unknown:<bounded raw>"
 * kind (when non-null) receives the matching enum value. */
std::string normalize_finish_reason(std::string_view raw, SubqFinishReason* kind);

/* Token accounting for one provider answer.
 *
 * A counter is only trustworthy when its provider field was actually present:
 * the *_reported flags record that presence, so 0 is never printed as if it
 * were measured. An absent field keeps value 0 with its flag false; a field
 * that was genuinely reported as 0 has the flag true. nodata is typed when the
 * whole usage object is absent ("NODATA:usage-not-reported") or present but
 * carrying no recognised counter ("NODATA:usage-fields-not-reported"). */
struct SubqUsage {
    uint32_t prompt_tokens = 0;
    uint32_t completion_tokens = 0;
    uint32_t reasoning_tokens = 0;
    uint32_t cached_tokens = 0;
    uint32_t total_tokens = 0;
    bool     prompt_tokens_reported = false;
    bool     completion_tokens_reported = false;
    bool     reasoning_tokens_reported = false;
    bool     cached_tokens_reported = false;
    bool     total_tokens_reported = false;
    std::string nodata;

    bool any_reported() const noexcept {
        return prompt_tokens_reported || completion_tokens_reported ||
               reasoning_tokens_reported || cached_tokens_reported ||
               total_tokens_reported;
    }
};

/* ===================== SSE streaming (opt-in) ==========================
 *
 * chat_stream() is the only call path that sends "stream":true; the default
 * chat_completion() path is unchanged and still sends "stream":false.
 *
 * The provider answers with text/event-stream: `data:` lines, an optional
 * `[DONE]` sentinel, multi-line data (joined with '\n'), and comment/keepalive
 * lines starting with ':'. Each complete data event is handed to
 * SubqStreamCallback as it is parsed. A callback returning false stops
 * reading; a callback that throws is contained into a typed failure (the
 * client never lets an exception escape).
 *
 * Typing (never a silent partial success):
 *   - a data payload that is not valid JSON and not [DONE] -> EProtocol
 *     with error code "invalid_sse";
 *   - a provider error event -> its mapped typed status (rate limit, lease
 *     expiry, budget, or EHttp) with the provider's own code preserved;
 *   - a non-2xx response before the stream starts -> the same status mapping
 *     as chat_completion() (e.g. "http_429:<code>");
 *   - the stream ending without [DONE] -> ETransport with error code
 *     "truncated_stream", reporting the bytes actually received;
 *   - a callback abort -> ETransport with error code "stream_aborted".
 * The result always carries stream_sha256/stream_bytes of what was actually
 * received, and stream_done is the only claim of completion.
 * ====================================================================== */

struct SubqStreamEvent {
    /* The joined data payload of this event, verbatim (never the raw wire). */
    std::string data;
    /* Incremental answer text (choices[0].delta.content), may be empty. */
    std::string content_delta;
    /* Incremental reasoning text (reasoning / reasoning_content), may be empty. */
    std::string reasoning_delta;
    /* Raw provider finish token reported on this event, if any. */
    std::string finish_reason;
    std::string model;
    /* True for the [DONE] sentinel; every other field is then empty. */
    bool        done = false;
};

/* Return false to stop reading the stream. */
using SubqStreamCallback = std::function<bool(const SubqStreamEvent&)>;

struct SubqChatResult {
    SubqStatus  status = SubqStatus::OK;
    /* HTTP status of the provider response, 0 when no response was received
     * (refused before connect, transport/TLS failure). Lets a caller report a
     * real status as typed NODATA instead of guessing from the error text. */
    int         http_status = 0;
    std::string content;
    std::string reasoning;
    std::string model;
    /* Canonical finish reason: "stop"/"length"/"content_filter"/"tool_calls"/
     * "function_call", or a typed NODATA token (see normalize_finish_reason).
     * Never empty for a parsed response. */
    std::string finish_reason;
    SubqFinishReason finish_kind = SubqFinishReason::NotReported;
    std::string error_code;
    std::string error_message;
    std::string hns_id;          /* always assigned for an attempted call */
    std::string response_sha256; /* only set when an HTTP response was received */
    std::string tls_cert_sha256;  /* peer certificate digest when TLS completed */
    SubqUsage   usage;

    /* Prefix-reuse accounting for this call (R40 U3). Always populated, even
     * when elision is disabled, so a caller can see how many bytes a prefix
     * cache would have saved. */
    bool     prefix_cache_hit = false;
    uint64_t prefix_bytes_reused = 0;
    uint64_t request_bytes = 0;

    /* Bounded-retry accounting: total HTTP attempts made and the backoff
     * delays (ms) actually applied between them. Empty on a first-attempt
     * success and on a non-retryable status (401 included). */
    uint32_t              http_attempts = 0;
    std::vector<uint32_t> retry_delays_ms;

    /* ---- SSE streaming accounting (chat_stream only) ------------------ */
    /* SHA-256 of the stream bytes ACTUALLY received. Set even when the
     * stream was truncated or aborted, so the receipt never claims more
     * than arrived; empty only when no byte was received. */
    std::string stream_sha256;
    uint64_t    stream_bytes = 0;    /* bytes received on the wire */
    uint32_t    stream_events = 0;   /* complete data events dispatched */
    bool        stream_done = false;   /* the [DONE] sentinel was received */
    bool        stream_aborted = false; /* the callback stopped the read */
};

/* Client-side parameter enforcement. Returns OK, or a typed error with a
 * machine code/message. Never sends an invalid Savant parameter: SubqClient
 * additionally applies the model-specific Savant effort restriction. */
SubqStatus validate_chat_options(const SubqChatOptions& options,
                                 std::string*           error_code,
                                 std::string*           error_message);

/* Applies the governed output contract: clamps max_tokens to the effective
 * output cap (the operator's explicit SubqConfig::max_output_tokens when set,
 * else the model-derived cap from derive_token_caps()) and appends
 * cfg.stop_sequences (deduplicated). In derived mode a caller's tiny request
 * is raised to the safety floor: a reasoning model is never sent an
 * artificially tiny max_tokens (CW_TOKEN_CAP_BAN). */
SubqChatOptions govern_chat_options(const SubqConfig& cfg, SubqChatOptions options);

/* Deterministic request serialization. Temperature and logprobs are never
 * emitted; max_tokens/top_p/seed/stop only when explicitly set.
 * stream defaults to false, so every existing caller keeps the exact
 * non-streaming request bytes; chat_stream() is the only caller that passes
 * true and thereby declares "stream":true. */
std::string build_chat_request_json(const SubqConfig&,
                                    const std::vector<SubqMessage>&,
                                    const SubqChatOptions&,
                                    bool stream = false);

/* Parses an OpenAI-compatible chat response or error body. response_sha256 is
 * always populated here: a body implies a response actually happened. */
SubqChatResult parse_chat_response(std::string_view body, int http_status);

/* Replaces every occurrence of secret with [REDACTED]. */
std::string redact_secret(std::string_view text, std::string_view secret);

/* ===================== Provider context windows ========================
 *
 * ONE documented source for every provider's context window. There is no
 * global context constant: each client resolves its own provider row and
 * asks ContextBudget for that budget.
 *
 *   provider     model               window      reserve   high-water
 *   -----------  ------------------  ----------  --------  ----------
 *   SubQ         subq-savant-1.4     4,000,000   32,768    75%
 *   LM Studio    loaded model         8,192*      2,048    75%
 *   unknown      -                    8,192*      2,048    75%
 *
 * (*) discovered from the server when it exposes one, else the documented
 *     conservative default. The SubQ window is OPERATOR-STATED, not
 *     independently verified by this repository; the row records that.
 *
 * Reserve = output + reasoning + wire-format headroom, never usable input.
 * These documented reserves are INPUT-SIDE floors for the context assembly;
 * the request-time output/thinking caps are DERIVED per selected model by
 * derive_token_caps() and are enforced separately:
 *   SubQ 32,768 = reasoning + stop/format/tool headroom (Savant always reasons)
 *               + a floor for the derived output cap.
 *   LM Studio 2,048 = 1,024 output + 1,024 reasoning/format.
 *
 * budget = floor((window - reserve) * high_water). The high-water mark keeps
 * room for the next response. The budget is a CEILING, never a target: the
 * selector still stages by relevance and stops at the evidence it needs.
 * ========================================================================= */

/* Window values are documented operator/provider facts, not measurements of
 * this repository. They carry no performance claim. */
inline constexpr uint64_t kSubqSavant14WindowTokens = 4'000'000;
inline constexpr uint64_t kSubqContextReserveTokens = 32'768;
inline constexpr uint64_t kLmStudioDefaultWindowTokens = 8'192;
inline constexpr uint64_t kLmStudioContextReserveTokens = 2'048;
inline constexpr uint64_t kUnknownProviderWindowTokens = 8'192;
inline constexpr uint64_t kUnknownProviderReserveTokens = 2'048;
inline constexpr double   kProviderHighWaterPct = 0.75;

enum class ContextProviderKind : uint8_t {
    Subq = 0,
    LmStudio,
    Unknown,
};

const char* context_provider_name(ContextProviderKind kind) noexcept;

struct ProviderContextSpec {
    ContextProviderKind provider = ContextProviderKind::Unknown;
    std::string         model;
    uint64_t            window_tokens = 0;
    uint64_t            reserve_tokens = 0;
    double              high_water_pct = kProviderHighWaterPct;
    /* True when the window was stated by the operator/provider rather than
     * independently verified. Never silently promoted to "verified". */
    bool                window_operator_provided = false;
    /* Where the window value came from: "operator-stated", "config",
     * "server:/api/v0/models" or "documented-default". */
    std::string         source;

    /* floor((window - reserve) * high_water); 0 when the reserve consumes
     * the whole window. */
    uint64_t budget_tokens() const noexcept;
};

struct ContextWindowResolution {
    bool                known = false;
    ProviderContextSpec spec;
    /* "NODATA:window-unknown" when the provider did not expose a window and
     * no documented row exists. The spec still carries the conservative
     * default, which is a fallback, not a claim. */
    std::string         nodata_reason;

    uint64_t budget_tokens() const noexcept { return spec.budget_tokens(); }
};

/* Provider table lookup. discovered_window_tokens is used only for LM Studio
 * (0 = nothing discovered). An unknown provider yields known=false with
 * nodata_reason "NODATA:window-unknown" and the conservative default row. */
ContextWindowResolution provider_context_window(ContextProviderKind provider,
                                                uint64_t discovered_window_tokens = 0,
                                                std::string_view model = {});

/* ============ Hierarchical context (repo -> module -> file -> function) ==========
 *
 * A repo can outgrow any window. The index keeps a bounded digest per node
 * (each digest carries its provenance path/anchor), and retrieval expands
 * only the levels NEAR the current target (MAG proximity: hierarchy edges
 * plus shared tags), never the whole repo. The window budget is a ceiling;
 * expansion stops when the relevant neighbourhood is covered.
 * ============================================================================ */

enum class ContextLevel : uint8_t {
    Repo = 0,
    Module = 1,
    File = 2,
    Function = 3,
};

const char* context_level_name(ContextLevel level) noexcept;

struct ContextNode {
    std::string              id;        // unique within the index
    ContextLevel             level = ContextLevel::Function;
    std::string              parent_id; // empty for the repo root
    std::string              path;      // provenance anchor (repo-relative)
    std::string              digest;    // bounded one-line summary
    std::vector<std::string> tags;      // proximity labels (MAG)
};

struct ExpansionOptions {
    uint32_t max_hops = 3;
    uint64_t token_budget = 32'768;
    size_t   max_nodes = 0;           // 0 = bounded by the budget only
    bool     include_ancestors = true;
    bool     include_descendants = true;
    bool     include_siblings = true;
    bool     include_tag_neighbours = true;
};

struct HierarchyExpansion {
    std::vector<std::string> ids;   // selected ids: target first, then by (hop, level, id)
    std::vector<ContextNode> nodes; // same order as ids
    uint64_t tokens = 0;           // sum of estimate_tokens(digest)
    uint32_t levels_expanded = 0;   // distinct ContextLevel values selected
    uint32_t max_hop_reached = 0;
    bool     target_resolved = false;
    bool     truncated = false;    // a reachable node did not fit
    /* "NODATA:target-not-found" or "NODATA:budget-too-small-for-target". */
    std::string nodata_reason;
};

class HierarchicalContextIndex {
public:
    explicit HierarchicalContextIndex(size_t digest_max_bytes = 96);

    /* Stores a node. The digest is truncated to digest_max_bytes (an ASCII
     * ellipsis is appended) so every level stays O(1) in size. A duplicate id
     * replaces the earlier node. */
    void add_node(ContextNode node);

    /* Convenience builder: adds repo -> module -> file -> function nodes with
     * bounded digests. function_digest is the function-level summary. */
    void add_function(std::string_view repo_id,
                      std::string_view module_path,
                      std::string_view file_path,
                      std::string_view function_name,
                      std::string_view function_digest);

    const ContextNode* find(std::string_view id) const;
    size_t             size() const noexcept { return nodes_.size(); }
    size_t             digest_max_bytes() const noexcept { return digest_max_bytes_; }
    /* Sum of every node's bounded digest tokens (the full-dump upper bound). */
    uint64_t total_tokens() const noexcept;

    /* MAG-proximity retrieval. The target is always selected first; if it
     * alone exceeds the budget the expansion is a typed refusal with the
     * target still present. Only nodes within max_hops are ever considered. */
    HierarchyExpansion expand(std::string_view target_id,
                              const ExpansionOptions& options = {}) const;

    /* Deterministic serialization: sorted by id for the full index, or in
     * selection order when an expansion is given. Equal input -> equal bytes. */
    std::string serialize(const HierarchyExpansion* expansion = nullptr) const;

private:
    size_t                                        digest_max_bytes_;
    std::vector<ContextNode>                      nodes_;
    std::unordered_map<std::string, std::size_t>   index_;
};

/* ===================== Prefix reuse (R40 U3) =========================== */

struct PrefixCacheStats {
    uint64_t requests = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t evictions = 0;
    uint64_t bytes_reused = 0; /* reusable prefix bytes on hits */
};

struct PrefixPlan {
    bool        hit = false;
    std::string key;           /* sha256(model 0x1f prefix) */
    uint64_t    prefix_bytes = 0; /* bytes reusable on a hit */
    uint64_t    suffix_bytes = 0; /* varying bytes that must be sent */
    uint64_t    full_bytes = 0;   /* prefix + suffix */
};

/* Bounded LRU of prompt prefixes.
 *
 * Invariants:
 *  - an entry is keyed by the model id AND the SHA-256 of the prefix bytes,
 *    so a prefix is never reused across models or system prompts;
 *  - at most max_entries prefixes are retained (default 8);
 *  - a prefix larger than max_prefix_bytes (default 64 KiB) is never stored;
 *  - eviction removes the least-recently-used entry.
 */
class PromptPrefixCache {
public:
    explicit PromptPrefixCache(size_t max_entries = 8,
                               size_t max_prefix_bytes = 64u * 1024u);

    /* Records one request. Returns whether its prefix was already cached and
     * how many prefix bytes could be elided. A miss inserts the prefix (if it
     * fits) after evicting the LRU entry. */
    PrefixPlan plan(std::string_view model, std::string_view prefix,
                    uint64_t suffix_bytes);

    void clear();
    size_t size() const noexcept { return entries_.size(); }
    size_t capacity() const noexcept { return max_entries_; }
    size_t max_prefix_bytes() const noexcept { return max_prefix_bytes_; }
    const PrefixCacheStats& stats() const noexcept { return stats_; }

    /* Stable key: sha256(model || 0x1f || prefix). Exposed for tests. */
    static std::string key_for(std::string_view model, std::string_view prefix);

private:
    struct Entry {
        std::string key;
        uint64_t    prefix_bytes = 0;
        uint64_t    last_used = 0;
    };

    size_t            max_entries_;
    size_t            max_prefix_bytes_;
    uint64_t          tick_ = 0;
    std::vector<Entry> entries_;
    PrefixCacheStats stats_;
};

/* Assembly-only measurement of a prefix-aware request. Performs no I/O. */
struct PrefixRequestPlan {
    PrefixPlan  plan;
    std::string full_body;   /* request bytes without reuse */
    std::string suffix_body; /* request bytes when the prefix is elided */
    bool        elision_supported = false; /* cfg.enable_prefix_elision && plan.hit */
};

/* Splits messages into a stable prefix (all but the last message) and a
 * varying suffix (the last message), then measures both request bodies. The
 * cache is updated as a side effect. */
PrefixRequestPlan plan_prefix_request(const SubqConfig& cfg,
                                      const std::vector<SubqMessage>& messages,
                                      const SubqChatOptions& options,
                                      PromptPrefixCache& cache);

/* ===================== Output contract (R40 U5/U6) ===================== */

enum class ExtractStatus : uint8_t {
    OK = 0,
    NoBlock,
    MultipleBlocks,
    EmptyBlock,
    UnbalancedFence,
    ProseAroundBlock,
    WrongLanguage,
    InvalidJson,
    SchemaMismatch,
};

const char* extract_status_name(ExtractStatus status) noexcept;

struct ExtractResult {
    ExtractStatus status = ExtractStatus::OK;
    std::string   body;
    std::string   reason;   /* typed reason token, e.g. "multiple-fenced-blocks" */
    bool          repaired = false;
    std::string   repair;   /* what bounded repair was applied, if any */

    bool ok() const noexcept { return status == ExtractStatus::OK; }
};

struct ExtractOptions {
    /* Bounded repair: drop prose that follows a single balanced block. Never
     * repairs leading prose, multiple blocks, or an unbalanced fence. Every
     * repair is recorded in ExtractResult::repair. */
    bool allow_trailing_prose_repair = false;
};

/* Accepts exactly one fenced ```cpp (or ```c++) block and nothing else but
 * whitespace. Rejects, with a typed reason: no block, multiple blocks, empty
 * block, unbalanced fence, prose before/after, wrong language. */
ExtractResult extract_single_cpp_block(std::string_view text,
                                       const ExtractOptions& options = {});

/* Accepts exactly one JSON object - bare, or inside a single ```json fence -
 * and nothing else but whitespace. required_keys is a minimal schema check:
 * every named key must be present with a non-null value. */
ExtractResult extract_single_json_object(
    std::string_view text,
    const std::vector<std::string>& required_keys = {},
    const ExtractOptions& options = {});

/* ===================== SubQ answer recovery policy =====================
 *
 * Savant always reasons and a completion can end in several shapes that the
 * strict extractor alone cannot classify:
 *   - a complete ```cpp block in content (normal);
 *   - a complete block only in the separate reasoning field;
 *   - an UNFENCED code body in content (the model skipped the fence);
 *   - an opening fence with no closing fence (cut by a stop or by length);
 *   - reasoning/prose only, with no code at all;
 *   - finish_reason="length": the answer was cut by the token bound.
 *
 * plan_subq_recovery() is pure (no I/O) and deterministic. It returns either
 * extracted code, or ONE bounded retry request (code-only / shorter), or a
 * typed NODATA reason. An empty block is NEVER a valid candidate.
 * ====================================================================== */

enum class SubqRecoverySource : uint8_t {
    None = 0,
    ContentFence,
    ReasoningFence,
    ContentRaw,
};

const char* subq_recovery_source_name(SubqRecoverySource source) noexcept;

enum class SubqRetryKind : uint8_t {
    None = 0,
    /* Reasoning/prose only: ask for the code alone. */
    CodeOnly,
    /* finish_reason="length": ask for a shorter COMPLETE function. */
    Shorter,
};

const char* subq_retry_kind_name(SubqRetryKind kind) noexcept;

struct SubqRecoveryPlan {
    std::string        code;
    SubqRecoverySource source = SubqRecoverySource::None;
    SubqRetryKind      retry  = SubqRetryKind::None;
    /* Typed: "ok", "unfenced-body", "unterminated-fence-body" on success;
     * "NODATA:subq-..." when no code was recovered. */
    std::string        reason;

    bool ok() const noexcept { return !code.empty(); }
};

/* Decides what to do with one provider answer. already_retried bounds the
 * retry to one per attempt: a second identical failure becomes a typed
 * NODATA instead of another request. */
SubqRecoveryPlan plan_subq_recovery(const SubqChatResult& result,
                                    bool already_retried = false);

/* The exact instruction appended for a retry kind. Empty for None. */
std::string subq_retry_instruction(SubqRetryKind kind);

/* ===================== Snap decision surface ==========================
 *
 * Snap answers ONE narrow judgment per call with a probability. A raw
 * probability is never a verdict: this surface applies named thresholds and
 * ESCALATES when the answer is ambiguous (near 0.5) or low-confidence. The
 * thresholds live in code (below), overridable per call via DecisionOptions;
 * they are never read from the model's own claim.
 *
 *   verdict     Yes when p > 0.5, No when p < 0.5, Escalate otherwise
 *   confidence  min(2*|p-0.5|, model-reported confidence when supplied)
 *   escalated   |p-0.5| <= ambiguity_half_width  OR  confidence < floor
 * ==================================================================== */

/* Half-width of the ambiguity band around 0.5: p in [0.5-w, 0.5+w] escalates. */
inline constexpr double kDecisionAmbiguityHalfWidth = 0.10;
/* A confidence strictly below this floor escalates. */
inline constexpr double kDecisionConfidenceFloor = 0.60;
/* A probability is a probability: only finite values in [0,1] are accepted. */
inline constexpr double kDecisionProbabilityMin = 0.0;
inline constexpr double kDecisionProbabilityMax = 1.0;

enum class DecisionVerdict : uint8_t { Yes = 0, No, Escalate };

const char* decision_verdict_name(DecisionVerdict verdict) noexcept;

struct DecisionOptions {
    double ambiguity_half_width = kDecisionAmbiguityHalfWidth;
    double confidence_floor     = kDecisionConfidenceFloor;
};

/* One gated decision. `verdict` is only Yes/No when `firm()` is true; an
 * ambiguous, low-confidence, malformed or failed answer is Escalate with a
 * typed `reason` and `escalated == true`. */
struct DecisionResult {
    DecisionVerdict verdict = DecisionVerdict::Escalate;
    double          probability = 0.0; /* [0,1]; 0 when unparsed */
    double          confidence = 0.0;  /* [0,1] */
    bool            escalated = true;
    /* "high-confidence", "ambiguous-near-half", "low-confidence", or a typed
     * "NODATA:<reason>" token. Never empty. */
    std::string     reason;
    /* Typed transport/parse status. OK only when a probability was parsed. */
    SubqStatus      status = SubqStatus::OK;
    std::string     error_code;

    bool ok() const noexcept { return status == SubqStatus::OK; }
    bool firm() const noexcept {
        return ok() && !escalated &&
               (verdict == DecisionVerdict::Yes || verdict == DecisionVerdict::No);
    }
};

/* The system instruction sent for a decision call. */
std::string_view snap_decision_system_prompt() noexcept;

/* Strictly parses one Snap answer: a single JSON object (bare or in one
 * ```json fence) with a numeric "probability" in [0,1] and an optional
 * numeric "confidence" in [0,1]. A malformed body, a missing/non-numeric
 * probability, or an out-of-range value is a TYPED ERROR, never a verdict.
 * Applies the ambiguity band and confidence floor. */
DecisionResult parse_decision_answer(std::string_view answer,
                                     const DecisionOptions& options = {});

/* Applies the gate to an already-parsed (probability, confidence) pair.
 * An out-of-range probability is a typed error. A non-finite or out-of-range
 * confidence is treated as zero (which escalates), never as certainty. */
DecisionResult gate_decision(double probability, double confidence,
                             const DecisionOptions& options = {});

class SubqClient {
public:
    explicit SubqClient(SubqConfig cfg = SubqConfig{});

    const SubqConfig& config() const noexcept { return cfg_; }
    const PromptPrefixCache& prefix_cache() const noexcept { return prefix_cache_; }
    /* Conversation id kept for prefix elision, empty when none exists. */
    const std::string& conversation_id() const noexcept { return conversation_id_; }

    /* This provider's documented context row (SubQ). The window override in
     * SubqConfig is honoured for the window only. */
    ProviderContextSpec context_spec() const;
    /* floor((window - reserve) * high_water) for this provider. */
    uint64_t context_budget_tokens() const;
    /* Assembles messages under this provider's ContextBudget. Pinned
     * invariants are preserved; an over-budget pinned set is a typed refusal. */
    ContextAssembly assemble_context(std::vector<ContextMessage> messages) const;

    /* GET /v1/models. On OK fills ids when non-null. */
    SubqStatus probe_models(std::vector<std::string>* ids);

    /* POST /v1/chat/completions. Always sends the full message list; records
     * prefix-reuse accounting on the result. */
    SubqChatResult chat_completion(const std::vector<SubqMessage>& messages,
                                   const SubqChatOptions&         options);

    /* POST /v1/chat/completions with "stream":true, parsed as SSE. Deltas are
     * dispatched to on_event as frames arrive; the final text/reasoning/usage
     * are accumulated into the returned result. See the streaming contract
     * above for the typing rules. An empty on_event is allowed (accumulate
     * only). */
    SubqChatResult chat_stream(const std::vector<SubqMessage>& messages,
                               const SubqChatOptions&         options,
                               const SubqStreamCallback&      on_event);

    /* Prefix-elision turn. When enable_prefix_elision is true, the stable
     * prefix is stored in a conversation once (create) and only the varying
     * last message is added per turn (add items). When false it falls back to
     * chat_completion. The conversation response envelope is returned in
     * content: it is the Conversations API payload, not a chat completion. */
    SubqChatResult conversation_turn(const std::vector<SubqMessage>& messages,
                                     const std::string& metadata_json = {});

    /* ---- Snap decision surface -------------------------------------- */
    /* One narrow judgment: exactly ONE call to the configured snap model,
     * parsed strictly and gated by parse_decision_answer(). A provider or
     * parse failure returns an escalated, typed result - never a verdict. */
    DecisionResult decide(std::string_view question,
                          const DecisionOptions& options = {});

    /* One judgment per question, in order. N questions return N results;
     * every answer is per-question (never shared) and an escalated member is
     * marked individually. */
    std::vector<DecisionResult> decide_batch(const std::vector<std::string>& questions,
                                            const DecisionOptions& options = {});

    /* Conversations API */
    SubqChatResult create_conversation(const std::string& metadata_json,
                                       const std::string& items_json,
                                       std::string*       out_id);
    SubqChatResult add_conversation_items(const std::string& conversation_id,
                                          const std::string& items_json);
    SubqChatResult list_conversation_items(const std::string& conversation_id,
                                           std::string*       out_json = nullptr);
    SubqStatus     delete_conversation(const std::string& conversation_id);

private:
    /* chat_completion()'s body, parameterized by the model id so the Snap
     * decision path can reuse the exact same request/parse/redaction rails
     * without mutating cfg_. */
    SubqChatResult chat_completion_impl(const std::string& model,
                                        const std::vector<SubqMessage>& messages,
                                        const SubqChatOptions& options);

    SubqConfig        cfg_;
    PromptPrefixCache prefix_cache_;
    std::string       conversation_id_;
    std::string       conversation_prefix_key_;
};

} // namespace cyber::fleet
