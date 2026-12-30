#pragma once

/* ===================== Provider transport =============================
 *
 * One call through a provider's OWN kind, plus a pool-backed ideation
 * proposer. This is the bridge between a declarative ProviderSpec and a
 * concrete client:
 *
 *   LlmCall{spec, model, messages, task_class, context_tokens, needs_tools}
 *     -> call_provider
 *     -> LlmReply{ok, provider, model, content, reason, elapsed_ms}
 *
 * Honesty rules (AGENTS.md section 2):
 *   - Every reply carries a TYPED reason. Success is exactly "MODEL:served";
 *     absence is "NODATA:<reason>"; a transport failure is "ETransport:<detail>".
 *   - The API key is read from spec.api_key_env in the environment at call time
 *     and only its PRESENCE is checked. The value is never copied into a reply,
 *     a reason, a receipt or a log: a missing key is
 *     "NODATA:no-api-key:<ENV>" (ENV is "unset" when api_key_env is empty).
 *   - An unsupported kind is "NODATA:provider-kind:<kind>" - never a silent
 *     fallback to another provider's transport.
 *   - The pool assigns (provider, model) per dispatch; the executor uses the
 *     assignment it is given and never picks its own.
 *   - Proposal merging is deterministic: provider asc, model asc, reply order
 *     (the pool's result order, never completion order), then exact dedupe of
 *     (title, thesis, target_file, target_symbol) keeping the first.
 *   - No proposal is a claim: invent() still measures novelty, feasibility and
 *     value. A proposer only ever SUGGESTS ideas.
 * ===================================================================== */

#include "cyber/fog_context.hpp"
#include "cyber/ideation_proposer.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/self_ideation.hpp"
#include "cyber/subq_client.hpp"
#include "cyber/universal_ir.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fleet {

/* Information-gain context forager for prompt assembly.
 *
 * The adapters that can see context (workspace index, KG, git, file reader)
 * enumerate candidate sources into `candidates`; the deterministic forager in
 * cyber::context decides which are worth their token cost under the model's
 * usable budget. Nothing here is provider-specific: the budget is the resolved
 * LimitRegistry row of the assigned (provider, model), so a local LM Studio
 * model and a cloud SubQ model take exactly the same path.
 *
 * `enabled` is the cut-wire: false reproduces the pre-forager prompt exactly.
 * With no candidates the prompt is unchanged even when enabled and the
 * assembly records NODATA:forager-no-context-source
 * (tests/test_provider_transport.cpp is the negative control). `cyber chat
 * --forage` turns it on.
 *
 * Fairness: the forager is bounded by `budget_share` (see below) and the
 * segment it contributes is reserved before the assembly allocates, so it
 * cannot re-divide the history section's pool. The measured differential
 * (tests/test_provider_transport.cpp) reports retained tokens per class at
 * 10/25/50% shares and includes a 100% negative control that evicts history
 * exactly because the bound is gone.
 */
struct ForagePlan {
    bool        enabled = false;
    /* Hard cap in forager units. 0 -> the remaining usable prompt budget.
     * It is always additionally clamped to the fairness share below, so a
     * caller can only ever ask for LESS than the share, never more. */
    uint64_t    budget  = 0;
    /* Fairness bound: the most of the usable prompt budget (window minus
     * pinned system prefix and output reserve) the forager may claim, as a
     * fraction clamped to [0, 1]. Default 0.25.
     *
     * Why it exists: the foraged text used to enter the ContextManager as one
     * more FileExcerpt segment competing with History under the same section
     * pool. FileExcerpt carries the highest section weight (40 vs History's
     * 24), so ANY foraged segment - even a tiny one - re-divided the pool and
     * cut retained history from 3404 to 1299 tokens on identical input. The
     * share caps the forager's own budget AND is reserved before assembly:
     * the forage segment is added pinned (step 1 of the allocator, never
     * evicted, never part of the section weight competition), so history
     * keeps the whole remaining pool and the newest turns keep the full hot
     * pass. Eviction of history is then bounded by the share itself, and the
     * negative control (share = 1.0) shows history being evicted exactly
     * because the bound is gone.
     *
     * 0 disables foraging (the forager gets a zero budget and reports
     * NODATA:zero-budget); 1.0 is the unbounded negative control.
     *
     * Measured on the 8k differential (history-retained / forage-retained,
     * token counts from the assembly receipt): off 3391/0, 10% 3091/649,
     * 25% 2771/1309, 50% 1851/3253, 100% 11/7141. History loss tracks
     * ~0.43 x the share, so it stays inside the bound at every setting; the
     * 100% row is the control that shows the bound is what protects it. */
    double      budget_share = 0.25;
    /* Persist the SHA-bound receipt here. Empty -> not persisted (the assembly
     * receipt still carries the sha). The CLI points this at the control DB
     * directory. */
    std::string receipt_path;
    /* Repository HEAD recorded beside the receipt. Empty is typed absence. */
    std::string head_sha;
    /* Candidate sources, already enumerated by the available adapters. */
    std::vector<cyber::context::ForageSource> candidates;
    cyber::context::ForageWeights            weights{};
};

/* One provider call request. spec is a copy of the registry entry (the key is
 * named, never carried); model is the model id the pool assigned. */
struct LlmCall {
    ProviderSpec             spec;
    std::string              model;
    std::vector<SubqMessage> messages;
    std::string              task_class;
    uint64_t                 context_tokens = 0;
    bool                     needs_tools    = false;

    /* Optional requested reasoning effort (low|medium|high|max). Empty means
     * "use the provider's declared default". It is only ever put on the wire
     * when the provider declares support AND the effort is in its allowed
     * set; otherwise the call is refused with a typed reason. */
    std::string              reasoning_effort;

    /* Optional caller-requested completion token ceiling (0 = transport
     * governed). Forwarded to the provider wire; never invents a value. */
    int                      max_tokens = 0;

    /* Declared tools for dialects with a native structured tool channel:
     * Anthropic `tools:[{name,input_schema}]` and Gemini
     * `tools:[{functionDeclarations}]`. Empty - the default - means the tools
     * field is omitted entirely (never an empty array). The canonical
     * U-Tool-IR type is used so nothing above the transport writes a
     * provider-specific tool shape. */
    std::vector<cyber::iso::UToolSchema> tools;

    /* Optional JSON Schema for structured output. Gemini carries it as
     * generationConfig.responseSchema (with responseMimeType
     * "application/json"); Anthropic has no schema field, so it is validated
     * harness-side through json_schema_grammar like every other backstop.
     * Empty omits the schema pair entirely. */
    std::string response_schema_json;

    /* Constrained-decoding grammar for this call, as GBNF text (llama.cpp
     * grammar syntax; compile_json_schema().gbnf produces one from a JSON
     * Schema). Empty - the default - is unconstrained and byte-for-byte the
     * old request. Per provider kind:
     *   - "lmstudio" (llama.cpp-backed): the request carries the grammar as
     *     the `grammar` field (through ChatCompletionRequest::extra_json_fields)
     *     and the streamed answer is still consumed through the harness mask.
     *   - "subq" / "openai_compatible": the verified bearer transport has no
     *     grammar field (SubqChatOptions carries none), so nothing is added to
     *     the payload; the harness validates the decoded text against the
     *     grammar and a non-derivation is rejected with
     *     ERejected:grammar:<detail> (a model rejection the pool can retry).
     * Unparsable grammar text is a typed refusal before any request:
     * NODATA:grammar-text:<detail>. */
    std::string              json_schema_grammar;

    /* Information-gain context forager for prompt assembly. Its candidates
     * come from the adapters that can see context; the forager owns the
     * decision. */
    ForagePlan               forage;

    /* Explicit prefix-cache reuse request. When true, a row classified as
     * Q4_K_M divergence risk refuses the call before transport with
     * NODATA:kv-cache-divergent:Q4_K_M instead of silently reusing a cache. */
    bool                     require_prefix_reuse = false;

    /* Plan 36 egress policy (REQ-36-13 / REQ-36-20). The structural data class
     * of the request ("public", "internal", "confidential", "restricted",
     * "secret", "pii", "quarantine"). Empty means "not declared": the outbound
     * message payload is still classified, and the merged class drives the
     * same fail-closed policy. A restricted class never reaches a non-ZDR
     * cloud surface or any batch surface. */
    std::string              data_class;

    /* Hard zero-retention gate: a non-local provider without explicit ZDR
     * eligibility is refused even for a non-restricted class. */
    bool                     require_zero_retention = false;

    /* Redact detected credentials / private-key blocks / e-mail addresses from
     * outbound message content (default on). false is the cut-wire used only
     * by tests that assert the unredacted wire shape. */
    bool                     redact_sensitive_payload = true;
};

/* Where LlmCall::json_schema_grammar is enforced for a provider kind:
 *   "provider:grammar"  the request carries the grammar (llama.cpp `grammar`);
 *   "harness:validate"  no grammar field on the wire: decoded text is checked;
 *   "NODATA:provider-kind:<kind>"  this kind has no transport here.
 * Pure: it describes the wiring, it does not call a provider. */
std::string grammar_enforcement_for(std::string_view provider_kind);

/* One provider call reply.
 *
 * reason is:
 *   "MODEL:served"                  on success (ok == true)
 *   "NODATA:no-api-key:<ENV>"        the key env is unset/empty
 *   "NODATA:provider-kind:<kind>"    the kind has no transport here
 *   "NODATA:empty-response"          the provider answered with no content
 *   "EProvider:auth:401"            the provider rejected the credential
 *                                   (provider-fatal: never retried)
 *   "ETransport:ERateLimited:429"    rate limited after the bounded retry
 *                                   (retryable: the pool may fail over)
 *   "ETransport:EProtocol:<detail>"  a malformed reply (never empty success)
 *   "ETransport:<detail>"           a typed transport failure
 * It NEVER contains an API key value. */
struct LlmReply {
    bool        ok = false;
    std::string provider;
    std::string model;
    std::string content;
    /* Reasoning channel, kept SEPARATE from content (a provider's own
     * reasoning field or an inline  thinking...</think> block). Empty when the
     * model published none. A non-reasoning reply is never an abort: its
     * whole text is content. */
    std::string reasoning;
    /* Native structured tool calls as canonical JSON:
     * `[{"id":"...","name":"...","arguments":<json>}]` (id is empty when the
     * provider assigns none, e.g. Gemini functionCall). Empty when the reply
     * carried none. Tool calls are NEVER folded into content. */
    std::string tool_calls_json;
    /* Finish reason and token usage of the answer that produced `content`.
     * They are carried here instead of being dropped at this seam:
     * finish_reason is canonical ("stop", "length", ...) or a typed NODATA
     * token (normalize_finish_reason), and usage.*_reported says whether each
     * counter was actually measured. Untouched counters stay 0 with their flag
     * false - never presented as a measurement. */
    std::string      finish_reason = "NODATA:finish-reason-not-reported";
    SubqFinishReason finish_kind   = SubqFinishReason::NotReported;
    SubqUsage        usage;
    std::string reason;
    uint64_t    elapsed_ms = 0;
};

/* Host part of scheme://host[:port]/path (brackets of an IPv6 literal are
 * stripped, matching the harness URL parser). Empty when the URL has no
 * authority. Pure and total: never throws. */
std::string url_host(std::string_view url);

/* One call through the provider's OWN kind. Never throws.
 *
 * - "subq":           SubqClient with the spec's base_url/api_key_env/model,
 *                     allowed_hosts = {url_host(base_url)}; reasoning_effort
 *                     is the provider's declared default (or LlmCall's
 *                     requested one) only when the provider declares support;
 *                     a non-OK status is ETransport:<status-name>.
 * - "lmstudio":       LmStudioClient with the spec's base_url/default_model/
 *                     context_window_tokens; one chat_completion_stream
 *                     request collecting tokens; a non-OK stream result is
 *                     ETransport:<typed status code>.
 * - "openai_compatible": the verified OpenAI-compatible bearer transport
 *                     (SubqClient) pointed at the spec's base_url with the
 *                     spec's api_key_env and the assigned model. The extra
 *                     reasoning_effort field is accepted by OpenAI-compatible
 *                     servers; a rejection is a typed ETransport, never a
 *                     silent fallback.
 * - dialect "anthropic" (AnthropicMessages): POST /v1/messages with the
 *                     x-api-key + anthropic-version headers, lowering
 *                     system/messages/tools/thinking and lifting text,
 *                     thinking and tool_use blocks into the canonical reply.
 * - dialect "gemini" (GeminiNative): POST
 *                     /v1beta/models/<model>:generateContent with
 *                     contents/generationConfig/tools, lifting text, thought
 *                     and functionCall parts.
 * - anything else:    NODATA:provider-kind:<kind>.
 *
 * The two native dialects are selected by the DECLARED dialect (the provider
 * table's `dialect` key), so an openai_compatible-kind provider that declared
 * `dialect = "anthropic"` speaks Anthropic, never the OpenAI bearer shape.
 * They never send a field their dialect does not have: no reasoning_effort
 * (thinking is Anthropic's/Gemini's own channel), no tools when none were
 * declared, no temperature.
 *
 * A missing key env is checked BEFORE any client is constructed, and an empty
 * base_url is ETransport:empty-base-url (never the client's default host). */
LlmReply call_provider(const LlmCall& call);

/* ---- Opt-in SSE streaming ------------------------------------------------
 * A sink for one streamed provider call. on_content receives incremental
 * answer text and returns false to abort the read; on_reasoning receives
 * reasoning deltas on a SEPARATE channel (never merged into the answer). Either
 * callback may be empty. A throwing callback is contained by the client into a
 * typed failure, exactly as chat_stream documents. */
struct LlmStreamSink {
    std::function<bool(std::string_view)> on_content;
    std::function<void(std::string_view)> on_reasoning;
};

/* Streaming variant of call_provider() for the bearer transports ("subq" and
 * "openai_compatible"). Every other kind (lmstudio, the native anthropic /
 * gemini dialects, an unsupported kind) returns exactly call_provider()'s
 * reply: no wire change and no invented stream. *streamed (when set) is true
 * only when an SSE stream was actually attempted.
 *
 * On success the reply equals the non-streaming reply (content, reasoning,
 * finish reason, usage). A stream failure is NEVER a completed answer:
 * ok == false, content is empty, and reason is the typed
 * "ETransport:<status>:<code>[:detail]" (a sink abort is
 * "ETransport:stream_aborted"). Partial text was delivered only through the
 * sink, never through the reply. */
LlmReply call_provider_stream(const LlmCall& call, const LlmStreamSink& sink,
                              bool* streamed = nullptr);

/* call_provider_stream() with at most ONE explicit fallback. *trace (when set)
 * is one of:
 *   "stream:complete"                   the stream reached [DONE];
 *   "stream:unsupported"                the kind does not stream here: the
 *                                       ordinary call_provider() reply follows;
 *   "fallback:non-streaming:<reason>"    the stream failed BEFORE any answer
 *                                       delta, so the non-streaming call ran
 *                                       once and its reply follows;
 *   "stream-error:<reason>"             the stream failed after a partial
 *                                       answer (never retried: that would
 *                                       duplicate it);
 *   "stream-aborted:<reason>"           the sink aborted (never retried).
 * The returned reply is never a partial answer presented as complete. */
LlmReply call_provider_stream_or_fallback(const LlmCall& call,
                                          const LlmStreamSink& sink,
                                          std::string* trace);

/* The opt-in chat streaming gate. --stream wins, --no-stream disables, and
 * otherwise only an interactive stdout streams: a non-TTY caller without
 * --stream never does. Pure, so the CLI flag policy is testable without a TTY. */
bool chat_stream_enabled(bool stream_requested, bool stream_disabled,
                         bool stdout_is_tty);

/* The model transport a pool-backed proposer uses. Tests inject fakes. */
using ProviderCallFn = std::function<LlmReply(const LlmCall&)>;

/* Pool-backed ideation proposer.
 *
 * On invocation it builds the prompt ONCE with
 * build_proposer_prompt(seeds, brief, max_ideas), creates one PoolDispatch per
 * (provider, model) in registry.failover_order() (id
 * "proposal:<provider>:<model>", prompt_sha = sha256 of the prompt,
 * context_tokens = ceil(prompt bytes / 4), task_class "ideation"), and runs
 * pool.dispatch_all. json_schema_grammar (GBNF text, empty = unconstrained) is
 * copied into every PoolDispatch and then into the LlmCall the executor builds.
 * The executor resolves the spec by the ASSIGNED provider
 * name, builds LlmCall{spec, assigned model, one user message = prompt} and
 * calls `call`.
 *
 * Then it parses every successful reply with parse_proposals, merges the
 * results deterministically and dedupes exact duplicates. Failures and parse
 * errors are accumulated into *nodata as "<provider>/<model>:<reason>". When
 * no dispatch succeeded it returns {} and appends NODATA:proposal:no-provider.
 * A missing `call` is NODATA:proposal:no-transport.
 *
 * `pool` and `registry` must outlive the returned proposer. */
invent::IdeationProposer make_pool_proposer(ProviderPool& pool,
                                            ProviderRegistry& registry,
                                            ProviderCallFn call,
                                            std::string brief = {},
                                            std::string json_schema_grammar = {},
                                            std::uint32_t prompt_window_tokens = 0);

/* Executes ONE assigned dispatch of the pool proposer: resolves the assigned
 * provider's spec, builds the transport LlmCall (one user message = prompt),
 * APPLIES THE DISPATCH REQUEST TO THE LlmCall via apply_dispatch_request()
 * (task class, context tokens, needs-tools, grammar, tools, response schema and
 * reasoning effort), calls `call`, validates the reply and returns the pinned
 * PoolResult. served_content receives the reply text when the attempt is ok.
 *
 * The assigned provider's DECLARED dialect still decides what reaches the wire:
 * a field the dialect has no channel for is never sent, and a requested
 * reasoning effort the provider did not declare is a typed refusal
 * (NODATA:reasoning-effort-unsupported:<effort>), never a silent field.
 *
 * Exposed so the transport suite can drive the exact production attempt
 * against a loopback mock server instead of a copy. */
PoolResult execute_pool_proposal_attempt(const PoolDispatch& dispatch,
                                         const std::string& provider,
                                         const std::string& model,
                                         const ProviderRegistry& registry,
                                         const ProviderCallFn& call,
                                         const std::string& prompt,
                                         std::string* served_content);

/* ===================== Offline conformance / trap detectors ============
 *
 * The five mandatory heterogeneity traps (Plan 36 §2) and the dialect SSE
 * torture suite are implemented here as deterministic, injectable helpers so
 * they can be driven offline before any live-provider claim. None of them
 * asserts success from HTTP 200 alone. */

enum class SseDialect { OpenAiDelta, OpenAiTyped, AnthropicNamed };

struct SseDialectParseResult {
    bool                  ok = false;
    bool                  terminal_seen = false;
    std::string           status;
    std::vector<SseEvent> events;
    std::string           error;
};

/* Byte-split torture parser that knows the three dialect terminal markers:
 * OpenAI delta = data [DONE], OpenAI typed = response.completed event/type,
 * Anthropic named = message_stop event/type. A stream without its marker is
 * NODATA:sse-byte-split-truncated, never a completed answer. */
SseDialectParseResult parse_sse_dialect_chunked(
    SseDialect dialect, std::string_view full_stream,
    const std::vector<std::size_t>& split_sizes);

/* Trap #1: template / tool-dialect lie. Checks the wire body for the native
 * tool-call shape of the declared dialect; prose or an ignored tool schema is
 * RED:tool-dialect-lie even on HTTP 200. */
struct ToolDialectCanaryResult {
    bool        native_tool_call = false;
    bool        lie_detected = false;
    std::string status;
    std::string evidence;
};
ToolDialectCanaryResult detect_tool_dialect_lie(std::string_view dialect,
                                                std::string_view body);

/* Trap #2: context-window lie / silent truncation. finish_reason length,
 * incomplete_details, or exhausted reasoning tokens is a typed truncation
 * even when HTTP is 200 and text is non-empty. */
struct TruncationAudit {
    bool        complete = false;
    bool        silent_truncation = false;
    std::string status;
    std::string reason;
    std::string evidence;
};
TruncationAudit audit_finish_evidence(int http_status,
                                      std::string_view finish_reason,
                                      std::string_view incomplete_details = {},
                                      bool reasoning_tokens_exhausted = false);

/* Trap #3: rejected vs accepted-and-ignored vs aliased parameters. Compares a
 * baseline response and the perturbed response for the same request; no
 * output/usage delta on two 200s is RED:ignored-param-trap, never "honored". */
struct ParamEffectResult {
    std::string effect;   /* honored | ignored | rejected | inconclusive */
    std::string status;   /* MODEL:param-effect-honored | RED:ignored-param-trap | ... */
    std::string evidence;
};
ParamEffectResult classify_param_effect(std::string_view param,
                                        const HttpResponse& baseline,
                                        const HttpResponse& perturbed);
ParamEffectResult probe_param_effect(const ProbeTransport& transport,
                                     const ProbeRequest& baseline,
                                     const ProbeRequest& perturbed,
                                     std::string_view param);

/* Trap #5: reasoning-state replay coupling. A mutated/dropped opaque
 * reasoning block must be rejected or produce a quality/usage delta; silent
 * acceptance with an identical answer is inconclusive, not a pass. */
struct ReasoningReplayResult {
    bool        tampered = false;
    std::string status;
    std::string evidence;
};
ReasoningReplayResult check_reasoning_replay_tamper(
    std::string_view original_reasoning,
    std::string_view replayed_reasoning,
    int replay_http_status,
    const DialectParsedReply& baseline,
    const DialectParsedReply& replayed);

/* Deterministic JSON receipt for one proposer run: per result (id order)
 * id/provider/model/ok/reason/output_sha, then the merged proposal count.
 * No timing, no key, no runtime scheduling decision. */
std::string proposer_receipt_json(const std::vector<PoolResult>& results,
                                  const std::vector<invent::ProposedIdea>& merged);

/* Deterministic, side-effect-free view of how one call's prompt is fitted:
 * the exact messages that would be sent, the token counts, the assembly
 * decision and the forager receipt (empty when the forager did not run).
 * Exposed so the transport suite can verify the assembled prompt, the
 * provenance markers and the cut-wire without a provider. It never performs
 * provider I/O; the forager only touches the adapters/candidates on the call. */
struct PromptFitPreview {
    std::vector<SubqMessage> messages;
    uint64_t    window_tokens         = 0;
    uint64_t    output_reserve_tokens = 0;
    uint64_t    budget_tokens         = 0;
    uint64_t    tokens_before         = 0;
    uint64_t    tokens_after          = 0;
    bool        fits                 = false;
    std::string window_source;
    std::string tokenizer;
    std::string assembly;
    std::string nodata;
    /* Forager evidence. ran == false means the cut-wire was off (or the
     * prompt never needed assembly). */
    bool        forage_ran          = false;
    std::string forage_nodata;
    std::string forage_receipt;     // ForageReceipt::serialize()
    std::string forage_sha256;
    std::string forage_persist;
    std::vector<std::string> forage_selected_ids;

    /* Fairness measurement of the assembly, taken from its own receipt
     * (sections.<kind>.tokens_kept). All zero when no assembly ran. The three
     * class counts do not include role tokens, so they are comparable across
     * configurations; `forage_allowance` is the share the forager was allowed
     * (budget_share of the usable budget after the pinned prefix). */
    uint64_t    forage_allowance    = 0;
    uint64_t    tokens_pinned       = 0;
    uint64_t    tokens_history      = 0;
    uint64_t    tokens_forage       = 0;
};

PromptFitPreview preview_prompt_fit(const LlmCall& call);

/* Per-dispatch context receipt as one line of JSON: the BrainFog partition of
 * the assigned model's window (window, output reserve, budget) and the prompt
 * token count before/after fitting, plus fits and a typed nodata reason.
 * Pure: it never calls the provider. */
std::string provider_context_receipt_json(const LlmCall& call);

/* Admission/observation/ledger counters as one line of JSON: admitted,
 * released, refused, observed, ledger_rows, in_flight. admitted == released
 * and in_flight == 0 after every call is the balance canary. */
std::string provider_runtime_telemetry_json();

} // namespace cyber::fleet
