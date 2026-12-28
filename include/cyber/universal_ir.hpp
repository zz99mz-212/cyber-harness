#pragma once

/* ============================================================================
 * universal_ir - U-Tool-IR / U-Patch-IR and the multi-dialect compiler
 * ============================================================================
 *
 * One canonical intermediate representation crosses the model boundary.
 * Nothing above the transport ever writes OpenAI `tool_calls`, Anthropic
 * `tool_use`, Gemini `functionCall` or a raw unified diff: a request is LOWERED
 * into a provider dialect and a reply is LIFTED back into the canonical IR.
 *
 * U-Tool-IR
 *   UToolSchema { name, description, strict_json_schema }
 *   UToolCall   { call_id, tool_name, args_json, call_sha256 }
 * `strict_json_schema` is restricted to the cyber::guard::compile_json_schema()
 * safe subset. An unsupported keyword is a typed refusal in the backstop
 * (`NODATA:backstop-schema:...`), never a silently permissive grammar.
 * `call_sha256` is the SHA-256 of the canonical invocation (tool name + args),
 * so a call is verifiable independently of its transport encoding.
 *
 * U-Patch-IR
 *   UPatchOpKind  ReplaceAstHole | ReplaceFunctionBody | AnchoredBlockEdit | CreateFile
 *   UPatchOp      one AST/anchor-addressed edit
 *   UPatchBundle  ops + bundle_sha256
 * Every op addresses source by ANCHOR TEXT, never by raw diff line numbers.
 * `expected_anchor_sha256` is a fail-closed staleness check: the SHA-256 of the
 * exact pre-image the op was authored against. If the resolved anchor hashes
 * differently the op is rejected `ERejected:stale-anchor` and nothing is
 * written. `AnchoredBlockEdit` resolves its target with the Tessera-Code
 * 4-tier progressive fuzzy seeker.
 *
 * The 4-tier line seeker (folding Tessera-Code apply-patch seek_sequence.rs):
 *   1 exact lines -> 2 trailing-whitespace-insensitive -> 3 both-ends trimmed
 *   -> 4 Unicode punctuation normalized (smart quotes/dashes) + trimmed.
 * Each tier is tried over the whole haystack before the next one starts, so a
 * match is always the earliest line that satisfies the strongest possible tier.
 *
 * DialectCompiler
 *   lower_request(profile, request) -> WirePayload
 *   lift_response(profile, sent_wire, raw_content, raw_reasoning,
 *                 raw_tool_calls_json, truncated) -> LiftedResponse
 *
 * Lowering emits the provider wire body PLUS an always-present backstop: a
 * strict JSON Schema and its compiled GBNF. A dialect with a native grammar or
 * schema channel carries it on the wire; a dialect without one still gets the
 * harness-side backstop, so validation never depends on provider capability.
 * The token cap is a request field, never folded into the grammar
 * (CW_TOKEN_CAP_BAN hygiene).
 *
 * Lifting is a 4-tier deterministic recovery cascade:
 *   1 NativeStructured  provider tool_calls / whole-content canonical payload,
 *                       strictly verified by the Earley GrammarGuard backstop.
 *   2 ReasoningSplit    reasoning-channel separation (`reasoning` field,
 *                       Anthropic thinking, Gemini thought, inline  thinking).
 *                       NEVER requires a closing think tag when the profile's
 *                       channel is None - the pre-fix TwoStageDecoderFSM
 *                       aborted exactly there.
 *   3 StructuralExtract single JSON object / single C++ block, truncation
 *                       repair, whitespace-normalized anchors.
 *   4 Rejected          typed `ERejected:ir-decode:<detail>` plus a
 *                       GrammarGuard::repair_hint() for the next bounded
 *                       attempt. Malformed output is never accepted.
 *
 * Honesty rules:
 *   - A lift returns `MODEL:ir-lifted` only with a canonical payload; every
 *     other outcome is `ERejected:...` or `NODATA:...` (typed, never empty).
 *   - `recovery_note` names which tier fired and why; nothing is repaired
 *     silently.
 *   - Determinism: same bytes in, same bytes out (no clock, no locale, no
 *     randomness).
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/* Layer 4 lives in `cyber::iso` next to the model profile it lowers for.
 * `model_iso_profile.hpp` owns ReasoningChannel; when it is not present in this
 * checkout the minimal compatible enum below keeps this translation unit
 * self-contained. Both definitions are the same scoped enum with the same
 * enumerators, so the two worlds integrate without an ODR split. */
#if __has_include("cyber/model_iso_profile.hpp")
#include "cyber/model_iso_profile.hpp"
#define CYBER_UNIVERSAL_IR_HAS_MODEL_ISO_PROFILE 1
#endif

namespace cyber::iso {

#if !defined(CYBER_UNIVERSAL_IR_HAS_MODEL_ISO_PROFILE)
/* How a provider surfaces its reasoning channel (fallback definition; the
 * model profile header is the SSOT when it is present). */
enum class ReasoningChannel : std::uint8_t {
    None = 0,             /* no reasoning channel: content is the answer */
    InlineThinkTags = 1,  /*  thinking...</think> inside the content */
    SeparateField = 2,    /* a `reasoning` / `reasoning_content` field */
    AnthropicThinking = 3,/* Anthropic `thinking` blocks */
    GeminiThought = 4,    /* Gemini `thought` parts */
};
#endif

const char* reasoning_channel_name(ReasoningChannel channel) noexcept;

/* The corrected TwoStageDecoderFSM gating rule: a closing `</think>` may be
 * required ONLY for a channel that emits inline think tags. For every other
 * channel (in particular None) the decoder must never wait for one. This is
 * the predicate the FSM should consult instead of scanning for the tag
 * unconditionally. */
bool close_think_tag_required(ReasoningChannel channel) noexcept;

/* ===================== U-Tool-IR ===================== */

struct UToolSchema {
    std::string name;
    std::string description;
    std::string strict_json_schema; /* compile_json_schema() safe subset */
};

struct UToolCall {
    std::string call_id;
    std::string tool_name;
    std::string args_json;   /* canonical RFC-8259 JSON */
    std::string call_sha256; /* SHA-256 of the canonical invocation */
};

/* SHA-256 over "u-tool-call-v1\n<tool_name>\n<args_json>". Stable across
 * transports and independent of call_id (which is provider-assigned). */
std::string canonical_tool_call_sha256(std::string_view tool_name,
                                      std::string_view args_json);

/* Builds a call with call_sha256 filled in. */
UToolCall make_tool_call(std::string call_id, std::string tool_name,
                         std::string args_json);

/* Receipt-shaped JSON for a canonical call (all four fields). */
std::string tool_call_to_json(const UToolCall& call);

/* Tool schema of the model-facing invocation envelope { tool_name, args }
 * (`args` is the RFC-8259 JSON text). */
std::string tool_call_payload_json_schema();
UToolSchema tool_call_envelope_schema();

/* ===================== U-Patch-IR ===================== */

enum class UPatchOpKind : std::uint8_t {
    ReplaceAstHole = 0,
    ReplaceFunctionBody = 1,
    AnchoredBlockEdit = 2,
    CreateFile = 3,
};

std::string_view upatch_op_kind_name(UPatchOpKind kind) noexcept;
std::optional<UPatchOpKind> upatch_op_kind_from_name(std::string_view name) noexcept;

struct UPatchOp {
    UPatchOpKind  kind = UPatchOpKind::ReplaceAstHole;
    std::string   file_path;
    std::string   symbol_name;   /* ReplaceFunctionBody: the function symbol */
    std::uint32_t hole_index = 0; /* ReplaceAstHole: AST hole ordinal */
    /* Fail-closed staleness check. Empty means "the caller did not bind the
     * op to a pre-image" and is recorded as unguarded, never treated as a
     * match. Non-empty: the SHA-256 of the exact resolved pre-image. */
    std::string   expected_anchor_sha256;
    std::string   anchor_before; /* AnchoredBlockEdit: context above */
    std::string   target_span;   /* ReplaceAstHole: hole text; edit: block */
    std::string   anchor_after;  /* AnchoredBlockEdit: context below */
    std::string   replacement;   /* post-image; CreateFile: file content */
};

struct UPatchBundle {
    std::string           bundle_id;
    std::vector<UPatchOp> ops;
    std::string           bundle_sha256;
};

/* SHA-256 of the canonical bundle serialization (bundle_id + every op field,
 * excluding bundle_sha256 itself). */
std::string compute_patch_bundle_sha256(const UPatchBundle& bundle);

/* Fills bundle.bundle_sha256 from compute_patch_bundle_sha256(). */
void seal_patch_bundle(UPatchBundle& bundle);

/* Canonical JSON both ways. from_json is strict: a missing required field, an
 * unknown op kind, a non-object op or a non-array `ops` is a typed error and
 * leaves *out untouched. */
std::string patch_bundle_to_json(const UPatchBundle& bundle);
bool        patch_bundle_from_json(std::string_view json, UPatchBundle* out,
                                  std::string* error);

/* The U-Patch-IR tool schema (model-facing) and the response payload schema. */
UToolSchema patch_tool_schema();
std::string patch_payload_json_schema();

struct UPatchApplyResult {
    bool        ok = false;
    std::string patched_source;
    /* "ok" on success, otherwise a typed reason:
     *   ERejected:stale-anchor | anchor-not-found | anchor-before-not-found |
     *   anchor-after-not-found | symbol-not-found | body-not-found |
     *   empty-anchor | anchor-on-create | create-file-exists | bundle-stale |
     *   empty-bundle */
    std::string reason;
    std::string diagnostic;
};

/* Applies ONE op to `source` (the current file content). Anchors are resolved
 * with the 4-tier seeker; a non-empty expected_anchor_sha256 must equal the
 * SHA-256 of the resolved pre-image or the op is rejected. Nothing is written
 * on failure: patched_source is empty. */
UPatchApplyResult apply_patch_op(std::string_view source, const UPatchOp& op);

/* Applies every op in order to the evolving source. A stale bundle_sha256 (when
 * set) rejects the whole bundle before the first op runs. */
UPatchApplyResult apply_patch_bundle(std::string_view source,
                                     const UPatchBundle& bundle);

/* ===================== Tessera-Code 4-tier fuzzy seeker ===================== */

/* Lines without their '\n'. A trailing newline does not produce a final empty
 * line; an interior blank line does. */
std::vector<std::string> split_lines(std::string_view text);

/* Earliest index >= start_line where `pattern` matches under the strongest
 * tier that can match, or nullopt. See the tier list in the file header. */
std::optional<std::size_t> seek_lines_4tier(
    const std::vector<std::string>& haystack,
    const std::vector<std::string>& pattern,
    std::size_t start_line = 0);

/* ===================== Dialects & lowering ===================== */

enum class WireDialect : std::uint8_t {
    LlamaCppGbnf = 0,
    OpenAiStrictSchema = 1,
    AnthropicMessages = 2,
    GeminiNative = 3,
    SubqSavantReasoning = 4,
    OpenAiCompatBearer = 5,
};

constexpr std::size_t kWireDialectCount = 6;

std::string_view            wire_dialect_name(WireDialect dialect) noexcept;
std::optional<WireDialect>  wire_dialect_from_name(std::string_view name) noexcept;

/* Everything lowering needs to know about the target model. Built from a
 * ModelIsoProfile when model_iso_profile.hpp is present. */
struct LoweringProfile {
    WireDialect      dialect = WireDialect::OpenAiStrictSchema;
    ReasoningChannel reasoning_channel = ReasoningChannel::None;
    std::string      model_id = "subq-savant-1.4";
    /* reasoning_effort is emitted ONLY when the model supports it, and the
     * requested value is clipped to allowed_efforts. */
    bool                     supports_reasoning_effort = false;
    std::vector<std::string> allowed_efforts = {"low", "high", "max"};
    std::string              reasoning_effort = "high";
    /* A fixed-temperature model never receives a temperature field. */
    bool   fixed_temperature = true;
    double temperature = 0.0;
    /* 0 leaves the dialect default in place when thinking is enabled. */
    std::uint32_t thinking_budget_tokens = 0;
    std::uint32_t max_output_tokens = 4096;
};

struct URequest {
    std::string              system_prompt;
    std::vector<UToolSchema> tools;
    std::string              user_content;
    /* Canonical schema the reply payload must satisfy. Empty derives one:
     * the first tool's schema, else the tool-call envelope. */
    std::string expected_payload_schema;
};

struct WirePayload {
    bool        ok = false;
    WireDialect dialect = WireDialect::OpenAiStrictSchema;
    std::string request_json_body;
    /* Always populated, even when the schema is unsupported or absent. */
    std::string compiled_gbnf;
    std::string strict_json_schema;
    /* Typed absence for the backstop (e.g. "NODATA:backstop-schema:...") or
     * the refusal that stopped lowering. Empty when everything resolved. */
    std::string nodata_reason;
    /* Corrected TwoStageDecoderFSM mode for this profile: true only for an
     * inline-think-tag channel. */
    bool fsm_think_expected = false;
    /* True when the request declared tools or a patch contract: a prose reply
     * is then a rejection, not a plain answer. */
    bool expects_structured_payload = false;
    /* Deterministic observations ("effort:clipped:max->low", ...). */
    std::vector<std::string> notes;
};

enum class LiftTier : std::uint8_t {
    NativeStructured = 0,
    ReasoningSplit = 1,
    StructuralExtract = 2,
    Rejected = 3,
};

const char* lift_tier_name(LiftTier tier) noexcept;

struct LiftedResponse {
    bool     ok = false;
    LiftTier tier = LiftTier::Rejected;
    std::string reasoning_trace; /* normalized across all channel shapes */
    std::vector<UToolCall> tool_calls;
    std::optional<UPatchBundle> patch_bundle;
    std::string plain_answer;
    bool        recovery_used = false;
    std::string recovery_note;
    std::string grammar_repair_hint;
    /* "MODEL:ir-lifted" or "ERejected:ir-decode:<detail>". */
    std::string reason;
};

class DialectCompiler {
public:
    /* Lowers a canonical request into `profile.dialect`'s wire body plus the
     * always-present backstop. Never throws; failure is a typed WirePayload. */
    static WirePayload lower_request(const LoweringProfile& profile,
                                     const URequest& request);

    /* Convenience: lower the U-Patch-IR contract for a concrete bundle. The
     * user content carries the canonical bundle JSON; the backstop schema is
     * patch_payload_json_schema(). */
    static WirePayload lower_patch_request(const LoweringProfile& profile,
                                           const UPatchBundle& bundle);

    /* Lifts any provider's raw reply back to canonical IR through the 4-tier
     * cascade. `raw_content` is the content channel, `raw_reasoning` the
     * separate reasoning field (if any), `raw_tool_calls_json` the provider's
     * native structured tool calls (if any). `truncated` enables truncation
     * repair at tier 3. */
    static LiftedResponse lift_response(const LoweringProfile& profile,
                                        const WirePayload& sent_wire,
                                        std::string_view raw_content,
                                        std::string_view raw_reasoning = {},
                                        std::string_view raw_tool_calls_json = {},
                                        bool truncated = false);
};

/* ===================== Lifting helpers ===================== */

struct SplitChannels {
    std::string reasoning;
    std::string content;
    bool        reasoning_was_inline = false;
};

/* Channel-strict separation. Inline tags are split ONLY for
 * ReasoningChannel::InlineThinkTags; every other channel keeps content
 * untouched (an un-tagged reply is never an abort). Separate-field channels
 * take raw_reasoning_field as the reasoning channel. */
SplitChannels split_reasoning_channel(ReasoningChannel channel,
                                      std::string_view raw_content,
                                      std::string_view raw_reasoning_field);

/* Structural extractors. Deterministic and bounded:
 *   extract_single_json_object: the one balanced top-level JSON object in the
 *     text (string/escape aware). nullopt when there is none or when more than
 *     one top-level object makes it ambiguous.
 *   extract_single_cpp_block: the last complete ```-fenced C++ block (language
 *     tag cpp/c++/cc/cxx or empty). nullopt when none.
 *   recover_truncated_fragment: closes an unterminated string and the open
 *     brace/bracket/paren stack of a truncated fragment. Returns the input
 *     unchanged when it is already balanced. */
std::optional<std::string> extract_single_json_object(std::string_view text);
std::optional<std::string> extract_single_cpp_block(std::string_view text);
std::string                recover_truncated_fragment(std::string_view text);

} // namespace cyber::iso
