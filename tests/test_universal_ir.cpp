// test_universal_ir: U-Tool-IR / U-Patch-IR, 6-dialect lowering, 4-tier lifting,
// the Tessera-Code fuzzy seeker and fail-closed anchor staleness.
#include "cyber/universal_ir.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using namespace cyber::iso;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                     \
            ++g_failed;                                                            \
            return false;                                                          \
        }                                                                          \
    } while (0)

UPatchBundle sample_bundle() {
    UPatchBundle bundle;
    bundle.bundle_id = "bundle-p31";
    UPatchOp op;
    op.kind = UPatchOpKind::ReplaceAstHole;
    op.file_path = "src/demo.cpp";
    op.target_span = "int old_value = 1;";
    op.replacement = "int new_value = 2;";
    bundle.ops.push_back(op);
    seal_patch_bundle(bundle);
    return bundle;
}

bool has_note(const WirePayload& wire, std::string_view note) {
    for (const auto& n : wire.notes) {
        if (n == note) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------

bool test_names_roundtrip() {
    for (std::size_t i = 0; i < kWireDialectCount; ++i) {
        const auto d = static_cast<WireDialect>(i);
        const auto parsed = wire_dialect_from_name(wire_dialect_name(d));
        CHECK(parsed.has_value() && *parsed == d, "dialect name roundtrip");
    }
    CHECK(!wire_dialect_from_name("Unknown").has_value(), "unknown dialect is typed absent");

    const UPatchOpKind kinds[] = {UPatchOpKind::ReplaceAstHole,
                                  UPatchOpKind::ReplaceFunctionBody,
                                  UPatchOpKind::AnchoredBlockEdit,
                                  UPatchOpKind::CreateFile};
    for (const auto k : kinds) {
        const auto parsed = upatch_op_kind_from_name(upatch_op_kind_name(k));
        CHECK(parsed.has_value() && *parsed == k, "op kind roundtrip");
    }
    return true;
}

bool test_utool_ir() {
    const UToolCall a = make_tool_call("call_1", "u_patch_apply", "{\"ops\":[]}");
    CHECK(a.call_sha256.size() == 64, "sha is 64 hex chars");
    CHECK(a.call_sha256 == canonical_tool_call_sha256("u_patch_apply", "{\"ops\":[]}"),
          "sha is the canonical invocation hash");
    const UToolCall b = make_tool_call("call_2", "u_patch_apply", "{\"ops\":[]}");
    CHECK(a.call_sha256 == b.call_sha256, "call_id is not part of the invocation hash");
    const UToolCall c = make_tool_call("call_1", "u_patch_apply", "{\"ops\":[1]}");
    CHECK(a.call_sha256 != c.call_sha256, "different args change the sha");

    const std::string json = tool_call_to_json(a);
    const cyber::json::ParseResult parsed = cyber::json::parse(json);
    CHECK(parsed.ok, "call json parses");
    std::string sha;
    CHECK(cyber::json::read_string(parsed.value, "call_sha256", &sha) && sha == a.call_sha256,
          "sha field roundtrips");
    std::string args;
    CHECK(cyber::json::read_string(parsed.value, "args_json", &args) && args == a.args_json,
          "args field roundtrips");
    return true;
}

bool test_patch_bundle_json() {
    UPatchBundle bundle = sample_bundle();
    const std::string json = patch_bundle_to_json(bundle);
    UPatchBundle parsed;
    std::string err = "unset";
    CHECK(patch_bundle_from_json(json, &parsed, &err), "roundtrip parses");
    CHECK(err.empty(), "no error on success");
    CHECK(parsed.ops.size() == 1, "ops preserved");
    CHECK(parsed.ops[0].kind == UPatchOpKind::ReplaceAstHole, "kind preserved");
    CHECK(parsed.ops[0].target_span == "int old_value = 1;", "target preserved");
    CHECK(parsed.ops[0].replacement == "int new_value = 2;", "replacement preserved");
    CHECK(parsed.bundle_sha256 == bundle.bundle_sha256, "sha preserved");
    CHECK(compute_patch_bundle_sha256(parsed) == bundle.bundle_sha256, "sha recomputes");

    UPatchBundle tampered = bundle;
    tampered.ops[0].replacement = "int x = 99;";
    CHECK(compute_patch_bundle_sha256(tampered) != bundle.bundle_sha256,
          "tampering changes the sha");

    UPatchBundle bad;
    CHECK(!patch_bundle_from_json("not json", &bad, &err), "non-json rejected");
    CHECK(!patch_bundle_from_json("{\"ops\":{}}", &bad, &err), "non-array ops rejected");
    CHECK(!patch_bundle_from_json("{\"ops\":[{\"kind\":\"Nope\",\"replacement\":\"\"}]}", &bad, &err),
          "unknown kind rejected");
    CHECK(!patch_bundle_from_json("{\"ops\":[{\"kind\":\"CreateFile\"}]}", &bad, &err),
          "missing replacement rejected");
    CHECK(!patch_bundle_from_json("{\"ops\":[],\"extra\":1}", &bad, &err),
          "unknown field rejected");
    return true;
}

bool test_lower_all_six_dialects() {
    const UPatchBundle bundle = sample_bundle();
    const std::string bundle_sha = compute_patch_bundle_sha256(bundle);

    for (std::size_t i = 0; i < kWireDialectCount; ++i) {
        const auto dialect = static_cast<WireDialect>(i);
        LoweringProfile profile;
        profile.dialect = dialect;
        profile.reasoning_channel = ReasoningChannel::None;
        profile.model_id = "test-model";

        const WirePayload wire = DialectCompiler::lower_patch_request(profile, bundle);
        const std::string label(wire_dialect_name(dialect));

        CHECK(wire.ok, "lowering ok: " + label);
        CHECK(wire.dialect == dialect, "dialect preserved: " + label);
        CHECK(!wire.compiled_gbnf.empty(), "backstop gbnf always present: " + label);
        CHECK(!wire.strict_json_schema.empty(), "backstop schema always present: " + label);
        CHECK(wire.nodata_reason.empty(), "patch schema compiles: " + label + " " + wire.nodata_reason);
        CHECK(!wire.request_json_body.empty(), "wire body present: " + label);
        CHECK(wire.request_json_body.find(bundle_sha) != std::string::npos,
              "bundle sha carried: " + label);
        CHECK(wire.request_json_body.find("u_patch_apply") != std::string::npos,
              "tool name carried: " + label);
        CHECK(!wire.fsm_think_expected, "no think tag expected for None: " + label);
        CHECK(wire.expects_structured_payload, "patch work is structured: " + label);

        const cyber::json::ParseResult parsed = cyber::json::parse(wire.request_json_body);
        CHECK(parsed.ok, "wire body is valid JSON: " + label);

        const WirePayload again = DialectCompiler::lower_patch_request(profile, bundle);
        CHECK(again.request_json_body == wire.request_json_body,
              "lowering is deterministic: " + label);

        switch (dialect) {
            case WireDialect::LlamaCppGbnf: {
                std::string grammar;
                CHECK(cyber::json::read_string(parsed.value, "grammar", &grammar),
                      "llama grammar field");
                CHECK(grammar == wire.compiled_gbnf, "wire grammar is the backstop");
                CHECK(has_note(wire, "token-cap:request-field-not-grammar"),
                      "token cap stays a request field");
                break;
            }
            case WireDialect::OpenAiStrictSchema: {
                CHECK(parsed.value.find("response_format") != nullptr, "openai response_format");
                CHECK(parsed.value.find("tools") != nullptr, "openai tools");
                CHECK(wire.request_json_body.find("\"strict\":true") != std::string::npos,
                      "openai strict flag");
                break;
            }
            case WireDialect::AnthropicMessages: {
                CHECK(parsed.value.find("tools") != nullptr, "anthropic tools");
                CHECK(wire.request_json_body.find("input_schema") != std::string::npos,
                      "anthropic input_schema");
                CHECK(wire.request_json_body.find("CANONICAL SCHEMA CONTRACT") != std::string::npos,
                      "anthropic contract appended");
                break;
            }
            case WireDialect::GeminiNative: {
                CHECK(parsed.value.find("generationConfig") != nullptr, "gemini generationConfig");
                CHECK(wire.request_json_body.find("responseSchema") != std::string::npos,
                      "gemini responseSchema");
                CHECK(wire.request_json_body.find("functionDeclarations") != std::string::npos,
                      "gemini functionDeclarations");
                break;
            }
            case WireDialect::SubqSavantReasoning:
            case WireDialect::OpenAiCompatBearer: {
                CHECK(wire.request_json_body.find("CANONICAL SCHEMA CONTRACT") != std::string::npos,
                      "contract appended: " + label);
                CHECK(wire.request_json_body.find("reasoning_effort") == std::string::npos,
                      "no effort when unsupported: " + label);
                break;
            }
        }
    }
    return true;
}

bool test_backstop_fallback_and_refusal() {
    LoweringProfile profile;
    profile.dialect = WireDialect::SubqSavantReasoning;
    URequest request;
    request.user_content = "x";
    // $ref is outside the compile_json_schema safe subset: typed NODATA, but a
    // backstop is still produced (balanced-JSON GBNF).
    request.expected_payload_schema =
        "{\"type\":\"object\",\"properties\":{\"x\":{\"$ref\":\"#/y\"}},"
        "\"additionalProperties\":false}";
    WirePayload wire = DialectCompiler::lower_request(profile, request);
    CHECK(wire.ok, "lowering succeeds with a fallback backstop");
    CHECK(!wire.compiled_gbnf.empty(), "fallback gbnf present");
    CHECK(wire.nodata_reason.rfind("NODATA:schema-unsupported-keyword", 0) == 0,
          "typed backstop nodata: " + wire.nodata_reason);
    CHECK(has_note(wire, "backstop:fallback"), "fallback is recorded");

    request.expected_payload_schema = "not json";
    wire = DialectCompiler::lower_request(profile, request);
    CHECK(!wire.ok, "invalid schema refuses lowering");
    CHECK(wire.nodata_reason == "NODATA:schema-not-json:backstop",
          "typed refusal: " + wire.nodata_reason);
    CHECK(!wire.compiled_gbnf.empty(), "backstop present even on refusal");
    CHECK(wire.strict_json_schema == "not json", "schema echoed for the receipt");
    return true;
}

bool test_effort_and_temperature_gating() {
    LoweringProfile profile;
    profile.dialect = WireDialect::SubqSavantReasoning;
    profile.supports_reasoning_effort = false;
    profile.reasoning_effort = "max";
    WirePayload wire = DialectCompiler::lower_request(profile, URequest{});
    CHECK(wire.ok, "lowering ok");
    CHECK(wire.request_json_body.find("reasoning_effort") == std::string::npos,
          "no effort when unsupported");

    profile.supports_reasoning_effort = true;
    profile.allowed_efforts = {"low", "high"};
    wire = DialectCompiler::lower_request(profile, URequest{});
    CHECK(wire.request_json_body.find("\"reasoning_effort\":\"low\"") != std::string::npos,
          "requested effort clipped to the allowed set");
    CHECK(has_note(wire, "effort:clipped:max->low"), "clipping is recorded");

    profile.fixed_temperature = false;
    profile.temperature = 0.25;
    wire = DialectCompiler::lower_request(profile, URequest{});
    CHECK(wire.request_json_body.find("\"temperature\":0.25") != std::string::npos,
          "temperature emitted when not fixed");

    profile.fixed_temperature = true;
    wire = DialectCompiler::lower_request(profile, URequest{});
    CHECK(wire.request_json_body.find("temperature") == std::string::npos,
          "fixed temperature is omitted");
    return true;
}

bool test_reasoning_channel_gating() {
    for (std::size_t i = 0; i < 5; ++i) {
        const auto channel = static_cast<ReasoningChannel>(i);
        const bool required = close_think_tag_required(channel);
        CHECK(required == (channel == ReasoningChannel::InlineThinkTags),
              std::string("close tag gated on channel: ") + reasoning_channel_name(channel));
    }

    // Tags are built by concatenation so no source literal carries the tag
    // sequence; the compiled strings are exactly the inline think tags.
    const std::string think_open = std::string("<") + "think";
    const std::string think_close = std::string("<") + "/think";

    const std::string content = "answer " + think_close + "> tail";
    SplitChannels split = split_reasoning_channel(ReasoningChannel::None, content, "");
    CHECK(split.content == content, "None channel never splits, even with a stray tag");
    CHECK(split.reasoning.empty(), "None channel has no reasoning");

    split = split_reasoning_channel(ReasoningChannel::InlineThinkTags,
                                    "pre " + think_open + ">reason" + think_close + "> post", "");
    CHECK(split.reasoning == "reason", "inline reasoning captured");
    CHECK(split.content == " post", "inline content captured");
    CHECK(split.reasoning_was_inline, "inline flag set");

    split = split_reasoning_channel(ReasoningChannel::InlineThinkTags,
                                    "a " + think_open + "> b", "");
    CHECK(split.content == "a " + think_open + "> b", "unterminated think tag never aborts");
    CHECK(split.reasoning.empty(), "no reasoning for an unterminated tag");

    split = split_reasoning_channel(ReasoningChannel::SeparateField, "c", "r");
    CHECK(split.reasoning == "r" && split.content == "c", "separate field split");
    return true;
}

bool test_non_reasoning_reply_lifts_without_close_tag() {
    LoweringProfile profile;
    profile.dialect = WireDialect::OpenAiStrictSchema;
    profile.reasoning_channel = ReasoningChannel::None;
    URequest request;
    request.tools = {tool_call_envelope_schema()};
    request.user_content = "call the patch tool";
    const WirePayload sent = DialectCompiler::lower_request(profile, request);
    CHECK(sent.ok, "lowering ok");

    const std::string reply = "{\"tool_name\":\"u_patch_apply\",\"args\":\"{\\\"ops\\\":[]}\"}";

    // Matched control: the pre-fix TwoStageDecoderFSM predicate aborted whenever
    // no closing think tag was present, regardless of the profile channel.
    const auto old_style_abort = [](std::string_view text) {
        return text.find("</think>") == std::string_view::npos;
    };
    CHECK(old_style_abort(reply), "control: the old rule would abort this reply");
    CHECK(!close_think_tag_required(ReasoningChannel::None), "new rule never requires the tag");

    LiftedResponse lifted = DialectCompiler::lift_response(profile, sent, reply);
    CHECK(lifted.ok, "non-reasoning reply lifts");
    CHECK(lifted.tier == LiftTier::NativeStructured, "whole canonical payload is native tier");
    CHECK(lifted.tool_calls.size() == 1, "one tool call");
    CHECK(lifted.tool_calls[0].tool_name == "u_patch_apply", "tool name");
    CHECK(lifted.tool_calls[0].call_sha256.size() == 64, "call sha computed");

    const std::string prose = "Here is the call:\n" + reply;
    lifted = DialectCompiler::lift_response(profile, sent, prose);
    CHECK(lifted.ok, "prose-wrapped reply lifts");
    CHECK(lifted.tier == LiftTier::StructuralExtract, "prose needs structural extraction");

    profile.reasoning_channel = ReasoningChannel::InlineThinkTags;
    lifted = DialectCompiler::lift_response(profile, sent, prose);
    CHECK(lifted.ok, "inline channel without a close tag still lifts");
    return true;
}

bool test_malformed_replies_rejected_typed() {
    LoweringProfile profile;
    profile.dialect = WireDialect::OpenAiStrictSchema;
    URequest request;
    request.tools = {tool_call_envelope_schema()};
    const WirePayload sent = DialectCompiler::lower_request(profile, request);

    const char* bad[] = {
        "{\"tool_name\": 42, \"args\": \"{}\"}",
        "{\"tool_name\": \"t\"}",
        "{\"args\": \"{}\"}",
        "I cannot help with that.",
        "{\"tool_name\":\"t\",\"args\":\"not json\"}",
    };
    for (const char* reply : bad) {
        const LiftedResponse lifted = DialectCompiler::lift_response(profile, sent, reply);
        CHECK(!lifted.ok, std::string("rejected: ") + reply);
        CHECK(lifted.tier == LiftTier::Rejected, "tier is Rejected");
        CHECK(lifted.reason.rfind("ERejected", 0) == 0,
              "typed reason: " + lifted.reason);
        CHECK(lifted.tool_calls.empty() && !lifted.patch_bundle.has_value(),
              "no payload accepted");
    }

    const LiftedResponse empty = DialectCompiler::lift_response(profile, sent, "");
    CHECK(!empty.ok && empty.reason.rfind("ERejected", 0) == 0, "empty reply rejected");
    return true;
}

bool test_structural_extractors() {
    const auto obj = extract_single_json_object("prefix {\"a\":1} suffix");
    CHECK(obj.has_value() && *obj == "{\"a\":1}", "single object extracted");
    CHECK(!extract_single_json_object("{\"a\":1} {\"b\":2}").has_value(),
          "two objects are ambiguous");
    CHECK(!extract_single_json_object("no object here").has_value(), "none present");
    CHECK(!extract_single_json_object("{\"a\":\"unterminated").has_value(),
          "unbalanced is not extracted");

    const std::string fenced = "text\n```cpp\nint x = 1;\n```\n";
    const auto code = extract_single_cpp_block(fenced);
    CHECK(code.has_value() && *code == "int x = 1;", "cpp block extracted");
    CHECK(!extract_single_cpp_block("```python\nprint(1)\n```").has_value(),
          "non-cpp block ignored");

    CHECK(recover_truncated_fragment("{\"a\":\"b") == "{\"a\":\"b\"}", "string closed");
    CHECK(recover_truncated_fragment("{\"a\":[1,2") == "{\"a\":[1,2]}", "brackets closed");
    CHECK(recover_truncated_fragment("{\"a\":") == "{\"a\":null}", "dangling colon gets null");
    CHECK(recover_truncated_fragment("{\"a\":1,") == "{\"a\":1}", "dangling comma removed");
    CHECK(recover_truncated_fragment("{\"a\":1}") == "{\"a\":1}", "balanced input unchanged");
    return true;
}

bool test_fuzzy_seeker_4tier() {
    const std::string lq = "\xE2\x80\x9C";
    const std::string rq = "\xE2\x80\x9D";
    const std::vector<std::string> haystack = {
        "int a = 0;",                       // 0
        "int x = 1;   ",                    // 1 trailing spaces
        "    int y = 2;",                   // 2 leading spaces
        "const char* s = " + lq + "hello" + rq + ";", // 3 smart quotes
        "int z = 3;",                       // 4
    };
    CHECK(seek_lines_4tier(haystack, {"int a = 0;"}) == 0, "tier 1 exact");
    CHECK(seek_lines_4tier(haystack, {"int x = 1;"}) == 1, "tier 2 trim_end");
    CHECK(seek_lines_4tier(haystack, {"int y = 2;"}) == 2, "tier 3 trim both");
    CHECK(seek_lines_4tier(haystack, {"const char* s = \"hello\";"}) == 3,
          "tier 4 unicode punctuation normalized");
    CHECK(!seek_lines_4tier(haystack, {"int missing = 9;"}).has_value(),
          "not found is typed absent");
    CHECK(seek_lines_4tier(haystack, {"int z = 3;"}, 4) == 4, "start_line respected");
    CHECK(seek_lines_4tier(haystack, {}) == 0, "empty pattern is start_line");
    return true;
}

bool test_stale_anchor_rejected() {
    const std::string source = "int x = 1;\nint y = 2;\n";
    UPatchOp op;
    op.kind = UPatchOpKind::ReplaceAstHole;
    op.target_span = "int x = 1;";
    op.replacement = "int x = 10;";
    op.expected_anchor_sha256 = cyber::core::sha256_hex("int x = 1;");

    UPatchApplyResult res = apply_patch_op(source, op);
    CHECK(res.ok, "fresh anchor applies");
    CHECK(res.patched_source == "int x = 10;\nint y = 2;\n", "replacement spliced");

    op.expected_anchor_sha256 = cyber::core::sha256_hex("int x = 999;");
    res = apply_patch_op(source, op);
    CHECK(!res.ok, "stale anchor rejected");
    CHECK(res.reason == "ERejected:stale-anchor", "typed stale reason: " + res.reason);
    CHECK(res.patched_source.empty(), "nothing written on rejection");

    op.expected_anchor_sha256.clear();
    op.target_span = "int nope = 0;";
    res = apply_patch_op(source, op);
    CHECK(!res.ok && res.reason == "ERejected:anchor-not-found", "missing anchor is typed");

    UPatchBundle bundle;
    bundle.bundle_id = "b";
    UPatchOp bop;
    bop.kind = UPatchOpKind::ReplaceAstHole;
    bop.target_span = "int y = 2;";
    bop.replacement = "int y = 20;";
    bundle.ops.push_back(bop);
    seal_patch_bundle(bundle);
    res = apply_patch_bundle(source, bundle);
    CHECK(res.ok, "sealed bundle applies");

    bundle.ops[0].replacement = "int y = 200;";
    res = apply_patch_bundle(source, bundle);
    CHECK(!res.ok && res.reason == "ERejected:bundle-stale",
          "tampered bundle rejected: " + res.reason);
    return true;
}

bool test_patch_ops() {
    const std::string fn = "int add(int a, int b) {\n    return a - b;\n}\n";
    UPatchOp op;
    op.kind = UPatchOpKind::ReplaceFunctionBody;
    op.symbol_name = "add";
    op.replacement = "    return a + b;";
    op.expected_anchor_sha256 = cyber::core::sha256_hex("int add(int a, int b) {");
    UPatchApplyResult res = apply_patch_op(fn, op);
    CHECK(res.ok, "function body replaced");
    CHECK(res.patched_source.find("return a + b;") != std::string::npos, "new body present");
    CHECK(res.patched_source.find("return a - b;") == std::string::npos, "old body gone");
    CHECK(res.patched_source.find("int add(int a, int b) {") != std::string::npos,
          "signature kept");

    const std::string block = "void f() {\n    int old = 1;   \n}\n";
    UPatchOp edit;
    edit.kind = UPatchOpKind::AnchoredBlockEdit;
    edit.anchor_before = "void f() {";
    edit.target_span = "    int old = 1;";
    edit.anchor_after = "}";
    edit.replacement = "    int fresh = 2;";
    edit.expected_anchor_sha256 = cyber::core::sha256_hex("    int old = 1;   ");
    res = apply_patch_op(block, edit);
    CHECK(res.ok, "anchored block edited through a fuzzy tier");
    CHECK(res.patched_source.find("int fresh = 2;") != std::string::npos,
          "replacement in place");

    edit.expected_anchor_sha256 = cyber::core::sha256_hex("    int old = 1;");
    res = apply_patch_op(block, edit);
    CHECK(!res.ok && res.reason == "ERejected:stale-anchor",
          "the fuzzy-matched pre-image is what hashes");

    UPatchOp create;
    create.kind = UPatchOpKind::CreateFile;
    create.replacement = "new file\n";
    res = apply_patch_op("", create);
    CHECK(res.ok && res.patched_source == "new file\n", "create file");
    res = apply_patch_op("existing", create);
    CHECK(!res.ok && res.reason == "ERejected:create-file-exists",
          "create refuses existing content");
    return true;
}

bool test_lift_patch_bundle() {
    LoweringProfile profile;
    profile.dialect = WireDialect::OpenAiStrictSchema;
    const UPatchBundle bundle = sample_bundle();
    const WirePayload sent = DialectCompiler::lower_patch_request(profile, bundle);
    CHECK(sent.ok && sent.expects_structured_payload, "patch request lowered");

    const std::string reply = patch_bundle_to_json(bundle);
    const LiftedResponse lifted = DialectCompiler::lift_response(profile, sent, reply);
    CHECK(lifted.ok, "patch bundle lifts: " + lifted.reason);
    CHECK(lifted.patch_bundle.has_value(), "patch bundle present");
    CHECK(lifted.patch_bundle->ops.size() == 1, "ops lifted");
    CHECK(lifted.reason == "MODEL:ir-lifted", "typed success");
    CHECK(lifted.tier != LiftTier::Rejected, "not rejected");

    const LiftedResponse again = DialectCompiler::lift_response(profile, sent, reply);
    CHECK(again.tier == lifted.tier && again.recovery_note == lifted.recovery_note,
          "deterministic lift");
    return true;
}

bool test_native_tool_calls_tier1() {
    LoweringProfile profile;
    profile.dialect = WireDialect::OpenAiStrictSchema;
    URequest request;
    request.tools = {tool_call_envelope_schema()};
    const WirePayload sent = DialectCompiler::lower_request(profile, request);

    const std::string calls =
        "[{\"id\":\"call_9\",\"function\":{\"name\":\"u_patch_apply\","
        "\"arguments\":\"{\\\"ops\\\":[]}\"}}]";
    const LiftedResponse lifted = DialectCompiler::lift_response(profile, sent, "", {}, calls);
    CHECK(lifted.ok, "native calls lift");
    CHECK(lifted.tier == LiftTier::NativeStructured, "native tier");
    CHECK(lifted.tool_calls.size() == 1, "one call");
    CHECK(lifted.tool_calls[0].call_id == "call_9", "call id preserved");
    CHECK(lifted.tool_calls[0].args_json == "{\"ops\":[]}", "args canonical");
    CHECK(lifted.tool_calls[0].call_sha256.size() == 64, "call sha computed");

    const LiftedResponse bad =
        DialectCompiler::lift_response(profile, sent, "", {}, "[{\"id\":\"x\"}]");
    CHECK(!bad.ok, "malformed native calls are not accepted");
    return true;
}

bool test_reasoning_field_recovery() {
    LoweringProfile profile;
    profile.dialect = WireDialect::AnthropicMessages;
    profile.reasoning_channel = ReasoningChannel::SeparateField;
    URequest request;
    request.tools = {tool_call_envelope_schema()};
    const WirePayload sent = DialectCompiler::lower_request(profile, request);

    const std::string reasoning =
        "```json\n{\"tool_name\":\"u_patch_apply\",\"args\":\"{}\"}\n```";
    const LiftedResponse lifted =
        DialectCompiler::lift_response(profile, sent, "", reasoning);
    CHECK(lifted.ok, "payload in the reasoning field lifts");
    CHECK(lifted.tier == LiftTier::ReasoningSplit, "reasoning tier");
    CHECK(lifted.recovery_note.find("reasoning-channel") != std::string::npos,
          "note names the channel: " + lifted.recovery_note);
    CHECK(lifted.reasoning_trace == reasoning, "reasoning trace preserved");
    CHECK(lifted.tool_calls.size() == 1, "call recovered");
    return true;
}

bool test_truncation_repair_lift() {
    LoweringProfile profile;
    profile.dialect = WireDialect::OpenAiStrictSchema;
    URequest request;
    request.tools = {tool_call_envelope_schema()};
    const WirePayload sent = DialectCompiler::lower_request(profile, request);

    const std::string truncated = "{\"tool_name\":\"u_patch_apply\",\"args\":\"{}\"";
    const LiftedResponse lifted =
        DialectCompiler::lift_response(profile, sent, truncated, {}, {}, true);
    CHECK(lifted.ok, "truncated reply repaired and lifted");
    CHECK(lifted.recovery_note == "structural:truncation-repair", "repair is named");
    CHECK(lifted.tool_calls.size() == 1, "call recovered");

    const LiftedResponse not_repaired =
        DialectCompiler::lift_response(profile, sent, truncated);
    CHECK(!not_repaired.ok, "without the truncated flag nothing is invented");
    return true;
}

bool test_punctuation_normalized_lift() {
    LoweringProfile profile;
    profile.dialect = WireDialect::OpenAiStrictSchema;
    URequest request;
    request.tools = {tool_call_envelope_schema()};
    const WirePayload sent = DialectCompiler::lower_request(profile, request);

    const std::string lq = "\xE2\x80\x9C";
    const std::string rq = "\xE2\x80\x9D";
    const std::string reply = "{" + lq + "tool_name" + rq + ": " + lq +
                              "u_patch_apply" + rq + ", " + lq + "args" + rq + ": " +
                              lq + "{}" + rq + "}";
    const LiftedResponse lifted = DialectCompiler::lift_response(profile, sent, reply);
    CHECK(lifted.ok, "smart-quoted payload lifts: " + lifted.reason);
    CHECK(lifted.recovery_note == "structural:punctuation-normalized", "normalization named");
    CHECK(lifted.tool_calls.size() == 1, "call recovered");
    return true;
}

bool test_dialect_wire_shapes() {
    URequest request;
    request.user_content = "do the thing";
    request.tools = {tool_call_envelope_schema()};

    // LlamaCppGbnf carries the compiled grammar as a wire string.
    LoweringProfile llama;
    llama.dialect = WireDialect::LlamaCppGbnf;
    WirePayload wire = DialectCompiler::lower_request(llama, request);
    CHECK(wire.ok, "llama lowers");
    cyber::json::ParseResult parsed = cyber::json::parse(wire.request_json_body);
    CHECK(parsed.ok, "llama body is JSON");
    std::string grammar;
    CHECK(cyber::json::read_string(parsed.value, "grammar", &grammar),
          "llama carries a grammar field");
    CHECK(!grammar.empty() && grammar == wire.compiled_gbnf,
          "llama grammar is the backstop");

    // OpenAiStrictSchema carries strict json_schema.
    LoweringProfile openai;
    openai.dialect = WireDialect::OpenAiStrictSchema;
    wire = DialectCompiler::lower_request(openai, request);
    CHECK(wire.ok, "openai lowers");
    parsed = cyber::json::parse(wire.request_json_body);
    CHECK(parsed.ok, "openai body is JSON");
    const cyber::json::Value* response_format = parsed.value.find("response_format");
    CHECK(response_format != nullptr &&
              response_format->kind == cyber::json::Value::Kind::Object,
          "openai response_format object");
    std::string format_type;
    CHECK(cyber::json::read_string(*response_format, "type", &format_type) &&
              format_type == "json_schema",
          "openai format type is json_schema");
    const cyber::json::Value* json_schema = response_format->find("json_schema");
    CHECK(json_schema != nullptr &&
              json_schema->kind == cyber::json::Value::Kind::Object,
          "openai json_schema object");
    bool strict = false;
    CHECK(cyber::json::read_bool(*json_schema, "strict", &strict) && strict,
          "openai strict flag is true");
    CHECK(json_schema->find("schema") != nullptr, "openai schema embedded");

    // SubqSavantReasoning: fixed temperature is omitted; reasoning_effort is
    // present only when the model supports it.
    LoweringProfile subq;
    subq.dialect = WireDialect::SubqSavantReasoning;
    subq.fixed_temperature = true;
    subq.supports_reasoning_effort = true;
    subq.reasoning_effort = "high";
    subq.allowed_efforts = {"low", "high", "max"};
    wire = DialectCompiler::lower_request(subq, request);
    CHECK(wire.ok, "subq lowers");
    CHECK(wire.request_json_body.find("temperature") == std::string::npos,
          "subq omits temperature when fixed");
    CHECK(wire.request_json_body.find("\"reasoning_effort\":\"high\"") !=
              std::string::npos,
          "subq carries supported reasoning_effort");
    subq.supports_reasoning_effort = false;
    wire = DialectCompiler::lower_request(subq, request);
    CHECK(wire.request_json_body.find("reasoning_effort") == std::string::npos,
          "subq omits unsupported reasoning_effort");

    // OpenAiCompatBearer omits an unsupported reasoning_effort too.
    LoweringProfile compat;
    compat.dialect = WireDialect::OpenAiCompatBearer;
    compat.supports_reasoning_effort = false;
    compat.reasoning_effort = "max";
    wire = DialectCompiler::lower_request(compat, request);
    CHECK(wire.ok, "compat lowers");
    CHECK(wire.request_json_body.find("reasoning_effort") == std::string::npos,
          "compat omits unsupported reasoning_effort");

    // An unsupported JSON-schema keyword is a typed refusal, never a
    // silently permissive grammar.
    LoweringProfile profile;
    profile.dialect = WireDialect::SubqSavantReasoning;
    URequest bad;
    bad.user_content = "x";
    bad.expected_payload_schema =
        "{\"type\":\"object\",\"properties\":{\"x\":{\"$ref\":\"#/y\"}},"
        "\"additionalProperties\":false}";
    wire = DialectCompiler::lower_request(profile, bad);
    CHECK(wire.nodata_reason.rfind("NODATA:schema-unsupported-keyword", 0) == 0,
          "unsupported keyword is typed NODATA: " + wire.nodata_reason);
    CHECK(!wire.compiled_gbnf.empty(),
          "a concrete fallback grammar is still emitted (never unconstrained)");
    CHECK(has_note(wire, "backstop:fallback"), "fallback is recorded");
    return true;
}

bool test_lift_tiers_individual() {
    LoweringProfile profile;
    profile.dialect = WireDialect::OpenAiStrictSchema;
    profile.reasoning_channel = ReasoningChannel::SeparateField;
    URequest request;
    request.tools = {tool_call_envelope_schema()};
    request.user_content = "call the patch tool";
    const WirePayload sent = DialectCompiler::lower_request(profile, request);
    CHECK(sent.ok, "lowering ok for the tier ladder");

    const std::string payload =
        "{\"tool_name\":\"u_patch_apply\",\"args\":\"{\\\"ops\\\":[]}\"}";
    const std::string malformed =
        "Sure, here you go:\n```json\n" + payload + "\n```\nHope that helps.";

    // Tier 1: whole content is already canonical.
    LiftedResponse lifted = DialectCompiler::lift_response(profile, sent, payload);
    CHECK(lifted.ok && lifted.tier == LiftTier::NativeStructured,
          "tier 1 recovers the native payload");

    // Tier 2: content is malformed, the reasoning channel carries the payload.
    lifted = DialectCompiler::lift_response(profile, sent, malformed,
                                            "```json\n" + payload + "\n```");
    CHECK(lifted.ok && lifted.tier == LiftTier::ReasoningSplit,
          "tier 2 recovers from the reasoning channel");
    CHECK(lifted.recovery_note == "reasoning-split:from-reasoning-channel",
          "tier 2 is named: " + lifted.recovery_note);

    // Tier 3: the same malformed content, no reasoning channel.
    lifted = DialectCompiler::lift_response(profile, sent, malformed);
    CHECK(lifted.ok && lifted.tier == LiftTier::StructuralExtract,
          "tier 3 recovers the fenced payload");
    CHECK(lifted.recovery_note == "structural:json-object",
          "tier 3 is named: " + lifted.recovery_note);

    // Tier 4: nothing canonical anywhere -> typed rejection plus a hint.
    lifted = DialectCompiler::lift_response(
        profile, sent, "I cannot help with that request.", "still no payload");
    CHECK(!lifted.ok && lifted.tier == LiftTier::Rejected,
          "tier 4 rejects");
    CHECK(lifted.reason.rfind("ERejected:ir-decode:", 0) == 0,
          "tier 4 reason is typed: " + lifted.reason);
    CHECK(!lifted.grammar_repair_hint.empty(),
          "tier 4 carries a repair hint");
    CHECK(lifted.tool_calls.empty() && !lifted.patch_bundle.has_value(),
          "tier 4 accepts no payload");
    return true;
}

// OFF: no grammar and no lift - the whole reply must be one canonical payload.
bool off_pipeline_accepts(const std::string& reply) {
    const cyber::json::ParseResult parsed = cyber::json::parse(reply);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        return false;
    }
    std::string name;
    std::string args;
    if (!cyber::json::read_string(parsed.value, "tool_name", &name) || name.empty()) {
        return false;
    }
    if (!cyber::json::read_string(parsed.value, "args", &args)) return false;
    return cyber::json::parse(args).ok;
}

bool test_differential_on_off() {
    LoweringProfile profile;
    profile.dialect = WireDialect::OpenAiStrictSchema;
    profile.reasoning_channel = ReasoningChannel::None;
    URequest request;
    request.tools = {tool_call_envelope_schema()};
    request.user_content = "call the tool";
    const WirePayload sent = DialectCompiler::lower_request(profile, request);
    CHECK(sent.ok && !sent.compiled_gbnf.empty(),
          "ON pipeline carries the grammar backstop");

    const char* prose[] = {
        "Here is the call.",
        "Sure - the tool invocation follows.",
        "I picked the patch tool.",
        "Result:",
        "Okay, done thinking.",
    };
    const char* tail[] = {
        "Hope that helps.",
        "Let me know if you need more.",
        "That should do it.",
        "End of reply.",
        "Done.",
    };

    const int kReplies = 100;
    int off_valid = 0;
    int on_valid = 0;
    for (int i = 0; i < kReplies; ++i) {
        const std::string args_text =
            "{\"ops\":[],\"i\":" + std::to_string(i) + "}";
        std::string escaped_args;
        for (const char c : args_text) {
            if (c == '"' || c == '\\') escaped_args.push_back('\\');
            escaped_args.push_back(c);
        }
        const std::string payload =
            "{\"tool_name\":\"u_patch_apply\",\"args\":\"" + escaped_args + "\"}";

        std::string reply;
        switch (i % 5) {
            case 0: reply = payload; break;
            case 1: reply = std::string(prose[i % 5]) + "\n" + payload; break;
            case 2:
                reply = std::string(prose[i % 5]) + "\n```json\n" + payload + "\n```\n" +
                        tail[i % 5];
                break;
            case 3: reply = payload + "\n" + tail[i % 5]; break;
            default:
                reply = std::string(prose[i % 5]) + " " + payload + " " + tail[i % 5];
                break;
        }

        if (off_pipeline_accepts(reply)) ++off_valid;
        const LiftedResponse lifted =
            DialectCompiler::lift_response(profile, sent, reply);
        if (lifted.ok && !lifted.tool_calls.empty()) ++on_valid;
    }

    const double off_rate = 100.0 * static_cast<double>(off_valid) / kReplies;
    const double on_rate = 100.0 * static_cast<double>(on_valid) / kReplies;
    std::cout << "  differential: OFF=" << off_rate << "% (" << off_valid
              << "/" << kReplies << ") ON=" << on_rate << "% (" << on_valid
              << "/" << kReplies << ")\n";
    CHECK(on_valid == kReplies, "ON accepts every reply");
    CHECK(off_valid < kReplies, "OFF cannot accept the noisy replies");
    CHECK(on_rate >= off_rate + 40.0,
          "ON beats OFF by at least 40 percentage points");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"names_roundtrip", test_names_roundtrip},
        {"utool_ir", test_utool_ir},
        {"patch_bundle_json", test_patch_bundle_json},
        {"lower_all_six_dialects", test_lower_all_six_dialects},
        {"backstop_fallback_and_refusal", test_backstop_fallback_and_refusal},
        {"effort_and_temperature_gating", test_effort_and_temperature_gating},
        {"reasoning_channel_gating", test_reasoning_channel_gating},
        {"non_reasoning_reply_lifts_without_close_tag",
         test_non_reasoning_reply_lifts_without_close_tag},
        {"malformed_replies_rejected_typed", test_malformed_replies_rejected_typed},
        {"structural_extractors", test_structural_extractors},
        {"fuzzy_seeker_4tier", test_fuzzy_seeker_4tier},
        {"stale_anchor_rejected", test_stale_anchor_rejected},
        {"patch_ops", test_patch_ops},
        {"lift_patch_bundle", test_lift_patch_bundle},
        {"native_tool_calls_tier1", test_native_tool_calls_tier1},
        {"reasoning_field_recovery", test_reasoning_field_recovery},
        {"truncation_repair_lift", test_truncation_repair_lift},
        {"punctuation_normalized_lift", test_punctuation_normalized_lift},
        {"dialect_wire_shapes", test_dialect_wire_shapes},
        {"lift_tiers_individual", test_lift_tiers_individual},
        {"differential_on_off", test_differential_on_off},
    };

    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "test_universal_ir: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
