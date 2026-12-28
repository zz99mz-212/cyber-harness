// universal_ir: U-Tool-IR / U-Patch-IR + multi-dialect lowering and 4-tier lifting.
//
// Everything here is deterministic and pure: no clock, no locale, no
// randomness, no network. A failure is always a typed reason, never an empty
// string and never a silently repaired value.
#include "cyber/universal_ir.hpp"

#include "cyber/core.hpp"
#include "cyber/grammar_guard.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::iso {

namespace {

constexpr std::size_t kNpos = std::string_view::npos;

// ---------------------------------------------------------------------------
// Small text helpers
// ---------------------------------------------------------------------------

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string json_string(std::string_view s) { return "\"" + json_escape(s) + "\""; }

std::string trim_both(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return std::string(s.substr(b, e - b));
}

std::string trim_end(std::string_view s) {
    std::size_t e = s.size();
    while (e > 0 && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    return std::string(s.substr(0, e));
}

// Tier 4 normalizer: Unicode smart quotes/dashes -> ASCII, then trimmed.
std::string normalize_ascii_punct(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == 0xE2 && i + 2 < s.size() &&
            static_cast<unsigned char>(s[i + 1]) == 0x80) {
            const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
            if (b2 == 0x93 || b2 == 0x94) { out.push_back('-'); i += 2; continue; }
            if (b2 == 0x98 || b2 == 0x99) { out.push_back('\''); i += 2; continue; }
            if (b2 == 0x9C || b2 == 0x9D) { out.push_back('"'); i += 2; continue; }
        }
        out.push_back(static_cast<char>(c));
    }
    return trim_both(out);
}

std::string format_number(double v) {
    if (!std::isfinite(v)) return "null"; // JSON has no NaN/Infinity.
    std::array<char, 64> buf{};
    const auto res = std::to_chars(buf.data(), buf.data() + buf.size(), v);
    return std::string(buf.data(), res.ptr);
}

std::string json_serialize(const cyber::json::Value& v);

std::string json_serialize_members(
    const std::vector<std::pair<std::string, cyber::json::Value>>& fields) {
    std::string out = "{";
    bool first = true;
    for (const auto& kv : fields) {
        if (!first) out.push_back(',');
        first = false;
        out += json_string(kv.first);
        out.push_back(':');
        out += json_serialize(kv.second);
    }
    out.push_back('}');
    return out;
}

std::string json_serialize(const cyber::json::Value& v) {
    using Kind = cyber::json::Value::Kind;
    switch (v.kind) {
        case Kind::Null: return "null";
        case Kind::Bool: return v.boolean ? "true" : "false";
        case Kind::Number: return format_number(v.number);
        case Kind::String: return json_string(v.text);
        case Kind::Array: {
            std::string out = "[";
            for (std::size_t i = 0; i < v.items.size(); ++i) {
                if (i != 0) out.push_back(',');
                out += json_serialize(v.items[i]);
            }
            out.push_back(']');
            return out;
        }
        case Kind::Object: return json_serialize_members(v.fields);
    }
    return "null";
}

// ---------------------------------------------------------------------------
// Lines
// ---------------------------------------------------------------------------

std::string join_lines(const std::vector<std::string>& lines, std::size_t begin,
                       std::size_t count) {
    std::string out;
    for (std::size_t i = 0; i < count && begin + i < lines.size(); ++i) {
        if (i != 0) out.push_back('\n');
        out += lines[begin + i];
    }
    return out;
}

std::string join_preserve(const std::vector<std::string>& lines, bool trailing_newline) {
    std::string out;
    for (std::size_t i = 0; i < lines.size(); ++i) {
        if (i != 0) out.push_back('\n');
        out += lines[i];
    }
    if (trailing_newline) out.push_back('\n');
    return out;
}

bool ends_with_newline(std::string_view s) { return !s.empty() && s.back() == '\n'; }

// ---------------------------------------------------------------------------
// JSON helpers shared by parsing and validation
// ---------------------------------------------------------------------------

bool reject_unknown_fields(const cyber::json::Value& obj,
                           std::initializer_list<std::string_view> allowed,
                           std::string* error) {
    for (const auto& kv : obj.fields) {
        bool known = false;
        for (const std::string_view a : allowed) {
            if (kv.first == a) {
                known = true;
                break;
            }
        }
        if (!known) {
            *error = "ERejected:ir-decode:unknown-field:" + kv.first;
            return false;
        }
    }
    return true;
}

bool schema_is_json_object(std::string_view schema, std::string* error) {
    if (schema.empty()) {
        *error = "NODATA:schema-empty";
        return false;
    }
    const cyber::json::ParseResult parsed = cyber::json::parse(schema);
    if (!parsed.ok) {
        *error = "NODATA:schema-not-json";
        return false;
    }
    if (parsed.value.kind != cyber::json::Value::Kind::Object) {
        *error = "NODATA:schema-not-object";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Backstop: strict JSON Schema + its compiled GBNF, always produced.
// ---------------------------------------------------------------------------

struct Backstop {
    std::string schema;
    std::string gbnf;
    std::string nodata;
};

Backstop make_backstop(std::string payload_schema) {
    Backstop b;
    if (payload_schema.empty()) payload_schema = tool_call_payload_json_schema();
    b.schema = std::move(payload_schema);
    const cyber::guard::SchemaGrammar compiled = cyber::guard::compile_json_schema(b.schema);
    if (compiled.ok) {
        b.gbnf = compiled.gbnf;
    } else {
        // The compiler already returns a typed NODATA reason (e.g.
        // NODATA:schema-unsupported-keyword:$ref:$). Keep it intact so the
        // receipt names the real cause; only an untyped error gets the
        // generic backstop prefix. The fallback grammar is balanced JSON,
        // never an unconstrained match-anything rule.
        b.nodata = compiled.error.rfind("NODATA:", 0) == 0
                       ? compiled.error
                       : "NODATA:backstop-schema:" + compiled.error;
        b.gbnf = cyber::guard::to_gbnf(cyber::guard::balanced_json());
    }
    return b;
}

// ---------------------------------------------------------------------------
// Patch application internals
// ---------------------------------------------------------------------------

UPatchApplyResult reject(std::string reason, std::string diagnostic) {
    UPatchApplyResult out;
    out.ok = false;
    out.reason = std::move(reason);
    out.diagnostic = std::move(diagnostic);
    return out;
}

UPatchApplyResult accept(std::string source, std::string diagnostic) {
    UPatchApplyResult out;
    out.ok = true;
    out.reason = "ok";
    out.patched_source = std::move(source);
    out.diagnostic = std::move(diagnostic);
    return out;
}

// Fail-closed staleness check. An empty expected hash is "unguarded" and is
// recorded, never treated as a match.
bool anchor_sha_matches(const UPatchOp& op, std::string_view preimage,
                        std::string* diagnostic) {
    if (op.expected_anchor_sha256.empty()) {
        *diagnostic = "anchor-unguarded";
        return true;
    }
    const std::string resolved = cyber::core::sha256_hex(preimage);
    if (resolved == op.expected_anchor_sha256) {
        *diagnostic = "anchor-verified";
        return true;
    }
    *diagnostic = "expected=" + op.expected_anchor_sha256 + " resolved=" + resolved;
    return false;
}

// Finds the first balanced { ... } body at or after `from`, skipping strings,
// chars and comments. *open_pos is the '{', *close_pos its matching '}'.
bool find_braced_body(std::string_view src, std::size_t from, std::size_t* open_pos,
                      std::size_t* close_pos) {
    bool in_str = false;
    bool in_chr = false;
    bool line_comment = false;
    bool block_comment = false;
    int depth = 0;
    for (std::size_t i = from; i < src.size(); ++i) {
        const char c = src[i];
        const char n = (i + 1 < src.size()) ? src[i + 1] : '\0';
        if (line_comment) {
            if (c == '\n') line_comment = false;
            continue;
        }
        if (block_comment) {
            if (c == '*' && n == '/') { block_comment = false; ++i; }
            continue;
        }
        if (in_str) {
            if (c == '\\') { ++i; continue; }
            if (c == '"') in_str = false;
            continue;
        }
        if (in_chr) {
            if (c == '\\') { ++i; continue; }
            if (c == '\'') in_chr = false;
            continue;
        }
        if (c == '/' && n == '/') { line_comment = true; ++i; continue; }
        if (c == '/' && n == '*') { block_comment = true; ++i; continue; }
        if (c == '"') { in_str = true; continue; }
        if (c == '\'') { in_chr = true; continue; }
        if (c == '{') {
            if (depth == 0) *open_pos = i;
            ++depth;
        } else if (c == '}') {
            if (depth == 0) return false;
            --depth;
            if (depth == 0) { *close_pos = i; return true; }
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Tool-call parsing
// ---------------------------------------------------------------------------

bool canonical_args_from_value(const cyber::json::Value& v, std::string* args,
                               std::string* detail) {
    using Kind = cyber::json::Value::Kind;
    if (v.kind == Kind::String) {
        *args = v.text;
    } else if (v.kind == Kind::Object || v.kind == Kind::Array) {
        *args = json_serialize(v);
    } else {
        *detail = "tool-call-arguments-kind";
        return false;
    }
    const cyber::json::ParseResult check = cyber::json::parse(*args);
    if (!check.ok) {
        *detail = "tool-call-arguments-not-json";
        return false;
    }
    return true;
}

bool parse_tool_call_object(const cyber::json::Value& obj, UToolCall* out,
                            std::string* detail) {
    std::string name;
    std::string args;
    bool have_args = false;

    const cyber::json::Value* fn = obj.find("function");
    if (fn != nullptr && fn->kind == cyber::json::Value::Kind::Object) {
        if (!cyber::json::read_string(*fn, "name", &name) || name.empty()) {
            *detail = "tool-call-missing-name";
            return false;
        }
        const cyber::json::Value* a = fn->find("arguments");
        if (a == nullptr) {
            *detail = "tool-call-missing-arguments";
            return false;
        }
        if (!canonical_args_from_value(*a, &args, detail)) return false;
        have_args = true;
    } else {
        if (!cyber::json::read_string(obj, "tool_name", &name) || name.empty()) {
            if (!cyber::json::read_string(obj, "name", &name) || name.empty()) {
                *detail = "tool-call-missing-name";
                return false;
            }
        }
        if (const cyber::json::Value* a = obj.find("args"); a != nullptr) {
            if (!canonical_args_from_value(*a, &args, detail)) return false;
            have_args = true;
        } else if (const cyber::json::Value* a = obj.find("args_json"); a != nullptr) {
            if (!canonical_args_from_value(*a, &args, detail)) return false;
            have_args = true;
        } else {
            *detail = "tool-call-missing-args";
            return false;
        }
    }
    if (!have_args) {
        *detail = "tool-call-missing-args";
        return false;
    }

    std::string call_id;
    if (!cyber::json::read_string(obj, "call_id", &call_id)) {
        (void)cyber::json::read_string(obj, "id", &call_id);
    }
    *out = make_tool_call(std::move(call_id), std::move(name), std::move(args));
    return true;
}

bool parse_tool_calls_json(std::string_view text, std::vector<UToolCall>* calls,
                           std::string* detail) {
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        *detail = "tool-calls-not-json";
        return false;
    }
    std::vector<const cyber::json::Value*> items;
    const cyber::json::Value& root = parsed.value;
    if (root.kind == cyber::json::Value::Kind::Array) {
        for (const auto& item : root.items) items.push_back(&item);
    } else if (root.kind == cyber::json::Value::Kind::Object) {
        if (const cyber::json::Value* arr = root.find("tool_calls");
            arr != nullptr && arr->kind == cyber::json::Value::Kind::Array) {
            for (const auto& item : arr->items) items.push_back(&item);
        } else if (root.find("function") != nullptr || root.find("tool_name") != nullptr ||
                   root.find("name") != nullptr) {
            items.push_back(&root);
        } else {
            *detail = "tool-calls-shape";
            return false;
        }
    } else {
        *detail = "tool-calls-shape";
        return false;
    }
    if (items.empty()) {
        *detail = "tool-calls-empty";
        return false;
    }
    for (const cyber::json::Value* item : items) {
        if (item->kind != cyber::json::Value::Kind::Object) {
            *detail = "tool-call-not-object";
            return false;
        }
        UToolCall call;
        if (!parse_tool_call_object(*item, &call, detail)) return false;
        calls->push_back(std::move(call));
    }
    return true;
}

// ---------------------------------------------------------------------------
// Payload classification (canonical shapes only)
// ---------------------------------------------------------------------------

struct Payload {
    bool                        tool_calls = false;
    bool                        patch = false;
    bool                        plain = false;
    std::vector<UToolCall>      calls;
    std::optional<UPatchBundle> patch_bundle;
    std::string                 plain_text;
    std::string                 detail;
};

bool classify_payload(std::string_view text, Payload* out) {
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        out->detail = "json:" + std::string(cyber::json::parse_error_name(parsed.error));
        return false;
    }
    const cyber::json::Value& v = parsed.value;
    using Kind = cyber::json::Value::Kind;

    if (v.kind == Kind::Object) {
        if (v.find("ops") != nullptr) {
            UPatchBundle bundle;
            std::string err;
            if (!patch_bundle_from_json(text, &bundle, &err)) {
                out->detail = err;
                return false;
            }
            out->patch = true;
            out->patch_bundle = std::move(bundle);
            return true;
        }
        if (v.find("tool_calls") != nullptr) {
            std::vector<UToolCall> calls;
            std::string detail;
            if (!parse_tool_calls_json(text, &calls, &detail)) {
                out->detail = detail;
                return false;
            }
            out->tool_calls = true;
            out->calls = std::move(calls);
            return true;
        }
        if (v.find("tool_name") != nullptr || v.find("args") != nullptr ||
            v.find("function") != nullptr) {
            UToolCall call;
            std::string detail;
            if (!parse_tool_call_object(v, &call, &detail)) {
                out->detail = detail;
                return false;
            }
            out->tool_calls = true;
            out->calls.push_back(std::move(call));
            return true;
        }
        out->plain = true;
        out->plain_text = std::string(text);
        return true;
    }
    if (v.kind == Kind::Array) {
        std::vector<UToolCall> calls;
        std::string detail;
        if (parse_tool_calls_json(text, &calls, &detail)) {
            out->tool_calls = true;
            out->calls = std::move(calls);
            return true;
        }
        out->plain = true;
        out->plain_text = json_serialize(v);
        return true;
    }
    out->plain = true;
    out->plain_text = (v.kind == Kind::String) ? v.text : json_serialize(v);
    return true;
}

// ---------------------------------------------------------------------------
// Backstop verification & repair hints
// ---------------------------------------------------------------------------

enum class VerifyState { Ok, Mismatch, NoData };

struct VerifyResult {
    VerifyState state = VerifyState::NoData;
    std::string detail;
};

VerifyResult verify_backstop(std::string_view schema, std::string_view text) {
    VerifyResult out;
    if (schema.empty()) {
        out.state = VerifyState::NoData;
        out.detail = "NODATA:backstop-schema-absent";
        return out;
    }
    const cyber::guard::SchemaGrammar compiled = cyber::guard::compile_json_schema(schema);
    if (!compiled.ok) {
        out.state = VerifyState::NoData;
        out.detail = "NODATA:backstop-schema:" + compiled.error;
        return out;
    }
    const cyber::guard::GrammarGuard guard(compiled.grammar);
    std::string err;
    if (guard.matches(text, &err)) {
        out.state = VerifyState::Ok;
        return out;
    }
    out.state = VerifyState::Mismatch;
    out.detail = guard.repair_hint(text);
    if (out.detail.empty()) out.detail = err;
    return out;
}

std::string sanitize_hint(std::string hint) {
    if (hint.size() > 200) hint.resize(200);
    for (char& c : hint) {
        if (c == ';') {
            c = ',';
        } else if (c == '\n' || c == '\r' || c == '\t') {
            c = ' ';
        }
    }
    return hint;
}

std::string repair_hint_for(std::string_view schema, std::string_view text) {
    if (text.size() > (64u << 10)) return {};
    if (!schema.empty()) {
        const cyber::guard::SchemaGrammar compiled = cyber::guard::compile_json_schema(schema);
        if (compiled.ok) {
            const cyber::guard::GrammarGuard guard(compiled.grammar);
            return sanitize_hint(guard.repair_hint(text));
        }
    }
    const cyber::guard::GrammarGuard json_guard(cyber::guard::balanced_json());
    return sanitize_hint(json_guard.repair_hint(text));
}

// ---------------------------------------------------------------------------
// Structural extraction (tier 3)
// ---------------------------------------------------------------------------

bool extract_structural(std::string_view text, bool truncated, Payload* out,
                        std::string* note) {
    const std::string raw(text);
    std::string detail;

    if (auto obj = extract_single_json_object(raw); obj.has_value()) {
        Payload p;
        if (classify_payload(*obj, &p)) {
            *out = std::move(p);
            *note = "structural:json-object";
            return true;
        }
        detail = p.detail;
    }

    if (auto code = extract_single_cpp_block(raw); code.has_value()) {
        Payload p;
        if (classify_payload(*code, &p)) {
            *out = std::move(p);
            *note = "structural:cpp-block";
            return true;
        }
        detail = p.detail;
    }

    if (truncated) {
        const std::string repaired = recover_truncated_fragment(raw);
        if (repaired != raw) {
            if (auto obj = extract_single_json_object(repaired); obj.has_value()) {
                Payload p;
                if (classify_payload(*obj, &p)) {
                    *out = std::move(p);
                    *note = "structural:truncation-repair";
                    return true;
                }
                detail = p.detail;
            }
        }
    }

    const std::string normalized = normalize_ascii_punct(raw);
    if (normalized != trim_both(raw)) {
        if (auto obj = extract_single_json_object(normalized); obj.has_value()) {
            Payload p;
            if (classify_payload(*obj, &p)) {
                *out = std::move(p);
                *note = "structural:punctuation-normalized";
                return true;
            }
            detail = p.detail;
        }
    }

    if (!detail.empty()) out->detail = detail;
    return false;
}

void fill_from_payload(LiftedResponse* out, Payload&& p) {
    out->ok = true;
    if (p.patch) out->patch_bundle = std::move(p.patch_bundle);
    if (p.tool_calls) out->tool_calls = std::move(p.calls);
    if (p.plain) out->plain_answer = std::move(p.plain_text);
}

// ---------------------------------------------------------------------------
// Wire-body fragments
// ---------------------------------------------------------------------------

std::string messages_array(std::string_view system, std::string_view user) {
    std::string out = "[";
    if (!system.empty()) {
        out += "{\"role\":\"system\",\"content\":" + json_string(system) + "},";
    }
    out += "{\"role\":\"user\",\"content\":" + json_string(user) + "}";
    out.push_back(']');
    return out;
}

std::string openai_tools_json(const std::vector<UToolSchema>& tools, bool strict) {
    std::string out = "[";
    for (std::size_t i = 0; i < tools.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += "{\"type\":\"function\",\"function\":{\"name\":" + json_string(tools[i].name) +
               ",\"description\":" + json_string(tools[i].description) +
               ",\"parameters\":" + tools[i].strict_json_schema;
        if (strict) out += ",\"strict\":true";
        out += "}}";
    }
    out.push_back(']');
    return out;
}

std::string anthropic_tools_json(const std::vector<UToolSchema>& tools) {
    std::string out = "[";
    for (std::size_t i = 0; i < tools.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += "{\"name\":" + json_string(tools[i].name) +
               ",\"description\":" + json_string(tools[i].description) +
               ",\"input_schema\":" + tools[i].strict_json_schema + "}";
    }
    out.push_back(']');
    return out;
}

std::string gemini_tools_json(const std::vector<UToolSchema>& tools) {
    std::string out = "[";
    for (std::size_t i = 0; i < tools.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += "{\"name\":" + json_string(tools[i].name) +
               ",\"description\":" + json_string(tools[i].description) +
               ",\"parameters\":" + tools[i].strict_json_schema + "}";
    }
    out.push_back(']');
    return out;
}

std::string tools_contract_text(const std::vector<UToolSchema>& tools) {
    if (tools.empty()) return {};
    std::string out = "\n\nAVAILABLE TOOLS:\n";
    for (const auto& t : tools) {
        out += "- " + t.name + ": " + t.description + "\n  schema: " + t.strict_json_schema + "\n";
    }
    return out;
}

std::string temperature_field(const LoweringProfile& profile) {
    if (profile.fixed_temperature) return {};
    return ",\"temperature\":" + format_number(profile.temperature);
}

std::string resolve_effort(const LoweringProfile& profile,
                           std::vector<std::string>* notes) {
    if (!profile.supports_reasoning_effort || profile.allowed_efforts.empty()) return {};
    for (const auto& allowed : profile.allowed_efforts) {
        if (allowed == profile.reasoning_effort) return allowed;
    }
    const std::string chosen = profile.allowed_efforts.front();
    notes->push_back("effort:clipped:" + profile.reasoning_effort + "->" + chosen);
    return chosen;
}

// Appends the canonical schema contract to prompts for dialects with no native
// response-schema channel.
std::string with_contract(std::string user_text, std::string_view schema) {
    user_text += "\n\nCANONICAL SCHEMA CONTRACT (respond with exactly one JSON object, no prose):\n";
    user_text += schema;
    return user_text;
}

bool contract_appended(WireDialect dialect) {
    return dialect == WireDialect::AnthropicMessages ||
           dialect == WireDialect::SubqSavantReasoning ||
           dialect == WireDialect::OpenAiCompatBearer;
}

bool dialect_embeds_schema(WireDialect dialect) {
    return dialect == WireDialect::OpenAiStrictSchema ||
           dialect == WireDialect::GeminiNative;
}

} // namespace

// ===========================================================================
// Names & gating predicates
// ===========================================================================

#if !defined(CYBER_UNIVERSAL_IR_HAS_MODEL_ISO_PROFILE)
// model_iso_profile.hpp owns this name when it is present (one definition, no
// cross-lane ODR collision). The fallback enum and its table live here only in
// a checkout without that header.
const char* reasoning_channel_name(ReasoningChannel channel) noexcept {
    switch (channel) {
        case ReasoningChannel::None: return "None";
        case ReasoningChannel::InlineThinkTags: return "InlineThinkTags";
        case ReasoningChannel::SeparateField: return "SeparateField";
        case ReasoningChannel::AnthropicThinking: return "AnthropicThinking";
        case ReasoningChannel::GeminiThought: return "GeminiThought";
    }
    return "None";
}
#endif

bool close_think_tag_required(ReasoningChannel channel) noexcept {
    // The pre-fix TwoStageDecoderFSM scanned for </think> unconditionally and
    // aborted a non-reasoning model that never emitted one. Only an inline
    // think-tag channel can produce that tag at all.
    return channel == ReasoningChannel::InlineThinkTags;
}

std::string_view wire_dialect_name(WireDialect dialect) noexcept {
    switch (dialect) {
        case WireDialect::LlamaCppGbnf: return "LlamaCppGbnf";
        case WireDialect::OpenAiStrictSchema: return "OpenAiStrictSchema";
        case WireDialect::AnthropicMessages: return "AnthropicMessages";
        case WireDialect::GeminiNative: return "GeminiNative";
        case WireDialect::SubqSavantReasoning: return "SubqSavantReasoning";
        case WireDialect::OpenAiCompatBearer: return "OpenAiCompatBearer";
    }
    return "OpenAiStrictSchema";
}

std::optional<WireDialect> wire_dialect_from_name(std::string_view name) noexcept {
    for (std::size_t i = 0; i < kWireDialectCount; ++i) {
        const auto d = static_cast<WireDialect>(i);
        if (wire_dialect_name(d) == name) return d;
    }
    return std::nullopt;
}

std::string_view upatch_op_kind_name(UPatchOpKind kind) noexcept {
    switch (kind) {
        case UPatchOpKind::ReplaceAstHole: return "ReplaceAstHole";
        case UPatchOpKind::ReplaceFunctionBody: return "ReplaceFunctionBody";
        case UPatchOpKind::AnchoredBlockEdit: return "AnchoredBlockEdit";
        case UPatchOpKind::CreateFile: return "CreateFile";
    }
    return "ReplaceAstHole";
}

std::optional<UPatchOpKind> upatch_op_kind_from_name(std::string_view name) noexcept {
    if (name == "ReplaceAstHole") return UPatchOpKind::ReplaceAstHole;
    if (name == "ReplaceFunctionBody") return UPatchOpKind::ReplaceFunctionBody;
    if (name == "AnchoredBlockEdit") return UPatchOpKind::AnchoredBlockEdit;
    if (name == "CreateFile") return UPatchOpKind::CreateFile;
    return std::nullopt;
}

const char* lift_tier_name(LiftTier tier) noexcept {
    switch (tier) {
        case LiftTier::NativeStructured: return "NativeStructured";
        case LiftTier::ReasoningSplit: return "ReasoningSplit";
        case LiftTier::StructuralExtract: return "StructuralExtract";
        case LiftTier::Rejected: return "Rejected";
    }
    return "Rejected";
}

// ===========================================================================
// U-Tool-IR
// ===========================================================================

std::string canonical_tool_call_sha256(std::string_view tool_name,
                                      std::string_view args_json) {
    std::string material = "u-tool-call-v1\n";
    material += tool_name;
    material.push_back('\n');
    material += args_json;
    return cyber::core::sha256_hex(material);
}

UToolCall make_tool_call(std::string call_id, std::string tool_name,
                         std::string args_json) {
    UToolCall call;
    call.call_id = std::move(call_id);
    call.tool_name = std::move(tool_name);
    call.args_json = std::move(args_json);
    call.call_sha256 = canonical_tool_call_sha256(call.tool_name, call.args_json);
    return call;
}

std::string tool_call_to_json(const UToolCall& call) {
    return "{\"call_id\":" + json_string(call.call_id) +
           ",\"tool_name\":" + json_string(call.tool_name) +
           ",\"args_json\":" + json_string(call.args_json) +
           ",\"call_sha256\":" + json_string(call.call_sha256) + "}";
}

std::string tool_call_payload_json_schema() {
    return "{\"type\":\"object\",\"properties\":{\"tool_name\":{\"type\":\"string\"},"
           "\"args\":{\"type\":\"string\"}},\"required\":[\"tool_name\",\"args\"],"
           "\"additionalProperties\":false}";
}

UToolSchema tool_call_envelope_schema() {
    UToolSchema schema;
    schema.name = "u_tool_call";
    schema.description =
        "One canonical U-Tool-IR invocation: the tool name and its RFC-8259 JSON arguments.";
    schema.strict_json_schema = tool_call_payload_json_schema();
    return schema;
}

// ===========================================================================
// U-Patch-IR
// ===========================================================================

namespace {

std::string patch_bundle_canonical(std::string_view bundle_id,
                                  const std::vector<UPatchOp>& ops) {
    std::string out = "u-patch-ir-v1\n";
    out += bundle_id;
    out.push_back('\n');
    for (const UPatchOp& op : ops) {
        out += upatch_op_kind_name(op.kind);
        out.push_back('\x1f');
        out += op.file_path;
        out.push_back('\x1f');
        out += op.symbol_name;
        out.push_back('\x1f');
        out += std::to_string(op.hole_index);
        out.push_back('\x1f');
        out += op.expected_anchor_sha256;
        out.push_back('\x1f');
        out += op.anchor_before;
        out.push_back('\x1f');
        out += op.target_span;
        out.push_back('\x1f');
        out += op.anchor_after;
        out.push_back('\x1f');
        out += op.replacement;
        out.push_back('\n');
    }
    return out;
}

std::string op_to_json(const UPatchOp& op) {
    // Six top-level keys: compile_json_schema() caps an object at 6 properties,
    // so the nine IR fields are grouped into `anchor` and `symbol` sub-objects.
    return "{\"kind\":" + json_string(upatch_op_kind_name(op.kind)) +
           ",\"file_path\":" + json_string(op.file_path) +
           ",\"expected_anchor_sha256\":" + json_string(op.expected_anchor_sha256) +
           ",\"replacement\":" + json_string(op.replacement) +
           ",\"anchor\":{\"before\":" + json_string(op.anchor_before) +
           ",\"span\":" + json_string(op.target_span) +
           ",\"after\":" + json_string(op.anchor_after) + "}" +
           ",\"symbol\":{\"name\":" + json_string(op.symbol_name) +
           ",\"hole_index\":" + std::to_string(op.hole_index) + "}}";
}

} // namespace

std::string compute_patch_bundle_sha256(const UPatchBundle& bundle) {
    return cyber::core::sha256_hex(patch_bundle_canonical(bundle.bundle_id, bundle.ops));
}

void seal_patch_bundle(UPatchBundle& bundle) {
    bundle.bundle_sha256 = compute_patch_bundle_sha256(bundle);
}

std::string patch_bundle_to_json(const UPatchBundle& bundle) {
    std::string out = "{\"bundle_id\":" + json_string(bundle.bundle_id) + ",\"ops\":[";
    for (std::size_t i = 0; i < bundle.ops.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += op_to_json(bundle.ops[i]);
    }
    out += "],\"bundle_sha256\":" + json_string(bundle.bundle_sha256) + "}";
    return out;
}

bool patch_bundle_from_json(std::string_view json, UPatchBundle* out,
                            std::string* error) {
    if (out == nullptr) {
        if (error != nullptr) *error = "ERejected:ir-decode:null-output";
        return false;
    }
    const cyber::json::ParseResult parsed = cyber::json::parse(json);
    if (!parsed.ok) {
        if (error != nullptr) *error = "ERejected:ir-decode:json";
        return false;
    }
    const cyber::json::Value& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Object) {
        if (error != nullptr) *error = "ERejected:ir-decode:root-not-object";
        return false;
    }
    std::string unknown;
    if (!reject_unknown_fields(root, {"bundle_id", "ops", "bundle_sha256"}, &unknown)) {
        if (error != nullptr) *error = unknown;
        return false;
    }
    const cyber::json::Value* ops = root.find("ops");
    if (ops == nullptr || ops->kind != cyber::json::Value::Kind::Array) {
        if (error != nullptr) *error = "ERejected:ir-decode:missing-ops";
        return false;
    }

    UPatchBundle bundle;
    (void)cyber::json::read_string(root, "bundle_id", &bundle.bundle_id);
    (void)cyber::json::read_string(root, "bundle_sha256", &bundle.bundle_sha256);

    for (const cyber::json::Value& item : ops->items) {
        if (item.kind != cyber::json::Value::Kind::Object) {
            if (error != nullptr) *error = "ERejected:ir-decode:op-not-object";
            return false;
        }
        std::string op_unknown;
        if (!reject_unknown_fields(item,
                                   {"kind", "file_path", "expected_anchor_sha256",
                                    "replacement", "anchor", "symbol"},
                                   &op_unknown)) {
            if (error != nullptr) *error = op_unknown;
            return false;
        }
        std::string kind_name;
        if (!cyber::json::read_string(item, "kind", &kind_name)) {
            if (error != nullptr) *error = "ERejected:ir-decode:op-missing-kind";
            return false;
        }
        const std::optional<UPatchOpKind> kind = upatch_op_kind_from_name(kind_name);
        if (!kind.has_value()) {
            if (error != nullptr) *error = "ERejected:ir-decode:op-kind-invalid";
            return false;
        }
        if (item.find("replacement") == nullptr) {
            if (error != nullptr) *error = "ERejected:ir-decode:op-missing-replacement";
            return false;
        }
        UPatchOp op;
        op.kind = *kind;
        (void)cyber::json::read_string(item, "file_path", &op.file_path);
        (void)cyber::json::read_string(item, "expected_anchor_sha256",
                                      &op.expected_anchor_sha256);
        (void)cyber::json::read_string(item, "replacement", &op.replacement);
        if (const cyber::json::Value* anchor = item.find("anchor");
            anchor != nullptr && anchor->kind == cyber::json::Value::Kind::Object) {
            (void)cyber::json::read_string(*anchor, "before", &op.anchor_before);
            (void)cyber::json::read_string(*anchor, "span", &op.target_span);
            (void)cyber::json::read_string(*anchor, "after", &op.anchor_after);
        }
        if (const cyber::json::Value* symbol = item.find("symbol");
            symbol != nullptr && symbol->kind == cyber::json::Value::Kind::Object) {
            (void)cyber::json::read_string(*symbol, "name", &op.symbol_name);
            double hole_index = 0.0;
            if (cyber::json::read_number(*symbol, "hole_index", &hole_index)) {
                if (hole_index < 0.0 || hole_index > 4294967295.0 ||
                    std::floor(hole_index) != hole_index) {
                    if (error != nullptr) *error = "ERejected:ir-decode:hole-index";
                    return false;
                }
                op.hole_index = static_cast<std::uint32_t>(hole_index);
            }
        }
        bundle.ops.push_back(std::move(op));
    }

    *out = std::move(bundle);
    if (error != nullptr) error->clear();
    return true;
}

std::string patch_payload_json_schema() {
    return
        "{\"type\":\"object\",\"properties\":{"
        "\"bundle_id\":{\"type\":\"string\"},"
        "\"bundle_sha256\":{\"type\":\"string\"},"
        "\"ops\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{"
        "\"kind\":{\"type\":\"string\",\"enum\":[\"ReplaceAstHole\",\"ReplaceFunctionBody\","
        "\"AnchoredBlockEdit\",\"CreateFile\"]},"
        "\"file_path\":{\"type\":\"string\"},"
        "\"expected_anchor_sha256\":{\"type\":\"string\"},"
        "\"replacement\":{\"type\":\"string\"},"
        "\"anchor\":{\"type\":\"object\",\"properties\":{"
        "\"before\":{\"type\":\"string\"},"
        "\"span\":{\"type\":\"string\"},"
        "\"after\":{\"type\":\"string\"}},"
        "\"additionalProperties\":false},"
        "\"symbol\":{\"type\":\"object\",\"properties\":{"
        "\"name\":{\"type\":\"string\"},"
        "\"hole_index\":{\"type\":\"integer\"}},"
        "\"additionalProperties\":false}},"
        "\"required\":[\"kind\",\"file_path\",\"replacement\"],"
        "\"additionalProperties\":false}}},"
        "\"required\":[\"ops\"],\"additionalProperties\":false}";
}

UToolSchema patch_tool_schema() {
    UToolSchema schema;
    schema.name = "u_patch_apply";
    schema.description =
        "Apply a U-Patch-IR bundle: AST/anchor-addressed edits with a fail-closed "
        "expected_anchor_sha256 staleness check.";
    schema.strict_json_schema = patch_payload_json_schema();
    return schema;
}

// ===========================================================================
// Patch application
// ===========================================================================

UPatchApplyResult apply_patch_op(std::string_view source, const UPatchOp& op) {
    switch (op.kind) {
        case UPatchOpKind::CreateFile: {
            if (!op.expected_anchor_sha256.empty()) {
                return reject("ERejected:anchor-on-create",
                              "CreateFile carries an expected_anchor_sha256");
            }
            if (!source.empty()) {
                return reject("ERejected:create-file-exists",
                              "CreateFile target already has content");
            }
            return accept(op.replacement, "CreateFile");
        }
        case UPatchOpKind::ReplaceAstHole: {
            if (op.target_span.empty()) {
                return reject("ERejected:empty-anchor", "ReplaceAstHole target_span is empty");
            }
            const std::vector<std::string> lines = split_lines(source);
            std::vector<std::string> pattern = split_lines(op.target_span);
            if (pattern.empty()) pattern.push_back(op.target_span);
            const std::optional<std::size_t> idx = seek_lines_4tier(lines, pattern);
            if (!idx.has_value()) {
                return reject("ERejected:anchor-not-found", "AST hole pre-image not found");
            }
            const std::string preimage = join_lines(lines, *idx, pattern.size());
            std::string sha_note;
            if (!anchor_sha_matches(op, preimage, &sha_note)) {
                return reject("ERejected:stale-anchor", sha_note);
            }
            const std::vector<std::string> replacement = split_lines(op.replacement);
            std::vector<std::string> patched = lines;
            patched.erase(patched.begin() + static_cast<std::ptrdiff_t>(*idx),
                          patched.begin() + static_cast<std::ptrdiff_t>(*idx + pattern.size()));
            patched.insert(patched.begin() + static_cast<std::ptrdiff_t>(*idx),
                           replacement.begin(), replacement.end());
            return accept(join_preserve(patched, ends_with_newline(source)),
                          "ReplaceAstHole line=" + std::to_string(*idx + 1) + " " + sha_note);
        }
        case UPatchOpKind::ReplaceFunctionBody: {
            if (op.symbol_name.empty()) {
                return reject("ERejected:symbol-not-found", "symbol_name is empty");
            }
            const std::size_t sig = source.find(op.symbol_name);
            if (sig == kNpos) {
                return reject("ERejected:symbol-not-found", op.symbol_name);
            }
            const std::size_t prev_nl = source.rfind('\n', sig);
            const std::size_t line_begin = (prev_nl == kNpos) ? 0 : prev_nl + 1;
            std::size_t line_end = source.find('\n', sig);
            if (line_end == kNpos) line_end = source.size();
            const std::string anchor_line(source.substr(line_begin, line_end - line_begin));
            std::string sha_note;
            if (!anchor_sha_matches(op, anchor_line, &sha_note)) {
                return reject("ERejected:stale-anchor", sha_note);
            }
            std::size_t open_pos = 0;
            std::size_t close_pos = 0;
            if (!find_braced_body(source, sig, &open_pos, &close_pos)) {
                return reject("ERejected:body-not-found",
                              "no balanced body after " + op.symbol_name);
            }
            std::string patched;
            patched.append(source.substr(0, open_pos + 1));
            if (!op.replacement.empty()) {
                patched.push_back('\n');
                patched.append(op.replacement);
                patched.push_back('\n');
            }
            patched.append(source.substr(close_pos));
            return accept(std::move(patched), "ReplaceFunctionBody " + sha_note);
        }
        case UPatchOpKind::AnchoredBlockEdit: {
            if (op.target_span.empty()) {
                return reject("ERejected:empty-anchor", "AnchoredBlockEdit target_span is empty");
            }
            const std::vector<std::string> lines = split_lines(source);
            std::size_t start = 0;
            if (!op.anchor_before.empty()) {
                std::vector<std::string> before = split_lines(op.anchor_before);
                if (before.empty()) before.push_back(op.anchor_before);
                const std::optional<std::size_t> idx = seek_lines_4tier(lines, before);
                if (!idx.has_value()) {
                    return reject("ERejected:anchor-before-not-found",
                                  "anchor_before context not found");
                }
                start = *idx + before.size();
            }
            std::vector<std::string> pattern = split_lines(op.target_span);
            if (pattern.empty()) pattern.push_back(op.target_span);
            const std::optional<std::size_t> idx = seek_lines_4tier(lines, pattern, start);
            if (!idx.has_value()) {
                return reject("ERejected:anchor-not-found", "target block not found");
            }
            if (!op.anchor_after.empty()) {
                std::vector<std::string> after = split_lines(op.anchor_after);
                if (after.empty()) after.push_back(op.anchor_after);
                const std::optional<std::size_t> after_idx =
                    seek_lines_4tier(lines, after, *idx + pattern.size());
                if (!after_idx.has_value()) {
                    return reject("ERejected:anchor-after-not-found",
                                  "anchor_after context not found");
                }
            }
            const std::string preimage = join_lines(lines, *idx, pattern.size());
            std::string sha_note;
            if (!anchor_sha_matches(op, preimage, &sha_note)) {
                return reject("ERejected:stale-anchor", sha_note);
            }
            const std::vector<std::string> replacement = split_lines(op.replacement);
            std::vector<std::string> patched = lines;
            patched.erase(patched.begin() + static_cast<std::ptrdiff_t>(*idx),
                          patched.begin() + static_cast<std::ptrdiff_t>(*idx + pattern.size()));
            patched.insert(patched.begin() + static_cast<std::ptrdiff_t>(*idx),
                           replacement.begin(), replacement.end());
            return accept(join_preserve(patched, ends_with_newline(source)),
                          "AnchoredBlockEdit line=" + std::to_string(*idx + 1) + " " + sha_note);
        }
    }
    return reject("ERejected:unknown-op", "unhandled UPatchOpKind");
}

UPatchApplyResult apply_patch_bundle(std::string_view source,
                                     const UPatchBundle& bundle) {
    if (bundle.ops.empty()) {
        return reject("ERejected:empty-bundle", "bundle has no ops");
    }
    if (!bundle.bundle_sha256.empty()) {
        const std::string computed = compute_patch_bundle_sha256(bundle);
        if (computed != bundle.bundle_sha256) {
            return reject("ERejected:bundle-stale",
                          "expected=" + bundle.bundle_sha256 + " computed=" + computed);
        }
    }
    std::string current(source);
    for (std::size_t i = 0; i < bundle.ops.size(); ++i) {
        UPatchApplyResult step = apply_patch_op(current, bundle.ops[i]);
        if (!step.ok) {
            step.diagnostic = "op[" + std::to_string(i) + "]: " + step.diagnostic;
            return step;
        }
        current = std::move(step.patched_source);
    }
    return accept(std::move(current),
                  "applied " + std::to_string(bundle.ops.size()) + " ops");
}

// ===========================================================================
// Tessera-Code 4-tier seeker
// ===========================================================================

std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> out;
    std::string current;
    for (const char c : text) {
        if (c == '\n') {
            out.push_back(current);
            current.clear();
        } else {
            current.push_back(c);
        }
    }
    if (!current.empty() || (!text.empty() && text.back() != '\n')) {
        out.push_back(current);
    }
    return out;
}

std::optional<std::size_t> seek_lines_4tier(const std::vector<std::string>& haystack,
                                           const std::vector<std::string>& pattern,
                                           std::size_t start_line) {
    if (pattern.empty()) return start_line;
    if (pattern.size() > haystack.size() || start_line + pattern.size() > haystack.size()) {
        return std::nullopt;
    }
    const std::size_t limit = haystack.size() - pattern.size();

    // Tier 1: exact lines.
    for (std::size_t i = start_line; i <= limit; ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < pattern.size(); ++j) {
            if (haystack[i + j] != pattern[j]) { ok = false; break; }
        }
        if (ok) return i;
    }
    // Tier 2: trailing whitespace insensitive.
    for (std::size_t i = start_line; i <= limit; ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < pattern.size(); ++j) {
            if (trim_end(haystack[i + j]) != trim_end(pattern[j])) { ok = false; break; }
        }
        if (ok) return i;
    }
    // Tier 3: both ends trimmed.
    for (std::size_t i = start_line; i <= limit; ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < pattern.size(); ++j) {
            if (trim_both(haystack[i + j]) != trim_both(pattern[j])) { ok = false; break; }
        }
        if (ok) return i;
    }
    // Tier 4: Unicode punctuation + whitespace normalized.
    for (std::size_t i = start_line; i <= limit; ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < pattern.size(); ++j) {
            if (normalize_ascii_punct(haystack[i + j]) != normalize_ascii_punct(pattern[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return i;
    }
    return std::nullopt;
}

// ===========================================================================
// DialectCompiler::lower_request
// ===========================================================================

WirePayload DialectCompiler::lower_request(const LoweringProfile& profile,
                                           const URequest& request) {
    WirePayload out;
    out.dialect = profile.dialect;
    out.fsm_think_expected = close_think_tag_required(profile.reasoning_channel);
    out.expects_structured_payload =
        !request.tools.empty() || !request.expected_payload_schema.empty();
    out.notes.push_back("dialect:" + std::string(wire_dialect_name(profile.dialect)));
    out.notes.push_back(std::string("fsm:close-think-tag-required=") +
                       (out.fsm_think_expected ? "true" : "false"));

    // Always-present backstop first: even a refusal carries it.
    std::string payload_schema = request.expected_payload_schema;
    if (payload_schema.empty()) {
        payload_schema = request.tools.empty() ? tool_call_payload_json_schema()
                                               : request.tools.front().strict_json_schema;
    }
    Backstop backstop = make_backstop(payload_schema);
    out.strict_json_schema = backstop.schema;
    out.compiled_gbnf = backstop.gbnf;
    out.nodata_reason = backstop.nodata;
    out.notes.push_back(backstop.nodata.empty() ? "backstop:compiled" : "backstop:fallback");

    // A tool schema that is not JSON cannot be embedded or verified.
    for (const UToolSchema& tool : request.tools) {
        std::string err;
        if (!schema_is_json_object(tool.strict_json_schema, &err)) {
            out.ok = false;
            out.nodata_reason = err + ":tool:" + tool.name;
            return out;
        }
    }
    // The canonical schema is the contract for every dialect: embedded as a
    // structured field or appended as text, it must be a JSON object.
    {
        std::string err;
        if (!schema_is_json_object(backstop.schema, &err)) {
            out.ok = false;
            out.nodata_reason = err + ":backstop";
            return out;
        }
    }
    out.notes.push_back(dialect_embeds_schema(profile.dialect) ? "schema:embedded"
                                                              : "schema:contract-text");

    std::string user_text = request.user_content;
    if (contract_appended(profile.dialect)) {
        user_text = with_contract(std::move(user_text), backstop.schema);
        out.notes.push_back("contract:appended");
    } else {
        out.notes.push_back("contract:native");
    }
    const std::string tool_contract = tools_contract_text(request.tools);
    const std::string effort = resolve_effort(profile, &out.notes);
    if (profile.fixed_temperature) out.notes.push_back("temperature:omitted-fixed");

    const std::uint32_t thinking_budget =
        profile.thinking_budget_tokens != 0 ? profile.thinking_budget_tokens : 2048;

    std::string body;
    switch (profile.dialect) {
        case WireDialect::LlamaCppGbnf: {
            std::string prompt = request.system_prompt;
            if (!prompt.empty()) prompt += "\n\n";
            prompt += user_text;
            prompt += tool_contract;
            body = "{\"prompt\":" + json_string(prompt) +
                   ",\"grammar\":" + json_string(backstop.gbnf) +
                   ",\"n_predict\":" + std::to_string(profile.max_output_tokens) +
                   ",\"stream\":false" + temperature_field(profile) + "}";
            out.notes.push_back("grammar:wire");
            out.notes.push_back("token-cap:request-field-not-grammar");
            break;
        }
        case WireDialect::OpenAiStrictSchema: {
            body = "{\"model\":" + json_string(profile.model_id) +
                   ",\"messages\":" + messages_array(request.system_prompt, user_text);
            if (!request.tools.empty()) {
                body += ",\"tools\":" + openai_tools_json(request.tools, true) +
                        ",\"tool_choice\":\"auto\"";
            }
            body += ",\"response_format\":{\"type\":\"json_schema\",\"json_schema\":{"
                    "\"name\":\"u_ir_payload\",\"strict\":true,\"schema\":" +
                    backstop.schema + "}}";
            body += ",\"stream\":false" + temperature_field(profile) + "}";
            break;
        }
        case WireDialect::AnthropicMessages: {
            body = "{\"model\":" + json_string(profile.model_id) +
                   ",\"max_tokens\":" + std::to_string(profile.max_output_tokens);
            if (!request.system_prompt.empty()) {
                body += ",\"system\":" + json_string(request.system_prompt);
            }
            body += ",\"messages\":[{\"role\":\"user\",\"content\":" +
                    json_string(user_text) + "}]";
            if (!request.tools.empty()) {
                body += ",\"tools\":" + anthropic_tools_json(request.tools) +
                        ",\"tool_choice\":{\"type\":\"auto\"}";
            }
            if (profile.reasoning_channel == ReasoningChannel::AnthropicThinking ||
                profile.thinking_budget_tokens != 0) {
                body += ",\"thinking\":{\"type\":\"enabled\",\"budget_tokens\":" +
                        std::to_string(thinking_budget) + "}";
            }
            body += ",\"stream\":false" + temperature_field(profile) + "}";
            break;
        }
        case WireDialect::GeminiNative: {
            body = "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":" +
                   json_string(user_text + tool_contract) + "}]}]";
            if (!request.system_prompt.empty()) {
                body += ",\"systemInstruction\":{\"parts\":[{\"text\":" +
                        json_string(request.system_prompt) + "}]}";
            }
            if (!request.tools.empty()) {
                body += ",\"tools\":[{\"functionDeclarations\":" +
                        gemini_tools_json(request.tools) + "}]";
            }
            body += ",\"generationConfig\":{\"responseMimeType\":\"application/json\","
                    "\"responseSchema\":" + backstop.schema +
                    ",\"maxOutputTokens\":" + std::to_string(profile.max_output_tokens);
            if (profile.reasoning_channel == ReasoningChannel::GeminiThought ||
                profile.thinking_budget_tokens != 0) {
                body += ",\"thinkingConfig\":{\"thinkingBudget\":" +
                        std::to_string(thinking_budget) + "}";
            }
            if (!profile.fixed_temperature) {
                body += ",\"temperature\":" + format_number(profile.temperature);
            }
            body += "}}";
            break;
        }
        case WireDialect::SubqSavantReasoning:
        case WireDialect::OpenAiCompatBearer: {
            body = "{\"model\":" + json_string(profile.model_id) +
                   ",\"messages\":" + messages_array(request.system_prompt, user_text);
            if (!request.tools.empty()) {
                body += ",\"tools\":" + openai_tools_json(request.tools, false) +
                        ",\"tool_choice\":\"auto\"";
            }
            if (!effort.empty()) body += ",\"reasoning_effort\":" + json_string(effort);
            body += ",\"stream\":false" + temperature_field(profile) + "}";
            break;
        }
    }

    out.ok = true;
    out.request_json_body = std::move(body);
    return out;
}

WirePayload DialectCompiler::lower_patch_request(const LoweringProfile& profile,
                                                 const UPatchBundle& bundle) {
    URequest request;
    request.system_prompt =
        "You are a bounded leaf patch synthesizer. Emit one U-Patch-IR bundle.";
    request.tools = {patch_tool_schema()};
    request.user_content = "APPLY U-PATCH BUNDLE:\n" + patch_bundle_to_json(bundle);
    request.expected_payload_schema = patch_payload_json_schema();
    WirePayload out = lower_request(profile, request);
    out.notes.push_back("patch:bundle-sha256=" + compute_patch_bundle_sha256(bundle));
    return out;
}

// ===========================================================================
// Channel splitting & structural extractors
// ===========================================================================

SplitChannels split_reasoning_channel(ReasoningChannel channel,
                                      std::string_view raw_content,
                                      std::string_view raw_reasoning_field) {
    SplitChannels out;
    if (channel == ReasoningChannel::SeparateField ||
        channel == ReasoningChannel::AnthropicThinking ||
        channel == ReasoningChannel::GeminiThought) {
        out.reasoning = std::string(raw_reasoning_field);
        out.content = std::string(raw_content);
        return out;
    }
    if (channel == ReasoningChannel::InlineThinkTags) {
        const std::size_t open_tag = raw_content.find("<think");
        const std::size_t close_tag = raw_content.find("</think");
        if (open_tag != kNpos && close_tag != kNpos && close_tag > open_tag) {
            const std::size_t reasoning_begin = raw_content.find('>', open_tag);
            const std::size_t content_begin = raw_content.find('>', close_tag);
            if (reasoning_begin != kNpos && content_begin != kNpos &&
                reasoning_begin < close_tag) {
                out.reasoning = std::string(raw_content.substr(
                    reasoning_begin + 1, close_tag - (reasoning_begin + 1)));
                out.content = std::string(raw_content.substr(content_begin + 1));
                out.reasoning_was_inline = true;
                return out;
            }
        }
        // Unterminated or absent tags: pass the content through. A missing
        // close tag is never an abort.
    }
    // ReasoningChannel::None (or an untagged inline reply): the whole content
    // is the answer channel. No think tag is required.
    out.content = std::string(raw_content);
    return out;
}

std::optional<std::string> extract_single_json_object(std::string_view text) {
    struct Span {
        std::size_t begin = 0;
        std::size_t end = 0;
    };
    std::vector<Span> spans;
    bool in_str = false;
    int depth = 0;
    std::size_t start = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (in_str) {
            if (c == '\\') { ++i; continue; }
            if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '{') {
            if (depth == 0) start = i;
            ++depth;
        } else if (c == '}') {
            if (depth > 0) {
                --depth;
                if (depth == 0) spans.push_back(Span{start, i});
            }
        }
    }
    if (spans.size() != 1) return std::nullopt;
    return std::string(text.substr(spans[0].begin, spans[0].end - spans[0].begin + 1));
}

std::optional<std::string> extract_single_cpp_block(std::string_view text) {
    const std::vector<std::string> lines = split_lines(text);
    std::optional<std::string> last;
    std::size_t i = 0;
    while (i < lines.size()) {
        const std::string opener = trim_both(lines[i]);
        if (opener.rfind("```", 0) == 0) {
            const std::string lang = trim_both(std::string_view(opener).substr(3));
            std::string body;
            bool closed = false;
            std::size_t j = i + 1;
            for (; j < lines.size(); ++j) {
                if (trim_both(lines[j]).rfind("```", 0) == 0) { closed = true; break; }
                if (!body.empty()) body.push_back('\n');
                body += lines[j];
            }
            const bool cpp = lang.empty() || lang == "cpp" || lang == "c++" ||
                             lang == "cc" || lang == "cxx";
            if (closed && cpp && !trim_both(body).empty()) last = body;
            i = closed ? j + 1 : lines.size();
            continue;
        }
        ++i;
    }
    return last;
}

std::string recover_truncated_fragment(std::string_view text) {
    std::string out(text);
    bool in_str = false;
    bool escaped = false;
    std::vector<char> stack;
    for (const char c : out) {
        if (in_str) {
            if (escaped) { escaped = false; continue; }
            if (c == '\\') { escaped = true; continue; }
            if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '{' || c == '[' || c == '(') stack.push_back(c);
        else if ((c == '}' || c == ']' || c == ')') && !stack.empty()) stack.pop_back();
    }
    if (escaped) out.pop_back(); // dangling escape
    if (in_str) out.push_back('"');
    const std::size_t last = out.find_last_not_of(" \t\r\n");
    if (last != std::string::npos) {
        if (out[last] == ':') out += "null";
        else if (out[last] == ',') out.erase(last, 1);
    }
    for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
        out.push_back(*it == '{' ? '}' : (*it == '[' ? ']' : ')'));
    }
    return out;
}

// ===========================================================================
// DialectCompiler::lift_response
// ===========================================================================

LiftedResponse DialectCompiler::lift_response(const LoweringProfile& profile,
                                              const WirePayload& sent_wire,
                                              std::string_view raw_content,
                                              std::string_view raw_reasoning,
                                              std::string_view raw_tool_calls_json,
                                              bool truncated) {
    LiftedResponse out;
    std::string last_detail;

    // ---- Tier 1a: provider-native structured tool calls -------------------
    if (!raw_tool_calls_json.empty()) {
        std::vector<UToolCall> calls;
        std::string detail;
        if (parse_tool_calls_json(raw_tool_calls_json, &calls, &detail) && !calls.empty()) {
            out.ok = true;
            out.tier = LiftTier::NativeStructured;
            out.tool_calls = std::move(calls);
            out.reason = "MODEL:ir-lifted";
            out.recovery_note = "native:tool-calls";
            return out;
        }
        last_detail = detail;
    }

    // ---- Tier 1b: whole content is already the canonical payload ---------
    const std::string trimmed_content = trim_both(raw_content);
    if (!trimmed_content.empty()) {
        Payload p;
        if (classify_payload(trimmed_content, &p)) {
            const VerifyResult verified = verify_backstop(sent_wire.strict_json_schema,
                                                          trimmed_content);
            if (verified.state != VerifyState::Mismatch) {
                fill_from_payload(&out, std::move(p));
                out.tier = LiftTier::NativeStructured;
                out.reason = "MODEL:ir-lifted";
                out.recovery_note = verified.state == VerifyState::Ok
                                        ? "native:backstop-verified"
                                        : "native:backstop-nodata";
                return out;
            }
            out.grammar_repair_hint = sanitize_hint(verified.detail);
        } else {
            last_detail = p.detail;
        }
    }

    // ---- Tier 2: reasoning-channel split (never aborts on a missing tag) --
    const SplitChannels split =
        split_reasoning_channel(profile.reasoning_channel, raw_content, raw_reasoning);
    out.reasoning_trace = split.reasoning;

    const std::string split_content = trim_both(split.content);
    if (split.reasoning_was_inline && !split_content.empty()) {
        Payload p;
        if (classify_payload(split_content, &p)) {
            fill_from_payload(&out, std::move(p));
            out.tier = LiftTier::ReasoningSplit;
            out.reason = "MODEL:ir-lifted";
            out.recovery_used = true;
            out.recovery_note = "reasoning-split:inline-think";
            return out;
        }
        last_detail = p.detail;
    }
    if (!split.reasoning.empty()) {
        Payload p;
        std::string note;
        if (extract_structural(split.reasoning, truncated, &p, &note)) {
            fill_from_payload(&out, std::move(p));
            out.tier = LiftTier::ReasoningSplit;
            out.reason = "MODEL:ir-lifted";
            out.recovery_used = true;
            out.recovery_note = "reasoning-split:from-reasoning-channel";
            return out;
        }
        if (!p.detail.empty()) last_detail = p.detail;
    }

    // ---- Tier 3: structural extraction on the content channel ------------
    {
        Payload p;
        std::string note;
        if (extract_structural(split.content, truncated, &p, &note)) {
            fill_from_payload(&out, std::move(p));
            out.tier = LiftTier::StructuralExtract;
            out.reason = "MODEL:ir-lifted";
            out.recovery_used = true;
            out.recovery_note = note;
            return out;
        }
        if (!p.detail.empty()) last_detail = p.detail;

        // A free-form answer (no structured contract was requested) is a
        // legitimate plain lift, typed as such - not a silent JSON accept.
        if (!sent_wire.expects_structured_payload && !split_content.empty()) {
            out.ok = true;
            out.tier = LiftTier::StructuralExtract;
            out.plain_answer = split_content;
            out.reason = "MODEL:ir-lifted";
            out.recovery_used = true;
            out.recovery_note = "structural:plain-answer";
            return out;
        }
    }

    // ---- Tier 4: typed rejection -----------------------------------------
    out.ok = false;
    out.tier = LiftTier::Rejected;
    std::string detail = last_detail;
    if (detail.empty()) detail = split_content.empty() ? "empty-content" : "no-canonical-payload";
    out.reason = detail.rfind("ERejected", 0) == 0 ? detail : "ERejected:ir-decode:" + detail;
    if (out.grammar_repair_hint.empty()) {
        out.grammar_repair_hint = repair_hint_for(sent_wire.strict_json_schema, raw_content);
    }
    return out;
}

} // namespace cyber::iso
