#include "cyber/plan44_canary_canonicalization.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::plan44 {
namespace {

constexpr const char* kErrorPrefix = "NODATA:canary-canon:";

enum class FieldType { Bool, Int, Number, String, Object };

struct FieldSpec {
    const char* name;
    FieldType   type;
    bool        required;
};

const char* type_name(FieldType type) {
    switch (type) {
        case FieldType::Bool:    return "bool";
        case FieldType::Int:     return "int";
        case FieldType::Number:  return "number";
        case FieldType::String:  return "string";
        case FieldType::Object:  return "object";
    }
    return "unknown";
}

CanaryCanonicalizationResult fail(std::string reason) {
    CanaryCanonicalizationResult out;
    out.ok    = false;
    out.error = std::string(kErrorPrefix) + reason;
    return out;
}

bool valid_utf8(std::string_view bytes) {
    std::size_t i = 0;
    const std::size_t n = bytes.size();
    while (i < n) {
        const auto c = static_cast<unsigned char>(bytes[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        std::size_t need = 0;
        unsigned    cp   = 0;
        if ((c & 0xE0) == 0xC0) {
            need = 1;
            cp   = c & 0x1Fu;
            if (cp < 2) return false; /* overlong */
        } else if ((c & 0xF0) == 0xE0) {
            need = 2;
            cp   = c & 0x0Fu;
        } else if ((c & 0xF8) == 0xF0) {
            need = 3;
            cp   = c & 0x07u;
        } else {
            return false;
        }
        if (i + need >= n) return false;
        for (std::size_t k = 1; k <= need; ++k) {
            const auto cc = static_cast<unsigned char>(bytes[i + k]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if (need == 2 && cp < 0x800) return false;
        if (need == 3 && cp < 0x10000) return false;
        if (cp > 0x10FFFF) return false;
        if (cp >= 0xD800 && cp <= 0xDFFF) return false;
        i += need + 1;
    }
    return true;
}

bool number_is_int64(const cyber::json::Value& value, std::int64_t* out) {
    if (value.kind != cyber::json::Value::Kind::Number) return false;
    if (value.literal.empty()) return false;
    if (value.literal.find_first_of(".eE") != std::string::npos) return false;
    std::int64_t parsed = 0;
    const char*  first  = value.literal.data();
    const char*  last   = first + value.literal.size();
    const auto   r      = std::from_chars(first, last, parsed);
    if (r.ec != std::errc{} || r.ptr != last) return false;
    if (out != nullptr) *out = parsed;
    return true;
}

bool expect_type(const cyber::json::Value& value, FieldType type,
                 const std::string& path, std::string* error) {
    using K = cyber::json::Value::Kind;
    bool ok = false;
    switch (type) {
        case FieldType::Bool:
            ok = value.kind == K::Bool;
            break;
        case FieldType::Int:
            ok = number_is_int64(value, nullptr);
            break;
        case FieldType::Number:
            ok = value.kind == K::Number && !value.literal.empty() &&
                 std::isfinite(value.number);
            break;
        case FieldType::String:
            ok = value.kind == K::String;
            break;
        case FieldType::Object:
            ok = value.kind == K::Object;
            break;
    }
    if (!ok) {
        *error = std::string("type-mismatch:") + path + ":expected-" +
                 type_name(type);
        return false;
    }
    return true;
}

template <std::size_t N>
bool validate_object_fields(const cyber::json::Value& object,
                            const std::string& path,
                            const FieldSpec (&spec)[N], std::string* error) {
    if (object.kind != cyber::json::Value::Kind::Object) {
        *error = "type-mismatch:" + path + ":expected-object";
        return false;
    }
    for (const FieldSpec& field : spec) {
        const cyber::json::Value* value = object.find(field.name);
        if (value == nullptr) {
            if (field.required) {
                *error = "missing-field:" + path + "." + field.name;
                return false;
            }
            continue;
        }
        if (!expect_type(*value, field.type, path + "." + field.name, error)) {
            return false;
        }
    }
    for (const auto& entry : object.fields) {
        bool known = false;
        for (const FieldSpec& field : spec) {
            if (entry.first == field.name) {
                known = true;
                break;
            }
        }
        if (!known) {
            *error = "unknown-field:" + path + "." + entry.first;
            return false;
        }
    }
    return true;
}

constexpr FieldSpec kRootFields[] = {
    {"schema", FieldType::String, true},
    {"plan", FieldType::String, true},
    {"execution_class", FieldType::String, true},
    {"quantum_claim", FieldType::String, true},
    {"status", FieldType::String, true},
    {"superposition", FieldType::Object, true},
    {"mi_coupling", FieldType::Object, true},
    {"adaptive_intelligence_tuner", FieldType::Object, true},
    {"mps_kv_seam", FieldType::Object, true},
    {"mps_kv_tt_probe", FieldType::Object, true},
    {"mps_kv_seam_gap", FieldType::Object, true},
    {"mps_kv_abi_probe", FieldType::Object, false},
};

constexpr FieldSpec kSuperpositionFields[] = {
    {"module", FieldType::String, true},
    {"execution_class", FieldType::String, true},
    {"k", FieldType::Int, true},
    {"treatment_selected", FieldType::Int, true},
    {"zero_phase_control_selected", FieldType::Int, true},
    {"treatment_weight_0", FieldType::Number, true},
    {"treatment_weight_1", FieldType::Number, true},
    {"control_weight_0", FieldType::Number, true},
    {"control_weight_1", FieldType::Number, true},
    {"treatment_phase_coherence", FieldType::Number, true},
    {"deterministic", FieldType::Bool, true},
    {"matched_control_ok", FieldType::Bool, true},
    {"nan_inf_count", FieldType::Int, true},
    {"nonfinite_input_rejected", FieldType::Bool, true},
};

constexpr FieldSpec kMiCouplingFields[] = {
    {"module", FieldType::String, true},
    {"execution_class", FieldType::String, true},
    {"coupled_max_mi", FieldType::Int, true},
    {"coupled_nnz", FieldType::Int, true},
    {"independent_max_mi", FieldType::Number, true},
    {"independent_nnz", FieldType::Int, true},
    {"xor_mi", FieldType::Int, true},
    {"deterministic", FieldType::Bool, true},
    {"matched_control_ok", FieldType::Bool, true},
    {"nan_inf_count", FieldType::Int, true},
    {"nonfinite_input_rejected", FieldType::Bool, true},
};

constexpr FieldSpec kAdaptiveTunerFields[] = {
    {"module", FieldType::String, true},
    {"execution_class", FieldType::String, true},
    {"model_id", FieldType::String, true},
    {"steps", FieldType::Int, true},
    {"treatment_beta", FieldType::Int, true},
    {"treatment_loops", FieldType::Int, true},
    {"static_control_beta", FieldType::Int, true},
    {"static_control_loops", FieldType::Int, true},
    {"state_jsonl", FieldType::String, true},
    {"deterministic", FieldType::Bool, true},
    {"matched_control_ok", FieldType::Bool, true},
    {"nan_inf_count", FieldType::Int, true},
    {"nonfinite_input_rejected", FieldType::Bool, true},
    {"persistence_roundtrip_ok", FieldType::Bool, true},
};

constexpr FieldSpec kMpsKvSeamFields[] = {
    {"module", FieldType::String, true},
    {"execution_class", FieldType::String, true},
    {"probe", FieldType::String, true},
    {"quantum_claim", FieldType::String, true},
    {"advantage_claimed", FieldType::Bool, true},
    {"harness_tt_ok", FieldType::Bool, true},
    {"harness_tt_status", FieldType::String, true},
    {"harness_tt_sha256", FieldType::String, true},
    {"production_seam_status", FieldType::String, true},
    {"production_seam_reason", FieldType::String, true},
    {"production_seam_sha256", FieldType::String, true},
    {"live_ckv2_vs_mps_observed", FieldType::Bool, true},
    /* ABI-v8 extension fields in the production-seam bundle. */
    {"abi_probe_status", FieldType::String, false},
    {"abi_probe_sha256", FieldType::String, false},
};

constexpr FieldSpec kMpsKvTtProbeFields[] = {
    {"module", FieldType::String, true},
    {"execution_class", FieldType::String, true},
    {"probe", FieldType::String, true},
    {"quantum_claim", FieldType::String, true},
    {"tokens", FieldType::Int, true},
    {"dim", FieldType::Int, true},
    {"target_eps", FieldType::Number, true},
    {"treatment_rank", FieldType::Int, true},
    {"treatment_storage_bytes", FieldType::Int, true},
    {"dense_bytes", FieldType::Int, true},
    {"treatment_compression_ratio", FieldType::Number, true},
    {"treatment_abs_error", FieldType::Number, true},
    {"treatment_rel_error", FieldType::Number, true},
    {"treatment_analytic_bound", FieldType::Number, true},
    {"treatment_rel_bound", FieldType::Number, true},
    {"treatment_bound_holds", FieldType::Bool, true},
    {"treatment_bound_met", FieldType::Bool, true},
    {"cutwire_rank", FieldType::Int, true},
    {"cutwire_abs_error", FieldType::Number, true},
    {"cutwire_rel_error", FieldType::Number, true},
    {"cutwire_rel_bound", FieldType::Number, true},
    {"cutwire_bound_violated", FieldType::Bool, true},
    {"cutwire_status", FieldType::String, true},
    {"high_entropy_bound_met", FieldType::Bool, true},
    {"high_entropy_rel_error", FieldType::Number, true},
    {"high_entropy_rel_bound", FieldType::Number, true},
    {"high_entropy_rank", FieldType::Int, true},
    {"nonfinite_input_rejected", FieldType::Bool, true},
    {"deterministic", FieldType::Bool, true},
    {"nan_inf_count", FieldType::Int, true},
};

constexpr FieldSpec kMpsKvSeamGapFields[] = {
    {"module", FieldType::String, true},
    {"execution_class", FieldType::String, true},
    {"probe", FieldType::String, true},
    {"quantum_claim", FieldType::String, true},
    {"production_seam_available", FieldType::Bool, true},
    {"status", FieldType::String, true},
    {"reason", FieldType::String, true},
    {"bridge_abi_version", FieldType::Int, true},
    {"ckv2_compress_hook", FieldType::String, true},
    {"ckv2_restore_hook", FieldType::String, true},
    {"ckv2_compress_hook_in_bridge", FieldType::Bool, true},
    {"ckv2_restore_hook_in_bridge", FieldType::Bool, true},
    {"mps_compress_hook", FieldType::String, true},
    {"mps_restore_hook", FieldType::String, true},
    {"mps_compress_hook_in_bridge", FieldType::Bool, true},
    {"mps_restore_hook_in_bridge", FieldType::Bool, true},
    {"live_ckv2_vs_mps_comparison", FieldType::String, true},
    /* ABI-v8 extension fields in the production-seam bundle. */
    {"ext_symbol_count", FieldType::Int, false},
    {"library_available", FieldType::Bool, false},
    {"library_path", FieldType::String, false},
    {"mps_snapshot_hooks_in_bridge", FieldType::Bool, false},
};

constexpr FieldSpec kMpsKvAbiProbeFields[] = {
    {"module", FieldType::String, true},
    {"probe", FieldType::String, true},
    {"execution_class", FieldType::String, true},
    {"quantum_claim", FieldType::String, true},
    {"advantage_claimed", FieldType::Bool, true},
    {"library_available", FieldType::Bool, true},
    {"library_path", FieldType::String, true},
    {"bridge_abi_version", FieldType::Int, true},
    {"ext_symbol_count", FieldType::Int, true},
    {"v8_hooks_bound", FieldType::Bool, true},
    {"tokens", FieldType::Int, true},
    {"dim", FieldType::Int, true},
    {"raw_bytes", FieldType::Int, true},
    {"mps_rc", FieldType::Int, true},
    {"mps_codec", FieldType::Int, true},
    {"mps_rank", FieldType::Int, true},
    {"mps_wire_bytes", FieldType::Int, true},
    {"mps_ratio", FieldType::Number, true},
    {"mps_lossless", FieldType::Bool, true},
    {"mps_restore_ok", FieldType::Bool, true},
    {"mps_restored_tokens", FieldType::Int, true},
    {"mps_restored_dim", FieldType::Int, true},
    {"mps_producer_reported_rel_error", FieldType::Number, true},
    {"mps_judge_measured_rel_error", FieldType::Number, true},
    {"mps_bound_honest", FieldType::Bool, true},
    {"mps_size_probe_contract", FieldType::Bool, true},
    {"ckv2_rc", FieldType::Int, true},
    {"ckv2_codec", FieldType::Int, true},
    {"ckv2_fallback_used", FieldType::Bool, true},
    {"ckv2_fallback_status", FieldType::Int, true},
    {"ckv2_wire_bytes", FieldType::Int, true},
    {"ckv2_ratio", FieldType::Number, true},
    {"ckv2_lossless", FieldType::Bool, true},
    {"ckv2_restore_bitexact", FieldType::Bool, true},
    {"mps_minus_ckv2_bytes", FieldType::Int, true},
    {"mps_smaller_than_ckv2", FieldType::Bool, true},
    {"cutwire_rc", FieldType::Int, true},
    {"cutwire_status", FieldType::String, true},
    {"cutwire_bound_enforced", FieldType::Bool, true},
    {"tamper_rejected", FieldType::Bool, true},
    {"nonfinite_rejected", FieldType::Bool, true},
    {"deterministic", FieldType::Bool, true},
    {"snapshot_null_ctx_rejected", FieldType::Bool, true},
    {"snapshot_null_ctx_rc", FieldType::Int, true},
    {"nan_inf_count", FieldType::Int, true},
    {"live_ckv2_vs_mps_observed", FieldType::Bool, true},
    {"probe_pass", FieldType::Bool, true},
    {"mps_compress_hook_in_bridge", FieldType::Bool, true},
    {"mps_restore_hook_in_bridge", FieldType::Bool, true},
    {"mps_snapshot_hooks_in_bridge", FieldType::Bool, true},
    {"reason", FieldType::String, true},
    {"status", FieldType::String, true},
};

bool validate_bundle(const cyber::json::Value& root, std::string* schema_out,
                     std::string* error) {
    if (!validate_object_fields(root, "$", kRootFields, error)) return false;

    const cyber::json::Value* schema = root.find("schema");
    if (schema == nullptr ||
        schema->kind != cyber::json::Value::Kind::String) {
        *error = "missing-field:$.schema";
        return false;
    }
    *schema_out = schema->text;
    if (schema->text != kPlan44CanaryBundleSchemaV1) {
        const std::string prefix = "cyber.plan44.frontier_canary_bundle.";
        if (schema->text.rfind(prefix, 0) == 0) {
            *error = "unsupported-version:" + schema->text;
        } else {
            *error = "unsupported-schema:" + schema->text;
        }
        return false;
    }

    const auto require_string = [&](const char* key, const char* expected,
                                    const char* reason) -> bool {
        const cyber::json::Value* v = root.find(key);
        if (v == nullptr || v->kind != cyber::json::Value::Kind::String) {
            *error = std::string("missing-field:$.") + key;
            return false;
        }
        if (v->text != expected) {
            *error = std::string(reason) + ":$." + key;
            return false;
        }
        return true;
    };
    if (!require_string("plan", "44", "invariant-mismatch")) return false;
    if (!require_string("execution_class", "CLASSICAL-ANALOG:tt-svd-kv",
                        "invariant-mismatch")) {
        return false;
    }
    if (!require_string("quantum_claim", "no_quantum_speedup_claimed",
                        "invariant-mismatch")) {
        return false;
    }
    const cyber::json::Value* status = root.find("status");
    if (status == nullptr ||
        status->kind != cyber::json::Value::Kind::String) {
        *error = "missing-field:$.status";
        return false;
    }
    const std::string& st = status->text;
    if (!(st.rfind("PASS:", 0) == 0 || st.rfind("FAIL:", 0) == 0 ||
          st.rfind("NODATA:", 0) == 0)) {
        *error = "status-not-typed";
        return false;
    }

    const struct {
        const char* name;
        const FieldSpec* fields;
        std::size_t count;
    } sections[] = {
        {"superposition", kSuperpositionFields,
         sizeof(kSuperpositionFields) / sizeof(kSuperpositionFields[0])},
        {"mi_coupling", kMiCouplingFields,
         sizeof(kMiCouplingFields) / sizeof(kMiCouplingFields[0])},
        {"adaptive_intelligence_tuner", kAdaptiveTunerFields,
         sizeof(kAdaptiveTunerFields) / sizeof(kAdaptiveTunerFields[0])},
        {"mps_kv_seam", kMpsKvSeamFields,
         sizeof(kMpsKvSeamFields) / sizeof(kMpsKvSeamFields[0])},
        {"mps_kv_tt_probe", kMpsKvTtProbeFields,
         sizeof(kMpsKvTtProbeFields) / sizeof(kMpsKvTtProbeFields[0])},
        {"mps_kv_seam_gap", kMpsKvSeamGapFields,
         sizeof(kMpsKvSeamGapFields) / sizeof(kMpsKvSeamGapFields[0])},
    };
    for (const auto& section : sections) {
        const cyber::json::Value* obj = root.find(section.name);
        if (obj == nullptr) {
            *error = std::string("missing-field:$.") + section.name;
            return false;
        }
        const std::string path = std::string("$.") + section.name;
        for (std::size_t i = 0; i < section.count; ++i) {
            const FieldSpec& spec = section.fields[i];
            const cyber::json::Value* value = obj->find(spec.name);
            if (value == nullptr) {
                if (spec.required) {
                    *error = "missing-field:" + path + "." + spec.name;
                    return false;
                }
                continue;
            }
            if (!expect_type(*value, spec.type, path + "." + spec.name,
                             error)) {
                return false;
            }
        }
        for (const auto& entry : obj->fields) {
            bool known = false;
            for (std::size_t i = 0; i < section.count; ++i) {
                if (entry.first == section.fields[i].name) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                *error = "unknown-field:" + path + "." + entry.first;
                return false;
            }
        }
    }

    if (const cyber::json::Value* abi = root.find("mps_kv_abi_probe");
        abi != nullptr) {
        if (!validate_object_fields(*abi, "$.mps_kv_abi_probe",
                                    kMpsKvAbiProbeFields, error)) {
            return false;
        }
    }
    return true;
}

void append_escaped(std::string_view text, std::string* out) {
    static constexpr char kHex[] = "0123456789abcdef";
    out->push_back('"');
    for (const char raw : text) {
        const auto c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"':  out->append("\\\""); break;
            case '\\': out->append("\\\\"); break;
            case '\b': out->append("\\b"); break;
            case '\f': out->append("\\f"); break;
            case '\n': out->append("\\n"); break;
            case '\r': out->append("\\r"); break;
            case '\t': out->append("\\t"); break;
            default:
                if (c < 0x20) {
                    out->append("\\u00");
                    out->push_back(kHex[(c >> 4) & 0x0F]);
                    out->push_back(kHex[c & 0x0F]);
                } else {
                    out->push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out->push_back('"');
}

bool serialize_canonical(const cyber::json::Value& value, std::size_t depth,
                         std::string* out, std::string* error) {
    if (depth > kPlan44CanaryBundleMaxDepth) {
        *error = "serialize-depth-limit";
        return false;
    }
    if (out->size() > kPlan44CanaryBundleMaxCanonicalBytes) {
        *error = "canonical-too-large";
        return false;
    }
    using K = cyber::json::Value::Kind;
    switch (value.kind) {
        case K::Null:
            out->append("null");
            return true;
        case K::Bool:
            out->append(value.boolean ? "true" : "false");
            return true;
        case K::Number:
            if (!value.literal.empty()) {
                out->append(value.literal);
                return true;
            }
            if (!std::isfinite(value.number)) {
                *error = "non-finite-number";
                return false;
            }
            {
                char       buf[64];
                const auto r = std::to_chars(buf, buf + sizeof(buf), value.number);
                if (r.ec != std::errc{}) {
                    *error = "number-serialize-failed";
                    return false;
                }
                out->append(buf, r.ptr);
            }
            return true;
        case K::String:
            if (!valid_utf8(value.text)) {
                *error = "invalid-utf8-string";
                return false;
            }
            append_escaped(value.text, out);
            return true;
        case K::Array: {
            out->push_back('[');
            for (std::size_t i = 0; i < value.items.size(); ++i) {
                if (i != 0) out->push_back(',');
                if (!serialize_canonical(value.items[i], depth + 1, out,
                                         error)) {
                    return false;
                }
            }
            out->push_back(']');
            return true;
        }
        case K::Object: {
            std::vector<const std::pair<std::string, cyber::json::Value>*>
                sorted;
            sorted.reserve(value.fields.size());
            for (const auto& entry : value.fields) {
                sorted.push_back(&entry);
            }
            std::sort(sorted.begin(), sorted.end(),
                      [](const auto* a, const auto* b) {
                          return a->first < b->first;
                      });
            for (std::size_t i = 1; i < sorted.size(); ++i) {
                if (sorted[i - 1]->first == sorted[i]->first) {
                    *error = "duplicate-key:" + sorted[i]->first;
                    return false;
                }
            }
            out->push_back('{');
            for (std::size_t i = 0; i < sorted.size(); ++i) {
                if (i != 0) out->push_back(',');
                if (!valid_utf8(sorted[i]->first)) {
                    *error = "invalid-utf8-key";
                    return false;
                }
                append_escaped(sorted[i]->first, out);
                out->push_back(':');
                if (!serialize_canonical(sorted[i]->second, depth + 1, out,
                                         error)) {
                    return false;
                }
            }
            out->push_back('}');
            return true;
        }
    }
    *error = "unknown-value-kind";
    return false;
}

} // namespace

CanaryCanonicalizationResult canonicalize_plan44_canary_bundle(
    std::string_view raw_json) {
    if (raw_json.empty()) return fail("empty-input");
    if (raw_json.size() > kPlan44CanaryBundleMaxBytes) {
        return fail("too-large");
    }
    if (!valid_utf8(raw_json)) return fail("invalid-utf8");
    if (raw_json.find('\0') != std::string_view::npos) {
        return fail("nul-byte-in-input");
    }

    const cyber::json::ParseResult parsed =
        cyber::json::parse(raw_json, kPlan44CanaryBundleMaxDepth);
    if (!parsed.ok) {
        return fail(std::string("json-parse:") +
                    cyber::json::parse_error_name(parsed.error));
    }
    if (parsed.value.kind != cyber::json::Value::Kind::Object) {
        return fail("root-not-object");
    }

    CanaryCanonicalizationResult out;
    std::string schema;
    std::string error;
    if (!validate_bundle(parsed.value, &schema, &error)) {
        out.error = std::string(kErrorPrefix) + error;
        out.schema = schema;
        return out;
    }

    std::string canonical;
    canonical.reserve(raw_json.size());
    if (!serialize_canonical(parsed.value, 0, &canonical, &error)) {
        out.error = std::string(kErrorPrefix) + error;
        out.schema = schema;
        return out;
    }
    if (canonical.empty() ||
        canonical.size() > kPlan44CanaryBundleMaxCanonicalBytes) {
        out.error = std::string(kErrorPrefix) + "canonical-too-large";
        out.schema = schema;
        return out;
    }

    out.ok              = true;
    out.schema          = schema;
    out.canonical_json  = std::move(canonical);
    out.sha256          = cyber::core::sha256_hex(
        std::string_view(out.canonical_json));
    return out;
}

std::string canonical_plan44_canary_bundle_json(std::string_view raw_json) {
    CanaryCanonicalizationResult result =
        canonicalize_plan44_canary_bundle(raw_json);
    return result.ok ? std::move(result.canonical_json) : std::string();
}

std::string plan44_canary_bundle_sha256(std::string_view raw_json) {
    CanaryCanonicalizationResult result =
        canonicalize_plan44_canary_bundle(raw_json);
    return result.ok ? std::move(result.sha256) : std::string();
}

} // namespace cyber::plan44
