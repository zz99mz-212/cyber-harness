#include "cyber/model_iso_profile.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <charconv>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <limits>
#include <system_error>

namespace cyber::iso {

const char* dialect_family_name(DialectFamily dialect) noexcept {
    switch (dialect) {
        case DialectFamily::Unknown:            return "unknown";
        case DialectFamily::LlamaCppGbnf:       return "llama-cpp-gbnf";
        case DialectFamily::OpenAiStrictSchema: return "openai-strict-schema";
        case DialectFamily::AnthropicMessages:  return "anthropic-messages";
        case DialectFamily::GeminiNative:       return "gemini-native";
        case DialectFamily::SubqSavantReasoning: return "subq-savant-reasoning";
        case DialectFamily::OpenAiCompatBearer: return "openai-compat-bearer";
    }
    return "unknown";
}

const char* reasoning_channel_name(ReasoningChannel channel) noexcept {
    switch (channel) {
        case ReasoningChannel::None:              return "none";
        case ReasoningChannel::InlineThinkTags:   return "inline-think-tags";
        case ReasoningChannel::SeparateField:     return "separate-field";
        case ReasoningChannel::AnthropicThinking: return "anthropic-thinking";
        case ReasoningChannel::GeminiThought:     return "gemini-thought";
    }
    return "none";
}

namespace {

constexpr std::string_view kSchema = "cyber.iso.calibration_matrix.v1";

void append_escaped(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char ch : text) {
        const auto byte = static_cast<unsigned char>(ch);
        switch (ch) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (byte < 0x20U) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(byte));
                    out += buf;
                } else {
                    out.push_back(ch);
                }
        }
    }
    out.push_back('"');
}

void append_double(std::string& out, double value) {
    char buf[64];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec == std::errc{}) {
        out.append(buf, result.ptr);
    } else {
        /* Unreachable for finite doubles; keep the document valid if a
         * future call site passes a non-finite value. */
        out += "0";
    }
}

void append_u64(std::string& out, uint64_t value) {
    char buf[24];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec == std::errc{}) out.append(buf, result.ptr);
}

void append_posterior(std::string& out, const BetaPosterior& posterior) {
    out += "{\"alpha\":";
    append_double(out, posterior.alpha);
    out += ",\"beta\":";
    append_double(out, posterior.beta);
    out += '}';
}

void append_profile(std::string& out, const ModelIsoProfile& p) {
    out += "{\"provider\":";
    append_escaped(out, p.provider);
    out += ",\"model\":";
    append_escaped(out, p.model);
    out += ",\"dialect\":";
    append_u64(out, static_cast<uint64_t>(p.dialect));
    out += ",\"reasoning_channel\":";
    append_u64(out, static_cast<uint64_t>(p.reasoning_channel));
    out += ",\"supports_wire_grammar\":";
    out += p.supports_wire_grammar ? "true" : "false";
    out += ",\"supports_wire_json_schema\":";
    out += p.supports_wire_json_schema ? "true" : "false";
    out += ",\"supports_reasoning_effort\":";
    out += p.supports_reasoning_effort ? "true" : "false";
    out += ",\"allowed_efforts\":[";
    for (size_t i = 0; i < p.allowed_efforts.size(); ++i) {
        if (i != 0) out += ',';
        append_escaped(out, p.allowed_efforts[i]);
    }
    out += "],\"fixed_temperature\":";
    if (p.fixed_temperature.has_value()) append_double(out, *p.fixed_temperature);
    else                                out += "null";
    out += ",\"nominal_window_tokens\":";
    append_u64(out, p.nominal_window_tokens);
    out += ",\"effective_context_cliff\":";
    append_u64(out, p.effective_context_cliff);
    out += ",\"effective_horizon_steps\":";
    append_u64(out, p.effective_horizon_steps);
    out += ",\"calibrated_hole_cap_tok\":";
    append_u64(out, p.calibrated_hole_cap_tok);
    out += ",\"tool_ir_compliance\":";
    append_posterior(out, p.tool_ir_compliance);
    out += ",\"ast_patch_accuracy\":";
    append_posterior(out, p.ast_patch_accuracy);
    out += ",\"diff_anchor_accuracy\":";
    append_posterior(out, p.diff_anchor_accuracy);
    out += ",\"first_try_compile\":";
    append_posterior(out, p.first_try_compile);
    out += ",\"non_hallucination\":";
    append_posterior(out, p.non_hallucination);
    out += ",\"ctx_bin_accuracy\":[";
    for (size_t i = 0; i < kContextBins; ++i) {
        if (i != 0) out += ',';
        append_posterior(out, p.ctx_bin_accuracy[i]);
    }
    out += "],\"conformal_q_hat\":";
    append_double(out, p.conformal_q_hat);
    out += ",\"mean_reasoning_overhead_ratio\":";
    append_double(out, p.mean_reasoning_overhead_ratio);
    out += ",\"probed\":";
    out += p.probed ? "true" : "false";
    out += ",\"live_observations\":";
    append_u64(out, p.live_observations);
    out += ",\"probe_receipt_sha256\":";
    append_escaped(out, p.probe_receipt_sha256);
    out += ",\"calibration_state\":";
    append_escaped(out, p.calibration_state);
    out += '}';
}

bool get_u64(const json::Value& object, std::string_view key, uint64_t* out) {
    std::size_t value = 0;
    if (!json::read_size(object, key, &value)) return false;
    *out = static_cast<uint64_t>(value);
    return true;
}

bool get_u32(const json::Value& object, std::string_view key, uint32_t* out) {
    uint64_t value = 0;
    if (!get_u64(object, key, &value)) return false;
    if (value > std::numeric_limits<uint32_t>::max()) return false;
    *out = static_cast<uint32_t>(value);
    return true;
}

bool get_u8(const json::Value& object, std::string_view key, uint8_t* out) {
    uint64_t value = 0;
    if (!get_u64(object, key, &value)) return false;
    if (value > std::numeric_limits<uint8_t>::max()) return false;
    *out = static_cast<uint8_t>(value);
    return true;
}

bool get_optional_double(const json::Value& object, std::string_view key,
                         std::optional<double>* out) {
    const json::Value* value = object.find(key);
    if (value == nullptr) return false;
    if (value->kind == json::Value::Kind::Null) {
        *out = std::nullopt;
        return true;
    }
    if (value->kind != json::Value::Kind::Number) return false;
    *out = value->number;
    return true;
}

bool parse_posterior(const json::Value& value, BetaPosterior* out) {
    if (value.kind != json::Value::Kind::Object) return false;
    double alpha = 0.0;
    double beta  = 0.0;
    if (!json::read_number(value, "alpha", &alpha) ||
        !json::read_number(value, "beta", &beta)) {
        return false;
    }
    if (!(alpha > 0.0) || !(beta > 0.0)) return false;
    out->alpha = alpha;
    out->beta  = beta;
    return true;
}

bool parse_profile(const json::Value& value, ModelIsoProfile* p) {
    if (value.kind != json::Value::Kind::Object) return false;
    if (!json::read_string(value, "provider", &p->provider) ||
        !json::read_string(value, "model", &p->model)) {
        return false;
    }

    uint8_t dialect = 0;
    if (!get_u8(value, "dialect", &dialect) ||
        dialect > static_cast<uint8_t>(DialectFamily::OpenAiCompatBearer)) {
        return false;
    }
    p->dialect = static_cast<DialectFamily>(dialect);

    uint8_t channel = 0;
    if (!get_u8(value, "reasoning_channel", &channel) ||
        channel > static_cast<uint8_t>(ReasoningChannel::GeminiThought)) {
        return false;
    }
    p->reasoning_channel = static_cast<ReasoningChannel>(channel);

    if (!json::read_bool(value, "supports_wire_grammar", &p->supports_wire_grammar) ||
        !json::read_bool(value, "supports_wire_json_schema", &p->supports_wire_json_schema) ||
        !json::read_bool(value, "supports_reasoning_effort", &p->supports_reasoning_effort)) {
        return false;
    }
    if (!json::read_strings(value, "allowed_efforts", &p->allowed_efforts)) return false;
    if (!get_optional_double(value, "fixed_temperature", &p->fixed_temperature)) return false;

    if (!get_u64(value, "nominal_window_tokens", &p->nominal_window_tokens) ||
        !get_u64(value, "effective_context_cliff", &p->effective_context_cliff) ||
        !get_u32(value, "effective_horizon_steps", &p->effective_horizon_steps) ||
        !get_u32(value, "calibrated_hole_cap_tok", &p->calibrated_hole_cap_tok)) {
        return false;
    }

    const struct {
        const char* key;
        BetaPosterior* posterior;
    } axes[] = {
        {"tool_ir_compliance", &p->tool_ir_compliance},
        {"ast_patch_accuracy", &p->ast_patch_accuracy},
        {"diff_anchor_accuracy", &p->diff_anchor_accuracy},
        {"first_try_compile", &p->first_try_compile},
        {"non_hallucination", &p->non_hallucination},
    };
    for (const auto& axis : axes) {
        const json::Value* posterior = value.find(axis.key);
        if (posterior == nullptr || !parse_posterior(*posterior, axis.posterior)) {
            return false;
        }
    }

    const json::Value* bins = value.find("ctx_bin_accuracy");
    if (bins == nullptr || bins->kind != json::Value::Kind::Array ||
        bins->items.size() != kContextBins) {
        return false;
    }
    for (size_t i = 0; i < kContextBins; ++i) {
        if (!parse_posterior(bins->items[i], &p->ctx_bin_accuracy[i])) return false;
    }

    if (!json::read_number(value, "conformal_q_hat", &p->conformal_q_hat) ||
        !json::read_number(value, "mean_reasoning_overhead_ratio",
                           &p->mean_reasoning_overhead_ratio) ||
        !json::read_bool(value, "probed", &p->probed) ||
        !get_u64(value, "live_observations", &p->live_observations) ||
        !json::read_string(value, "probe_receipt_sha256", &p->probe_receipt_sha256) ||
        !json::read_string(value, "calibration_state", &p->calibration_state)) {
        return false;
    }
    return true;
}

} // namespace

ModelIsoProfile CalibrationMatrix::conservative_prior(std::string_view provider,
                                                      std::string_view model) {
    ModelIsoProfile p{};
    p.provider                = std::string(provider);
    p.model                   = std::string(model);
    p.nominal_window_tokens   = kConservativeNominalWindowTokens;
    p.effective_context_cliff = kConservativeContextCliffTokens;
    p.calibration_state       = std::string(kUncalibratedState);
    return p;
}

ModelIsoProfile CalibrationMatrix::profile_or_conservative_prior(
    std::string_view provider, std::string_view model) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = profiles_.find({std::string(provider), std::string(model)});
    if (it != profiles_.end()) return it->second;
    return conservative_prior(provider, model);
}

void CalibrationMatrix::record_probe(const ModelIsoProfile& probed) {
    std::lock_guard<std::mutex> lock(mu_);
    profiles_[{probed.provider, probed.model}] = probed;
}

void CalibrationMatrix::observe(const IsoObservation& obs) {
    std::lock_guard<std::mutex> lock(mu_);
    const auto key = std::make_pair(obs.provider, obs.model);
    ModelIsoProfile& p = profiles_[key];
    if (p.provider.empty()) {
        p.provider = obs.provider;
        p.model    = obs.model;
    }

    p.tool_ir_compliance.update(obs.tool_ir_valid);
    p.ast_patch_accuracy.update(obs.patch_applied_cleanly);
    p.diff_anchor_accuracy.update(obs.patch_applied_cleanly);
    p.first_try_compile.update(obs.compiled_first_try);
    p.non_hallucination.update(!obs.hallucinated_symbol);
    ++p.live_observations;
    p.calibration_state = "MEASURED";

    size_t bin = kContextBins - 1;
    for (size_t i = 0; i < kContextBins; ++i) {
        if (obs.prompt_tokens <= kContextBinUpperTokens[i]) {
            bin = i;
            break;
        }
    }
    p.ctx_bin_accuracy[bin].update(obs.p6_sealed);

    if (obs.code_tokens > 0) {
        const double ratio = static_cast<double>(obs.reasoning_tokens) /
                             static_cast<double>(obs.code_tokens);
        p.mean_reasoning_overhead_ratio =
            0.85 * p.mean_reasoning_overhead_ratio + 0.15 * ratio;
    }

    /* Locate the effective context cliff: the first higher bin whose mean
     * accuracy falls below 0.85 * bin[0] with at least five samples. */
    const double base_acc =
        p.ctx_bin_accuracy[0].trials() >= kContextCliffMinSamples
            ? p.ctx_bin_accuracy[0].mean()
            : kContextBaseAccuracyPrior;
    uint64_t cliff = p.nominal_window_tokens > 0 ? p.nominal_window_tokens
                                                : kConservativeNominalWindowTokens;
    for (size_t i = 1; i < kContextBins; ++i) {
        if (p.ctx_bin_accuracy[i].trials() >= kContextCliffMinSamples &&
            p.ctx_bin_accuracy[i].mean() < kContextCliffFraction * base_acc) {
            cliff = kContextBinUpperTokens[i - 1];
            break;
        }
    }
    p.effective_context_cliff = cliff;

    /* Split-conformal residual quantile at alpha = 0.10 over a bounded
     * rolling window. */
    std::vector<double>& residuals = residuals_[key];
    residuals.push_back(std::max(
        0.0, obs.predicted_p_seal - (obs.p6_sealed ? 1.0 : 0.0)));
    if (residuals.size() > kConformalWindow) residuals.erase(residuals.begin());

    std::vector<double> sorted = residuals;
    std::sort(sorted.begin(), sorted.end());
    const double rank = std::ceil((1.0 - kConformalAlpha) *
                                  static_cast<double>(sorted.size() + 1));
    size_t index = rank <= 0.0 ? 0 : static_cast<size_t>(rank) - 1;
    index = std::min(index, sorted.size() - 1);
    p.conformal_q_hat = sorted[index];
}

std::string CalibrationMatrix::to_json() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::string out;
    out.reserve(2048);
    out += "{\"schema\":";
    append_escaped(out, kSchema);
    out += ",\"profiles\":[";
    bool first = true;
    for (const auto& entry : profiles_) {
        if (!first) out += ',';
        first = false;
        append_profile(out, entry.second);
    }
    out += "],\"residuals\":[";
    first = true;
    for (const auto& entry : residuals_) {
        if (!first) out += ',';
        first = false;
        out += "{\"provider\":";
        append_escaped(out, entry.first.first);
        out += ",\"model\":";
        append_escaped(out, entry.first.second);
        out += ",\"values\":[";
        for (size_t i = 0; i < entry.second.size(); ++i) {
            if (i != 0) out += ',';
            append_double(out, entry.second[i]);
        }
        out += "]}";
    }
    out += "]}";
    return out;
}

std::unique_ptr<CalibrationMatrix> CalibrationMatrix::from_json(
    std::string_view text) {
    const json::ParseResult parsed = json::parse(text);
    if (!parsed.ok || parsed.value.kind != json::Value::Kind::Object) {
        return nullptr;
    }
    const json::Value& root = parsed.value;

    std::string schema;
    if (!json::read_string(root, "schema", &schema) || schema != kSchema) {
        return nullptr;
    }
    const json::Value* profiles  = root.find("profiles");
    const json::Value* residuals = root.find("residuals");
    if (profiles == nullptr || profiles->kind != json::Value::Kind::Array ||
        residuals == nullptr || residuals->kind != json::Value::Kind::Array) {
        return nullptr;
    }

    auto matrix = std::make_unique<CalibrationMatrix>();
    for (const json::Value& item : profiles->items) {
        ModelIsoProfile profile;
        if (!parse_profile(item, &profile)) return nullptr;
        const auto key = std::make_pair(profile.provider, profile.model);
        if (!matrix->profiles_.emplace(key, std::move(profile)).second) {
            return nullptr;
        }
    }
    for (const json::Value& item : residuals->items) {
        if (item.kind != json::Value::Kind::Object) return nullptr;
        std::string provider;
        std::string model;
        if (!json::read_string(item, "provider", &provider) ||
            !json::read_string(item, "model", &model)) {
            return nullptr;
        }
        const json::Value* values = item.find("values");
        if (values == nullptr || values->kind != json::Value::Kind::Array) {
            return nullptr;
        }
        if (values->items.size() > kConformalWindow) return nullptr;
        std::vector<double> series;
        series.reserve(values->items.size());
        for (const json::Value& value : values->items) {
            if (value.kind != json::Value::Kind::Number) return nullptr;
            series.push_back(value.number);
        }
        if (!matrix->residuals_
                 .emplace(std::make_pair(provider, model), std::move(series))
                 .second) {
            return nullptr;
        }
    }
    return matrix;
}

bool CalibrationMatrix::save(const std::string& path) const {
    const std::string text = to_json();
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(out);
}

std::unique_ptr<CalibrationMatrix> CalibrationMatrix::load(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return nullptr;
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    return from_json(text);
}

std::string CalibrationMatrix::canonical_sha256() const {
    return cyber::core::sha256_hex(to_json());
}

size_t CalibrationMatrix::profile_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    return profiles_.size();
}

size_t CalibrationMatrix::residual_count(std::string_view provider,
                                         std::string_view model) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = residuals_.find({std::string(provider), std::string(model)});
    return it == residuals_.end() ? 0 : it->second.size();
}

} // namespace cyber::iso
