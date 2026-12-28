#include "cyber/receipt_v3.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <iomanip>
#include <initializer_list>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {
namespace {

using json::Value;

bool fail(std::string* err, std::string message) {
    if (err != nullptr) *err = std::move(message);
    return false;
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

std::string_view trim_view(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    const auto space = [](char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
               c == '\f' || c == '\v';
    };
    while (begin < end && space(text[begin])) ++begin;
    while (end > begin && space(text[end - 1])) --end;
    return text.substr(begin, end - begin);
}

bool ascii_ieq(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

bool contains_ci(std::string_view text, std::string_view needle) {
    if (needle.empty()) return true;
    for (std::size_t i = 0; i + needle.size() <= text.size(); ++i) {
        if (ascii_ieq(text.substr(i, needle.size()), needle)) return true;
    }
    return false;
}

std::string join_path(const std::string& path, std::string_view key) {
    if (path.empty()) return std::string(key);
    std::string out = path;
    out.push_back('.');
    out.append(key);
    return out;
}

bool is_hex_digit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool is_hex_exact(std::string_view s, std::size_t n) {
    if (s.size() != n) return false;
    for (char c : s) {
        if (!is_hex_digit(c)) return false;
    }
    return true;
}

void append_escaped(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x",
                                  static_cast<unsigned>(c));
                    out += buffer;
                } else {
                    out.push_back(raw);
                }
        }
    }
    out.push_back('"');
}

std::string format_double_number(double value) {
    std::ostringstream oss;
    oss << std::setprecision(12) << value;
    return oss.str();
}

bool check_keys(const Value& obj, const std::string& path,
                std::initializer_list<std::string_view> keys, std::string* err) {
    if (obj.kind != Value::Kind::Object) {
        return fail(err, "INVALID_TYPE:" + path + ": expected object");
    }
    for (const auto& field : obj.fields) {
        bool known = false;
        for (const auto key : keys) {
            if (field.first == key) {
                known = true;
                break;
            }
        }
        if (!known) {
            if (contains_ci(field.first, "hmac")) {
                return fail(err, "HMAC_OUTSIDE_SIGNATURE:" + join_path(path, field.first));
            }
            return fail(err, "UNKNOWN_FIELD:" + join_path(path, field.first));
        }
    }
    for (const auto key : keys) {
        if (obj.find(key) == nullptr) {
            return fail(err, "NODATA:missing-field:" + join_path(path, key));
        }
    }
    return true;
}

const Value* need(const Value& obj, std::string_view key, const std::string& path,
                  std::string* err) {
    const Value* value = obj.find(key);
    if (value == nullptr) {
        fail(err, "NODATA:missing-field:" + join_path(path, key));
        return nullptr;
    }
    return value;
}

/* Required top-level block: absence is a typed NODATA missing-block, never a
 * zero/empty object or a silent default. */
const Value* need_block(const Value& obj, std::string_view key, std::string* err) {
    const Value* value = obj.find(key);
    if (value == nullptr) {
        fail(err, "NODATA:missing-block:" + std::string(key));
        return nullptr;
    }
    return value;
}

/* Optional judge/producer identity SHA (binary or agent). Absent is fine;
 * present must be a 64-hex digest or a typed NODATA:<reason>. */
bool read_optional_identity_sha(const Value& obj, std::string_view key,
                                const std::string& path, std::string* out,
                                bool* present, std::string* err) {
    *present = false;
    out->clear();
    const Value* value = obj.find(key);
    if (value == nullptr) return true;
    const std::string full = join_path(path, key);
    if (value->kind != Value::Kind::String) {
        return fail(err, "INVALID_TYPE:" + full + ": expected string");
    }
    if (is_receipt_hex64(value->text) || is_typed_nodata(value->text)) {
        *out = value->text;
        *present = true;
        return true;
    }
    if (is_bare_nodata(value->text)) {
        return fail(err, "NODATA_REASON_REQUIRED:" + full);
    }
    return fail(err, "INVALID_HASH:" + full +
                         ": expected 64-hex or NODATA:<reason>");
}

bool read_string(const Value& obj, std::string_view key, const std::string& path,
                 std::string* out, std::string* err) {
    const Value* value = need(obj, key, path, err);
    if (value == nullptr) return false;
    if (value->kind != Value::Kind::String) {
        return fail(err, "INVALID_TYPE:" + join_path(path, key) + ": expected string");
    }
    *out = value->text;
    return true;
}

bool read_uint(const Value& obj, std::string_view key, const std::string& path,
               std::uint64_t* out, std::string* err) {
    const Value* value = need(obj, key, path, err);
    if (value == nullptr) return false;
    if (value->kind != Value::Kind::Number || value->literal.empty()) {
        return fail(err, "INVALID_TYPE:" + join_path(path, key) + ": expected unsigned integer");
    }
    std::uint64_t parsed = 0;
    if (!json::read_uint64(obj, key, &parsed)) {
        return fail(err, "INVALID_NUMBER:" + join_path(path, key) + ": expected unsigned integer");
    }
    *out = parsed;
    return true;
}

bool number_value(const Value* value, const std::string& path, bool nonnegative,
                  double* out, std::string* err) {
    if (value == nullptr) return false;
    if (value->kind != Value::Kind::Number || !std::isfinite(value->number)) {
        return fail(err, "INVALID_TYPE:" + path + ": expected finite number");
    }
    if (nonnegative && value->number < 0.0) {
        return fail(err, "INVALID_NUMBER:" + path + ": must be >= 0");
    }
    *out = value->number;
    return true;
}

bool append_nullable_number(const Value& obj, std::string_view key,
                            const std::string& path, bool nonnegative,
                            std::string* out, bool* has_value, double* number,
                            std::string* err) {
    const Value* value = need(obj, key, path, err);
    if (value == nullptr) return false;
    const std::string full = join_path(path, key);
    if (value->kind == Value::Kind::Null) {
        out->append("null");
        if (has_value != nullptr) *has_value = false;
        return true;
    }
    double parsed = 0.0;
    if (!number_value(value, full, nonnegative, &parsed, err)) return false;
    out->append(format_double_number(parsed));
    if (has_value != nullptr) *has_value = true;
    if (number != nullptr) *number = parsed;
    return true;
}

bool append_required_number(const Value& obj, std::string_view key,
                            const std::string& path, bool nonnegative,
                            std::string* out, double* number, std::string* err) {
    const Value* value = need(obj, key, path, err);
    if (value == nullptr) return false;
    double parsed = 0.0;
    if (!number_value(value, join_path(path, key), nonnegative, &parsed, err)) {
        return false;
    }
    out->append(format_double_number(parsed));
    if (number != nullptr) *number = parsed;
    return true;
}

bool append_bool(const Value& obj, std::string_view key, const std::string& path,
                 std::string* out, std::string* err) {
    const Value* value = need(obj, key, path, err);
    if (value == nullptr) return false;
    if (value->kind != Value::Kind::Bool) {
        return fail(err, "INVALID_TYPE:" + join_path(path, key) + ": expected bool");
    }
    out->append(value->boolean ? "true" : "false");
    return true;
}

bool validate_text(std::string_view text, const std::string& path, bool allow_empty,
                   std::string* err) {
    if (text.empty()) {
        if (allow_empty) return true;
        return fail(err, "EMPTY_FIELD:" + path);
    }
    if (is_bare_green(text)) {
        return fail(err, "RED:BARE_GREEN:" + path + ": bare GREEN label is refused");
    }
    if (is_bare_nodata(text)) {
        return fail(err, "NODATA_REASON_REQUIRED:" + path);
    }
    if (starts_with(text, "NODATA") && !is_typed_nodata(text)) {
        return fail(err, "NODATA_REASON_REQUIRED:" + path);
    }
    return true;
}

bool append_text_field(const Value& obj, std::string_view key,
                       const std::string& path, bool allow_empty,
                       std::string* out, std::string* err) {
    const std::string full = join_path(path, key);
    std::string text;
    if (!read_string(obj, key, path, &text, err)) return false;
    if (!validate_text(text, full, allow_empty, err)) return false;
    append_escaped(*out, text);
    return true;
}

bool validate_hex64_value(std::string_view text, const std::string& path,
                          std::string* err) {
    if (is_receipt_hex64(text)) return true;
    if (is_bare_nodata(text)) {
        return fail(err, "NODATA_REASON_REQUIRED:" + path);
    }
    return fail(err, "INVALID_HASH:" + path + ": expected 64-hex");
}

bool validate_hex64_or_nodata(std::string_view text, const std::string& path,
                              std::string* err) {
    if (is_receipt_hex64(text) || is_typed_nodata(text)) return true;
    if (is_bare_nodata(text)) {
        return fail(err, "NODATA_REASON_REQUIRED:" + path);
    }
    return fail(err, "INVALID_HASH:" + path + ": expected 64-hex or NODATA:<reason>");
}

bool validate_git_or_nodata(std::string_view text, const std::string& path,
                            std::string* err) {
    if (is_receipt_git_rev(text) || is_typed_nodata(text)) return true;
    if (is_bare_nodata(text)) {
        return fail(err, "NODATA_REASON_REQUIRED:" + path);
    }
    return fail(err, "INVALID_GIT_REV:" + path + ": expected 40-hex or NODATA:<reason>");
}

bool render_scalar_string(const Value* value, const std::string& path,
                          bool require_typed_nodata_on_string, std::string* out,
                          std::string* err) {
    if (value == nullptr) return false;
    if (value->kind != Value::Kind::String) {
        return fail(err, "INVALID_TYPE:" + path + ": expected string");
    }
    if (require_typed_nodata_on_string) {
        if (!is_typed_nodata(value->text)) {
            if (is_bare_nodata(value->text)) {
                return fail(err, "NODATA_REASON_REQUIRED:" + path);
            }
            if (is_bare_green(value->text)) {
                return fail(err, "RED:BARE_GREEN:" + path);
            }
            return fail(err, "INVALID_BLOCK:" + path +
                                 ": expected object or NODATA:<reason>");
        }
    } else {
        if (value->text.empty()) return fail(err, "EMPTY_FIELD:" + path);
        if (!validate_text(value->text, path, false, err)) return false;
    }
    append_escaped(*out, value->text);
    return true;
}

/* -------------------------------------------------------------- metrics -- */

bool is_metric_core_key(std::string_view key) {
    return key == "metric" || key == "unit" || key == "stat" || key == "n" ||
           key == "ci_lo" || key == "ci_hi" || key == "mde" || key == "state";
}

/* Canonical JSON for extension payloads carried inside metrics[] (Plans 22/23
 * extend the schema through metrics[] payloads, never private top-level
 * fields). Object keys are sorted for deterministic serialization.
 *
 * HMAC-bearing field names are refused outside a signature block. A nested
 * control receipt legitimately carries its own `signature` object with a
 * `sig_hmac`, so exactly `sig_hmac` is allowed as a direct member of any
 * object named `signature`; every other HMAC-looking key - including one
 * hidden deeper inside a signature block - is still refused. */
bool render_extension_value(const Value& value, const std::string& path,
                            bool in_signature, std::string* out,
                            std::string* err) {
    switch (value.kind) {
        case Value::Kind::Null:
            *out += "null";
            return true;
        case Value::Kind::Bool:
            *out += value.boolean ? "true" : "false";
            return true;
        case Value::Kind::Number:
            if (!std::isfinite(value.number)) {
                return fail(err, "INVALID_NUMBER:" + path);
            }
            *out += format_double_number(value.number);
            return true;
        case Value::Kind::String:
            append_escaped(*out, value.text);
            return true;
        case Value::Kind::Array:
            out->push_back('[');
            for (std::size_t i = 0; i < value.items.size(); ++i) {
                if (i != 0) out->push_back(',');
                if (!render_extension_value(value.items[i],
                                            path + "[" + std::to_string(i) + "]",
                                            /*in_signature=*/false, out, err)) {
                    return false;
                }
            }
            out->push_back(']');
            return true;
        case Value::Kind::Object: {
            std::vector<const std::pair<std::string, Value>*> fields;
            fields.reserve(value.fields.size());
            for (const auto& field : value.fields) {
                const bool allowed_hmac =
                    in_signature && field.first == "sig_hmac";
                if (!allowed_hmac && contains_ci(field.first, "hmac")) {
                    return fail(err, "HMAC_OUTSIDE_SIGNATURE:" +
                                         join_path(path, field.first));
                }
                fields.push_back(&field);
            }
            std::stable_sort(fields.begin(), fields.end(),
                             [](const auto* a, const auto* b) {
                                 return a->first < b->first;
                             });
            out->push_back('{');
            for (std::size_t i = 0; i < fields.size(); ++i) {
                if (i != 0) out->push_back(',');
                append_escaped(*out, fields[i]->first);
                out->push_back(':');
                if (!render_extension_value(fields[i]->second,
                                            join_path(path, fields[i]->first),
                                            /*in_signature=*/fields[i]->first == "signature",
                                            out, err)) {
                    return false;
                }
            }
            out->push_back('}');
            return true;
        }
    }
    return fail(err, "INVALID_TYPE:" + path);
}

bool render_metric(const Value& v, const std::string& path, std::string* out,
                   std::string* err) {
    if (v.kind != Value::Kind::Object) {
        return fail(err, "INVALID_TYPE:" + path + ": expected object");
    }
    for (const auto key : {"metric", "unit", "stat", "n", "ci_lo", "ci_hi",
                           "mde", "state"}) {
        if (v.find(key) == nullptr) {
            return fail(err, "MISSING_FIELD:" + join_path(path, key));
        }
    }
    std::string metric;
    std::string unit;
    std::string state;
    if (!read_string(v, "metric", path, &metric, err)) return false;
    if (!validate_text(metric, join_path(path, "metric"), false, err)) return false;
    if (!read_string(v, "unit", path, &unit, err)) return false;
    if (!validate_text(unit, join_path(path, "unit"), false, err)) return false;
    if (!read_string(v, "state", path, &state, err)) return false;
    if (!validate_text(state, join_path(path, "state"), false, err)) return false;

    std::uint64_t n = 0;
    if (!read_uint(v, "n", path, &n, err)) return false;
    double mde = 0.0;
    if (!number_value(need(v, "mde", path, err), join_path(path, "mde"), true,
                      &mde, err)) {
        return false;
    }

    std::string body = "{";
    body += "\"metric\":";
    append_escaped(body, metric);
    body += ",\"unit\":";
    append_escaped(body, unit);
    body += ",\"stat\":";
    if (!append_nullable_number(v, "stat", path, false, &body, nullptr, nullptr, err)) {
        return false;
    }
    body += ",\"n\":";
    body += std::to_string(n);
    body += ",\"ci_lo\":";
    bool has_lo = false;
    double lo = 0.0;
    if (!append_nullable_number(v, "ci_lo", path, false, &body, &has_lo, &lo, err)) {
        return false;
    }
    body += ",\"ci_hi\":";
    bool has_hi = false;
    double hi = 0.0;
    if (!append_nullable_number(v, "ci_hi", path, false, &body, &has_hi, &hi, err)) {
        return false;
    }
    if (has_lo && has_hi && lo > hi) {
        return fail(err, "INVALID_RANGE:" + path + ".ci_lo > ci_hi");
    }
    body += ",\"mde\":";
    body += format_double_number(mde);
    body += ",\"state\":";
    append_escaped(body, state);
    std::vector<const std::pair<std::string, Value>*> extras;
    for (const auto& field : v.fields) {
        if (!is_metric_core_key(field.first)) extras.push_back(&field);
    }
    std::stable_sort(extras.begin(), extras.end(),
                     [](const auto* a, const auto* b) { return a->first < b->first; });
    for (const auto* extra : extras) {
        body.push_back(',');
        append_escaped(body, extra->first);
        body.push_back(':');
        if (!render_extension_value(extra->second, join_path(path, extra->first),
                                    /*in_signature=*/false, &body, err)) {
            return false;
        }
    }
    body += "}";
    *out += body;
    return true;
}

/* --------------------------------------------------------------- blocks -- */

bool render_setpoint(const Value& v, const std::string& path, std::string* out,
                     std::string* err) {
    if (!check_keys(v, path, {"L_target_h", "deadband_h"}, err)) return false;
    *out += "{\"L_target_h\":";
    if (!append_required_number(v, "L_target_h", path, false, out, nullptr, err)) {
        return false;
    }
    *out += ",\"deadband_h\":";
    if (!append_required_number(v, "deadband_h", path, true, out, nullptr, err)) {
        return false;
    }
    *out += "}";
    return true;
}

bool render_error_block(const Value& v, const std::string& path, std::string* out,
                        std::string* err) {
    if (!check_keys(v, path, {"lead_time_h"}, err)) return false;
    *out += "{\"lead_time_h\":";
    if (!append_required_number(v, "lead_time_h", path, false, out, nullptr, err)) {
        return false;
    }
    *out += "}";
    return true;
}

bool render_actuator(const Value& v, const std::string& path, std::string* out,
                     std::string* err) {
    if (!check_keys(v, path, {"name", "value", "rate_limited"}, err)) return false;
    *out += "{\"name\":";
    if (!append_text_field(v, "name", path, false, out, err)) return false;
    *out += ",\"value\":";
    if (!append_required_number(v, "value", path, false, out, nullptr, err)) {
        return false;
    }
    *out += ",\"rate_limited\":";
    if (!append_bool(v, "rate_limited", path, out, err)) return false;
    *out += "}";
    return true;
}

bool render_saturation(const Value& v, const std::string& path, std::string* out,
                       std::string* err) {
    if (!check_keys(v, path, {"clamped", "min", "max"}, err)) return false;
    *out += "{\"clamped\":";
    if (!append_bool(v, "clamped", path, out, err)) return false;
    *out += ",\"min\":";
    double min_value = 0.0;
    if (!append_required_number(v, "min", path, false, out, &min_value, err)) {
        return false;
    }
    *out += ",\"max\":";
    double max_value = 0.0;
    if (!append_required_number(v, "max", path, false, out, &max_value, err)) {
        return false;
    }
    if (min_value > max_value) {
        return fail(err, "INVALID_RANGE:" + path + ".min > max");
    }
    *out += "}";
    return true;
}

bool render_stability_margin(const Value& v, const std::string& path,
                             std::string* out, std::string* err) {
    if (!check_keys(v, path,
                    {"loop_gain", "phase_margin_deg", "lyapunov_kappa", "certified"},
                    err)) {
        return false;
    }
    *out += "{\"loop_gain\":";
    if (!append_required_number(v, "loop_gain", path, false, out, nullptr, err)) {
        return false;
    }
    *out += ",\"phase_margin_deg\":";
    if (!append_required_number(v, "phase_margin_deg", path, false, out, nullptr, err)) {
        return false;
    }
    *out += ",\"lyapunov_kappa\":";
    if (!append_required_number(v, "lyapunov_kappa", path, true, out, nullptr, err)) {
        return false;
    }
    *out += ",\"certified\":";
    if (!append_bool(v, "certified", path, out, err)) return false;
    *out += "}";
    return true;
}

bool render_control(const Value& v, const std::string& path, std::string* out,
                    std::string* err) {
    if (v.kind == Value::Kind::String) {
        return render_scalar_string(&v, path, true, out, err);
    }
    if (v.kind != Value::Kind::Object) {
        return fail(err, "INVALID_TYPE:" + path + ": expected object or NODATA:<reason>");
    }
    if (!check_keys(v, path,
                    {"band", "loop_id", "setpoint", "error", "actuator",
                     "saturation", "stability_margin", "predicted", "realized",
                     "attribution_sha256"},
                    err)) {
        return false;
    }
    *out += "{\"band\":";
    if (!append_text_field(v, "band", path, false, out, err)) return false;
    *out += ",\"loop_id\":";
    if (!append_text_field(v, "loop_id", path, false, out, err)) return false;

    *out += ",\"setpoint\":";
    if (!render_setpoint(*need(v, "setpoint", path, err),
                         join_path(path, "setpoint"), out, err)) {
        return false;
    }
    *out += ",\"error\":";
    if (!render_error_block(*need(v, "error", path, err),
                            join_path(path, "error"), out, err)) {
        return false;
    }
    *out += ",\"actuator\":";
    if (!render_actuator(*need(v, "actuator", path, err),
                         join_path(path, "actuator"), out, err)) {
        return false;
    }
    *out += ",\"saturation\":";
    if (!render_saturation(*need(v, "saturation", path, err),
                           join_path(path, "saturation"), out, err)) {
        return false;
    }
    *out += ",\"stability_margin\":";
    if (!render_stability_margin(*need(v, "stability_margin", path, err),
                                 join_path(path, "stability_margin"), out, err)) {
        return false;
    }
    *out += ",\"predicted\":";
    if (!append_required_number(v, "predicted", path, false, out, nullptr, err)) {
        return false;
    }
    *out += ",\"realized\":";
    if (!append_required_number(v, "realized", path, false, out, nullptr, err)) {
        return false;
    }
    *out += ",\"attribution_sha256\":";
    std::string attribution;
    if (!read_string(v, "attribution_sha256", path, &attribution, err)) return false;
    if (!validate_hex64_value(attribution, join_path(path, "attribution_sha256"), err)) {
        return false;
    }
    append_escaped(*out, attribution);
    *out += "}";
    return true;
}

bool render_thermal(const Value& v, const std::string& path, std::string* out,
                    std::string* err) {
    if (!check_keys(v, path, {"max_c", "throttle_pct", "state"}, err)) return false;
    *out += "{\"max_c\":";
    if (!append_nullable_number(v, "max_c", path, false, out, nullptr, nullptr, err)) {
        return false;
    }
    *out += ",\"throttle_pct\":";
    double throttle = 0.0;
    bool has_throttle = false;
    if (!append_nullable_number(v, "throttle_pct", path, true, out, &has_throttle,
                                &throttle, err)) {
        return false;
    }
    if (has_throttle && throttle > 100.0) {
        return fail(err, "INVALID_NUMBER:" + path + ".throttle_pct > 100");
    }
    *out += ",\"state\":";
    if (!append_text_field(v, "state", path, false, out, err)) return false;
    *out += "}";
    return true;
}

bool render_energy(const Value& v, const std::string& path, std::string* out,
                   std::string* err) {
    if (v.kind == Value::Kind::String) {
        return render_scalar_string(&v, path, true, out, err);
    }
    if (v.kind != Value::Kind::Object) {
        return fail(err, "INVALID_TYPE:" + path + ": expected object or NODATA:<reason>");
    }
    if (!check_keys(v, path, {"joules", "joules_source", "cpu_seconds", "thermal"},
                    err)) {
        return false;
    }
    *out += "{\"joules\":";
    bool has_joules = false;
    if (!append_nullable_number(v, "joules", path, true, out, &has_joules, nullptr,
                                err)) {
        return false;
    }
    *out += ",\"joules_source\":";
    std::string source;
    if (!read_string(v, "joules_source", path, &source, err)) return false;
    if (!validate_text(source, join_path(path, "joules_source"), false, err)) {
        return false;
    }
    if (!has_joules && !is_typed_nodata(source)) {
        return fail(err, "NODATA_REASON_REQUIRED:" + join_path(path, "joules_source") +
                             ": null joules requires NODATA:<reason>");
    }
    if (has_joules && is_typed_nodata(source)) {
        return fail(err, "NODATA_WITH_MEASUREMENT:" + join_path(path, "joules_source"));
    }
    append_escaped(*out, source);
    *out += ",\"cpu_seconds\":";
    if (!append_nullable_number(v, "cpu_seconds", path, true, out, nullptr, nullptr,
                                err)) {
        return false;
    }
    *out += ",\"thermal\":";
    if (!render_thermal(*need(v, "thermal", path, err), join_path(path, "thermal"),
                        out, err)) {
        return false;
    }
    *out += "}";
    return true;
}

bool render_rights(const Value& v, const std::string& path, std::string* out,
                   std::string* err) {
    if (v.kind == Value::Kind::String) {
        return render_scalar_string(&v, path, true, out, err);
    }
    if (v.kind != Value::Kind::Object) {
        return fail(err, "INVALID_TYPE:" + path + ": expected object or NODATA:<reason>");
    }
    if (!check_keys(v, path, {"rights_tag", "license", "provenance", "export_eligible"},
                    err)) {
        return false;
    }
    std::string rights_tag;
    if (!read_string(v, "rights_tag", path, &rights_tag, err)) return false;
    if (!validate_text(rights_tag, join_path(path, "rights_tag"), false, err)) {
        return false;
    }
    std::string license;
    if (!read_string(v, "license", path, &license, err)) return false;
    if (!validate_text(license, join_path(path, "license"), true, err)) return false;
    bool export_eligible = false;
    const Value* eligible = need(v, "export_eligible", path, err);
    if (eligible == nullptr) return false;
    if (eligible->kind != Value::Kind::Bool) {
        return fail(err, "INVALID_TYPE:" + join_path(path, "export_eligible") +
                             ": expected bool");
    }
    export_eligible = eligible->boolean;
    if (export_eligible &&
        (is_typed_nodata(rights_tag) || contains_ci(rights_tag, "unknown") ||
         contains_ci(rights_tag, "quarantine"))) {
        return fail(err, "RED:RIGHTS_EXPORT_WITHOUT_TAG:" + join_path(path, "rights_tag"));
    }

    const Value* provenance = need(v, "provenance", path, err);
    if (provenance == nullptr) return false;
    if (provenance->kind != Value::Kind::Array) {
        return fail(err, "INVALID_TYPE:" + join_path(path, "provenance") +
                             ": expected array");
    }
    std::string prov_out;
    for (std::size_t i = 0; i < provenance->items.size(); ++i) {
        const Value& item = provenance->items[i];
        if (item.kind != Value::Kind::String) {
            return fail(err, "INVALID_TYPE:" + path + ".provenance[" +
                                 std::to_string(i) + "]: expected string");
        }
        if (!validate_text(item.text, path + ".provenance[" + std::to_string(i) + "]",
                           false, err)) {
            return false;
        }
        if (i != 0) prov_out.push_back(',');
        append_escaped(prov_out, item.text);
    }

    *out += "{\"rights_tag\":";
    append_escaped(*out, rights_tag);
    *out += ",\"license\":";
    append_escaped(*out, license);
    *out += ",\"provenance\":[";
    *out += prov_out;
    *out += "],\"export_eligible\":";
    *out += export_eligible ? "true" : "false";
    *out += "}";
    return true;
}

bool render_statistics(const Value& v, const std::string& path, std::string* out,
                       std::string* err) {
    if (v.kind == Value::Kind::String) {
        return render_scalar_string(&v, path, true, out, err);
    }
    if (v.kind != Value::Kind::Object) {
        return fail(err, "INVALID_TYPE:" + path + ": expected object or NODATA:<reason>");
    }
    if (!check_keys(v, path,
                    {"n", "ci_lo", "ci_hi", "ci_method", "mde", "test", "e_value",
                     "power"},
                    err)) {
        return false;
    }
    std::uint64_t n = 0;
    if (!read_uint(v, "n", path, &n, err)) return false;
    std::string ci_method;
    if (!read_string(v, "ci_method", path, &ci_method, err)) return false;
    if (!validate_text(ci_method, join_path(path, "ci_method"), false, err)) {
        return false;
    }
    double mde = 0.0;
    if (!number_value(need(v, "mde", path, err), join_path(path, "mde"), true, &mde,
                      err)) {
        return false;
    }
    std::string test;
    if (!read_string(v, "test", path, &test, err)) return false;
    if (!validate_text(test, join_path(path, "test"), false, err)) return false;

    *out += "{\"n\":";
    *out += std::to_string(n);
    *out += ",\"ci_lo\":";
    bool has_lo = false;
    double lo = 0.0;
    if (!append_nullable_number(v, "ci_lo", path, false, out, &has_lo, &lo, err)) {
        return false;
    }
    *out += ",\"ci_hi\":";
    bool has_hi = false;
    double hi = 0.0;
    if (!append_nullable_number(v, "ci_hi", path, false, out, &has_hi, &hi, err)) {
        return false;
    }
    if (has_lo && has_hi && lo > hi) {
        return fail(err, "INVALID_RANGE:" + path + ".ci_lo > ci_hi");
    }
    *out += ",\"ci_method\":";
    append_escaped(*out, ci_method);
    *out += ",\"mde\":";
    *out += format_double_number(mde);
    *out += ",\"test\":";
    append_escaped(*out, test);
    *out += ",\"e_value\":";
    if (!append_nullable_number(v, "e_value", path, false, out, nullptr, nullptr, err)) {
        return false;
    }
    *out += ",\"power\":";
    double power = 0.0;
    bool has_power = false;
    if (!append_nullable_number(v, "power", path, true, out, &has_power, &power, err)) {
        return false;
    }
    if (has_power && power > 1.0) {
        return fail(err, "INVALID_NUMBER:" + path + ".power > 1");
    }
    *out += "}";
    return true;
}

bool render_transfer(const Value& v, const std::string& path, std::string* out,
                     std::string* err) {
    if (v.kind == Value::Kind::String) {
        return render_scalar_string(&v, path, true, out, err);
    }
    if (v.kind != Value::Kind::Object) {
        return fail(err, "INVALID_TYPE:" + path + ": expected object or NODATA:<reason>");
    }
    if (!check_keys(v, path,
                    {"transfer_id", "source_repo", "source_commit", "source_sha256",
                     "source_license", "rights_class", "longest_copied_run",
                     "clearance_sha256", "operator_authorization", "reviewer_plane",
                     "tost_verdict", "verdict"},
                    err)) {
        return false;
    }
    std::string transfer_id, source_repo, source_commit, source_sha256, source_license,
        rights_class, clearance_sha256, operator_authorization, reviewer_plane,
        tost_verdict, verdict;
    std::uint64_t longest_copied_run = 0;
    if (!read_string(v, "transfer_id", path, &transfer_id, err)) return false;
    if (!validate_text(transfer_id, join_path(path, "transfer_id"), false, err)) {
        return false;
    }
    if (!read_string(v, "source_repo", path, &source_repo, err)) return false;
    if (!validate_text(source_repo, join_path(path, "source_repo"), false, err)) {
        return false;
    }
    if (!read_string(v, "source_commit", path, &source_commit, err)) return false;
    if (!validate_git_or_nodata(source_commit, join_path(path, "source_commit"), err)) {
        return false;
    }
    if (!read_string(v, "source_sha256", path, &source_sha256, err)) return false;
    if (!validate_hex64_value(source_sha256, join_path(path, "source_sha256"), err)) {
        return false;
    }
    if (!read_string(v, "source_license", path, &source_license, err)) return false;
    if (!validate_text(source_license, join_path(path, "source_license"), false, err)) {
        return false;
    }
    if (!read_string(v, "rights_class", path, &rights_class, err)) return false;
    if (!validate_text(rights_class, join_path(path, "rights_class"), false, err)) {
        return false;
    }
    if (!read_uint(v, "longest_copied_run", path, &longest_copied_run, err)) return false;
    if (!read_string(v, "clearance_sha256", path, &clearance_sha256, err)) return false;
    if (!validate_hex64_value(clearance_sha256, join_path(path, "clearance_sha256"),
                              err)) {
        return false;
    }
    if (!read_string(v, "operator_authorization", path, &operator_authorization, err)) {
        return false;
    }
    if (!validate_text(operator_authorization,
                       join_path(path, "operator_authorization"), false, err)) {
        return false;
    }
    if (!read_string(v, "reviewer_plane", path, &reviewer_plane, err)) return false;
    if (!validate_text(reviewer_plane, join_path(path, "reviewer_plane"), false, err)) {
        return false;
    }
    if (!read_string(v, "tost_verdict", path, &tost_verdict, err)) return false;
    if (!validate_text(tost_verdict, join_path(path, "tost_verdict"), false, err)) {
        return false;
    }
    if (!read_string(v, "verdict", path, &verdict, err)) return false;
    if (!validate_text(verdict, join_path(path, "verdict"), false, err)) return false;

    *out += "{\"transfer_id\":";
    append_escaped(*out, transfer_id);
    *out += ",\"source_repo\":";
    append_escaped(*out, source_repo);
    *out += ",\"source_commit\":";
    append_escaped(*out, source_commit);
    *out += ",\"source_sha256\":";
    append_escaped(*out, source_sha256);
    *out += ",\"source_license\":";
    append_escaped(*out, source_license);
    *out += ",\"rights_class\":";
    append_escaped(*out, rights_class);
    *out += ",\"longest_copied_run\":";
    *out += std::to_string(longest_copied_run);
    *out += ",\"clearance_sha256\":";
    append_escaped(*out, clearance_sha256);
    *out += ",\"operator_authorization\":";
    append_escaped(*out, operator_authorization);
    *out += ",\"reviewer_plane\":";
    append_escaped(*out, reviewer_plane);
    *out += ",\"tost_verdict\":";
    append_escaped(*out, tost_verdict);
    *out += ",\"verdict\":";
    append_escaped(*out, verdict);
    *out += "}";
    return true;
}

bool render_signature(const Value& v, const std::string& path, std::string* out,
                      std::string* err) {
    if (v.kind == Value::Kind::String) {
        return render_scalar_string(&v, path, true, out, err);
    }
    if (v.kind != Value::Kind::Object) {
        return fail(err, "INVALID_TYPE:" + path + ": expected object or NODATA:<reason>");
    }
    if (!check_keys(v, path, {"alg", "key_id", "sig_hmac", "signed_fields"}, err)) {
        return false;
    }
    std::string alg, key_id, sig_hmac;
    if (!read_string(v, "alg", path, &alg, err)) return false;
    if (alg != "HMAC-SHA256") {
        return fail(err, "INVALID_SIGNATURE_ALG:" + join_path(path, "alg") +
                             ": expected HMAC-SHA256");
    }
    if (!read_string(v, "key_id", path, &key_id, err)) return false;
    if (!validate_text(key_id, join_path(path, "key_id"), false, err)) return false;
    if (!read_string(v, "sig_hmac", path, &sig_hmac, err)) return false;
    if (!validate_hex64_value(sig_hmac, join_path(path, "sig_hmac"), err)) return false;
    const Value* signed_fields = need(v, "signed_fields", path, err);
    if (signed_fields == nullptr) return false;
    if (signed_fields->kind != Value::Kind::Array || signed_fields->items.empty()) {
        return fail(err, "INVALID_TYPE:" + join_path(path, "signed_fields") +
                             ": expected non-empty array");
    }
    std::string fields_out;
    for (std::size_t i = 0; i < signed_fields->items.size(); ++i) {
        const Value& item = signed_fields->items[i];
        if (item.kind != Value::Kind::String) {
            return fail(err, "INVALID_TYPE:" + path + ".signed_fields[" +
                                 std::to_string(i) + "]: expected string");
        }
        if (!validate_text(item.text, path + ".signed_fields[" + std::to_string(i) +
                                            "]", false, err)) {
            return false;
        }
        if (i != 0) fields_out.push_back(',');
        append_escaped(fields_out, item.text);
    }
    *out += "{\"alg\":";
    append_escaped(*out, alg);
    *out += ",\"key_id\":";
    append_escaped(*out, key_id);
    *out += ",\"sig_hmac\":";
    append_escaped(*out, sig_hmac);
    *out += ",\"signed_fields\":[";
    *out += fields_out;
    *out += "]}";
    return true;
}

bool requires_strict_provenance_label(std::string_view verdict) {
    return verdict == "GREEN" || verdict == "MEASURED" || verdict == "STAGE_OK" ||
           starts_with(verdict, "GREEN:") || starts_with(verdict, "MEASURED:");
}

/* Renders the canonical body (no receipt_sha256) and optionally reports the
 * stored digest. Every non-digest schema field is validated on the way. */
bool render_document(const Value& doc, bool require_digest, std::string* body_out,
                     std::string* stored_digest_out, std::string* err) {
    if (doc.kind != Value::Kind::Object) {
        return fail(err, "INVALID_JSON: root must be an object");
    }
    const Value* schema = doc.find("schema");
    if (schema == nullptr) return fail(err, "MISSING_FIELD:schema");
    if (schema->kind != Value::Kind::String) {
        return fail(err, "INVALID_SCHEMA: schema must be a string");
    }
    if (schema->text == kReceiptV2Schema) {
        return fail(err, "RED:RECEIPT_V2_RELABEL_REFUSED: schema "
                         "cyber.receipt.v2 is not cyber.receipt.v3");
    }
    if (schema->text != kReceiptV3Schema) {
        return fail(err, "INVALID_SCHEMA: expected cyber.receipt.v3");
    }

    static constexpr std::string_view kTopLevel[] = {
        "schema", "receipt_id", "lamport_seq", "project_id", "git_rev", "hns_id",
        "phase", "producer_plane", "judge_plane", "producer_sha256",
        "judge_sha256", "producer_binary_sha256", "judge_binary_sha256",
        "producer_agent_sha256", "judge_agent_sha256",
        "analysis_script_digest", "verdict", "metrics", "control", "energy",
        "rights", "statistics", "transfer", "signature", "cutwire_proofs",
        "prev_receipt_sha256", "receipt_sha256"};
    for (const auto& field : doc.fields) {
        bool known = false;
        for (const auto key : kTopLevel) {
            if (field.first == key) {
                known = true;
                break;
            }
        }
        if (!known) {
            if (contains_ci(field.first, "hmac")) {
                return fail(err, "HMAC_OUTSIDE_SIGNATURE:" + field.first);
            }
            return fail(err, "UNKNOWN_FIELD:" + field.first);
        }
    }

    std::string body;
    body.push_back('{');
    bool first = true;
    auto key = [&](std::string_view name) {
        if (!first) body.push_back(',');
        first = false;
        append_escaped(body, name);
        body.push_back(':');
    };

    key("schema");
    append_escaped(body, schema->text);

    std::string receipt_id;
    if (!read_string(doc, "receipt_id", "", &receipt_id, err)) return false;
    if (receipt_id.size() != 20 || receipt_id.rfind("RCP-", 0) != 0 ||
        !is_hex_exact(std::string_view(receipt_id).substr(4), 16)) {
        return fail(err, "INVALID_RECEIPT_ID: expected RCP-<16hex>");
    }
    key("receipt_id");
    append_escaped(body, receipt_id);

    std::uint64_t lamport_seq = 0;
    if (!read_uint(doc, "lamport_seq", "", &lamport_seq, err)) return false;
    key("lamport_seq");
    body += std::to_string(lamport_seq);

    std::string project_id;
    if (!read_string(doc, "project_id", "", &project_id, err)) return false;
    if (!validate_text(project_id, "project_id", false, err)) return false;
    key("project_id");
    append_escaped(body, project_id);

    std::string git_rev;
    if (!read_string(doc, "git_rev", "", &git_rev, err)) return false;
    if (!validate_git_or_nodata(git_rev, "git_rev", err)) return false;
    key("git_rev");
    append_escaped(body, git_rev);

    std::string hns_id;
    if (!read_string(doc, "hns_id", "", &hns_id, err)) return false;
    if (!is_receipt_hns_id(hns_id)) {
        return fail(err, "INVALID_HNS_ID: expected hns_<26-char ULID>");
    }
    key("hns_id");
    append_escaped(body, hns_id);

    std::string phase;
    if (!read_string(doc, "phase", "", &phase, err)) return false;
    if (phase != "P0" && phase != "P1" && phase != "P2" && phase != "P3" &&
        phase != "P4" && phase != "P5" && phase != "P6") {
        return fail(err, "INVALID_PHASE: expected P0..P6");
    }
    key("phase");
    append_escaped(body, phase);

    std::string producer_plane;
    if (!read_string(doc, "producer_plane", "", &producer_plane, err)) return false;
    if (!validate_text(producer_plane, "producer_plane", false, err)) return false;
    key("producer_plane");
    append_escaped(body, producer_plane);

    std::string judge_plane;
    if (!read_string(doc, "judge_plane", "", &judge_plane, err)) return false;
    if (!validate_text(judge_plane, "judge_plane", false, err)) return false;
    key("judge_plane");
    append_escaped(body, judge_plane);

    std::string producer_sha256;
    if (!read_string(doc, "producer_sha256", "", &producer_sha256, err)) return false;
    if (!validate_hex64_or_nodata(producer_sha256, "producer_sha256", err)) return false;
    key("producer_sha256");
    append_escaped(body, producer_sha256);

    std::string judge_sha256, producer_binary_sha256, judge_binary_sha256,
        producer_agent_sha256, judge_agent_sha256;
    bool has_judge_sha256 = false, has_producer_binary_sha256 = false,
         has_judge_binary_sha256 = false, has_producer_agent_sha256 = false,
         has_judge_agent_sha256 = false;
    if (!read_optional_identity_sha(doc, "judge_sha256", "", &judge_sha256,
                                    &has_judge_sha256, err)) return false;
    if (!read_optional_identity_sha(doc, "producer_binary_sha256", "",
                                    &producer_binary_sha256,
                                    &has_producer_binary_sha256, err)) return false;
    if (!read_optional_identity_sha(doc, "judge_binary_sha256", "",
                                    &judge_binary_sha256,
                                    &has_judge_binary_sha256, err)) return false;
    if (!read_optional_identity_sha(doc, "producer_agent_sha256", "",
                                    &producer_agent_sha256,
                                    &has_producer_agent_sha256, err)) return false;
    if (!read_optional_identity_sha(doc, "judge_agent_sha256", "",
                                    &judge_agent_sha256,
                                    &has_judge_agent_sha256, err)) return false;
    if (has_judge_sha256) {
        key("judge_sha256");
        append_escaped(body, judge_sha256);
    }
    if (has_producer_binary_sha256) {
        key("producer_binary_sha256");
        append_escaped(body, producer_binary_sha256);
    }
    if (has_judge_binary_sha256) {
        key("judge_binary_sha256");
        append_escaped(body, judge_binary_sha256);
    }
    if (has_producer_agent_sha256) {
        key("producer_agent_sha256");
        append_escaped(body, producer_agent_sha256);
    }
    if (has_judge_agent_sha256) {
        key("judge_agent_sha256");
        append_escaped(body, judge_agent_sha256);
    }

    std::string analysis_script_digest;
    if (!read_string(doc, "analysis_script_digest", "", &analysis_script_digest, err)) {
        return false;
    }
    if (!validate_hex64_or_nodata(analysis_script_digest, "analysis_script_digest",
                                  err)) {
        return false;
    }
    key("analysis_script_digest");
    append_escaped(body, analysis_script_digest);

    std::string verdict;
    if (!read_string(doc, "verdict", "", &verdict, err)) return false;
    if (!validate_text(verdict, "verdict", false, err)) return false;
    key("verdict");
    append_escaped(body, verdict);

    const Value* metrics = need_block(doc, "metrics", err);
    if (metrics == nullptr) return false;
    if (metrics->kind != Value::Kind::Array) {
        return fail(err, "INVALID_TYPE:metrics: expected array");
    }
    std::string metrics_out;
    for (std::size_t i = 0; i < metrics->items.size(); ++i) {
        if (i != 0) metrics_out.push_back(',');
        if (!render_metric(metrics->items[i], "metrics[" + std::to_string(i) + "]",
                           &metrics_out, err)) {
            return false;
        }
    }
    key("metrics");
    body.push_back('[');
    body += metrics_out;
    body.push_back(']');

    const Value* control = need_block(doc, "control", err);
    if (control == nullptr) return false;
    key("control");
    if (!render_control(*control, "control", &body, err)) return false;

    const Value* energy = need_block(doc, "energy", err);
    if (energy == nullptr) return false;
    key("energy");
    if (!render_energy(*energy, "energy", &body, err)) return false;

    const Value* rights = need_block(doc, "rights", err);
    if (rights == nullptr) return false;
    key("rights");
    if (!render_rights(*rights, "rights", &body, err)) return false;

    const Value* statistics = need_block(doc, "statistics", err);
    if (statistics == nullptr) return false;
    key("statistics");
    if (!render_statistics(*statistics, "statistics", &body, err)) return false;

    const Value* transfer = need_block(doc, "transfer", err);
    if (transfer == nullptr) return false;
    key("transfer");
    if (!render_transfer(*transfer, "transfer", &body, err)) return false;

    const Value* signature = need_block(doc, "signature", err);
    if (signature == nullptr) return false;
    key("signature");
    if (!render_signature(*signature, "signature", &body, err)) return false;

    const Value* cutwire_proofs = need_block(doc, "cutwire_proofs", err);
    if (cutwire_proofs == nullptr) return false;
    if (cutwire_proofs->kind != Value::Kind::Array) {
        return fail(err, "INVALID_TYPE:cutwire_proofs: expected array");
    }
    std::string cutwires;
    for (std::size_t i = 0; i < cutwire_proofs->items.size(); ++i) {
        const Value& item = cutwire_proofs->items[i];
        if (item.kind != Value::Kind::String) {
            return fail(err, "INVALID_TYPE:cutwire_proofs[" + std::to_string(i) +
                                 "]: expected string");
        }
        if (!validate_text(item.text, "cutwire_proofs[" + std::to_string(i) + "]",
                           false, err)) {
            return false;
        }
        if (i != 0) cutwires.push_back(',');
        append_escaped(cutwires, item.text);
    }
    key("cutwire_proofs");
    body.push_back('[');
    body += cutwires;
    body.push_back(']');

    std::string prev_receipt_sha256;
    if (!read_string(doc, "prev_receipt_sha256", "", &prev_receipt_sha256, err)) {
        return false;
    }
    if (!validate_hex64_value(prev_receipt_sha256, "prev_receipt_sha256", err)) {
        return false;
    }
    key("prev_receipt_sha256");
    append_escaped(body, prev_receipt_sha256);

    std::string stored_digest;
    if (require_digest) {
        if (!read_string(doc, "receipt_sha256", "", &stored_digest, err)) return false;
        if (!validate_hex64_value(stored_digest, "receipt_sha256", err)) return false;
    } else if (const Value* maybe_digest = doc.find("receipt_sha256"); maybe_digest != nullptr) {
        if (maybe_digest->kind == Value::Kind::String &&
            !maybe_digest->text.empty() && !is_receipt_hex64(maybe_digest->text) &&
            !is_typed_nodata(maybe_digest->text)) {
            return fail(err, "INVALID_HASH:receipt_sha256: expected 64-hex");
        }
    }

    /* Producer != judge (Law 2): typed collision covers the plane names and
     * every optional binary/agent identity pair where both sides exist. */
    const auto identity_collision = [](std::string_view a, std::string_view b) {
        if (!is_receipt_hex64(a) || !is_receipt_hex64(b)) return false;
        return ascii_ieq(a, b);
    };
    bool collision = ascii_ieq(trim_view(producer_plane), trim_view(judge_plane));
    if (!collision && has_judge_sha256 &&
        identity_collision(producer_sha256, judge_sha256)) {
        collision = true;
    }
    if (!collision && has_judge_binary_sha256) {
        if (identity_collision(producer_sha256, judge_binary_sha256) ||
            (has_producer_binary_sha256 &&
             identity_collision(producer_binary_sha256, judge_binary_sha256))) {
            collision = true;
        }
    }
    if (!collision && has_producer_binary_sha256 && has_judge_sha256 &&
        identity_collision(producer_binary_sha256, judge_sha256)) {
        collision = true;
    }
    if (!collision && has_judge_agent_sha256) {
        if (identity_collision(producer_sha256, judge_agent_sha256) ||
            (has_producer_agent_sha256 &&
             identity_collision(producer_agent_sha256, judge_agent_sha256))) {
            collision = true;
        }
    }
    if (!collision && has_producer_agent_sha256 && has_judge_sha256 &&
        identity_collision(producer_agent_sha256, judge_sha256)) {
        collision = true;
    }
    if (collision) {
        return fail(err, "RED:judge-producer-collision:RED:SELF_GRADING:"
                         "PRODUCER_IS_JUDGE: producer and judge identity collide");
    }
    if (requires_strict_provenance_label(verdict)) {
        if (!is_receipt_git_rev(git_rev)) {
            return fail(err, "RED:MISSING_GIT_REV: strict verdict requires 40-hex git_rev");
        }
        if (!is_receipt_hex64(producer_sha256)) {
            return fail(err, "RED:MISSING_PRODUCER_SHA256: strict verdict requires "
                             "64-hex producer_sha256");
        }
    }

    body.push_back('}');
    *body_out = std::move(body);
    if (stored_digest_out != nullptr) *stored_digest_out = std::move(stored_digest);
    return true;
}

}  // namespace

bool is_receipt_hex64(std::string_view s) noexcept {
    return is_hex_exact(s, 64);
}

bool is_receipt_git_rev(std::string_view s) noexcept {
    return is_hex_exact(s, 40);
}

bool is_receipt_hns_id(std::string_view s) noexcept {
    if (s.size() != 30 || s.substr(0, 4) != "hns_") return false;
    static constexpr std::string_view kCrockford =
        "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    for (std::size_t i = 4; i < s.size(); ++i) {
        if (kCrockford.find(s[i]) == std::string_view::npos) return false;
    }
    return true;
}

bool is_typed_nodata(std::string_view s) noexcept {
    if (s.rfind("NODATA:", 0) != 0) return false;
    return !trim_view(s.substr(7)).empty();
}

bool is_bare_nodata(std::string_view s) noexcept {
    const std::string_view trimmed = trim_view(s);
    if (ascii_ieq(trimmed, "NODATA")) return true;
    if (trimmed.rfind("NODATA:", 0) == 0) {
        return trim_view(trimmed.substr(7)).empty();
    }
    return false;
}

bool is_bare_green(std::string_view s) noexcept {
    return ascii_ieq(trim_view(s), "GREEN");
}

bool validate_receipt_v3(const std::string& json, std::string* err_out) {
    if (err_out != nullptr) err_out->clear();
    const json::ParseResult parsed = json::parse(json);
    if (!parsed.ok) {
        return fail(err_out, std::string("INVALID_JSON:") +
                                 json::parse_error_name(parsed.error) +
                                 ":offset=" + std::to_string(parsed.offset));
    }
    return validate_receipt_v3(parsed.value, err_out);
}

bool validate_receipt_v3(const cyber::json::Value& document, std::string* err_out) {
    if (err_out != nullptr) err_out->clear();
    std::string body;
    std::string stored_digest;
    std::string err;
    if (!render_document(document, true, &body, &stored_digest, &err)) {
        if (err_out != nullptr) *err_out = std::move(err);
        return false;
    }
    const std::string computed = cyber::core::sha256_hex(body);
    if (stored_digest != computed) {
        return fail(err_out, "RED:RECEIPT_HASH_TAMPERED: receipt_sha256 does not match "
                             "canonical receipt body");
    }
    return true;
}

bool canonical_receipt_v3_body(const std::string& json, std::string* body_out,
                               std::string* err_out) {
    if (err_out != nullptr) err_out->clear();
    if (body_out == nullptr) {
        return fail(err_out, "INVALID_ARGUMENT:body_out-null");
    }
    body_out->clear();
    const json::ParseResult parsed = json::parse(json);
    if (!parsed.ok) {
        return fail(err_out, std::string("INVALID_JSON:") +
                                 json::parse_error_name(parsed.error) +
                                 ":offset=" + std::to_string(parsed.offset));
    }
    std::string body;
    std::string err;
    if (!render_document(parsed.value, false, &body, nullptr, &err)) {
        if (err_out != nullptr) *err_out = std::move(err);
        return false;
    }
    *body_out = std::move(body);
    return true;
}

bool seal_receipt_v3(const std::string& body_json, std::string* sealed_json_out,
                     std::string* out_sha256, std::string* err_out) {
    if (err_out != nullptr) err_out->clear();
    if (sealed_json_out == nullptr) {
        return fail(err_out, "INVALID_ARGUMENT:sealed_json_out-null");
    }
    sealed_json_out->clear();
    const json::ParseResult parsed = json::parse(body_json);
    if (!parsed.ok) {
        return fail(err_out, std::string("INVALID_JSON:") +
                                 json::parse_error_name(parsed.error) +
                                 ":offset=" + std::to_string(parsed.offset));
    }
    std::string body;
    std::string err;
    if (!render_document(parsed.value, false, &body, nullptr, &err)) {
        if (err_out != nullptr) *err_out = std::move(err);
        return false;
    }
    const std::string digest = cyber::core::sha256_hex(body);
    std::string sealed = body;
    if (!sealed.empty() && sealed.back() == '}') sealed.pop_back();
    sealed += ",\"receipt_sha256\":";
    append_escaped(sealed, digest);
    sealed.push_back('}');
    *sealed_json_out = std::move(sealed);
    if (out_sha256 != nullptr) *out_sha256 = digest;
    return true;
}

bool seal_receipt_v3(const std::string& body_json, std::string* sealed_json_out,
                     std::string* err_out) {
    return seal_receipt_v3(body_json, sealed_json_out, nullptr, err_out);
}

bool build_receipt_v3(const std::string& body_json, std::string* sealed_json_out,
                      std::string* err_out) {
    return seal_receipt_v3(body_json, sealed_json_out, nullptr, err_out);
}

bool receipt_v3_body_sha256(const std::string& body_json, std::string* sha256_out,
                            std::string* err_out) {
    if (err_out != nullptr) err_out->clear();
    if (sha256_out == nullptr) {
        return fail(err_out, "INVALID_ARGUMENT:sha256_out-null");
    }
    sha256_out->clear();
    const json::ParseResult parsed = json::parse(body_json);
    if (!parsed.ok) {
        return fail(err_out, std::string("INVALID_JSON:") +
                                 json::parse_error_name(parsed.error) +
                                 ":offset=" + std::to_string(parsed.offset));
    }
    std::string body;
    std::string err;
    if (!render_document(parsed.value, false, &body, nullptr, &err)) {
        if (err_out != nullptr) *err_out = std::move(err);
        return false;
    }
    *sha256_out = cyber::core::sha256_hex(body);
    return true;
}


bool validate_receipt_v3_schema_json(const std::string& schema_json,
                                     std::string* err_out) {
    if (err_out != nullptr) err_out->clear();
    auto schema_fail = [&](std::string detail) {
        if (err_out != nullptr) *err_out = "RED:SCHEMA_MISMATCH:" + std::move(detail);
        return false;
    };
    const json::ParseResult parsed = json::parse(schema_json);
    if (!parsed.ok) {
        return fail(err_out, std::string("INVALID_JSON:") +
                                 json::parse_error_name(parsed.error) +
                                 ":offset=" + std::to_string(parsed.offset));
    }
    const Value& root = parsed.value;
    if (root.kind != Value::Kind::Object) {
        return schema_fail("root must be an object");
    }
    const Value* type = root.find("type");
    if (type == nullptr || type->kind != Value::Kind::String ||
        type->text != "object") {
        return schema_fail("root type must be \"object\"");
    }
    const Value* additional = root.find("additionalProperties");
    if (additional == nullptr || additional->kind != Value::Kind::Bool ||
        additional->boolean) {
        return schema_fail("root additionalProperties must be false");
    }
    const Value* defs = root.find("$defs");
    if (defs == nullptr || defs->kind != Value::Kind::Object) {
        return schema_fail("root $defs must be an object");
    }
    for (const auto def_name : {"typedNodata", "hex64", "hex64OrNodata",
                                "controlBlock", "energyBlock", "rightsBlock",
                                "statisticsBlock", "transferBlock",
                                "signatureBlock"}) {
        const Value* def = defs->find(def_name);
        if (def == nullptr || def->kind != Value::Kind::Object) {
            return schema_fail(std::string("missing $defs.") + def_name);
        }
    }
    for (const auto block_def : {"controlBlock", "energyBlock", "rightsBlock",
                                 "statisticsBlock", "transferBlock",
                                 "signatureBlock"}) {
        const Value* def = defs->find(block_def);
        const Value* def_type = def->find("type");
        const Value* def_addl = def->find("additionalProperties");
        const Value* def_required = def->find("required");
        if (def_type == nullptr || def_type->kind != Value::Kind::String ||
            def_type->text != "object") {
            return schema_fail(std::string("$defs.") + block_def +
                               ".type must be \"object\"");
        }
        if (def_addl == nullptr || def_addl->kind != Value::Kind::Bool ||
            def_addl->boolean) {
            return schema_fail(std::string("$defs.") + block_def +
                               ".additionalProperties must be false");
        }
        if (def_required == nullptr ||
            def_required->kind != Value::Kind::Array ||
            def_required->items.empty()) {
            return schema_fail(std::string("$defs.") + block_def +
                               ".required must be a non-empty array");
        }
        for (const auto& item : def_required->items) {
            if (item.kind != Value::Kind::String || item.text.empty()) {
                return schema_fail(std::string("$defs.") + block_def +
                                   ".required items must be strings");
            }
        }
    }

    static constexpr std::string_view kRequired[] = {
        "schema", "receipt_id", "lamport_seq", "project_id", "git_rev", "hns_id",
        "phase", "producer_plane", "judge_plane", "producer_sha256",
        "analysis_script_digest", "verdict", "metrics", "control", "energy",
        "rights", "statistics", "transfer", "signature", "cutwire_proofs",
        "prev_receipt_sha256", "receipt_sha256"};
    static constexpr std::string_view kOptional[] = {
        "judge_sha256", "producer_binary_sha256", "judge_binary_sha256",
        "producer_agent_sha256", "judge_agent_sha256"};
    const auto in_required = [](std::string_view key) {
        for (const auto item : kRequired) {
            if (item == key) return true;
        }
        return false;
    };
    const auto in_optional = [](std::string_view key) {
        for (const auto item : kOptional) {
            if (item == key) return true;
        }
        return false;
    };

    const Value* required = root.find("required");
    if (required == nullptr || required->kind != Value::Kind::Array) {
        return schema_fail("root required must be an array");
    }
    std::vector<std::string> required_seen;
    for (const auto& item : required->items) {
        if (item.kind != Value::Kind::String) {
            return schema_fail("required items must be strings");
        }
        if (!in_required(item.text)) {
            return schema_fail("unexpected required field: " + item.text);
        }
        if (std::find(required_seen.begin(), required_seen.end(), item.text) !=
            required_seen.end()) {
            return schema_fail("duplicate required field: " + item.text);
        }
        required_seen.push_back(item.text);
    }
    for (const auto key_name : kRequired) {
        if (std::find(required_seen.begin(), required_seen.end(), key_name) ==
            required_seen.end()) {
            return schema_fail("required missing field: " + std::string(key_name));
        }
    }
    if (required_seen.size() != sizeof(kRequired) / sizeof(kRequired[0])) {
        return schema_fail("required field count mismatch");
    }

    const Value* properties = root.find("properties");
    if (properties == nullptr || properties->kind != Value::Kind::Object) {
        return schema_fail("root properties must be an object");
    }
    for (const auto& field : properties->fields) {
        if (!in_required(field.first) && !in_optional(field.first)) {
            return schema_fail("unexpected property: " + field.first);
        }
        if (field.second.kind != Value::Kind::Object) {
            return schema_fail("property schema must be an object: " + field.first);
        }
        if (field.second.find("type") == nullptr &&
            field.second.find("oneOf") == nullptr &&
            field.second.find("anyOf") == nullptr &&
            field.second.find("$ref") == nullptr &&
            field.second.find("const") == nullptr) {
            return schema_fail("property has no type/const/ref: " + field.first);
        }
    }
    for (const auto key_name : kRequired) {
        if (properties->find(key_name) == nullptr) {
            return schema_fail("properties missing field: " + std::string(key_name));
        }
    }
    const Value* schema_prop = properties->find("schema");
    const Value* schema_const = schema_prop == nullptr ? nullptr
                                                       : schema_prop->find("const");
    if (schema_const == nullptr || schema_const->kind != Value::Kind::String ||
        schema_const->text != kReceiptV3Schema) {
        return schema_fail("properties.schema.const must be cyber.receipt.v3");
    }
    for (const auto block_name : {"control", "energy", "rights", "statistics",
                                  "transfer", "signature"}) {
        const Value* prop = properties->find(block_name);
        const Value* one_of = prop == nullptr ? nullptr : prop->find("oneOf");
        if (one_of == nullptr || one_of->kind != Value::Kind::Array ||
            one_of->items.size() < 2) {
            return schema_fail(std::string("properties.") + block_name +
                               " must allow object or typed NODATA via oneOf");
        }
    }
    const Value* metrics_prop = properties->find("metrics");
    const Value* metrics_type = metrics_prop == nullptr ? nullptr
                                                        : metrics_prop->find("type");
    if (metrics_type == nullptr || metrics_type->kind != Value::Kind::String ||
        metrics_type->text != "array") {
        return schema_fail("properties.metrics.type must be array");
    }
    const Value* cutwire_prop = properties->find("cutwire_proofs");
    const Value* cutwire_type = cutwire_prop == nullptr ? nullptr
                                                        : cutwire_prop->find("type");
    if (cutwire_type == nullptr || cutwire_type->kind != Value::Kind::String ||
        cutwire_type->text != "array") {
        return schema_fail("properties.cutwire_proofs.type must be array");
    }
    return true;
}

bool migrate_receipt_v2_to_v3(const std::string& v2_json,
                              std::string* migrated_json_out,
                              std::string* err_out) {
    if (err_out != nullptr) err_out->clear();
    if (migrated_json_out == nullptr) {
        return fail(err_out, "INVALID_ARGUMENT:migrated_json_out-null");
    }
    migrated_json_out->clear();
    const json::ParseResult parsed = json::parse(v2_json);
    if (!parsed.ok) {
        return fail(err_out, std::string("INVALID_JSON:") +
                                 json::parse_error_name(parsed.error) +
                                 ":offset=" + std::to_string(parsed.offset));
    }
    if (parsed.value.kind != Value::Kind::Object) {
        return fail(err_out, "INVALID_JSON: root must be an object");
    }
    Value doc = parsed.value;
    auto* schema_field = static_cast<std::pair<std::string, Value>*>(nullptr);
    for (auto& field : doc.fields) {
        if (field.first == "schema") {
            schema_field = &field;
            break;
        }
    }
    if (schema_field == nullptr || schema_field->second.kind != Value::Kind::String) {
        return fail(err_out, "RED:INVALID_SCHEMA:migration-requires-v2: missing schema");
    }
    if (schema_field->second.text == kReceiptV3Schema) {
        return fail(err_out, "RED:INVALID_SCHEMA:migration-requires-v2: input is "
                             "already cyber.receipt.v3");
    }
    if (schema_field->second.text != kReceiptV2Schema) {
        return fail(err_out, "RED:INVALID_SCHEMA:migration-requires-v2: expected "
                             "cyber.receipt.v2");
    }
    if (const Value* old_digest = doc.find("receipt_sha256"); old_digest != nullptr) {
        if (old_digest->kind != Value::Kind::String) {
            return fail(err_out, "INVALID_TYPE:receipt_sha256: expected string");
        }
        if (!old_digest->text.empty() && !is_receipt_hex64(old_digest->text) &&
            !is_typed_nodata(old_digest->text)) {
            return fail(err_out, "INVALID_HASH:receipt_sha256: expected 64-hex");
        }
    }
    schema_field->second.text = std::string(kReceiptV3Schema);
    schema_field->second.literal.clear();

    const std::string defaults_json =
        "{\"analysis_script_digest\":\"NODATA:no-analysis-script\","
        "\"control\":\"NODATA:no-control-block\","
        "\"energy\":{\"joules\":null,"
        "\"joules_source\":\"NODATA:energy-not-measured\","
        "\"cpu_seconds\":null,"
        "\"thermal\":{\"max_c\":null,\"throttle_pct\":null,"
        "\"state\":\"NODATA:thermal-not-measured\"}},"
        "\"rights\":{\"rights_tag\":\"NODATA:not-tagged\",\"license\":\"\","
        "\"provenance\":[],\"export_eligible\":false},"
        "\"statistics\":{\"n\":0,\"ci_lo\":null,\"ci_hi\":null,"
        "\"ci_method\":\"NODATA:statistics-not-populated\",\"mde\":0,"
        "\"test\":\"NODATA:statistics-not-populated\",\"e_value\":null,"
        "\"power\":null},"
        "\"transfer\":\"NODATA:no-transfer-block\","
        "\"signature\":\"NODATA:unsigned\"}";
    const json::ParseResult defaults = json::parse(defaults_json);
    if (!defaults.ok || defaults.value.kind != Value::Kind::Object) {
        return fail(err_out, "INTERNAL:migration-defaults-invalid");
    }
    for (const auto& field : defaults.value.fields) {
        if (doc.find(field.first) == nullptr) {
            doc.fields.push_back(field);
        }
    }
    std::string serialized;
    if (!json::serialize(doc, &serialized)) {
        return fail(err_out, "INVALID_JSON: migrated document serialization failed");
    }
    return seal_receipt_v3(serialized, migrated_json_out, err_out);
}
}  // namespace cyber::metrology
