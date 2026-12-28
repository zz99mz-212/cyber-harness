#include "cyber/rd_campaign.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <system_error>
#include <utility>

namespace cyber::rd {
namespace {

/* ==========================================================================
 * 1. Deterministic text helpers
 * ========================================================================== */

constexpr std::size_t kMaxFileBytes = 16u * 1024u * 1024u;
constexpr int         kMaxJsonDepth = 32;
constexpr double      kTriedEpsilon = 1e-9;

std::string num(double v) {
    if (!std::isfinite(v)) return "null"; /* never a fabricated number */
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::general);
    if (res.ec != std::errc()) return "null";
    return std::string(buf, res.ptr);
}

void json_escape_into(std::string_view s, std::string& out) {
    static constexpr char kHex[] = "0123456789abcdef";
    for (const char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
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
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xFu]);
                    out.push_back(kHex[c & 0xFu]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
}

std::string json_string(std::string_view s) {
    std::string out;
    out.push_back('"');
    json_escape_into(s, out);
    out.push_back('"');
    return out;
}

/* ==========================================================================
 * 2. Criterion
 * ========================================================================== */

constexpr double kEqualsRelativeEpsilon = 1e-9;
constexpr double kIntervalZ = 1.96; /* 95% normal-approximation interval */

} // namespace

const char* criterion_kind_name(Criterion::Kind kind) noexcept {
    switch (kind) {
        case Criterion::Kind::BelowThreshold: return "BelowThreshold";
        case Criterion::Kind::AboveThreshold: return "AboveThreshold";
        case Criterion::Kind::Equals: return "Equals";
        case Criterion::Kind::IntervalClearOfZero: return "IntervalClearOfZero";
        case Criterion::Kind::TestPasses: return "TestPasses";
    }
    return "BelowThreshold";
}

bool parse_criterion_kind(std::string_view name, Criterion::Kind& out) noexcept {
    if (name == "BelowThreshold") { out = Criterion::Kind::BelowThreshold; return true; }
    if (name == "AboveThreshold") { out = Criterion::Kind::AboveThreshold; return true; }
    if (name == "Equals") { out = Criterion::Kind::Equals; return true; }
    if (name == "IntervalClearOfZero") { out = Criterion::Kind::IntervalClearOfZero; return true; }
    if (name == "TestPasses") { out = Criterion::Kind::TestPasses; return true; }
    return false;
}

bool Criterion::satisfied(double measured, const std::vector<double>& samples) const {
    if (!std::isfinite(measured)) return false;
    for (const double s : samples) {
        if (!std::isfinite(s)) return false;
    }
    switch (kind) {
        case Kind::BelowThreshold:
            return measured < threshold;
        case Kind::AboveThreshold:
            return measured > threshold;
        case Kind::Equals: {
            const double scale = std::max(1.0, std::abs(threshold));
            return std::abs(measured - threshold) <= kEqualsRelativeEpsilon * scale;
        }
        case Kind::IntervalClearOfZero: {
            /* A CI needs at least two samples; a single sample has no spread
             * and therefore no interval. */
            if (samples.size() < 2) return false;
            const double n = static_cast<double>(samples.size());
            double mean = 0.0;
            for (const double v : samples) mean += v;
            mean /= n;
            double sum_sq = 0.0;
            for (const double v : samples) {
                const double d = v - mean;
                sum_sq += d * d;
            }
            const double sd = std::sqrt(sum_sq / (n - 1.0));
            if (!std::isfinite(sd)) return false;
            const double se = sd / std::sqrt(n);
            const double lo = mean - kIntervalZ * se;
            const double hi = mean + kIntervalZ * se;
            if (!(lo > 0.0 || hi < 0.0)) return false; /* interval touches zero */
            return measured >= lo && measured <= hi;  /* measured must agree */
        }
        case Kind::TestPasses: {
            /* A boolean sample: every observation must be exactly a pass.
             * Absence of samples is not a pass. */
            if (samples.empty()) return false;
            for (const double s : samples) {
                if (s != 0.0 && s != 1.0) return false;
            }
            for (const double s : samples) {
                if (s != 1.0) return false;
            }
            return measured >= 0.5;
        }
    }
    return false;
}

bool Measurement::usable() const noexcept {
    if (!valid || !nodata_reason.empty()) return false;
    if (!std::isfinite(value)) return false;
    for (const double s : samples) {
        if (!std::isfinite(s)) return false;
    }
    return true;
}

std::string Measurement::status() const {
    if (usable()) return "TARGET";
    if (nodata_reason.empty()) return "NODATA:invalid";
    return "NODATA:" + nodata_reason;
}

/* ==========================================================================
 * 3. JSON scanner (dependency-free, recursive descent)
 * ========================================================================== */

namespace {

struct JValue {
    enum class Kind : std::uint8_t { Null, Bool, Number, String, Array, Object };
    Kind        kind = Kind::Null;
    bool        boolean = false;
    double      number = 0.0;
    std::string str;
    std::vector<JValue> arr;
    std::vector<std::pair<std::string, JValue>> obj;

    const JValue* find(std::string_view key) const {
        for (const auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

class JParser {
public:
    explicit JParser(std::string_view text) : s_(text) {}

    bool parse(JValue& out, std::string& err) {
        skip_ws();
        if (!parse_value(out, 0, err)) return false;
        skip_ws();
        if (pos_ != s_.size()) {
            err = "trailing-data";
            return false;
        }
        return true;
    }

private:
    std::string_view s_;
    std::size_t      pos_ = 0;

    void skip_ws() {
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consume(char c) {
        if (pos_ < s_.size() && s_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool literal(std::string_view lit) {
        if (pos_ + lit.size() > s_.size()) return false;
        if (s_.compare(pos_, lit.size(), lit) != 0) return false;
        pos_ += lit.size();
        return true;
    }

    bool parse_value(JValue& v, int depth, std::string& err) {
        if (depth > kMaxJsonDepth) {
            err = "depth-limit";
            return false;
        }
        skip_ws();
        if (pos_ >= s_.size()) {
            err = "unexpected-end";
            return false;
        }
        const char c = s_[pos_];
        if (c == '{') return parse_object(v, depth + 1, err);
        if (c == '[') return parse_array(v, depth + 1, err);
        if (c == '"') {
            v.kind = JValue::Kind::String;
            return parse_string(v.str, err);
        }
        if (c == 't') {
            if (!literal("true")) { err = "bad-literal"; return false; }
            v.kind = JValue::Kind::Bool;
            v.boolean = true;
            return true;
        }
        if (c == 'f') {
            if (!literal("false")) { err = "bad-literal"; return false; }
            v.kind = JValue::Kind::Bool;
            v.boolean = false;
            return true;
        }
        if (c == 'n') {
            if (!literal("null")) { err = "bad-literal"; return false; }
            v.kind = JValue::Kind::Null;
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number(v, err);
        err = "unexpected-character";
        return false;
    }

    bool parse_number(JValue& v, std::string& err) {
        const std::size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
            err = "bad-number";
            return false;
        }
        if (s_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
                err = "bad-number";
                return false;
            }
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
                err = "bad-number";
                return false;
            }
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        double value = 0.0;
        const auto res = std::from_chars(s_.data() + start, s_.data() + pos_, value);
        if (res.ec != std::errc() || res.ptr != s_.data() + pos_) {
            err = "bad-number";
            return false;
        }
        v.kind = JValue::Kind::Number;
        v.number = value;
        return true;
    }

    bool parse_hex4(std::uint32_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<std::uint32_t>(c - 'A' + 10);
            else return false;
        }
        out = v;
        return true;
    }

    bool parse_string(std::string& out, std::string& err) {
        if (!consume('"')) {
            err = "expected-string";
            return false;
        }
        out.clear();
        while (pos_ < s_.size()) {
            const unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) {
                    err = "unexpected-end";
                    return false;
                }
                const char e = s_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        std::uint32_t cp = 0;
                        if (!parse_hex4(cp)) { err = "bad-escape"; return false; }
                        if (cp >= 0xD800u && cp <= 0xDBFFu) {
                            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
                                err = "bad-surrogate";
                                return false;
                            }
                            pos_ += 2;
                            std::uint32_t low = 0;
                            if (!parse_hex4(low)) { err = "bad-escape"; return false; }
                            if (low < 0xDC00u || low > 0xDFFFu) { err = "bad-surrogate"; return false; }
                            cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
                        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                            err = "bad-surrogate";
                            return false;
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: err = "bad-escape"; return false;
                }
            } else {
                if (c < 0x20u) { err = "control-character"; return false; }
                out.push_back(static_cast<char>(c));
            }
        }
        err = "unterminated-string";
        return false;
    }

    bool parse_array(JValue& v, int depth, std::string& err) {
        if (!consume('[')) {
            err = "expected-array";
            return false;
        }
        v.kind = JValue::Kind::Array;
        skip_ws();
        if (consume(']')) return true;
        for (;;) {
            JValue item;
            if (!parse_value(item, depth, err)) return false;
            v.arr.push_back(std::move(item));
            skip_ws();
            if (consume(']')) return true;
            if (!consume(',')) { err = "expected-comma"; return false; }
            skip_ws();
        }
    }

    bool parse_object(JValue& v, int depth, std::string& err) {
        if (!consume('{')) {
            err = "expected-object";
            return false;
        }
        v.kind = JValue::Kind::Object;
        skip_ws();
        if (consume('}')) return true;
        for (;;) {
            std::string key;
            skip_ws();
            if (!parse_string(key, err)) return false;
            skip_ws();
            if (!consume(':')) { err = "expected-colon"; return false; }
            JValue item;
            if (!parse_value(item, depth, err)) return false;
            v.obj.emplace_back(std::move(key), std::move(item));
            skip_ws();
            if (consume('}')) return true;
            if (!consume(',')) { err = "expected-comma"; return false; }
            skip_ws();
        }
    }
};

/* ---------------- typed field readers ---------------- */

bool read_string(const JValue& obj, std::string_view key, std::string& out, bool required,
                 std::string& err, std::string_view ctx) {
    const JValue* v = obj.find(key);
    if (v == nullptr) {
        if (!required) return true;
        err = "rd-campaign:missing:" + std::string(ctx) + "." + std::string(key);
        return false;
    }
    if (v->kind != JValue::Kind::String) {
        err = "rd-campaign:type:" + std::string(ctx) + "." + std::string(key);
        return false;
    }
    out = v->str;
    return true;
}

bool read_double(const JValue& obj, std::string_view key, double& out, bool required,
                 std::string& err, std::string_view ctx) {
    const JValue* v = obj.find(key);
    if (v == nullptr) {
        if (!required) return true;
        err = "rd-campaign:missing:" + std::string(ctx) + "." + std::string(key);
        return false;
    }
    if (v->kind != JValue::Kind::Number || !std::isfinite(v->number)) {
        err = "rd-campaign:type:" + std::string(ctx) + "." + std::string(key);
        return false;
    }
    out = v->number;
    return true;
}

bool read_bool(const JValue& obj, std::string_view key, bool& out, bool required,
               std::string& err, std::string_view ctx) {
    const JValue* v = obj.find(key);
    if (v == nullptr) {
        if (!required) return true;
        err = "rd-campaign:missing:" + std::string(ctx) + "." + std::string(key);
        return false;
    }
    if (v->kind != JValue::Kind::Bool) {
        err = "rd-campaign:type:" + std::string(ctx) + "." + std::string(key);
        return false;
    }
    out = v->boolean;
    return true;
}

bool read_uint32(const JValue& obj, std::string_view key, std::uint32_t& out, bool required,
                 std::string& err, std::string_view ctx) {
    double d = 0.0;
    if (!read_double(obj, key, d, required, err, ctx)) return false;
    if (d < 0.0 || d > 4294967295.0 || d != std::floor(d)) {
        err = "rd-campaign:range:" + std::string(ctx) + "." + std::string(key);
        return false;
    }
    out = static_cast<std::uint32_t>(d);
    return true;
}

bool criterion_from_jvalue(const JValue& v, Criterion& out, std::string& err) {
    if (v.kind != JValue::Kind::Object) {
        err = "rd-campaign:type:criterion";
        return false;
    }
    Criterion c;
    if (!read_string(v, "id", c.id, true, err, "criterion")) return false;
    std::string kind_name;
    if (!read_string(v, "kind", kind_name, true, err, "criterion")) return false;
    if (!parse_criterion_kind(kind_name, c.kind)) {
        err = "rd-campaign:bad-kind:" + kind_name;
        return false;
    }
    if (!read_double(v, "threshold", c.threshold, false, err, "criterion")) return false;
    if (!read_string(v, "description", c.description, false, err, "criterion")) return false;
    out = std::move(c);
    return true;
}

} // namespace

std::string criterion_to_json(const Criterion& c) {
    return "{\"id\":" + json_string(c.id) +
           ",\"kind\":" + json_string(criterion_kind_name(c.kind)) +
           ",\"threshold\":" + num(c.threshold) +
           ",\"description\":" + json_string(c.description) + "}";
}

bool criterion_from_json(std::string_view json, Criterion& out, std::string* err) {
    std::string local;
    JValue root;
    JParser parser(json);
    if (!parser.parse(root, local)) {
        if (err != nullptr) *err = "rd-campaign:criterion:parse-error:" + local;
        return false;
    }
    if (!criterion_from_jvalue(root, out, local)) {
        if (err != nullptr) *err = local;
        return false;
    }
    return true;
}

bool campaign_criterion(const CampaignState& state, Criterion& out, std::string* err) {
    return criterion_from_json(state.criterion_json, out, err);
}

/* ==========================================================================
 * 4. Canonical campaign JSON
 * ========================================================================== */

std::string to_canonical_json(const CampaignState& s) {
    std::string o;
    o += "{\n";
    o += "  \"schema\": \"cyber.rd.campaign\",\n";
    o += "  \"version\": 1,\n";
    o += "  \"campaign_id\": " + json_string(s.campaign_id) + ",\n";
    o += "  \"target\": " + json_string(s.target) + ",\n";
    o += "  \"criterion\": " + (s.criterion_json.empty() ? std::string("null") : s.criterion_json) + ",\n";
    o += "  \"round\": " + std::to_string(s.round) + ",\n";
    o += "  \"max_rounds\": " + std::to_string(s.max_rounds) + ",\n";
    o += "  \"status\": " + json_string(s.status) + ",\n";
    o += "  \"best_config\": " + json_string(s.best_config) + ",\n";
    o += "  \"best_value\": " + num(s.best_value) + ",\n";
    o += "  \"ledger_sha256\": " + json_string(s.ledger_sha256) + ",\n";

    o += "  \"hypotheses\": [";
    for (std::size_t i = 0; i < s.hypotheses.size(); ++i) {
        const Hypothesis& h = s.hypotheses[i];
        if (i != 0) o += ",";
        o += "\n    {\"id\": " + json_string(h.id) +
             ", \"statement\": " + json_string(h.statement) +
             ", \"rationale\": " + json_string(h.rationale) +
             ", \"mechanism\": " + json_string(h.mechanism) +
             ", \"prior\": " + num(h.prior) + "}";
    }
    o += s.hypotheses.empty() ? "]" : "\n  ]";

    o += ",\n  \"experiments\": [";
    for (std::size_t i = 0; i < s.experiments.size(); ++i) {
        const Experiment& e = s.experiments[i];
        if (i != 0) o += ",";
        o += "\n    {\"id\": " + json_string(e.id) +
             ", \"hypothesis_id\": " + json_string(e.hypothesis_id) +
             ", \"control\": " + json_string(e.control) +
             ", \"configuration\": " + json_string(e.configuration) + "}";
    }
    o += s.experiments.empty() ? "]" : "\n  ]";

    o += ",\n  \"measurements\": [";
    for (std::size_t i = 0; i < s.measurements.size(); ++i) {
        const Measurement& m = s.measurements[i];
        if (i != 0) o += ",";
        o += "\n    {\"experiment_id\": " + json_string(m.experiment_id) +
             ", \"value\": " + num(m.value) +
             ", \"samples\": [";
        for (std::size_t k = 0; k < m.samples.size(); ++k) {
            if (k != 0) o += ", ";
            o += num(m.samples[k]);
        }
        o += "], \"unit\": " + json_string(m.unit) +
             ", \"valid\": " + (m.valid ? "true" : "false") +
             ", \"nodata_reason\": " + json_string(m.nodata_reason) + "}";
    }
    o += s.measurements.empty() ? "]" : "\n  ]";

    o += "\n}\n";
    return o;
}

bool parse_campaign(std::string_view json, CampaignState& out, std::string* err) {
    std::string local;
    JValue root;
    JParser parser(json);
    auto fail = [&](const std::string& reason) {
        if (err != nullptr) *err = reason;
        return false;
    };
    if (!parser.parse(root, local)) return fail("rd-campaign:parse-error:" + local);
    if (root.kind != JValue::Kind::Object) return fail("rd-campaign:type:root");

    std::string schema;
    if (!read_string(root, "schema", schema, true, local, "root")) return fail(local);
    if (schema != "cyber.rd.campaign") return fail("rd-campaign:schema-mismatch:" + schema);
    double version = 0.0;
    if (!read_double(root, "version", version, true, local, "root")) return fail(local);
    if (version != 1.0) return fail("rd-campaign:version-unsupported");

    CampaignState s;
    if (!read_string(root, "campaign_id", s.campaign_id, false, local, "root")) return fail(local);
    if (!read_string(root, "target", s.target, false, local, "root")) return fail(local);

    const JValue* crit = root.find("criterion");
    if (crit == nullptr) return fail("rd-campaign:missing:root.criterion");
    Criterion criterion;
    if (!criterion_from_jvalue(*crit, criterion, local)) return fail(local);
    s.criterion_json = criterion_to_json(criterion);

    if (!read_uint32(root, "round", s.round, false, local, "root")) return fail(local);
    if (!read_uint32(root, "max_rounds", s.max_rounds, false, local, "root")) return fail(local);
    if (!read_string(root, "status", s.status, false, local, "root")) return fail(local);
    if (s.status.empty()) s.status = "running";
    if (!read_string(root, "best_config", s.best_config, false, local, "root")) return fail(local);
    if (!read_double(root, "best_value", s.best_value, false, local, "root")) return fail(local);
    if (!read_string(root, "ledger_sha256", s.ledger_sha256, false, local, "root")) return fail(local);

    const JValue* hyps = root.find("hypotheses");
    if (hyps == nullptr) return fail("rd-campaign:missing:root.hypotheses");
    if (hyps->kind != JValue::Kind::Array) return fail("rd-campaign:type:root.hypotheses");
    for (std::size_t i = 0; i < hyps->arr.size(); ++i) {
        const JValue& jv = hyps->arr[i];
        const std::string ctx = "hypotheses[" + std::to_string(i) + "]";
        if (jv.kind != JValue::Kind::Object) return fail("rd-campaign:type:" + ctx);
        Hypothesis h;
        if (!read_string(jv, "id", h.id, true, local, ctx)) return fail(local);
        if (!read_string(jv, "mechanism", h.mechanism, true, local, ctx)) return fail(local);
        if (!read_string(jv, "statement", h.statement, false, local, ctx)) return fail(local);
        if (!read_string(jv, "rationale", h.rationale, false, local, ctx)) return fail(local);
        if (!read_double(jv, "prior", h.prior, false, local, ctx)) return fail(local);
        s.hypotheses.push_back(std::move(h));
    }

    const JValue* exps = root.find("experiments");
    if (exps != nullptr) {
        if (exps->kind != JValue::Kind::Array) return fail("rd-campaign:type:root.experiments");
        for (std::size_t i = 0; i < exps->arr.size(); ++i) {
            const JValue& jv = exps->arr[i];
            const std::string ctx = "experiments[" + std::to_string(i) + "]";
            if (jv.kind != JValue::Kind::Object) return fail("rd-campaign:type:" + ctx);
            Experiment e;
            if (!read_string(jv, "id", e.id, true, local, ctx)) return fail(local);
            if (!read_string(jv, "hypothesis_id", e.hypothesis_id, true, local, ctx)) return fail(local);
            if (!read_string(jv, "configuration", e.configuration, true, local, ctx)) return fail(local);
            if (!read_string(jv, "control", e.control, false, local, ctx)) return fail(local);
            if (e.control.empty()) e.control = "NODATA:no-control-declared";
            s.experiments.push_back(std::move(e));
        }
    }

    const JValue* meas = root.find("measurements");
    if (meas != nullptr) {
        if (meas->kind != JValue::Kind::Array) return fail("rd-campaign:type:root.measurements");
        for (std::size_t i = 0; i < meas->arr.size(); ++i) {
            const JValue& jv = meas->arr[i];
            const std::string ctx = "measurements[" + std::to_string(i) + "]";
            if (jv.kind != JValue::Kind::Object) return fail("rd-campaign:type:" + ctx);
            Measurement m;
            if (!read_string(jv, "experiment_id", m.experiment_id, true, local, ctx)) return fail(local);
            if (!read_double(jv, "value", m.value, false, local, ctx)) return fail(local);
            if (!read_string(jv, "unit", m.unit, false, local, ctx)) return fail(local);
            if (!read_bool(jv, "valid", m.valid, false, local, ctx)) return fail(local);
            if (!read_string(jv, "nodata_reason", m.nodata_reason, false, local, ctx)) return fail(local);
            const JValue* samples = jv.find("samples");
            if (samples != nullptr) {
                if (samples->kind != JValue::Kind::Array) return fail("rd-campaign:type:" + ctx + ".samples");
                for (const JValue& sample : samples->arr) {
                    if (sample.kind != JValue::Kind::Number || !std::isfinite(sample.number)) {
                        return fail("rd-campaign:type:" + ctx + ".samples[]");
                    }
                    m.samples.push_back(sample.number);
                }
            }
            s.measurements.push_back(std::move(m));
        }
    }

    out = std::move(s);
    return true;
}

bool load(const std::string& path, CampaignState* out, std::string* err) {
    if (out == nullptr) {
        if (err != nullptr) *err = "rd-campaign:null-out";
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err != nullptr) *err = "rd-campaign:open-failed:" + path;
        return false;
    }
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (data.size() > kMaxFileBytes) {
        if (err != nullptr) *err = "rd-campaign:file-too-large";
        return false;
    }
    CampaignState tmp;
    if (!parse_campaign(data, tmp, err)) return false;
    *out = std::move(tmp);
    return true;
}

bool save(const std::string& path, const CampaignState& state, std::string* err) {
    Criterion criterion;
    if (!criterion_from_json(state.criterion_json, criterion, err)) return false;
    auto reject = [&](const std::string& reason) {
        if (err != nullptr) *err = reason;
        return false;
    };
    if (!std::isfinite(state.best_value)) return reject("rd-campaign:non-finite:root.best_value");
    for (const Hypothesis& h : state.hypotheses) {
        if (!std::isfinite(h.prior)) return reject("rd-campaign:non-finite:hypothesis.prior");
    }
    for (const Measurement& m : state.measurements) {
        if (!std::isfinite(m.value)) return reject("rd-campaign:non-finite:measurement.value");
        for (const double sample : m.samples) {
            if (!std::isfinite(sample)) return reject("rd-campaign:non-finite:measurement.samples");
        }
    }

    CampaignState normalized = state;
    normalized.criterion_json = criterion_to_json(criterion);
    const std::string text = to_canonical_json(normalized);

    std::error_code ec;
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return reject("rd-campaign:write-failed:" + tmp);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        if (!out) return reject("rd-campaign:write-failed:" + tmp);
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::error_code ignored;
        std::filesystem::remove(tmp, ignored);
        return reject("rd-campaign:rename-failed:" + path);
    }
    return true;
}

/* ==========================================================================
 * 5. Mechanism ladder and proposal policy
 * ========================================================================== */

namespace {

struct Mechanism {
    std::string strategy;
    double      lo   = 0.0;
    double      hi   = 10.0;
    double      step = 1.0;
};

bool parse_double_token(std::string_view text, double& out) {
    const auto res = std::from_chars(text.data(), text.data() + text.size(), out);
    return res.ec == std::errc() && res.ptr == text.data() + text.size() && std::isfinite(out);
}

bool parse_mechanism(std::string_view text, Mechanism& out) {
    Mechanism m;
    bool first = true;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const std::size_t colon = text.find(':', pos);
        const std::string_view token =
            text.substr(pos, colon == std::string_view::npos ? std::string_view::npos : colon - pos);
        if (first) {
            m.strategy = std::string(token);
            first = false;
        } else if (!token.empty()) {
            const std::size_t eq = token.find('=');
            if (eq == std::string_view::npos) return false;
            const std::string_view key = token.substr(0, eq);
            const std::string_view value = token.substr(eq + 1);
            double parsed = 0.0;
            if (!parse_double_token(value, parsed)) return false;
            if (key == "lo") m.lo = parsed;
            else if (key == "hi") m.hi = parsed;
            else if (key == "step") m.step = parsed;
            else return false;
        }
        if (colon == std::string_view::npos) break;
        pos = colon + 1;
    }
    if (m.strategy != "grid" && m.strategy != "bisect") return false;
    if (!(m.hi > m.lo)) return false;
    if (m.strategy == "grid" && !(m.step > 0.0)) return false;
    out = std::move(m);
    return true;
}

std::string format_mechanism(const Mechanism& m) {
    if (m.strategy == "grid") {
        return "grid:lo=" + num(m.lo) + ":hi=" + num(m.hi) + ":step=" + num(m.step);
    }
    return "bisect:lo=" + num(m.lo) + ":hi=" + num(m.hi);
}

std::string mechanism_statement(const Mechanism& m) {
    if (m.strategy == "grid") {
        return "grid sweep step=" + num(m.step) + " over [" + num(m.lo) + "," + num(m.hi) +
               "] locates a parameter value satisfying the criterion";
    }
    return "bisection over [" + num(m.lo) + "," + num(m.hi) +
           "] assumes a monotone response and probes the midpoint of the best failing point and the upper bound";
}

double config_x(const std::string& configuration) {
    if (configuration.rfind("x=", 0) != 0) return std::nan("");
    double v = 0.0;
    const char* begin = configuration.data() + 2;
    const char* end = configuration.data() + configuration.size();
    const auto res = std::from_chars(begin, end, v);
    if (res.ec != std::errc() || res.ptr != end) return std::nan("");
    return v;
}

std::string config_of(double x) { return "x=" + num(x); }

std::vector<double> tried_x(const CampaignState& s, const Hypothesis& h) {
    std::vector<double> xs;
    for (const Experiment& e : s.experiments) {
        if (e.hypothesis_id != h.id) continue;
        const double x = config_x(e.configuration);
        if (std::isfinite(x)) xs.push_back(x);
    }
    return xs;
}

bool already_tried(const std::vector<double>& xs, double x) {
    for (const double v : xs) {
        if (std::abs(v - x) <= kTriedEpsilon) return true;
    }
    return false;
}

Experiment propose(const CampaignState& s, const Hypothesis& h) {
    Mechanism m;
    if (!parse_mechanism(h.mechanism, m)) return {};
    const std::vector<double> tried = tried_x(s, h);
    double x = std::nan("");
    if (m.strategy == "grid") {
        for (int k = 1; k < 1000000; ++k) {
            const double cand = m.lo + static_cast<double>(k) * m.step;
            if (cand > m.hi + kTriedEpsilon) break;
            if (!already_tried(tried, cand)) {
                x = cand;
                break;
            }
        }
    } else {
        double anchor = m.lo;
        for (const double t : tried) {
            if (t > anchor && t < m.hi) anchor = t;
        }
        if (m.hi - anchor > 1e-6) {
            const double cand = 0.5 * (anchor + m.hi);
            if (!already_tried(tried, cand)) x = cand;
        }
    }
    if (!std::isfinite(x)) return {};
    Experiment e;
    e.id = "E" + std::to_string(s.experiments.size() + 1);
    e.hypothesis_id = h.id;
    e.configuration = config_of(x);
    e.control = config_of(m.lo) + " (null parameter, matched procedure, no effect expected)";
    return e;
}

const Measurement* find_last_measurement(const CampaignState& s, std::string_view experiment_id) {
    const Measurement* found = nullptr;
    for (const Measurement& m : s.measurements) {
        if (m.experiment_id == experiment_id) found = &m;
    }
    return found;
}

const Experiment* find_experiment(const CampaignState& s, std::string_view id) {
    for (const Experiment& e : s.experiments) {
        if (e.id == id) return &e;
    }
    return nullptr;
}

double score(const Criterion& c, double v) {
    switch (c.kind) {
        case Criterion::Kind::BelowThreshold: return -v;
        case Criterion::Kind::AboveThreshold: return v;
        case Criterion::Kind::Equals: return -std::abs(v - c.threshold);
        case Criterion::Kind::IntervalClearOfZero: return std::abs(v);
        case Criterion::Kind::TestPasses: return v;
    }
    return v;
}

bool control_contends(const CampaignState& s, const Experiment& e, const Criterion& c) {
    const Measurement* cm = find_last_measurement(s, e.id + ".control");
    return cm != nullptr && cm->usable() && c.satisfied(cm->value, cm->samples);
}

/* The first usable treatment measurement that satisfies the criterion and is
 * not matched by a contending control. */
const Measurement* find_satisfying(const CampaignState& s, const Criterion& c) {
    for (const Measurement& m : s.measurements) {
        if (!m.usable() || !c.satisfied(m.value, m.samples)) continue;
        const Experiment* e = find_experiment(s, m.experiment_id);
        if (e == nullptr) continue; /* a control measurement is not a treatment */
        if (control_contends(s, *e, c)) continue;
        return &m;
    }
    return nullptr;
}

void update_best(CampaignState& s, const Criterion& c) {
    const Measurement* best = nullptr;
    double best_score = 0.0;
    for (const Measurement& m : s.measurements) {
        if (!m.usable()) continue;
        const double sc = score(c, m.value);
        if (best == nullptr || sc > best_score) {
            best = &m;
            best_score = sc;
        }
    }
    if (best == nullptr) return;
    s.best_value = best->value;
    const Experiment* e = find_experiment(s, best->experiment_id);
    s.best_config = e != nullptr ? e->configuration : std::string();
}

bool hypothesis_falsified(const CampaignState& s, const Hypothesis& h, const Criterion& c,
                          bool mechanism_exhausted, std::string& reason) {
    std::size_t exp_count = 0;
    std::size_t measured = 0;
    for (const Experiment& e : s.experiments) {
        if (e.hypothesis_id != h.id) continue;
        ++exp_count;
        const Measurement* treatment = find_last_measurement(s, e.id);
        if (treatment == nullptr) continue;
        ++measured;
        const Measurement* control = find_last_measurement(s, e.id + ".control");
        const bool treatment_ok = treatment->usable() && c.satisfied(treatment->value, treatment->samples);
        const bool control_ok =
            control != nullptr && control->usable() && c.satisfied(control->value, control->samples);
        if (treatment_ok && control_ok) {
            reason = "control-contends-effect-not-attributable:" + e.id;
            return true;
        }
        if (control_ok && !treatment_ok) {
            reason = "control-satisfies-treatment-does-not:" + e.id;
            return true;
        }
    }
    if (measured == 0) return false;
    if (measured >= kFalsifyAfterExperiments) {
        reason = "stopping-rule:no-satisfying-measurement-in-" + std::to_string(measured) + "-experiments";
        return true;
    }
    if (mechanism_exhausted && exp_count == measured) {
        reason = "mechanism-exhausted:" + h.mechanism;
        return true;
    }
    return false;
}

} // namespace

std::string next_mechanism(std::string_view mechanism) {
    Mechanism m;
    if (!parse_mechanism(mechanism, m)) return "";
    if (m.strategy == "grid") {
        if (m.step > 0.25 + kTriedEpsilon) {
            m.step = std::max(0.25, m.step / 2.0);
            return format_mechanism(m);
        }
        Mechanism b;
        b.strategy = "bisect";
        b.lo = m.lo;
        b.hi = m.hi;
        return format_mechanism(b);
    }
    return "";
}

/* ==========================================================================
 * 6. Driver
 * ========================================================================== */

StepResult step(CampaignState& s) {
    StepResult r;
    Criterion criterion;
    if (!campaign_criterion(s, criterion, nullptr)) {
        r.action = "conclude";
        r.done = true;
        r.reason = "NODATA:criterion-unparseable";
        return r;
    }
    if (s.status == "succeeded" || s.status == "falsified" || s.status == "budget-exhausted") {
        r.action = "conclude";
        r.done = true;
        r.reason = "terminal:" + s.status;
        return r;
    }
    if (s.hypotheses.empty()) {
        r.action = "conclude";
        r.done = true;
        r.reason = "NODATA:no-hypotheses";
        return r;
    }

    /* 1. Success requires a usable, satisfying measurement whose matched
     *    control does not also satisfy the criterion. */
    if (const Measurement* m = find_satisfying(s, criterion)) {
        const Experiment* e = find_experiment(s, m->experiment_id);
        s.status = "succeeded";
        s.best_config = e != nullptr ? e->configuration : std::string();
        s.best_value = m->value;
        s.ledger_sha256.clear();
        s.ledger_sha256 = core::sha256_hex(to_canonical_json(s));
        r.action = "conclude";
        r.done = true;
        r.reason = "criterion-satisfied:" + criterion.id + ":measured=" + num(m->value) +
                   ":receipt=" + s.ledger_sha256;
        return r;
    }

    /* 2. Track the best valid measurement seen so far (never a NODATA). */
    update_best(s, criterion);

    /* 3. Falsify the active hypothesis or propose its next experiment. */
    const Hypothesis active = s.hypotheses.back(); /* copy: push_back invalidates references */
    const Experiment next = propose(s, active);
    std::string falsification;
    if (hypothesis_falsified(s, active, criterion, next.id.empty(), falsification)) {
        const std::string mechanism = next_mechanism(active.mechanism);
        if (!mechanism.empty() && s.hypotheses.size() < kMaxHypotheses) {
            Mechanism parsed;
            parse_mechanism(mechanism, parsed);
            Hypothesis nh;
            nh.id = "H" + std::to_string(s.hypotheses.size() + 1);
            nh.mechanism = mechanism;
            nh.statement = mechanism_statement(parsed);
            nh.rationale = "falsified " + active.id + " (" + active.mechanism + "): " + falsification;
            nh.prior = std::max(0.05, active.prior * 0.5);
            s.hypotheses.push_back(nh);
            r.action = "analyze";
            r.next_hypothesis = nh;
            r.reason = falsification;
            r.analysis = active.id + " falsified (" + falsification + "); generated " + nh.id +
                         " with changed mechanism " + nh.mechanism;
            return r;
        }
        s.status = "falsified";
        r.action = "conclude";
        r.done = true;
        r.reason = mechanism.empty() ? "hypothesis-space-exhausted" : "hypothesis-limit";
        r.analysis = active.id + " falsified (" + falsification + ") and no further mechanism is available";
        return r;
    }

    /* 4. Budget is a typed stop, never a success or a falsification. */
    if (s.round >= s.max_rounds) {
        s.status = "budget-exhausted";
        r.action = "conclude";
        r.done = true;
        r.reason = "round-budget-exhausted:" + std::to_string(s.round) + "/" + std::to_string(s.max_rounds);
        return r;
    }

    if (next.id.empty()) {
        /* Mechanism exhausted with too few experiments to falsify: the
         * honest stop is the budget, not an invented success. */
        s.status = "budget-exhausted";
        r.action = "conclude";
        r.done = true;
        r.reason = "mechanism-exhausted-without-decision:" + active.mechanism;
        return r;
    }

    s.experiments.push_back(next);
    ++s.round;
    r.action = "propose";
    r.next_experiment = next;
    r.analysis = "round " + std::to_string(s.round) + ": propose " + next.id + " " +
                 next.configuration + " for " + active.id + " [" + active.mechanism + "]";
    return r;
}

} // namespace cyber::rd
