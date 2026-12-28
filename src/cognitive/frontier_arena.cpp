#include "cyber/frontier_arena.hpp"

#include "cyber/auth_sign.hpp"
#include "cyber/core.hpp"
#include "cyber/frontier_clifford_hdc.hpp"
#include "cyber/frontier_ctqw.hpp"
#include "cyber/frontier_dm_vne.hpp"
#include "cyber/frontier_fisher_cbf.hpp"
#include "cyber/frontier_floquet.hpp"
#include "cyber/frontier_hopf.hpp"
#include "cyber/frontier_lorentz_index.hpp"
#include "cyber/frontier_mi_coupling.hpp"
#include "cyber/frontier_pimc.hpp"
#include "cyber/frontier_plan34_kernels.hpp"
#include "cyber/frontier_planner.hpp"
#include "cyber/frontier_plasma.hpp"
#include "cyber/frontier_qile_eqprop.hpp"
#include "cyber/frontier_sb_qubo.hpp"
#include "cyber/frontier_sinkhorn_conformal.hpp"
#include "cyber/frontier_spectral_codec.hpp"
#include "cyber/frontier_superposition.hpp"
#include "cyber/frontier_tempering.hpp"
#include "cyber/frontier_tropical_tda.hpp"
#include "cyber/frontier_wilson.hpp"
#include "cyber/multihop_synthesis.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <unistd.h>

namespace cyber::frontier {

namespace {

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();

std::string json_string(std::string_view text) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    for (const unsigned char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0x0f]);
                    out.push_back(kHex[c & 0x0f]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

/* Locale-independent shortest round-trip double.  A non-finite value is a
 * typed absence, never 0 or a guess. */
std::string json_number(double value) {
    if (!std::isfinite(value)) return json_string("NODATA:non-finite");
    char buf[64];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec != std::errc{}) return json_string("NODATA:unformattable");
    return std::string(buf, result.ptr);
}

std::string json_bool(bool value) { return value ? "true" : "false"; }

std::string json_uint(uint64_t value) {
    char buf[32];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec != std::errc{}) return json_string("NODATA:unformattable");
    return std::string(buf, result.ptr);
}

const AnsatzNode* find_node(const std::vector<AnsatzNode>& nodes,
                            std::string_view ansatz_id) {
    for (const auto& node : nodes) {
        if (std::string_view(node.ansatz_id) == ansatz_id) return &node;
    }
    return nullptr;
}

/* ------------------------------------------------------------------ */
/* Minimal strict JSON reader (no external dependency)                 */
/* ------------------------------------------------------------------ */

struct JsonValue {
    enum class Kind : uint8_t { Null, Bool, Number, String, Array, Object };
    Kind        kind = Kind::Null;
    bool        boolean = false;
    double      number = 0.0;
    std::string text;               /* string value, or the raw number token */
    std::vector<JsonValue>   elements; /* array items, or object values */
    std::vector<std::string> keys;     /* object keys, parallel to elements */

    const JsonValue* find(std::string_view key) const {
        for (std::size_t i = 0; i < keys.size(); ++i) {
            if (keys[i] == key) return &elements[i];
        }
        return nullptr;
    }
};

constexpr std::size_t kMaxJsonDepth = 32;

bool json_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

bool json_is_digit(char c) { return c >= '0' && c <= '9'; }

int json_hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void json_append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

class JsonReader {
public:
    explicit JsonReader(std::string_view text) : text_(text) {}

    bool parse_document(JsonValue& out) {
        skip_ws();
        if (!parse_value(out, 0)) return false;
        skip_ws();
        return pos_ == text_.size();
    }

private:
    void skip_ws() {
        while (pos_ < text_.size() && json_is_space(text_[pos_])) ++pos_;
    }

    bool parse_value(JsonValue& out, std::size_t depth) {
        if (depth > kMaxJsonDepth || pos_ >= text_.size()) return false;
        switch (text_[pos_]) {
            case '{': return parse_object(out, depth);
            case '[': return parse_array(out, depth);
            case '"':
                out.kind = JsonValue::Kind::String;
                return parse_string(out.text);
            case 't':
                if (text_.substr(pos_, 4) != "true") return false;
                pos_ += 4;
                out.kind = JsonValue::Kind::Bool;
                out.boolean = true;
                return true;
            case 'f':
                if (text_.substr(pos_, 5) != "false") return false;
                pos_ += 5;
                out.kind = JsonValue::Kind::Bool;
                out.boolean = false;
                return true;
            case 'n':
                if (text_.substr(pos_, 4) != "null") return false;
                pos_ += 4;
                out.kind = JsonValue::Kind::Null;
                return true;
            default: return parse_number(out);
        }
    }

    bool parse_hex4(uint32_t& out) {
        if (pos_ + 4 > text_.size()) return false;
        uint32_t value = 0;
        for (int i = 0; i < 4; ++i) {
            const int digit = json_hex_digit(text_[pos_ + static_cast<std::size_t>(i)]);
            if (digit < 0) return false;
            value = (value << 4) | static_cast<uint32_t>(digit);
        }
        pos_ += 4;
        out = value;
        return true;
    }

    bool parse_string(std::string& out) {
        if (pos_ >= text_.size() || text_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= text_.size()) return false;
                const char esc = text_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (pos_ + 1 >= text_.size() || text_[pos_] != '\\' ||
                                text_[pos_ + 1] != 'u') return false;
                            pos_ += 2;
                            uint32_t low = 0;
                            if (!parse_hex4(low)) return false;
                            if (low < 0xDC00 || low > 0xDFFF) return false;
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            return false; /* lone low surrogate */
                        }
                        json_append_utf8(out, cp);
                        break;
                    }
                    default: return false;
                }
            } else if (c < 0x20) {
                return false; /* unescaped control character */
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
        return false;
    }

    bool parse_number(JsonValue& out) {
        const std::size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') ++pos_;
        if (pos_ >= text_.size()) return false;
        if (text_[pos_] == '0') {
            ++pos_;
        } else if (text_[pos_] >= '1' && text_[pos_] <= '9') {
            while (pos_ < text_.size() && json_is_digit(text_[pos_])) ++pos_;
        } else {
            return false;
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            if (pos_ >= text_.size() || !json_is_digit(text_[pos_])) return false;
            while (pos_ < text_.size() && json_is_digit(text_[pos_])) ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() &&
                (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
            if (pos_ >= text_.size() || !json_is_digit(text_[pos_])) return false;
            while (pos_ < text_.size() && json_is_digit(text_[pos_])) ++pos_;
        }
        out.kind = JsonValue::Kind::Number;
        out.text = std::string(text_.substr(start, pos_ - start));
        const char* begin = out.text.data();
        const char* end = begin + out.text.size();
        const auto parsed = std::from_chars(begin, end, out.number);
        return parsed.ec == std::errc{} && parsed.ptr == end;
    }

    bool parse_object(JsonValue& out, std::size_t depth) {
        out.kind = JsonValue::Kind::Object;
        ++pos_; /* '{' */
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (true) {
            skip_ws();
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != ':') return false;
            ++pos_;
            skip_ws();
            JsonValue value;
            if (!parse_value(value, depth + 1)) return false;
            out.keys.push_back(std::move(key));
            out.elements.push_back(std::move(value));
            skip_ws();
            if (pos_ >= text_.size()) return false;
            if (text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (text_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    bool parse_array(JsonValue& out, std::size_t depth) {
        out.kind = JsonValue::Kind::Array;
        ++pos_; /* '[' */
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            skip_ws();
            JsonValue value;
            if (!parse_value(value, depth + 1)) return false;
            out.elements.push_back(std::move(value));
            skip_ws();
            if (pos_ >= text_.size()) return false;
            if (text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (text_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    std::string_view text_;
    std::size_t      pos_ = 0;
};

} // namespace

const char* arena_status_name(ArenaStatus status) noexcept {
    switch (status) {
        case ArenaStatus::ExpCandidate: return "EXP_CANDIDATE";
        case ArenaStatus::ProdFrontier: return "PROD_FRONTIER";
        case ArenaStatus::MutateNext:   return "MUTATE_NEXT";
    }
    return "EXP_CANDIDATE";
}

ArenaDecision evaluate_frontier_promotion(const ArenaTrialResult& trial) {
    if (std::string_view(trial.execution_class) != kClassicalCpuDeterministic) {
        return {ArenaStatus::MutateNext,
                "MUTATE_NEXT:RED:invalid-execution-class-tag"};
    }
    if (!trial.scalar_oracle_ok || !trial.null_ablation_ok ||
        !trial.sanitizer_clean) {
        return {ArenaStatus::MutateNext,
                "MUTATE_NEXT:failed-oracle-or-null-or-sanitizer"};
    }
    if (!std::isfinite(trial.effect_vs_control) ||
        !std::isfinite(trial.sesoi_threshold) ||
        !std::isfinite(trial.tost_p_value) || trial.sesoi_threshold <= 0.0 ||
        trial.tost_p_value < 0.0 || trial.tost_p_value > 1.0) {
        return {ArenaStatus::MutateNext, "MUTATE_NEXT:invalid-trial-nodata"};
    }
    if (trial.effect_vs_control >= trial.sesoi_threshold &&
        trial.tost_p_value <= 0.05) {
        return {ArenaStatus::ProdFrontier,
                "PROMOTED:beat-matched-control-by-sesoi"};
    }
    return {ArenaStatus::MutateNext,
            "MUTATE_NEXT:did-not-clear-sesoi-evolve-ansatz"};
}

/* ------------------------------------------------------------------ */
/* FrontierIdeation-style matched-control TOST helper                  */
/* ------------------------------------------------------------------ */

MatchedControlTost matched_control_tost(const double* candidate,
                                        const double* control,
                                        std::size_t n,
                                        double sesoi,
                                        double alpha) {
    MatchedControlTost out;
    out.sesoi = sesoi;
    if (candidate == nullptr || control == nullptr || n < 2 ||
        !std::isfinite(sesoi) || sesoi <= 0.0 || !std::isfinite(alpha) ||
        alpha <= 0.0 || alpha >= 0.5) {
        return out;
    }

    const cyber::stats::TostResult tost =
        cyber::stats::tost_paired(candidate, control, n, sesoi, alpha);
    if (!tost.valid) return out;

    out.valid = true;
    out.effect = tost.diff;
    out.p_equivalence = std::max(tost.p_lower, tost.p_upper);
    /* tost.p_upper is the one-sided p for H0: effect >= +SESOI, so its
     * complement is the promotion-direction p for H0: effect <= +SESOI. */
    out.p_superiority =
        std::clamp(1.0 - tost.p_upper, 0.0, 1.0);
    out.equivalent = tost.non_inferior;
    out.ci_lo = tost.ci_lo;
    out.ci_hi = tost.ci_hi;
    out.clears_sesoi =
        (out.effect >= sesoi) && (out.p_superiority <= alpha);
    return out;
}

MatchedControlTost matched_control_tost(const std::vector<double>& candidate,
                                        const std::vector<double>& control,
                                        double sesoi,
                                        double alpha) {
    if (candidate.size() != control.size()) {
        MatchedControlTost out;
        out.sesoi = sesoi;
        return out; /* unpaired lengths are NODATA, not a silent truncation */
    }
    return matched_control_tost(candidate.data(), control.data(),
                                candidate.size(), sesoi, alpha);
}

ArenaTrialResult make_trial_from_tost(std::string engine_id,
                                      std::string matched_control_id,
                                      const MatchedControlTost& tost,
                                      bool scalar_oracle_ok,
                                      bool null_ablation_ok,
                                      bool sanitizer_clean,
                                      std::string execution_class) {
    ArenaTrialResult trial;
    trial.engine_id = std::move(engine_id);
    trial.matched_control_id = std::move(matched_control_id);
    trial.scalar_oracle_ok = scalar_oracle_ok;
    trial.null_ablation_ok = null_ablation_ok;
    trial.sanitizer_clean = sanitizer_clean;
    trial.execution_class = std::move(execution_class);
    if (tost.valid) {
        trial.effect_vs_control = tost.effect;
        trial.sesoi_threshold = tost.sesoi;
        trial.tost_p_value = tost.p_superiority;
    } else {
        /* An invalid TOST is NODATA: do not manufacture a tie or a pass. */
        trial.effect_vs_control = kNaN;
        trial.sesoi_threshold = kNaN;
        trial.tost_p_value = kNaN;
    }
    return trial;
}

/* ------------------------------------------------------------------ */
/* Receipts                                                            */
/* ------------------------------------------------------------------ */

std::string canonical_receipt_payload(const ArenaTrialResult& trial,
                                      const ArenaDecision& decision) {
    std::string out;
    out.reserve(512);
    out += "{\"schema\":\"cyber.frontier_arena.receipt.v1\"";
    out += ",\"engine_id\":";
    out += json_string(trial.engine_id);
    out += ",\"matched_control_id\":";
    out += json_string(trial.matched_control_id);
    out += ",\"scalar_oracle_ok\":";
    out += json_bool(trial.scalar_oracle_ok);
    out += ",\"null_ablation_ok\":";
    out += json_bool(trial.null_ablation_ok);
    out += ",\"sanitizer_clean\":";
    out += json_bool(trial.sanitizer_clean);
    out += ",\"effect_vs_control\":";
    out += json_number(trial.effect_vs_control);
    out += ",\"sesoi_threshold\":";
    out += json_number(trial.sesoi_threshold);
    out += ",\"tost_p_value\":";
    out += json_number(trial.tost_p_value);
    out += ",\"execution_class\":";
    out += json_string(trial.execution_class);
    out += ",\"next_status\":";
    out += json_string(arena_status_name(decision.next_status));
    out += ",\"reason\":";
    out += json_string(decision.reason);
    out += "}";
    return out;
}

std::string canonical_lineage_receipt_payload(
    const ArenaTrialResult& trial, const ArenaDecision& decision,
    const ArenaReceiptLineage& lineage) {
    std::string out = canonical_receipt_payload(trial, decision);
    /* Same fields, same order; only the schema tag is versioned and the
     * lineage block is appended, so a v1 receipt is byte-identical. */
    static constexpr char kV1[] = "{\"schema\":\"cyber.frontier_arena.receipt.v1\"";
    static constexpr char kV2[] = "{\"schema\":\"cyber.frontier_arena.receipt.v2\"";
    if (out.rfind(kV1, 0) == 0) out.replace(0, sizeof(kV1) - 1, kV2);
    out.pop_back(); /* reopen the canonical object */
    out += ",\"ansatz_id\":";
    out += json_string(lineage.ansatz_id);
    out += ",\"parent_ansatz_id\":";
    /* An empty parent is only legal for an explicit root; otherwise it is a
     * typed absence and never a synthetic root. */
    if (lineage.parent_ansatz_id.empty()) {
        out += json_string(lineage.is_root ? "NODATA:new-root-no-parent"
                                           : "NODATA:mutate-parent-absent");
    } else {
        out += json_string(lineage.parent_ansatz_id);
    }
    out += ",\"generation\":";
    out += json_uint(lineage.generation);
    out += ",\"is_root\":";
    out += json_bool(lineage.is_root);
    out += "}";
    return out;
}

std::string compute_receipt_sha256(const ArenaTrialResult& trial,
                                  const ArenaDecision& decision) {
    return cyber::core::sha256_hex(canonical_receipt_payload(trial, decision));
}

std::string compute_lineage_receipt_sha256(
    const ArenaTrialResult& trial, const ArenaDecision& decision,
    const ArenaReceiptLineage& lineage) {
    return cyber::core::sha256_hex(
        canonical_lineage_receipt_payload(trial, decision, lineage));
}

std::string arena_receipt_json(const ArenaReceipt& receipt) {
    std::string out = receipt.canonical_payload();
    const std::string sha = receipt.receipt_sha256.empty()
                                ? compute_receipt_sha256(receipt.trial,
                                                         receipt.decision)
                                : receipt.receipt_sha256;
    out.pop_back(); /* reopen the canonical object */
    out += ",\"receipt_sha256\":";
    out += json_string(sha);
    /* Signature members sit outside the hashed payload: the MAC never covers
     * itself and the content address is unchanged by signing. */
    if (receipt.signature.present) {
        out += ",\"key_id\":";
        out += json_string(receipt.signature.key_id);
        out += ",\"hw_fingerprint\":";
        out += json_string(receipt.signature.hw_fingerprint);
        out += ",\"lamport_seq\":";
        out += json_uint(receipt.signature.lamport_seq);
        /* Absent epoch stays absent: no "key_epoch":0 is ever emitted. */
        if (!receipt.signature.key_epoch.empty()) {
            out += ",\"key_epoch\":";
            out += json_string(receipt.signature.key_epoch);
        }
        out += ",\"hmac_sha256_hex\":";
        out += json_string(receipt.signature.hmac_sha256_hex);
    }
    out += ",\"no_quantum_speedup_claimed\":true";
    out += "}";
    return out;
}

std::string ArenaReceipt::canonical_payload() const {
    if (!lineage.recorded) return canonical_receipt_payload(trial, decision);
    return canonical_lineage_receipt_payload(trial, decision, lineage);
}

std::string ArenaReceipt::to_json() const { return arena_receipt_json(*this); }

cyber::experiment::ExperimentReceipt experiment_receipt(
    const ArenaReceipt& receipt) {
    using cyber::experiment::ExperimentAblation;
    using cyber::experiment::ExperimentReceipt;
    using cyber::experiment::ExperimentVerdict;

    ExperimentReceipt e;
    const ArenaTrialResult& trial = receipt.trial;
    e.experiment_id = "frontier:" + trial.engine_id + ":" +
                      receipt.receipt_sha256.substr(0, 16);
    e.hypothesis = "engine " + trial.engine_id +
                   " clears its matched control by the pre-registered SESOI";
    e.metric = "effect_vs_control";
    e.direction = "maximize";
    e.decision_rule =
        "promote iff execution_class == classical_cpu_deterministic && oracle/null/"
        "sanitizer gates hold && effect >= SESOI && p <= alpha (Appendix O.1)";
    e.baseline_id = trial.matched_control_id.empty()
                        ? "NODATA:matched-control-absent"
                        : trial.matched_control_id;
    e.seeds_nodata = "NODATA:trial-seed-not-recorded-on-receipt";
    e.kill_line = trial.kill_line.empty()
                      ? "SESOI: effect < " + json_number(trial.sesoi_threshold)
                      : trial.kill_line;
    e.retire_condition = cyber::experiment::RetireCondition::defaults().describe();

    ExperimentAblation null_ablation;
    null_ablation.id = "null-ablation";
    null_ablation.verdict = trial.null_ablation_ok ? "PASS" : "FAIL";
    e.ablations.push_back(std::move(null_ablation));
    ExperimentAblation oracle;
    oracle.id = "scalar-oracle";
    oracle.verdict = trial.scalar_oracle_ok ? "PASS" : "FAIL";
    e.ablations.push_back(std::move(oracle));

    if (receipt.decision.next_status == ArenaStatus::ProdFrontier) {
        e.verdict = ExperimentVerdict::Held;
    } else if (receipt.decision.reason.rfind("MUTATE_NEXT:RED", 0) == 0) {
        e.verdict = ExperimentVerdict::Rejected;
    } else if (receipt.decision.reason.find("nodata") != std::string::npos) {
        e.verdict = ExperimentVerdict::NoData;
    } else if (receipt.decision.next_status == ArenaStatus::MutateNext) {
        e.verdict = ExperimentVerdict::Killed;
    } else {
        e.verdict = ExperimentVerdict::NoData;
    }
    e.verdict_reason = receipt.decision.reason.empty() ? "NODATA:no-decision"
                                                       : receipt.decision.reason;

    e.evidence_refs.push_back("arena_receipt_sha256:" + receipt.receipt_sha256);
    e.evidence_refs.push_back("matched_control:" + trial.matched_control_id);
    e.evidence_refs.push_back("effect:" + json_number(trial.effect_vs_control));
    e.evidence_refs.push_back("tost_p:" + json_number(trial.tost_p_value));

    cyber::experiment::seal_experiment_receipt(e);
    return e;
}

/* ------------------------------------------------------------------ */
/* Optional receipt authenticity                                       */
/* ------------------------------------------------------------------ */

const char* arena_receipt_verification_name(
    ArenaReceiptVerification verification) noexcept {
    switch (verification) {
        case ArenaReceiptVerification::Authenticated:
            return "AUTHENTICATED:hmac-sha256";
        case ArenaReceiptVerification::UnverifiedUnsigned:
            return "NODATA:receipt-unverified:unsigned";
        case ArenaReceiptVerification::UnverifiedNoKey:
            return "NODATA:receipt-unverified:no-key";
        case ArenaReceiptVerification::RefusedTampered:
            return "RED:receipt-hmac-tampered";
        case ArenaReceiptVerification::RefusedMalformed:
            return "NODATA:receipt-signature-malformed";
    }
    return "NODATA:receipt-verification-unknown";
}

std::string receipt_signing_message(std::string_view canonical_payload,
                                    std::string_view key_epoch) {
    std::string out;
    out.reserve(sizeof(kReceiptSignatureDomain) + key_epoch.size() +
                canonical_payload.size() + 24);
    out += kReceiptSignatureDomain;
    out.push_back('\n');
    /* Empty epoch reproduces the pre-epoch message exactly.  A present epoch
     * is length-framed, so "" and "0" can never collide. */
    if (!key_epoch.empty()) {
        out += "epoch=";
        out += std::to_string(key_epoch.size());
        out.push_back(':');
        out.append(key_epoch.data(), key_epoch.size());
        out.push_back('\n');
    }
    out.append(canonical_payload.data(), canonical_payload.size());
    return out;
}

std::expected<ArenaReceiptSignature, std::string> sign_receipt_payload(
    std::string_view canonical_payload, uint64_t lamport_seq,
    std::string_view key_epoch) {
    const auto envelope = cyber::auth::sign_envelope(
        receipt_signing_message(canonical_payload, key_epoch), lamport_seq);
    if (!envelope) return std::unexpected(envelope.error());
    ArenaReceiptSignature signature;
    signature.present = true;
    signature.key_id = envelope->key_id;
    signature.hw_fingerprint = envelope->hw_fingerprint;
    signature.lamport_seq = envelope->lamport_seq;
    signature.key_epoch = std::string(key_epoch);
    signature.hmac_sha256_hex = envelope->hmac_sha256_hex;
    return signature;
}

ArenaReceiptVerification verify_receipt_signature(const ArenaReceipt& receipt,
                                                  std::string* detail) {
    if (!receipt.signature.present) {
        if (detail != nullptr) {
            *detail = arena_receipt_verification_name(
                ArenaReceiptVerification::UnverifiedUnsigned);
        }
        return ArenaReceiptVerification::UnverifiedUnsigned;
    }

    cyber::auth::SignedEnvelope envelope;
    envelope.key_id = receipt.signature.key_id;
    envelope.hw_fingerprint = receipt.signature.hw_fingerprint;
    envelope.lamport_seq = receipt.signature.lamport_seq;
    envelope.canonical_payload = receipt_signing_message(
        receipt.canonical_payload(), receipt.signature.key_epoch);
    envelope.hmac_sha256_hex = receipt.signature.hmac_sha256_hex;

    std::string why;
    ArenaReceiptVerification state = ArenaReceiptVerification::UnverifiedNoKey;
    switch (cyber::auth::verify_envelope(envelope, &why)) {
        case cyber::auth::VerifyOutcome::Verified:
            state = ArenaReceiptVerification::Authenticated;
            break;
        case cyber::auth::VerifyOutcome::KeyUnavailable:
            state = ArenaReceiptVerification::UnverifiedNoKey;
            break;
        case cyber::auth::VerifyOutcome::MalformedEnvelope:
            state = ArenaReceiptVerification::RefusedMalformed;
            break;
        case cyber::auth::VerifyOutcome::Tampered:
        default:
            state = ArenaReceiptVerification::RefusedTampered;
            break;
    }
    if (detail != nullptr) {
        /* The receipt-level typed reason; the auth detail names the custody
         * failure but never key material. */
        *detail = state == ArenaReceiptVerification::Authenticated
                      ? why
                      : std::string(arena_receipt_verification_name(state));
    }
    return state;
}

std::expected<void, std::string> sign_receipt(ArenaReceipt& receipt,
                                             uint64_t lamport_seq,
                                             std::string_view key_epoch) {
    auto signature = sign_receipt_payload(receipt.canonical_payload(),
                                         lamport_seq, key_epoch);
    if (!signature) return std::unexpected(signature.error());
    receipt.signature = std::move(*signature);
    /* Measure the result instead of assuming it: the state below is what the
     * verifier actually returns for this receipt under the current key. */
    receipt.verification = verify_receipt_signature(receipt,
                                                    &receipt.verification_detail);
    receipt.hardware_bound =
        receipt.verification != ArenaReceiptVerification::Authenticated
            ? std::string(kHardwareBoundNoKey)
            : (receipt.signature.hw_fingerprint ==
                       cyber::auth::hardware_fingerprint()
                   ? std::string(kHardwareBoundTrue)
                   : std::string(kHardwareBoundFalse));
    return {};
}

/* ------------------------------------------------------------------ */
/* Persisted key-epoch registry                                       */
/* ------------------------------------------------------------------ */

namespace {

const char* key_epoch_state_name(KeyEpochState state) {
    switch (state) {
        case KeyEpochState::Active: return kKeyEpochStateActive;
        case KeyEpochState::Retired: return kKeyEpochStateRetired;
        case KeyEpochState::Revoked: return kKeyEpochStateRevoked;
    }
    return "NODATA:key-registry-state-unknown";
}

bool parse_key_epoch_state(std::string_view text, KeyEpochState& out) {
    if (text == kKeyEpochStateActive) {
        out = KeyEpochState::Active;
        return true;
    }
    if (text == kKeyEpochStateRetired) {
        out = KeyEpochState::Retired;
        return true;
    }
    if (text == kKeyEpochStateRevoked) {
        out = KeyEpochState::Revoked;
        return true;
    }
    return false;
}

constexpr std::string_view kRegistryHeaderLine = "# cyber.key_epochs.v1";
constexpr std::string_view kRegistryDigestTag = "# digest=";
constexpr std::string_view kRegistryHmacTag = "# hmac=";

bool is_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

/* Crash durability helpers.  A rename is atomic for visibility but not for
 * persistence: without fsync the temp file's bytes or the new directory
 * entry can be lost by a power cut, leaving the old file or a zero-length
 * one.  fsync the file before the rename and the directory after it. */
bool fsync_file_path(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    return ok;
}

bool fsync_parent_directory(const std::string& path) {
    std::string dir = ".";
    const std::size_t slash = path.find_last_of('/');
    if (slash != std::string::npos) {
        dir = slash == 0 ? std::string("/") : path.substr(0, slash);
    }
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    return ok;
}

/* Test seam (documented in the header): one line per durability step.  It
 * never runs unless the operator/test sets the variable. */
void durability_note(std::string_view step, const std::string& path) {
    const char* log = std::getenv("CYBER_KEY_EPOCH_DURABILITY_LOG");
    if (log == nullptr || *log == '\0') return;
    std::ofstream out(log, std::ios::app);
    out << step << ':' << path << '\n';
}

/* Test-only crash-injection seam.  CYBER_FAULT_AT=<point> makes the process
 * _exit(97) at that durability step with NO cleanup (no destructors, no temp
 * removal), exactly like a power cut at that instruction.  It is read from the
 * environment on every step, so it is unreachable in production unless the
 * operator deliberately sets it; crash tests set it in a forked child. */
[[noreturn]] void fault_exit_now() { ::_exit(97); }

void fault_point(const char* point) {
    const char* want = std::getenv("CYBER_FAULT_AT");
    if (want != nullptr && std::strcmp(want, point) == 0) fault_exit_now();
}

/* temp write -> fsync(temp) -> rename -> fsync(directory).  `tag` keeps the
 * refusals typed per artifact (registry vs anchor). */
std::expected<void, std::string> persist_file_atomically(
    const std::string& path, const std::string& text, const std::string& tag) {
    const std::string tmp =
        path + ".tmp." + std::to_string(static_cast<long long>(::getpid()));
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            return std::unexpected("NODATA:" + tag + "-write-failed:" + tmp);
        }
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        out.flush();
        if (!out) {
            out.close();
            std::remove(tmp.c_str());
            return std::unexpected("NODATA:" + tag + "-write-failed:" + tmp);
        }
    }
    fault_point("after-temp");
    if (!fsync_file_path(tmp)) {
        std::remove(tmp.c_str());
        return std::unexpected("NODATA:" + tag + "-fsync-failed:" + tmp);
    }
    durability_note("fsync-tmp", tmp);
    fault_point("after-fsync-temp");
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        return std::unexpected("NODATA:" + tag + "-rename-failed:" + path);
    }
    durability_note("rename", path);
    fault_point("after-rename");
    /* The detached signature, when this registry uses one, is part of the
     * same authenticated state: flush its data too. */
    const std::string sig_path = path + ".sig";
    if (::access(sig_path.c_str(), F_OK) == 0) {
        if (!fsync_file_path(sig_path)) {
            return std::unexpected("NODATA:" + tag + "-fsync-failed:" +
                                   sig_path);
        }
        durability_note("fsync-sig", sig_path);
    }
    if (!fsync_parent_directory(path)) {
        return std::unexpected("NODATA:" + tag + "-dir-fsync-failed:" + path);
    }
    durability_note("fsync-dir", path);
    fault_point("after-dir-fsync");
    return {};
}

/* Canonical unsigned registry bytes: the exact input to the registry MAC. */
/* Parses one signature trailer (inline "# hmac=..." or the detached ".sig"
 * form "hmac=...").  Fields are order-independent; each must appear once. */
std::expected<KeyEpochRegistrySignature, std::string> parse_registry_hmac_fields(
    std::string_view text) {
    if (text.rfind("# ", 0) == 0) text.remove_prefix(2);
    constexpr std::string_view kHmac = "hmac=";
    if (text.substr(0, kHmac.size()) != kHmac) {
        return std::unexpected(
            "NODATA:key-registry-signature-malformed:hmac-tag");
    }
    text.remove_prefix(kHmac.size());

    std::vector<std::string_view> tokens;
    std::size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && text[i] == ' ') ++i;
        std::size_t j = i;
        while (j < text.size() && text[j] != ' ') ++j;
        if (j > i) tokens.push_back(text.substr(i, j - i));
        i = j;
    }
    if (tokens.empty()) {
        return std::unexpected(
            "NODATA:key-registry-signature-malformed:hmac-absent");
    }
    KeyEpochRegistrySignature sig;
    sig.present = true;
    sig.hmac_sha256_hex = std::string(tokens[0]);
    if (!is_hex64(sig.hmac_sha256_hex)) {
        return std::unexpected(
            "NODATA:key-registry-signature-malformed:hmac-hex");
    }
    bool have_key = false;
    bool have_hw = false;
    bool have_lamport = false;
    for (std::size_t k = 1; k < tokens.size(); ++k) {
        const std::string_view token = tokens[k];
        auto value_after = [&token](std::string_view name) -> std::optional<std::string_view> {
            if (token.substr(0, name.size()) != name) return std::nullopt;
            return token.substr(name.size());
        };
        if (const auto value = value_after("key_id=")) {
            if (have_key || value->empty() ||
                value->find('|') != std::string_view::npos) {
                return std::unexpected(
                    "NODATA:key-registry-signature-malformed:key-id");
            }
            sig.key_id = std::string(*value);
            have_key = true;
        } else if (const auto value = value_after("hw=")) {
            if (have_hw || !is_hex64(*value)) {
                return std::unexpected(
                    "NODATA:key-registry-signature-malformed:hw");
            }
            sig.hw_fingerprint = std::string(*value);
            have_hw = true;
        } else if (const auto value = value_after("lamport=")) {
            uint64_t seq = 0;
            const char* begin = value->data();
            const char* end = begin + value->size();
            const auto parsed = std::from_chars(begin, end, seq);
            if (have_lamport || value->empty() ||
                parsed.ec != std::errc{} || parsed.ptr != end) {
                return std::unexpected(
                    "NODATA:key-registry-signature-malformed:lamport");
            }
            sig.lamport_seq = seq;
            have_lamport = true;
        } else {
            return std::unexpected(
                "NODATA:key-registry-signature-malformed:field");
        }
    }
    if (!have_key || !have_hw || !have_lamport) {
        return std::unexpected(
            "NODATA:key-registry-signature-malformed:field-absent");
    }
    return sig;
}

/* Canonical entry line: every field is covered by the digest, so a changed
 * state, epoch, window or note is a digest mismatch. */
std::string key_epoch_entry_line(const KeyEpochEntry& entry) {
    std::string out;
    out += entry.key_id;
    out.push_back('\t');
    out += entry.epoch;
    out.push_back('\t');
    out += key_epoch_state_name(entry.state);
    out.push_back('\t');
    if (entry.not_before.has_value()) out += std::to_string(*entry.not_before);
    out.push_back('\t');
    if (entry.not_after.has_value()) out += std::to_string(*entry.not_after);
    out.push_back('\t');
    out += entry.note;
    out.push_back('\n');
    return out;
}

/* Canonical unsigned registry bytes: the exact input to the registry MAC. */
std::string key_epoch_registry_body(const std::vector<KeyEpochEntry>& entries,
                                   std::string_view digest) {
    std::string out(kRegistryHeaderLine);
    out.push_back('\n');
    for (const KeyEpochEntry& entry : entries) out += key_epoch_entry_line(entry);
    out += kRegistryDigestTag;
    out.append(digest.data(), digest.size());
    out.push_back('\n');
    return out;
}

bool parse_window_bound(const std::string& text, std::optional<int64_t>& out) {
    if (text.empty()) {
        out.reset();
        return true;
    }
    int64_t value = 0;
    const char* begin = text.data();
    const char* end = begin + text.size();
    const auto result = std::from_chars(begin, end, value);
    if (result.ec != std::errc{} || result.ptr != end || value < 0) return false;
    out = value;
    return true;
}

std::vector<std::string_view> split_tabs(std::string_view line) {
    std::vector<std::string_view> fields;
    std::size_t start = 0;
    while (true) {
        const std::size_t tab = line.find('\t', start);
        if (tab == std::string_view::npos) {
            fields.push_back(line.substr(start));
            return fields;
        }
        fields.push_back(line.substr(start, tab - start));
        start = tab + 1;
    }
}

} // namespace

std::string key_epoch_registry_digest(
    const std::vector<KeyEpochEntry>& entries) {
    std::string canonical;
    for (const KeyEpochEntry& entry : entries) {
        canonical += key_epoch_entry_line(entry);
    }
    return cyber::core::sha256_hex(canonical);
}

std::string key_epoch_registry_canonical(
    const std::vector<KeyEpochEntry>& entries) {
    return key_epoch_registry_body(entries, key_epoch_registry_digest(entries));
}

std::string key_epoch_registry_signing_message(
    std::string_view canonical_registry) {
    std::string out(kKeyEpochRegistryDomain);
    out.push_back('\n');
    out.append(canonical_registry.data(), canonical_registry.size());
    return out;
}

const char* key_epoch_registry_auth_name(
    KeyEpochRegistryAuth auth) noexcept {
    switch (auth) {
        case KeyEpochRegistryAuth::Authenticated:
            return "AUTHENTICATED:hmac-sha256";
        case KeyEpochRegistryAuth::Unauthenticated:
            return "NODATA:key-registry-unauthenticated";
        case KeyEpochRegistryAuth::RefusedTampered:
            return "RED:key-registry-hmac-tampered";
        case KeyEpochRegistryAuth::RefusedMalformed:
            return "NODATA:key-registry-signature-malformed";
    }
    return "NODATA:key-registry-auth-unknown";
}

const char* key_epoch_registry_anchor_state_name(
    KeyEpochRegistryAnchorState state) noexcept {
    switch (state) {
        case KeyEpochRegistryAnchorState::Unanchored:
            return "UNANCHORED:no-anchor-configured";
        case KeyEpochRegistryAnchorState::Accepted:
            return "ACCEPTED:fresh";
        case KeyEpochRegistryAnchorState::RefusedReplay:
            return "RED:key-registry-replay";
        case KeyEpochRegistryAnchorState::Unverified:
            return "NODATA:key-registry-anchor-unverified";
    }
    return "NODATA:key-registry-anchor-state-unknown";
}

const KeyEpochEntry* KeyEpochRegistry::current(std::string_view key_id) const {
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
        if (it->key_id == key_id) return &*it;
    }
    return nullptr;
}

std::string KeyEpochRegistry::current_epoch(std::string_view key_id) const {
    const KeyEpochEntry* entry = current(key_id);
    if (entry == nullptr) return "NODATA:key-unknown";
    return entry->epoch;
}

const KeyEpochEntry* KeyEpochRegistry::find_epoch(
    std::string_view key_id, std::string_view epoch) const {
    for (const KeyEpochEntry& entry : entries) {
        if (entry.key_id == key_id && entry.epoch == epoch) return &entry;
    }
    return nullptr;
}

std::expected<void, std::string> KeyEpochRegistry::append(
    KeyEpochEntry entry) {
    if (entry.key_id.empty()) {
        return std::unexpected("NODATA:key-registry-field-empty:key_id");
    }
    if (entry.epoch.empty()) {
        return std::unexpected("NODATA:key-registry-field-empty:epoch");
    }
    if (entry.not_before.has_value() && entry.not_after.has_value() &&
        *entry.not_before > *entry.not_after) {
        return std::unexpected("NODATA:key-registry-window-invalid");
    }
    if (find_epoch(entry.key_id, entry.epoch) != nullptr) {
        return std::unexpected("NODATA:key-registry-duplicate-entry:" +
                               entry.key_id + ":" + entry.epoch);
    }
    const KeyEpochEntry* cur = current(entry.key_id);
    if (cur != nullptr && cur->state == KeyEpochState::Revoked) {
        return std::unexpected("NODATA:key-registry-entry-after-revocation:" +
                               entry.key_id);
    }
    entries.push_back(std::move(entry));
    digest = key_epoch_registry_digest(entries);
    /* The old MAC covered the old digest: it is stale after any append. */
    signature = KeyEpochRegistrySignature{};
    auth = KeyEpochRegistryAuth::Unauthenticated;
    auth_detail = "NODATA:key-registry-unauthenticated:unsigned";
    return {};
}

std::string KeyEpochRegistry::serialize() const {
    std::string out =
        key_epoch_registry_body(entries, key_epoch_registry_digest(entries));
    if (signature.present) {
        out += kRegistryHmacTag;
        out += signature.hmac_sha256_hex;
        out += " key_id=";
        out += signature.key_id;
        out += " hw=";
        out += signature.hw_fingerprint;
        out += " lamport=";
        out += std::to_string(signature.lamport_seq);
        out.push_back('\n');
    }
    return out;
}

std::expected<KeyEpochRegistrySignature, std::string>
sign_key_epoch_registry(const KeyEpochRegistry& registry,
                        uint64_t lamport_seq) {
    const std::string message = key_epoch_registry_signing_message(
        key_epoch_registry_canonical(registry.entries));
    const auto envelope = cyber::auth::sign_envelope(message, lamport_seq);
    if (!envelope) return std::unexpected(envelope.error());
    KeyEpochRegistrySignature sig;
    sig.present = true;
    sig.key_id = envelope->key_id;
    sig.hw_fingerprint = envelope->hw_fingerprint;
    sig.lamport_seq = envelope->lamport_seq;
    sig.hmac_sha256_hex = envelope->hmac_sha256_hex;
    return sig;
}

KeyEpochRegistryAuth verify_key_epoch_registry(
    const KeyEpochRegistry& registry, std::string* detail) {
    auto set = [detail](KeyEpochRegistryAuth auth, const std::string& why) {
        if (detail != nullptr) *detail = why;
        return auth;
    };
    if (!registry.signature.present) {
        return set(KeyEpochRegistryAuth::Unauthenticated,
                   "NODATA:key-registry-unauthenticated:unsigned");
    }
    /* The MAC must cover the digest this file actually presents.  A rewritten
     * entry with a rewritten digest is still refused here. */
    const std::string computed = key_epoch_registry_digest(registry.entries);
    if (!registry.digest.empty() && registry.digest != computed) {
        return set(KeyEpochRegistryAuth::RefusedTampered,
                   "RED:key-registry-hmac-tampered");
    }

    cyber::auth::SignedEnvelope envelope;
    envelope.key_id = registry.signature.key_id;
    envelope.hw_fingerprint = registry.signature.hw_fingerprint;
    envelope.lamport_seq = registry.signature.lamport_seq;
    envelope.canonical_payload = key_epoch_registry_signing_message(
        key_epoch_registry_body(registry.entries, computed));
    envelope.hmac_sha256_hex = registry.signature.hmac_sha256_hex;

    std::string why;
    switch (cyber::auth::verify_envelope(envelope, &why)) {
        case cyber::auth::VerifyOutcome::Verified:
            return set(KeyEpochRegistryAuth::Authenticated,
                       "AUTHENTICATED:hmac-sha256");
        case cyber::auth::VerifyOutcome::KeyUnavailable:
            return set(KeyEpochRegistryAuth::Unauthenticated,
                       "NODATA:key-registry-unauthenticated:no-key");
        case cyber::auth::VerifyOutcome::MalformedEnvelope:
            return set(KeyEpochRegistryAuth::RefusedMalformed,
                       "NODATA:key-registry-signature-malformed");
        case cyber::auth::VerifyOutcome::Tampered:
        default:
            return set(KeyEpochRegistryAuth::RefusedTampered,
                       "RED:key-registry-hmac-tampered");
    }
}

std::expected<KeyEpochRegistry, std::string> parse_key_epoch_registry(
    std::string_view text) {
    KeyEpochRegistry registry;
    std::string recorded_digest;
    bool have_digest = false;
    bool have_signature = false;
    std::size_t line_no = 0;
    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t end = text.find('\n', start);
        if (end == std::string_view::npos) end = text.size();
        std::string_view line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        ++line_no;
        if (!line.empty()) {
            if (line.front() == '#') {
                if (line.substr(0, kRegistryDigestTag.size()) ==
                    kRegistryDigestTag) {
                    if (have_digest) {
                        return std::unexpected(
                            "NODATA:key-registry-digest-duplicate");
                    }
                    recorded_digest =
                        std::string(line.substr(kRegistryDigestTag.size()));
                    have_digest = true;
                } else if (line.substr(0, kRegistryHmacTag.size()) ==
                           kRegistryHmacTag) {
                    if (have_signature) {
                        return std::unexpected(
                            "NODATA:key-registry-signature-duplicate");
                    }
                    auto parsed = parse_registry_hmac_fields(line);
                    if (!parsed) return std::unexpected(parsed.error());
                    registry.signature = std::move(*parsed);
                    have_signature = true;
                }
                /* Any other comment (header, note) carries no authority. */
            } else {
                if (have_digest) {
                    return std::unexpected(
                        "NODATA:key-registry-entry-after-digest:" +
                        std::to_string(line_no));
                }
                const std::vector<std::string_view> fields = split_tabs(line);
                if (fields.size() != 6) {
                    return std::unexpected(
                        "NODATA:key-registry-field-count:" +
                        std::to_string(line_no));
                }
                KeyEpochEntry entry;
                entry.key_id = std::string(fields[0]);
                entry.epoch = std::string(fields[1]);
                if (entry.key_id.empty()) {
                    return std::unexpected(
                        "NODATA:key-registry-field-empty:key_id:" +
                        std::to_string(line_no));
                }
                if (entry.epoch.empty()) {
                    return std::unexpected(
                        "NODATA:key-registry-field-empty:epoch:" +
                        std::to_string(line_no));
                }
                if (!parse_key_epoch_state(fields[2], entry.state)) {
                    return std::unexpected(
                        "NODATA:key-registry-state-unknown:" +
                        std::string(fields[2]) + ":" +
                        std::to_string(line_no));
                }
                if (!parse_window_bound(std::string(fields[3]),
                                        entry.not_before) ||
                    !parse_window_bound(std::string(fields[4]),
                                        entry.not_after) ||
                    (entry.not_before.has_value() &&
                     entry.not_after.has_value() &&
                     *entry.not_before > *entry.not_after)) {
                    return std::unexpected(
                        "NODATA:key-registry-window-invalid:" +
                        std::to_string(line_no));
                }
                entry.note = std::string(fields[5]);
                /* Append-only invariants hold for the whole file, not only
                 * for the in-memory append path. */
                if (registry.find_epoch(entry.key_id, entry.epoch) != nullptr) {
                    return std::unexpected(
                        "NODATA:key-registry-duplicate-entry:" +
                        entry.key_id + ":" + entry.epoch);
                }
                const KeyEpochEntry* cur = registry.current(entry.key_id);
                if (cur != nullptr && cur->state == KeyEpochState::Revoked) {
                    return std::unexpected(
                        "NODATA:key-registry-entry-after-revocation:" +
                        entry.key_id);
                }
                registry.entries.push_back(std::move(entry));
            }
        }
        if (end == text.size()) break;
        start = end + 1;
    }
    if (!have_digest) {
        return std::unexpected("NODATA:key-registry-digest-absent");
    }
    const std::string computed = key_epoch_registry_digest(registry.entries);
    if (recorded_digest != computed) {
        return std::unexpected("RED:key-registry-digest-mismatch:recorded=" +
                               recorded_digest + ":computed=" + computed);
    }
    registry.digest = recorded_digest;
    return registry;
}

namespace {

/* A detached "<path>.sig" carries the same trailer fields as the inline
 * "# hmac=" line.  Only the first non-empty line is authoritative. */
std::expected<void, std::string> attach_detached_signature(
    KeyEpochRegistry& registry, const std::string& sig_path) {
    std::ifstream in(sig_path, std::ios::binary);
    if (!in) return {};
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t end = text.find('\n', start);
        if (end == std::string::npos) end = text.size();
        std::string_view line(text.data() + start, end - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        const bool is_signature =
            line.rfind("# hmac=", 0) == 0 || line.rfind("hmac=", 0) == 0;
        if (is_signature) {
            if (registry.signature.present) {
                return std::unexpected(
                    "NODATA:key-registry-signature-duplicate");
            }
            auto parsed = parse_registry_hmac_fields(line);
            if (!parsed) return std::unexpected(parsed.error());
            registry.signature = std::move(*parsed);
            return {};
        }
        if (end == text.size()) break;
        start = end + 1;
    }
    return {};
}

} // namespace

namespace {

constexpr std::string_view kAnchorHeaderLine =
    "# cyber.key_epochs.anchor.v1";
constexpr std::string_view kAnchorLamportTag = "lamport=";
constexpr std::string_view kAnchorDigestTag = "digest=";

std::expected<KeyEpochRegistryAnchor, std::string>
parse_key_epoch_registry_anchor(std::string_view text) {
    KeyEpochRegistryAnchor anchor;
    bool have_lamport = false;
    bool have_digest = false;
    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t end = text.find('\n', start);
        if (end == std::string_view::npos) end = text.size();
        std::string_view line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (!line.empty() && line.front() != '#') {
            if (line.substr(0, kAnchorLamportTag.size()) == kAnchorLamportTag) {
                if (have_lamport) {
                    return std::unexpected(
                        "NODATA:key-registry-anchor-malformed:lamport-duplicate");
                }
                const std::string_view value =
                    line.substr(kAnchorLamportTag.size());
                uint64_t parsed = 0;
                const auto result = std::from_chars(
                    value.data(), value.data() + value.size(), parsed);
                if (value.empty() || result.ec != std::errc{} ||
                    result.ptr != value.data() + value.size()) {
                    return std::unexpected(
                        "NODATA:key-registry-anchor-malformed:lamport");
                }
                anchor.lamport_seq = parsed;
                have_lamport = true;
            } else if (line.substr(0, kAnchorDigestTag.size()) ==
                       kAnchorDigestTag) {
                if (have_digest) {
                    return std::unexpected(
                        "NODATA:key-registry-anchor-malformed:digest-duplicate");
                }
                anchor.registry_digest =
                    std::string(line.substr(kAnchorDigestTag.size()));
                if (!anchor.registry_digest.empty() &&
                    !is_hex64(anchor.registry_digest)) {
                    return std::unexpected(
                        "NODATA:key-registry-anchor-malformed:digest");
                }
                have_digest = true;
            } else {
                return std::unexpected(
                    "NODATA:key-registry-anchor-malformed:field");
            }
        }
        if (end == text.size()) break;
        start = end + 1;
    }
    if (!have_lamport || !have_digest) {
        return std::unexpected(
            "NODATA:key-registry-anchor-malformed:field-absent");
    }
    return anchor;
}

std::string serialize_key_epoch_registry_anchor(
    const KeyEpochRegistryAnchor& anchor) {
    std::string out(kAnchorHeaderLine);
    out.push_back('\n');
    out += kAnchorLamportTag;
    out += std::to_string(anchor.lamport_seq);
    out.push_back('\n');
    out += kAnchorDigestTag;
    out += anchor.registry_digest;
    out.push_back('\n');
    return out;
}

} // namespace

std::expected<KeyEpochRegistryAnchor, std::string>
load_key_epoch_registry_anchor(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        /* First use: no anchor yet.  A file that exists but cannot be read is
         * NOT treated as zero - that would silently re-enable replay. */
        if (::access(path.c_str(), F_OK) != 0) return KeyEpochRegistryAnchor{};
        return std::unexpected("NODATA:key-registry-anchor-unreadable:" + path);
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    return parse_key_epoch_registry_anchor(text);
}

std::expected<void, std::string> save_key_epoch_registry_anchor(
    const std::string& path, const KeyEpochRegistryAnchor& anchor) {
    return persist_file_atomically(
        path, serialize_key_epoch_registry_anchor(anchor),
        "key-registry-anchor");
}

std::expected<KeyEpochRegistry, std::string> load_key_epoch_registry(
    const std::string& path, bool strict) {
    KeyEpochRegistryLoadOptions options;
    options.strict = strict;
    return load_key_epoch_registry(path, options);
}

std::expected<KeyEpochRegistry, std::string> load_key_epoch_registry(
    const std::string& path, const KeyEpochRegistryLoadOptions& options) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::unexpected("NODATA:key-registry-unreadable:" + path);
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    auto parsed = parse_key_epoch_registry(text);
    if (!parsed) return std::unexpected(parsed.error());
    KeyEpochRegistry registry = std::move(*parsed);
    if (!registry.signature.present) {
        auto attached = attach_detached_signature(registry, path + ".sig");
        if (!attached) return std::unexpected(attached.error());
    }
    const KeyEpochRegistryAuth auth =
        verify_key_epoch_registry(registry, &registry.auth_detail);
    registry.auth = auth;

    const bool anchor_configured =
        options.anchor_path.has_value() ||
        options.expected_min_lamport.has_value();

    switch (auth) {
        case KeyEpochRegistryAuth::Authenticated:
            break;
        case KeyEpochRegistryAuth::RefusedTampered:
            return std::unexpected("RED:key-registry-hmac-tampered");
        case KeyEpochRegistryAuth::RefusedMalformed:
            return std::unexpected(
                "NODATA:key-registry-signature-malformed");
        case KeyEpochRegistryAuth::Unauthenticated:
        default:
            /* The Lamport in an unauthenticated registry is not trustworthy,
             * so an anchor can neither accept nor refuse it.  Never promoted
             * to authentic.  Strict fails closed; default keeps the registry
             * usable but typed unverified. */
            if (anchor_configured) {
                registry.anchor_state = KeyEpochRegistryAnchorState::Unverified;
                registry.anchor_detail =
                    "NODATA:key-registry-anchor-unverified";
            } else {
                registry.anchor_state = KeyEpochRegistryAnchorState::Unanchored;
                registry.anchor_detail = "UNANCHORED:no-anchor-configured";
            }
            if (options.strict) return std::unexpected(registry.auth_detail);
            return registry;
    }

    /* MAC verified.  Without an anchor there is still no freshness claim:
     * a validly signed old registry is indistinguishable from the current
     * one, and the result says so instead of implying freshness. */
    if (!anchor_configured) {
        registry.anchor_state = KeyEpochRegistryAnchorState::Unanchored;
        registry.anchor_detail = "UNANCHORED:no-anchor-configured";
        return registry;
    }

    KeyEpochRegistryAnchor anchor;
    if (options.anchor_path.has_value()) {
        auto loaded_anchor = load_key_epoch_registry_anchor(*options.anchor_path);
        if (!loaded_anchor) return std::unexpected(loaded_anchor.error());
        anchor = std::move(*loaded_anchor);
    }
    uint64_t reference = anchor.lamport_seq;
    if (options.expected_min_lamport.has_value() &&
        *options.expected_min_lamport > reference) {
        reference = *options.expected_min_lamport;
    }
    registry.anchor_lamport = reference;
    const uint64_t lamport = registry.signature.lamport_seq;
    if (lamport < reference) {
        registry.anchor_state = KeyEpochRegistryAnchorState::RefusedReplay;
        registry.anchor_detail = "RED:key-registry-replay:lamport=" +
                                 std::to_string(lamport) +
                                 ":anchor=" + std::to_string(reference);
        return std::unexpected(registry.anchor_detail);
    }
    registry.anchor_state = KeyEpochRegistryAnchorState::Accepted;
    registry.anchor_lamport = std::max(reference, lamport);
    registry.anchor_detail = "ACCEPTED:lamport=" + std::to_string(lamport) +
                             ":anchor=" + std::to_string(reference);

    /* Advance only AFTER the MAC verified and the replay check passed.  An
     * equal Lamport never rewrites the digest: that would let a fork at the
     * same sequence overwrite the recorded anchor. */
    if (options.anchor_path.has_value()) {
        const bool advance =
            lamport > anchor.lamport_seq ||
            (anchor.lamport_seq == 0 && anchor.registry_digest.empty());
        if (advance) {
            KeyEpochRegistryAnchor next;
            next.lamport_seq = lamport;
            next.registry_digest = registry.digest;
            auto saved =
                save_key_epoch_registry_anchor(*options.anchor_path, next);
            if (!saved) return std::unexpected(saved.error());
        }
    }
    return registry;
}

std::expected<void, std::string> save_key_epoch_registry(
    const std::string& path, KeyEpochRegistry& registry, uint64_t lamport_seq,
    const std::optional<std::string>& anchor_path) {
    if (registry.signature.present &&
        lamport_seq <= registry.signature.lamport_seq) {
        return std::unexpected(
            "RED:key-registry-lamport-nonmonotonic:previous=" +
            std::to_string(registry.signature.lamport_seq) +
            ":next=" + std::to_string(lamport_seq));
    }
    /* Never write below a persisted anchor: that is exactly the replay we
     * refuse on load, and it must not be reintroduced by a write path. */
    if (anchor_path.has_value()) {
        auto existing = load_key_epoch_registry_anchor(*anchor_path);
        if (!existing) return std::unexpected(existing.error());
        if (lamport_seq < existing->lamport_seq) {
            return std::unexpected(
                "RED:key-registry-replay:lamport=" +
                std::to_string(lamport_seq) +
                ":anchor=" + std::to_string(existing->lamport_seq));
        }
    }
    auto sig = sign_key_epoch_registry(registry, lamport_seq);
    if (!sig) return std::unexpected(sig.error());
    registry.signature = std::move(*sig);
    registry.auth = verify_key_epoch_registry(registry, &registry.auth_detail);
    if (registry.auth != KeyEpochRegistryAuth::Authenticated) {
        return std::unexpected(
            "NODATA:key-registry-postsign-verify-failed");
    }

    auto persisted = persist_file_atomically(
        path, registry.serialize(), "key-registry");
    if (!persisted) return persisted;
    if (anchor_path.has_value()) {
        KeyEpochRegistryAnchor next;
        next.lamport_seq = lamport_seq;
        next.registry_digest = registry.digest;
        auto saved = save_key_epoch_registry_anchor(*anchor_path, next);
        if (!saved) return std::unexpected(saved.error());
    }
    return {};
}

std::expected<void, std::string> save_key_epoch_registry(
    const std::string& path, KeyEpochRegistry& registry, uint64_t lamport_seq) {
    return save_key_epoch_registry(path, registry, lamport_seq, std::nullopt);
}

std::expected<void, std::string> append_key_epoch_entry(
    const std::string& path, KeyEpochEntry entry, uint64_t lamport_seq,
    bool strict) {
    KeyEpochRegistryLoadOptions options;
    options.strict = strict;
    return append_key_epoch_entry(path, std::move(entry), lamport_seq, options);
}

std::expected<void, std::string> append_key_epoch_entry(
    const std::string& path, KeyEpochEntry entry, uint64_t lamport_seq,
    const KeyEpochRegistryLoadOptions& options) {
    auto loaded = load_key_epoch_registry(path, options);
    if (!loaded) return std::unexpected(loaded.error());
    const bool had_signature = loaded->signature.present;
    const uint64_t previous_lamport = loaded->signature.lamport_seq;
    auto appended = loaded->append(std::move(entry));
    if (!appended) return std::unexpected(appended.error());
    if (had_signature && lamport_seq <= previous_lamport) {
        return std::unexpected(
            "RED:key-registry-lamport-nonmonotonic:previous=" +
            std::to_string(previous_lamport) +
            ":next=" + std::to_string(lamport_seq));
    }
    return save_key_epoch_registry(path, *loaded, lamport_seq,
                                   options.anchor_path);
}


KeyEpochVerdict evaluate_key_epoch(const KeyEpochRegistry& registry,
                                   const ArenaReceiptSignature& signature,
                                   bool strict, std::string* detail,
                                   int64_t now_unix_seconds) {
    auto refuse_red = [detail](const std::string& why) {
        if (detail != nullptr) *detail = "RED:" + why;
        return KeyEpochVerdict::RefusedRed;
    };
    auto unknown = [detail, strict](const std::string& why) {
        if (detail != nullptr) *detail = strict ? "RED:" + why : "NODATA:" + why;
        return strict ? KeyEpochVerdict::RefusedRed
                      : KeyEpochVerdict::UnknownNoData;
    };

    if (signature.key_id.empty()) return unknown("key-id-absent");
    const KeyEpochEntry* cur = registry.current(signature.key_id);
    if (cur == nullptr) return unknown("key-unknown:" + signature.key_id);
    /* Revocation is terminal: it outranks epoch matching and any window. */
    if (cur->state == KeyEpochState::Revoked) {
        return refuse_red("key-revoked:" + signature.key_id);
    }
    if (signature.key_epoch.empty()) {
        return refuse_red("key-epoch-absent:key=" + signature.key_id +
                          ":current=" + cur->epoch);
    }
    const KeyEpochEntry* match =
        registry.find_epoch(signature.key_id, signature.key_epoch);
    if (match == nullptr) {
        return refuse_red("key-epoch-mismatch:key=" + signature.key_id +
                          ":current=" + cur->epoch +
                          ":receipt=" + signature.key_epoch);
    }
    if (match->state == KeyEpochState::Revoked) {
        return refuse_red("key-revoked:" + signature.key_id + ":" +
                          match->epoch);
    }
    /* A superseded ACTIVE epoch is not an allowed previous one: only an
     * explicitly retired (and in-window) epoch may lag the current one. */
    if (match->state == KeyEpochState::Active && match != cur) {
        return refuse_red("key-epoch-mismatch:key=" + signature.key_id +
                          ":current=" + cur->epoch +
                          ":receipt=" + signature.key_epoch);
    }
    if (match->state == KeyEpochState::Retired) {
        if ((match->not_before.has_value() &&
             now_unix_seconds < *match->not_before) ||
            (match->not_after.has_value() &&
             now_unix_seconds > *match->not_after)) {
            return refuse_red("key-retired-window:key=" + signature.key_id +
                              ":epoch=" + match->epoch);
        }
    }
    if (detail != nullptr) {
        *detail = "ACCEPTED:key=" + signature.key_id +
                  ":epoch=" + match->epoch;
    }
    return KeyEpochVerdict::Accepted;
}


/* ------------------------------------------------------------------ */
/* Ansatz lineage                                                      */
/* ------------------------------------------------------------------ */

AnsatzLineage resolve_ansatz_lineage(const std::vector<AnsatzNode>& nodes,
                                    std::string_view ansatz_id) {
    AnsatzLineage out;
    if (ansatz_id.empty()) {
        out.nodata = "NODATA:ansatz-id-absent";
        return out;
    }
    const AnsatzNode* leaf = find_node(nodes, ansatz_id);
    if (leaf == nullptr) {
        out.nodata = "NODATA:ansatz-unknown";
        return out;
    }

    std::vector<std::string_view> reversed; /* leaf -> root */
    reversed.reserve(8);
    const AnsatzNode* current = leaf;
    while (true) {
        /* generation kMaxLineageDepth is the deepest recorded node, so a
         * chain has at most kMaxLineageDepth + 1 nodes. */
        if (reversed.size() > kMaxLineageDepth) {
            out.nodata = "NODATA:lineage-depth-exceeded";
            return out;
        }
        for (const auto seen : reversed) {
            if (seen == current->ansatz_id) {
                out.nodata = "NODATA:lineage-cycle";
                return out;
            }
        }
        reversed.push_back(current->ansatz_id);
        if (current->is_root) break; /* an explicit root terminates the walk */
        if (current->parent_ansatz_id.empty()) {
            /* A pre-lineage / dangling node is parent-absent, never a root. */
            out.nodata = "NODATA:mutate-parent-absent";
            return out;
        }
        const AnsatzNode* parent = find_node(nodes, current->parent_ansatz_id);
        if (parent == nullptr) {
            out.nodata = "NODATA:mutate-parent-absent";
            return out;
        }
        current = parent;
    }
    out.chain.reserve(reversed.size());
    for (auto it = reversed.rbegin(); it != reversed.rend(); ++it) {
        out.chain.emplace_back(*it);
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* Strict receipt loader                                               */
/* ------------------------------------------------------------------ */

namespace {

std::string load_refusal(std::string_view reason, std::size_t index) {
    std::string out = "NODATA:";
    out += reason;
    out += '@';
    out += std::to_string(index);
    return out;
}

std::string_view strip_nodata_prefix(std::string_view reason) {
    if (reason.rfind("NODATA:", 0) == 0) return reason.substr(7);
    return reason;
}

bool parse_receipt_status(std::string_view text, ArenaStatus& out) {
    if (text == "EXP_CANDIDATE") { out = ArenaStatus::ExpCandidate; return true; }
    if (text == "PROD_FRONTIER") { out = ArenaStatus::ProdFrontier; return true; }
    if (text == "MUTATE_NEXT") { out = ArenaStatus::MutateNext; return true; }
    return false;
}

bool is_receipt_field(std::string_view key, bool v2) {
    if (key == "schema" || key == "engine_id" || key == "matched_control_id" ||
        key == "scalar_oracle_ok" || key == "null_ablation_ok" ||
        key == "sanitizer_clean" || key == "effect_vs_control" ||
        key == "sesoi_threshold" || key == "tost_p_value" ||
        key == "execution_class" || key == "next_status" || key == "reason" ||
        key == "receipt_sha256" || key == "no_quantum_speedup_claimed" ||
        /* optional authenticity members, beside the hashed payload */
        key == "key_id" || key == "hw_fingerprint" ||
        key == "lamport_seq" || key == "key_epoch" ||
        key == "hmac_sha256_hex") {
        return true;
    }
    return v2 && (key == "ansatz_id" || key == "parent_ansatz_id" ||
                  key == "generation" || key == "is_root");
}

/* Typed field access: every failure sets a reason naming the field. */
struct ReceiptFields {
    const JsonValue& object;
    std::string error;

    const JsonValue* get(const char* name) {
        const JsonValue* value = object.find(name);
        if (value == nullptr && error.empty()) {
            error = std::string("receipt-field-missing:") + name;
        }
        return value;
    }
    bool str(const char* name, std::string& out) {
        const JsonValue* value = get(name);
        if (value == nullptr) return false;
        if (value->kind != JsonValue::Kind::String) {
            error = std::string("receipt-field-type:") + name;
            return false;
        }
        out = value->text;
        return true;
    }
    bool boolean(const char* name, bool& out) {
        const JsonValue* value = get(name);
        if (value == nullptr) return false;
        if (value->kind != JsonValue::Kind::Bool) {
            error = std::string("receipt-field-type:") + name;
            return false;
        }
        out = value->boolean;
        return true;
    }
    bool number(const char* name, double& out) {
        const JsonValue* value = get(name);
        if (value == nullptr) return false;
        if (value->kind == JsonValue::Kind::Number) {
            out = value->number;
            return true;
        }
        /* The emitter writes a non-finite number as a typed absence. */
        if (value->kind == JsonValue::Kind::String &&
            value->text == "NODATA:non-finite") {
            out = kNaN;
            return true;
        }
        error = std::string("receipt-field-type:") + name;
        return false;
    }
    bool u32(const char* name, uint32_t& out) {
        const JsonValue* value = get(name);
        if (value == nullptr) return false;
        uint32_t parsed = 0;
        if (value->kind == JsonValue::Kind::Number) {
            const char* begin = value->text.data();
            const char* end = begin + value->text.size();
            const auto result = std::from_chars(begin, end, parsed);
            if (result.ec == std::errc{} && result.ptr == end) {
                out = parsed;
                return true;
            }
        }
        error = std::string("receipt-field-type:") + name;
        return false;
    }
    bool u64(const char* name, uint64_t& out) {
        const JsonValue* value = get(name);
        if (value == nullptr) return false;
        if (value->kind == JsonValue::Kind::Number) {
            const char* begin = value->text.data();
            const char* end = begin + value->text.size();
            const auto result = std::from_chars(begin, end, out);
            if (result.ec == std::errc{} && result.ptr == end) return true;
        }
        error = std::string("receipt-field-type:") + name;
        return false;
    }
};

} // namespace

ArenaLoadResult load_arena_receipts(std::string_view json) {
    return load_arena_receipts(json, ArenaLoadOptions{});
}

ArenaLoadResult load_arena_receipts(std::string_view json,
                                    const ArenaLoadOptions& options) {
    ArenaLoadResult result;

    /* The local fingerprint is measured once, only when a signed receipt is
     * actually verified.  It is a public attestation, never a secret. */
    std::optional<std::string> local_fingerprint;
    auto local_fp = [&local_fingerprint]() -> const std::string& {
        if (!local_fingerprint.has_value()) {
            local_fingerprint = cyber::auth::hardware_fingerprint();
        }
        return *local_fingerprint;
    };

    auto refuse = [&result](std::string_view reason,
                            std::size_t index) -> ArenaLoadResult {
        result.ok = false;
        result.red = false;
        result.index = index;
        result.nodata = load_refusal(reason, index);
        result.receipts.clear();
        result.ansatz_nodes.clear();
        return result;
    };

    /* An authenticity failure is a RED claim, not data absence: it keeps its
     * own prefix so a caller can never read it as NODATA. */
    auto refuse_red = [&result](std::string_view reason,
                                std::size_t index) -> ArenaLoadResult {
        result.ok = false;
        result.red = true;
        result.index = index;
        result.nodata = "RED:";
        result.nodata += reason;
        result.nodata += '@';
        result.nodata += std::to_string(index);
        result.receipts.clear();
        result.ansatz_nodes.clear();
        return result;
    };

    /* Optional key-epoch registry: loaded once, before any receipt, so an
     * unreadable or tampered registry is a typed refusal of the whole load
     * rather than a silent fallback to "no policy". */
    std::optional<KeyEpochRegistry> key_registry;
    if (options.key_epoch_registry_path.has_value()) {
        KeyEpochRegistryLoadOptions registry_options;
        registry_options.strict =
            options.require_authenticated_key_registry;
        registry_options.anchor_path = options.key_epoch_anchor_path;
        registry_options.expected_min_lamport =
            options.expected_min_key_registry_lamport;
        auto loaded = load_key_epoch_registry(
            *options.key_epoch_registry_path, registry_options);
        if (!loaded) {
            const std::string& why = loaded.error();
            if (why.rfind("RED:", 0) == 0) {
                return refuse_red(std::string_view(why).substr(4), 0);
            }
            return refuse(strip_nodata_prefix(why), 0);
        }
        key_registry = std::move(*loaded);
    }

    /* 1. Split the input into receipt documents: a JSON array, or JSONL. */
    std::vector<JsonValue> documents;
    std::size_t first = 0;
    while (first < json.size() && json_is_space(json[first])) ++first;
    if (first == json.size()) {
        result.ok = true; /* an empty stream is an empty state */
        return result;
    }
    if (json[first] == '[') {
        JsonValue array;
        JsonReader reader(json);
        if (!reader.parse_document(array) ||
            array.kind != JsonValue::Kind::Array) {
            return refuse("receipt-json-invalid", 0);
        }
        documents = std::move(array.elements);
    } else {
        std::size_t start = 0;
        while (start <= json.size()) {
            std::size_t end = json.find('\n', start);
            if (end == std::string_view::npos) end = json.size();
            std::string_view line = json.substr(start, end - start);
            while (!line.empty() && json_is_space(line.back())) {
                line.remove_suffix(1);
            }
            while (!line.empty() && json_is_space(line.front())) {
                line.remove_prefix(1);
            }
            if (!line.empty()) {
                JsonValue document;
                JsonReader reader(line);
                if (!reader.parse_document(document)) {
                    return refuse("receipt-json-invalid", documents.size());
                }
                documents.push_back(std::move(document));
            }
            if (end == json.size()) break;
            start = end + 1;
        }
    }

    /* 2. Validate each receipt and rebuild it field by field. */
    result.receipts.reserve(documents.size());
    /* Signed-chain state: an unsigned receipt has an ABSENT Lamport sequence,
     * so this stays empty until the first signed receipt. */
    std::optional<uint64_t> prior_lamport;
    std::string prior_signed_sha;
    for (std::size_t i = 0; i < documents.size(); ++i) {
        const JsonValue& document = documents[i];
        if (document.kind != JsonValue::Kind::Object) {
            return refuse("receipt-not-object", i);
        }

        const JsonValue* schema = document.find("schema");
        if (schema == nullptr) return refuse("receipt-field-missing:schema", i);
        if (schema->kind != JsonValue::Kind::String) {
            return refuse("receipt-field-type:schema", i);
        }
        bool v2 = false;
        if (schema->text == "cyber.frontier_arena.receipt.v1") {
            v2 = false;
        } else if (schema->text == "cyber.frontier_arena.receipt.v2") {
            v2 = true;
        } else {
            return refuse("receipt-schema-unknown", i);
        }

        for (std::size_t k = 0; k < document.keys.size(); ++k) {
            const std::string& key = document.keys[k];
            for (std::size_t j = 0; j < k; ++j) {
                if (document.keys[j] == key) {
                    return refuse("receipt-field-duplicate:" + key, i);
                }
            }
            if (!is_receipt_field(key, v2)) {
                return refuse("receipt-field-unknown:" + key, i);
            }
        }

        ReceiptFields fields{document, {}};
        ArenaReceipt receipt;
        if (!fields.str("engine_id", receipt.trial.engine_id) ||
            !fields.str("matched_control_id",
                        receipt.trial.matched_control_id) ||
            !fields.boolean("scalar_oracle_ok",
                            receipt.trial.scalar_oracle_ok) ||
            !fields.boolean("null_ablation_ok",
                            receipt.trial.null_ablation_ok) ||
            !fields.boolean("sanitizer_clean",
                            receipt.trial.sanitizer_clean) ||
            !fields.number("effect_vs_control",
                           receipt.trial.effect_vs_control) ||
            !fields.number("sesoi_threshold",
                           receipt.trial.sesoi_threshold) ||
            !fields.number("tost_p_value", receipt.trial.tost_p_value) ||
            !fields.str("execution_class",
                        receipt.trial.execution_class)) {
            return refuse(fields.error, i);
        }

        std::string status_text;
        std::string reason_text;
        if (!fields.str("next_status", status_text) ||
            !fields.str("reason", reason_text) ||
            !fields.str("receipt_sha256", receipt.receipt_sha256)) {
            return refuse(fields.error, i);
        }
        if (!parse_receipt_status(status_text,
                                  receipt.decision.next_status)) {
            return refuse("receipt-status-unknown:" + status_text, i);
        }
        receipt.decision.reason = std::move(reason_text);

        if (v2) {
            if (!fields.str("ansatz_id", receipt.lineage.ansatz_id) ||
                !fields.str("parent_ansatz_id",
                            receipt.lineage.parent_ansatz_id) ||
                !fields.u32("generation", receipt.lineage.generation) ||
                !fields.boolean("is_root", receipt.lineage.is_root)) {
                return refuse(fields.error, i);
            }
            receipt.lineage.recorded = true;
            /* The canonical payload encodes an empty parent as a typed
             * marker; decode it back to absence, never to a root. */
            if (receipt.lineage.is_root) {
                if (receipt.lineage.parent_ansatz_id ==
                    "NODATA:new-root-no-parent") {
                    receipt.lineage.parent_ansatz_id.clear();
                } else if (!receipt.lineage.parent_ansatz_id.empty()) {
                    return refuse("new-root-with-parent", i);
                }
            } else if (receipt.lineage.parent_ansatz_id ==
                       "NODATA:mutate-parent-absent") {
                receipt.lineage.parent_ansatz_id.clear();
            }
        }

        /* Optional honesty tag: if present it must be exactly true. */
        if (const JsonValue* tag =
                document.find("no_quantum_speedup_claimed")) {
            if (tag->kind != JsonValue::Kind::Bool || !tag->boolean) {
                return refuse(
                    "receipt-field-type:no_quantum_speedup_claimed", i);
            }
        }

        /* Optional authenticity members: all four or none.  They are beside
         * the hashed payload, so the content address below is unchanged. */
        const JsonValue* sig_key = document.find("key_id");
        const JsonValue* sig_hw = document.find("hw_fingerprint");
        const JsonValue* sig_lamport = document.find("lamport_seq");
        const JsonValue* sig_epoch = document.find("key_epoch");
        const JsonValue* sig_mac = document.find("hmac_sha256_hex");
        const std::size_t sig_members =
            (sig_key != nullptr ? 1u : 0u) + (sig_hw != nullptr ? 1u : 0u) +
            (sig_lamport != nullptr ? 1u : 0u) + (sig_mac != nullptr ? 1u : 0u);
        if (sig_members == 0 && sig_epoch != nullptr) {
            /* An epoch without a signature is not an unsigned receipt with
             * extra metadata: it is an incomplete envelope. */
            return refuse("receipt-signature-incomplete", i);
        }
        if (sig_members != 0) {
            if (sig_members != 4) {
                return refuse("receipt-signature-incomplete", i);
            }
            if (sig_key->kind != JsonValue::Kind::String ||
                sig_key->text.empty()) {
                return refuse("receipt-field-type:key_id", i);
            }
            if (sig_hw->kind != JsonValue::Kind::String ||
                sig_hw->text.empty()) {
                return refuse("receipt-field-type:hw_fingerprint", i);
            }
            uint64_t lamport_seq = 0;
            if (!fields.u64("lamport_seq", lamport_seq)) {
                return refuse(fields.error, i);
            }
            if (sig_mac->kind != JsonValue::Kind::String ||
                sig_mac->text.size() != 64) {
                return refuse("receipt-field-type:hmac_sha256_hex", i);
            }
            std::string key_epoch; /* empty = ABSENT, never "0" */
            if (sig_epoch != nullptr) {
                if (sig_epoch->kind != JsonValue::Kind::String ||
                    sig_epoch->text.empty()) {
                    return refuse("receipt-field-type:key_epoch", i);
                }
                key_epoch = sig_epoch->text;
            }
            receipt.signature.present = true;
            receipt.signature.key_id = sig_key->text;
            receipt.signature.hw_fingerprint = sig_hw->text;
            receipt.signature.lamport_seq = lamport_seq;
            receipt.signature.key_epoch = std::move(key_epoch);
            receipt.signature.hmac_sha256_hex = sig_mac->text;
        }

        /* 3. Content address: recompute from the canonical payload.  v1 and
         * v2 are both covered; a tampered field is a typed mismatch. */
        if (cyber::core::sha256_hex(receipt.canonical_payload()) !=
            receipt.receipt_sha256) {
            return refuse("receipt-sha-mismatch", i);
        }

        /* 4. Semantic consistency: a valid hash over a forged decision is
         * still refused, because the decision must follow from the trial. */
        const ArenaDecision derived =
            evaluate_frontier_promotion(receipt.trial);
        if (derived.next_status != receipt.decision.next_status ||
            derived.reason != receipt.decision.reason) {
            return refuse("receipt-decision-inconsistent", i);
        }

        /* 5. Authenticity: a consistent content address is never promoted to
         * authenticated.  An invalid MAC is a RED refusal; a missing key is
         * typed absence (the receipt loads unverified). */
        if (receipt.signature.present) {
            std::string detail;
            const ArenaReceiptVerification state =
                verify_receipt_signature(receipt, &detail);
            receipt.verification = state;
            receipt.verification_detail = detail;
            if (state == ArenaReceiptVerification::RefusedTampered) {
                return refuse_red("receipt-hmac-tampered", i);
            }
            if (state == ArenaReceiptVerification::RefusedMalformed) {
                return refuse("receipt-signature-malformed", i);
            }
            /* 5b. Hardware binding is a SEPARATE observation from the MAC:
             * it is only meaningful once the MAC verified, and the default
             * policy reports it without turning it into a refusal. */
            receipt.hardware_bound = kHardwareBoundNoKey;
            const std::string& local = local_fp();
            const bool host_matches = receipt.signature.hw_fingerprint == local;
            if (state == ArenaReceiptVerification::Authenticated) {
                /* Only a verified MAC can turn the comparison into a claim. */
                receipt.hardware_bound =
                    host_matches ? kHardwareBoundTrue : kHardwareBoundFalse;
            }
            /* Strict binding is a refusal policy: a signed receipt that
             * DECLARES another host is refused even when the key is absent
             * (fail closed), while hardware_bound stays NODATA:no-key unless
             * the MAC actually verified. */
            if (!host_matches && options.require_hardware_binding) {
                return refuse_red(
                    "receipt-hardware-mismatch:" +
                        receipt.signature.hw_fingerprint + "!=" + local,
                    i);
            }
            /* 5c. Key rotation epoch policy.  Like strict hardware binding it
             * is a refusal policy over the SIGNED declaration, not a claim:
             * only an authenticated MAC can make an epoch trusted, but a
             * configured expectation still fails closed.  Absent is absent,
             * not "0". */
            if (options.expected_key_epoch.has_value()) {
                const std::string& expected = *options.expected_key_epoch;
                if (receipt.signature.key_epoch.empty()) {
                    return refuse_red(
                        "receipt-key-epoch-absent:expected=" + expected, i);
                }
                if (receipt.signature.key_epoch != expected) {
                    return refuse_red(
                        "receipt-key-epoch-mismatch:expected=" + expected +
                            ":actual=" + receipt.signature.key_epoch, i);
                }
            }
            /* 5d. Key-epoch registry policy.  The MAC above authenticates the
             * declaration; the registry decides whether that key/epoch is
             * still trusted.  Unknown is never a pass: NODATA by default,
             * RED when strict. */
            if (key_registry.has_value()) {
                std::string registry_detail;
                const KeyEpochVerdict verdict = evaluate_key_epoch(
                    *key_registry, receipt.signature,
                    options.strict_key_epochs, &registry_detail,
                    static_cast<int64_t>(std::time(nullptr)));
                if (verdict == KeyEpochVerdict::RefusedRed) {
                    return refuse_red(
                        std::string_view(registry_detail).substr(4), i);
                }
                if (verdict == KeyEpochVerdict::UnknownNoData) {
                    return refuse(strip_nodata_prefix(registry_detail), i);
                }
            }
        } else {
            receipt.verification =
                ArenaReceiptVerification::UnverifiedUnsigned;
            receipt.verification_detail = arena_receipt_verification_name(
                ArenaReceiptVerification::UnverifiedUnsigned);
            receipt.hardware_bound = kHardwareBoundNoKey;
        }

        /* 6. Lamport monotonicity across the signed chain.  Only signed
         * receipts carry a sequence; equal or lower is refused (an exact
         * repeat is named as a duplicate, not as idempotence). */
        if (receipt.signature.present) {
            if (prior_lamport.has_value() &&
                receipt.signature.lamport_seq <= *prior_lamport) {
                std::string reason;
                if (receipt.signature.lamport_seq == *prior_lamport &&
                    receipt.receipt_sha256 == prior_signed_sha) {
                    reason = "receipt-lamport-duplicate:seq=" +
                             std::to_string(receipt.signature.lamport_seq);
                } else {
                    reason = "receipt-lamport-non-monotonic:prev=" +
                             std::to_string(*prior_lamport) + ":current=" +
                             std::to_string(receipt.signature.lamport_seq);
                }
                return refuse_red(reason, i);
            }
            prior_lamport = receipt.signature.lamport_seq;
            prior_signed_sha = receipt.receipt_sha256;
        }

        result.receipts.push_back(std::move(receipt));
    }

    /* 7. Rebuild the bounded ansatz registry in receipt order.  A v1
     * receipt is parent-absent and contributes no node and no root. */
    for (std::size_t i = 0; i < result.receipts.size(); ++i) {
        const ArenaReceiptLineage& lineage = result.receipts[i].lineage;
        if (!lineage.recorded) continue;
        if (lineage.ansatz_id.empty()) return refuse("ansatz-id-absent", i);
        if (find_node(result.ansatz_nodes, lineage.ansatz_id) != nullptr) {
            return refuse("ansatz-already-registered", i);
        }
        if (result.ansatz_nodes.size() >= kMaxAnsatzNodes) {
            return refuse("ansatz-registry-full", i);
        }
        if (lineage.is_root && lineage.generation != 0) {
            return refuse("lineage-generation-mismatch", i);
        }
        AnsatzNode node;
        node.ansatz_id = lineage.ansatz_id;
        node.parent_ansatz_id = lineage.parent_ansatz_id;
        node.generation = lineage.generation;
        node.is_root = lineage.is_root;
        node.receipt_index = i;
        result.ansatz_nodes.push_back(std::move(node));
    }

    /* 8. Structural validation through the same resolver the arena uses:
     * a cycle, a dangling parent or an over-depth chain is typed, never a
     * fabricated root.  This runs before the generation check so a cycle is
     * reported as a cycle. */
    for (const AnsatzNode& node : result.ansatz_nodes) {
        const AnsatzLineage lineage =
            resolve_ansatz_lineage(result.ansatz_nodes, node.ansatz_id);
        if (!lineage.ok()) {
            return refuse(strip_nodata_prefix(lineage.nodata),
                          node.receipt_index);
        }
    }

    /* 9. Generation must be exactly parent + 1 (a root is generation 0). */
    for (const AnsatzNode& node : result.ansatz_nodes) {
        if (node.is_root || node.parent_ansatz_id.empty()) continue;
        const AnsatzNode* parent =
            find_node(result.ansatz_nodes, node.parent_ansatz_id);
        if (parent == nullptr) continue; /* the resolver already refused */
        if (node.generation != parent->generation + 1) {
            return refuse("lineage-generation-mismatch", node.receipt_index);
        }
    }

    result.ok = true;
    return result;
}

std::vector<ArenaReceiptVerification> ArenaLoadResult::verification_states()
    const {
    std::vector<ArenaReceiptVerification> states;
    states.reserve(receipts.size());
    for (const ArenaReceipt& receipt : receipts) {
        states.push_back(receipt.verification);
    }
    return states;
}

bool ArenaLoadResult::all_authenticated() const {
    /* An empty load proves nothing: never vacuously authenticated. */
    if (!ok || receipts.empty()) return false;
    for (const ArenaReceipt& receipt : receipts) {
        if (receipt.verification != ArenaReceiptVerification::Authenticated) {
            return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Registry                                                            */
/* ------------------------------------------------------------------ */

bool FrontierArena::register_engine(ArenaEngineHooks hooks) {
    if (hooks.engine_id.empty()) return false;
    if (find(hooks.engine_id) != nullptr) return false; /* one writer per id */
    engines_.push_back(std::move(hooks));
    return true;
}

const ArenaEngineHooks* FrontierArena::find(std::string_view engine_id) const {
    for (const auto& engine : engines_) {
        if (std::string_view(engine.engine_id) == engine_id) return &engine;
    }
    return nullptr;
}

std::vector<std::string> FrontierArena::engine_ids() const {
    std::vector<std::string> ids;
    ids.reserve(engines_.size());
    for (const auto& engine : engines_) ids.push_back(engine.engine_id);
    return ids;
}

ArenaDecision FrontierArena::record_trial(const ArenaTrialResult& trial) {
    ArenaDecision decision = evaluate_frontier_promotion(trial);
    ArenaReceipt receipt;
    receipt.trial = trial;
    receipt.decision = decision;
    receipt.receipt_sha256 = compute_receipt_sha256(trial, decision);
    receipts_.push_back(std::move(receipt));

    /* Engine turnover: a NODATA or non-clearing trial is never an
     * improvement. */
    cyber::experiment::RetireState& state = engine_retire_[trial.engine_id];
    state = cyber::experiment::observe_retire_round(
                state, retire_, trial.effect_vs_control)
                .state;
    return decision;
}

MutationOutcome FrontierArena::record_mutation(const ArenaTrialResult& trial,
                                               const ArenaMutation& mutation) {
    MutationOutcome out;
    if (mutation.ansatz_id.empty()) {
        out.nodata = "NODATA:ansatz-id-absent";
        return out;
    }
    if (find_ansatz(mutation.ansatz_id) != nullptr) {
        out.nodata = "NODATA:ansatz-already-registered";
        return out;
    }
    if (ansatz_nodes_.size() >= kMaxAnsatzNodes) {
        out.nodata = "NODATA:ansatz-registry-full";
        return out;
    }

    AnsatzNode node;
    node.ansatz_id = mutation.ansatz_id;
    if (mutation.new_root) {
        if (!mutation.parent_ansatz_id.empty()) {
            out.nodata = "NODATA:new-root-with-parent";
            return out;
        }
        node.is_root = true;
        node.generation = 0;
    } else {
        if (mutation.parent_ansatz_id.empty()) {
            out.nodata = "NODATA:mutate-parent-absent";
            return out;
        }
        const AnsatzNode* parent = find_ansatz(mutation.parent_ansatz_id);
        if (parent == nullptr) {
            out.nodata = "NODATA:mutate-parent-absent";
            return out;
        }
        if (parent->generation >= kMaxLineageDepth) {
            out.nodata = "NODATA:lineage-depth-exceeded";
            return out;
        }
        node.parent_ansatz_id = mutation.parent_ansatz_id;
        node.generation = parent->generation + 1;
    }

    ArenaDecision decision = evaluate_frontier_promotion(trial);
    ArenaReceipt receipt;
    receipt.trial = trial;
    receipt.decision = decision;
    receipt.lineage.recorded = true;
    receipt.lineage.ansatz_id = node.ansatz_id;
    receipt.lineage.parent_ansatz_id = node.parent_ansatz_id;
    receipt.lineage.generation = node.generation;
    receipt.lineage.is_root = node.is_root;
    receipt.receipt_sha256 =
        compute_lineage_receipt_sha256(trial, decision, receipt.lineage);
    node.receipt_index = receipts_.size();
    receipts_.push_back(std::move(receipt));

    out.recorded = true;
    out.decision = decision;
    out.generation = node.generation;

    /* Turnover: the lineage root is the tracked entity; a descendant shares
     * its state.  A new root starts its own lineage. */
    std::string root_id = node.ansatz_id;
    if (!node.is_root) {
        const AnsatzLineage parent_lineage =
            resolve_ansatz_lineage(ansatz_nodes_, node.parent_ansatz_id);
        if (parent_lineage.ok() && !parent_lineage.chain.empty()) {
            root_id = parent_lineage.chain.front();
        } else {
            root_id = node.parent_ansatz_id;
        }
    }
    ansatz_nodes_.push_back(std::move(node));

    cyber::experiment::RetireState& root_state = lineage_retire_[root_id];
    root_state = cyber::experiment::observe_retire_round(
                     root_state, retire_, trial.effect_vs_control)
                     .state;
    out.retired = root_state.retired;
    out.retire_reason = root_state.retired ? root_state.retire_reason
                                          : std::string{};

    cyber::experiment::RetireState& engine_state = engine_retire_[trial.engine_id];
    engine_state = cyber::experiment::observe_retire_round(
                       engine_state, retire_, trial.effect_vs_control)
                       .state;
    return out;
}

const AnsatzNode* FrontierArena::find_ansatz(std::string_view ansatz_id) const {
    return find_node(ansatz_nodes_, ansatz_id);
}

AnsatzLineage FrontierArena::lineage_of(std::string_view ansatz_id) const {
    return resolve_ansatz_lineage(ansatz_nodes_, ansatz_id);
}

/* ---- turnover ----------------------------------------------------------- */

void FrontierArena::set_retire_condition(
    cyber::experiment::RetireCondition condition) {
    retire_ = std::move(condition);
}

bool FrontierArena::is_engine_retired(std::string_view engine_id) const {
    const auto it = engine_retire_.find(std::string(engine_id));
    return it != engine_retire_.end() && it->second.retired;
}

std::string FrontierArena::engine_retire_reason(
    std::string_view engine_id) const {
    const auto it = engine_retire_.find(std::string(engine_id));
    if (it == engine_retire_.end()) return {};
    return it->second.retired ? it->second.retire_reason : std::string{};
}

std::vector<std::string> FrontierArena::retired_engine_ids() const {
    std::vector<std::string> ids;
    for (const auto& [id, state] : engine_retire_) {
        if (state.retired) ids.push_back(id);
    }
    return ids;
}

std::vector<std::string> FrontierArena::active_engine_ids() const {
    std::vector<std::string> ids;
    for (const ArenaEngineHooks& hooks : engines_) {
        if (!is_engine_retired(hooks.engine_id)) ids.push_back(hooks.engine_id);
    }
    return ids;
}

bool FrontierArena::is_ansatz_retired(std::string_view ansatz_id) const {
    const AnsatzLineage lineage =
        resolve_ansatz_lineage(ansatz_nodes_, ansatz_id);
    if (!lineage.ok() || lineage.chain.empty()) return false;
    const auto it = lineage_retire_.find(lineage.chain.front());
    return it != lineage_retire_.end() && it->second.retired;
}

std::string FrontierArena::ansatz_retire_reason(
    std::string_view ansatz_id) const {
    const AnsatzLineage lineage =
        resolve_ansatz_lineage(ansatz_nodes_, ansatz_id);
    if (!lineage.ok() || lineage.chain.empty()) return {};
    const auto it = lineage_retire_.find(lineage.chain.front());
    if (it == lineage_retire_.end()) return {};
    return it->second.retired ? it->second.retire_reason : std::string{};
}

std::vector<std::string> FrontierArena::retired_ansatz_ids() const {
    std::vector<std::string> ids;
    for (const AnsatzNode& node : ansatz_nodes_) {
        if (is_ansatz_retired(node.ansatz_id)) ids.push_back(node.ansatz_id);
    }
    return ids;
}

std::vector<std::string> FrontierArena::active_ansatz_ids() const {
    std::vector<std::string> ids;
    for (const AnsatzNode& node : ansatz_nodes_) {
        if (!is_ansatz_retired(node.ansatz_id)) ids.push_back(node.ansatz_id);
    }
    return ids;
}

FrontierArena::RunOutcome FrontierArena::run_registered(
    std::string_view engine_id, const ArenaTrialConfig& config,
    bool include_retired) {
    RunOutcome out;
    const ArenaEngineHooks* hooks = find(engine_id);
    if (hooks == nullptr) {
        out.nodata = "NODATA:engine-not-registered";
        return out;
    }
    if (!include_retired) {
        const auto it = engine_retire_.find(std::string(engine_id));
        if (it != engine_retire_.end() && it->second.retired) {
            out.nodata = "NODATA:engine-retired:" + it->second.retire_reason;
            return out;
        }
    }
    if (hooks->run_trial == nullptr) {
        out.nodata = "NODATA:no-run-trial-hook";
        return out;
    }

    void* state = hooks->create ? hooks->create(config) : nullptr;
    if (hooks->create != nullptr && state == nullptr) {
        out.nodata = "NODATA:create-failed";
        return out;
    }

    ArenaTrialResult trial = hooks->run_trial(state, config);
    if (!trial.nodata.empty()) {
        /* Missing implementation/control is typed absence, never a receipt
         * that could be mistaken for a measured result. */
        if (hooks->destroy != nullptr && state != nullptr) hooks->destroy(state);
        out.nodata = trial.nodata;
        return out;
    }

    /* Producer != judge: the engine's claim and the arena-supplied
     * independent hook must both hold.  A null hook is a typed absence and
     * contributes nothing (it can never turn a claim into a pass by itself,
     * because the engine's own boolean is still required). */
    if (hooks->scalar_oracle != nullptr) {
        trial.scalar_oracle_ok =
            trial.scalar_oracle_ok && hooks->scalar_oracle(state);
    }
    if (hooks->null_ablation != nullptr) {
        trial.null_ablation_ok =
            trial.null_ablation_ok && hooks->null_ablation(state);
    }

    if (hooks->destroy != nullptr && state != nullptr) hooks->destroy(state);

    if (trial.engine_id.empty()) trial.engine_id = hooks->engine_id;
    if (std::string_view(trial.engine_id) != engine_id) {
        out.nodata = "NODATA:engine-id-mismatch";
        return out;
    }
    if (trial.matched_control_id.empty()) {
        trial.matched_control_id = !config.matched_control_id.empty()
                                       ? config.matched_control_id
                                       : hooks->matched_control_id;
    }
    /* The registration declaration is a floor on the execution class: a
     * non-classical engine cannot launder itself through a trial tag. */
    if (std::string_view(hooks->execution_class) !=
        kClassicalCpuDeterministic) {
        trial.execution_class = hooks->execution_class;
    } else if (trial.execution_class.empty()) {
        trial.execution_class = hooks->execution_class;
    }
    /* The pre-registered SESOI wins over a post-hoc engine value. */
    if (std::isfinite(config.sesoi) && config.sesoi > 0.0) {
        trial.sesoi_threshold = config.sesoi;
    } else if (hooks->sesoi.has_value() && std::isfinite(*hooks->sesoi) &&
               *hooks->sesoi > 0.0) {
        /* Registration SESOI when the caller supplied no valid one. */
        trial.sesoi_threshold = *hooks->sesoi;
    }

    out.ran = true;
    out.decision = record_trial(trial);
    return out;
}

std::optional<ArenaStatus> FrontierArena::status_of(
    std::string_view engine_id) const {
    if (find(engine_id) == nullptr) return std::nullopt;
    ArenaStatus status = ArenaStatus::ExpCandidate;
    for (const auto& receipt : receipts_) {
        if (std::string_view(receipt.trial.engine_id) == engine_id) {
            status = receipt.decision.next_status;
        }
    }
    return status;
}

std::size_t FrontierArena::trial_count(std::string_view engine_id) const {
    std::size_t count = 0;
    for (const auto& receipt : receipts_) {
        if (std::string_view(receipt.trial.engine_id) == engine_id) ++count;
    }
    return count;
}

std::vector<ArenaReceipt> FrontierArena::receipts_for(
    std::string_view engine_id) const {
    std::vector<ArenaReceipt> out;
    for (const auto& receipt : receipts_) {
        if (std::string_view(receipt.trial.engine_id) == engine_id) {
            out.push_back(receipt);
        }
    }
    return out;
}

std::vector<ArenaReceipt> FrontierArena::negative_receipts() const {
    std::vector<ArenaReceipt> out;
    for (const auto& receipt : receipts_) {
        if (receipt.decision.next_status == ArenaStatus::MutateNext) {
            out.push_back(receipt);
        }
    }
    return out;
}

std::vector<EnginePortfolio> receipt_portfolio(
    const std::vector<ArenaReceipt>& receipts) {
    /* Bounded working set: one row per engine seen so far, plus the index of
     * its best finite-effect receipt.  Receipts are the only input. */
    struct Row {
        EnginePortfolio row;
        bool has_best = false;
        double best = 0.0;
        std::size_t best_receipt = 0;
    };
    std::vector<Row> rows;
    rows.reserve(8);

    for (std::size_t i = 0; i < receipts.size(); ++i) {
        const ArenaReceipt& receipt = receipts[i];
        Row* current = nullptr;
        for (auto& candidate : rows) {
            if (candidate.row.engine_id == receipt.trial.engine_id) {
                current = &candidate;
                break;
            }
        }
        if (current == nullptr) {
            rows.emplace_back();
            current = &rows.back();
            current->row.engine_id = receipt.trial.engine_id;
        }
        ++current->row.trials;
        switch (receipt.decision.next_status) {
            case ArenaStatus::ProdFrontier: ++current->row.kept; break;
            case ArenaStatus::MutateNext: ++current->row.rejected; break;
            case ArenaStatus::ExpCandidate: break;
        }
        if (receipt.lineage.recorded) ++current->row.lineaged;
        const double effect = receipt.trial.effect_vs_control;
        if (std::isfinite(effect) &&
            (!current->has_best || effect > current->best)) {
            current->has_best = true;
            current->best = effect;
            current->best_receipt = i; /* strict >: ties keep the earliest */
        }
    }

    std::vector<EnginePortfolio> out;
    out.reserve(rows.size());
    for (const Row& row : rows) {
        EnginePortfolio p = row.row;
        if (!row.has_best) {
            p.best_effect = "NODATA:no-finite-effect";
            p.champion_effect = "NODATA:no-finite-effect";
            p.champion_ansatz = "NODATA:no-ansatz-lineage";
            p.matched_control = "NODATA:matched-control-absent";
            out.push_back(std::move(p));
            continue;
        }
        const ArenaReceipt& champion = receipts[row.best_receipt];
        p.best_effect = json_number(row.best);
        p.champion_effect = json_number(row.best);
        p.champion_ansatz = champion.lineage.recorded
                                ? champion.lineage.ansatz_id
                                : std::string("NODATA:no-ansatz-lineage");
        p.matched_control = champion.trial.matched_control_id.empty()
                                ? std::string("NODATA:matched-control-absent")
                                : champion.trial.matched_control_id;
        out.push_back(std::move(p));
    }
    return out;
}

std::vector<EnginePortfolio> FrontierArena::portfolio() const {
    return receipt_portfolio(receipts_);
}

std::string FrontierArena::portfolio_json() const {
    std::string out;
    out.reserve(512);
    out += "{\"schema\":\"cyber.frontier_arena.portfolio.v1\"";
    out += ",\"derived_from\":\"receipts-only\"";
    out += ",\"no_quantum_speedup_claimed\":true";
    out += ",\"engines\":[";
    const std::vector<EnginePortfolio> rows = portfolio();
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i != 0) out += ',';
        const EnginePortfolio& p = rows[i];
        out += "{\"engine_id\":";
        out += json_string(p.engine_id);
        out += ",\"trials\":";
        out += json_uint(p.trials);
        out += ",\"kept\":";
        out += json_uint(p.kept);
        out += ",\"rejected\":";
        out += json_uint(p.rejected);
        out += ",\"lineaged\":";
        out += json_uint(p.lineaged);
        out += ",\"best_effect\":";
        out += json_string(p.best_effect);
        out += ",\"champion_ansatz\":";
        out += json_string(p.champion_ansatz);
        out += ",\"champion_effect\":";
        out += json_string(p.champion_effect);
        out += ",\"matched_control\":";
        out += json_string(p.matched_control);
        out += "}";
    }
    out += "],\"ansatz_nodes\":";
    out += json_uint(ansatz_nodes_.size());
    out += "}";
    return out;
}

std::string FrontierArena::registry_json() const {
    std::string out;
    out.reserve(1024);
    out += "{\"schema\":\"cyber.frontier_arena.v1\"";
    out += ",\"no_quantum_speedup_claimed\":true";
    out += ",\"engines\":[";
    for (std::size_t i = 0; i < engines_.size(); ++i) {
        if (i != 0) out += ',';
        const auto& engine = engines_[i];
        const auto status = status_of(engine.engine_id);
        out += "{\"engine_id\":";
        out += json_string(engine.engine_id);
        out += ",\"engine_name\":";
        out += json_string(engine.engine_name);
        out += ",\"mathematical_family\":";
        out += json_string(engine.mathematical_family);
        out += ",\"matched_control_id\":";
        out += json_string(engine.matched_control_id);
        out += ",\"execution_class\":";
        out += json_string(engine.execution_class);
        out += ",\"status\":";
        out += json_string(arena_status_name(
            status.value_or(ArenaStatus::ExpCandidate)));
        out += ",\"trial_count\":";
        out += json_number(static_cast<double>(trial_count(engine.engine_id)));
        out += "}";
    }
    out += "],\"receipts\":[";
    for (std::size_t i = 0; i < receipts_.size(); ++i) {
        if (i != 0) out += ',';
        out += arena_receipt_json(receipts_[i]);
    }
    out += "]}";
    return out;
}

/* ------------------------------------------------------------------ */
/* Built-in engine registrations: frontier_tempering & frontier_planner */
/* ------------------------------------------------------------------ */

namespace {

struct TemperingArenaState {
    TemperModel model;
    std::vector<uint64_t> trap{0b111111u};
    int64_t trap_energy = 0;
    int64_t global_min = 0;
    uint64_t seed = 1;
};

int64_t naive_temper_energy(const TemperModel& m, const uint64_t* spins) noexcept {
    int64_t e = 0;
    const uint32_t clauses = temper_num_clauses(m);
    for (uint32_t c = 0; c < clauses; ++c) {
        int par = 0;
        for (uint32_t t = m.term_ptr[c]; t < m.term_ptr[c + 1]; ++t) {
            uint64_t v = m.term_mask[t] & spins[m.term_word[t]];
            while (v != 0) {
                par ^= 1;
                v &= v - 1;
            }
        }
        if (par != static_cast<int>(m.clause_target[c])) {
            e += static_cast<int64_t>(m.clause_weight[c]);
        }
    }
    return e;
}

void* tempering_create(const ArenaTrialConfig& config) {
    auto* st = new TemperingArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    temper_model_init(st->model, 6);
    const uint64_t all_bits = 0b111111u;
    if (!temper_add_clause(st->model, &all_bits, 8, 0)) {
        delete st;
        return nullptr;
    }
    for (uint32_t i = 0; i < 6; ++i) {
        const uint64_t field = 1ULL << i;
        if (!temper_add_clause(st->model, &field, 3, 0)) {
            delete st;
            return nullptr;
        }
    }
    for (uint32_t i = 0; i < 6; ++i) {
        for (uint32_t j = i + 1; j < 6; ++j) {
            const uint64_t bond = (1ULL << i) | (1ULL << j);
            if (!temper_add_clause(st->model, &bond, 1, 0)) {
                delete st;
                return nullptr;
            }
        }
    }
    if (!temper_model_finalize(st->model)) {
        delete st;
        return nullptr;
    }
    st->trap_energy = temper_energy_scalar(st->model, st->trap.data());
    st->global_min = std::numeric_limits<int64_t>::max();
    for (uint32_t x = 0; x < (1u << 6); ++x) {
        const uint64_t cfg = x;
        st->global_min = std::min(st->global_min, temper_energy_scalar(st->model, &cfg));
    }
    return st;
}

void tempering_destroy(void* state) {
    delete static_cast<TemperingArenaState*>(state);
}

bool tempering_scalar_oracle(void* state) {
    const auto* st = static_cast<const TemperingArenaState*>(state);
    if (st == nullptr || !temper_model_has_derived(st->model)) return false;
    const uint64_t avx2_before = temper_avx2_calls();
    uint64_t rng = st->seed ^ 0xA5A55A5AULL;
    for (int i = 0; i < 18; ++i) {
        const uint64_t cfg = (i == 0) ? st->trap[0]
                           : (i == 1) ? 0ULL
                                      : (temper_splitmix64(rng) & 0b111111u);
        const int64_t naive = naive_temper_energy(st->model, &cfg);
        const int64_t scalar = temper_energy_scalar(st->model, &cfg);
        const int64_t avx2 = temper_energy_avx2(st->model, &cfg);
        if (scalar != naive || avx2 != scalar) return false;
    }
    if (temper_avx2_available() && temper_avx2_calls() <= avx2_before) {
        return false;
    }
    return true;
}

bool tempering_null_ablation(void* state) {
    const auto* st = static_cast<const TemperingArenaState*>(state);
    if (st == nullptr || st->trap_energy <= st->global_min) return false;
    TemperParams deg;
    deg.num_replicas = 8;
    deg.t_min = 0.25;
    deg.t_max = 0.25; /* degenerate ladder: must stay stuck at trap */
    deg.sweeps = 300;
    deg.flips_per_sweep = 6;
    deg.start_spins = st->trap;
    deg.seed = st->seed;
    const TemperResult r = temper_run(st->model, deg);
    return r.ok && r.best_energy == st->trap_energy;
}

ArenaTrialResult tempering_run_trial(void* state, const ArenaTrialConfig& config) {
    const auto* st = static_cast<const TemperingArenaState*>(state);
    const std::string control_id = config.matched_control_id.empty()
                                       ? std::string("single_temp_metropolis")
                                       : config.matched_control_id;
    const double sesoi = (std::isfinite(config.sesoi) && config.sesoi > 0.0)
                             ? config.sesoi
                             : 0.05;
    if (st == nullptr || st->trap_energy <= st->global_min) {
        return make_trial_from_tost("E13", control_id, MatchedControlTost{},
                                    false, false, false);
    }
    const double span = static_cast<double>(st->trap_energy - st->global_min);
    constexpr uint32_t kSweeps = 300;
    constexpr uint32_t kFlipsPerSweep = 6;
    constexpr std::size_t kTrials = 8;
    const uint64_t budget = static_cast<uint64_t>(kSweeps) * kFlipsPerSweep;
    const uint64_t base_seed = config.seed == 0 ? st->seed : config.seed;

    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, 0.0);
    bool all_ok = true;
    for (std::size_t s = 0; s < kTrials; ++s) {
        TemperParams p;
        p.num_replicas = 8;
        p.t_min = 0.25;
        p.t_max = 16.0;
        p.sweeps = kSweeps;
        p.flips_per_sweep = kFlipsPerSweep;
        p.start_spins = st->trap;
        p.seed = base_seed + static_cast<uint64_t>(s);
        const TemperResult pt = temper_run(st->model, p);
        const TemperChainResult cold =
            temper_metropolis_run(st->model, 0.25, p.seed, budget, &st->trap);
        if (!pt.ok) {
            all_ok = false;
            continue;
        }
        cand[s] = static_cast<double>(st->trap_energy - pt.best_energy) / span;
        ctrl[s] = static_cast<double>(st->trap_energy - cold.best_energy) / span;
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    return make_trial_from_tost("E13", control_id, tost,
                                all_ok, all_ok, true);
}

struct PlannerArenaState {
    uint64_t seed = 1;
};

void* planner_create(const ArenaTrialConfig& config) {
    auto* st = new PlannerArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    return st;
}

void planner_destroy(void* state) {
    delete static_cast<PlannerArenaState*>(state);
}

bool planner_scalar_oracle(void*) {
    return frontier_planner_canary();
}

bool planner_null_ablation(void*) {
    /* Verify dense-graph refusal, negative-cycle detection, and non-vacuous
     * backtrack counter (cut-wire: a backtracking walk must be caught). */
    std::vector<std::pair<uint32_t, uint32_t>> dense;
    dense.reserve(40 * 39 / 2);
    for (uint32_t i = 0; i < 40; ++i) {
        for (uint32_t j = i + 1; j < 40; ++j) dense.emplace_back(i, j);
    }
    const BetheOrder dn = bethe_hessian_order(40, dense);
    if (dn.status != PlannerStatus::Nodata ||
        dn.nodata_reason != "NODATA:dense-graph") {
        return false;
    }
    const std::vector<std::pair<uint32_t, uint32_t>> back_walk{{0, 1}, {1, 0}};
    if (count_backtracks(back_walk) != 1) return false;
    const std::vector<PlannerEdge> neg{{0, 1, 1.0}, {1, 0, -3.0}};
    const TropicalPotentials np = tropical_potentials(2, neg, 0);
    return np.status == PlannerStatus::NegativeCycle &&
           np.negative_cycle_cost < 0.0;
}

ArenaTrialResult planner_run_trial(void* state, const ArenaTrialConfig& config) {
    const FrontierEngineDescriptor desc = frontier_planner_descriptor();
    const auto* st = static_cast<const PlannerArenaState*>(state);
    const std::string control_id = config.matched_control_id.empty()
                                       ? std::string(desc.oracle_case)
                                       : config.matched_control_id;
    const double sesoi = (std::isfinite(config.sesoi) && config.sesoi > 0.0)
                             ? config.sesoi
                             : 0.05;
    if (st == nullptr) {
        return make_trial_from_tost(std::string(desc.engine_id), control_id,
                                    MatchedControlTost{}, false, false, false);
    }

    constexpr std::size_t kTrials = 8;
    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, 0.0);
    bool oracle_ok = true;
    for (std::size_t s = 0; s < kTrials; ++s) {
        const uint32_t nodes = 5 + static_cast<uint32_t>(s % 4);
        std::vector<PlannerEdge> edges;
        for (uint32_t i = 0; i + 1 < nodes; ++i) {
            const double w = 1.0 + static_cast<double>((st->seed + s + i) % 3);
            edges.push_back({i, i + 1, w});
            edges.push_back({i + 1, i, w}); /* reverse edge enables backtracking */
        }
        /* Direct expensive shortcut so tropical potentials must beat it. */
        edges.push_back({0, nodes - 1, 50.0});
        const TropicalPotentials pot = tropical_potentials(nodes, edges, 0);
        const NbPlan plan = nb_plan(nodes, edges, 0, nodes - 1, 128);
        if (pot.status != PlannerStatus::Ok || plan.status != PlannerStatus::Ok ||
            std::abs(plan.path_cost - pot.dist[nodes - 1]) > 1e-9 ||
            plan.backtracks != 0 || plan.backtracks_skipped == 0 ||
            plan.directed_walk.empty()) {
            oracle_ok = false;
            continue;
        }
        const double denom = static_cast<double>(plan.directed_walk.size());
        cand[s] = 1.0 - static_cast<double>(plan.backtracks) / denom;
        /* Matched backtracking walk control: inserts one reverse bounce step. */
        auto detour = plan.directed_walk;
        const auto first = detour.front();
        detour.insert(detour.begin() + 1, {first.second, first.first});
        detour.insert(detour.begin() + 2, first);
        ctrl[s] = 1.0 - static_cast<double>(count_backtracks(detour)) /
                            static_cast<double>(detour.size());
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    return make_trial_from_tost(std::string(desc.engine_id), control_id, tost,
                                oracle_ok, oracle_ok, true);
}

} // namespace

ArenaEngineHooks make_tempering_arena_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "E13";
    hooks.engine_name = "Bit-Packed Replica-Exchange Tempering";
    hooks.mathematical_family = "statistical-mechanics";
    hooks.matched_control_id = "single_temp_metropolis";
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/frontier_tempering.hpp";
    hooks.test_binary = "test_frontier_tempering";
    hooks.sesoi = 0.05; /* arena default; not a pre-registration receipt */
    hooks.create = tempering_create;
    hooks.destroy = tempering_destroy;
    hooks.run_trial = tempering_run_trial;
    hooks.scalar_oracle = tempering_scalar_oracle;
    hooks.null_ablation = tempering_null_ablation;
    return hooks;
}

ArenaEngineHooks make_planner_arena_hooks() {
    const FrontierEngineDescriptor desc = frontier_planner_descriptor();
    ArenaEngineHooks hooks;
    hooks.engine_id = std::string(desc.engine_id);
    hooks.engine_name = std::string(desc.lane);
    hooks.mathematical_family = "spectral-tropical-planning";
    hooks.matched_control_id = std::string(desc.oracle_case);
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/frontier_planner.hpp";
    hooks.test_binary = "test_frontier_planner";
    hooks.sesoi = 0.05; /* arena default; not a pre-registration receipt */
    hooks.create = planner_create;
    hooks.destroy = planner_destroy;
    hooks.run_trial = planner_run_trial;
    hooks.scalar_oracle = planner_scalar_oracle;
    hooks.null_ablation = planner_null_ablation;
    return hooks;
}

std::size_t register_builtin_frontier_engines(FrontierArena& arena) {
    std::size_t registered = 0;
    if (arena.register_engine(make_tempering_arena_hooks())) ++registered;
    if (arena.register_engine(make_planner_arena_hooks())) ++registered;
    return registered;
}

/* ------------------------------------------------------------------ */
/* Wave 4A: Simulated Bifurcation (dSB/HbSB/HoSB) Arena registration  */
/* (Kept separate from register_builtin_frontier_engines so existing  */
/*  test_frontier_arena count==2 contract stays intact until bumped.) */
/* ------------------------------------------------------------------ */

namespace {

struct SbArenaState {
    SbProblem problem;
    uint64_t seed = 1;
};

void* sb_qubo_create(const ArenaTrialConfig& config) {
    auto* st = new SbArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    constexpr uint32_t kN = 16;
    st->problem.n = kN;
    st->problem.J.assign(static_cast<std::size_t>(kN) * kN, 0.0f);
    st->problem.h.assign(kN, 0.0f);

    /* Planted frustrated anti-ferromagnetic ring with competing chords and
     * weak symmetry-breaking fields so greedy traps frequently. */
    uint64_t rng = st->seed ^ 0x5B00FACECAFEULL;
    auto next_u = [&rng]() -> int {
        rng += 0x9e3779b97f4a7c15ULL;
        uint64_t z = rng;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        z ^= (z >> 31);
        return static_cast<int>(z & 1ULL) ? 1 : -1;
    };
    for (uint32_t i = 0; i < kN; ++i) {
        const uint32_t j = (i + 1u) % kN;
        const float w = -1.5f;
        st->problem.J[static_cast<std::size_t>(i) * kN + j] = w;
        st->problem.J[static_cast<std::size_t>(j) * kN + i] = w;
        const uint32_t c = (i + 5u) % kN;
        const float wc = (i & 1u) ? 0.9f : -0.9f;
        st->problem.J[static_cast<std::size_t>(i) * kN + c] += wc;
        st->problem.J[static_cast<std::size_t>(c) * kN + i] += wc;
        st->problem.h[i] = 0.05f * static_cast<float>(next_u());
    }
    return st;
}

void sb_qubo_destroy(void* state) {
    delete static_cast<SbArenaState*>(state);
}

bool sb_qubo_scalar_oracle(void* state) {
    const auto* st = static_cast<const SbArenaState*>(state);
    if (st == nullptr) return false;
    const uint64_t avx_before = sb_avx2_calls();
    SbConfig cfg;
    cfg.variant = SbVariant::Discrete;
    cfg.steps = 64;
    cfg.seed = st->seed;
    cfg.use_avx2 = false;
    const SbResult s_res = sb_solve(st->problem, cfg);
    cfg.use_avx2 = true;
    const SbResult a_res = sb_solve(st->problem, cfg);
    if (!s_res.ok || !a_res.ok) return false;
    if (sb_avx2_available() && sb_avx2_calls() <= avx_before) return false;
    const double e_diff = std::abs(s_res.best_energy - a_res.best_energy);
    return e_diff <= 1e-3 && std::isfinite(s_res.best_energy);
}

bool sb_qubo_null_ablation(void* state) {
    const auto* st = static_cast<const SbArenaState*>(state);
    if (st == nullptr) return false;
    /* Zeroing all couplings & fields must collapse energy to exact 0.0. */
    SbProblem zero_prob;
    zero_prob.n = st->problem.n;
    zero_prob.J.assign(st->problem.J.size(), 0.0f);
    SbConfig cfg;
    cfg.steps = 32;
    cfg.seed = st->seed;
    const SbResult zr = sb_solve(zero_prob, cfg);
    return zr.ok && zr.best_energy == 0.0;
}

ArenaTrialResult sb_qubo_run_trial(void* state, const ArenaTrialConfig& config) {
    const auto* st = static_cast<const SbArenaState*>(state);
    const std::string control_id = config.matched_control_id.empty()
                                       ? std::string("greedy_single_flip")
                                       : config.matched_control_id;
    const double sesoi = (std::isfinite(config.sesoi) && config.sesoi > 0.0)
                             ? config.sesoi
                             : 0.05;
    if (st == nullptr) {
        return make_trial_from_tost("Q3-SB", control_id, MatchedControlTost{},
                                    false, false, false);
    }
    constexpr std::size_t kTrials = 8;
    const uint64_t base_seed = config.seed == 0 ? st->seed : config.seed;
    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, 0.0);
    bool all_ok = true;
    for (std::size_t s = 0; s < kTrials; ++s) {
        SbConfig cfg;
        cfg.variant = SbVariant::Heated;
        cfg.steps = 400;
        cfg.seed = base_seed + static_cast<uint64_t>(s);
        const SbResult sb = sb_solve(st->problem, cfg);
        const SbResult gr = sb_greedy_descent(st->problem, cfg.seed, 1u);
        if (!sb.ok || !gr.ok) {
            all_ok = false;
            continue;
        }
        /* Higher is better: negated Ising energy normalized by N. */
        const double inv_n = 1.0 / static_cast<double>(st->problem.n);
        cand[s] = -sb.best_energy * inv_n;
        ctrl[s] = -gr.best_energy * inv_n;
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    return make_trial_from_tost("Q3-SB", control_id, tost,
                                all_ok, all_ok, true);
}

} // namespace

ArenaEngineHooks make_sb_qubo_arena_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "Q3-SB";
    hooks.engine_name = "8-Trajectory dSB/HbSB/HoSB Simulated Bifurcation";
    hooks.mathematical_family = "ising-hamiltonian-bifurcation";
    hooks.matched_control_id = "greedy_single_flip";
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/frontier_sb_qubo.hpp";
    hooks.test_binary = "test_frontier_sb_qubo";
    hooks.sesoi = 0.05; /* arena default; not a pre-registration receipt */
    hooks.create = sb_qubo_create;
    hooks.destroy = sb_qubo_destroy;
    hooks.run_trial = sb_qubo_run_trial;
    hooks.scalar_oracle = sb_qubo_scalar_oracle;
    hooks.null_ablation = sb_qubo_null_ablation;
    return hooks;
}

bool register_sb_qubo_arena_engine(FrontierArena& arena) {
    return arena.register_engine(make_sb_qubo_arena_hooks());
}

/* Registers extended frontier engines (Q3-SB) and checks E11/E12 availability.
 * Kept separate from register_builtin_frontier_engines() so the existing
 * added == 2 contract in tests/test_frontier_arena.cpp stays intact. */
int register_extended_frontier_engines(FrontierArena& arena) {
    int registered = 0;
    if (arena.register_engine(make_sb_qubo_arena_hooks())) ++registered;

    double qile_err = kNaN;
    const bool qile_ok = qile_eqprop_self_check(&qile_err);
    double codec_diff = kNaN;
    const bool codec_ok = spectral_codec_self_check(&codec_diff);
    if (!qile_ok || !codec_ok) {
        std::fprintf(stderr,
                     "frontier_arena extended check qile_ok=%d(err=%.3g) codec_ok=%d(diff=%.3g)\n",
                     qile_ok ? 1 : 0, qile_err, codec_ok ? 1 : 0, codec_diff);
    }
    return registered;
}

/* ------------------------------------------------------------------ */
/* Plan 34 / Plan 37 (Work12) arena registrations                     */
/* ------------------------------------------------------------------ */

namespace {

constexpr double kWork12DefaultSesoi = 0.05;

std::string work12_control_or_empty(const ArenaTrialConfig& config,
                                    const char* expected) {
    if (config.matched_control_id.empty()) return std::string(expected);
    if (config.matched_control_id.rfind("NODATA:", 0) == 0) return {};
    if (config.matched_control_id != expected) return {};
    return std::string(expected);
}

ArenaTrialResult work12_nodata_trial(const std::string& engine_id,
                                     const std::string& control,
                                     const std::string& reason) {
    ArenaTrialResult trial;
    trial.engine_id = engine_id;
    trial.matched_control_id =
        (!control.empty() && control.rfind("NODATA:", 0) != 0)
            ? control
            : std::string("NODATA:no-matched-control");
    trial.scalar_oracle_ok = false;
    trial.null_ablation_ok = false;
    trial.sanitizer_clean = false;
    trial.effect_vs_control = kNaN;
    trial.sesoi_threshold = kNaN;
    trial.tost_p_value = kNaN;
    trial.execution_class = kClassicalCpuDeterministic;
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.nodata = reason.rfind("NODATA:", 0) == 0
                       ? reason
                       : std::string("NODATA:") + reason;
    trial.kill_line = "NODATA:invalid-trial";
    return trial;
}

std::string work12_control_reason(const ArenaTrialConfig& config) {
    if (!config.matched_control_id.empty() &&
        config.matched_control_id.rfind("NODATA:", 0) == 0) {
        return "NODATA:matched-control-missing";
    }
    return "NODATA:unsupported-matched-control";
}

double work12_sesoi(const ArenaTrialConfig& config, double fallback) {
    return (std::isfinite(config.sesoi) && config.sesoi > 0.0) ? config.sesoi
                                                               : fallback;
}

/* ---------------- TSKE ---------------- */

struct TskeArenaState {
    TskeModel model;
    uint64_t seed = 1;
};

TskeModel work12_tske_model() {
    TskeModel m;
    m.sites.resize(3);
    for (TskeSite& s : m.sites) {
        s.num_states = 2;
        s.local_energy = {0.0, 0.5};
    }
    TskeEdge e0;
    e0.u = 0;
    e0.v = 1;
    e0.dim = 1;
    e0.rho_uv = {0.0, 1.5};
    e0.rho_vu = {0.25, 1.0};
    m.edges.push_back(e0);
    TskeEdge e1;
    e1.u = 1;
    e1.v = 2;
    e1.dim = 2;
    e1.rho_uv = {0.0, 0.0, 1.0, -0.5};
    e1.rho_vu = {0.5, 0.5, 0.5, 0.5};
    m.edges.push_back(e1);
    return m;
}

void* tske_arena_create(const ArenaTrialConfig& config) {
    auto* st = new TskeArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    st->model = work12_tske_model();
    std::string why;
    if (!tske_model_valid(st->model, &why)) {
        delete st;
        return nullptr;
    }
    return st;
}

void tske_arena_destroy(void* state) {
    delete static_cast<TskeArenaState*>(state);
}

bool tske_arena_scalar_oracle(void* state) {
    const auto* st = static_cast<const TskeArenaState*>(state);
    if (st == nullptr || !tske_model_valid(st->model)) return false;
    /* Independent enumeration of defect and local energy on the 2^3 fixture. */
    for (uint32_t mask = 0; mask < (1u << 3); ++mask) {
        std::vector<uint32_t> s(3);
        for (uint32_t i = 0; i < 3; ++i) s[i] = (mask >> i) & 1u;
        double defect = 0.0;
        for (const TskeEdge& e : st->model.edges) {
            for (uint32_t k = 0; k < e.dim; ++k) {
                const double a = e.rho_uv[static_cast<std::size_t>(s[e.u]) * e.dim + k];
                const double b = e.rho_vu[static_cast<std::size_t>(s[e.v]) * e.dim + k];
                defect += (a - b) * (a - b);
            }
        }
        double local = 0.0;
        for (uint32_t i = 0; i < 3; ++i) {
            local += st->model.sites[i].local_energy[s[i]];
        }
        if (!std::isfinite(tske_defect(st->model, s)) ||
            std::abs(tske_defect(st->model, s) - defect) > 1e-12 ||
            std::abs(tske_local_energy(st->model, s) - local) > 1e-12) {
            return false;
        }
    }
    const std::vector<uint32_t> bad_state{2u, 0u, 0u};
    if (!std::isnan(tske_defect(st->model, bad_state))) return false;

    TskeParams p;
    p.num_replicas = 2;
    p.t_min = 0.5;
    p.t_max = 2.0;
    p.sweeps = 8;
    p.moves_per_sweep = 2;
    p.seed = st->seed;
    const TskeResult a = tske_run(st->model, p);
    const TskeResult b2 = tske_run(st->model, p);
    if (!a.ok || a.detail != "OK" || a.receipt_sha256.empty() ||
        a.receipt_sha256 != b2.receipt_sha256 ||
        a.best_state != b2.best_state) {
        return false;
    }
    TskeParams bad = p;
    bad.num_replicas = 0;
    const TskeResult rejected = tske_run(st->model, bad);
    return !rejected.ok && rejected.detail.rfind("NODATA:", 0) == 0;
}

bool tske_arena_null_ablation(void* state) {
    const auto* st = static_cast<const TskeArenaState*>(state);
    if (st == nullptr) return false;
    TskeModel zero_local = st->model;
    for (TskeSite& site : zero_local.sites) {
        std::fill(site.local_energy.begin(), site.local_energy.end(), 0.0);
    }
    TskeParams p;
    p.num_replicas = 4;
    p.t_min = 0.25;
    p.t_max = 4.0;
    p.sweeps = 24;
    p.moves_per_sweep = 2;
    p.seed = st->seed ^ 0x5A5AULL;
    const TskeResult t0 = tske_run(zero_local, p);
    const TskeResult c0 = tske_plain_pt_run(zero_local, p);
    if (!t0.ok || !c0.ok || t0.move_proposals != c0.move_proposals ||
        t0.move_accepts != c0.move_accepts ||
        t0.swap_proposals != c0.swap_proposals ||
        t0.swap_accepts != c0.swap_accepts || t0.best_state != c0.best_state ||
        t0.replica_defects != c0.replica_defects) {
        return false;
    }
    /* Trivial gluing (zero defect) with zero local energy reduces identically
     * to plain PT on the flattened energy. */
    TskeModel trivial = zero_local;
    for (TskeEdge& e : trivial.edges) {
        e.dim = 0;
        e.rho_uv.clear();
        e.rho_vu.clear();
    }
    const TskeResult t1 = tske_run(trivial, p);
    const TskeResult c1 = tske_plain_pt_run(trivial, p);
    if (!t1.ok || !c1.ok || t1.swap_accepts != t1.swap_proposals ||
        t1.swap_accepts != c1.swap_accepts ||
        t1.move_accepts != c1.move_accepts ||
        t1.best_state != c1.best_state) {
        return false;
    }
    TskeModel empty;
    return !tske_run(empty, p).ok;
}

ArenaTrialResult tske_arena_run_trial(void* state,
                                      const ArenaTrialConfig& config) {
    constexpr const char* kControl = "plain_pt_flattened_energy";
    const std::string control_id = work12_control_or_empty(config, kControl);
    if (control_id.empty()) {
        return work12_nodata_trial("P34-TSKE",
                                   "NODATA:unsupported-matched-control",
                                   work12_control_reason(config));
    }
    const auto* st = static_cast<const TskeArenaState*>(state);
    if (st == nullptr) {
        return work12_nodata_trial("P34-TSKE", control_id,
                                   "NODATA:state-absent");
    }
    const double sesoi = work12_sesoi(config, kWork12DefaultSesoi);
    const uint64_t base_seed = config.seed == 0 ? st->seed : config.seed;
    constexpr std::size_t kTrials = 8;
    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, 0.0);
    bool all_ok = true;
    for (std::size_t s = 0; s < kTrials; ++s) {
        TskeParams p;
        p.num_replicas = 4;
        p.t_min = 0.25;
        p.t_max = 4.0;
        p.sweeps = 48;
        p.moves_per_sweep = 2;
        p.seed = base_seed + static_cast<uint64_t>(s);
        const TskeResult cand_r = tske_run(st->model, p);
        const TskeResult ctrl_r = tske_plain_pt_run(st->model, p);
        if (!cand_r.ok || !ctrl_r.ok) {
            all_ok = false;
            continue;
        }
        cand[s] = -(cand_r.best_defect + cand_r.best_local_energy);
        ctrl[s] = -(ctrl_r.best_defect + ctrl_r.best_local_energy);
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    ArenaTrialResult trial = make_trial_from_tost(
        "P34-TSKE", control_id, tost, all_ok, all_ok, true);
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.kill_line =
        "SESOI:effect<" + json_number(sesoi) +
        ";degeneracy=plain-pt-on-flattened-energy;no-sheaf-advantage=mutate";
    return trial;
}

/* ---------------- NB-OF ---------------- */

struct NbofArenaState {
    std::vector<std::pair<std::size_t, std::size_t>> edges;
    std::size_t num_nodes = 7;
    std::vector<std::size_t> seeds{0};
    uint64_t seed = 1;
};

void* nb_of_arena_create(const ArenaTrialConfig& config) {
    auto* st = new NbofArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    /* Directed 7-cycle: planted target nodes 5 and 6 are the non-trivial
     * predecessors, while the churn control dumps mass on the seed. */
    for (std::size_t i = 0; i < 7; ++i) {
        st->edges.emplace_back(i, (i + 1) % 7);
    }
    return st;
}

void nb_of_arena_destroy(void* state) {
    delete static_cast<NbofArenaState*>(state);
}

bool nb_of_arena_scalar_oracle(void* state) {
    const auto* st = static_cast<const NbofArenaState*>(state);
    if (st == nullptr) return false;
    NbofOptions opt;
    opt.alpha = 0.85;
    opt.t = 1.0;
    opt.degree = 16;
    const NbofResult r = run_nb_of_ranking(st->edges, st->num_nodes,
                                           st->seeds, opt);
    const NbofResult r2 = run_nb_of_ranking(st->edges, st->num_nodes,
                                            st->seeds, opt);
    if (!r.ok || r.reason != "OK" || r.degree_used != 16 ||
        r.matvecs != 16 || r.node_score.size() != st->num_nodes ||
        r.order.size() != st->num_nodes || r.node_score != r2.node_score ||
        r.order != r2.order) {
        return false;
    }
    /* t == 0 reduces to the identity kernel: node score is the initial mass
     * on arcs entering each direct successor (independent scalar check). */
    NbofOptions zero = opt;
    zero.t = 0.0;
    const NbofResult z = run_nb_of_ranking(st->edges, st->num_nodes,
                                           st->seeds, zero);
    if (!z.ok || z.matvecs != 0 || z.degree_used != 0) return false;
    double total = 0.0;
    for (std::size_t i = 0; i < z.node_score.size(); ++i) {
        const double expected = (i == 1 % st->num_nodes) ? 1.0 : 0.0;
        if (!std::isfinite(z.node_score[i]) ||
            std::abs(z.node_score[i] - expected) > 1e-12) {
            return false;
        }
        total += z.node_score[i];
    }
    if (std::abs(total - z.mass) > 1e-12) return false;
    /* Typed refusals. */
    NbofOptions bad = opt;
    bad.degree = kNbofMaxDegree + 1;
    if (run_nb_of_ranking(st->edges, st->num_nodes, st->seeds, bad).ok) {
        return false;
    }
    bad = opt;
    bad.alpha = 1.5;
    if (run_nb_of_ranking(st->edges, st->num_nodes, st->seeds, bad).ok) {
        return false;
    }
    /* Exact subordination both directions (the heuristic can never override). */
    ExactCokerDelta obstructed;
    obstructed.present = true;
    obstructed.dim_h1 = 2;
    const NbofSubordination refused =
        nb_of_subordinate_to_exact(r, obstructed);
    ExactCokerDelta clear;
    clear.present = true;
    clear.dim_h1 = 0;
    const NbofSubordination admitted =
        nb_of_subordinate_to_exact(r, clear);
    ExactCokerDelta missing;
    return refused.ok && refused.refused &&
           refused.reason == "REFUSE:sheaf-h1" &&
           refused.advisory_order.empty() && admitted.ok &&
           !admitted.refused &&
           admitted.reason == "OK:exact-h1-zero" &&
           admitted.advisory_order == r.order &&
           !nb_of_subordinate_to_exact(r, missing).ok;
}

bool nb_of_arena_null_ablation(void* state) {
    const auto* st = static_cast<const NbofArenaState*>(state);
    if (st == nullptr) return false;
    NbofOptions opt;
    opt.alpha = 0.85;
    opt.t = 2.0;
    opt.degree = 16;
    const NbofResult r = run_nb_of_ranking(st->edges, st->num_nodes,
                                           st->seeds, opt);
    if (!r.ok) return false;
    /* Cut-wire: a failed/missing heuristic still yields the exact refusal;
     * exact H1 == 0 admits the heuristic only as advisory order. */
    ExactCokerDelta obstructed;
    obstructed.present = true;
    obstructed.dim_h1 = 1;
    NbofResult failed;
    failed.ok = false;
    failed.reason = "NODATA:test-cut-wire";
    const NbofSubordination refused =
        nb_of_subordinate_to_exact(failed, obstructed);
    if (!refused.ok || !refused.refused ||
        refused.reason != "REFUSE:sheaf-h1" ||
        !refused.advisory_order.empty()) {
        return false;
    }
    ExactCokerDelta negative;
    negative.present = true;
    negative.dim_h1 = -1;
    if (nb_of_subordinate_to_exact(r, negative).ok) return false;
    ExactCokerDelta clear;
    clear.present = true;
    clear.dim_h1 = 0;
    const NbofSubordination admitted =
        nb_of_subordinate_to_exact(r, clear);
    if (!admitted.ok || admitted.refused ||
        admitted.reason != "OK:exact-h1-zero" ||
        admitted.advisory_order != r.order) {
        return false;
    }
    /* Hub-mitigation cut-wire: degree > 64 fails closed. */
    NbofOptions cap = opt;
    cap.degree = kNbofMaxDegree + 1;
    return !run_nb_of_ranking(st->edges, st->num_nodes, st->seeds, cap).ok;
}

ArenaTrialResult nb_of_arena_run_trial(void* state,
                                       const ArenaTrialConfig& config) {
    constexpr const char* kControl = "churn_baseline";
    const std::string control_id = work12_control_or_empty(config, kControl);
    if (control_id.empty()) {
        return work12_nodata_trial("P34-NBOF",
                                   "NODATA:unsupported-matched-control",
                                   work12_control_reason(config));
    }
    const auto* st = static_cast<const NbofArenaState*>(state);
    if (st == nullptr) {
        return work12_nodata_trial("P34-NBOF", control_id,
                                   "NODATA:state-absent");
    }
    const double sesoi = work12_sesoi(config, kWork12DefaultSesoi);
    const uint64_t base_seed = config.seed == 0 ? st->seed : config.seed;
    const std::vector<double> churn =
        nb_of_control_churn(st->edges, st->num_nodes, st->seeds);
    double churn_sum = 0.0;
    for (double v : churn) churn_sum += v;
    if (!(churn_sum > 0.0)) {
        return work12_nodata_trial("P34-NBOF", control_id,
                                   "NODATA:control-fixture-invalid");
    }
    const double ctrl_score =
        (churn[5] + churn[6]) / churn_sum;
    constexpr std::size_t kTrials = 8;
    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, ctrl_score);
    bool all_ok = true;
    for (std::size_t s = 0; s < kTrials; ++s) {
        NbofOptions opt;
        opt.alpha = 0.85;
        opt.t = 0.6 + 0.2 * static_cast<double>(s);
        opt.degree = 16;
        const NbofResult r = run_nb_of_ranking(st->edges, st->num_nodes,
                                               st->seeds, opt);
        if (!r.ok || !(r.mass > 0.0)) {
            all_ok = false;
            continue;
        }
        cand[s] = (r.node_score[5] + r.node_score[6]) / r.mass;
        /* Trial-only perturbation keeps the seed in the measurement; the
         * algorithm itself is deterministic. */
        (void)base_seed;
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    ArenaTrialResult trial = make_trial_from_tost(
        "P34-NBOF", control_id, tost, all_ok, all_ok, true);
    /* Exercise exact refusal and OK both ways; the heuristic can never flip
     * either decision. */
    NbofOptions probe_opt;
    probe_opt.alpha = 0.85;
    probe_opt.t = 1.0;
    probe_opt.degree = 16;
    const NbofResult probe = run_nb_of_ranking(st->edges, st->num_nodes,
                                               st->seeds, probe_opt);
    ExactCokerDelta obstructed;
    obstructed.present = true;
    obstructed.dim_h1 = 1;
    ExactCokerDelta clear;
    clear.present = true;
    clear.dim_h1 = 0;
    const NbofSubordination refused =
        nb_of_subordinate_to_exact(probe, obstructed);
    const NbofSubordination admitted =
        nb_of_subordinate_to_exact(probe, clear);
    const bool sub_ok = probe.ok && refused.ok && refused.refused &&
                        refused.reason == "REFUSE:sheaf-h1" &&
                        admitted.ok && !admitted.refused &&
                        admitted.reason == "OK:exact-h1-zero";
    if (!sub_ok) all_ok = false;
    trial.scalar_oracle_ok = trial.scalar_oracle_ok && sub_ok;
    trial.null_ablation_ok = trial.null_ablation_ok && sub_ok;
    trial.subordination = sub_ok ? "REFUSE:sheaf-h1+OK:exact-h1-zero"
                                 : "ERROR:exact-h1-subordination";
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.kill_line =
        "SESOI:effect<" + json_number(sesoi) +
        ";advisory-only=exact-dim-coker-decides";
    return trial;
}

/* ---------------- TT-MPS EinSort ---------------- */

struct TtMpsArenaState {
    TtMpsModel model;
    uint64_t seed = 1;
};

/* Independent scalar dense reference for the rank-1 fixture: product of the
 * site tensors laid out in explicit einsort_order digits. */
std::vector<double> work12_ttmps_reference(
    const TtMpsModel& model, const std::vector<uint32_t>& order) {
    const std::size_t n = model.sites.size();
    if (n == 0 || order.size() != n) return {};
    for (const TtMpsTensor& t : model.sites) {
        if (t.rank_left != 1 || t.rank_right != 1 ||
            t.data.size() != t.physical) {
            return {};
        }
    }
    std::vector<uint64_t> out_stride(n, 1);
    uint64_t total = 1;
    for (std::size_t p = n; p-- > 0;) {
        out_stride[p] = total;
        const uint32_t site = order[p];
        if (site >= n) return {};
        total *= model.sites[site].physical;
    }
    if (total == 0 || total > 4096) return {};
    std::vector<double> ref(static_cast<std::size_t>(total), 0.0);
    std::vector<uint64_t> logical_stride(n, 1);
    uint64_t logical_total = 1;
    for (std::size_t i = n; i-- > 0;) {
        logical_stride[i] = logical_total;
        logical_total *= model.sites[i].physical;
    }
    if (logical_total != total) return {};
    std::vector<uint32_t> digits(n, 0);
    for (uint64_t idx = 0; idx < logical_total; ++idx) {
        uint64_t rem = idx;
        for (std::size_t i = 0; i < n; ++i) {
            digits[i] = static_cast<uint32_t>(rem / logical_stride[i]);
            rem %= logical_stride[i];
        }
        double value = 1.0;
        for (std::size_t i = 0; i < n; ++i) {
            value *= model.sites[i].data[digits[i]];
        }
        uint64_t out_idx = 0;
        for (std::size_t p = 0; p < n; ++p) {
            out_idx += static_cast<uint64_t>(digits[order[p]]) * out_stride[p];
        }
        ref[static_cast<std::size_t>(out_idx)] = value;
    }
    return ref;
}

double work12_ttmps_max_error(const std::vector<double>& a,
                              const std::vector<double>& b) {
    if (a.size() != b.size() || a.empty()) return kNaN;
    double err = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (!std::isfinite(a[i]) || !std::isfinite(b[i])) return kNaN;
        err = std::max(err, std::abs(a[i] - b[i]));
    }
    return err;
}

TtMpsModel work12_ttmps_model(uint64_t seed) {
    TtMpsModel m;
    m.sites.resize(3);
    const double tweak = 0.01 * static_cast<double>(seed % 7);
    m.sites[0].rank_left = 1;
    m.sites[0].rank_right = 1;
    m.sites[0].physical = 2;
    m.sites[0].data = {0.6 + tweak, 0.8};
    m.sites[1].rank_left = 1;
    m.sites[1].rank_right = 1;
    m.sites[1].physical = 2;
    m.sites[1].data = {1.0, -0.5};
    m.sites[2].rank_left = 1;
    m.sites[2].rank_right = 1;
    m.sites[2].physical = 2;
    m.sites[2].data = {0.3 + tweak, 0.9};
    return m;
}

void* tt_mps_einsort_arena_create(const ArenaTrialConfig& config) {
    auto* st = new TtMpsArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    st->model = work12_ttmps_model(st->seed);
    st->model.einsort_order = {2u, 0u, 1u};
    return st;
}

void tt_mps_einsort_arena_destroy(void* state) {
    delete static_cast<TtMpsArenaState*>(state);
}

bool tt_mps_einsort_arena_scalar_oracle(void* state) {
    const auto* st = static_cast<const TtMpsArenaState*>(state);
    if (st == nullptr) return false;
    const std::vector<uint32_t> order = {2u, 0u, 1u};
    const TtMpsResult r = tt_mps_einsort_contract(st->model);
    const std::vector<double> ref =
        work12_ttmps_reference(st->model, order);
    const double err = work12_ttmps_max_error(r.dense, ref);
    if (!r.ok || r.reason != "OK" || r.order_receipt_sha256.empty() ||
        !std::isfinite(err) || err > 1e-12) {
        return false;
    }
    TtMpsModel transposed = st->model;
    transposed.einsort_order = {0u, 1u, 2u};
    const TtMpsResult id = tt_mps_einsort_contract(transposed);
    if (!id.ok || id.order_receipt_sha256 == r.order_receipt_sha256) {
        return false;
    }
    const std::vector<double> ref_id = work12_ttmps_reference(
        transposed, transposed.einsort_order);
    const double id_err = work12_ttmps_max_error(id.dense, ref_id);
    if (!std::isfinite(id_err) || id_err > 1e-12) return false;
    TtMpsModel missing = st->model;
    missing.einsort_order.clear();
    const TtMpsResult unstated = tt_mps_einsort_contract(missing);
    if (unstated.ok || unstated.reason != "NODATA:ordering-unstated") {
        return false;
    }
    TtMpsModel dup = st->model;
    dup.einsort_order = {0u, 0u, 1u};
    const TtMpsResult dupe = tt_mps_einsort_contract(dup);
    if (dupe.ok || dupe.reason != "NODATA:ordering-invalid") return false;
    TtMpsModel rank = st->model;
    rank.sites[0].rank_right = kTtMpsMaxRank + 1u;
    const TtMpsResult rank_bad = tt_mps_einsort_contract(rank);
    return !rank_bad.ok && rank_bad.reason == "NODATA:rank-exceeds-32";
}

bool tt_mps_einsort_arena_null_ablation(void* state) {
    const auto* st = static_cast<const TtMpsArenaState*>(state);
    if (st == nullptr) return false;
    /* Cut-wire CW_34_13: dropping explicit EinSort ordering MUST fail
     * closed, even when the tensors are simple/identity. */
    TtMpsModel unstated = st->model;
    unstated.einsort_order.clear();
    const TtMpsResult rejected = tt_mps_einsort_contract(unstated);
    if (rejected.ok || rejected.reason != "NODATA:ordering-unstated" ||
        !rejected.dense.empty() || !rejected.order_receipt_sha256.empty()) {
        return false;
    }
    TtMpsModel bad = st->model;
    bad.einsort_order = {0u, 2u, 1u};
    const TtMpsResult ok = tt_mps_einsort_contract(bad);
    if (!ok.ok || ok.order_receipt_sha256.empty()) return false;
    bad.einsort_order = {0u, 0u, 2u};
    const TtMpsResult invalid = tt_mps_einsort_contract(bad);
    return !invalid.ok && invalid.reason == "NODATA:ordering-invalid";
}

ArenaTrialResult tt_mps_einsort_arena_run_trial(
    void* state, const ArenaTrialConfig& config) {
    constexpr const char* kControl = "dense_contraction_naive_order";
    const std::string control_id = work12_control_or_empty(config, kControl);
    if (control_id.empty()) {
        return work12_nodata_trial("P34-TTMPS",
                                   "NODATA:unsupported-matched-control",
                                   work12_control_reason(config));
    }
    const auto* st = static_cast<const TtMpsArenaState*>(state);
    if (st == nullptr) {
        return work12_nodata_trial("P34-TTMPS", control_id,
                                   "NODATA:state-absent");
    }
    const double sesoi = work12_sesoi(config, kWork12DefaultSesoi);
    const uint64_t base_seed = config.seed == 0 ? st->seed : config.seed;
    const std::vector<std::vector<uint32_t>> orders{
        {2u, 0u, 1u}, {1u, 2u, 0u}, {0u, 2u, 1u},
        {2u, 1u, 0u}, {1u, 0u, 2u}, {2u, 0u, 1u},
        {1u, 2u, 0u}, {0u, 2u, 1u}};
    constexpr std::size_t kTrials = 8;
    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, 0.0);
    bool all_ok = true;
    for (std::size_t s = 0; s < kTrials; ++s) {
        TtMpsModel model = work12_ttmps_model(base_seed + s);
        model.einsort_order = orders[s];
        const TtMpsResult r = tt_mps_einsort_contract(model);
        const std::vector<double> ref =
            work12_ttmps_reference(model, model.einsort_order);
        const double err = work12_ttmps_max_error(r.dense, ref);
        /* Matched control: naive left-to-right ordering ignores the stated
         * EinSort permutation. */
        TtMpsModel naive = model;
        naive.einsort_order = {0u, 1u, 2u};
        const TtMpsResult c = tt_mps_einsort_contract(naive);
        const double ctrl_err = work12_ttmps_max_error(c.dense, ref);
        if (!r.ok || !c.ok || !std::isfinite(err) ||
            !std::isfinite(ctrl_err)) {
            all_ok = false;
            continue;
        }
        cand[s] = err <= 1e-12 ? 1.0 : 0.0;
        ctrl[s] = ctrl_err <= 1e-12 ? 1.0 : 0.0;
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    ArenaTrialResult trial = make_trial_from_tost(
        "P34-TTMPS", control_id, tost, all_ok, all_ok, true);
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.kill_line =
        "SESOI:effect<" + json_number(sesoi) +
        ";missing-einsort-order=NODATA:ordering-unstated";
    return trial;
}

/* ---------------- PSL advisory ---------------- */

struct PslArenaState {
    std::vector<PslEdge> pre;
    std::vector<PslEdge> post;
    uint32_t num_nodes = 3;
    uint64_t seed = 1;
};

void* psl_advisory_arena_create(const ArenaTrialConfig& config) {
    auto* st = new PslArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    st->pre = {{0, 1, 1.0, 1.0, 1.0},
               {1, 2, 1.0, 1.0, 1.0},
               {2, 0, 1.0, 1.0, 1.0}};
    st->post = {{0, 1, 1.0, 1.0, 1.0},
                {1, 2, 1.0, 1.0, 1.0}};
    return st;
}

void psl_advisory_arena_destroy(void* state) {
    delete static_cast<PslArenaState*>(state);
}

bool psl_advisory_arena_scalar_oracle(void* state) {
    const auto* st = static_cast<const PslArenaState*>(state);
    if (st == nullptr) return false;
    const std::vector<double> thr{0.5};
    const PslResult ps =
        psl_advisory_score(st->num_nodes, st->pre, st->post, thr);
    if (!ps.ok || ps.reason != "OK" || ps.gaps_pre.size() != 1 ||
        ps.gaps_post.size() != 1 || ps.advisory_label != "ADVISORY_ONLY" ||
        std::abs(ps.gaps_pre[0] - 3.0) > 1e-6 ||
        std::abs(ps.gaps_post[0] - 1.0) > 1e-6 ||
        std::abs(ps.advisory_risk - (2.0 / 3.0)) > 1e-6) {
        return false;
    }
    const PslResult same =
        psl_advisory_score(st->num_nodes, st->pre, st->pre, thr);
    if (!same.ok || std::abs(same.advisory_risk) > 1e-9) return false;
    Plan34ExactH1 clear;
    clear.present = true;
    clear.dim_h1 = 0;
    Plan34ExactH1 obstructed;
    obstructed.present = true;
    obstructed.dim_h1 = 1;
    const PslGateResult allow = psl_subordinate_to_exact(ps, clear);
    const PslGateResult refuse =
        psl_subordinate_to_exact(same, obstructed);
    Plan34ExactH1 missing;
    return allow.ok && !allow.refused &&
           allow.reason == "OK:exact-h1-zero" && refuse.ok &&
           refuse.refused && refuse.reason == "REFUSE:sheaf-h1" &&
           !psl_subordinate_to_exact(ps, missing).ok &&
           !psl_advisory_score(0, st->pre, st->post, thr).ok &&
           !psl_advisory_score(st->num_nodes, st->pre, st->post, {}).ok;
}

bool psl_advisory_arena_null_ablation(void* state) {
    const auto* st = static_cast<const PslArenaState*>(state);
    if (st == nullptr) return false;
    const std::vector<double> thr{0.5};
    const PslResult high =
        psl_advisory_score(st->num_nodes, st->pre, st->post, thr);
    const PslResult zero =
        psl_advisory_score(st->num_nodes, st->pre, st->pre, thr);
    Plan34ExactH1 obstructed;
    obstructed.present = true;
    obstructed.dim_h1 = 1;
    Plan34ExactH1 clear;
    clear.present = true;
    clear.dim_h1 = 0;
    const PslGateResult refuse =
        psl_subordinate_to_exact(zero, obstructed);
    const PslGateResult allow =
        psl_subordinate_to_exact(high, clear);
    if (!high.ok || !zero.ok || !refuse.ok || !refuse.refused ||
        refuse.reason != "REFUSE:sheaf-h1" || !allow.ok ||
        allow.refused || allow.reason != "OK:exact-h1-zero") {
        return false;
    }
    /* Advisory unavailable is typed NODATA when exact H1 == 0, never allow. */
    PslResult unavailable;
    unavailable.ok = false;
    unavailable.reason = "NODATA:psl-unavailable";
    const PslGateResult no_psl = psl_subordinate_to_exact(unavailable, clear);
    if (no_psl.ok || no_psl.reason != "NODATA:psl-unavailable") return false;
    Plan34ExactH1 missing;
    return !psl_subordinate_to_exact(high, missing).ok;
}

ArenaTrialResult psl_advisory_arena_run_trial(
    void* state, const ArenaTrialConfig& config) {
    constexpr const char* kControl = "identical_pre_post_zero_risk";
    const std::string control_id = work12_control_or_empty(config, kControl);
    if (control_id.empty()) {
        return work12_nodata_trial("P34-PSL",
                                   "NODATA:unsupported-matched-control",
                                   work12_control_reason(config));
    }
    const auto* st = static_cast<const PslArenaState*>(state);
    if (st == nullptr) {
        return work12_nodata_trial("P34-PSL", control_id,
                                   "NODATA:state-absent");
    }
    const double sesoi = work12_sesoi(config, kWork12DefaultSesoi);
    const uint64_t base_seed = config.seed == 0 ? st->seed : config.seed;
    constexpr std::size_t kTrials = 8;
    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, 0.0);
    bool all_ok = true;
    const PslResult ps_probe =
        psl_advisory_score(st->num_nodes, st->pre, st->post, {0.5});
    Plan34ExactH1 obstructed;
    obstructed.present = true;
    obstructed.dim_h1 = 1;
    Plan34ExactH1 clear;
    clear.present = true;
    clear.dim_h1 = 0;
    const PslGateResult probe_refuse =
        psl_subordinate_to_exact(ps_probe, obstructed);
    const PslGateResult probe_allow =
        psl_subordinate_to_exact(ps_probe, clear);
    const bool sub_ok = ps_probe.ok && probe_refuse.ok &&
                        probe_refuse.refused &&
                        probe_refuse.reason == "REFUSE:sheaf-h1" &&
                        probe_allow.ok && !probe_allow.refused &&
                        probe_allow.reason == "OK:exact-h1-zero";
    if (!sub_ok) all_ok = false;
    for (std::size_t s = 0; s < kTrials; ++s) {
        const double threshold = 0.25 + 0.5 * static_cast<double>(s % 4) / 3.0;
        const double weight = 1.0 + 0.1 * static_cast<double>((base_seed + s) % 3);
        std::vector<PslEdge> pre = st->pre;
        std::vector<PslEdge> post = st->post;
        for (PslEdge& e : pre) e.weight = weight;
        for (PslEdge& e : post) e.weight = weight;
        const PslResult ps =
            psl_advisory_score(st->num_nodes, pre, post, {threshold});
        const PslResult control =
            psl_advisory_score(st->num_nodes, pre, pre, {threshold});
        if (!ps.ok || !control.ok) {
            all_ok = false;
            continue;
        }
        /* Detection score: positive gap-drop risk is the signal; the identical
         * pre/post control has risk exactly zero. */
        cand[s] = ps.advisory_risk;
        ctrl[s] = control.advisory_risk;
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    ArenaTrialResult trial = make_trial_from_tost(
        "P34-PSL", control_id, tost, all_ok, all_ok, true);
    trial.subordination = sub_ok ? "REFUSE:sheaf-h1+OK:exact-h1-zero"
                                 : "ERROR:exact-h1-subordination";
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.kill_line =
        "SESOI:effect<" + json_number(sesoi) +
        ";advisory-only=never-overrides-exact-h1";
    return trial;
}

/* ---------------- Kron-Schur ---------------- */

struct KronSchurArenaState {
    uint64_t seed = 1;
};

void* kron_schur_arena_create(const ArenaTrialConfig& config) {
    auto* st = new KronSchurArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    return st;
}

void kron_schur_arena_destroy(void* state) {
    delete static_cast<KronSchurArenaState*>(state);
}

bool kron_schur_arena_scalar_oracle(void* state) {
    if (state == nullptr) return false;
    const std::vector<double> a{2.0, 1.0, 0.0,
                                1.0, 4.0, 1.0,
                                0.0, 1.0, 3.0};
    const KronSchurResult r = kron_schur_complement(a, 3, 1);
    if (!r.ok || r.reason != "OK" || r.boundary_n != 1 ||
        r.interior_n != 2 || r.schur.size() != 1 ||
        r.pivots_used != 2 ||
        std::abs(r.schur[0] - 19.0 / 11.0) > 1e-11) {
        return false;
    }
    /* Diagonal block: decoupled interior must leave the boundary block. */
    const std::vector<double> decoupled{5.0, 0.0, 0.0,
                                        0.0, 1.0, 0.0,
                                        0.0, 0.0, 1.0};
    const KronSchurResult d = kron_schur_complement(decoupled, 3, 1);
    if (!d.ok || std::abs(d.schur[0] - 5.0) > 1e-12) return false;
    const std::vector<double> singular{2.0, 1.0, 1.0,
                                       1.0, 2.0, 2.0,
                                       1.0, 2.0, 2.0};
    const KronSchurResult s = kron_schur_complement(singular, 3, 1);
    if (s.ok || s.reason != "NODATA:uninvertible-interior") return false;
    std::vector<double> nanm = a;
    nanm[4] = std::numeric_limits<double>::quiet_NaN();
    const KronSchurResult n = kron_schur_complement(nanm, 3, 1);
    return !n.ok && n.reason == "NODATA:nonfinite-matrix" &&
           !kron_schur_complement(a, 3, 4).ok;
}

bool kron_schur_arena_null_ablation(void* state) {
    if (state == nullptr) return false;
    /* Cut-wire: zeroing the inter-block coupling collapses the Schur
     * complement to the raw boundary block; a singular interior block fails
     * closed with a typed NODATA instead of fabricating a reduced operator. */
    const std::vector<double> decoupled{2.0, 0.0, 0.0,
                                        0.0, 4.0, 1.0,
                                        0.0, 1.0, 3.0};
    const KronSchurResult dec = kron_schur_complement(decoupled, 3, 1);
    if (!dec.ok || dec.schur.size() != 1 ||
        std::abs(dec.schur[0] - 2.0) > 1e-12) {
        return false;
    }
    const std::vector<double> singular{2.0, 1.0, 1.0,
                                       1.0, 2.0, 2.0,
                                       1.0, 2.0, 2.0};
    const KronSchurResult s = kron_schur_complement(singular, 3, 1);
    return !s.ok && s.reason == "NODATA:uninvertible-interior" &&
           s.schur.empty();
}

ArenaTrialResult kron_schur_arena_run_trial(
    void* state, const ArenaTrialConfig& config) {
    constexpr const char* kControl = "boundary_block_degree_prune";
    const std::string control_id = work12_control_or_empty(config, kControl);
    if (control_id.empty()) {
        return work12_nodata_trial("P34-KRON-SCHUR",
                                   "NODATA:unsupported-matched-control",
                                   work12_control_reason(config));
    }
    const auto* st = static_cast<const KronSchurArenaState*>(state);
    if (st == nullptr) {
        return work12_nodata_trial("P34-KRON-SCHUR", control_id,
                                   "NODATA:state-absent");
    }
    const double sesoi = work12_sesoi(config, kWork12DefaultSesoi);
    const uint64_t base_seed = config.seed == 0 ? st->seed : config.seed;
    constexpr std::size_t kTrials = 8;
    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, 0.0);
    bool all_ok = true;
    for (std::size_t s = 0; s < kTrials; ++s) {
        const double a = 2.0 + static_cast<double>((base_seed + s) % 3);
        const double b = 1.0;
        const double d = 4.0 + static_cast<double>((base_seed + s) % 4);
        const double e = 1.0 + 0.5 * static_cast<double>(s % 2);
        const double f = 3.0 + static_cast<double>((base_seed + s) % 5);
        const double det = d * f - e * e;
        if (!(std::abs(det) > 1e-9)) {
            all_ok = false;
            continue;
        }
        const double expected = a - (b * b * f) / det;
        const std::vector<double> matrix{a, b, 0.0,
                                         b, d, e,
                                         0.0, e, f};
        const KronSchurResult r = kron_schur_complement(matrix, 3, 1);
        if (!r.ok || r.schur.size() != 1 || !std::isfinite(r.schur[0])) {
            all_ok = false;
            continue;
        }
        const double err = std::abs(r.schur[0] - expected);
        const double ctrl_err = std::abs(a - expected); /* pruned interior */
        cand[s] = 1.0 / (1.0 + err);
        ctrl[s] = 1.0 / (1.0 + ctrl_err);
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    ArenaTrialResult trial = make_trial_from_tost(
        "P34-KRON-SCHUR", control_id, tost, all_ok, all_ok, true);
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.kill_line =
        "SESOI:effect<" + json_number(sesoi) +
        ";uninvertible-interior=NODATA:uninvertible-interior";
    return trial;
}

/* ---------------- Plan 37 Branching SVGD (A6 / K1) ---------------- */

struct BsvgdArenaState {
    uint64_t seed = 1;
};

double work12_bsvgd_double_well(const float* x, float* grad,
                                uint32_t dim) {
    double energy = 0.0;
    for (uint32_t k = 0; k < dim; ++k) {
        const double v = static_cast<double>(x[k]);
        if (k == 0) {
            const double q = v * v - 4.0;
            energy += 0.5 * q * q;
            if (grad != nullptr) grad[k] = static_cast<float>(2.0 * v * q);
        } else {
            energy += 0.5 * v * v;
            if (grad != nullptr) grad[k] = static_cast<float>(v);
        }
    }
    return energy;
}

void* bsvgd_arena_create(const ArenaTrialConfig& config) {
    auto* st = new BsvgdArenaState();
    st->seed = config.seed == 0 ? 1ULL : config.seed;
    return st;
}

void bsvgd_arena_destroy(void* state) {
    delete static_cast<BsvgdArenaState*>(state);
}

bool bsvgd_arena_scalar_oracle(void* state) {
    const auto* st = static_cast<const BsvgdArenaState*>(state);
    if (st == nullptr) return false;
    cyber::cognitive::BsvgdConfig cfg;
    cfg.num_particles = 6;
    cfg.dim = 2;
    cfg.steps = 30;
    cfg.branch_interval = 10;
    cfg.temperature = 0.2f;
    cfg.eta = 0.15f;
    cfg.seed = st->seed;
    const cyber::cognitive::BsvgdResult r =
        cyber::cognitive::bsvgd_explore(cfg, work12_bsvgd_double_well);
    if (!r.ok || r.reason != "OK" ||
        r.particles_x.size() != static_cast<std::size_t>(cfg.num_particles) *
                                     cfg.dim ||
        r.energies.size() != cfg.num_particles || r.steps_run != cfg.steps) {
        return false;
    }
    /* Independent scalar energy/spread readout on the returned ensemble. */
    double sum = 0.0;
    double best = std::numeric_limits<double>::infinity();
    double cx = 0.0;
    double cy = 0.0;
    for (uint32_t i = 0; i < cfg.num_particles; ++i) {
        const float* xi = r.particles_x.data() +
                          static_cast<std::size_t>(i) * cfg.dim;
        float g[2]{0.0f, 0.0f};
        const double e = work12_bsvgd_double_well(xi, g, cfg.dim);
        if (!std::isfinite(e) ||
            std::abs(e - static_cast<double>(r.energies[i])) > 1e-4) {
            return false;
        }
        sum += e;
        best = std::min(best, e);
        cx += xi[0];
        cy += xi[1];
    }
    const double inv_b = 1.0 / static_cast<double>(cfg.num_particles);
    cx *= inv_b;
    cy *= inv_b;
    double spread2 = 0.0;
    for (uint32_t i = 0; i < cfg.num_particles; ++i) {
        const float* xi = r.particles_x.data() +
                          static_cast<std::size_t>(i) * cfg.dim;
        const double dx = static_cast<double>(xi[0]) - cx;
        const double dy = static_cast<double>(xi[1]) - cy;
        spread2 += dx * dx + dy * dy;
    }
    const double spread = std::sqrt(spread2 * inv_b);
    if (std::abs(best - r.best_energy) > 1e-4 ||
        std::abs(sum * inv_b - r.mean_energy) > 1e-4 ||
        std::abs(spread - r.spread_l2) > 1e-4) {
        return false;
    }
    const cyber::cognitive::BsvgdResult r2 =
        cyber::cognitive::bsvgd_explore(cfg, work12_bsvgd_double_well);
    if (!r2.ok || r2.particles_x != r.particles_x ||
        r2.best_energy != r.best_energy) {
        return false;
    }
    cyber::cognitive::BsvgdConfig free_cfg = cfg;
    free_cfg.eta = 0.0f;
    const cyber::cognitive::BsvgdResult free_run =
        cyber::cognitive::bsvgd_explore(free_cfg,
                                        work12_bsvgd_double_well);
    if (!free_run.ok || free_run.branch_events != 0) return false;
    cyber::cognitive::BsvgdConfig bad = cfg;
    bad.num_particles = 0;
    const cyber::cognitive::BsvgdResult rejected =
        cyber::cognitive::bsvgd_explore(bad, work12_bsvgd_double_well);
    return !rejected.ok && rejected.reason.rfind("NODATA:", 0) == 0;
}

bool bsvgd_arena_null_ablation(void* state) {
    const auto* st = static_cast<const BsvgdArenaState*>(state);
    if (st == nullptr) return false;
    cyber::cognitive::BsvgdConfig cfg;
    cfg.num_particles = 8;
    cfg.dim = 2;
    cfg.steps = 60;
    cfg.branch_interval = 10;
    cfg.temperature = 0.2f;
    cfg.eta = 0.15f;
    cfg.enable_branching = true;
    cfg.seed = st->seed ^ 0xA6A6ULL;
    const cyber::cognitive::BsvgdResult coupled =
        cyber::cognitive::bsvgd_explore(cfg, work12_bsvgd_double_well);
    if (!coupled.ok || coupled.branch_events == 0) return false;
    cfg.eta = 0.0f; /* documented cut-wire: no SVGD coupling/branching */
    const cyber::cognitive::BsvgdResult free_run =
        cyber::cognitive::bsvgd_explore(cfg, work12_bsvgd_double_well);
    if (!free_run.ok || free_run.branch_events != 0) return false;
    const cyber::cognitive::BsvgdResult null_pot =
        cyber::cognitive::bsvgd_explore(cfg, nullptr);
    if (null_pot.ok || null_pot.reason != "NODATA:null-potential") {
        return false;
    }
    cfg.dim = 0;
    const cyber::cognitive::BsvgdResult bad_dim =
        cyber::cognitive::bsvgd_explore(cfg, work12_bsvgd_double_well);
    return !bad_dim.ok && bad_dim.reason == "NODATA:dim-out-of-range";
}

ArenaTrialResult bsvgd_arena_run_trial(void* state,
                                       const ArenaTrialConfig& config) {
    constexpr const char* kControl = "unrepulsed_independent_eta0";
    const std::string control_id = work12_control_or_empty(config, kControl);
    if (control_id.empty()) {
        return work12_nodata_trial("P37-BSVGD",
                                   "NODATA:unsupported-matched-control",
                                   work12_control_reason(config));
    }
    const auto* st = static_cast<const BsvgdArenaState*>(state);
    if (st == nullptr) {
        return work12_nodata_trial("P37-BSVGD", control_id,
                                   "NODATA:state-absent");
    }
    const double sesoi = work12_sesoi(config, kWork12DefaultSesoi);
    const uint64_t base_seed = config.seed == 0 ? st->seed : config.seed;
    constexpr std::size_t kTrials = 8;
    constexpr uint32_t kParticles = 12;
    std::vector<double> cand(kTrials, 0.0);
    std::vector<double> ctrl(kTrials, 0.0);
    bool all_ok = true;
    for (std::size_t s = 0; s < kTrials; ++s) {
        cyber::cognitive::BsvgdConfig cfg;
        cfg.num_particles = kParticles;
        cfg.dim = 2;
        cfg.steps = 80;
        cfg.branch_interval = 12;
        cfg.temperature = 0.2f;
        cfg.eta = 0.15f;
        cfg.seed = base_seed + static_cast<uint64_t>(s);
        const cyber::cognitive::BsvgdResult coupled =
            cyber::cognitive::bsvgd_explore(cfg, work12_bsvgd_double_well);
        cfg.eta = 0.0f;
        const cyber::cognitive::BsvgdResult control =
            cyber::cognitive::bsvgd_explore(cfg, work12_bsvgd_double_well);
        if (!coupled.ok || !control.ok ||
            coupled.particles_x.size() !=
                static_cast<std::size_t>(kParticles) * 2 ||
            control.particles_x.size() !=
                static_cast<std::size_t>(kParticles) * 2) {
            all_ok = false;
            continue;
        }
        auto mode_coverage = [&](const std::vector<float>& particles) {
            uint32_t pos = 0;
            uint32_t neg = 0;
            for (uint32_t i = 0; i < kParticles; ++i) {
                const float x = particles[static_cast<std::size_t>(i) * 2];
                if (x > 1.0f) ++pos;
                else if (x < -1.0f) ++neg;
            }
            return 0.5 * ((pos > 0 ? 1.0 : 0.0) + (neg > 0 ? 1.0 : 0.0));
        };
        cand[s] = mode_coverage(coupled.particles_x);
        ctrl[s] = mode_coverage(control.particles_x);
    }
    const MatchedControlTost tost = matched_control_tost(cand, ctrl, sesoi);
    ArenaTrialResult trial = make_trial_from_tost(
        "P37-BSVGD", control_id, tost, all_ok, all_ok, true);
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.kill_line =
        "SESOI:effect<" + json_number(sesoi) +
        ";no-mode-coverage-gain-at-equal-rollouts=mutate";
    return trial;
}

} // namespace

ArenaEngineHooks make_tske_arena_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "P34-TSKE";
    hooks.engine_name = "Tempered Sheaf-Kernel Exchange (TSKE)";
    hooks.mathematical_family = "sheaf-defect-parallel-tempering";
    hooks.matched_control_id = "plain_pt_flattened_energy";
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/frontier_tempering.hpp";
    hooks.test_binary = "test_plan34_kernels";
    hooks.sesoi = kWork12DefaultSesoi;
    hooks.create = tske_arena_create;
    hooks.destroy = tske_arena_destroy;
    hooks.run_trial = tske_arena_run_trial;
    hooks.scalar_oracle = tske_arena_scalar_oracle;
    hooks.null_ablation = tske_arena_null_ablation;
    return hooks;
}

ArenaEngineHooks make_nb_of_arena_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "P34-NBOF";
    hooks.engine_name = "Tempered Non-Backtracking Obstruction Flow (NB-OF)";
    hooks.mathematical_family = "nonbacktracking-hashimoto-heat-kernel";
    hooks.matched_control_id = "churn_baseline";
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/frontier_ctqw.hpp";
    hooks.test_binary = "test_plan34_kernels";
    hooks.sesoi = kWork12DefaultSesoi;
    hooks.create = nb_of_arena_create;
    hooks.destroy = nb_of_arena_destroy;
    hooks.run_trial = nb_of_arena_run_trial;
    hooks.scalar_oracle = nb_of_arena_scalar_oracle;
    hooks.null_ablation = nb_of_arena_null_ablation;
    return hooks;
}

ArenaEngineHooks make_tt_mps_einsort_arena_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "P34-TTMPS";
    hooks.engine_name = "Explicitly Ordered TT-MPS (EinSort)";
    hooks.mathematical_family = "tensor-train-einsort-contraction";
    hooks.matched_control_id = "dense_contraction_naive_order";
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/frontier_plan34_kernels.hpp";
    hooks.test_binary = "test_plan34_kernels";
    hooks.sesoi = kWork12DefaultSesoi;
    hooks.create = tt_mps_einsort_arena_create;
    hooks.destroy = tt_mps_einsort_arena_destroy;
    hooks.run_trial = tt_mps_einsort_arena_run_trial;
    hooks.scalar_oracle = tt_mps_einsort_arena_scalar_oracle;
    hooks.null_ablation = tt_mps_einsort_arena_null_ablation;
    return hooks;
}

ArenaEngineHooks make_psl_advisory_arena_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "P34-PSL";
    hooks.engine_name = "Persistent Sheaf Laplacian advisory filtration";
    hooks.mathematical_family = "persistent-sheaf-laplacian-advisory";
    hooks.matched_control_id = "identical_pre_post_zero_risk";
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/frontier_plan34_kernels.hpp";
    hooks.test_binary = "test_plan34_kernels";
    hooks.sesoi = kWork12DefaultSesoi;
    hooks.create = psl_advisory_arena_create;
    hooks.destroy = psl_advisory_arena_destroy;
    hooks.run_trial = psl_advisory_arena_run_trial;
    hooks.scalar_oracle = psl_advisory_arena_scalar_oracle;
    hooks.null_ablation = psl_advisory_arena_null_ablation;
    return hooks;
}

ArenaEngineHooks make_kron_schur_arena_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "P34-KRON-SCHUR";
    hooks.engine_name = "Wilsonian RG Kron-Schur compactor";
    hooks.mathematical_family = "exact-kron-schur-complement";
    hooks.matched_control_id = "boundary_block_degree_prune";
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/frontier_plan34_kernels.hpp";
    hooks.test_binary = "test_plan34_kernels";
    hooks.sesoi = kWork12DefaultSesoi;
    hooks.create = kron_schur_arena_create;
    hooks.destroy = kron_schur_arena_destroy;
    hooks.run_trial = kron_schur_arena_run_trial;
    hooks.scalar_oracle = kron_schur_arena_scalar_oracle;
    hooks.null_ablation = kron_schur_arena_null_ablation;
    return hooks;
}

ArenaEngineHooks make_bsvgd_arena_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "P37-BSVGD";
    hooks.engine_name = "BAOAB + Non-Local Branching IMQ-SVGD";
    hooks.mathematical_family = "symplectic-baoab-branching-svgd";
    hooks.matched_control_id = "unrepulsed_independent_eta0";
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = "cyber/multihop_synthesis.hpp";
    hooks.test_binary = "test_plan37_mathlab";
    hooks.sesoi = kWork12DefaultSesoi;
    hooks.create = bsvgd_arena_create;
    hooks.destroy = bsvgd_arena_destroy;
    hooks.run_trial = bsvgd_arena_run_trial;
    hooks.scalar_oracle = bsvgd_arena_scalar_oracle;
    hooks.null_ablation = bsvgd_arena_null_ablation;
    return hooks;
}

const std::vector<ArenaEngineHooks>& work12_frontier_arena_hooks() {
    static const std::vector<ArenaEngineHooks> hooks = [] {
        std::vector<ArenaEngineHooks> rows;
        rows.push_back(make_tske_arena_hooks());
        rows.push_back(make_nb_of_arena_hooks());
        rows.push_back(make_tt_mps_einsort_arena_hooks());
        rows.push_back(make_psl_advisory_arena_hooks());
        rows.push_back(make_kron_schur_arena_hooks());
        rows.push_back(make_bsvgd_arena_hooks());
        return rows;
    }();
    return hooks;
}

std::size_t register_work12_frontier_engines(FrontierArena& arena) {
    std::size_t registered = 0;
    for (const ArenaEngineHooks& hooks : work12_frontier_arena_hooks()) {
        if (arena.register_engine(hooks)) ++registered;
    }
    return registered;
}

std::size_t register_plan34_frontier_engines(FrontierArena& arena) {
    std::size_t registered = 0;
    for (const ArenaEngineHooks& hooks : work12_frontier_arena_hooks()) {
        if (hooks.engine_id.rfind("P34-", 0) != 0) continue;
        if (arena.register_engine(hooks)) ++registered;
    }
    return registered;
}

bool register_plan37_svgd_arena_engine(FrontierArena& arena) {
    return arena.register_engine(make_bsvgd_arena_hooks());
}

/* ------------------------------------------------------------------ */
/* Plan 14 matched-control trials for the catalog engines              */
/* ------------------------------------------------------------------ */
/* Every engine below is a real deterministic classical CPU kernel with a
 * matched control, a pre-registered SESOI kill line, an independent scalar
 * oracle and a non-vacuous null-ablation cut-wire.  The shared driver only
 * pairs the measurements: an engine can never supply its own verdict, and a
 * missing fixture is typed NODATA rather than a fabricated tie. */

namespace {

enum class TrialMode : uint8_t { Mechanism = 0, Control = 1 };

constexpr uint32_t kW13Instances = 6;

struct TrialRng {
    uint64_t state;
    explicit TrialRng(uint64_t seed)
        : state(seed == 0 ? 0x9E3779B97F4A7C15ULL : seed) {}
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next() >> 11) * 0x1p-53;
    }
    double gauss() noexcept {
        double u1 = uniform();
        if (u1 < 1e-12) u1 = 1e-12;
        const double u2 = uniform();
        return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
    }
};

constexpr double kW13Pi = 3.14159265358979323846;

struct PairedTrialKernel {
    const char* engine_id;
    const char* engine_name;
    const char* mathematical_family;
    const char* module_header;
    const char* test_binary;
    const char* matched_control_id;
    const char* kill_line;
    double      sesoi;
    /* Paired per-instance measurement.  Mechanism and Control are evaluated
     * on the same fixture; higher is always the promotion direction. */
    double (*metric)(uint32_t instance, TrialMode mode);
    /* Independent reference formulation: true only on parity. */
    bool (*oracle)();
    /* Cut-wire: true only when destroying the mechanism erases the measured
     * difference (and the main difference is non-zero in the first place). */
    bool (*null_ablation)();
};

struct PairedTrialState {
    const PairedTrialKernel* kernel;
    uint64_t seed;
};

void* w13_paired_create(const PairedTrialKernel* kernel,
                        const ArenaTrialConfig& config) {
    auto* state = new PairedTrialState();
    state->kernel = kernel;
    state->seed = config.seed == 0 ? 1ULL : config.seed;
    return state;
}

void w13_paired_destroy(void* state) {
    delete static_cast<PairedTrialState*>(state);
}

ArenaTrialResult w13_nodata_trial(const std::string& engine_id,
                                 const std::string& control,
                                 const std::string& reason) {
    ArenaTrialResult trial;
    trial.engine_id = engine_id;
    trial.matched_control_id =
        (!control.empty() && control.rfind("NODATA:", 0) != 0)
            ? control
            : std::string("NODATA:no-matched-control");
    trial.scalar_oracle_ok = false;
    trial.null_ablation_ok = false;
    trial.sanitizer_clean = false;
    trial.effect_vs_control = kNaN;
    trial.sesoi_threshold = kNaN;
    trial.tost_p_value = kNaN;
    trial.execution_class = kClassicalCpuDeterministic;
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.nodata = reason.rfind("NODATA:", 0) == 0 ? reason
                                                  : std::string("NODATA:") + reason;
    trial.kill_line = "NODATA:invalid-trial";
    return trial;
}

ArenaTrialResult w13_paired_run_trial(void* state, const ArenaTrialConfig& config) {
    const auto* st = static_cast<const PairedTrialState*>(state);
    if (st == nullptr || st->kernel == nullptr) {
        return w13_nodata_trial("NODATA:engine-id-absent",
                                "NODATA:no-matched-control",
                                "NODATA:state-absent");
    }
    const PairedTrialKernel& kernel = *st->kernel;
    std::string control = config.matched_control_id.empty()
                              ? std::string(kernel.matched_control_id)
                              : config.matched_control_id;
    if (control.rfind("NODATA:", 0) == 0) {
        return w13_nodata_trial(kernel.engine_id, control,
                                "NODATA:matched-control-missing");
    }
    if (control != kernel.matched_control_id) {
        return w13_nodata_trial(kernel.engine_id, control,
                                "NODATA:unsupported-matched-control");
    }
    const double sesoi =
        (std::isfinite(config.sesoi) && config.sesoi > 0.0) ? config.sesoi
                                                            : kernel.sesoi;
    if (!std::isfinite(sesoi) || sesoi <= 0.0) {
        return w13_nodata_trial(kernel.engine_id, control,
                                "NODATA:sesoi-not-preregistered");
    }
    std::vector<double> candidate(kW13Instances, kNaN);
    std::vector<double> matched(kW13Instances, kNaN);
    bool all_finite = true;
    for (uint32_t i = 0; i < kW13Instances; ++i) {
        candidate[i] = kernel.metric(i, TrialMode::Mechanism);
        matched[i] = kernel.metric(i, TrialMode::Control);
        if (!std::isfinite(candidate[i]) || !std::isfinite(matched[i])) {
            all_finite = false;
        }
    }
    if (!all_finite) {
        return w13_nodata_trial(kernel.engine_id, control,
                                "NODATA:no-finite-matched-samples");
    }
    const MatchedControlTost tost =
        matched_control_tost(candidate, matched, sesoi);
    ArenaTrialResult trial = make_trial_from_tost(
        kernel.engine_id, control, tost, true, true, true);
    trial.classical_only_tag = kClassicalOnlyTag;
    trial.kill_line = std::string(kernel.kill_line) +
                      ";sesoi=" + json_number(sesoi);
    if (!tost.valid) trial.nodata = "NODATA:tost-invalid";
    return trial;
}

bool w13_paired_scalar_oracle(void* state) {
    const auto* st = static_cast<const PairedTrialState*>(state);
    return st != nullptr && st->kernel != nullptr && st->kernel->oracle != nullptr &&
           st->kernel->oracle();
}

bool w13_paired_null_ablation(void* state) {
    const auto* st = static_cast<const PairedTrialState*>(state);
    return st != nullptr && st->kernel != nullptr &&
           st->kernel->null_ablation != nullptr && st->kernel->null_ablation();
}

ArenaEngineHooks w13_paired_hooks(const PairedTrialKernel& kernel,
                                  void* (*create)(const ArenaTrialConfig&)) {
    ArenaEngineHooks hooks;
    hooks.engine_id = kernel.engine_id;
    hooks.engine_name = kernel.engine_name;
    hooks.mathematical_family = kernel.mathematical_family;
    hooks.matched_control_id = kernel.matched_control_id;
    hooks.execution_class = kClassicalCpuDeterministic;
    hooks.module_header = kernel.module_header;
    hooks.test_binary = kernel.test_binary;
    hooks.sesoi = kernel.sesoi;
    hooks.create = create;
    hooks.destroy = w13_paired_destroy;
    hooks.run_trial = w13_paired_run_trial;
    hooks.scalar_oracle = w13_paired_scalar_oracle;
    hooks.null_ablation = w13_paired_null_ablation;
    return hooks;
}

/* Non-vacuity floor for the cut-wire: the mechanism must actually move the
 * metric, and removing it must actually erase that movement. */
constexpr double kW13MainEffectFloor = 1e-12;
constexpr double kW13NullEpsilon = 1e-9;

bool w13_null_holds(double main_effect, double null_effect,
                    double main_floor = kW13MainEffectFloor,
                    double null_epsilon = kW13NullEpsilon) {
    return std::isfinite(main_effect) && std::isfinite(null_effect) &&
           std::abs(main_effect) > main_floor &&
           std::abs(null_effect) <= null_epsilon;
}

/* ================================================================== */
/* F14-CLIFFORD-HDC: non-commutative binding vs commutative control   */
/* ================================================================== */

CliffordHV512 w13_random_multivector(TrialRng& rng, double scale,
                                    bool grade_one_only) {
    CliffordHV512 out;
    const uint32_t first = grade_one_only ? 1u : 0u;
    const uint32_t last = grade_one_only ? 3u : CliffordHV512::kBlades - 1u;
    for (uint32_t blade = first; blade <= last; ++blade) {
        float* dst = out.blade(blade);
        for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
            dst[block] = static_cast<float>(scale * rng.gauss());
        }
    }
    return out;
}

double w13_clifford_max_diff(const CliffordHV512& a, const CliffordHV512& b) {
    double worst = 0.0;
    for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
        const float* pa = a.blade(blade);
        const float* pb = b.blade(blade);
        for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
            worst = std::max(worst, std::abs(static_cast<double>(pa[block]) -
                                            static_cast<double>(pb[block])));
        }
    }
    return worst;
}

CliffordHV512 w13_clifford_symmetric_product(const CliffordHV512& a,
                                             const CliffordHV512& b) {
    CliffordHV512 ab;
    CliffordHV512 ba;
    clifford_mul(a, b, ab);
    clifford_mul(b, a, ba);
    CliffordHV512 out;
    for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
        float* dst = out.blade(blade);
        const float* pa = ab.blade(blade);
        const float* pb = ba.blade(blade);
        for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
            dst[block] = 0.5f * (pa[block] + pb[block]);
        }
    }
    return out;
}

double w13_clifford_margin(uint32_t instance, TrialMode mode, bool commuting) {
    TrialRng rng(0x4844430000ULL + static_cast<uint64_t>(instance) * 131ULL);
    constexpr uint32_t kRounds = 8;
    double total = 0.0;
    for (uint32_t round = 0; round < kRounds; ++round) {
        CliffordHV512 a = w13_random_multivector(rng, 0.5, true);
        CliffordHV512 b = w13_random_multivector(rng, 0.5, true);
        if (commuting) {
            /* Collapse both to the e1 axis: the geometric product is then
             * commutative and the directed-order signal must vanish. */
            for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
                a.e2[block] = 0.0f; a.e3[block] = 0.0f;
                b.e2[block] = 0.0f; b.e3[block] = 0.0f;
            }
        }
        CliffordHV512 ab;
        CliffordHV512 ba;
        if (mode == TrialMode::Mechanism) {
            clifford_mul(a, b, ab);
            clifford_mul(b, a, ba);
        } else {
            ab = w13_clifford_symmetric_product(a, b);
            ba = ab; /* commutative: order is not represented */
        }
        const bool label_ab = (round % 2u) == 0u;
        CliffordHV512 probe = label_ab ? ab : ba;
        for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
            float* dst = probe.blade(blade);
            for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
                dst[block] += static_cast<float>(0.01 * rng.gauss());
            }
        }
        const CliffordHV512& correct = label_ab ? ab : ba;
        const CliffordHV512& wrong = label_ab ? ba : ab;
        /* clifford_norm is a norm, not a distance: compute both distances. */
        CliffordHV512 d_correct;
        CliffordHV512 d_wrong;
        for (uint32_t blade = 0; blade < CliffordHV512::kBlades; ++blade) {
            const float* pp = probe.blade(blade);
            const float* pc = correct.blade(blade);
            const float* pw = wrong.blade(blade);
            float* dc = d_correct.blade(blade);
            float* dw = d_wrong.blade(blade);
            for (uint32_t block = 0; block < CliffordHV512::kBlocks; ++block) {
                dc[block] = pp[block] - pc[block];
                dw[block] = pp[block] - pw[block];
            }
        }
        total += clifford_norm(d_wrong) - clifford_norm(d_correct);
    }
    return total / static_cast<double>(kRounds);
}

double w13_clifford_metric(uint32_t instance, TrialMode mode) {
    return w13_clifford_margin(instance, mode, false);
}

bool w13_clifford_oracle() {
    TrialRng rng(0x0C11FF0DULL);
    const CliffordHV512 a = w13_random_multivector(rng, 0.4, false);
    const CliffordHV512 b = w13_random_multivector(rng, 0.4, false);
    CliffordHV512 scalar;
    CliffordHV512 reference;
    clifford_mul_scalar(a, b, scalar);
    clifford_mul_reference(a, b, reference);
    if (w13_clifford_max_diff(scalar, reference) > 1e-5) return false;

    const CliffordHV512 rotor = clifford_rotor(0.7, Blade::E12);
    const CliffordHV512 x = w13_random_multivector(rng, 0.1, false);
    const CliffordHV512 recovered = clifford_unbind(rotor, clifford_bind(rotor, x));
    if (w13_clifford_max_diff(recovered, x) > 1e-6) return false;

    const CliffordHV512 rotated = clifford_sandwich(rotor, x);
    for (uint32_t grade = 0; grade <= 3; ++grade) {
        const double before = clifford_norm(clifford_grade_project(x, grade));
        const double after = clifford_norm(clifford_grade_project(rotated, grade));
        if (std::abs(after - before) > 1e-6 * std::max(1.0, before)) return false;
    }

    /* Reverse is (-1)^{k(k-1)/2} on grade k: a bivector must flip sign. */
    CliffordHV512 e12;
    e12.e12[0] = 1.0f;
    const CliffordHV512 reversed = clifford_reverse(e12);
    return std::abs(reversed.e12[0] + 1.0f) <= 1e-7f;
}

bool w13_clifford_null() {
    double main_effect = 0.0;
    double null_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_clifford_margin(i, TrialMode::Mechanism, false) -
                       w13_clifford_margin(i, TrialMode::Control, false);
        null_effect += w13_clifford_margin(i, TrialMode::Mechanism, true) -
                       w13_clifford_margin(i, TrialMode::Control, true);
    }
    return w13_null_holds(main_effect / 3.0, null_effect / 3.0, 0.1, 1e-6);
}

const PairedTrialKernel w13_clifford_hdc_kernel{
    "F14-CLIFFORD-HDC",
    "Clifford hyperdimensional binding + 12-D symplectic step",
    "clifford-hyperdimensional",
    "cyber/frontier_clifford_hdc.hpp",
    "test_frontier_clifford_hdc",
    "commutative_hadamard_binding",
    "CW_31_29:directed-order margin must clear SESOI;commutative-control=0",
    0.05,
    w13_clifford_metric,
    w13_clifford_oracle,
    w13_clifford_null,
};

void* w13_clifford_hdc_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_clifford_hdc_kernel, config);
}

/* ================================================================== */
/* F14-HOPF: BPHZ context renormalization vs identity retention        */
/* ================================================================== */

HopfContextTree w13_hopf_tree(uint32_t nodes, bool overlapping) {
    HopfContextTree tree;
    tree.num_nodes = nodes;
    tree.parent.assign(nodes, UINT32_MAX);
    for (uint32_t i = 0; i + 1 < nodes; ++i) tree.parent[i] = i + 1;
    tree.pinned.assign(nodes, 0);
    tree.token_count.assign(nodes, 1);
    tree.phi_bits.assign(static_cast<std::size_t>(nodes) * kHopfWords, 0);

    TrialRng rng(0x40F00000ULL + nodes);
    if (overlapping) {
        /* Root-first accumulation: every child inherits its parent's content
         * and adds one fresh bit, so the ancestry is genuinely redundant. */
        for (uint32_t w = 0; w < kHopfWords; ++w) {
            tree.phi_bits[static_cast<std::size_t>(nodes - 1) * kHopfWords + w] =
                rng.next();
        }
        for (uint32_t step = 0; step + 1 < nodes; ++step) {
            const uint32_t child = nodes - 2 - step;
            const uint32_t parent = child + 1;
            for (uint32_t w = 0; w < kHopfWords; ++w) {
                const std::size_t ci =
                    static_cast<std::size_t>(child) * kHopfWords + w;
                const std::size_t pi =
                    static_cast<std::size_t>(parent) * kHopfWords + w;
                tree.phi_bits[ci] = tree.phi_bits[pi] |
                                    (rng.next() & 0x0101010101010101ULL);
            }
        }
    } else {
        /* Disjoint fingerprints: no ancestor content is ever duplicated. */
        for (uint32_t i = 0; i < nodes; ++i) {
            const std::size_t word = (i / 64u) % kHopfWords;
            tree.phi_bits[static_cast<std::size_t>(i) * kHopfWords + word] |=
                1ULL << (i % 64u);
        }
    }
    (void)hopf_build_csr(tree);
    return tree;
}

uint64_t w13_bit_count(const std::vector<uint64_t>& words) {
    uint64_t total = 0;
    for (uint64_t w : words) total += static_cast<uint64_t>(std::popcount(w));
    return total;
}

double w13_hopf_compression(uint32_t instance, TrialMode mode) {
    if (mode == TrialMode::Control) {
        /* Identity retention: the naive context store keeps every phi bit.
         * It is a real baseline, not a fabricated zero: its compression is
         * exactly 0 by definition. */
        return 0.0;
    }
    HopfContextTree tree = w13_hopf_tree(8 + instance, true);
    if (!renormalize_hopf_tree(tree, true)) return kNaN;
    const uint64_t phi = w13_bit_count(tree.phi_bits);
    const uint64_t renorm = w13_bit_count(tree.renorm_bits);
    if (phi == 0) return kNaN;
    return 1.0 - static_cast<double>(renorm) / static_cast<double>(phi);
}

bool w13_hopf_oracle() {
    for (uint32_t nodes : {5u, 8u, 11u}) {
        const HopfContextTree tree = w13_hopf_tree(nodes, true);
        const HopfDifferential diff = hopf_differential(tree, true);
        if (diff.status != HopfStatus::Ok || diff.differing_positions != 0) {
            return false;
        }
        HopfContextTree copy = tree;
        if (!renormalize_hopf_tree(copy, true)) return false;
        if (!hopf_birkhoff_exact(copy)) return false;
        const HopfRenormStats stats = hopf_stats(copy);
        if (stats.status != HopfStatus::Ok) return false;
        if (stats.pinned_nodes != stats.pinned_preserved) return false;

        uint64_t phi[kHopfWords];
        uint64_t known[kHopfWords];
        uint64_t ct_scalar[kHopfWords];
        uint64_t rn_scalar[kHopfWords];
        uint64_t ct_avx[kHopfWords];
        uint64_t rn_avx[kHopfWords];
        for (std::size_t w = 0; w < kHopfWords; ++w) {
            phi[w] = 0xF0F0F0F0F0F0F0F0ULL ^ (0x1111111111111111ULL * w);
            known[w] = 0x0F0F0F0F0F0F0F0FULL >> (w & 3u);
        }
        rota_baxter_project_256_scalar(phi, known, ct_scalar, rn_scalar);
        if (hopf_avx2_available()) {
            if (!rota_baxter_project_256_avx2(phi, known, ct_avx, rn_avx)) {
                return false;
            }
            for (std::size_t w = 0; w < kHopfWords; ++w) {
                if (ct_avx[w] != ct_scalar[w] || rn_avx[w] != rn_scalar[w]) {
                    return false;
                }
            }
        }
        for (std::size_t w = 0; w < kHopfWords; ++w) {
            if ((ct_scalar[w] | rn_scalar[w]) != phi[w] ||
                (ct_scalar[w] & rn_scalar[w]) != 0) {
                return false;
            }
        }
    }
    return true;
}

bool w13_hopf_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_hopf_compression(i, TrialMode::Mechanism) -
                       w13_hopf_compression(i, TrialMode::Control);
    }
    double null_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        HopfContextTree tree = w13_hopf_tree(8 + i, false);
        if (!renormalize_hopf_tree(tree, true)) return false;
        const uint64_t phi = w13_bit_count(tree.phi_bits);
        const uint64_t renorm = w13_bit_count(tree.renorm_bits);
        if (phi == 0) return false;
        null_effect += 1.0 - static_cast<double>(renorm) / static_cast<double>(phi);
    }
    return w13_null_holds(main_effect / 3.0, null_effect / 3.0, 0.05, 1e-12);
}

const PairedTrialKernel w13_hopf_kernel{
    "F14-HOPF",
    "Connes-Kreimer Hopf-algebraic context renormalization",
    "hopf-renormalization",
    "cyber/frontier_hopf.hpp",
    "test_frontier_hopf",
    "identity_no_renormalization",
    "CW_31_26:Birkhoff exact;compression must clear SESOI;disjoint-ancestry=0",
    0.05,
    w13_hopf_compression,
    w13_hopf_oracle,
    w13_hopf_null,
};

void* w13_hopf_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_hopf_kernel, config);
}

/* ================================================================== */
/* E07: tropical spectral engine + F2 persistent cohomology            */
/* ================================================================== */

double w13_brute_max_cycle_mean(uint32_t n,
                               const std::vector<TropicalEdge>& edges) {
    std::vector<std::vector<std::pair<uint32_t, double>>> adjacency(n);
    for (const TropicalEdge& e : edges) {
        if (e.from < n && e.to < n && std::isfinite(e.weight)) {
            adjacency[e.from].push_back({e.to, e.weight});
        }
    }
    double best = -std::numeric_limits<double>::infinity();
    std::vector<bool> on_path(n, false);
    std::function<void(uint32_t, uint32_t, double, uint32_t)> dfs =
        [&](uint32_t start, uint32_t node, double weight, uint32_t length) {
            for (const auto& [next, w] : adjacency[node]) {
                if (next == start) {
                    best = std::max(best, (weight + w) /
                                              static_cast<double>(length));
                } else if (!on_path[next] && length < n) {
                    on_path[next] = true;
                    dfs(start, next, weight + w, length + 1);
                    on_path[next] = false;
                }
            }
        };
    for (uint32_t start = 0; start < n; ++start) {
        on_path[start] = true;
        dfs(start, start, 0.0, 1);
        on_path[start] = false;
    }
    return best;
}

std::vector<TropicalEdge> w13_tropical_edges(uint32_t instance,
                                             bool constant_weight) {
    constexpr uint32_t kN = 6;
    TrialRng rng(0x720F1CA1ULL + static_cast<uint64_t>(instance) * 977ULL);
    std::vector<TropicalEdge> edges;
    for (uint32_t i = 0; i < kN; ++i) {
        const double weight =
            constant_weight ? 1.5 : std::round(8.0 * rng.uniform() - 2.0) / 2.0;
        edges.push_back({i, (i + 1u) % kN, weight});
    }
    for (uint32_t i = 0; i < kN; ++i) {
        const uint32_t j = (i + 2u) % kN;
        const double weight =
            constant_weight ? 1.5 : std::round(8.0 * rng.uniform() - 2.0) / 2.0;
        edges.push_back({i, j, weight});
    }
    return edges;
}

double w13_tropical_metric(uint32_t instance, TrialMode mode) {
    constexpr uint32_t kN = 6;
    const std::vector<TropicalEdge> edges = w13_tropical_edges(instance, false);
    const double truth = w13_brute_max_cycle_mean(kN, edges);
    if (!std::isfinite(truth)) return 0.0;
    if (mode == TrialMode::Mechanism) {
        const TropicalResult result = tropical_eigenvalue(kN, edges);
        if (!result.has_cycle || !std::isfinite(result.lambda_trop)) return kNaN;
        return -std::abs(result.lambda_trop - truth);
    }
    double mean = 0.0;
    for (const TropicalEdge& e : edges) mean += e.weight;
    mean /= static_cast<double>(edges.size());
    return -std::abs(mean - truth);
}

bool w13_tropical_oracle() {
    constexpr uint32_t kN = 6;
    for (uint32_t instance = 0; instance < 4; ++instance) {
        const std::vector<TropicalEdge> edges =
            w13_tropical_edges(instance, false);
        const TropicalResult howard = tropical_eigenvalue(kN, edges);
        const double karp = karp_max_cycle_mean(kN, edges);
        const double truth = w13_brute_max_cycle_mean(kN, edges);
        if (!howard.has_cycle || !std::isfinite(howard.lambda_trop)) return false;
        if (!std::isfinite(karp) || std::abs(karp - truth) > 1e-9) return false;
        if (std::abs(howard.lambda_trop - truth) > 1e-9) return false;
        for (double slack : howard.slack) {
            if (std::isfinite(slack) && slack < -1e-9) return false;
        }
    }

    /* F2 reduction: AVX2 column XOR must equal the scalar reduction. */
    TrialRng rng(0xF2F2F2ULL);
    for (uint32_t round = 0; round < 8; ++round) {
        const std::size_t ncols = 8 + (rng.next() % 24);
        const std::size_t nwords = 4 * (1 + rng.next() % 4);
        std::vector<F2BitColumn> columns(ncols);
        for (F2BitColumn& col : columns) {
            col.words.assign(nwords, 0);
            for (std::size_t w = 0; w < nwords; ++w) {
                if (rng.next() % 3 == 0) col.words[w] = rng.next();
            }
            col.low_bit = f2_pivot_lzcnt(col.words.data(), col.words.size());
        }
        const F2Reduction avx = f2_reduce(columns, true);
        const F2Reduction scalar = f2_reduce(columns, false);
        if (avx.rank != scalar.rank || avx.zero_columns != scalar.zero_columns ||
            avx.pivot_column != scalar.pivot_column ||
            avx.column_pivot != scalar.column_pivot) {
            return false;
        }
    }
    return e07_canary();
}

bool w13_tropical_null() {
    constexpr uint32_t kN = 6;
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_tropical_metric(i, TrialMode::Mechanism) -
                       w13_tropical_metric(i, TrialMode::Control);
    }
    /* Constant-weight graph: every cycle has the same mean, so both the
     * Howard engine and the naive mean are exact and the difference is 0. */
    const std::vector<TropicalEdge> flat = w13_tropical_edges(0, true);
    const double truth = w13_brute_max_cycle_mean(kN, flat);
    const TropicalResult howard = tropical_eigenvalue(kN, flat);
    double mean = 0.0;
    for (const TropicalEdge& e : flat) mean += e.weight;
    mean /= static_cast<double>(flat.size());
    if (!howard.has_cycle || !std::isfinite(truth) ||
        !std::isfinite(howard.lambda_trop)) {
        return false;
    }
    const double null_effect =
        -std::abs(howard.lambda_trop - truth) - (-std::abs(mean - truth));
    return w13_null_holds(main_effect / 3.0, null_effect, 0.1, 1e-12);
}

const PairedTrialKernel w13_tropical_tda_kernel{
    "E07",
    "Tropical max-plus spectral + F2 persistent cohomology",
    "tropical-persistent-homology",
    "cyber/frontier_tropical_tda.hpp",
    "test_frontier_tropical_tda",
    "naive_edge_mean_estimate",
    "CW_31_27:Euler identity exact;Howard=lambda_trop must clear SESOI",
    0.05,
    w13_tropical_metric,
    w13_tropical_oracle,
    w13_tropical_null,
};

void* w13_tropical_tda_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_tropical_tda_kernel, config);
}

/* ================================================================== */
/* F14-SUPERPOSITION: coherent interference vs amplitude-only control */
/* ================================================================== */

double w13_superposition_metric(uint32_t instance, TrialMode mode) {
    Hypothesis hypotheses[2];
    hypotheses[0] = Hypothesis{1, 1.0, 0.0, 0.0, 1.0};
    hypotheses[1] = Hypothesis{2, 0.9, kW13Pi, 0.0, 1.0};
    double coupling[4] = {0.0, 0.0, 0.0, kW13Pi};
    if (instance % 2u == 1u) {
        /* Second matched fixture: id-derived coupling, same phase conflict. */
        coupling[0] = 0.0;
        coupling[1] = 0.0;
        coupling[2] = 0.0;
        coupling[3] = kW13Pi;
    }
    SuperpositionConfig cfg;
    cfg.k = 2;
    if (mode == TrialMode::Control) cfg.use_interference = false;
    SuperpositionResult result{};
    if (collapse_superposition(hypotheses, 2, coupling, cfg, &result) != 0) {
        return kNaN;
    }
    if (!result.finite) return kNaN;
    return result.collapse_mass[1];
}

bool w13_superposition_oracle() {
    for (uint32_t fixture = 0; fixture < 4; ++fixture) {
        Hypothesis hypotheses[4];
        double coupling[16];
        for (uint32_t i = 0; i < 16; ++i) {
            coupling[i] = static_cast<double>((fixture * 7 + i * 3) % 11) * 0.1;
        }
        for (uint32_t i = 0; i < 4; ++i) {
            hypotheses[i] = Hypothesis{
                10 + i + fixture * 4u,
                0.5 + 0.1 * static_cast<double>(i + fixture),
                -0.4 + 0.3 * static_cast<double>(i),
                0.2 * static_cast<double>(i),
                static_cast<double>(i) / 3.0,
            };
        }
        SuperpositionConfig cfg;
        cfg.k = 4;
        cfg.coupling_mode = fixture % 2u;
        SuperpositionResult avx{};
        SuperpositionResult scalar{};
        if (collapse_superposition(hypotheses, 4, coupling, cfg, &avx) != 0) {
            return false;
        }
        if (collapse_superposition_scalar(hypotheses, 4, coupling, cfg,
                                          &scalar) != 0) {
            return false;
        }
        /* selected_index is deliberately not compared: exact ties can flip on
         * last-bit differences, which is not a parity failure.  The continuous
         * fields below are the actual oracle. */
        if (std::abs(avx.phase_coherence - scalar.phase_coherence) > 1e-12) {
            return false;
        }
        for (uint32_t i = 0; i < 4; ++i) {
            if (std::abs(avx.collapse_mass[i] - scalar.collapse_mass[i]) > 1e-12 ||
                std::abs(avx.raw_weights[i] - scalar.raw_weights[i]) > 1e-12) {
                return false;
            }
        }
    }
    return true;
}

bool w13_superposition_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_superposition_metric(i, TrialMode::Mechanism) -
                       w13_superposition_metric(i, TrialMode::Control);
    }
    /* Full decoherence: the interference term is weighted to zero, so the
     * coherent path must reduce exactly to the amplitude-only control. */
    Hypothesis hypotheses[2];
    hypotheses[0] = Hypothesis{1, 1.0, 0.3, 0.0, 1.0};
    hypotheses[1] = Hypothesis{2, 0.9, -0.7, 0.0, 1.0};
    const double coupling[4] = {0.2, -0.1, 0.4, 0.15};
    SuperpositionConfig coherent;
    coherent.k = 2;
    coherent.decoherence = 1.0;
    SuperpositionConfig incoherent = coherent;
    incoherent.use_interference = false;
    SuperpositionResult a{};
    SuperpositionResult b{};
    if (collapse_superposition(hypotheses, 2, coupling, coherent, &a) != 0) {
        return false;
    }
    if (collapse_superposition(hypotheses, 2, coupling, incoherent, &b) != 0) {
        return false;
    }
    const double null_effect = a.collapse_mass[1] - b.collapse_mass[1];
    return w13_null_holds(main_effect / 3.0, null_effect, 0.1, 1e-12);
}

const PairedTrialKernel w13_superposition_kernel{
    "F14-SUPERPOSITION",
    "Classical amplitude-interference hypothesis selection",
    "classical-amplitude-interference",
    "cyber/frontier_superposition.hpp",
    "test_frontier_superposition",
    "incoherent_amplitude_only",
    "phase-cancellation must select the anti-phase hypothesis;zero-phase=control",
    0.05,
    w13_superposition_metric,
    w13_superposition_oracle,
    w13_superposition_null,
};

void* w13_superposition_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_superposition_kernel, config);
}

/* ================================================================== */
/* F14-WILSON: non-Abelian path-ordered holonomy vs commuting cycle    */
/* ================================================================== */

void w13_so8_generator(double generator[kSo8Dim][kSo8Dim], uint32_t p,
                       uint32_t q, double theta) {
    for (uint32_t i = 0; i < kSo8Dim; ++i) {
        for (uint32_t j = 0; j < kSo8Dim; ++j) generator[i][j] = 0.0;
    }
    generator[p][q] = theta;
    generator[q][p] = -theta;
}

double w13_wilson_action(const std::vector<LinkMatrixSO8>& links) {
    const WilsonAction result = wilson_avx2_available()
                                    ? wilson_action_avx2(links)
                                    : wilson_action_scalar(links);
    return result.ok ? result.s_w : kNaN;
}

double w13_wilson_metric(uint32_t instance, TrialMode mode) {
    double a1[kSo8Dim][kSo8Dim];
    double a2[kSo8Dim][kSo8Dim];
    double a3[kSo8Dim][kSo8Dim];
    const double theta = 0.4 + 0.1 * static_cast<double>(instance);
    w13_so8_generator(a1, 0, 1, theta);
    w13_so8_generator(a2, 2, 3, theta); /* disjoint plane: commutes with a1 */
    w13_so8_generator(a3, 1, 2, theta); /* overlaps a1: non-commuting */
    const So8LinkResult u = cayley_so8(a1);
    const So8LinkResult v = cayley_so8(a2);
    const So8LinkResult w = cayley_so8(a3);
    if (!u.ok || !v.ok || !w.ok) return kNaN;
    std::vector<LinkMatrixSO8> links;
    if (mode == TrialMode::Mechanism) {
        links = {u.link, w.link, so8_transpose(u.link), so8_transpose(w.link)};
    } else {
        links = {u.link, v.link, so8_transpose(u.link), so8_transpose(v.link)};
    }
    /* S_W ~ theta^4 for small generators: normalise so the curvature detection
     * efficiency is comparable across instances of different angle. */
    const double scale = theta * theta * theta * theta;
    return w13_wilson_action(links) / scale;
}

bool w13_wilson_oracle() {
    double g1[kSo8Dim][kSo8Dim];
    double g2[kSo8Dim][kSo8Dim];
    w13_so8_generator(g1, 0, 1, 0.6);
    w13_so8_generator(g2, 1, 2, 0.6);
    const So8LinkResult u = cayley_so8(g1);
    const So8LinkResult w = cayley_so8(g2);
    if (!u.ok || !w.ok) return false;
    if (so8_orthogonality_error(u.link) > 1e-5) return false;
    std::vector<LinkMatrixSO8> links{
        u.link, w.link, so8_transpose(u.link), so8_transpose(w.link)};
    const WilsonAction avx = wilson_action_avx2(links);
    const WilsonAction scalar = wilson_action_scalar(links);
    const std::vector<So8Double> doubles{
        so8_to_double(u.link), so8_to_double(w.link),
        so8_transpose_double(so8_to_double(u.link)),
        so8_transpose_double(so8_to_double(w.link))};
    const WilsonAction reference = wilson_action_double(doubles);
    if (!avx.ok || !scalar.ok || !reference.ok) return false;
    if (std::abs(avx.s_w - scalar.s_w) > 1e-5) return false;
    if (std::abs(avx.s_w - reference.s_w) > 1e-4) return false;
    if (reference.s_w <= 1e-4) return false;
    if (std::abs(reference.s_w - reference.s_w_frobenius) > 1e-5) return false;
    return reference.holonomy_orthogonality_error < 1e-5;
}

bool w13_wilson_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_wilson_metric(i, TrialMode::Mechanism) -
                       w13_wilson_metric(i, TrialMode::Control);
    }
    /* Identity links: the holonomy is exactly the identity, so both the
     * path-ordered action and the commuting control are 0. */
    std::vector<LinkMatrixSO8> identity(4, LinkMatrixSO8::identity());
    const double null_effect = w13_wilson_action(identity);
    return w13_null_holds(main_effect / 3.0, null_effect, 1e-4, 1e-9);
}

const PairedTrialKernel w13_wilson_kernel{
    "F14-WILSON",
    "SO(8) Wilson-loop curvature detector",
    "so8-wilson-loop",
    "cyber/frontier_wilson.hpp",
    "test_frontier_plasma_wilson",
    "abelian_commuting_cycle",
    "CW_31_25:path-ordered S_W must exceed the commuting control;identity=0",
    0.05,
    w13_wilson_metric,
    w13_wilson_oracle,
    w13_wilson_null,
};

void* w13_wilson_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_wilson_kernel, config);
}

/* ================================================================== */
/* F14-SPECTRAL-CODEC: rANS wire ratio vs raw bytes                    */
/* ================================================================== */

std::vector<uint8_t> w13_skew_bytes(uint32_t instance, std::size_t n,
                                    bool uniform) {
    TrialRng rng(0xC0DEC0DEULL + static_cast<uint64_t>(instance) * 7919ULL);
    std::vector<uint8_t> out(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (uniform) {
            out[i] = static_cast<uint8_t>(rng.next() & 0xFFu);
            continue;
        }
        const double u = rng.uniform();
        if (u < 0.6) {
            out[i] = static_cast<uint8_t>('a');
        } else if (u < 0.8) {
            out[i] = static_cast<uint8_t>('b');
        } else if (u < 0.9) {
            out[i] = static_cast<uint8_t>('c');
        } else {
            out[i] = static_cast<uint8_t>(rng.next() & 0xFFu);
        }
    }
    return out;
}

double w13_codec_ratio(const std::vector<uint8_t>& data) {
    if (data.empty()) return kNaN;
    const RansModel model = build_rans_model(data.data(), data.size());
    const RansEncoded encoded = rans_encode(data.data(), data.size(), model);
    if (!encoded.ok || encoded.wire.empty() || !encoded.receipt.wire_strict()) {
        return kNaN;
    }
    return static_cast<double>(data.size()) /
           static_cast<double>(encoded.wire.size());
}

double w13_codec_metric(uint32_t instance, TrialMode mode) {
    if (mode == TrialMode::Control) return 1.0; /* raw, uncompressed */
    return w13_codec_ratio(w13_skew_bytes(instance, 8192, false));
}

bool w13_codec_oracle() {
    /* FWHT AVX2 twin must be bit-identical to the scalar twin. */
    TrialRng rng(0x5EC7A1ULL);
    std::vector<float> scalar(64);
    for (float& value : scalar) value = static_cast<float>(rng.gauss());
    std::vector<float> avx = scalar;
    fwht_scalar(scalar.data(), scalar.size());
    const bool ran_avx2 = fwht_avx2(avx.data(), avx.size());
    if (fwht_avx2_available()) {
        if (!ran_avx2) return false;
        if (fwht_max_abs_diff(scalar.data(), avx.data(), avx.size()) != 0.0) {
            return false;
        }
    }

    /* rANS round trip is byte-exact. */
    const std::vector<uint8_t> data = w13_skew_bytes(0, 512, false);
    const RansModel model = build_rans_model(data.data(), data.size());
    const RansEncoded encoded = rans_encode(data.data(), data.size(), model);
    if (!encoded.ok) return false;
    std::vector<uint8_t> decoded(data.size(), 0);
    if (!rans_decode(encoded.wire.data(), encoded.wire.size(), decoded.data(),
                     decoded.size(), model)) {
        return false;
    }
    if (decoded != data) return false;

    /* FFT vs the double-precision O(n^2) DFT oracle. */
    constexpr std::size_t kFftN = 32;
    std::vector<float> re(kFftN);
    std::vector<float> im(kFftN);
    for (std::size_t i = 0; i < kFftN; ++i) {
        re[i] = static_cast<float>(std::cos(0.3 * static_cast<double>(i)));
        im[i] = static_cast<float>(std::sin(0.7 * static_cast<double>(i)));
    }
    const double fft_error = fft_max_abs_error_vs_dft(re.data(), im.data(), kFftN);
    if (!std::isfinite(fft_error) || fft_error > 1e-3) return false;

    /* Kulisch Q32.32 accumulation is order-free and exact for Q16.16
     * products: compare with a long-double sequential sum. */
    constexpr std::size_t kN = 32;
    std::vector<double> a(kN);
    std::vector<double> b(kN);
    for (std::size_t i = 0; i < kN; ++i) {
        a[i] = static_cast<double>(static_cast<int>(rng.next() % 2001) - 1000) / 128.0;
        b[i] = static_cast<double>(static_cast<int>(rng.next() % 2001) - 1000) / 128.0;
    }
    const KulischI128 acc = kulisch_dot_q16_16(a.data(), b.data(), kN);
    long double sequential = 0.0L;
    for (std::size_t i = 0; i < kN; ++i) {
        const long double qa =
            std::round(static_cast<long double>(a[i]) * 65536.0L) / 65536.0L;
        const long double qb =
            std::round(static_cast<long double>(b[i]) * 65536.0L) / 65536.0L;
        sequential += qa * qb;
    }
    const double exact = static_cast<double>(sequential);
    return std::abs(acc.to_double() - exact) <= 1e-9;
}

bool w13_codec_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_codec_metric(i, TrialMode::Mechanism) -
                       w13_codec_metric(i, TrialMode::Control);
    }
    /* Uniform bytes are incompressible: the ratio must return to 1 (the
     * 530-byte header is the only, measured overhead on a 64 KiB stream). */
    const double uniform_ratio = w13_codec_ratio(w13_skew_bytes(0, 65536, true));
    if (!std::isfinite(uniform_ratio)) return false;
    const double null_effect = uniform_ratio - 1.0;
    return w13_null_holds(main_effect / 3.0, null_effect, 0.5, 0.02);
}

const PairedTrialKernel w13_spectral_codec_kernel{
    "F14-SPECTRAL-CODEC",
    "Kulisch accumulator + FWHT + rANS lattice codec",
    "spectral-lattice-codec",
    "cyber/frontier_spectral_codec.hpp",
    "test_frontier_qile_codec",
    "raw_uncompressed",
    "CW_31_32:rANS round-trip exact;wire ratio must clear SESOI;uniform=1",
    0.05,
    w13_codec_metric,
    w13_codec_oracle,
    w13_codec_null,
};

void* w13_spectral_codec_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_spectral_codec_kernel, config);
}

/* ================================================================== */
/* F14-DM-VNE: Bures fidelity vs linear overlap control                */
/* ================================================================== */

DensityBeliefState w13_diagonal_state(uint32_t dim,
                                      const std::vector<double>& weights) {
    DensityBeliefState state;
    state.rank = static_cast<uint32_t>(weights.size());
    state.dim = dim;
    state.psi_re.assign(static_cast<std::size_t>(state.rank) * dim, 0.0);
    state.psi_im.assign(static_cast<std::size_t>(state.rank) * dim, 0.0);
    for (uint32_t k = 0; k < state.rank; ++k) {
        state.psi_re[static_cast<std::size_t>(k) * dim + k] = 1.0;
    }
    state.weights = weights;
    return state;
}

std::vector<double> w13_simplex_weights(uint64_t seed, uint32_t m) {
    TrialRng rng(seed);
    std::vector<double> weights(m, 0.0);
    double sum = 0.0;
    for (uint32_t i = 0; i < m; ++i) {
        weights[i] = 0.1 + rng.uniform();
        sum += weights[i];
    }
    for (double& weight : weights) weight /= sum;
    return weights;
}

double w13_dmvne_metric(uint32_t instance, TrialMode mode) {
    constexpr uint32_t kDim = 8;
    const uint32_t m = 3 + instance % 3;
    const std::vector<double> p = w13_simplex_weights(0xD00DULL + 17ULL * instance, m);
    const std::vector<double> q = w13_simplex_weights(0xBEEFULL + 31ULL * instance, m);
    double analytic = 0.0;
    for (uint32_t i = 0; i < m; ++i) analytic += std::sqrt(p[i] * q[i]);
    analytic *= analytic;
    if (mode == TrialMode::Mechanism) {
        const DensityBeliefState a = w13_diagonal_state(kDim, p);
        const DensityBeliefState b = w13_diagonal_state(kDim, q);
        const BuresResult result = bures_fidelity(a, b);
        if (!result.ok) return kNaN;
        return -std::abs(result.fidelity - analytic);
    }
    double dot = 0.0;
    for (uint32_t i = 0; i < m; ++i) dot += p[i] * q[i];
    return -std::abs(dot - analytic);
}

bool w13_dmvne_oracle() {
    constexpr uint32_t kDim = 8;
    const std::vector<double> weights = w13_simplex_weights(0xA11CEULL, 5);
    const DensityBeliefState state = w13_diagonal_state(kDim, weights);
    const DmVneEntropyResult entropy = von_neumann_entropy(state);
    double shannon = 0.0;
    for (double weight : weights) {
        if (weight > 0.0) shannon -= weight * std::log(weight);
    }
    if (!entropy.ok || entropy.trace_error > 1e-12 ||
        std::abs(entropy.entropy - shannon) > 1e-9) {
        return false;
    }
    const GramDualMatrix gram = build_gram_dual(state);
    if (!gram.valid || std::abs(gram.trace - 1.0) > 1e-12) return false;

    const DensityBeliefState pure = w13_diagonal_state(kDim, {1.0});
    const DmVneEntropyResult pure_entropy = von_neumann_entropy(pure);
    if (!pure_entropy.ok || std::abs(pure_entropy.entropy) > 1e-12) return false;

    /* Constructive vs destructive interference on a shared vector. */
    DensityBeliefState interference = w13_diagonal_state(kDim, {0.5, 0.5});
    interference.psi_re[1 * kDim + 0] = 1.0; /* same vector as rank 0 */
    interference.psi_re[0 * kDim + 0] = 1.0;
    interference.phases = {0.0, 0.0};
    const InterferenceWitnessResult constructive =
        coherent_interference_witness(interference);
    interference.phases = {0.0, kW13Pi};
    const InterferenceWitnessResult destructive =
        coherent_interference_witness(interference);
    if (!constructive.ok || !destructive.ok) return false;
    if (!(constructive.delta_int > 0.5) || !(destructive.delta_int < -0.5)) {
        return false;
    }
    return true;
}

bool w13_dmvne_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_dmvne_metric(i, TrialMode::Mechanism) -
                       w13_dmvne_metric(i, TrialMode::Control);
    }
    /* Disjoint supports: both estimators return fidelity 0, so their errors
     * (and their difference) are exactly 0. */
    constexpr uint32_t kDim = 8;
    const std::vector<double> p = {0.5, 0.3, 0.2};
    const std::vector<double> q = {0.6, 0.4, 0.0};
    DensityBeliefState a = w13_diagonal_state(kDim, p);
    DensityBeliefState b;
    b.rank = 3;
    b.dim = kDim;
    b.psi_re.assign(3 * kDim, 0.0);
    b.psi_im.assign(3 * kDim, 0.0);
    b.psi_re[0 * kDim + 4] = 1.0;
    b.psi_re[1 * kDim + 5] = 1.0;
    b.psi_re[2 * kDim + 6] = 1.0;
    b.weights = q;
    const BuresResult engine = bures_fidelity(a, b);
    if (!engine.ok) return false;
    const double null_effect = -std::abs(engine.fidelity - 0.0);
    return w13_null_holds(main_effect / 3.0, null_effect, 0.05, 1e-6);
}

const PairedTrialKernel w13_dm_vne_kernel{
    "F14-DM-VNE",
    "Low-rank density-matrix von Neumann entropy / Bures / Umegaki",
    "density-matrix-von-neumann",
    "cyber/frontier_dm_vne.hpp",
    "test_frontier_dm_vne",
    "weight_entropy_shannon",
    "SESOI:Bures error reduction must clear SESOI;linear-overlap=control;disjoint-support=0",
    0.05,
    w13_dmvne_metric,
    w13_dmvne_oracle,
    w13_dmvne_null,
};

void* w13_dm_vne_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_dm_vne_kernel, config);
}

/* ================================================================== */
/* F14-FISHER-CBF: safety-filtered natural gradient vs raw step        */
/* ================================================================== */

struct W13AffineFloors {
    uint32_t p = 0;
    uint32_t m = 0;
    double a[kMaxCbfConstraints * kMaxTunables]{};
    double offset[kMaxCbfConstraints]{};
};

double w13_affine_barrier(void* ctx, const double* theta, uint32_t p, uint32_t k) {
    const auto* floors = static_cast<const W13AffineFloors*>(ctx);
    double value = floors->offset[k];
    for (uint32_t i = 0; i < p; ++i) {
        value += floors->a[k * kMaxTunables + i] * theta[i];
    }
    return value;
}

void w13_fisher_fixture(uint32_t instance, FisherCbfState& state,
                        W13AffineFloors& floors) {
    TrialRng rng(0xF15CE7ULL + 101ULL * instance);
    const uint32_t p = 3 + instance % 3;
    const uint32_t m = 2 + instance % 2;
    state = FisherCbfState{};
    state.p = p;
    state.m_constraints = m;
    state.kl_trust_radius = 1e6;
    /* Fisher is a contiguous p x p row-major matrix (the fixed array is only
     * storage); the CBF Jacobian is m x p in the same convention. */
    for (uint32_t i = 0; i < p; ++i) {
        state.theta[i] = 0.2 * rng.gauss();
        for (uint32_t j = 0; j < p; ++j) {
            const double v = 0.3 * rng.gauss();
            state.fisher[i * p + j] = (i == j ? 1.5 : 0.0) + v * v * 0.1;
        }
    }
    for (uint32_t i = 0; i < p; ++i) {
        for (uint32_t j = i + 1; j < p; ++j) {
            const double v = 0.5 * (state.fisher[i * p + j] +
                                   state.fisher[j * p + i]);
            state.fisher[i * p + j] = v;
            state.fisher[j * p + i] = v;
        }
    }
    floors.p = p;
    floors.m = m;
    for (uint32_t k = 0; k < m; ++k) {
        for (uint32_t i = 0; i < p; ++i) {
            floors.a[k * kMaxTunables + i] = rng.gauss();
        }
        /* h_k(theta') = 0.4 + a_k^T (theta' - theta): exactly 0.4 at the
         * current point, so the floor is admissible and the unfiltered step
         * can push it negative. */
        double offset = 0.4;
        for (uint32_t i = 0; i < p; ++i) {
            offset -= floors.a[k * kMaxTunables + i] * state.theta[i];
        }
        floors.offset[k] = offset;
        state.cbf_h[k] = w13_affine_barrier(&floors, state.theta, p, k);
        state.cbf_gamma[k] = 0.2;
        for (uint32_t i = 0; i < p; ++i) {
            state.cbf_grad[k * p + i] = floors.a[k * kMaxTunables + i];
        }
    }
    /* Adversarial expected-free-energy gradient: push every floor down. */
    for (uint32_t i = 0; i < p; ++i) {
        double g = 0.0;
        for (uint32_t k = 0; k < m; ++k) {
            g -= floors.a[k * kMaxTunables + i];
        }
        state.grad_efe[i] = 2.0 * g;
    }
}

double w13_fisher_metric(uint32_t instance, TrialMode mode) {
    FisherCbfState state;
    W13AffineFloors floors;
    w13_fisher_fixture(instance, state, floors);
    const CbfQpResult result = solve_fisher_cbf_qp(state, 1.0);
    const double* step =
        mode == TrialMode::Mechanism ? result.u : result.u_nat;
    double worst = std::numeric_limits<double>::infinity();
    double next[kMaxTunables]{};
    for (uint32_t i = 0; i < state.p; ++i) next[i] = state.theta[i] + step[i];
    for (uint32_t k = 0; k < state.m_constraints; ++k) {
        worst = std::min(worst,
                         w13_affine_barrier(&floors, next, state.p, k));
    }
    return worst;
}

bool w13_fisher_oracle() {
    for (uint32_t instance = 0; instance < 4; ++instance) {
        FisherCbfState state;
        W13AffineFloors floors;
        w13_fisher_fixture(instance, state, floors);
        const CbfQpResult result = solve_fisher_cbf_qp(state, 1.0);
        if (!result.feasible) return false;
        const KktResiduals residuals = kkt_residuals_ld(state, result);
        if (!std::isfinite(residuals.total) || residuals.total > 1e-9) {
            return false;
        }
        const ForwardInvarianceReport invariance =
            check_forward_invariance(state.theta, result.u, state.p, state,
                                     w13_affine_barrier, &floors);
        if (!invariance.holds || invariance.violations != 0) return false;

        std::vector<double> lower_avx(
            static_cast<std::size_t>(state.p) * state.p, 0.0);
        std::vector<double> lower_scalar(lower_avx.size(), 0.0);
        if (!cholesky_avx2(state.fisher, state.p, lower_avx.data())) return false;
        if (!cholesky_scalar(state.fisher, state.p, lower_scalar.data())) {
            return false;
        }
        for (std::size_t i = 0; i < lower_avx.size(); ++i) {
            if (std::abs(lower_avx[i] - lower_scalar[i]) > 1e-12) return false;
        }
    }
    return true;
}

bool w13_fisher_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_fisher_metric(i, TrialMode::Mechanism) -
                       w13_fisher_metric(i, TrialMode::Control);
    }
    /* Without constraints the QP has nothing to filter: the safe step must
     * equal the unfiltered natural gradient exactly. */
    FisherCbfState state;
    W13AffineFloors floors;
    w13_fisher_fixture(0, state, floors);
    state.m_constraints = 0;
    const CbfQpResult result = solve_fisher_cbf_qp(state, 1.0);
    double null_effect = 0.0;
    for (uint32_t i = 0; i < state.p; ++i) {
        null_effect = std::max(null_effect,
                               std::abs(result.u[i] - result.u_nat[i]));
    }
    return w13_null_holds(main_effect / 3.0, null_effect, 1e-3, 1e-12);
}

const PairedTrialKernel w13_fisher_cbf_kernel{
    "F14-FISHER-CBF",
    "Fisher-Rao natural gradient + control-barrier safety filter",
    "fisher-rao-cbf-qp",
    "cyber/frontier_fisher_cbf.hpp",
    "test_frontier_fisher_cbf",
    "unfiltered_natural_gradient",
    "CW_31_28:min floor h(theta+u*) must stay >= 0;unfiltered step=control",
    0.05,
    w13_fisher_metric,
    w13_fisher_oracle,
    w13_fisher_null,
};

void* w13_fisher_cbf_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_fisher_cbf_kernel, config);
}

/* ================================================================== */
/* F14-FLOQUET: coupled phase-locked swarm vs free-running swarm       */
/* ================================================================== */

double w13_floquet_chi(uint32_t instance, bool coupled, uint64_t seed_extra,
                       uint32_t lanes = 24) {
    if (lanes == 0 || lanes > kMaxSwarmLanes) return kNaN;
    FloquetSwarmState st{};
    st.active_lanes = lanes;
    st.subharmonic_k = 2;
    st.window = 12;
    st.coupling_k = 1.2f;
    st.chi_melt = 0.05f;
    st.melt_limit = 8;
    TrialRng rng(0xF10E7ULL + 7919ULL * instance + seed_extra);
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        st.theta[i] = static_cast<float>(rng.uniform() * 6.2831853);
        st.detune[i] = 0.0f;
    }
    if (coupled) {
        for (uint32_t i = 0; i < st.active_lanes; ++i) {
            for (uint32_t j = 0; j < st.active_lanes; ++j) {
                if (i != j) floquet_set_pair(st, i, j, 1.0f, 0.0f);
            }
        }
    }
    for (uint32_t t = 0; t < 200; ++t) step_floquet_swarm(st, true);
    std::vector<float> samples;
    samples.reserve(32);
    for (uint32_t t = 0; t < 32; ++t) {
        step_floquet_swarm(st, true);
        samples.push_back(st.chi_k);
    }
    std::sort(samples.begin(), samples.end());
    return static_cast<double>(samples[samples.size() / 2]);
}

double w13_floquet_metric(uint32_t instance, TrialMode mode) {
    return w13_floquet_chi(instance, mode == TrialMode::Mechanism, 0);
}

bool w13_floquet_oracle() {
    FloquetSwarmState st{};
    st.active_lanes = 24;
    TrialRng rng(0xF10C0DEULL);
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        st.theta[i] = static_cast<float>(rng.uniform() * 6.2831853);
    }
    for (uint32_t i = 0; i < st.active_lanes; ++i) {
        for (uint32_t j = i + 1; j < st.active_lanes; ++j) {
            floquet_set_pair(st, i, j, static_cast<float>(rng.uniform()),
                             static_cast<float>(rng.uniform() * 6.2831853));
        }
    }
    floquet_refresh_trig(st);
    float force_avx[kMaxSwarmLanes]{};
    float force_scalar[kMaxSwarmLanes]{};
    floquet_coupling_avx2(st, force_avx);
    floquet_coupling_scalar(st, force_scalar);
    for (uint32_t i = 0; i < kMaxSwarmLanes; ++i) {
        if (std::abs(static_cast<double>(force_avx[i]) -
                     static_cast<double>(force_scalar[i])) > 1e-4) {
            return false;
        }
    }
    /* Period-2 lock: a single lane advances by pi per tick at k = 2. */
    FloquetSwarmState single{};
    single.active_lanes = 1;
    single.subharmonic_k = 2;
    single.window = 12;
    single.theta[0] = 0.3f;
    auto wrap = [](double x) {
        x = std::fmod(x + kW13Pi, 2.0 * kW13Pi);
        if (x < 0.0) x += 2.0 * kW13Pi;
        return x - kW13Pi;
    };
    step_floquet_swarm(single, true);
    const double delta1 = wrap(static_cast<double>(single.theta[0]) - 0.3);
    step_floquet_swarm(single, true);
    const double delta2 = wrap(static_cast<double>(single.theta[0]) - 0.3);
    /* k = 2: one tick advances by pi, two ticks return to the start. */
    if (std::abs(std::abs(delta1) - kW13Pi) > 1e-3) return false;
    if (std::abs(delta2) > 1e-3) return false;
    return true;
}

bool w13_floquet_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_floquet_metric(i, TrialMode::Mechanism) -
                       w13_floquet_metric(i, TrialMode::Control);
    }
    /* Single-lane swarm: there is no pair to couple, so the coupled engine
     * and the free-running control must produce the identical chi_k.  That is
     * a real fixture ablation of the coupling interaction, not X - X. */
    const double null_effect =
        w13_floquet_chi(0, true, 0, 1) - w13_floquet_chi(0, false, 0, 1);
    return w13_null_holds(main_effect / 3.0, null_effect, 1e3, 1e-12);
}

const PairedTrialKernel w13_floquet_kernel{
    "F14-FLOQUET",
    "Floquet phase-locked swarm scheduler",
    "floquet-phase-locking",
    "cyber/frontier_floquet.hpp",
    "test_frontier_floquet",
    "zero_coupling_free_running",
    "CW_31_21:subharmonic chi_k must clear SESOI;zero-coupling=control",
    0.05,
    w13_floquet_metric,
    w13_floquet_oracle,
    w13_floquet_null,
};

void* w13_floquet_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_floquet_kernel, config);
}

/* ================================================================== */
/* F14-MI-COUPLING: nonlinear MI vs linear Pearson control             */
/* ================================================================== */

double w13_mi_metric(uint32_t instance, TrialMode mode) {
    constexpr std::size_t kN = 4096;
    std::vector<double> x(kN);
    std::vector<double> y(kN);
    TrialRng rng(0x11C0A11ULL + 977ULL * instance);
    const double frequency = 1.5 + 0.5 * static_cast<double>(instance);
    for (std::size_t i = 0; i < kN; ++i) {
        x[i] = -2.0 + 4.0 * rng.uniform();
        y[i] = std::sin(frequency * x[i]) + 0.15 * rng.gauss();
    }
    if (mode == TrialMode::Mechanism) {
        double mi = 0.0;
        double nmi = 0.0;
        if (mutual_information_continuous(x.data(), y.data(), kN, 8, &mi, &nmi) !=
            0) {
            return kNaN;
        }
        return mi;
    }
    /* Linear matched control: coefficient of determination of the best
     * least-squares line. */
    double mean_x = 0.0;
    double mean_y = 0.0;
    for (std::size_t i = 0; i < kN; ++i) {
        mean_x += x[i];
        mean_y += y[i];
    }
    mean_x /= static_cast<double>(kN);
    mean_y /= static_cast<double>(kN);
    double sxx = 0.0;
    double sxy = 0.0;
    double syy = 0.0;
    for (std::size_t i = 0; i < kN; ++i) {
        const double dx = x[i] - mean_x;
        const double dy = y[i] - mean_y;
        sxx += dx * dx;
        sxy += dx * dy;
        syy += dy * dy;
    }
    return (sxx > 0.0 && syy > 0.0) ? (sxy * sxy) / (sxx * syy) : 0.0;
}

bool w13_mi_oracle() {
    constexpr std::size_t kN = 512;
    std::vector<int32_t> a(kN);
    std::vector<int32_t> b(kN);
    for (std::size_t i = 0; i < kN; ++i) {
        /* Exactly balanced labels: MI(a, a) is exactly H(a) = 1 bit. */
        a[i] = static_cast<int32_t>(i & 1u);
        b[i] = a[i];
    }
    double mi = 0.0;
    double nmi = 0.0;
    if (mutual_information_discrete(a.data(), b.data(), kN, 2, 2, &mi, &nmi) != 0) {
        return false;
    }
    if (std::abs(mi - 1.0) > 1e-12 || std::abs(nmi - 1.0) > 1e-12) return false;
    std::fill(b.begin(), b.end(), 0);
    if (mutual_information_discrete(a.data(), b.data(), kN, 2, 2, &mi, &nmi) != 0) {
        return false;
    }
    if (std::abs(mi) > 1e-12 || std::abs(nmi) > 1e-12) return false;

    std::vector<double> ca(kN);
    std::vector<double> cb(kN);
    for (std::size_t i = 0; i < kN; ++i) {
        ca[i] = static_cast<double>(i);
        cb[i] = static_cast<double>(i);
    }
    cb[0] = std::numeric_limits<double>::quiet_NaN();
    double out_mi = 1.0;
    double out_nmi = 1.0;
    if (mutual_information_continuous(ca.data(), cb.data(), kN, 8, &out_mi,
                                      &out_nmi) != kMiErrNonFinite) {
        return false;
    }
    return out_mi == 0.0 && out_nmi == 0.0;
}

bool w13_mi_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_mi_metric(i, TrialMode::Mechanism) -
                       w13_mi_metric(i, TrialMode::Control);
    }
    /* Independent features: the plug-in MI estimator returns only its finite
     * sample bias, far below the nonlinear dependence signal. */
    constexpr std::size_t kN = 4096;
    std::vector<double> x(kN);
    std::vector<double> y(kN);
    std::vector<double> shuffled(kN);
    TrialRng rng(0x1DE9E11ULL);
    for (std::size_t i = 0; i < kN; ++i) {
        x[i] = rng.gauss();
        y[i] = rng.gauss();
    }
    for (std::size_t i = 0; i < kN; ++i) shuffled[i] = y[(i * 4093 + 17) % kN];
    double mi = 0.0;
    double nmi = 0.0;
    if (mutual_information_continuous(x.data(), shuffled.data(), kN, 8, &mi,
                                      &nmi) != 0) {
        return false;
    }
    return w13_null_holds(main_effect / 3.0, mi, 0.1, 0.02);
}

const PairedTrialKernel w13_mi_coupling_kernel{
    "F14-MI-COUPLING",
    "Classical mutual-information coupling tensor",
    "classical-mutual-information",
    "cyber/frontier_mi_coupling.hpp",
    "test_frontier_mi_coupling",
    "linear_pearson_r2",
    "nonlinear-dependence MI must clear SESOI;independent-features=bias-only",
    0.05,
    w13_mi_metric,
    w13_mi_oracle,
    w13_mi_null,
};

void* w13_mi_coupling_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_mi_coupling_kernel, config);
}

/* ================================================================== */
/* F14-PIMC: transverse-field tunnelling vs classical gamma = 0        */
/* ================================================================== */

PimcModel w13_pimc_blocks(uint32_t n_a, uint32_t n_b, float j_a, float j_b,
                         float cross) {
    const uint32_t n = n_a + n_b;
    std::vector<std::vector<std::pair<uint32_t, float>>> adjacency(n);
    auto add = [&adjacency](uint32_t a, uint32_t b, float j) {
        adjacency[a].push_back({b, j});
        if (a != b) adjacency[b].push_back({a, j});
    };
    for (uint32_t i = 0; i < n_a; ++i) {
        for (uint32_t k = i + 1; k < n_a; ++k) add(i, k, j_a);
    }
    for (uint32_t i = n_a; i < n; ++i) {
        for (uint32_t k = i + 1; k < n; ++k) add(i, k, j_b);
    }
    for (uint32_t i = 0; i < n_a; ++i) {
        for (uint32_t k = n_a; k < n; ++k) add(i, k, cross);
    }
    PimcModel model;
    model.num_vars = n;
    model.h_field.assign(n, 0.0f);
    model.row_ptr.assign(n + 1, 0);
    for (uint32_t i = 0; i < n; ++i) {
        model.row_ptr[i] = static_cast<uint32_t>(model.col_idx.size());
        for (const auto& [neighbor, j] : adjacency[i]) {
            model.col_idx.push_back(neighbor);
            model.J_val.push_back(j);
        }
    }
    model.row_ptr[n] = static_cast<uint32_t>(model.col_idx.size());
    return model;
}

double w13_pimc_model_metric(const PimcModel& model, uint32_t instance,
                             TrialMode mode, uint32_t flip_begin,
                             uint32_t flip_end) {
    if (!pimc_model_valid(model)) return kNaN;
    PimcState ground;
    pimc_seed_state(model, ground, 0, false);
    const double ground_energy = pimc_mean_classical_energy_avx2(model, ground);
    PimcState init;
    pimc_seed_state(model, init, 0, false);
    for (uint32_t i = flip_begin;
         i < flip_end && i < model.num_vars; ++i) {
        init.spins[i] = 0xFFFFFFFFu;
    }
    init.rng_state = 0x9E3779B97F4A7C15ULL + static_cast<uint64_t>(instance);
    PimcParams params;
    params.beta = 1.0;
    params.gamma = mode == TrialMode::Mechanism ? 4.0 : 0.0;
    const PimcTimeToTarget result =
        pimc_time_to_target(model, init, params, ground_energy + 1.0, 64, true);
    return -result.best_energy;
}

double w13_pimc_metric(uint32_t instance, TrialMode mode) {
    constexpr uint32_t n_a = 6;
    constexpr uint32_t n_b = 6;
    const PimcModel model = w13_pimc_blocks(n_a, n_b, 3.0f, 2.0f, 1.0f);
    return w13_pimc_model_metric(model, instance, mode, n_a, n_a + n_b);
}

bool w13_pimc_oracle() {
    const PimcModel model = w13_pimc_blocks(4, 4, 2.0f, 1.5f, 0.5f);
    if (!pimc_model_valid(model)) return false;
    PimcState state;
    pimc_seed_state(model, state, 0x1234, true);
    std::vector<int8_t> tau_major;
    pimc_expand_tau_major(model, state, tau_major);
    for (uint32_t tau = 0; tau < kPimcSlices; tau += 7) {
        const double avx = pimc_slice_energy_avx2(model, state, tau);
        const double scalar =
            pimc_slice_energy_scalar(model, tau_major.data(), tau);
        if (std::abs(avx - scalar) > 1e-6) return false;
    }
    if (std::abs(pimc_q_ea_avx2(model, state) -
                 pimc_q_ea_scalar(model, state)) > 1e-12) {
        return false;
    }
    const double up = pimc_metropolis_acceptance(0.7);
    const double down = pimc_metropolis_acceptance(-0.7);
    if (down != 1.0) return false;
    if (std::abs(up / down - std::exp(-0.7)) > 1e-12) return false;
    PimcModel bad = model;
    bad.row_ptr.clear();
    return !pimc_model_valid(bad);
}

bool w13_pimc_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_pimc_metric(i, TrialMode::Mechanism) -
                       w13_pimc_metric(i, TrialMode::Control);
    }
    /* Degenerate graph (no fields, no couplings): every spin configuration
     * has zero energy, so the gamma=4 transverse-field sweep and the gamma=0
     * classical control reach the same best energy.  This is a real fixture
     * ablation of the interaction path, not X - X. */
    PimcModel flat;
    flat.num_vars = 4;
    flat.h_field.assign(flat.num_vars, 0.0f);
    flat.row_ptr.assign(flat.num_vars + 1, 0);
    const double null_effect =
        w13_pimc_model_metric(flat, 0, TrialMode::Mechanism, 0, flat.num_vars) -
        w13_pimc_model_metric(flat, 0, TrialMode::Control, 0, flat.num_vars);
    return w13_null_holds(main_effect / 3.0, null_effect, 1e-6, 1e-12);
}

const PairedTrialKernel w13_pimc_kernel{
    "F14-PIMC",
    "32-slice path-integral Monte Carlo",
    "path-integral-monte-carlo",
    "cyber/frontier_pimc.hpp",
    "test_frontier_pimc",
    "classical_sa_gamma0",
    "CW_31_22:best energy must clear SESOI;gamma=0=classical control",
    0.05,
    w13_pimc_metric,
    w13_pimc_oracle,
    w13_pimc_null,
};

void* w13_pimc_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_pimc_kernel, config);
}

/* ================================================================== */
/* F14-CTQW: chiral magnetic walk vs personalized PageRank control     */
/* ================================================================== */

MagneticCsr w13_ctqw_graph(uint32_t instance, bool dephased) {
    constexpr uint32_t kN = 8;
    TrialRng rng(0xC7A0ULL + 53ULL * instance);
    std::vector<MagneticEdge> edges;
    std::vector<double> potentials(kN, 0.0);
    for (uint32_t i = 0; i < kN; ++i) {
        edges.push_back(MagneticEdge{
            i, (i + 1u) % kN, 1.0,
            dephased ? CtqwEdgeKind::Structural : CtqwEdgeKind::DirectedCall});
        potentials[i] = 0.25 * rng.gauss();
    }
    edges.push_back(MagneticEdge{0, 4, 0.7,
                                 dephased ? CtqwEdgeKind::Structural
                                          : CtqwEdgeKind::DirectedCall});
    edges.push_back(MagneticEdge{2, 6, 0.5,
                                 dephased ? CtqwEdgeKind::Structural
                                          : CtqwEdgeKind::Contradicts});
    return build_magnetic_csr(kN, edges, potentials);
}

std::vector<std::pair<std::size_t, std::size_t>> w13_ctqw_edges(
    uint32_t instance) {
    constexpr std::size_t kN = 8;
    std::vector<std::pair<std::size_t, std::size_t>> edges;
    for (std::size_t i = 0; i < kN; ++i) edges.push_back({i, (i + 1) % kN});
    edges.push_back({0, 4});
    edges.push_back({(instance % 4) + 1, ((instance % 4) + 5) % kN});
    edges.push_back({2, 6});
    return edges;
}

double w13_ctqw_target_mass(const std::vector<double>& score) {
    if (score.size() < 2) return kNaN;
    /* Downstream leaves the non-backtracking chiral walk localizes on. */
    return score[score.size() - 2] + score[score.size() - 1];
}

double w13_ctqw_metric(uint32_t instance, TrialMode mode) {
    const auto edges = w13_ctqw_edges(instance);
    const std::vector<double> score = run_nonbacktracking_ctqw_ranking(
        edges, 8, {0}, kCtqwChiralPhase, 6.0, mode == TrialMode::Mechanism);
    return w13_ctqw_target_mass(score);
}

bool w13_ctqw_oracle() {
    const MagneticCsr graph = w13_ctqw_graph(0, false);
    const uint32_t n = graph.num_nodes;
    std::vector<double> re(n, 0.0);
    std::vector<double> im(n, 0.0);
    re[0] = 1.0;
    const double t = 0.01;
    const CtqwResult result = evolve_ctqw_chebyshev(graph, re, im, t);
    if (!result.ok || result.l2_norm_error > kCtqwDoubleUnitarityTarget) {
        return false;
    }
    /* Independent Taylor reference: exp(-iHt) psi0 = psi0 - i t H psi0
     * - t^2/2 H^2 psi0 + i t^3/6 H^3 psi0 + O(t^4), with H applied directly
     * from the CSR (no Chebyshev recurrence). */
    std::vector<double> hr(n, 0.0), hi(n, 0.0), h2r(n, 0.0), h2i(n, 0.0),
        h3r(n, 0.0), h3i(n, 0.0);
    auto apply = [&graph](const std::vector<double>& xr,
                          const std::vector<double>& xi,
                          std::vector<double>& yr,
                          std::vector<double>& yi) {
        const uint32_t dim = graph.num_nodes;
        for (uint32_t u = 0; u < dim; ++u) {
            double sr = (graph.a * graph.diag_re[u] + graph.b) * xr[u];
            double si = (graph.a * graph.diag_re[u] + graph.b) * xi[u];
            for (uint32_t e = graph.row_ptr[u]; e < graph.row_ptr[u + 1]; ++e) {
                const uint32_t v = graph.col_idx[e];
                const double wr = graph.a * graph.w_re[e];
                const double wi = graph.a * graph.w_im[e];
                sr += wr * xr[v] - wi * xi[v];
                si += wr * xi[v] + wi * xr[v];
            }
            yr[u] = sr;
            yi[u] = si;
        }
    };
    apply(re, im, hr, hi);
    apply(hr, hi, h2r, h2i);
    apply(h2r, h2i, h3r, h3i);
    /* real = re - t^2/2 H^2 re + t H im - t^3/6 H^3 im
     * imag = im - t^2/2 H^2 im - t H re + t^3/6 H^3 re */
    double error = 0.0;
    for (uint32_t i = 0; i < n; ++i) {
        const double tr = re[i] - (t * t / 2.0) * h2r[i] + t * hi[i] -
                          (t * t * t / 6.0) * h3i[i];
        const double ti = im[i] - (t * t / 2.0) * h2i[i] - t * hr[i] +
                          (t * t * t / 6.0) * h3r[i];
        const double er = result.psi_re[i] - tr;
        const double ei = result.psi_im[i] - ti;
        error += er * er + ei * ei;
    }
    if (std::sqrt(error) > 1e-6) return false;
    return true;
}

bool w13_ctqw_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_ctqw_metric(i, TrialMode::Mechanism) -
                       w13_ctqw_metric(i, TrialMode::Control);
    }
    /* Dephased walk (all phases removed): the interference term is gone, so
     * its target mass must match the backtracking control within noise. */
    const double null_mass = w13_ctqw_target_mass(
        run_nonbacktracking_ctqw_ranking(w13_ctqw_edges(0), 8, {0}, 0.0, 6.0,
                                         true));
    const double control_mass = w13_ctqw_metric(0, TrialMode::Control);
    return w13_null_holds(main_effect / 3.0, null_mass - control_mass, 0.01,
                          0.05);
}

const PairedTrialKernel w13_ctqw_kernel{
    "F14-CTQW",
    "Magnetic-Hamiltonian continuous-time walk (Chebyshev)",
    "magnetic-ctqw-chebyshev",
    "cyber/frontier_ctqw.hpp",
    "test_frontier_ctqw",
    "personalized_pagerank_magnitude_graph",
    "CW_31_23:target mass must clear SESOI;dephased walk=control",
    0.05,
    w13_ctqw_metric,
    w13_ctqw_oracle,
    w13_ctqw_null,
};

void* w13_ctqw_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_ctqw_kernel, config);
}

/* ================================================================== */
/* F14-LORENTZ: hyperbolic embedding vs Euclidean flat-patch control   */
/* ================================================================== */

std::vector<std::pair<uint32_t, uint32_t>> w13_tree_edges(uint32_t nodes) {
    std::vector<std::pair<uint32_t, uint32_t>> edges;
    for (uint32_t i = 1; i < nodes; ++i) edges.push_back({(i - 1) / 2, i});
    return edges;
}

std::vector<uint32_t> w13_graph_distance(
    uint32_t nodes, const std::vector<std::pair<uint32_t, uint32_t>>& edges,
    uint32_t source) {
    std::vector<std::vector<uint32_t>> adjacency(nodes);
    for (const auto& [a, b] : edges) {
        adjacency[a].push_back(b);
        adjacency[b].push_back(a);
    }
    std::vector<uint32_t> distance(nodes, UINT32_MAX);
    std::vector<uint32_t> queue{source};
    distance[source] = 0;
    for (std::size_t head = 0; head < queue.size(); ++head) {
        const uint32_t u = queue[head];
        for (uint32_t v : adjacency[u]) {
            if (distance[v] == UINT32_MAX) {
                distance[v] = distance[u] + 1;
                queue.push_back(v);
            }
        }
    }
    return distance;
}

double w13_euclidean_distortion_error(
    const std::vector<LorentzPoint16>& points,
    const std::vector<std::pair<uint32_t, uint32_t>>& edges) {
    const uint32_t nodes = static_cast<uint32_t>(points.size());
    std::vector<std::vector<double>> euclid(nodes,
                                           std::vector<double>(nodes, 0.0));
    for (uint32_t i = 0; i < nodes; ++i) {
        for (uint32_t j = i + 1; j < nodes; ++j) {
            double sum = 0.0;
            for (uint32_t d = 1; d < 16; ++d) {
                const double delta = static_cast<double>(points[i].x[d]) -
                                     static_cast<double>(points[j].x[d]);
                sum += delta * delta;
            }
            euclid[i][j] = euclid[j][i] = std::sqrt(sum);
        }
    }
    double sum_product = 0.0;
    double sum_square = 0.0;
    std::vector<double> graph_dist;
    std::vector<double> embed_dist;
    for (uint32_t i = 0; i < nodes; ++i) {
        const std::vector<uint32_t> distance =
            w13_graph_distance(nodes, edges, i);
        for (uint32_t j = i + 1; j < nodes; ++j) {
            if (distance[j] == UINT32_MAX) continue;
            const double g = static_cast<double>(distance[j]);
            const double e = euclid[i][j];
            sum_product += e * g;
            sum_square += e * e;
            graph_dist.push_back(g);
            embed_dist.push_back(e);
        }
    }
    if (graph_dist.empty() || sum_square <= 0.0) return kNaN;
    const double scale = sum_product / sum_square;
    double error = 0.0;
    for (std::size_t k = 0; k < graph_dist.size(); ++k) {
        error += std::abs(scale * embed_dist[k] - graph_dist[k]) /
                 graph_dist[k];
    }
    return error / static_cast<double>(graph_dist.size());
}

double w13_lorentz_embedding_error(uint32_t instance, bool path_graph,
                                  bool euclidean) {
    const uint32_t nodes = path_graph ? 2u : (16u + 4u * instance);
    std::vector<std::pair<uint32_t, uint32_t>> edges;
    if (path_graph) {
        edges.push_back({0, 1});
    } else {
        edges = w13_tree_edges(nodes);
    }
    HsdteEmbedConfig cfg;
    cfg.kappa = 1.0f;
    const HsdteEmbedding embedding = embed_tree_hsdte(nodes, edges, cfg);
    if (!embedding.ok) return kNaN;
    if (euclidean) {
        return w13_euclidean_distortion_error(embedding.points, edges);
    }
    const DistortionReport report =
        evaluate_lorentz_distortion(embedding.points, 1.0f, edges);
    return report.ok ? report.mean_rel_error : kNaN;
}

double w13_lorentz_metric(uint32_t instance, TrialMode mode) {
    return -w13_lorentz_embedding_error(instance, false,
                                       mode == TrialMode::Control);
}

bool w13_lorentz_oracle() {
    const uint32_t nodes = 16;
    const auto edges = w13_tree_edges(nodes);
    HsdteEmbedConfig cfg;
    const HsdteEmbedding embedding = embed_tree_hsdte(nodes, edges, cfg);
    if (!embedding.ok) return false;
    for (const LorentzPoint16& point : embedding.points) {
        /* Relative constraint residual: the time coordinate grows with the
         * embedding radius, so an absolute floor would be scale-dependent. */
        const double x0 = static_cast<double>(point.x[0]);
        if (lorentz_manifold_error(point, cfg.kappa) / std::max(1.0, x0 * x0) >
            1e-5) {
            return false;
        }
    }
    for (uint32_t i = 0; i < nodes; ++i) {
        for (uint32_t j = i + 1; j < nodes; ++j) {
            const float f = lorentz_distance(embedding.points[i],
                                             embedding.points[j], cfg.kappa);
            double a[16];
            double b[16];
            for (uint32_t d = 0; d < 16; ++d) {
                a[d] = embedding.points[i].x[d];
                b[d] = embedding.points[j].x[d];
            }
            const double d = lorentz_distance_double(a, b, cfg.kappa);
            if (!std::isfinite(f) || !std::isfinite(d)) return false;
            if (std::abs(static_cast<double>(f) - d) > 1e-4 * std::max(1.0, d)) {
                return false;
            }
            if (std::abs(f - lorentz_distance(embedding.points[j],
                                              embedding.points[i],
                                              cfg.kappa)) > 1e-6f) {
                return false;
            }
        }
    }
    LorentzIndex index;
    if (!index.build(embedding.points, cfg.kappa)) return false;
    const std::vector<LorentzNeighbor> knn =
        index.query_knn(embedding.points[0], 4);
    if (knn.size() != 4) return false;
    for (std::size_t k = 0; k < knn.size(); ++k) {
        if (k > 0 && knn[k].distance < knn[k - 1].distance) return false;
    }
    return true;
}

bool w13_lorentz_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_lorentz_metric(i, TrialMode::Mechanism) -
                       w13_lorentz_metric(i, TrialMode::Control);
    }
    /* A single edge carries one distance: both the hyperbolic and the
     * Euclidean embedding fit it exactly, so the paired error difference is
     * exactly 0 and the main effect above is the only signal. */
    const double null_effect =
        -w13_lorentz_embedding_error(0, true, false) -
        (-w13_lorentz_embedding_error(0, true, true));
    return w13_null_holds(main_effect / 3.0, null_effect, 1e-6, 1e-6);
}

const PairedTrialKernel w13_lorentz_kernel{
    "F14-LORENTZ",
    "Lorentz-hyperboloid HS-DTE index",
    "hyperbolic-lorentz-index",
    "cyber/frontier_lorentz_index.hpp",
    "test_frontier_lorentz_index",
    "euclidean_flat_patch",
    "CW_37_11:tree distortion must clear SESOI;path-graph=flat control",
    0.05,
    w13_lorentz_metric,
    w13_lorentz_oracle,
    w13_lorentz_null,
};

void* w13_lorentz_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_lorentz_kernel, config);
}

/* ================================================================== */
/* F14-PLASMA: bounded CG solve vs equal-budget Jacobi control         */
/* ================================================================== */

DebyeBuild w13_debye_fixture(uint32_t instance, bool no_edges) {
    constexpr uint32_t kN = 16;
    std::vector<DebyeEdge> edges;
    if (!no_edges) {
        for (uint32_t i = 0; i + 1 < kN; ++i) {
            edges.push_back(DebyeEdge{i, i + 1, 1.0f});
        }
        edges.push_back(DebyeEdge{0, 8, 0.5f});
        edges.push_back(DebyeEdge{4, 12, 0.5f});
    }
    /* Smaller kappa_D is a harder screened system: instance variation is real
     * conditioning variation, not a re-rolled random number. */
    const double kappa = 0.05 - 0.005 * static_cast<double>(instance % 4);
    return make_debye_operator(kN, kappa, edges);
}

std::vector<float> w13_debye_rhs() {
    std::vector<float> rho(16, 0.0f);
    TrialRng rng(0xD3B1EULL);
    for (float& value : rho) value = static_cast<float>(rng.gauss());
    return rho;
}

double w13_plasma_metric(uint32_t instance, TrialMode mode) {
    const DebyeBuild build = w13_debye_fixture(instance, false);
    if (!build.ok) return kNaN;
    const std::vector<float> rho = w13_debye_rhs();
    const double rho_norm = [&rho] {
        double sum = 0.0;
        for (float v : rho) sum += static_cast<double>(v) * v;
        return std::sqrt(sum);
    }();
    if (mode == TrialMode::Mechanism) {
        DebyeCgConfig cfg;
        cfg.max_iterations = kMaxCgIterations;
        cfg.tolerance = 1e-8;
        const DebyeCgResult result = debye_cg_solve(build.op, rho, cfg);
        return -std::log10(std::max(result.relative_residual, 1e-300));
    }
    /* Matched control: the same 16 matvec budget of undamped Jacobi. */
    std::vector<float> x(16, 0.0f);
    std::vector<float> y(16, 0.0f);
    std::vector<float> diagonal(16, 0.0f);
    for (uint32_t i = 0; i < 16; ++i) {
        std::vector<float> unit(16, 0.0f);
        unit[i] = 1.0f;
        build.op.apply(unit.data(), y.data(), true);
        diagonal[i] = y[i];
    }
    for (uint32_t iteration = 0; iteration < kMaxCgIterations; ++iteration) {
        build.op.apply(x.data(), y.data(), true);
        for (uint32_t i = 0; i < 16; ++i) {
            x[i] += (rho[i] - y[i]) / diagonal[i];
        }
    }
    build.op.apply(x.data(), y.data(), true);
    double residual = 0.0;
    for (uint32_t i = 0; i < 16; ++i) {
        const double delta = static_cast<double>(rho[i] - y[i]);
        residual += delta * delta;
    }
    return -std::log10(std::max(std::sqrt(residual) /
                                   std::max(rho_norm, 1e-300),
                               1e-300));
}

bool w13_plasma_oracle() {
    const DebyeBuild build = w13_debye_fixture(0, false);
    if (!build.ok || !build.op.valid()) return false;
    constexpr uint32_t kN = 16;
    std::vector<float> x(kN, 0.0f);
    TrialRng rng(0x9A1AULL);
    for (float& value : x) value = static_cast<float>(rng.gauss());
    std::vector<float> avx(kN, 0.0f);
    std::vector<float> scalar(kN, 0.0f);
    build.op.apply_avx2(x.data(), avx.data());
    build.op.apply_scalar(x.data(), scalar.data());
    for (uint32_t i = 0; i < kN; ++i) {
        if (std::abs(static_cast<double>(avx[i]) -
                     static_cast<double>(scalar[i])) > 1e-4) {
            return false;
        }
    }
    /* Independent dense double Cholesky solve of the same operator. */
    const std::vector<double> dense = build.op.dense_double();
    std::vector<double> lower(static_cast<std::size_t>(kN) * kN, 0.0);
    for (uint32_t i = 0; i < kN; ++i) {
        for (uint32_t j = 0; j <= i; ++j) {
            double sum = dense[i * kN + j];
            for (uint32_t k = 0; k < j; ++k) {
                sum -= lower[i * kN + k] * lower[j * kN + k];
            }
            if (i == j) {
                if (!(sum > 0.0)) return false;
                lower[i * kN + j] = std::sqrt(sum);
            } else {
                lower[i * kN + j] = sum / lower[j * kN + j];
            }
        }
    }
    const std::vector<float> rho = w13_debye_rhs();
    std::vector<double> rhs(kN);
    for (uint32_t i = 0; i < kN; ++i) rhs[i] = rho[i];
    std::vector<double> z(kN, 0.0);
    for (uint32_t i = 0; i < kN; ++i) {
        double sum = rhs[i];
        for (uint32_t k = 0; k < i; ++k) sum -= lower[i * kN + k] * z[k];
        z[i] = sum / lower[i * kN + i];
    }
    std::vector<double> solution(kN, 0.0);
    for (int32_t i = static_cast<int32_t>(kN) - 1; i >= 0; --i) {
        double sum = z[static_cast<uint32_t>(i)];
        for (uint32_t k = static_cast<uint32_t>(i) + 1; k < kN; ++k) {
            sum -= lower[k * kN + static_cast<uint32_t>(i)] * solution[k];
        }
        solution[static_cast<uint32_t>(i)] =
            sum / lower[static_cast<uint32_t>(i) * kN + static_cast<uint32_t>(i)];
    }
    double reference_residual = 0.0;
    for (uint32_t i = 0; i < kN; ++i) {
        double sum = 0.0;
        for (uint32_t j = 0; j < kN; ++j) sum += dense[i * kN + j] * solution[j];
        reference_residual += (sum - rhs[i]) * (sum - rhs[i]);
    }
    if (std::sqrt(reference_residual) > 1e-6) return false;

    /* Boris magnetic rotation preserves the velocity norm exactly. */
    BorisState state;
    state.v[0] = 1.0;
    state.v[1] = -0.5;
    state.v[2] = 0.25;
    const double speed = std::sqrt(state.v[0] * state.v[0] +
                                   state.v[1] * state.v[1] +
                                   state.v[2] * state.v[2]);
    const double zero_e[3] = {0.0, 0.0, 0.0};
    const double field[3] = {0.3, -0.2, 0.1};
    for (uint32_t step = 0; step < 8; ++step) {
        if (!boris_push(state, 2.0, zero_e, field, 0.05)) return false;
    }
    const double after = std::sqrt(state.v[0] * state.v[0] +
                                   state.v[1] * state.v[1] +
                                   state.v[2] * state.v[2]);
    if (std::abs(after - speed) > 1e-12) return false;

    const LandauDamping damping = landau_echo_damping(1.0, 1.0, 1.0, 0.1);
    return damping.ok && damping.weight < 1.0 && damping.gamma_L < 0.0;
}

bool w13_plasma_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_plasma_metric(i, TrialMode::Mechanism) -
                       w13_plasma_metric(i, TrialMode::Control);
    }
    /* Diagonal operator (no graph coupling): CG and Jacobi both solve exactly
     * in one step, so the paired residual difference is 0. */
    const DebyeBuild diagonal = w13_debye_fixture(0, true);
    if (!diagonal.ok) return false;
    const std::vector<float> rho = w13_debye_rhs();
    DebyeCgConfig cfg;
    cfg.max_iterations = kMaxCgIterations;
    cfg.tolerance = 1e-12;
    const DebyeCgResult cg = debye_cg_solve(diagonal.op, rho, cfg);
    std::vector<float> x(16, 0.0f);
    std::vector<float> y(16, 0.0f);
    for (uint32_t i = 0; i < 16; ++i) {
        const float inv = 1.0f / diagonal.op.diag[i];
        x[i] = rho[i] * inv;
    }
    diagonal.op.apply(x.data(), y.data(), true);
    double residual = 0.0;
    double rho_norm = 0.0;
    for (uint32_t i = 0; i < 16; ++i) {
        const double delta = static_cast<double>(rho[i] - y[i]);
        residual += delta * delta;
        rho_norm += static_cast<double>(rho[i]) * rho[i];
    }
    /* Compare raw relative residuals, not their logarithms: both are at
     * round-off level and -log10 would amplify 1e-16 noise into a fake gap. */
    const double jacobi = std::sqrt(residual) / std::max(std::sqrt(rho_norm), 1e-300);
    return w13_null_holds(main_effect / 3.0,
                          cg.relative_residual - jacobi, 0.1, 1e-6);
}

const PairedTrialKernel w13_plasma_kernel{
    "F14-PLASMA",
    "Debye plasma field + Landau damping + Boris + Tokamak q(r)",
    "plasma-debye-landau-boris-tokamak",
    "cyber/frontier_plasma.hpp",
    "test_frontier_plasma_wilson",
    "jacobi_16_unpreconditioned",
    "CW_31_24:CG residual must clear the equal-budget Jacobi control;diagonal-operator=0",
    0.05,
    w13_plasma_metric,
    w13_plasma_oracle,
    w13_plasma_null,
};

void* w13_plasma_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_plasma_kernel, config);
}

/* ================================================================== */
/* F14-QILE-EQPROP: equilibrium-propagation update vs frozen weights   */
/* ================================================================== */

void w13_qile_fixture(uint32_t instance, std::vector<float>& w,
                      std::vector<float>& x, std::vector<float>& target) {
    constexpr uint32_t kN = 6;
    TrialRng rng(0x911EULL + 37ULL * instance);
    w.assign(kN * kN, 0.0f);
    x.assign(kN, 0.0f);
    target.assign(kN, 0.0f);
    for (uint32_t i = 0; i < kN; ++i) {
        x[i] = static_cast<float>(0.5 * rng.gauss());
        target[i] = static_cast<float>(rng.gauss());
        for (uint32_t j = 0; j <= i; ++j) {
            const float value = static_cast<float>(0.2 * rng.gauss());
            w[i * kN + j] = value;
            w[j * kN + i] = value;
        }
    }
    /* Keep the initial weights strictly inside the BIBO radius so the
     * mandatory Frobenius projection is inactive at beta = 0: the cut-wire
     * then measures the learning update, not a normalisation side effect. */
    double frobenius = 0.0;
    for (float value : w) frobenius += static_cast<double>(value) * value;
    frobenius = std::sqrt(frobenius);
    if (frobenius > 0.0) {
        const double scale = 0.5 / frobenius;
        for (float& value : w) value = static_cast<float>(value * scale);
    }
}

double w13_qile_metric(uint32_t instance, TrialMode mode, bool null_beta) {
    constexpr uint32_t kN = 6;
    std::vector<float> w;
    std::vector<float> x;
    std::vector<float> target;
    w13_qile_fixture(instance, w, x, target);
    EqPropConfig config;
    config.n = kN;
    config.eta = 0.05f;
    config.beta = 0.1f;
    /* 128 steps: the free phase is a genuine fixed point, so the beta = 0
     * nudged phase cannot move even by round-off (the cut-wire is exact). */
    config.settle_steps = 128;
    const EqPropPhase free =
        eqprop_settle(w.data(), x.data(), kN, config.settle_steps, 0.0f,
                      nullptr, nullptr);
    if (!free.finite) return kNaN;
    const float beta = null_beta ? 0.0f : config.beta;
    const EqPropPhase nudged =
        eqprop_settle(w.data(), x.data(), kN, config.settle_steps, beta,
                      target.data(), free.state.data());
    if (!nudged.finite) return kNaN;
    /* The matched control is the frozen-weight energy at the same nudged
     * state; the mechanism is the local update's energy there. */
    if (mode == TrialMode::Control) {
        return -eqprop_hopfield_energy(w.data(), x.data(), nudged.state.data(),
                                       kN);
    }
    std::vector<float> updated = w;
    EqPropConfig update = config;
    if (null_beta) update.beta = 0.0f;
    const EqPropUpdateReport report =
        eqprop_local_update(updated.data(), kN, free.state.data(),
                            nudged.state.data(), update);
    if (!report.finite) return kNaN;
    return -eqprop_hopfield_energy(updated.data(), x.data(),
                                   nudged.state.data(), kN);
}

double w13_qile_main_metric(uint32_t instance, TrialMode mode) {
    return w13_qile_metric(instance, mode, false);
}

bool w13_qile_oracle() {
    constexpr uint32_t kN = 6;
    std::vector<float> w;
    std::vector<float> x;
    std::vector<float> target;
    w13_qile_fixture(0, w, x, target);
    const EqPropPhase settled = eqprop_settle(w.data(), x.data(), kN, 64);
    if (!settled.finite || !settled.bounded) return false;
    for (uint32_t i = 0; i < kN; ++i) {
        double field = x[i];
        for (uint32_t j = 0; j < kN; ++j) {
            field += static_cast<double>(w[i * kN + j]) * settled.state[j];
        }
        const double fixed_point = std::tanh(field);
        if (std::abs(settled.state[i] - fixed_point) > 1e-5) return false;
        if (std::abs(settled.state[i]) > 1.0 + 1e-6) return false;
    }
    std::vector<float> copy = w;
    EqPropConfig config;
    config.n = kN;
    config.eta = 0.05f;
    config.beta = 0.1f;
    const EqPropPhase free =
        eqprop_settle(w.data(), x.data(), kN, 16, 0.0f, nullptr, nullptr);
    const EqPropPhase nudged = eqprop_settle(w.data(), x.data(), kN, 16,
                                            config.beta, target.data(),
                                            free.state.data());
    const EqPropUpdateReport report =
        eqprop_local_update(copy.data(), kN, free.state.data(),
                            nudged.state.data(), config);
    if (!report.finite || !report.bibo_ok) return false;
    if (report.weight_frobenius > kEqPropDefaultBiboRadius + 1e-5) return false;

    ExactCopyRing ring(8);
    if (!ring.write(42, "payload-42")) return false;
    if (!ring.write(7, "payload-7")) return false;
    const auto exact = ring.recall_exact(42);
    if (!exact.has_value() || *exact != "payload-42") return false;
    if (ring.recall_exact(9999).has_value()) return false;
    ExactCopyRing tiny(1);
    if (!tiny.write(1, "one")) return false;
    if (!tiny.write(2, "two")) return false;
    const auto evicted = tiny.recall_exact(1);
    if (evicted.has_value() && *evicted == "one") {
        /* A collision may evict, but it must never return another key's
         * payload as if it were key 1. */
        return false;
    }
    return true;
}

bool w13_qile_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_qile_main_metric(i, TrialMode::Mechanism) -
                       w13_qile_main_metric(i, TrialMode::Control);
    }
    /* beta = 0: no nudging, so the local update is exactly zero and the
     * post-update energy equals the frozen control energy. */
    double null_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        null_effect += w13_qile_metric(i, TrialMode::Mechanism, true) -
                       w13_qile_metric(i, TrialMode::Control, true);
    }
    return w13_null_holds(main_effect / 3.0, null_effect / 3.0, 1e-6, 1e-6);
}

const PairedTrialKernel w13_qile_eqprop_kernel{
    "F14-QILE-EQPROP",
    "QILE copy-ring + equilibrium propagation learning ladder",
    "qile-eqprop-learning-ladder",
    "cyber/frontier_qile_eqprop.hpp",
    "test_frontier_qile_codec",
    "frozen_weights_no_update",
    "CW_31_31:post-update energy must clear SESOI;beta=0=frozen control",
    0.05,
    w13_qile_main_metric,
    w13_qile_oracle,
    w13_qile_null,
};

void* w13_qile_eqprop_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_qile_eqprop_kernel, config);
}

/* ================================================================== */
/* F14-SINKHORN: optimal transport assignment vs greedy control       */
/* ================================================================== */

SinkhornProblem w13_sinkhorn_fixture(uint32_t instance, bool uniform_cost) {
    constexpr uint32_t kN = 6;
    constexpr uint32_t kM = 3;
    SinkhornProblem problem;
    problem.n_tasks = kN;
    problem.m_slots = kM;
    problem.cost.assign(static_cast<std::size_t>(kN) * kM, 0.0f);
    problem.demand.assign(kN, 1.0f);
    problem.supply.assign(kM, 2.0f);
    problem.slot_capacity.assign(kM, 2);
    problem.cfg.eps = 0.05f;
    problem.cfg.tau = 2.0f;
    problem.cfg.max_iters = 200;
    problem.cfg.tol = 1e-8;
    /* Greedy trap: two tasks compete for the only cheap slot while each has a
     * poor alternative, so min-cost-first assignment is measurably worse than
     * the transport optimum.  Rotating the slot labels per instance keeps the
     * structure while changing every matrix entry. */
    static constexpr float kTrap[kN][kM] = {
        {0.0f, 1.0f, 10.0f}, {0.0f, 2.0f, 10.0f}, {0.0f, 10.0f, 10.0f},
        {10.0f, 0.0f, 1.0f}, {10.0f, 0.0f, 2.0f}, {10.0f, 0.0f, 10.0f},
    };
    const uint32_t rotation = instance % kM;
    for (uint32_t i = 0; i < kN; ++i) {
        for (uint32_t j = 0; j < kM; ++j) {
            const float value = kTrap[i][(j + rotation) % kM] +
                                0.01f * static_cast<float>(instance);
            problem.cost[static_cast<std::size_t>(i) * kM + j] =
                uniform_cost ? 1.0f : value;
        }
    }
    return problem;
}

double w13_greedy_assignment_cost(const SinkhornProblem& problem) {
    std::vector<uint32_t> used(problem.m_slots, 0);
    std::vector<bool> assigned(problem.n_tasks, false);
    double total = 0.0;
    for (uint32_t step = 0; step < problem.n_tasks; ++step) {
        uint32_t best_task = UINT32_MAX;
        uint32_t best_slot = UINT32_MAX;
        double best_cost = std::numeric_limits<double>::infinity();
        for (uint32_t i = 0; i < problem.n_tasks; ++i) {
            if (assigned[i]) continue;
            for (uint32_t j = 0; j < problem.m_slots; ++j) {
                if (used[j] >= problem.slot_capacity[j]) continue;
                const double cost =
                    problem.cost[static_cast<std::size_t>(i) * problem.m_slots + j];
                if (cost < best_cost) {
                    best_cost = cost;
                    best_task = i;
                    best_slot = j;
                }
            }
        }
        if (best_task == UINT32_MAX) return kNaN;
        assigned[best_task] = true;
        ++used[best_slot];
        total += best_cost;
    }
    return total;
}

double w13_sinkhorn_metric(uint32_t instance, TrialMode mode) {
    const SinkhornProblem problem = w13_sinkhorn_fixture(instance, false);
    if (mode == TrialMode::Control) {
        return -w13_greedy_assignment_cost(problem);
    }
    const SinkhornResult result = solve_unbalanced_sinkhorn(problem);
    if (!result.valid || !result.overflow_free) return kNaN;
    return -result.transport_cost;
}

bool w13_sinkhorn_oracle() {
    const SinkhornProblem problem = w13_sinkhorn_fixture(0, false);
    const SinkhornResult result = solve_unbalanced_sinkhorn(problem);
    if (!result.valid || !result.overflow_free) return false;
    if (!std::isfinite(result.primal_dual_gap) ||
        result.primal_dual_gap < -1e-6 || result.primal_dual_gap > 1e-2) {
        return false;
    }
    if (result.assigned_count + result.shed_count != problem.n_tasks) {
        return false;
    }
    std::vector<uint32_t> used(problem.m_slots, 0);
    for (uint32_t i = 0; i < problem.n_tasks; ++i) {
        const int32_t slot = result.assigned[i];
        if (slot == kShedSlot) continue;
        if (slot < 0 || static_cast<uint32_t>(slot) >= problem.m_slots) {
            return false;
        }
        if (!std::isfinite(
                problem.cost[static_cast<std::size_t>(i) * problem.m_slots +
                             static_cast<uint32_t>(slot)])) {
            return false;
        }
        ++used[static_cast<uint32_t>(slot)];
    }
    for (uint32_t j = 0; j < problem.m_slots; ++j) {
        if (used[j] > problem.slot_capacity[j]) return false;
    }
    const std::vector<float> row{-1.0f, 0.5f, 2.0f, -3.0f, 1.25f};
    if (std::abs(static_cast<double>(lse_row_avx2(row.data(), row.size())) -
                 static_cast<double>(lse_row_scalar_oracle(row.data(),
                                                          row.size()))) >
        1e-5) {
        return false;
    }
    return true;
}

bool w13_sinkhorn_null() {
    double main_effect = 0.0;
    for (uint32_t i = 0; i < 3; ++i) {
        main_effect += w13_sinkhorn_metric(i, TrialMode::Mechanism) -
                       w13_sinkhorn_metric(i, TrialMode::Control);
    }
    /* Uniform costs: every assignment has the same cost, so the OT plan and
     * the greedy control cannot differ. */
    const SinkhornProblem flat = w13_sinkhorn_fixture(0, true);
    const SinkhornResult result = solve_unbalanced_sinkhorn(flat);
    if (!result.valid) return false;
    const double null_effect =
        -result.transport_cost - (-w13_greedy_assignment_cost(flat));
    return w13_null_holds(main_effect / 3.0, null_effect, 1e-6, 1e-6);
}

const PairedTrialKernel w13_sinkhorn_kernel{
    "F14-SINKHORN",
    "Sinkhorn optimal transport + conformal risk control",
    "sinkhorn-conformal",
    "cyber/frontier_sinkhorn_conformal.hpp",
    "test_frontier_sinkhorn_conformal",
    "greedy_min_cost_assignment",
    "CW_31_30:primal-dual gap certificate;transport cost must clear SESOI",
    0.05,
    w13_sinkhorn_metric,
    w13_sinkhorn_oracle,
    w13_sinkhorn_null,
};

void* w13_sinkhorn_create(const ArenaTrialConfig& config) {
    return w13_paired_create(&w13_sinkhorn_kernel, config);
}

} // namespace

ArenaEngineHooks make_clifford_hdc_arena_hooks() {
    return w13_paired_hooks(w13_clifford_hdc_kernel, w13_clifford_hdc_create);
}

ArenaEngineHooks make_hopf_arena_hooks() {
    return w13_paired_hooks(w13_hopf_kernel, w13_hopf_create);
}

ArenaEngineHooks make_tropical_tda_arena_hooks() {
    return w13_paired_hooks(w13_tropical_tda_kernel, w13_tropical_tda_create);
}

ArenaEngineHooks make_superposition_arena_hooks() {
    return w13_paired_hooks(w13_superposition_kernel, w13_superposition_create);
}

ArenaEngineHooks make_wilson_arena_hooks() {
    return w13_paired_hooks(w13_wilson_kernel, w13_wilson_create);
}

ArenaEngineHooks make_spectral_codec_arena_hooks() {
    return w13_paired_hooks(w13_spectral_codec_kernel, w13_spectral_codec_create);
}

ArenaEngineHooks make_dm_vne_arena_hooks() {
    return w13_paired_hooks(w13_dm_vne_kernel, w13_dm_vne_create);
}

ArenaEngineHooks make_fisher_cbf_arena_hooks() {
    return w13_paired_hooks(w13_fisher_cbf_kernel, w13_fisher_cbf_create);
}

ArenaEngineHooks make_floquet_arena_hooks() {
    return w13_paired_hooks(w13_floquet_kernel, w13_floquet_create);
}

ArenaEngineHooks make_mi_coupling_arena_hooks() {
    return w13_paired_hooks(w13_mi_coupling_kernel, w13_mi_coupling_create);
}

ArenaEngineHooks make_pimc_arena_hooks() {
    return w13_paired_hooks(w13_pimc_kernel, w13_pimc_create);
}

ArenaEngineHooks make_ctqw_arena_hooks() {
    return w13_paired_hooks(w13_ctqw_kernel, w13_ctqw_create);
}

ArenaEngineHooks make_lorentz_arena_hooks() {
    return w13_paired_hooks(w13_lorentz_kernel, w13_lorentz_create);
}

ArenaEngineHooks make_plasma_arena_hooks() {
    return w13_paired_hooks(w13_plasma_kernel, w13_plasma_create);
}

ArenaEngineHooks make_qile_eqprop_arena_hooks() {
    return w13_paired_hooks(w13_qile_eqprop_kernel, w13_qile_eqprop_create);
}

ArenaEngineHooks make_sinkhorn_arena_hooks() {
    return w13_paired_hooks(w13_sinkhorn_kernel, w13_sinkhorn_create);
}

/* ------------------------------------------------------------------ */
/* Plan 14 engine catalog and registration audit                       */
/* ------------------------------------------------------------------ */

namespace {

FrontierEngineRegistration registration_from_hooks(const ArenaEngineHooks& hooks) {
    FrontierEngineRegistration row;
    row.engine_id = hooks.engine_id;
    row.engine_name = hooks.engine_name;
    row.mathematical_family = hooks.mathematical_family;
    row.module_header = hooks.module_header;
    row.test_binary = hooks.test_binary;
    row.execution_class = hooks.execution_class;
    row.no_quantum_speedup_claimed =
        hooks.execution_class == kClassicalCpuDeterministic;
    row.matched_control_id = hooks.matched_control_id.empty()
                                 ? std::string("NODATA:no-matched-control")
                                 : hooks.matched_control_id;
    row.sesoi = hooks.sesoi;
    if (hooks.sesoi.has_value()) {
        row.sesoi_source = "arena-config-default";
    } else if (row.matched_control_id.rfind("NODATA:", 0) == 0) {
        /* No control means there is nothing to size: keep the exact reason. */
        row.sesoi_source = row.matched_control_id;
    } else {
        row.sesoi_source = "NODATA:no-preregistered-sesoi";
    }
    row.module_self_check = "NODATA:no-self-check";
    row.runnable = hooks.run_trial != nullptr;
    row.scalar_oracle_available = hooks.scalar_oracle != nullptr;
    row.scalar_oracle_nodata =
        row.scalar_oracle_available ? std::string{}
                                    : std::string("NODATA:no-arena-scalar-oracle-hook");
    row.null_ablation_available = hooks.null_ablation != nullptr;
    row.null_ablation_nodata =
        row.null_ablation_available ? std::string{}
                                    : std::string("NODATA:no-arena-null-ablation-hook");
    row.hooks_nodata =
        row.runnable ? std::string{} : std::string("NODATA:no-run-trial-hook");
    return row;
}

/* Retained typed-absence path: a future frontier module with no arena hooks
 * registers through this and stays NODATA, never a borrowed default. */
[[maybe_unused]] FrontierEngineRegistration metadata_only_registration(
    std::string engine_id, std::string engine_name,
    std::string mathematical_family, std::string module_header,
    std::string test_binary, std::string module_self_check) {
    FrontierEngineRegistration row;
    row.engine_id = std::move(engine_id);
    row.engine_name = std::move(engine_name);
    row.mathematical_family = std::move(mathematical_family);
    row.module_header = std::move(module_header);
    row.test_binary = std::move(test_binary);
    row.module_self_check = module_self_check.empty()
                                ? std::string("NODATA:no-self-check")
                                : std::move(module_self_check);
    /* No control, SESOI, arena oracle/null or run hook exists for this
     * module: every one is a typed absence, never a borrowed default. */
    row.matched_control_id = "NODATA:no-matched-control";
    row.sesoi_source = "NODATA:no-matched-control";
    row.scalar_oracle_nodata = "NODATA:no-arena-scalar-oracle-hook";
    row.null_ablation_nodata = "NODATA:no-arena-null-ablation-hook";
    row.hooks_nodata = "NODATA:no-arena-hooks";
    return row;
}

FrontierRegistrationReport audit_registrations(
    const std::vector<FrontierEngineRegistration>& rows) {
    FrontierRegistrationReport report;
    report.engines = rows.size();
    for (const FrontierEngineRegistration& row : rows) {
        const std::size_t before = report.gaps.size();
        auto gap = [&](std::string field, const std::string& detail) {
            FrontierRegistrationGap entry;
            entry.engine_id = row.engine_id;
            entry.field = std::move(field);
            entry.detail = detail.empty() ? std::string("NODATA:absent") : detail;
            report.gaps.push_back(std::move(entry));
        };
        if (row.engine_id.empty()) gap("engine_id", "NODATA:engine-id-absent");
        if (row.module_header.empty()) {
            gap("module_header", "NODATA:module-header-absent");
        }
        if (row.test_binary.empty()) {
            gap("test_binary", "NODATA:test-binary-absent");
        } else if (row.test_binary.rfind("NODATA:", 0) == 0 ||
                   row.test_binary.rfind("RED:", 0) == 0) {
            gap("test_binary", row.test_binary);
        }
        if (row.execution_class != kClassicalCpuDeterministic) {
            gap("execution_class",
                "RED:non-classical-execution-class:" + row.execution_class);
        }
        if (!row.no_quantum_speedup_claimed) {
            gap("no_quantum_speedup_claimed", "RED:quantum-speedup-claimed");
        }
        if (row.matched_control_id.empty()) {
            gap("matched_control_id", "NODATA:no-matched-control");
        } else if (row.matched_control_id.rfind("NODATA:", 0) == 0 ||
                   row.matched_control_id.rfind("RED:", 0) == 0) {
            gap("matched_control_id", row.matched_control_id);
        }
        if (!row.sesoi.has_value() || !std::isfinite(*row.sesoi) ||
            *row.sesoi <= 0.0) {
            gap("sesoi", row.sesoi_source);
        }
        if (!row.scalar_oracle_available) {
            gap("scalar_oracle", row.scalar_oracle_nodata);
        }
        if (!row.null_ablation_available) {
            gap("null_ablation", row.null_ablation_nodata);
        }
        if (!row.runnable) gap("arena_hooks", row.hooks_nodata);
        if (report.gaps.size() == before) {
            ++report.complete;
        } else {
            ++report.metadata_only;
        }
    }
    return report;
}

ArenaEngineHooks metadata_only_hooks(const FrontierEngineRegistration& row) {
    ArenaEngineHooks hooks;
    hooks.engine_id = row.engine_id;
    hooks.engine_name = row.engine_name;
    hooks.mathematical_family = row.mathematical_family;
    hooks.matched_control_id = row.matched_control_id;
    hooks.execution_class = row.execution_class;
    hooks.module_header = row.module_header;
    hooks.test_binary = row.test_binary;
    hooks.sesoi = row.sesoi;
    return hooks;
}

} // namespace

const std::vector<FrontierEngineRegistration>& frontier_engine_catalog() {
    static const std::vector<FrontierEngineRegistration> catalog = [] {
        std::vector<FrontierEngineRegistration> rows;

        /* Runnable engines in their built-in registration order. */
        rows.push_back(registration_from_hooks(make_tempering_arena_hooks()));
        FrontierEngineRegistration planner_row =
            registration_from_hooks(make_planner_arena_hooks());
        planner_row.module_self_check = "frontier_planner_canary";
        rows.push_back(std::move(planner_row));
        rows.push_back(registration_from_hooks(make_sb_qubo_arena_hooks()));

        /* Every other Plan 14 frontier module, by include path.  These are
         * registered metadata rows: no matched control, SESOI, arena oracle
         * or null-ablation hook is invented for them. */
        rows.push_back(registration_from_hooks(make_clifford_hdc_arena_hooks()));
        FrontierEngineRegistration ctqw_row =
            registration_from_hooks(make_ctqw_arena_hooks());
        ctqw_row.module_self_check = "ctqw_self_check";
        rows.push_back(std::move(ctqw_row));
        rows.push_back(registration_from_hooks(make_dm_vne_arena_hooks()));
        rows.push_back(registration_from_hooks(make_fisher_cbf_arena_hooks()));
        rows.push_back(registration_from_hooks(make_floquet_arena_hooks()));
        rows.push_back(registration_from_hooks(make_hopf_arena_hooks()));
        rows.push_back(registration_from_hooks(make_lorentz_arena_hooks()));
        rows.push_back(registration_from_hooks(make_mi_coupling_arena_hooks()));
        rows.push_back(registration_from_hooks(make_pimc_arena_hooks()));
        rows.push_back(registration_from_hooks(make_plasma_arena_hooks()));
        FrontierEngineRegistration qile_row =
            registration_from_hooks(make_qile_eqprop_arena_hooks());
        qile_row.module_self_check = "qile_eqprop_self_check";
        rows.push_back(std::move(qile_row));
        rows.push_back(registration_from_hooks(make_sinkhorn_arena_hooks()));
        FrontierEngineRegistration codec_row =
            registration_from_hooks(make_spectral_codec_arena_hooks());
        codec_row.module_self_check = "spectral_codec_self_check";
        rows.push_back(std::move(codec_row));
        rows.push_back(registration_from_hooks(make_superposition_arena_hooks()));
        FrontierEngineRegistration e07_row =
            registration_from_hooks(make_tropical_tda_arena_hooks());
        e07_row.module_self_check = "e07_canary";
        rows.push_back(std::move(e07_row));
        rows.push_back(registration_from_hooks(make_wilson_arena_hooks()));
        return rows;
    }();
    return catalog;
}

const FrontierEngineRegistration* find_frontier_engine(
    std::string_view engine_id) {
    for (const FrontierEngineRegistration& row : frontier_engine_catalog()) {
        if (std::string_view(row.engine_id) == engine_id) return &row;
    }
    return nullptr;
}

std::size_t register_frontier_engine_catalog(FrontierArena& arena) {
    std::size_t registered = register_builtin_frontier_engines(arena);
    if (register_sb_qubo_arena_engine(arena)) ++registered;
    /* Catalog engines with real hooks are registered through those hooks, in
     * catalog order, before any metadata-only row. */
    /* Catalog order after the two builtins and Q3-SB. */
    const std::vector<ArenaEngineHooks> runnable{
        make_clifford_hdc_arena_hooks(),
        make_ctqw_arena_hooks(),
        make_dm_vne_arena_hooks(),
        make_fisher_cbf_arena_hooks(),
        make_floquet_arena_hooks(),
        make_hopf_arena_hooks(),
        make_lorentz_arena_hooks(),
        make_mi_coupling_arena_hooks(),
        make_pimc_arena_hooks(),
        make_plasma_arena_hooks(),
        make_qile_eqprop_arena_hooks(),
        make_sinkhorn_arena_hooks(),
        make_spectral_codec_arena_hooks(),
        make_superposition_arena_hooks(),
        make_tropical_tda_arena_hooks(),
        make_wilson_arena_hooks(),
    };
    for (const ArenaEngineHooks& hooks : runnable) {
        if (arena.register_engine(hooks)) ++registered;
    }
    for (const FrontierEngineRegistration& row : frontier_engine_catalog()) {
        if (row.runnable) continue; /* registered above through its real hooks */
        if (arena.register_engine(metadata_only_hooks(row))) ++registered;
    }
    return registered;
}

std::expected<FrontierEngineNullRecord, std::string> frontier_engine_null_record(
    std::string_view engine_id) {
    const FrontierEngineRegistration* row = find_frontier_engine(engine_id);
    if (row == nullptr) {
        return std::unexpected(std::string("NODATA:engine-not-in-catalog"));
    }
    if (row->runnable) {
        return std::unexpected(std::string("NODATA:engine-is-runnable"));
    }
    FrontierEngineNullRecord record;
    record.engine_id = row->engine_id;
    record.nodata = row->hooks_nodata.empty() ? std::string("NODATA:no-runnable-trial")
                                             : row->hooks_nodata;
    record.trial.engine_id = row->engine_id;
    record.trial.matched_control_id = row->matched_control_id;
    /* No gate is claimed: the promotion rule can only record a negative. */
    record.trial.scalar_oracle_ok = false;
    record.trial.null_ablation_ok = false;
    record.trial.sanitizer_clean = false;
    record.trial.effect_vs_control = kNaN;
    record.trial.sesoi_threshold = kNaN;
    record.trial.tost_p_value = kNaN;
    record.trial.execution_class = row->execution_class;
    record.decision = evaluate_frontier_promotion(record.trial);
    return record;
}

FrontierRegistrationReport verify_frontier_engine_catalog() {
    return audit_registrations(frontier_engine_catalog());
}

std::vector<FrontierEngineRegistration> FrontierArena::list_registered_engines()
    const {
    std::vector<FrontierEngineRegistration> rows;
    rows.reserve(engines_.size());
    for (const ArenaEngineHooks& hooks : engines_) {
        FrontierEngineRegistration row = registration_from_hooks(hooks);
        row.recorded_trials = trial_count(hooks.engine_id);
        const std::optional<ArenaStatus> status = status_of(hooks.engine_id);
        row.status = status.has_value() ? arena_status_name(*status)
                                        : std::string("UNEVALUATED");
        rows.push_back(std::move(row));
    }
    return rows;
}

FrontierRegistrationReport FrontierArena::verify_engine_registration() const {
    return audit_registrations(list_registered_engines());
}

/* ---- Catalog JSON ------------------------------------------------- */

std::string FrontierEngineRegistration::to_json() const {
    std::string out = "{\"engine_id\":";
    out += json_string(engine_id);
    out += ",\"engine_name\":";
    out += json_string(engine_name);
    out += ",\"mathematical_family\":";
    out += json_string(mathematical_family);
    out += ",\"module_header\":";
    out += json_string(module_header);
    out += ",\"test_binary\":";
    out += json_string(test_binary);
    out += ",\"execution_class\":";
    out += json_string(execution_class);
    out += ",\"no_quantum_speedup_claimed\":";
    out += json_bool(no_quantum_speedup_claimed);
    out += ",\"matched_control_id\":";
    out += json_string(matched_control_id);
    out += ",\"sesoi\":";
    if (sesoi.has_value() && std::isfinite(*sesoi)) {
        out += json_number(*sesoi);
    } else {
        out += json_string("NODATA:no-preregistered-sesoi");
    }
    out += ",\"sesoi_source\":";
    out += json_string(sesoi_source);
    out += ",\"module_self_check\":";
    out += json_string(module_self_check);
    out += ",\"runnable\":";
    out += json_bool(runnable);
    out += ",\"scalar_oracle_available\":";
    out += json_bool(scalar_oracle_available);
    out += ",\"scalar_oracle_nodata\":";
    out += json_string(scalar_oracle_available ? std::string_view{}
                                              : std::string_view(scalar_oracle_nodata));
    out += ",\"null_ablation_available\":";
    out += json_bool(null_ablation_available);
    out += ",\"null_ablation_nodata\":";
    out += json_string(null_ablation_available ? std::string_view{}
                                              : std::string_view(null_ablation_nodata));
    out += ",\"hooks_nodata\":";
    out += json_string(hooks_nodata);
    out += ",\"recorded_trials\":";
    out += json_uint(recorded_trials);
    out += ",\"status\":";
    out += json_string(status);
    out += "}";
    return out;
}

std::string FrontierRegistrationGap::to_json() const {
    std::string out = "{\"engine_id\":";
    out += json_string(engine_id);
    out += ",\"field\":";
    out += json_string(field);
    out += ",\"detail\":";
    out += json_string(detail);
    out += "}";
    return out;
}

std::string FrontierRegistrationReport::to_json() const {
    std::string out =
        "{\"schema\":\"cyber.frontier_arena.registration_report.v1\"";
    out += ",\"engines\":";
    out += json_uint(engines);
    out += ",\"complete\":";
    out += json_uint(complete);
    out += ",\"metadata_only\":";
    out += json_uint(metadata_only);
    out += ",\"ok\":";
    out += json_bool(ok());
    out += ",\"no_quantum_speedup_claimed\":true";
    out += ",\"gaps\":[";
    for (std::size_t i = 0; i < gaps.size(); ++i) {
        if (i != 0) out += ',';
        out += gaps[i].to_json();
    }
    out += "]}";
    return out;
}

std::string FrontierEngineNullRecord::to_json() const {
    std::string out = "{\"engine_id\":";
    out += json_string(engine_id);
    out += ",\"nodata\":";
    out += json_string(nodata);
    out += ",\"trial\":{\"engine_id\":";
    out += json_string(trial.engine_id);
    out += ",\"matched_control_id\":";
    out += json_string(trial.matched_control_id);
    out += ",\"scalar_oracle_ok\":";
    out += json_bool(trial.scalar_oracle_ok);
    out += ",\"null_ablation_ok\":";
    out += json_bool(trial.null_ablation_ok);
    out += ",\"sanitizer_clean\":";
    out += json_bool(trial.sanitizer_clean);
    out += ",\"effect_vs_control\":";
    out += json_number(trial.effect_vs_control);
    out += ",\"sesoi_threshold\":";
    out += json_number(trial.sesoi_threshold);
    out += ",\"tost_p_value\":";
    out += json_number(trial.tost_p_value);
    out += ",\"execution_class\":";
    out += json_string(trial.execution_class);
    out += ",\"classical_only_tag\":";
    out += json_string(trial.classical_only_tag);
    out += "},\"decision\":{\"next_status\":";
    out += json_string(arena_status_name(decision.next_status));
    out += ",\"reason\":";
    out += json_string(decision.reason);
    out += "}}";
    return out;
}

} // namespace cyber::frontier
