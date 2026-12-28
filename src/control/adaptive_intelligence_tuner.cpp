#include "cyber/adaptive_intelligence_tuner.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <utility>

namespace cyber {

/* ============================================================================
 * Helpers
 * ========================================================================== */

namespace {

constexpr double kBetaQuantum        = 0.05; /* beta increase/decrease grid   */
constexpr double kVramHeadroom       = 0.85; /* below this there is VRAM room */
constexpr double kEmaAlpha          = 0.30; /* EWMA smoothing               */
constexpr double kEps              = 1e-9;

template <typename T>
T clamp_val(T v, T lo, T hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

double ewma(double prev, double sample, bool first) {
    return first ? sample : prev + kEmaAlpha * (sample - prev);
}

/* Every gauge must be a real number; a NaN/inf gauge is never "fine". */
bool all_finite(const TuneObservation& o) {
    return std::isfinite(o.latency_ms) && std::isfinite(o.quality) &&
           std::isfinite(o.kl) && std::isfinite(o.norm_ratio) &&
           std::isfinite(o.rss_mib) && std::isfinite(o.vram_used_fraction) &&
           std::isfinite(o.acceptance_rate) && std::isfinite(o.entropy);
}

/* Largest multiple of kBetaQuantum not exceeding max_step (0 when max_step is
 * below one quantum).  Keeps beta on a 0.05 grid so a step can never overshoot
 * the configured rate limit. */
double beta_step(double max_step) {
    if (!(max_step > 0.0) || !std::isfinite(max_step)) return 0.0;
    const double q = std::floor(max_step / kBetaQuantum + kEps) * kBetaQuantum;
    return q > 0.0 ? q : 0.0;
}

void clamp_state_to_envelope(TuneState& st, const TuneEnvelope& env) {
    st.loops = clamp_val(st.loops, env.loops_min, env.loops_max);
    st.beta = clamp_val(st.beta, env.contrast_beta_min, env.contrast_beta_max);
    st.context_tokens =
        clamp_val(st.context_tokens, env.context_tokens_min, env.context_tokens_max);
    st.parallel = clamp_val(st.parallel, env.parallel_min, env.parallel_max);
}

TuneDecision make_decision(const TuneState& st, bool safe, bool fail_closed,
                           const char* rationale, double quality_target) {
    TuneDecision d;
    d.loops          = st.loops;
    d.contrast_beta  = st.beta;
    d.context_tokens = st.context_tokens;
    d.parallel       = st.parallel;
    d.safe           = safe;
    d.fail_closed    = fail_closed;
    d.quality_target = quality_target;
    d.rationale      = rationale;
    return d;
}

/* ------------------------------------------------------------------ */
/* Minimal flat-object JSON (string / number values only)              */
/* ------------------------------------------------------------------ */

struct FlatVal {
    char        kind = 'n'; /* 's' string, 'n' number */
    std::string text;
};

class FlatParser {
public:
    explicit FlatParser(std::string_view in) : s_(in) {}

    bool parse(std::map<std::string, FlatVal>& out) {
        skip_ws();
        if (!consume('{')) return fail("expected-object");
        skip_ws();
        if (consume('}')) return finish();
        for (;;) {
            skip_ws();
            std::string key;
            if (pos_ >= s_.size() || s_[pos_] != '"') return fail("expected-key");
            if (!parse_string(key)) return false;
            skip_ws();
            if (!consume(':')) return fail("expected-colon");
            skip_ws();
            FlatVal val;
            if (pos_ < s_.size() && s_[pos_] == '"') {
                val.kind = 's';
                if (!parse_string(val.text)) return false;
            } else {
                val.kind = 'n';
                if (!parse_number(val.text)) return false;
            }
            out[key] = std::move(val);
            skip_ws();
            if (consume(',')) continue;
            if (consume('}')) return finish();
            return fail("expected-object-end");
        }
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

    bool fail(const char*) { return false; }

    bool consume(char c) {
        if (pos_ < s_.size() && s_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool finish() {
        skip_ws();
        return pos_ == s_.size();
    }

    static int hex_digit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    bool parse_string(std::string& out) {
        if (!consume('"')) return false;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return true;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) return false;
            const char e = s_[pos_++];
            switch (e) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > s_.size()) return false;
                    int cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        const int d = hex_digit(s_[pos_ + static_cast<std::size_t>(i)]);
                        if (d < 0) return false;
                        cp = (cp << 4) | d;
                    }
                    pos_ += 4;
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool parse_number(std::string& out) {
        const std::size_t start = pos_;
        if (pos_ < s_.size() && (s_[pos_] == '-' || s_[pos_] == '+')) ++pos_;
        bool digits = false;
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            const bool part = (c >= '0' && c <= '9') || c == '.' || c == 'e' ||
                              c == 'E' || c == '+' || c == '-';
            if (!part) break;
            if (c >= '0' && c <= '9') digits = true;
            ++pos_;
        }
        if (!digits) return false;
        out = std::string(s_.substr(start, pos_ - start));
        return true;
    }
};

bool get_u64(const std::map<std::string, FlatVal>& m, const char* key, uint64_t& out) {
    const auto it = m.find(key);
    if (it == m.end() || it->second.kind != 'n') return false;
    const char* begin = it->second.text.data();
    const char* end = begin + it->second.text.size();
    const auto res = std::from_chars(begin, end, out);
    return res.ec == std::errc{} && res.ptr == end;
}

bool get_i32(const std::map<std::string, FlatVal>& m, const char* key, int32_t& out) {
    const auto it = m.find(key);
    if (it == m.end() || it->second.kind != 'n') return false;
    const char* begin = it->second.text.data();
    const char* end = begin + it->second.text.size();
    int32_t v = 0;
    const auto res = std::from_chars(begin, end, v);
    if (res.ec != std::errc{} || res.ptr != end) return false;
    out = v;
    return true;
}

bool get_u32(const std::map<std::string, FlatVal>& m, const char* key, uint32_t& out) {
    uint64_t v = 0;
    if (!get_u64(m, key, v) || v > 0xFFFFFFFFULL) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

bool get_double(const std::map<std::string, FlatVal>& m, const char* key, double& out) {
    const auto it = m.find(key);
    if (it == m.end() || it->second.kind != 'n') return false;
    const char* begin = it->second.text.data();
    const char* end = begin + it->second.text.size();
    double v = 0.0;
    const auto res = std::from_chars(begin, end, v);
    if (res.ec != std::errc{} || res.ptr != end || !std::isfinite(v)) return false;
    out = v;
    return true;
}

bool get_string(const std::map<std::string, FlatVal>& m, const char* key,
                std::string& out) {
    const auto it = m.find(key);
    if (it == m.end() || it->second.kind != 's') return false;
    out = it->second.text;
    return true;
}

std::string format_double(double v) {
    if (!std::isfinite(v)) return "0";
    char buf[48];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

std::string json_escape(std::string_view s) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() + 4);
    for (const char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (u < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(u >> 4) & 0xF]);
                    out.push_back(kHex[u & 0xF]);
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

} // namespace

/* ============================================================================
 * Envelope validation
 * ========================================================================== */

bool tune_envelope_valid(const TuneEnvelope& env) noexcept {
    if (env.loops_min < 1 || env.loops_max < env.loops_min) return false;
    if (!std::isfinite(env.contrast_beta_min) || !std::isfinite(env.contrast_beta_max)) {
        return false;
    }
    if (env.contrast_beta_min < 0.0 || env.contrast_beta_max < env.contrast_beta_min) {
        return false;
    }
    if (env.context_tokens_min < 1u || env.context_tokens_max < env.context_tokens_min) {
        return false;
    }
    if (env.parallel_min < 1u || env.parallel_max < env.parallel_min) return false;
    if (!std::isfinite(env.max_kl) || env.max_kl < 0.0) return false;
    if (!std::isfinite(env.max_norm_ratio) || env.max_norm_ratio <= 0.0) return false;
    if (!std::isfinite(env.max_rss_mib) || env.max_rss_mib <= 0.0) return false;
    if (!std::isfinite(env.max_latency_ms) || env.max_latency_ms <= 0.0) return false;
    if (!std::isfinite(env.deadband) || env.deadband < 0.0) return false;
    if (!std::isfinite(env.max_beta_step) || env.max_beta_step < 0.0) return false;
    if (env.max_loops_step < 0) return false;
    return true;
}

/* ============================================================================
 * Closed-loop step
 * ========================================================================== */

TuneDecision tune_step(TuneState& st, const TuneObservation& obs,
                       const TuneEnvelope& env) {
    /* An invalid envelope is itself unsafe: fall back to the compiled defaults
     * and fail closed instead of trusting nonsense bounds. */
    if (!tune_envelope_valid(env)) {
        const TuneEnvelope safe_env{};
        st.loops          = safe_env.loops_min;
        st.beta           = safe_env.contrast_beta_min;
        st.context_tokens = safe_env.context_tokens_min;
        st.parallel       = safe_env.parallel_min;
        ++st.violations;
        ++st.steps;
        return make_decision(st, /*safe=*/false, /*fail_closed=*/true,
                             "fail-closed:invalid-envelope", st.quality_ema);
    }

    /* A persisted/foreign state may be outside the envelope: clamp first. */
    clamp_state_to_envelope(st, env);

    const bool unsafe = !all_finite(obs) || !obs.ok || obs.kl > env.max_kl ||
                        obs.norm_ratio > env.max_norm_ratio ||
                        obs.rss_mib > env.max_rss_mib;
    if (unsafe) {
        ++st.violations;
        ++st.steps;
        /* Snap to the conservative corner so the state cannot drift unsafe.
         * The EMAs are deliberately left untouched: an unsafe sample must not
         * poison the quality estimate. */
        st.loops          = env.loops_min;
        st.beta           = env.contrast_beta_min;
        st.context_tokens = env.context_tokens_min;
        st.parallel       = env.parallel_min;
        return make_decision(st, /*safe=*/false, /*fail_closed=*/true,
                             "fail-closed:unsafe-observation", st.quality_ema);
    }

    const bool   first   = st.steps == 0;
    const double delta   = first ? 0.0 : obs.quality - st.quality_ema;
    st.quality_ema = ewma(st.quality_ema, obs.quality, first);
    st.latency_ema = ewma(st.latency_ema, obs.latency_ms, first);
    ++st.steps;

    const bool latency_pressure = obs.latency_ms > env.max_latency_ms;
    const bool regressing       = delta < -env.deadband;
    const bool improving        = delta > env.deadband;
    const bool vram_pressure    = obs.vram_used_fraction >= kVramHeadroom;
    const bool headroom         = !vram_pressure && !latency_pressure &&
                                  obs.rss_mib < env.max_rss_mib;

    const char* why = "hold:deadband";

    if (latency_pressure || regressing) {
        /* Bounded walk back toward the minimum corner. */
        const double bs = beta_step(env.max_beta_step);
        if (bs > 0.0 && st.beta > env.contrast_beta_min) {
            st.beta = std::max(env.contrast_beta_min, st.beta - bs);
        }
        if (env.max_loops_step > 0 && st.loops > env.loops_min) {
            st.loops = std::max(env.loops_min, st.loops - env.max_loops_step);
        }
        if (st.parallel > env.parallel_min) --st.parallel;
        if (st.context_tokens > env.context_tokens_min) {
            st.context_tokens =
                std::max(env.context_tokens_min, st.context_tokens / 2u);
        }
        why = latency_pressure ? "reduce:latency-pressure"
                               : "reduce:quality-regression";
    } else if (improving) {
        /* Raise depth first, then contrast, one bounded step at a time. */
        if (env.max_loops_step > 0 && st.loops < env.loops_max) {
            st.loops = std::min(env.loops_max, st.loops + env.max_loops_step);
            why = "raise:depth";
        } else {
            const double bs = beta_step(env.max_beta_step);
            if (bs > 0.0 && st.beta < env.contrast_beta_max) {
                st.beta = std::min(env.contrast_beta_max, st.beta + bs);
                why = "raise:contrast";
            } else {
                why = "hold:saturated";
            }
        }
        /* Breadth is spent only when there is real resource headroom. */
        if (headroom) {
            if (st.parallel < env.parallel_max) {
                ++st.parallel;
                why = "raise:parallel-headroom";
            } else if (st.context_tokens < env.context_tokens_max) {
                uint32_t next = st.context_tokens;
                if (next > env.context_tokens_max / 2u) {
                    next = env.context_tokens_max;
                } else {
                    next *= 2u;
                }
                st.context_tokens = std::min(env.context_tokens_max, next);
                why = "raise:context-headroom";
            }
        }
    } else {
        /* Inside the deadband: hold.  The only exception is resource pressure,
         * which is not a quality oscillation but a hard capacity signal. */
        if (vram_pressure) {
            if (st.parallel > env.parallel_min) --st.parallel;
            if (st.context_tokens > env.context_tokens_min) {
                st.context_tokens =
                    std::max(env.context_tokens_min, st.context_tokens / 2u);
            }
            why = "reduce:vram-pressure";
        }
    }

    clamp_state_to_envelope(st, env);
    return make_decision(st, /*safe=*/true, /*fail_closed=*/false, why,
                         st.quality_ema);
}

/* ============================================================================
 * Persistence
 * ========================================================================== */

std::string tune_state_to_jsonl(const TuneState& st) {
    std::string out = "{\"model_id\":\"";
    out += json_escape(st.model_id);
    out += "\",\"steps\":";
    out += std::to_string(st.steps);
    out += ",\"quality_ema\":";
    out += format_double(st.quality_ema);
    out += ",\"latency_ema\":";
    out += format_double(st.latency_ema);
    out += ",\"beta\":";
    out += format_double(st.beta);
    out += ",\"loops\":";
    out += std::to_string(st.loops);
    out += ",\"context_tokens\":";
    out += std::to_string(st.context_tokens);
    out += ",\"parallel\":";
    out += std::to_string(st.parallel);
    out += ",\"violations\":";
    out += std::to_string(st.violations);
    out.push_back('}');
    return out;
}

bool tune_state_from_jsonl(const std::string& line, TuneState* out) {
    if (out == nullptr) return false;

    std::map<std::string, FlatVal> fields;
    FlatParser parser(line);
    if (!parser.parse(fields)) return false;

    TuneState st;
    int32_t   loops = 0;
    uint32_t  context = 0;
    uint32_t  parallel = 0;
    uint32_t  violations = 0;

    if (!get_string(fields, "model_id", st.model_id)) return false;
    if (!get_u64(fields, "steps", st.steps)) return false;
    if (!get_double(fields, "quality_ema", st.quality_ema)) return false;
    if (!get_double(fields, "latency_ema", st.latency_ema)) return false;
    if (!get_double(fields, "beta", st.beta)) return false;
    if (!get_i32(fields, "loops", loops)) return false;
    if (!get_u32(fields, "context_tokens", context)) return false;
    if (!get_u32(fields, "parallel", parallel)) return false;
    if (!get_u32(fields, "violations", violations)) return false;

    /* Reject unsafe field values outright: a persisted state must never load
     * into a corner the controller would refuse to run in. */
    if (st.latency_ema < 0.0) return false;
    if (st.beta < 0.0) return false;
    if (loops < 1) return false;
    if (context < 1u) return false;
    if (parallel < 1u) return false;

    st.loops          = loops;
    st.context_tokens = context;
    st.parallel       = parallel;
    st.violations     = violations;
    *out = std::move(st);
    return true;
}

/* ============================================================================
 * Execution class
 * ========================================================================== */

const char* adaptive_tuner_execution_class() noexcept {
    return "CLASSICAL:closed-loop-adaptive-tuner";
}

/* ============================================================================
 * Deterministic canary / probe
 * ========================================================================== */

AdaptiveTunerCanaryResult adaptive_tuner_canary() {
    AdaptiveTunerCanaryResult out;
    const TuneEnvelope env;
    if (!tune_envelope_valid(env)) {
        out.status = "NODATA:adaptive-tuner-invalid-default-envelope";
        return out;
    }

    TuneObservation good;
    good.ok = true;
    good.latency_ms = 100.0;
    good.quality = 0.90;
    good.kl = 0.02;
    good.norm_ratio = 1.05;
    good.rss_mib = 10.0;
    good.vram_used_fraction = 0.10;
    good.acceptance_rate = 0.80;
    good.entropy = 1.0;

    /* Treatment: a seeded state with a large quality gain crosses the deadband
     * and raises depth by one bounded step. */
    TuneState tstate;
    tstate.model_id = "canary/treatment";
    tstate.steps = 1;
    tstate.quality_ema = 0.10;
    tstate.latency_ema = 100.0;
    tstate.loops = env.loops_min;
    tstate.beta = env.contrast_beta_min;
    tstate.context_tokens = env.context_tokens_min;
    tstate.parallel = env.parallel_min;
    const TuneState seed_state = tstate;
    const TuneDecision treatment = tune_step(tstate, good, env);

    /* Matched static control: identical seed state, observation inside the
     * deadband -> dials hold (no adaptive move). */
    TuneState cstate = seed_state;
    cstate.model_id = "canary/static-control";
    cstate.steps = 1;
    cstate.quality_ema = 0.10;
    TuneObservation hold = good;
    hold.quality = 0.11;
    const TuneDecision control = tune_step(cstate, hold, env);

    /* Determinism: repeat the treatment from an identical state. */
    TuneState tstate2;
    tstate2.model_id = "canary/treatment";
    tstate2.steps = 1;
    tstate2.quality_ema = 0.10;
    tstate2.latency_ema = 100.0;
    tstate2.loops = env.loops_min;
    tstate2.beta = env.contrast_beta_min;
    tstate2.context_tokens = env.context_tokens_min;
    tstate2.parallel = env.parallel_min;
    const TuneDecision treatment2 = tune_step(tstate2, good, env);
    out.deterministic =
        treatment.loops == treatment2.loops &&
        treatment.contrast_beta == treatment2.contrast_beta &&
        treatment.context_tokens == treatment2.context_tokens &&
        treatment.parallel == treatment2.parallel &&
        treatment.safe == treatment2.safe &&
        treatment.fail_closed == treatment2.fail_closed &&
        tstate.quality_ema == tstate2.quality_ema &&
        tune_state_to_jsonl(tstate) == tune_state_to_jsonl(tstate2);

    /* Non-finite fail-closed guard: NaN quality must snap to the minimum
     * corner and never leak a non-finite dial. */
    TuneState bad_state = tstate;
    TuneObservation bad = good;
    bad.quality = std::numeric_limits<double>::quiet_NaN();
    const TuneDecision rejected = tune_step(bad_state, bad, env);
    out.nonfinite_input_rejected =
        !rejected.safe && rejected.fail_closed &&
        bad_state.violations == tstate.violations + 1 &&
        rejected.loops == env.loops_min &&
        rejected.contrast_beta == env.contrast_beta_min &&
        rejected.context_tokens == env.context_tokens_min &&
        rejected.parallel == env.parallel_min;
    out.fail_closed_ok = out.nonfinite_input_rejected;

    /* Persistence round-trip. */
    const std::string state_line = tune_state_to_jsonl(tstate);
    TuneState restored;
    out.persistence_roundtrip_ok =
        tune_state_from_jsonl(state_line, &restored) &&
        restored.model_id == tstate.model_id && restored.steps == tstate.steps &&
        restored.quality_ema == tstate.quality_ema &&
        restored.latency_ema == tstate.latency_ema && restored.beta == tstate.beta &&
        restored.loops == tstate.loops &&
        restored.context_tokens == tstate.context_tokens &&
        restored.parallel == tstate.parallel &&
        restored.violations == tstate.violations;

    out.treatment_loops = treatment.loops;
    out.treatment_beta = treatment.contrast_beta;
    out.static_control_loops = control.loops;
    out.static_control_beta = control.contrast_beta;
    out.matched_control_ok =
        treatment.loops > control.loops &&
        control.loops == env.loops_min && control.contrast_beta == env.contrast_beta_min;

    auto count_nonfinite = [&](const TuneDecision& d) {
        if (!std::isfinite(d.contrast_beta) || !std::isfinite(d.quality_target)) {
            ++out.nan_inf_count;
        }
    };
    count_nonfinite(treatment);
    count_nonfinite(control);
    count_nonfinite(rejected);

    out.artifact_json =
        std::string("{\"module\":\"adaptive_intelligence_tuner\"") +
        ",\"execution_class\":\"" + adaptive_tuner_execution_class() + "\"" +
        ",\"model_id\":\"" + json_escape(tstate.model_id) + "\"" +
        ",\"steps\":" + std::to_string(tstate.steps) +
        ",\"treatment_loops\":" + std::to_string(out.treatment_loops) +
        ",\"treatment_beta\":" + format_double(out.treatment_beta) +
        ",\"static_control_loops\":" + std::to_string(out.static_control_loops) +
        ",\"static_control_beta\":" + format_double(out.static_control_beta) +
        ",\"matched_control_ok\":" + (out.matched_control_ok ? "true" : "false") +
        ",\"nonfinite_input_rejected\":" +
        (out.nonfinite_input_rejected ? "true" : "false") +
        ",\"deterministic\":" + (out.deterministic ? "true" : "false") +
        ",\"persistence_roundtrip_ok\":" +
        (out.persistence_roundtrip_ok ? "true" : "false") +
        ",\"nan_inf_count\":" + std::to_string(out.nan_inf_count) +
        ",\"state_jsonl\":\"" + json_escape(state_line) + "\"}";
    out.artifact_sha256 = cyber::core::sha256_hex(std::string_view(out.artifact_json));

    if (out.nan_inf_count != 0) {
        out.status = "FAIL:non-finite-output";
        return out;
    }
    if (!out.matched_control_ok) {
        out.status = "FAIL:matched-control-no-difference";
        return out;
    }
    if (!out.nonfinite_input_rejected) {
        out.status = "FAIL:nonfinite-input-not-rejected";
        return out;
    }
    if (!out.deterministic) {
        out.status = "FAIL:nondeterministic";
        return out;
    }
    if (!out.persistence_roundtrip_ok) {
        out.status = "FAIL:persistence-roundtrip";
        return out;
    }
    out.ok = true;
    out.status = "PASS";
    return out;
}

} // namespace cyber
