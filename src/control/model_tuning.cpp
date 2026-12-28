#include "cyber/model_tuning.hpp"

#include "cyber/core.hpp"
#include "cyber/tunables.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace cyber::tune {

/* ============================================================================
 * Helpers
 * ========================================================================== */

namespace {

using Key = std::pair<std::string, std::string>;

Key make_key(std::string_view provider, std::string_view model) {
    return Key{std::string(provider), std::string(model)};
}

char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

double ewma(double prev, double sample, bool first) {
    return first ? sample : prev + kEwmaAlpha * (sample - prev);
}

uint32_t clamp_concurrency(uint64_t v) {
    if (v < kMinConcurrency) return kMinConcurrency;
    if (v > kMaxConcurrency) return kMaxConcurrency;
    return static_cast<uint32_t>(v);
}

uint32_t clamp_batch(uint64_t v) {
    if (v < 1) return 1;
    if (v > kMaxBatchSize) return kMaxBatchSize;
    return static_cast<uint32_t>(v);
}

uint32_t clamp_max_tokens(uint64_t v) {
    if (v < kMinMaxTokens) return kMinMaxTokens;
    if (v > kMaxMaxTokens) return kMaxMaxTokens;
    return static_cast<uint32_t>(v);
}

void set_err(std::string* err, const std::string& msg) {
    if (err != nullptr) *err = msg;
}

/* Shortest round-trip decimal form.  Non-finite values are written as 0 so the
 * document stays valid JSON; the tuner never produces non-finite state. */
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

/* A dial is an integer count: clamp into [ceil(max(min, floor)), floor(max)].
 * Integer arithmetic is preserved (a halving is 5/2 = 2, not 2.5 -> 3). */
uint32_t clamp_dial(const KnobBounds& b, uint64_t v) {
    const double lo_d = std::max(b.min, b.floor);
    const uint64_t lo = lo_d <= 0.0 ? 0 : static_cast<uint64_t>(std::ceil(lo_d));
    uint64_t hi = b.max <= 0.0 ? 0 : static_cast<uint64_t>(std::floor(b.max));
    if (hi < lo) hi = lo;
    if (v < lo) v = lo;
    if (v > hi) v = hi;
    return static_cast<uint32_t>(v);
}

/* One JSONL ledger row.  prompt / completion / cached are three distinct
 * fields: cached tokens are never folded into prompt tokens. */
std::string outcome_ledger_line(const ModelOutcome& o, uint64_t ts) {
    std::string out = "{\"provider\":\"";
    out += json_escape(o.provider);
    out += "\",\"model\":\"";
    out += json_escape(o.model);
    out += "\",\"ok\":";
    out += o.ok ? "true" : "false";
    out += ",\"prompt_tokens\":";
    out += format_double(o.tokens_in);
    out += ",\"completion_tokens\":";
    out += format_double(o.tokens_out);
    out += ",\"cached_tokens\":";
    out += format_double(o.tokens_cached);
    out += ",\"timeout\":";
    out += o.timeout ? "true" : "false";
    out += ",\"rate_limited\":";
    out += o.rate_limited ? "true" : "false";
    out += ",\"truncated\":";
    out += o.truncated ? "true" : "false";
    out += ",\"latency_ms\":";
    out += format_double(o.latency_ms);
    out += ",\"cost\":";
    out += format_double(o.cost);
    out += ",\"ts_ns\":";
    out += std::to_string(ts);
    out += '}';
    return out;
}

/* ------------------------------------------------------------------ */
/* Minimal strict JSON tree (values are kept as literal text)           */
/* ------------------------------------------------------------------ */

struct JVal {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind        kind = Kind::Null;
    bool        boolean = false;
    std::string text; /* string value or number literal */
    std::vector<JVal> array;
    std::vector<std::pair<std::string, JVal>> object;

    const JVal* find(std::string_view key) const {
        for (const auto& kv : object) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view in) : s_(in) {}

    bool parse(JVal& out, std::string& err) {
        skip_ws();
        if (!parse_value(out, 0)) {
            err = err_.empty() ? "invalid-json" : err_;
            return false;
        }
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
    std::string      err_;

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

    bool fail(const char* msg) {
        if (err_.empty()) err_ = msg;
        return false;
    }

    bool consume(char c) {
        if (pos_ < s_.size() && s_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool literal(std::string_view lit) {
        if (s_.substr(pos_, lit.size()) == lit) {
            pos_ += lit.size();
            return true;
        }
        return false;
    }

    bool parse_value(JVal& out, int depth) {
        if (depth > 32) return fail("nesting-too-deep");
        skip_ws();
        if (pos_ >= s_.size()) return fail("unexpected-end");
        const char c = s_[pos_];
        if (c == '{') return parse_object(out, depth);
        if (c == '[') return parse_array(out, depth);
        if (c == '"') {
            out.kind = JVal::Kind::String;
            return parse_string(out.text);
        }
        if (c == 't') {
            if (!literal("true")) return fail("bad-literal");
            out.kind = JVal::Kind::Bool;
            out.boolean = true;
            return true;
        }
        if (c == 'f') {
            if (!literal("false")) return fail("bad-literal");
            out.kind = JVal::Kind::Bool;
            out.boolean = false;
            return true;
        }
        if (c == 'n') {
            if (!literal("null")) return fail("bad-literal");
            out.kind = JVal::Kind::Null;
            return true;
        }
        return parse_number(out);
    }

    bool parse_object(JVal& out, int depth) {
        out.kind = JVal::Kind::Object;
        if (!consume('{')) return fail("expected-object");
        skip_ws();
        if (consume('}')) return true;
        for (;;) {
            skip_ws();
            std::string key;
            if (pos_ >= s_.size() || s_[pos_] != '"') return fail("expected-key");
            if (!parse_string(key)) return false;
            skip_ws();
            if (!consume(':')) return fail("expected-colon");
            JVal child;
            if (!parse_value(child, depth + 1)) return false;
            out.object.emplace_back(std::move(key), std::move(child));
            skip_ws();
            if (consume(',')) continue;
            if (consume('}')) return true;
            return fail("expected-object-end");
        }
    }

    bool parse_array(JVal& out, int depth) {
        out.kind = JVal::Kind::Array;
        if (!consume('[')) return fail("expected-array");
        skip_ws();
        if (consume(']')) return true;
        for (;;) {
            JVal child;
            if (!parse_value(child, depth + 1)) return false;
            out.array.push_back(std::move(child));
            skip_ws();
            if (consume(',')) continue;
            if (consume(']')) return true;
            return fail("expected-array-end");
        }
    }

    static int hex_digit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    bool parse_string(std::string& out) {
        if (!consume('"')) return fail("expected-string");
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return true;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) return fail("bad-escape");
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
                    if (pos_ + 4 > s_.size()) return fail("bad-unicode");
                    int cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        const int d = hex_digit(s_[pos_ + static_cast<std::size_t>(i)]);
                        if (d < 0) return fail("bad-unicode");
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
                    return fail("bad-escape");
            }
        }
        return fail("unterminated-string");
    }

    bool parse_number(JVal& out) {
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
        if (!digits) return fail("bad-number");
        out.kind = JVal::Kind::Number;
        out.text = std::string(s_.substr(start, pos_ - start));
        return true;
    }
};

bool jv_u64(const JVal* v, uint64_t& out) {
    if (v == nullptr || v->kind != JVal::Kind::Number) return false;
    const char* begin = v->text.data();
    const char* end = begin + v->text.size();
    const auto res = std::from_chars(begin, end, out);
    return res.ec == std::errc{} && res.ptr == end;
}

bool jv_u32(const JVal* v, uint32_t& out) {
    uint64_t tmp = 0;
    if (!jv_u64(v, tmp)) return false;
    if (tmp > 0xFFFFFFFFULL) return false;
    out = static_cast<uint32_t>(tmp);
    return true;
}

bool jv_double(const JVal* v, double& out) {
    if (v == nullptr || v->kind != JVal::Kind::Number) return false;
    const char* begin = v->text.data();
    const char* end = begin + v->text.size();
    const auto res = std::from_chars(begin, end, out);
    return res.ec == std::errc{} && res.ptr == end && std::isfinite(out);
}

bool jv_string(const JVal* v, std::string& out) {
    if (v == nullptr || v->kind != JVal::Kind::String) return false;
    out = v->text;
    return true;
}

} // namespace

/* ============================================================================
 * Provider classification
 * ========================================================================== */

bool is_local_provider(std::string_view provider) noexcept {
    const auto equals_ci = [](std::string_view a, std::string_view b) {
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i) {
            if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
        }
        return true;
    };
    static constexpr std::string_view kLocal[] = {
        "lmstudio", "lm-studio", "local", "ollama",
        "llamacpp", "llama.cpp", "mlx", "vllm-local"};
    for (const std::string_view name : kLocal) {
        if (equals_ci(provider, name)) return true;
    }
    return false;
}

/* ============================================================================
 * ModelTuner
 * ========================================================================== */

struct ModelTuner::Impl {
    mutable std::mutex      mu;
    std::map<Key, ModelState> models;
    std::map<Key, uint32_t>  in_flight;
    std::optional<uint64_t> now_override;
    std::map<std::string, KnobBounds> bounds;
    std::string outcome_ledger;
    std::string outcome_ledger_path;
    std::string outcome_ledger_error;

    uint64_t now_locked() const {
        if (now_override.has_value()) return *now_override;
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch());
        return static_cast<uint64_t>(ns.count());
    }

    const KnobBounds& bounds_locked(const std::string& knob) const {
        static const KnobBounds kUnknown{};
        const auto it = bounds.find(knob);
        return it == bounds.end() ? kUnknown : it->second;
    }
};

ModelTuner::ModelTuner() : impl_(std::make_unique<Impl>()) {
    impl_->bounds[kKnobConcurrency] =
        KnobBounds{kKnobConcurrency, kMinConcurrency, kMaxConcurrency, kMinConcurrency, false};
    impl_->bounds[kKnobBatchSize] =
        KnobBounds{kKnobBatchSize, 1.0, kMaxBatchSize, 1.0, false};
    impl_->bounds[kKnobMaxTokens] =
        KnobBounds{kKnobMaxTokens, kMinMaxTokens, kMaxMaxTokens, kMinMaxTokens, false};
}
ModelTuner::~ModelTuner() = default;
ModelTuner::ModelTuner(ModelTuner&&) noexcept = default;
ModelTuner& ModelTuner::operator=(ModelTuner&&) noexcept = default;

void ModelTuner::set_now_ns(uint64_t now) noexcept {
    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->now_override = now;
}

void ModelTuner::clear_now_ns() noexcept {
    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->now_override.reset();
}

uint64_t ModelTuner::now_ns() const noexcept {
    std::lock_guard<std::mutex> lk(impl_->mu);
    return impl_->now_locked();
}

/* ------------------------------------------------------------------ */
/* observe                                                             */
/* ------------------------------------------------------------------ */

void ModelTuner::observe(const ModelOutcome& outcome) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    const uint64_t ts = outcome.ts_ns != 0 ? outcome.ts_ns : impl_->now_locked();

    ModelState& s = impl_->models[make_key(outcome.provider, outcome.model)];
    if (s.provider.empty()) {
        s.provider = outcome.provider;
        s.model = outcome.model;
    }

    ++s.observations;
    const bool first = s.observations == 1;

    /* Declared bounds are absolute: an existing dial that is outside them
     * (a lowered max, a raised floor) is brought back before any adjustment. */
    s.concurrency_limit =
        clamp_dial(impl_->bounds_locked(kKnobConcurrency), s.concurrency_limit);
    s.batch_size = clamp_dial(impl_->bounds_locked(kKnobBatchSize), s.batch_size);
    s.max_tokens = clamp_dial(impl_->bounds_locked(kKnobMaxTokens), s.max_tokens);

    s.success_rate = ewma(s.success_rate, outcome.ok ? 1.0 : 0.0, first);
    s.error_rate   = ewma(s.error_rate, outcome.ok ? 0.0 : 1.0, first);

    const bool congestion = outcome.timeout || outcome.rate_limited;

    if (outcome.ok && !congestion) {
        ++s.successes;
        if (outcome.latency_ms > 0.0) {
            s.ewma_latency_ms =
                ewma(s.ewma_latency_ms, outcome.latency_ms, s.ewma_latency_ms == 0.0);

            const double tps = outcome.tokens_out / (outcome.latency_ms / 1000.0);
            if (tps > 0.0) {
                s.ewma_tokens_per_s = ewma(s.ewma_tokens_per_s, tps,
                                           s.ewma_tokens_per_s == 0.0);
            }
            if (s.ewma_tokens_per_s >= kBatchRaiseTokensPerS) {
                s.batch_size = clamp_dial(impl_->bounds_locked(kKnobBatchSize),
                                          static_cast<uint64_t>(s.batch_size) + 1ULL);
            }
            if (outcome.latency_ms <= kLatencyTargetMs) {
                s.concurrency_limit =
                    clamp_dial(impl_->bounds_locked(kKnobConcurrency),
                               static_cast<uint64_t>(s.concurrency_limit) + 1ULL);
            }
        }
    } else {
        ++s.errors;
        s.concurrency_limit =
            clamp_dial(impl_->bounds_locked(kKnobConcurrency),
                       static_cast<uint64_t>(s.concurrency_limit) / 2ULL);
        if (congestion) {
            const uint64_t until = ts + kCooldownMs * 1'000'000ULL;
            if (until > s.cooldown_until_ns) s.cooldown_until_ns = until;
        }
    }

    if (outcome.timeout) ++s.timeouts;
    if (outcome.rate_limited) ++s.rate_limited;
    if (outcome.truncated) {
        ++s.truncated;
        s.max_tokens = clamp_dial(impl_->bounds_locked(kKnobMaxTokens),
                                  static_cast<uint64_t>(s.max_tokens) * 2ULL);
    }

    if (outcome.context_tokens > s.context_tokens_high_water) {
        s.context_tokens_high_water = outcome.context_tokens;
    }
    if (outcome.context_budget > 0) {
        double frac = static_cast<double>(outcome.context_tokens) /
                      static_cast<double>(outcome.context_budget);
        if (frac > 1.0) frac = 1.0;
        if (frac > s.context_fraction) s.context_fraction = frac;
    }

    s.last_update_ns = ts;

    /* Every recorded outcome lands in the ledger with its token breakdown.
     * cached tokens stay their own field; they are never folded into the
     * prompt count. */
    const std::string line = outcome_ledger_line(outcome, ts);
    impl_->outcome_ledger += line;
    impl_->outcome_ledger.push_back('\n');
    if (!impl_->outcome_ledger_path.empty()) {
        std::ofstream out(impl_->outcome_ledger_path,
                          std::ios::binary | std::ios::app);
        if (!out) {
            impl_->outcome_ledger_error =
                "NODATA:outcome-ledger-open:" + impl_->outcome_ledger_path;
        } else {
            out << line << '\n';
            if (!out) {
                impl_->outcome_ledger_error =
                    "NODATA:outcome-ledger-write:" + impl_->outcome_ledger_path;
            } else {
                impl_->outcome_ledger_error.clear();
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* recommend                                                           */
/* ------------------------------------------------------------------ */

Recommendation ModelTuner::recommend(std::string_view provider,
                                     std::string_view model,
                                     bool quiet_hours) const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    Recommendation r;

    const auto it = impl_->models.find(make_key(provider, model));
    const ModelState* s = it == impl_->models.end() ? nullptr : &it->second;

    if (s != nullptr) {
        r.batch_size = clamp_dial(impl_->bounds_locked(kKnobBatchSize), s->batch_size);
        r.max_tokens = clamp_dial(impl_->bounds_locked(kKnobMaxTokens), s->max_tokens);
        r.context_tokens = s->context_tokens_high_water;
    }

    if (quiet_hours && is_local_provider(provider)) {
        r.concurrency = 0;
        r.reason = "quiet-hours-local-model";
        r.nodata = kLocalQuietHoursRefusal;
        return r;
    }

    if (s == nullptr) {
        r.concurrency = clamp_dial(impl_->bounds_locked(kKnobConcurrency), kMinConcurrency);
        r.reason = "unobserved-default";
        r.nodata = kNoObservations;
        return r;
    }

    r.concurrency = clamp_dial(impl_->bounds_locked(kKnobConcurrency), s->concurrency_limit);
    if (s->cooldown_until_ns > impl_->now_locked()) {
        r.reason = "cooldown-active";
        r.nodata = kCooldownRefusal;
        return r;
    }

    r.reason = "observed";
    return r;
}

/* ------------------------------------------------------------------ */
/* ranking projection                                                  */
/* ------------------------------------------------------------------ */

RankingSignal ModelTuner::ranking_signal(std::string_view provider,
                                         std::string_view model,
                                         bool quiet_hours) const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    RankingSignal sig;

    if (quiet_hours && is_local_provider(provider)) {
        sig.usable = false;
        sig.reason = "quiet-hours-local-model";
        sig.nodata = kLocalQuietHoursRefusal;
        return sig;
    }

    const auto it = impl_->models.find(make_key(provider, model));
    if (it == impl_->models.end()) {
        /* Absence of evidence is not a refusal: usable with a zero bonus. */
        sig.reason = "unobserved-default";
        sig.nodata = kNoObservations;
        return sig;
    }
    const ModelState& s = it->second;
    if (s.cooldown_until_ns > impl_->now_locked()) {
        sig.usable = false;
        sig.reason = "cooldown-active";
        sig.nodata = kCooldownRefusal;
        return sig;
    }

    sig.bonus = 5.0 * s.success_rate - std::min(5.0, s.ewma_latency_ms / 1000.0);
    sig.reason = "observed";
    return sig;
}

/* ------------------------------------------------------------------ */
/* admission                                                           */
/* ------------------------------------------------------------------ */bool ModelTuner::admit(std::string_view provider, std::string_view model,
                       bool quiet_hours) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (quiet_hours && is_local_provider(provider)) return false;

    const Key key = make_key(provider, model);
    uint32_t limit = kMinConcurrency;
    const auto it = impl_->models.find(key);
    if (it != impl_->models.end()) {
        if (it->second.cooldown_until_ns > impl_->now_locked()) return false;
        limit = it->second.concurrency_limit;
    }

    uint32_t& in_flight = impl_->in_flight[key];
    if (in_flight >= limit) return false;
    ++in_flight;
    return true;
}

void ModelTuner::release(std::string_view provider, std::string_view model) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    const Key key = make_key(provider, model);
    const auto it = impl_->in_flight.find(key);
    if (it == impl_->in_flight.end()) return;
    if (it->second > 0) --it->second;
    if (it->second == 0) impl_->in_flight.erase(it);
}

std::optional<ModelState> ModelTuner::state(std::string_view provider,
                                            std::string_view model) const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    const auto it = impl_->models.find(make_key(provider, model));
    if (it == impl_->models.end()) return std::nullopt;
    return it->second;
}

/* ------------------------------------------------------------------ */
/* declared bounds, floors and the outcome ledger                      */
/* ------------------------------------------------------------------ */

bool ModelTuner::set_knob_bounds(const std::string& knob, double min, double max,
                                 double floor, std::string* err) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    const auto it = impl_->bounds.find(knob);
    if (it == impl_->bounds.end()) {
        set_err(err, "model-tuner:unknown-knob:" + knob);
        return false;
    }
    if (!std::isfinite(min) || !std::isfinite(max) || !std::isfinite(floor)) {
        set_err(err, "model-tuner:non-finite-bounds:" + knob);
        return false;
    }
    if (min > max) {
        set_err(err, "model-tuner:min-above-max:" + knob);
        return false;
    }
    if (floor < min || floor > max) {
        set_err(err, "model-tuner:floor-outside-bounds:" + knob);
        return false;
    }
    it->second = KnobBounds{knob, min, max, floor, true};
    if (err != nullptr) err->clear();
    return true;
}

std::size_t ModelTuner::apply_tunable_bounds(const TunableRegistry& reg,
                                             std::string* err) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    std::size_t applied = 0;
    std::string first_err;
    for (const char* knob : {kKnobConcurrency, kKnobBatchSize, kKnobMaxTokens}) {
        const std::string prefix = std::string("model_tuner.") + knob + ".";
        const auto mn = reg.get(prefix + "min");
        const auto mx = reg.get(prefix + "max");
        const auto fl = reg.get(prefix + "floor");
        if (!mn && !mx && !fl) continue; /* undeclared: compiled default */
        if (!mn || !mx) {
            if (first_err.empty()) {
                first_err = "NODATA:model-tuner-bounds-incomplete:" + std::string(knob);
            }
            continue;
        }
        const double floor = fl ? fl->value : mn->value;
        if (mn->value > mx->value || floor < mn->value || floor > mx->value) {
            if (first_err.empty()) {
                first_err = "NODATA:model-tuner-bounds-invalid:" + std::string(knob);
            }
            continue;
        }
        impl_->bounds[knob] = KnobBounds{knob, mn->value, mx->value, floor, true};
        ++applied;
    }
    if (applied == 0) {
        set_err(err, first_err.empty()
                         ? "NODATA:model-tuner-tunables-undeclared"
                         : first_err);
    } else if (err != nullptr) {
        err->clear();
    }
    return applied;
}

KnobBounds ModelTuner::knob_bounds(const std::string& knob) const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    const auto it = impl_->bounds.find(knob);
    if (it != impl_->bounds.end()) return it->second;
    return KnobBounds{knob, 0.0, 0.0, 0.0, false};
}

double ModelTuner::clamp_proposal(const std::string& knob, double measured) const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    const auto it = impl_->bounds.find(knob);
    if (it == impl_->bounds.end()) return measured;
    const KnobBounds& b = it->second;
    const double lo = std::max(b.min, b.floor);
    if (!std::isfinite(measured)) return lo;
    if (measured < lo) return lo;
    if (measured > b.max) return b.max;
    return measured;
}

bool ModelTuner::set_outcome_ledger(const std::string& path, std::string* err) {
    std::lock_guard<std::mutex> lk(impl_->mu);
    std::ofstream probe(path, std::ios::binary | std::ios::app);
    if (!probe) {
        set_err(err, "NODATA:outcome-ledger-open:" + path);
        return false;
    }
    impl_->outcome_ledger_path  = path;
    impl_->outcome_ledger_error.clear();
    if (err != nullptr) err->clear();
    return true;
}

std::string ModelTuner::outcome_ledger() const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    return impl_->outcome_ledger;
}

std::string ModelTuner::outcome_ledger_error() const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    return impl_->outcome_ledger_error;
}

/* ------------------------------------------------------------------ */
/* canonical JSON                                                      */
/* ------------------------------------------------------------------ */

std::string ModelTuner::to_json() const {
    std::lock_guard<std::mutex> lk(impl_->mu);
    std::string out = "{\"version\":1,\"models\":[";
    bool first = true;
    for (const auto& [key, s] : impl_->models) {
        (void)key;
        if (!first) out.push_back(',');
        first = false;
        out += "{\"provider\":\"";
        out += json_escape(s.provider);
        out += "\",\"model\":\"";
        out += json_escape(s.model);
        out += "\",\"concurrency_limit\":";
        out += std::to_string(s.concurrency_limit);
        out += ",\"batch_size\":";
        out += std::to_string(s.batch_size);
        out += ",\"max_tokens\":";
        out += std::to_string(s.max_tokens);
        out += ",\"context_fraction\":";
        out += format_double(s.context_fraction);
        out += ",\"context_tokens_high_water\":";
        out += std::to_string(s.context_tokens_high_water);
        out += ",\"cooldown_until_ns\":";
        out += std::to_string(s.cooldown_until_ns);
        out += ",\"ewma_latency_ms\":";
        out += format_double(s.ewma_latency_ms);
        out += ",\"ewma_tokens_per_s\":";
        out += format_double(s.ewma_tokens_per_s);
        out += ",\"success_rate\":";
        out += format_double(s.success_rate);
        out += ",\"error_rate\":";
        out += format_double(s.error_rate);
        out += ",\"observations\":";
        out += std::to_string(s.observations);
        out += ",\"successes\":";
        out += std::to_string(s.successes);
        out += ",\"errors\":";
        out += std::to_string(s.errors);
        out += ",\"timeouts\":";
        out += std::to_string(s.timeouts);
        out += ",\"rate_limited\":";
        out += std::to_string(s.rate_limited);
        out += ",\"truncated\":";
        out += std::to_string(s.truncated);
        out += ",\"last_update_ns\":";
        out += std::to_string(s.last_update_ns);
        out.push_back('}');
    }
    out += "]}";
    return out;
}

bool ModelTuner::from_json(std::string_view json, std::string* err) {
    JVal root;
    std::string parse_err;
    JsonParser parser(json);
    if (!parser.parse(root, parse_err)) {
        set_err(err, "load:" + parse_err);
        return false;
    }
    if (root.kind != JVal::Kind::Object) {
        set_err(err, "load:root-not-object");
        return false;
    }
    const JVal* models = root.find("models");
    if (models == nullptr || models->kind != JVal::Kind::Array) {
        set_err(err, "load:missing-models");
        return false;
    }

    std::map<Key, ModelState> loaded;
    for (const JVal& entry : models->array) {
        if (entry.kind != JVal::Kind::Object) {
            set_err(err, "load:model-not-object");
            return false;
        }
        ModelState s;
        if (!jv_string(entry.find("provider"), s.provider) || s.provider.empty()) {
            set_err(err, "load:model-missing-provider");
            return false;
        }
        if (!jv_string(entry.find("model"), s.model) || s.model.empty()) {
            set_err(err, "load:model-missing-model");
            return false;
        }

        uint32_t u32 = 0;
        if (jv_u32(entry.find("concurrency_limit"), u32)) {
            s.concurrency_limit = clamp_concurrency(u32);
        }
        if (jv_u32(entry.find("batch_size"), u32)) {
            s.batch_size = clamp_batch(u32);
        }
        if (jv_u32(entry.find("max_tokens"), u32)) {
            s.max_tokens = clamp_max_tokens(u32);
        }

        double d = 0.0;
        if (jv_double(entry.find("context_fraction"), d)) {
            s.context_fraction = std::clamp(d, 0.0, 1.0);
        }
        if (jv_double(entry.find("ewma_latency_ms"), d)) s.ewma_latency_ms = d;
        if (jv_double(entry.find("ewma_tokens_per_s"), d)) s.ewma_tokens_per_s = d;
        if (jv_double(entry.find("success_rate"), d)) s.success_rate = d;
        if (jv_double(entry.find("error_rate"), d)) s.error_rate = d;

        uint64_t u64 = 0;
        if (jv_u64(entry.find("context_tokens_high_water"), u64)) {
            s.context_tokens_high_water = u64;
        }
        if (jv_u64(entry.find("cooldown_until_ns"), u64)) s.cooldown_until_ns = u64;
        if (jv_u64(entry.find("observations"), u64)) s.observations = u64;
        if (jv_u64(entry.find("successes"), u64)) s.successes = u64;
        if (jv_u64(entry.find("errors"), u64)) s.errors = u64;
        if (jv_u64(entry.find("timeouts"), u64)) s.timeouts = u64;
        if (jv_u64(entry.find("rate_limited"), u64)) s.rate_limited = u64;
        if (jv_u64(entry.find("truncated"), u64)) s.truncated = u64;
        if (jv_u64(entry.find("last_update_ns"), u64)) s.last_update_ns = u64;

        loaded[Key{s.provider, s.model}] = std::move(s);
    }

    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        /* A persisted dial is still subject to the declared bounds. */
        for (auto& [key, s] : loaded) {
            (void)key;
            s.concurrency_limit =
                clamp_dial(impl_->bounds_locked(kKnobConcurrency), s.concurrency_limit);
            s.batch_size = clamp_dial(impl_->bounds_locked(kKnobBatchSize), s.batch_size);
            s.max_tokens = clamp_dial(impl_->bounds_locked(kKnobMaxTokens), s.max_tokens);
        }
        impl_->models = std::move(loaded);
        impl_->in_flight.clear();
    }
    if (err != nullptr) err->clear();
    return true;
}

bool ModelTuner::save(const std::string& path, std::string* err) const {
    const std::string doc = to_json();
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        set_err(err, "save:cannot-open");
        return false;
    }
    out.write(doc.data(), static_cast<std::streamsize>(doc.size()));
    if (!out) {
        set_err(err, "save:write-failed");
        return false;
    }
    if (err != nullptr) err->clear();
    return true;
}

bool ModelTuner::load(const std::string& path, std::string* err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        set_err(err, "load:cannot-open");
        return false;
    }
    const std::string doc{std::istreambuf_iterator<char>(in),
                          std::istreambuf_iterator<char>()};
    return from_json(doc, err);
}

/* ============================================================================
 * Dynamic Hardware & Runtime Auto-Tuner (llama.cpp / LM Studio)
 * ========================================================================== */

namespace {

bool equals_ci(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
    }
    return true;
}

bool contains_ci(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.empty()) return true;
    if (needle.size() > haystack.size()) return false;
    const std::size_t limit = haystack.size() - needle.size();
    for (std::size_t i = 0; i <= limit; ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (ascii_lower(haystack[i + j]) != ascii_lower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

bool is_q4km_kv_type(std::string_view s) noexcept {
    return equals_ci(s, "q4_k_m") || equals_ci(s, "q4km") || contains_ci(s, "q4_k_m");
}

bool is_thinking_model(const RuntimeModelDescriptor& model) noexcept {
    if (model.is_thinking) return true;
    static constexpr std::string_view kThinkingHints[] = {
        "gemma4", "gemma-4", "qwen35", "qwen3.5", "nemotron", "r1", "thinking"};
    for (const std::string_view hint : kThinkingHints) {
        if (contains_ci(model.model_id, hint) || contains_ci(model.arch, hint)) {
            return true;
        }
    }
    return false;
}

std::string fmt_2dp(double v) {
    if (!std::isfinite(v)) return "0.00";
    char buf[48];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::fixed, 2);
    if (res.ec != std::errc{}) return "0.00";
    return std::string(buf, res.ptr);
}

bool is_card_dir_name(std::string_view name) noexcept {
    if (name.size() <= 4 || name.substr(0, 4) != "card") return false;
    for (std::size_t i = 4; i < name.size(); ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

bool read_u64_file(const std::filesystem::path& path, uint64_t& out) {
    std::ifstream in(path);
    if (!in) return false;
    std::string token;
    if (!(in >> token) || token.empty()) return false;
    uint64_t val = 0;
    const char* begin = token.data();
    const char* end = begin + token.size();
    const auto res = std::from_chars(begin, end, val);
    if (res.ec != std::errc{} || res.ptr != end) return false;
    out = val;
    return true;
}

uint64_t sat_mul_u64(uint64_t a, uint64_t b) noexcept {
    if (a == 0 || b == 0) return 0;
    if (a > std::numeric_limits<uint64_t>::max() / b) {
        return std::numeric_limits<uint64_t>::max();
    }
    return a * b;
}

uint64_t sat_add_u64(uint64_t a, uint64_t b) noexcept {
    if (a > std::numeric_limits<uint64_t>::max() - b) {
        return std::numeric_limits<uint64_t>::max();
    }
    return a + b;
}

uint32_t round_down_pow2_u32(uint32_t v) noexcept {
    if (v <= 1u) return v;
    uint32_t p = 1u;
    while (p <= (std::numeric_limits<uint32_t>::max() >> 1) && (p << 1) <= v) {
        p <<= 1;
    }
    return p;
}

std::string serialize_runtime_profile_body(const RuntimeLoadProfile& p, bool include_receipt) {
    std::string out = "{\"model_id\":\"";
    out += json_escape(p.model_id);
    out += "\",\"arch\":\"";
    out += json_escape(p.arch);
    out += "\",\"workload\":\"";
    out += json_escape(runtime_workload_name(p.workload));
    out += "\",\"weights_bytes\":";
    out += std::to_string(p.weights_bytes);
    out += ",\"estimated_kv_bytes\":";
    out += std::to_string(p.estimated_kv_bytes);
    out += ",\"usable_vram_bytes\":";
    out += std::to_string(p.usable_vram_bytes);
    out += ",\"gpu_offload_ratio\":";
    out += format_double(p.gpu_offload_ratio);
    out += ",\"context_length\":";
    out += std::to_string(p.context_length);
    out += ",\"max_parallel\":";
    out += std::to_string(p.max_parallel);
    out += ",\"n_batch\":";
    out += std::to_string(p.n_batch);
    out += ",\"n_ubatch\":";
    out += std::to_string(p.n_ubatch);
    out += ",\"n_threads\":";
    out += std::to_string(p.n_threads);
    out += ",\"n_threads_batch\":";
    out += std::to_string(p.n_threads_batch);
    out += ",\"max_tokens\":";
    out += std::to_string(p.max_tokens);
    out += ",\"temperature\":";
    out += format_double(p.temperature);
    out += ",\"top_p\":";
    out += format_double(p.top_p);
    out += ",\"min_p\":";
    out += format_double(p.min_p);
    out += ",\"kv_cache_type\":\"";
    out += json_escape(p.kv_cache_type);
    out += "\",\"kv_q4km_blocked\":";
    out += p.kv_q4km_blocked ? "true" : "false";
    out += ",\"flash_attn_enabled\":";
    out += p.flash_attn_enabled ? "true" : "false";
    out += ",\"kv_unified\":";
    out += p.kv_unified ? "true" : "false";
    out += ",\"continuous_batching\":";
    out += p.continuous_batching ? "true" : "false";
    out += ",\"vulkan_device\":\"";
    out += json_escape(p.vulkan_device);
    out += "\",\"lms_load_args\":\"";
    out += json_escape(p.lms_load_args);
    out += "\",\"llama_server_args\":\"";
    out += json_escape(p.llama_server_args);
    out += "\",\"rationale\":\"";
    out += json_escape(p.rationale);
    out += "\",\"nodata\":\"";
    out += json_escape(p.nodata);
    out += "\",\"kv_compression_mode\":\"";
    out += json_escape(p.kv_compression_mode);
    out += "\"";
    if (!p.adaptive_tuner_status.empty()) {
        out += ",\"adaptive_tuner_status\":\"";
        out += json_escape(p.adaptive_tuner_status);
        out += "\",\"adaptive_tuner_nodata\":\"";
        out += json_escape(p.adaptive_tuner_nodata);
        out += "\",\"adaptive_loops\":";
        out += std::to_string(p.adaptive_loops);
        out += ",\"adaptive_contrast_beta\":";
        out += format_double(p.adaptive_contrast_beta);
        out += ",\"adaptive_tuner_receipt_sha256\":\"";
        out += json_escape(p.adaptive_tuner_receipt_sha256);
        out += "\"";
    }
    if (include_receipt) {
        out += ",\"receipt_sha256\":\"";
        out += json_escape(p.receipt_sha256);
        out += "\"";
    }
    out.push_back('}');
    return out;
}

void rebuild_runtime_args(RuntimeLoadProfile& p) {
    const std::string gpu_arg = (p.gpu_offload_ratio >= 0.999)
        ? std::string("max")
        : fmt_2dp(p.gpu_offload_ratio);
    p.lms_load_args = "--gpu " + gpu_arg
        + " --context-length " + std::to_string(p.context_length)
        + " --parallel " + std::to_string(p.max_parallel)
        + " -y";

    const int ngl = (p.gpu_offload_ratio >= 0.999)
        ? 99
        : std::clamp(static_cast<int>(p.gpu_offload_ratio * 32.0), 0, 99);
    std::string args = p.flash_attn_enabled ? "-fa on" : "-fa off";
    if (!p.vulkan_device.empty()) {
        args += " --device " + p.vulkan_device;
    }
    args += " -ngl " + std::to_string(ngl)
        + " -c " + std::to_string(p.context_length)
        + " -np " + std::to_string(p.max_parallel)
        + " -b " + std::to_string(p.n_batch)
        + " -ub " + std::to_string(p.n_ubatch)
        + " --cache-type-k " + p.kv_cache_type
        + " --cache-type-v " + p.kv_cache_type;
    if (p.kv_unified) {
        args += " --kv-unified";
    }
    if (p.continuous_batching) {
        args += " -cb";
    }
    args += " -t " + std::to_string(p.n_threads)
        + " -tb " + std::to_string(p.n_threads_batch);
    p.llama_server_args = std::move(args);
}

void seal_runtime_profile(RuntimeLoadProfile& p) {
    const std::string canonical = serialize_runtime_profile_body(p, false);
    p.receipt_sha256 = cyber::core::sha256_hex(canonical);
}

} // namespace

const char* runtime_workload_name(RuntimeWorkloadClass w) noexcept {
    switch (w) {
        case RuntimeWorkloadClass::ChatFast:      return "chat_fast";
        case RuntimeWorkloadClass::LongContext:   return "long_context";
        case RuntimeWorkloadClass::BatchParallel: return "batch_parallel";
        case RuntimeWorkloadClass::ReasoningDeep: return "reasoning_deep";
        case RuntimeWorkloadClass::Verification:  return "verification";
    }
    return "chat_fast";
}

RuntimeHardwareSnapshot probe_local_hardware() {
    RuntimeHardwareSnapshot snap;
    snap.cpu_threads = std::max(1u, std::thread::hardware_concurrency());

    /* Parse /proc/meminfo for MemTotal and MemAvailable (KiB -> bytes). */
    std::ifstream meminfo("/proc/meminfo");
    if (meminfo) {
        std::string line;
        while (std::getline(meminfo, line)) {
            const bool is_total = line.rfind("MemTotal:", 0) == 0;
            const bool is_avail = line.rfind("MemAvailable:", 0) == 0;
            if (!is_total && !is_avail) continue;
            std::istringstream iss(line);
            std::string key;
            uint64_t kib = 0;
            if (iss >> key >> kib) {
                const uint64_t bytes = sat_mul_u64(kib, 1024ULL);
                if (is_total) snap.ram_total_bytes = bytes;
                if (is_avail) snap.ram_available_bytes = bytes;
            }
        }
    }

    /* Scan /sys/class/drm/card* /device/mem_info_vram_{total,used}. */
    const std::filesystem::path drm_root("/sys/class/drm");
    std::error_code ec;
    uint64_t best_total = 0;
    uint64_t best_used = 0;
    std::string best_path;
    if (std::filesystem::exists(drm_root, ec) && !ec) {
        for (const auto& entry : std::filesystem::directory_iterator(drm_root, ec)) {
            if (ec) break;
            const std::string name = entry.path().filename().string();
            if (!is_card_dir_name(name)) continue;
            const std::filesystem::path dev_dir = entry.path() / "device";
            uint64_t total = 0;
            if (!read_u64_file(dev_dir / "mem_info_vram_total", total)) continue;
            if (total > best_total) {
                uint64_t used = 0;
                (void)read_u64_file(dev_dir / "mem_info_vram_used", used);
                best_total = total;
                best_used = used;
                best_path = dev_dir.string();
            }
        }
    }

    if (best_total > 0) {
        snap.vram_detected = true;
        snap.vram_total_bytes = best_total;
        snap.vram_free_bytes = (best_total > best_used) ? (best_total - best_used) : 0ULL;
        snap.gpu_device_path = std::move(best_path);
        snap.nodata.clear();
    } else {
        snap.vram_detected = false;
        snap.nodata = "NODATA:gpu-sysfs-unavailable";
    }

    return snap;
}

uint64_t estimate_kv_bytes_per_token(std::string_view arch,
                                     std::string_view kv_cache_type,
                                     bool flash_attn_enabled) noexcept {
    /* Architecture-aware GQA KV cache geometry:
     *   elements_per_side = n_kv_layers * n_kv_heads * head_dim
     *   bytes_per_token   = elements_per_side * (bytes_k + bytes_v)
     * Without Flash Attention, llama.cpp keeps the V cache in F16 and adds
     * ~25% attention workspace overhead. */
    struct GqaKvSpec {
        uint64_t n_kv_layers;
        uint64_t n_kv_heads;
        uint64_t head_dim;
    };
    GqaKvSpec spec{32ULL, 8ULL, 128ULL}; /* fallback: 128 KiB/tok at f16 */
    if (contains_ci(arch, "lfm2")) {
        spec = {16ULL, 8ULL, 64ULL};     /* 32 KiB/tok at f16, 16 KiB/tok at q8_0 */
    } else if (contains_ci(arch, "nemotron_h") || contains_ci(arch, "nemotron")) {
        spec = {12ULL, 4ULL, 128ULL};    /* 24 KiB/tok at f16, 12 KiB/tok at q8_0 */
    } else if (contains_ci(arch, "gemma4") || contains_ci(arch, "gemma-4")) {
        spec = {20ULL, 4ULL, 256ULL};    /* 80 KiB/tok at f16, 40 KiB/tok at q8_0 */
    } else if (contains_ci(arch, "gemma3") || contains_ci(arch, "gemma-3")) {
        spec = {24ULL, 4ULL, 256ULL};    /* 96 KiB/tok at f16, 48 KiB/tok at q8_0 */
    } else if (contains_ci(arch, "qwen35") || contains_ci(arch, "qwen3.5") ||
               contains_ci(arch, "qwen3")) {
        spec = {28ULL, 4ULL, 256ULL};    /* 112 KiB/tok at f16, 56 KiB/tok at q8_0 */
    }

    const uint64_t elems_per_side = spec.n_kv_layers * spec.n_kv_heads * spec.head_dim;
    const bool is_f16 = equals_ci(kv_cache_type, "f16");
    /* Plan 36 guard: any non-f16 fallback uses q8_0 (1 byte/elem), never q4_k_m. */
    const uint64_t k_bytes = is_f16 ? 2ULL : 1ULL;
    const uint64_t v_bytes = (is_f16 || !flash_attn_enabled) ? 2ULL : 1ULL;
    uint64_t bytes = sat_mul_u64(elems_per_side, k_bytes + v_bytes);
    if (!flash_attn_enabled) {
        bytes = sat_add_u64(bytes, bytes / 4ULL);
    }
    return bytes;
}

bool adaptive_tuner_env_enabled() noexcept {
    const char* raw = std::getenv(kAdaptiveTunerEnv);
    if (raw == nullptr) return false;
    std::string_view v(raw);
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
    return equals_ci(v, "1") || equals_ci(v, "true") || equals_ci(v, "on") ||
           equals_ci(v, "yes");
}

namespace {

RuntimeLoadProfile solve_static_runtime_load_profile(const RuntimeHardwareSnapshot& hw,
                                              const RuntimeModelDescriptor& model,
                                              RuntimeWorkloadClass workload,
                                              std::string_view requested_kv_type,
                                              bool flash_attn_enabled,
                                              std::string_view vulkan_device) {
    RuntimeLoadProfile p;
    p.model_id = model.model_id;
    p.arch = model.arch;
    p.workload = workload;
    p.weights_bytes = model.weights_bytes;
    p.flash_attn_enabled = flash_attn_enabled;
    p.vulkan_device = std::string(vulkan_device);

    std::string rationale;
    if (is_q4km_kv_type(requested_kv_type)) {
        p.kv_cache_type = "q8_0";
        p.kv_q4km_blocked = true;
        rationale = "NODATA:kv-cache-divergent:Q4_K_M blocked (Plan 36 guard), forced q8_0";
    } else if (equals_ci(requested_kv_type, "f16")) {
        p.kv_cache_type = "f16";
        p.kv_q4km_blocked = true;
        rationale = "kv=f16 (Q4_K_M guard active)";
    } else if (equals_ci(requested_kv_type, "q8_0") || requested_kv_type.empty()) {
        p.kv_cache_type = "q8_0";
        p.kv_q4km_blocked = true;
        rationale = "kv=q8_0 (Q4_K_M guard active)";
    } else {
        p.kv_cache_type = "q8_0";
        p.kv_q4km_blocked = true;
        rationale = "unsupported kv='" + std::string(requested_kv_type) +
                    "', forced q8_0 (Q4_K_M guard active)";
    }

    if (!p.flash_attn_enabled) {
        p.kv_compression_mode = "none";
    } else if (p.kv_cache_type == "q8_0") {
        p.kv_compression_mode = "q8_0_fa_snapshot_compressed";
    } else {
        p.kv_compression_mode = "q8_0_fa";
    }

    if (hw.vram_detected) {
        const uint64_t pct_usable =
            static_cast<uint64_t>(static_cast<double>(hw.vram_free_bytes) * 0.88);
        const uint64_t headroom_cap =
            (hw.vram_free_bytes > kMinVramHeadroomBytes)
                ? (hw.vram_free_bytes - kMinVramHeadroomBytes)
                : 0ULL;
        p.usable_vram_bytes = std::min(pct_usable, headroom_cap);
    } else {
        p.usable_vram_bytes = 0ULL;
    }

    if (!hw.vram_detected) {
        p.nodata = hw.nodata.empty() ? "NODATA:gpu-sysfs-unavailable" : hw.nodata;
    }

    const bool thinking = is_thinking_model(model);

    switch (workload) {
        case RuntimeWorkloadClass::Verification:
        case RuntimeWorkloadClass::LongContext:
            p.temperature = 0.0;
            p.top_p = 1.0;
            p.min_p = 0.0;
            break;
        case RuntimeWorkloadClass::ChatFast:
        case RuntimeWorkloadClass::BatchParallel:
            p.temperature = 0.2;
            p.top_p = 0.9;
            p.min_p = 0.05;
            break;
        case RuntimeWorkloadClass::ReasoningDeep:
            p.temperature = 0.6;
            p.top_p = 0.95;
            p.min_p = 0.05;
            break;
    }

    uint32_t workload_cap = 32768u;
    switch (workload) {
        case RuntimeWorkloadClass::LongContext:   workload_cap = std::numeric_limits<uint32_t>::max(); break;
        case RuntimeWorkloadClass::ChatFast:
        case RuntimeWorkloadClass::ReasoningDeep: workload_cap = 32768u; break;
        case RuntimeWorkloadClass::BatchParallel:
        case RuntimeWorkloadClass::Verification:  workload_cap = 16384u; break;
    }

    const uint32_t effective_max_ctx =
        model.max_context_length > 0u ? model.max_context_length : 4096u;
    const uint32_t cap = std::min(effective_max_ctx, workload_cap);

    std::vector<uint32_t> candidates;
    const uint32_t top_pow2 = round_down_pow2_u32(cap);
    for (uint32_t c = top_pow2; c >= 4096u; c >>= 1) {
        candidates.push_back(c);
        if (c == 4096u) break;
    }
    if (candidates.empty()) {
        candidates.push_back(std::max(1u, top_pow2));
    }

    const uint64_t kv_per_tok =
        estimate_kv_bytes_per_token(model.arch, p.kv_cache_type, p.flash_attn_enabled);

    bool fitted = false;
    uint32_t chosen_ctx = candidates.back();
    uint32_t chosen_parallel = 1u;
    double chosen_ratio = 0.0;

    if (workload == RuntimeWorkloadClass::LongContext) {
        for (const uint32_t ctx : candidates) {
            const uint64_t per_slot_kv = sat_mul_u64(kv_per_tok, ctx);
            if (sat_add_u64(model.weights_bytes, per_slot_kv) <= p.usable_vram_bytes) {
                chosen_ctx = ctx;
                chosen_parallel = 1u;
                chosen_ratio = 1.0;
                fitted = true;
                break;
            }
        }
    } else if (workload == RuntimeWorkloadClass::BatchParallel) {
        /* Prefer max_parallel >= 2 (up to 8) at highest feasible ctx >= 8192 or 4096. */
        for (const uint32_t ctx : candidates) {
            const uint64_t per_slot_kv = sat_mul_u64(kv_per_tok, ctx);
            if (sat_add_u64(model.weights_bytes, per_slot_kv) > p.usable_vram_bytes) continue;
            const uint64_t avail = p.usable_vram_bytes - model.weights_bytes;
            const uint64_t slots = per_slot_kv > 0 ? (avail / per_slot_kv) : 8ULL;
            if (slots >= 2ULL) {
                chosen_ctx = ctx;
                chosen_parallel = static_cast<uint32_t>(std::min<uint64_t>(8ULL, slots));
                chosen_ratio = 1.0;
                fitted = true;
                break;
            }
        }
        if (!fitted) {
            for (const uint32_t ctx : candidates) {
                const uint64_t per_slot_kv = sat_mul_u64(kv_per_tok, ctx);
                if (sat_add_u64(model.weights_bytes, per_slot_kv) <= p.usable_vram_bytes) {
                    chosen_ctx = ctx;
                    chosen_parallel = 1u;
                    chosen_ratio = 1.0;
                    fitted = true;
                    break;
                }
            }
        }
    } else {
        /* ChatFast / ReasoningDeep / Verification: balance ctx and parallel (1..4). */
        for (const uint32_t ctx : candidates) {
            const uint64_t per_slot_kv = sat_mul_u64(kv_per_tok, ctx);
            if (sat_add_u64(model.weights_bytes, per_slot_kv) <= p.usable_vram_bytes) {
                const uint64_t avail = p.usable_vram_bytes - model.weights_bytes;
                const uint64_t slots = per_slot_kv > 0 ? (avail / per_slot_kv) : 4ULL;
                chosen_ctx = ctx;
                chosen_parallel = static_cast<uint32_t>(
                    std::clamp<uint64_t>(slots, 1ULL, 4ULL));
                chosen_ratio = 1.0;
                fitted = true;
                break;
            }
        }
    }

    if (!fitted) {
        const uint32_t fallback_cap =
            (workload == RuntimeWorkloadClass::LongContext) ? 16384u : 8192u;
        chosen_ctx = std::min(effective_max_ctx, fallback_cap);
        if (chosen_ctx >= 4096u) {
            chosen_ctx = round_down_pow2_u32(chosen_ctx);
        }
        chosen_parallel = 1u;
        const uint64_t per_slot_kv = sat_mul_u64(kv_per_tok, chosen_ctx);
        if (hw.vram_detected && model.weights_bytes > 0) {
            const uint64_t vram_for_weights =
                (p.usable_vram_bytes > per_slot_kv) ? (p.usable_vram_bytes - per_slot_kv) : 0ULL;
            const double raw_ratio =
                static_cast<double>(vram_for_weights) / static_cast<double>(model.weights_bytes);
            const double clamped = std::clamp(raw_ratio, 0.0, 0.95);
            chosen_ratio = std::round(clamped * 100.0) / 100.0;
        } else {
            chosen_ratio = 0.0;
        }
        rationale += "; partial-offload fallback (weights+kv exceed 88% free VRAM)";
    } else {
        rationale += "; full GPU offload within 88% free VRAM headroom";
    }

    p.context_length = chosen_ctx;
    p.max_parallel = chosen_parallel;
    p.gpu_offload_ratio = chosen_ratio;
    p.estimated_kv_bytes = sat_mul_u64(sat_mul_u64(kv_per_tok, p.context_length), p.max_parallel);

    const uint32_t max_allowed_output = std::max(1u, p.context_length / 2u);
    const uint32_t base_output = std::max<uint32_t>(
        thinking ? 4096u : 2048u,
        std::min<uint32_t>(8192u, p.context_length / 4u));
    p.max_tokens = std::min(base_output, max_allowed_output);

    constexpr uint64_t kTwoGiB = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    const bool large_batch_ok =
        (workload == RuntimeWorkloadClass::LongContext ||
         workload == RuntimeWorkloadClass::BatchParallel) &&
        p.usable_vram_bytes >= kTwoGiB;
    p.n_batch = large_batch_ok ? 1024u : 512u;
    p.n_ubatch = large_batch_ok ? 512u : 256u;

    const uint32_t hw_threads = std::max(1u, hw.cpu_threads);
    if (hw_threads >= 8u) {
        p.n_threads = 4u;
        p.n_threads_batch = std::clamp(hw_threads / 2u, 1u, hw_threads);
    } else {
        p.n_threads = std::clamp(std::max(1u, hw_threads / 2u), 1u, hw_threads);
        p.n_threads_batch = p.n_threads;
    }

    if (thinking) {
        rationale += "; thinking-model token headroom";
    }
    p.rationale = std::move(rationale);

    rebuild_runtime_args(p);
    seal_runtime_profile(p);
    return p;
}

AdaptiveTuneOutcome solve_runtime_load_profile_impl(
    const RuntimeHardwareSnapshot& hw,
    const RuntimeModelDescriptor& model,
    RuntimeWorkloadClass workload,
    std::string_view requested_kv_type,
    bool flash_attn_enabled,
    std::string_view vulkan_device,
    const AdaptiveTuneRequest* request) {
    AdaptiveTuneOutcome outcome;
    outcome.profile = solve_static_runtime_load_profile(
        hw, model, workload, requested_kv_type, flash_attn_enabled, vulkan_device);
    outcome.static_receipt_sha256 = outcome.profile.receipt_sha256;
    outcome.status = kAdaptiveTunerStatusDisabled;
    if (!adaptive_tuner_env_enabled()) {
        /* Safe default-off: untouched static profile, bit-identical receipt. */
        return outcome;
    }
    outcome.enabled = true;

    auto fail_nodata = [&](const char* reason) {
        outcome.status = reason;
        outcome.nodata = reason;
        outcome.applied = false;
        outcome.profile.adaptive_tuner_status = reason;
        outcome.profile.adaptive_tuner_nodata = reason;
        outcome.profile.adaptive_loops = 0;
        outcome.profile.adaptive_contrast_beta = 0.0;
        outcome.profile.adaptive_tuner_receipt_sha256.clear();
        seal_runtime_profile(outcome.profile);
        return outcome;
    };

    if (request == nullptr || !request->has_telemetry) {
        return fail_nodata(kAdaptiveTunerNoTelemetry);
    }
    if (!request->has_history) {
        return fail_nodata(kAdaptiveTunerNoHistory);
    }
    if (!request->history.model_id.empty() &&
        request->history.model_id != model.model_id) {
        return fail_nodata(kAdaptiveTunerModelMismatch);
    }
    ::cyber::TuneEnvelope env = request->envelope;
    if (!::cyber::tune_envelope_valid(env)) {
        return fail_nodata(kAdaptiveTunerInvalidEnvelope);
    }
    /* The overlay may only narrow the static solver's proven-safe bounds: it
     * can lower or hold context/parallel, never exceed the hardware-feasible
     * static profile. */
    const uint32_t ctx_cap = std::max<uint32_t>(1u, outcome.profile.context_length);
    if (env.context_tokens_max > ctx_cap) env.context_tokens_max = ctx_cap;
    if (env.context_tokens_min > env.context_tokens_max) {
        env.context_tokens_min = env.context_tokens_max;
    }
    const uint32_t par_cap = std::max<uint32_t>(1u, outcome.profile.max_parallel);
    if (env.parallel_max > par_cap) env.parallel_max = par_cap;
    if (env.parallel_min > env.parallel_max) env.parallel_min = env.parallel_max;
    if (!::cyber::tune_envelope_valid(env)) {
        return fail_nodata(kAdaptiveTunerInvalidEnvelope);
    }

    ::cyber::TuneState state = request->history;
    if (state.model_id.empty()) state.model_id = model.model_id;
    const ::cyber::TuneDecision decision =
        ::cyber::tune_step(state, request->telemetry, env);
    outcome.decision = decision;
    outcome.state = state;
    outcome.state_jsonl = ::cyber::tune_state_to_jsonl(state);

    if (!request->persist_state_path.empty()) {
        std::ofstream out(request->persist_state_path,
                          std::ios::binary | std::ios::app);
        if (!out) return fail_nodata(kAdaptiveTunerPersistFailed);
        out << outcome.state_jsonl << '\n';
        if (!out) return fail_nodata(kAdaptiveTunerPersistFailed);
    }

    RuntimeLoadProfile tuned = outcome.profile;
    tuned.context_length = std::max<uint32_t>(1u, decision.context_tokens);
    tuned.max_parallel = std::clamp<uint32_t>(decision.parallel, 1u, 8u);
    const uint32_t ctx_half = std::max<uint32_t>(1u, tuned.context_length / 2u);
    if (tuned.max_tokens > ctx_half) tuned.max_tokens = ctx_half;
    const uint64_t kv_per_tok = estimate_kv_bytes_per_token(
        tuned.arch, tuned.kv_cache_type, tuned.flash_attn_enabled);
    tuned.estimated_kv_bytes =
        sat_mul_u64(sat_mul_u64(kv_per_tok, tuned.context_length), tuned.max_parallel);
    tuned.adaptive_tuner_status =
        decision.fail_closed ? "APPLIED:fail-closed" : kAdaptiveTunerStatusApplied;
    tuned.adaptive_tuner_nodata.clear();
    tuned.adaptive_loops = decision.loops;
    tuned.adaptive_contrast_beta = decision.contrast_beta;
    const std::string artifact =
        "adaptive-tuner/v1;model=" + model.model_id +
        ";status=" + tuned.adaptive_tuner_status +
        ";loops=" + std::to_string(decision.loops) +
        ";beta=" + format_double(decision.contrast_beta) +
        ";context=" + std::to_string(tuned.context_length) +
        ";parallel=" + std::to_string(tuned.max_parallel) +
        ";state=" + outcome.state_jsonl;
    tuned.adaptive_tuner_receipt_sha256 =
        cyber::core::sha256_hex(std::string_view(artifact));
    rebuild_runtime_args(tuned);
    seal_runtime_profile(tuned);

    outcome.profile = std::move(tuned);
    outcome.applied = true;
    outcome.status = outcome.profile.adaptive_tuner_status;
    outcome.tuner_receipt_sha256 = outcome.profile.adaptive_tuner_receipt_sha256;
    return outcome;
}

} // namespace

RuntimeLoadProfile solve_runtime_load_profile(const RuntimeHardwareSnapshot& hw,
                                              const RuntimeModelDescriptor& model,
                                              RuntimeWorkloadClass workload,
                                              std::string_view requested_kv_type,
                                              bool flash_attn_enabled,
                                              std::string_view vulkan_device) {
    return solve_runtime_load_profile_impl(hw, model, workload, requested_kv_type,
                                           flash_attn_enabled, vulkan_device, nullptr)
        .profile;
}

RuntimeLoadProfile solve_runtime_load_profile(
    const RuntimeHardwareSnapshot& hw,
    const RuntimeModelDescriptor& model,
    RuntimeWorkloadClass workload,
    std::string_view requested_kv_type,
    bool flash_attn_enabled,
    std::string_view vulkan_device,
    const AdaptiveTuneRequest& adaptive_request) {
    return solve_runtime_load_profile_impl(hw, model, workload, requested_kv_type,
                                           flash_attn_enabled, vulkan_device,
                                           &adaptive_request)
        .profile;
}

AdaptiveTuneOutcome solve_runtime_load_profile_with_adaptive_tuner(
    const RuntimeHardwareSnapshot& hw,
    const RuntimeModelDescriptor& model,
    RuntimeWorkloadClass workload,
    std::string_view requested_kv_type,
    bool flash_attn_enabled,
    std::string_view vulkan_device,
    const AdaptiveTuneRequest* adaptive_request) {
    return solve_runtime_load_profile_impl(hw, model, workload, requested_kv_type,
                                           flash_attn_enabled, vulkan_device,
                                           adaptive_request);
}

RuntimeLoadProfile adapt_runtime_profile(const RuntimeLoadProfile& current,
                                         const RuntimeTelemetryFeedback& fb,
                                         const RuntimeHardwareSnapshot& hw) {
    RuntimeLoadProfile next = current;
    if (is_q4km_kv_type(next.kv_cache_type)) {
        next.kv_cache_type = "q8_0";
        next.kv_q4km_blocked = true;
    }
    if (!next.flash_attn_enabled) {
        next.kv_compression_mode = "none";
    } else if (next.kv_compression_mode.empty() || next.kv_compression_mode == "none") {
        next.kv_compression_mode =
            (next.kv_cache_type == "q8_0") ? "q8_0_fa_snapshot_compressed" : "q8_0_fa";
    }

    const uint64_t kv_per_tok =
        estimate_kv_bytes_per_token(next.arch, next.kv_cache_type, next.flash_attn_enabled);
    const bool live_vram_pressure =
        fb.kv_health_valid && fb.live_vram_free_bytes < kMinVramHeadroomBytes;
    const bool vram_pressure =
        (hw.vram_detected && hw.vram_free_bytes < kMinVramHeadroomBytes) ||
        live_vram_pressure;
    std::string actions;
    auto add_action = [&](const std::string& a) {
        if (!actions.empty()) actions += ", ";
        actions += a;
    };

    if (fb.truncated) {
        const uint32_t ctx_half = std::max(1u, next.context_length / 2u);
        const uint64_t base = next.max_tokens > 0 ? next.max_tokens : kDefaultMaxTokens;
        const uint64_t doubled = sat_mul_u64(base, 2ULL);
        next.max_tokens = static_cast<uint32_t>(
            std::min<uint64_t>(doubled, static_cast<uint64_t>(ctx_half)));
        add_action("truncated->max_tokens=" + std::to_string(next.max_tokens));
    }

    if (fb.oom || vram_pressure) {
        const char* cause = fb.oom
            ? "oom"
            : (live_vram_pressure ? "live_kv_vram_pressure" : "vram_pressure");
        if (next.max_parallel > 1u) {
            next.max_parallel = std::max(1u, next.max_parallel / 2u);
            add_action(std::string(cause) + "->parallel=" + std::to_string(next.max_parallel));
        } else if (next.context_length > 4096u) {
            next.context_length = std::max(4096u, next.context_length / 2u);
            const uint32_t ctx_half = std::max(1u, next.context_length / 2u);
            if (next.max_tokens > ctx_half) {
                next.max_tokens = ctx_half;
            }
            add_action(std::string(cause) + "->context_length=" + std::to_string(next.context_length));
        } else {
            next.gpu_offload_ratio =
                std::round(std::max(0.0, next.gpu_offload_ratio - 0.15) * 100.0) / 100.0;
            add_action(std::string(cause) + "->gpu_offload_ratio=" + fmt_2dp(next.gpu_offload_ratio));
        }
        next.n_batch = std::max(256u, next.n_batch / 2u);
        next.n_ubatch = std::max(128u, next.n_ubatch / 2u);
        add_action(std::string(cause) + "->batch=" + std::to_string(next.n_batch) +
                   "/" + std::to_string(next.n_ubatch));
        if (live_vram_pressure && fb.live_kv_state_bytes > 0) {
            add_action("live_kv_state_bytes=" + std::to_string(fb.live_kv_state_bytes));
        }
    }

    if (fb.rate_limited) {
        next.max_parallel = std::max(1u, next.max_parallel / 2u);
        add_action("rate_limited->parallel=" + std::to_string(next.max_parallel));
    }

    if (fb.ok && !fb.oom && !vram_pressure && !fb.rate_limited && !fb.truncated) {
        const bool ample_vram = hw.vram_detected && hw.vram_total_bytes > 0 &&
            (fb.vram_used_bytes == 0 ||
             fb.vram_used_bytes < (hw.vram_total_bytes * 70ULL) / 100ULL);
        if (ample_vram && fb.latency_ms < kLatencyTargetMs) {
            if (next.workload != RuntimeWorkloadClass::LongContext && next.max_parallel < 8u) {
                ++next.max_parallel;
                add_action("healthy->parallel=" + std::to_string(next.max_parallel));
            }
            if (next.n_batch < 1024u) {
                next.n_batch = std::min(1024u, next.n_batch * 2u);
                next.n_ubatch = std::min(512u, next.n_ubatch * 2u);
                add_action("healthy->batch=" + std::to_string(next.n_batch) +
                           "/" + std::to_string(next.n_ubatch));
            }
        }
    }

    next.estimated_kv_bytes =
        sat_mul_u64(sat_mul_u64(kv_per_tok, next.context_length), next.max_parallel);

    if (!actions.empty()) {
        if (!next.rationale.empty()) next.rationale += "; ";
        next.rationale += "adapt: " + actions;
    }

    rebuild_runtime_args(next);
    seal_runtime_profile(next);
    return next;
}

std::string serialize_runtime_profile_json(const RuntimeLoadProfile& p) {
    return serialize_runtime_profile_body(p, true);
}

} // namespace cyber::tune
