#include "cyber/provider_registry.hpp"

#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/model_iso_profile.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <random>
#include <sstream>

namespace cyber::fleet {
namespace {

/* ------------------------------------------------------------- text --- */

std::string trim_ascii(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string strip_toml_comment(std::string_view line) {
    bool in_string = false;
    bool escaped = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
        } else if (c == '"') {
            in_string = true;
        } else if (c == '#') {
            return std::string(line.substr(0, i));
        }
    }
    return std::string(line);
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

/* Quotes a raw TOML bare key that may contain dots/hyphens. */
std::string unquote_key(const std::string& key) {
    if (key.size() >= 2 && key.front() == '"' && key.back() == '"') {
        return key.substr(1, key.size() - 2);
    }
    return key;
}

/* Parses a TOML basic string ("...") or literal string ('...'). */
std::string parse_toml_string(const std::string& raw, bool* ok = nullptr) {
    const std::string v = trim_ascii(raw);
    if (ok) *ok = true;
    if (v.size() < 2) {
        if (ok) *ok = false;
        return {};
    }
    const char quote = v.front();
    if ((quote != '"' && quote != '\'') || v.back() != quote) {
        if (ok) *ok = false;
        return {};
    }
    std::string out;
    out.reserve(v.size() - 2);
    for (size_t i = 1; i + 1 < v.size(); ++i) {
        char c = v[i];
        if (quote == '"' && c == '\\' && i + 2 < v.size()) {
            const char n = v[++i];
            switch (n) {
                case 'n': out.push_back('\n'); break;
                case 't': out.push_back('\t'); break;
                case 'r': out.push_back('\r'); break;
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                default:  out.push_back(n); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::vector<std::string> split_top_level(std::string_view text, char sep) {
    std::vector<std::string> parts;
    bool in_string = false;
    bool escaped = false;
    size_t start = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (in_string) {
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') in_string = false;
        } else if (c == '"') {
            in_string = true;
        } else if (c == sep) {
            parts.push_back(trim_ascii(text.substr(start, i - start)));
            start = i + 1;
        }
    }
    parts.push_back(trim_ascii(text.substr(start)));
    return parts;
}

std::vector<std::string> parse_toml_string_array(const std::string& raw) {
    std::vector<std::string> out;
    const std::string v = trim_ascii(raw);
    if (v.size() < 2 || v.front() != '[' || v.back() != ']') return out;
    const std::string inner = v.substr(1, v.size() - 2);
    for (const std::string& part : split_top_level(inner, ',')) {
        if (part.empty()) continue;
        bool ok = false;
        const std::string s = parse_toml_string(part, &ok);
        if (ok) out.push_back(s);
    }
    return out;
}

bool parse_u64(const std::string& raw, uint64_t* out) {
    const std::string v = trim_ascii(raw);
    if (v.empty()) return false;
    size_t idx = 0;
    try {
        const unsigned long long parsed = std::stoull(v, &idx);
        if (idx != v.size()) return false;
        *out = static_cast<uint64_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_int(const std::string& raw, int* out) {
    const std::string v = trim_ascii(raw);
    if (v.empty()) return false;
    size_t idx = 0;
    try {
        const long long parsed = std::stoll(v, &idx);
        if (idx != v.size()) return false;
        *out = static_cast<int>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_bool(const std::string& raw, bool* out) {
    std::string v = trim_ascii(raw);
    for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (v == "true")  { *out = true;  return true; }
    if (v == "false") { *out = false; return true; }
    return false;
}

bool parse_double(const std::string& raw, double* out) {
    const std::string v = trim_ascii(raw);
    if (v.empty()) return false;
    size_t idx = 0;
    try {
        const double parsed = std::stod(v, &idx);
        if (idx != v.size()) return false;
        *out = parsed;
        return true;
    } catch (...) {
        return false;
    }
}

/* Inline TOML table of integer values, e.g. { "m-8k" = 8192, m-32k = 32768 }.
 * A key or value that does not parse is dropped: absence stays absence. */
std::map<std::string, uint64_t> parse_toml_inline_u64_table(const std::string& raw) {
    std::map<std::string, uint64_t> out;
    const std::string v = trim_ascii(raw);
    if (v.size() < 2 || v.front() != '{' || v.back() != '}') return out;
    for (const std::string& part : split_top_level(v.substr(1, v.size() - 2), ',')) {
        const size_t eq = part.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = unquote_key(trim_ascii(part.substr(0, eq)));
        uint64_t window = 0;
        if (!key.empty() && parse_u64(part.substr(eq + 1), &window) && window != 0) {
            out[key] = window;
        }
    }
    return out;
}

/* ------------------------------------------------- provider capability --- */

/* The TOML capability keys (supports_reasoning_effort, allowed/default
 * reasoning efforts, temperature_fixed, dialect) are parsed here. The
 * ProviderSpec data members they belong to live in provider_registry.hpp,
 * which this lane does not own: the values are kept in a process table keyed
 * by the provider's stable identity (name/kind/base_url) and exposed through
 * accessors declared by the integration parent in the header. Absence is
 * always the typed default - false / empty / Unknown - never a fabricated
 * capability. */
struct CapabilityRecord {
    bool                            supports_reasoning_effort = false;
    /* True only when the config actually declared supports_reasoning_effort.
     * Without it, false and "not declared" are different facts. */
    bool                            reasoning_declared = false;
    std::vector<std::string>        allowed_reasoning_efforts;
    std::string                     default_reasoning_effort;
    bool                            temperature_fixed_set = false;
    double                          temperature_fixed = 0.0;
    cyber::iso::DialectFamily       dialect = cyber::iso::DialectFamily::Unknown;
};

std::mutex& capability_mutex() {
    static std::mutex mutex;
    return mutex;
}

std::map<std::string, CapabilityRecord>& capability_table() {
    static std::map<std::string, CapabilityRecord> table;
    return table;
}

std::string capability_key(const ProviderSpec& spec) {
    return spec.name + '\x1f' + spec.kind + '\x1f' + spec.base_url;
}

CapabilityRecord capability_record(const ProviderSpec& spec) {
    std::lock_guard<std::mutex> lock(capability_mutex());
    const auto it = capability_table().find(capability_key(spec));
    if (it == capability_table().end()) return CapabilityRecord{};
    return it->second;
}

void store_capability_record(const ProviderSpec& spec, const CapabilityRecord& record) {
    std::lock_guard<std::mutex> lock(capability_mutex());
    capability_table()[capability_key(spec)] = record;
}

/* "llama_gbnf | openai_strict | anthropic | gemini | subq | openai_compat".
 * An unknown label stays Unknown (default-deny), never a guessed dialect. */
cyber::iso::DialectFamily parse_dialect(const std::string& raw) {
    const std::string name = parse_toml_string(raw);
    if (name == "llama_gbnf")    return cyber::iso::DialectFamily::LlamaCppGbnf;
    if (name == "openai_strict") return cyber::iso::DialectFamily::OpenAiStrictSchema;
    if (name == "anthropic")     return cyber::iso::DialectFamily::AnthropicMessages;
    if (name == "gemini")        return cyber::iso::DialectFamily::GeminiNative;
    if (name == "subq")          return cyber::iso::DialectFamily::SubqSavantReasoning;
    if (name == "openai_compat") return cyber::iso::DialectFamily::OpenAiCompatBearer;
    return cyber::iso::DialectFamily::Unknown;
}

bool provider_is_local_spec(const ProviderSpec& spec) {
    return spec.kind == "lmstudio" || spec.name == "lmstudio";
}

/* Parses one capability key into a declaration. Returns true when the key is
 * a capability key (handled), false when it belongs to the legacy chain.
 * A value that does not parse leaves the field absent - never defaulted. */
bool apply_capability_decl(CapabilityDecl& decl, const std::string& key,
                           const std::string& value) {
    bool b = false;
    double d = 0.0;
    uint64_t u = 0;
    if (key == "supports_tools") {
        if (parse_bool(value, &b)) decl.supports_tools = b;
        return true;
    }
    if (key == "supports_streaming") {
        if (parse_bool(value, &b)) decl.supports_streaming = b;
        return true;
    }
    if (key == "supports_json_mode" || key == "json_mode") {
        if (parse_bool(value, &b)) decl.supports_json_mode = b;
        return true;
    }
    if (key == "supports_system_prompt") {
        if (parse_bool(value, &b)) decl.supports_system_prompt = b;
        return true;
    }
    if (key == "reasoning_efforts") {
        decl.reasoning_efforts = parse_toml_string_array(value);
        return true;
    }
    if (key == "locality") {
        std::string loc = parse_toml_string(value);
        for (char& c : loc) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (loc == "local" || loc == "cloud") decl.locality = loc;
        return true;
    }
    if (key == "cost_per_mtok_in") {
        if (parse_double(value, &d) && d >= 0.0) decl.cost_per_mtok_in = d;
        return true;
    }
    if (key == "cost_per_mtok_out") {
        if (parse_double(value, &d) && d >= 0.0) decl.cost_per_mtok_out = d;
        return true;
    }
    if (key == "rpm") {
        if (parse_u64(value, &u) && u <= 0xFFFFFFFFULL) {
            decl.rpm = static_cast<uint32_t>(u);
        }
        return true;
    }
    if (key == "logit_contrast") {
        if (parse_bool(value, &b)) decl.logit_contrast = b;
        return true;
    }
    if (key == "zdr_compliant") {
        if (parse_bool(value, &b)) decl.zdr_compliant = b;
        return true;
    }
    if (key == "kv_cache_divergence_class") {
        const auto parsed = parse_kv_cache_divergence_class(parse_toml_string(value));
        if (parsed != KvCacheDivergenceClass::Unknown) decl.kv_cache_divergence_class = parsed;
        return true;
    }
    if (key == "thinking_mask_policy") {
        const auto parsed = parse_thinking_mask_policy(parse_toml_string(value));
        if (parsed != ThinkingMaskPolicy::Unknown) decl.thinking_mask_policy = parsed;
        return true;
    }
    if (key == "embedding_bridge_tier") {
        const auto parsed = parse_embedding_bridge_tier(parse_toml_string(value));
        if (parsed != EmbeddingBridgeTier::Unknown) decl.embedding_bridge_tier = parsed;
        return true;
    }
    return false;
}

/* model_caps."<model-id>".<capability> = <value>. The LAST dot separates the
 * capability (capability names contain no dots) from the model id, so ids
 * with dots survive. */
bool apply_model_capability_decl(ProviderSpec& spec, const std::string& key,
                                 const std::string& value) {
    constexpr std::string_view prefix = "model_caps.";
    if (key.rfind(prefix, 0) != 0) return false;
    const std::string rest = key.substr(prefix.size());
    const std::size_t dot  = rest.rfind('.');
    if (dot == std::string::npos) return true; /* malformed: consumed, absent */
    const std::string model = unquote_key(trim_ascii(rest.substr(0, dot)));
    const std::string cap   = trim_ascii(rest.substr(dot + 1));
    if (model.empty() || cap.empty()) return true;
    (void)apply_capability_decl(spec.model_caps[model], cap, value);
    return true;
}

/* ------------------------------------------------------------- JSON --- */

struct JVal {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool                                     b = false;
    double                                   num = 0;
    std::string                              str;
    std::vector<JVal>                        arr;
    std::vector<std::pair<std::string, JVal>> obj;

    const JVal* find(std::string_view key) const {
        if (type != Type::Object) return nullptr;
        for (const auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

class JsonReader {
public:
    explicit JsonReader(std::string_view text) : s_(text) {}

    bool parse(JVal& out) {
        skip();
        if (!value(out)) return false;
        skip();
        return pos_ == s_.size();
    }

private:
    void skip() {
        while (pos_ < s_.size() &&
               std::isspace(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
    }

    bool literal(std::string_view word) {
        if (s_.substr(pos_, word.size()) != word) return false;
        pos_ += word.size();
        return true;
    }

    bool string(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return true;
            if (c != '\\') { out.push_back(c); continue; }
            if (pos_ >= s_.size()) return false;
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
                    if (pos_ + 4 > s_.size()) return false;
                    unsigned cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        const char h = s_[pos_++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= static_cast<unsigned>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<unsigned>(h - 'A' + 10);
                        else return false;
                    }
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
                default: return false;
            }
        }
        return false;
    }

    bool number(double& out) {
        const size_t start = pos_;
        if (pos_ < s_.size() && (s_[pos_] == '-' || s_[pos_] == '+')) ++pos_;
        bool digits = false;
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
            digits = true;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                ++pos_;
                digits = true;
            }
        }
        if (digits && pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '-' || s_[pos_] == '+')) ++pos_;
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (!digits) return false;
        try {
            out = std::stod(std::string(s_.substr(start, pos_ - start)));
        } catch (...) {
            return false;
        }
        return true;
    }

    bool value(JVal& out) {
        skip();
        if (pos_ >= s_.size()) return false;
        const char c = s_[pos_];
        if (c == '{') {
            out.type = JVal::Type::Object;
            ++pos_;
            skip();
            if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
            for (;;) {
                skip();
                std::string key;
                if (!string(key)) return false;
                skip();
                if (pos_ >= s_.size() || s_[pos_] != ':') return false;
                ++pos_;
                JVal child;
                if (!value(child)) return false;
                out.obj.emplace_back(std::move(key), std::move(child));
                skip();
                if (pos_ < s_.size() && s_[pos_] == ',') { ++pos_; continue; }
                if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
                return false;
            }
        }
        if (c == '[') {
            out.type = JVal::Type::Array;
            ++pos_;
            skip();
            if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
            for (;;) {
                JVal child;
                if (!value(child)) return false;
                out.arr.push_back(std::move(child));
                skip();
                if (pos_ < s_.size() && s_[pos_] == ',') { ++pos_; continue; }
                if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
                return false;
            }
        }
        if (c == '"') {
            out.type = JVal::Type::String;
            return string(out.str);
        }
        if (literal("true"))  { out.type = JVal::Type::Bool; out.b = true;  return true; }
        if (literal("false")) { out.type = JVal::Type::Bool; out.b = false; return true; }
        if (literal("null"))  { out.type = JVal::Type::Null; return true; }
        out.type = JVal::Type::Number;
        return number(out.num);
    }

    std::string_view s_;
    size_t           pos_ = 0;
};

bool json_u64(const JVal& v, uint64_t* out) {
    if (v.type == JVal::Type::Number && v.num >= 0) {
        *out = static_cast<uint64_t>(v.num);
        return true;
    }
    if (v.type == JVal::Type::String) {
        const std::string t = trim_ascii(v.str);
        if (t.empty()) return false;
        try {
            size_t idx = 0;
            const unsigned long long parsed = std::stoull(t, &idx);
            if (idx != t.size()) return false;
            *out = static_cast<uint64_t>(parsed);
            return true;
        } catch (...) {
            return false;
        }
    }
    return false;
}

bool json_double(const JVal& v, double* out) {
    if (v.type == JVal::Type::Number) { *out = v.num; return true; }
    if (v.type == JVal::Type::String) {
        try {
            size_t idx = 0;
            const double parsed = std::stod(trim_ascii(v.str), &idx);
            if (idx != trim_ascii(v.str).size()) return false;
            *out = parsed;
            return true;
        } catch (...) {
            return false;
        }
    }
    return false;
}

/* A pricing value is free when every numeric component is zero. known is
 * false when the value is present but carries no numeric component. */
bool pricing_free(const JVal& pricing, bool* known) {
    *known = true;
    if (pricing.type == JVal::Type::Object) {
        bool any = false;
        bool free = true;
        for (const auto& kv : pricing.obj) {
            double d = 0;
            if (json_double(kv.second, &d)) {
                any = true;
                if (d != 0) free = false;
            }
        }
        if (!any) { *known = false; return false; }
        return free;
    }
    double d = 0;
    if (json_double(pricing, &d)) return d == 0;
    *known = false;
    return false;
}

std::string normalize_label(std::string_view s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

/* A model that only produces embeddings is not chat-routable. The provider
 * surface says so either through a type-ish field or the id convention; both
 * are checked. The model is still parsed (and its window still registered) -
 * it is only removed from the chat model list. */
bool is_embedding_model(const JVal& item, const std::string& id) {
    if (normalize_label(id).find("embed") != std::string::npos) return true;
    static constexpr const char* kTypeFields[] = {"type", "model_type", "task"};
    for (const char* field : kTypeFields) {
        const JVal* value = item.find(field);
        if (value != nullptr && value->type == JVal::Type::String &&
            normalize_label(value->str).find("embed") != std::string::npos) {
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------- time --- */

int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2);
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? -3u : 9u)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

bool parse_digits(std::string_view s, size_t pos, size_t count, int* out) {
    if (pos + count > s.size()) return false;
    int value = 0;
    for (size_t i = 0; i < count; ++i) {
        const char c = s[pos + i];
        if (c < '0' || c > '9') return false;
        value = value * 10 + (c - '0');
    }
    *out = value;
    return true;
}

/* ---------------------------------------------------------- ULID --- */

constexpr char kCrockford[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

uint64_t splitmix64(uint64_t& state) {
    state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

std::string make_session_id() {
    static std::atomic<uint64_t> counter{0};
    const uint64_t now_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    const uint64_t seq = counter.fetch_add(1, std::memory_order_relaxed);
    std::random_device rd;
    uint64_t state = now_ns ^ (seq * 0xD6E8FEB86659FD93ULL) ^
                     (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());

    const uint64_t ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count()) & ((1ULL << 48) - 1);

    std::string out(26, '0');
    uint64_t ts = ms;
    for (int i = 9; i >= 0; --i) {
        out[static_cast<size_t>(i)] = kCrockford[ts & 31u];
        ts >>= 5;
    }
    const uint64_t w0 = splitmix64(state);
    const uint64_t w1 = splitmix64(state) & 0xFFFFULL;
    unsigned __int128 rnd = (static_cast<unsigned __int128>(w1) << 64) | w0;
    for (int i = 15; i >= 0; --i) {
        out[static_cast<size_t>(10 + i)] = kCrockford[static_cast<uint64_t>(rnd & 31u)];
        rnd >>= 5;
    }
    return out;
}

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

} // namespace

/* ------------------------------------------------------------- time --- */

bool parse_iso8601_epoch(std::string_view text, int64_t* out_epoch_s) {
    const std::string s = trim_ascii(text);
    int year = 0, month = 0, day = 0;
    if (!parse_digits(s, 0, 4, &year) || s.size() < 10 || s[4] != '-' ||
        !parse_digits(s, 5, 2, &month) || s[7] != '-' || !parse_digits(s, 8, 2, &day)) {
        return false;
    }
    if (month < 1 || month > 12 || day < 1 || day > 31) return false;

    int hour = 0, minute = 0, second = 0;
    size_t pos = 10;
    if (pos < s.size()) {
        if (s[pos] != 'T' && s[pos] != ' ') return false;
        ++pos;
        if (!parse_digits(s, pos, 2, &hour) || pos + 2 >= s.size() || s[pos + 2] != ':' ||
            !parse_digits(s, pos + 3, 2, &minute)) {
            return false;
        }
        pos += 5;
        if (pos < s.size() && s[pos] == ':') {
            if (!parse_digits(s, pos + 1, 2, &second)) return false;
            pos += 3;
        }
    }
    if (hour > 23 || minute > 59 || second > 60) return false;

    int offset_s = 0;
    if (pos < s.size()) {
        const char c = s[pos];
        if (c == 'Z' || c == 'z') {
            ++pos;
        } else if (c == '+' || c == '-') {
            int oh = 0, om = 0;
            if (!parse_digits(s, pos + 1, 2, &oh)) return false;
            if (pos + 3 < s.size() && s[pos + 3] == ':') {
                if (!parse_digits(s, pos + 4, 2, &om)) return false;
            } else if (!parse_digits(s, pos + 3, 2, &om)) {
                return false;
            }
            offset_s = (oh * 3600 + om * 60) * (c == '-' ? -1 : 1);
            pos += 6;
        }
    }
    if (pos != s.size()) return false;

    const int64_t days = days_from_civil(year, static_cast<unsigned>(month),
                                         static_cast<unsigned>(day));
    *out_epoch_s = days * 86400 + hour * 3600 + minute * 60 + second - offset_s;
    return true;
}

bool provider_expired(const ProviderSpec& spec, int64_t now_epoch_s, bool* invalid) {
    if (invalid) *invalid = false;
    if (spec.expires_iso8601.empty()) return false;
    int64_t expiry = 0;
    if (!parse_iso8601_epoch(spec.expires_iso8601, &expiry)) {
        if (invalid) *invalid = true;
        return true; /* fail closed: an unreadable lease is not a lease */
    }
    const int64_t now = now_epoch_s != 0 ? now_epoch_s
                                        : static_cast<int64_t>(std::time(nullptr));
    return now >= expiry;
}

/* --------------------------------------------- capability accessors --- */

/* Declared in provider_registry.hpp by the integration parent. This lane owns
 * only the .cpp, so they are defined here and the test declares them locally
 * (same convention as provider_transport.cpp). */

cyber::iso::DialectFamily provider_dialect(const ProviderSpec& spec) {
    return capability_record(spec).dialect;
}

bool provider_supports_reasoning_effort(const ProviderSpec& spec) {
    return capability_record(spec).supports_reasoning_effort;
}

std::vector<std::string> provider_allowed_reasoning_efforts(const ProviderSpec& spec) {
    return capability_record(spec).allowed_reasoning_efforts;
}

std::string provider_default_reasoning_effort(const ProviderSpec& spec) {
    return capability_record(spec).default_reasoning_effort;
}

/* The effort to put on the wire: only when the provider declared support.
 * The declared default is used when it is allowed; otherwise the first
 * allowed effort. No effort is invented when nothing is declared. */
std::string provider_reasoning_effort(const ProviderSpec& spec) {
    const CapabilityRecord caps = capability_record(spec);
    if (!caps.supports_reasoning_effort) return {};
    if (caps.allowed_reasoning_efforts.empty()) return caps.default_reasoning_effort;
    if (!caps.default_reasoning_effort.empty() &&
        std::find(caps.allowed_reasoning_efforts.begin(),
                  caps.allowed_reasoning_efforts.end(),
                  caps.default_reasoning_effort) != caps.allowed_reasoning_efforts.end()) {
        return caps.default_reasoning_effort;
    }
    return caps.allowed_reasoning_efforts.front();
}

bool provider_temperature_fixed(const ProviderSpec& spec, double* out) {
    const CapabilityRecord caps = capability_record(spec);
    if (!caps.temperature_fixed_set) return false;
    if (out != nullptr) *out = caps.temperature_fixed;
    return true;
}

cyber::iso::ModelIsoProfile provider_iso_profile(const ProviderSpec& spec) {
    cyber::iso::ModelIsoProfile profile;
    profile.provider                   = spec.name;
    profile.dialect                    = provider_dialect(spec);
    profile.supports_reasoning_effort   = provider_supports_reasoning_effort(spec);
    profile.allowed_efforts            = provider_allowed_reasoning_efforts(spec);
    double fixed = 0.0;
    if (provider_temperature_fixed(spec, &fixed)) profile.fixed_temperature = fixed;
    profile.nominal_window_tokens = spec.context_window_tokens;
    for (const auto& [model, window] : spec.model_windows) {
        (void)model;
        profile.nominal_window_tokens = std::max(profile.nominal_window_tokens, window);
    }
    return profile;
}

bool provider_is_local(const ProviderSpec& spec) { return provider_is_local_spec(spec); }

/* Deterministic failover ordering at an explicit local hour. A local-GPU
 * provider is not woken inside the operator's 21:00-09:00 sleep zone; cloud
 * providers are unaffected. local_hour_24 < 0 is an unreadable clock and is
 * never treated as quiet (quiet_hours_at's typed-absence rule).
 *
 * The 3-arg form is the reason-carrying result: when at least one local
 * provider was dropped because of the sleep zone, *sleep_reason is the typed
 * refusal NODATA:lmstudio:sleep-zone:hour=<h>, so the caller can distinguish
 * "slept" from "no capacity".  It is declared locally by callers (the same
 * convention as test_model_router.cpp) because the header-owned 2-arg
 * signature must stay source-compatible. */
std::vector<ProviderSpec> provider_failover_order_at_hour(
    const std::vector<ProviderSpec>& specs, int local_hour_24,
    std::string* sleep_reason) {
    if (sleep_reason != nullptr) sleep_reason->clear();
    const bool sleep_zone = cyber::fleet::quiet_hours_at(local_hour_24);
    std::vector<ProviderSpec> out;
    bool excluded_local = false;
    for (const ProviderSpec& spec : specs) {
        if (!spec.enabled) continue;
        if (provider_expired(spec, 0)) continue;
        if (sleep_zone && provider_is_local_spec(spec)) {
            excluded_local = true;
            continue;
        }
        out.push_back(spec);
    }
    if (excluded_local && sleep_reason != nullptr) {
        *sleep_reason = cyber::fleet::lmstudio_sleep_zone_reason(local_hour_24);
    }
    std::sort(out.begin(), out.end(), [](const ProviderSpec& a, const ProviderSpec& b) {
        if (a.priority != b.priority) return a.priority > b.priority;
        return a.name < b.name;
    });
    return out;
}

std::vector<ProviderSpec> provider_failover_order_at_hour(
    const std::vector<ProviderSpec>& specs, int local_hour_24) {
    return provider_failover_order_at_hour(specs, local_hour_24, nullptr);
}

/* =============================================== runtime capability matrix === */

const char* model_locality_name(ModelLocality locality) {
    switch (locality) {
        case ModelLocality::Local: return "local";
        case ModelLocality::Cloud: return "cloud";
        default:                   return "unknown";
    }
}

const char* thinking_mask_policy_name(ThinkingMaskPolicy policy) noexcept {
    switch (policy) {
        case ThinkingMaskPolicy::Raw:       return "Raw";
        case ThinkingMaskPolicy::AgeMask:   return "AgeMask";
        case ThinkingMaskPolicy::ValueMask: return "ValueMask";
        default:                            return "unknown";
    }
}

ThinkingMaskPolicy parse_thinking_mask_policy(std::string_view text) noexcept {
    std::string norm;
    norm.reserve(text.size());
    for (unsigned char c : text) {
        if (c == '_' || c == '-' || c == ' ') continue;
        norm.push_back(static_cast<char>(std::tolower(c)));
    }
    if (norm == "raw")       return ThinkingMaskPolicy::Raw;
    if (norm == "agemask")   return ThinkingMaskPolicy::AgeMask;
    if (norm == "valuemask") return ThinkingMaskPolicy::ValueMask;
    return ThinkingMaskPolicy::Unknown;
}

const char* embedding_bridge_tier_name(EmbeddingBridgeTier tier) noexcept {
    switch (tier) {
        case EmbeddingBridgeTier::TierAWhitebox: return "TIER_A_WHITEBOX";
        case EmbeddingBridgeTier::TierBGraybox:  return "TIER_B_GRAYBOX";
        case EmbeddingBridgeTier::TierCBlackbox: return "TIER_C_BLACKBOX";
        default:                                 return "unknown";
    }
}

EmbeddingBridgeTier parse_embedding_bridge_tier(std::string_view text) noexcept {
    std::string norm;
    norm.reserve(text.size());
    for (unsigned char c : text) {
        if (c == '_' || c == '-' || c == ' ') continue;
        norm.push_back(static_cast<char>(std::tolower(c)));
    }
    if (norm == "tierawhitebox" || norm == "tiera" || norm == "whitebox") {
        return EmbeddingBridgeTier::TierAWhitebox;
    }
    if (norm == "tierbgraybox" || norm == "tierb" || norm == "graybox") {
        return EmbeddingBridgeTier::TierBGraybox;
    }
    if (norm == "tiercblackbox" || norm == "tierc" || norm == "blackbox") {
        return EmbeddingBridgeTier::TierCBlackbox;
    }
    return EmbeddingBridgeTier::Unknown;
}

const char* kv_cache_divergence_class_name(KvCacheDivergenceClass cls) noexcept {
    switch (cls) {
        case KvCacheDivergenceClass::Stable:             return "stable";
        case KvCacheDivergenceClass::Q4KMDivergenceRisk: return "Q4_K_M_divergence_risk";
        case KvCacheDivergenceClass::DynamicUnstable:    return "dynamic_unstable";
        default:                                         return "unknown";
    }
}

KvCacheDivergenceClass parse_kv_cache_divergence_class(std::string_view text) noexcept {
    std::string norm;
    norm.reserve(text.size());
    for (unsigned char c : text) {
        if (c == '_' || c == '-' || c == ' ') continue;
        norm.push_back(static_cast<char>(std::tolower(c)));
    }
    if (norm == "stable" || norm == "low" || norm == "deterministic") {
        return KvCacheDivergenceClass::Stable;
    }
    if (norm == "q4kmdivergencerisk" || norm == "q4km" || norm == "q4k") {
        return KvCacheDivergenceClass::Q4KMDivergenceRisk;
    }
    if (norm == "dynamicunstable" || norm == "unstable") {
        return KvCacheDivergenceClass::DynamicUnstable;
    }
    return KvCacheDivergenceClass::Unknown;
}

KvCacheDivergenceClass kv_cache_divergence_for_quant(std::string_view quant) noexcept {
    std::string norm;
    norm.reserve(quant.size());
    for (unsigned char c : quant) {
        if (c == '_' || c == '-' || c == ' ') continue;
        norm.push_back(static_cast<char>(std::tolower(c)));
    }
    if (norm.find("q4km") != std::string::npos || norm.find("q4ks") != std::string::npos ||
        norm.find("iq4") != std::string::npos || norm.find("q3k") != std::string::npos ||
        norm.find("q2k") != std::string::npos) {
        return KvCacheDivergenceClass::Q4KMDivergenceRisk;
    }
    if (norm == "fp16" || norm == "f16" || norm == "bf16" || norm == "fp32" ||
        norm == "f32" || norm == "q80" || norm == "q8") {
        return KvCacheDivergenceClass::Stable;
    }
    return KvCacheDivergenceClass::Unknown;
}

const char* rate_limit_429_class_name(RateLimit429Class cls) noexcept {
    switch (cls) {
        case RateLimit429Class::RateLimitRpm:        return "rate_limit_rpm";
        case RateLimit429Class::RateLimitTpm:        return "rate_limit_tpm";
        case RateLimit429Class::QuotaExhausted:      return "quota_exhausted";
        case RateLimit429Class::OverloadedTransient: return "overloaded_transient";
        default:                                     return "unknown_429";
    }
}

namespace {

std::string lower_ascii(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char c : text) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool is_retired_subq_host(std::string_view url) {
    const std::string low = lower_ascii(url);
    const std::size_t scheme = low.find("://");
    std::string_view rest = (scheme == std::string_view::npos)
                                ? std::string_view(low)
                                : std::string_view(low).substr(scheme + 3);
    const std::size_t end = rest.find_first_of("/?#");
    std::string_view authority =
        (end == std::string_view::npos) ? rest : rest.substr(0, end);
    const std::size_t at = authority.rfind('@');
    if (at != std::string_view::npos) authority = authority.substr(at + 1);
    if (!authority.empty() && authority.front() == '[') {
        const std::size_t close = authority.find(']');
        if (close != std::string_view::npos) authority = authority.substr(1, close - 1);
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) authority = authority.substr(0, colon);
    }
    return authority == "api.subq.ai" ||
           (authority.size() > 12 &&
            authority.compare(authority.size() - 12, 12, ".api.subq.ai") == 0);
}

/* SubQ retired 2026-12-21 (no longer free): force non-selectable fail-closed. */
bool is_retired_subq_spec(const ProviderSpec& spec) {
    return lower_ascii(spec.kind) == "subq" ||
           lower_ascii(spec.name) == "subq" ||
           is_retired_subq_host(spec.base_url);
}

std::string format_double(double value) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.6f", value);
    return std::string(buf);
}

/* Structural locality is only what the spec already proves: an explicit
 * declaration wins, then the local provider classifier, then SubQ's cloud
 * identity, then a loopback URL. Anything else is Unknown - never a guess. */
ModelLocality classify_locality(const ProviderSpec& spec, const std::string& declared) {
    const std::string loc = lower_ascii(declared);
    if (loc == "local") return ModelLocality::Local;
    if (loc == "cloud") return ModelLocality::Cloud;
    if (provider_is_local_spec(spec)) return ModelLocality::Local;
    if (spec.kind == "subq") return ModelLocality::Cloud;
    const std::string url = lower_ascii(spec.base_url);
    if (url.find("127.0.0.1") != std::string::npos ||
        url.find("localhost") != std::string::npos ||
        url.find("[::1]") != std::string::npos) {
        return ModelLocality::Local;
    }
    return ModelLocality::Unknown;
}

void merge_decl(CapabilityDecl& into, const CapabilityDecl& from) {
    if (from.supports_tools.has_value())          into.supports_tools = from.supports_tools;
    if (from.supports_streaming.has_value())      into.supports_streaming = from.supports_streaming;
    if (from.supports_json_mode.has_value())      into.supports_json_mode = from.supports_json_mode;
    if (from.supports_system_prompt.has_value())  into.supports_system_prompt = from.supports_system_prompt;
    if (from.reasoning_efforts.has_value())       into.reasoning_efforts = from.reasoning_efforts;
    if (!from.locality.empty())                  into.locality = from.locality;
    if (from.cost_per_mtok_in.has_value())        into.cost_per_mtok_in = from.cost_per_mtok_in;
    if (from.cost_per_mtok_out.has_value())       into.cost_per_mtok_out = from.cost_per_mtok_out;
    if (from.rpm.has_value())                     into.rpm = from.rpm;
    if (from.logit_contrast.has_value())          into.logit_contrast = from.logit_contrast;
    if (from.zdr_compliant.has_value())           into.zdr_compliant = from.zdr_compliant;
    if (from.kv_cache_divergence_class.has_value()) {
        into.kv_cache_divergence_class = from.kv_cache_divergence_class;
    }
    if (from.thinking_mask_policy.has_value()) {
        into.thinking_mask_policy = from.thinking_mask_policy;
    }
    if (from.embedding_bridge_tier.has_value()) {
        into.embedding_bridge_tier = from.embedding_bridge_tier;
    }
}

/* Reasoning options are a known fact only when declared: an explicit list, or
 * supports_reasoning_effort=false (there are none). "Supports it but never
 * published the options" stays unknown. */
std::optional<std::vector<std::string>> reasoning_for(const ProviderSpec& spec,
                                                     const CapabilityDecl& merged) {
    if (merged.reasoning_efforts.has_value()) return merged.reasoning_efforts;
    const CapabilityRecord record = capability_record(spec);
    if (!record.reasoning_declared) return std::nullopt;
    if (!record.supports_reasoning_effort) return std::vector<std::string>{};
    if (!record.allowed_reasoning_efforts.empty()) return record.allowed_reasoning_efforts;
    return std::nullopt;
}

ModelCapabilities build_row(const ProviderSpec& spec, const std::string& model) {
    ModelCapabilities row;
    row.provider = spec.name;
    row.model    = model;

    CapabilityDecl merged = spec.caps;
    const auto      override_it = spec.model_caps.find(model);
    if (override_it != spec.model_caps.end()) merge_decl(merged, override_it->second);
    /* Probe results fill only what was left undeclared: a declaration is a
     * claim the operator made, a probe is a measurement of a gap. */
    const auto probe_it = spec.model_probes.find(model);
    if (probe_it != spec.model_probes.end()) {
        const CapabilityDecl& probed = probe_it->second;
        const auto fill = [](std::optional<bool>& into, const std::optional<bool>& from) {
            if (!into.has_value() && from.has_value()) into = from;
        };
        fill(merged.supports_tools, probed.supports_tools);
        fill(merged.supports_streaming, probed.supports_streaming);
        fill(merged.supports_json_mode, probed.supports_json_mode);
        fill(merged.supports_system_prompt, probed.supports_system_prompt);
    }

    /* Evidence is provider-wide first, then overridden per model. */
    const auto wide = spec.model_evidence.find("");
    if (wide != spec.model_evidence.end()) row.evidence = wide->second;
    const auto evidence_it = spec.model_evidence.find(model);
    if (evidence_it != spec.model_evidence.end()) {
        for (const auto& [capability, token] : evidence_it->second) {
            row.evidence[capability] = token;
        }
    }

    uint64_t window = 0;
    const auto window_it = spec.model_windows.find(model);
    if (window_it != spec.model_windows.end()) window = window_it->second;
    if (window == 0) window = spec.context_window_tokens;
    if (window != 0) row.context_window = window;

    row.supports_tools        = merged.supports_tools;
    row.supports_streaming    = merged.supports_streaming;
    row.supports_json_mode    = merged.supports_json_mode;
    row.supports_system_prompt = merged.supports_system_prompt;
    row.reasoning_efforts     = reasoning_for(spec, merged);
    row.locality              = classify_locality(spec, merged.locality);
    row.cost_per_mtok_in      = merged.cost_per_mtok_in;
    row.cost_per_mtok_out     = merged.cost_per_mtok_out;
    row.rpm                   = merged.rpm;
    row.logit_contrast        = merged.logit_contrast;
    row.zdr_compliant         = merged.zdr_compliant;
    row.kv_cache_divergence_class = merged.kv_cache_divergence_class;
    if (!row.kv_cache_divergence_class.has_value()) {
        const auto detected = kv_cache_divergence_for_quant(model);
        if (detected != KvCacheDivergenceClass::Unknown) {
            row.kv_cache_divergence_class = detected;
        }
    }
    row.thinking_mask_policy  = merged.thinking_mask_policy;
    row.embedding_bridge_tier = merged.embedding_bridge_tier;
    return row;
}

std::string normalized_capability(std::string_view capability) {
    std::string c = lower_ascii(capability);
    while (!c.empty() && (c.front() == ' ' || c.front() == '\t')) c.erase(c.begin());
    while (!c.empty() && (c.back() == ' ' || c.back() == '\t')) c.pop_back();
    if (c == "tool" || c == "tools" || c == "supports_tools" ||
        c == "function_calling" || c == "tool_calling") {
        return "tools";
    }
    if (c == "stream" || c == "streaming" || c == "supports_streaming") return "streaming";
    if (c == "json" || c == "json_mode" || c == "supports_json_mode" ||
        c == "structured_output") {
        return "json_mode";
    }
    if (c == "system" || c == "system_prompt" || c == "supports_system_prompt") {
        return "system_prompt";
    }
    return c;
}

std::string join_strings(const std::vector<std::string>& values) {
    std::string out;
    for (const std::string& value : values) {
        if (!out.empty()) out += ',';
        out += value;
    }
    return out;
}

/* Canonical deterministic JSON for one ModelCapabilities row. Shared by
 * CapabilityMatrix::to_json() and the WAL mirror so the byte shape is one
 * definition, never two drifting serializers. */
std::string model_capabilities_json(const ModelCapabilities& caps) {
    std::ostringstream out;
    out << "{\"provider\":\"" << json_escape(caps.provider)
        << "\",\"model\":\"" << json_escape(caps.model) << "\",";
    out << "\"context_window\":";
    if (caps.context_window.has_value()) out << *caps.context_window; else out << "null";
    const auto emit_bool = [&out](const char* name, const std::optional<bool>& value) {
        out << ",\"" << name << "\":";
        if (!value.has_value()) out << "null";
        else out << (*value ? "true" : "false");
    };
    emit_bool("supports_tools", caps.supports_tools);
    emit_bool("supports_streaming", caps.supports_streaming);
    emit_bool("supports_json_mode", caps.supports_json_mode);
    emit_bool("supports_system_prompt", caps.supports_system_prompt);
    out << ",\"reasoning_efforts\":";
    if (!caps.reasoning_efforts.has_value()) {
        out << "null";
    } else {
        out << '[';
        for (std::size_t i = 0; i < caps.reasoning_efforts->size(); ++i) {
            if (i != 0) out << ',';
            out << '"' << json_escape((*caps.reasoning_efforts)[i]) << '"';
        }
        out << ']';
    }
    out << ",\"locality\":\"" << model_locality_name(caps.locality) << '"';
    const auto emit_number = [&out](const char* name, const std::optional<double>& value) {
        out << ",\"" << name << "\":";
        if (value.has_value()) out << format_double(*value); else out << "null";
    };
    emit_number("cost_per_mtok_in", caps.cost_per_mtok_in);
    emit_number("cost_per_mtok_out", caps.cost_per_mtok_out);
    out << ",\"rpm\":";
    if (caps.rpm.has_value()) out << *caps.rpm; else out << "null";
    emit_bool("logit_contrast", caps.logit_contrast);
    emit_bool("zdr_compliant", caps.zdr_compliant);
    out << ",\"kv_cache_divergence_class\":";
    if (caps.kv_cache_divergence_class.has_value()) {
        out << '"' << kv_cache_divergence_class_name(*caps.kv_cache_divergence_class) << '"';
    } else {
        out << "null";
    }
    out << ",\"thinking_mask_policy\":";
    if (caps.thinking_mask_policy.has_value()) {
        out << '"' << thinking_mask_policy_name(*caps.thinking_mask_policy) << '"';
    } else {
        out << "null";
    }
    out << ",\"embedding_bridge_tier\":";
    if (caps.embedding_bridge_tier.has_value()) {
        out << '"' << embedding_bridge_tier_name(*caps.embedding_bridge_tier) << '"';
    } else {
        out << "null";
    }
    out << ",\"unknown\":[";
    const std::vector<std::string> unknown = caps.unknown_capabilities();
    for (std::size_t i = 0; i < unknown.size(); ++i) {
        if (i != 0) out << ',';
        out << '"' << json_escape(unknown[i]) << '"';
    }
    out << "],\"evidence\":{";
    bool first_evidence = true;
    for (const auto& [capability, token] : caps.evidence) {
        if (!first_evidence) out << ',';
        first_evidence = false;
        out << '"' << json_escape(capability) << "\":\"" << json_escape(token) << '"';
    }
    out << "}}";
    return out.str();
}

} // namespace

std::string ModelCapabilities::state(std::string_view capability) const {
    const std::string cap = normalized_capability(capability);
    /* An inconclusive probe is typed absence with its reason, never "false". */
    const auto evidence_state = [this](const std::string& name) -> std::string {
        const auto it = evidence.find(name);
        if (it != evidence.end() && it->second.rfind("NODATA:", 0) == 0) return it->second;
        return "NODATA:capability-unknown:" + name;
    };
    const auto bool_state = [this, &evidence_state](const std::optional<bool>& value,
                                                    const std::string& name) {
        if (!value.has_value()) return evidence_state(name);
        return *value ? std::string("true") : std::string("false");
    };
    if (cap == "tools")          return bool_state(supports_tools, "tools");
    if (cap == "streaming")      return bool_state(supports_streaming, "streaming");
    if (cap == "json_mode")      return bool_state(supports_json_mode, "json_mode");
    if (cap == "system_prompt")  return bool_state(supports_system_prompt, "system_prompt");
    if (cap == "context" || cap == "context_window") {
        return context_window.has_value()
                   ? "MODEL:context_window=" + std::to_string(*context_window)
                   : evidence_state("context_window");
    }
    if (cap == "reasoning" || cap == "reasoning_efforts") {
        if (!reasoning_efforts.has_value()) {
            return evidence_state("reasoning_efforts");
        }
        return reasoning_efforts->empty()
                   ? std::string("false")
                   : "MODEL:reasoning_efforts=" + join_strings(*reasoning_efforts);
    }
    if (cap == "locality") {
        return locality == ModelLocality::Unknown
                   ? evidence_state("locality")
                   : std::string(model_locality_name(locality));
    }
    if (cap == "cost_per_mtok_in") {
        return cost_per_mtok_in.has_value()
                   ? "MODEL:cost_per_mtok_in=" + format_double(*cost_per_mtok_in)
                   : evidence_state("cost_per_mtok_in");
    }
    if (cap == "cost_per_mtok_out") {
        return cost_per_mtok_out.has_value()
                   ? "MODEL:cost_per_mtok_out=" + format_double(*cost_per_mtok_out)
                   : evidence_state("cost_per_mtok_out");
    }
    if (cap == "rpm") {
        return rpm.has_value() ? "MODEL:rpm=" + std::to_string(*rpm)
                               : evidence_state("rpm");
    }
    if (cap == "logit_contrast") return bool_state(logit_contrast, "logit_contrast");
    if (cap == "zdr_compliant" || cap == "zdr") return bool_state(zdr_compliant, "zdr_compliant");
    if (cap == "kv_cache_divergence_class") {
        return kv_cache_divergence_class.has_value()
                   ? std::string("MODEL:kv_cache_divergence_class=") +
                         kv_cache_divergence_class_name(*kv_cache_divergence_class)
                   : evidence_state("kv_cache_divergence_class");
    }
    if (cap == "thinking_mask_policy") {
        return thinking_mask_policy.has_value()
                   ? std::string("MODEL:thinking_mask_policy=") +
                         thinking_mask_policy_name(*thinking_mask_policy)
                   : evidence_state("thinking_mask_policy");
    }
    if (cap == "embedding_bridge_tier") {
        return embedding_bridge_tier.has_value()
                   ? std::string("MODEL:embedding_bridge_tier=") +
                         embedding_bridge_tier_name(*embedding_bridge_tier)
                   : evidence_state("embedding_bridge_tier");
    }
    return "NODATA:capability-unknown:" + cap;
}

bool ModelCapabilities::satisfies(std::string_view requirement, std::string* reason) const {
    if (reason != nullptr) reason->clear();
    const std::string req = normalized_capability(requirement);

    const auto refuse = [reason](bool absent, const std::string& name) {
        if (reason != nullptr) {
            *reason = (absent ? "NODATA:capability-absent:"
                              : "NODATA:capability-unknown:") + name;
        }
        return false;
    };

    const auto require_bool = [&](const std::optional<bool>& value,
                                 const std::string& name) {
        if (!value.has_value()) return refuse(false, name);
        if (!*value) return refuse(true, name);
        return true;
    };

    if (req == "tools")         return require_bool(supports_tools, "tools");
    if (req == "streaming")     return require_bool(supports_streaming, "streaming");
    if (req == "json_mode")     return require_bool(supports_json_mode, "json_mode");
    if (req == "system_prompt") return require_bool(supports_system_prompt, "system_prompt");
    if (req == "logit_contrast") return require_bool(logit_contrast, "logit_contrast");
    if (req == "zdr_compliant" || req == "zdr") return require_bool(zdr_compliant, "zdr_compliant");

    if (req == "context" || req == "context_window") {
        return context_window.has_value() ? true : refuse(false, "context_window");
    }
    if (req == "reasoning" || req == "reasoning_efforts") {
        if (!reasoning_efforts.has_value()) return refuse(false, "reasoning_efforts");
        if (reasoning_efforts->empty()) return refuse(true, "reasoning_efforts");
        return true;
    }
    if (req.rfind("reasoning:", 0) == 0) {
        const std::string effort = req.substr(std::string("reasoning:").size());
        if (!reasoning_efforts.has_value()) return refuse(false, "reasoning_efforts");
        for (const std::string& allowed : *reasoning_efforts) {
            if (allowed == effort) return true;
        }
        return refuse(true, "reasoning_efforts:" + effort);
    }
    if (req == "locality:local" || req == "locality:cloud") {
        if (locality == ModelLocality::Unknown) return refuse(false, "locality");
        const std::string want = req.substr(std::string("locality:").size());
        if (model_locality_name(locality) == want) return true;
        return refuse(true, "locality:" + want);
    }

    return refuse(false, req);
}

std::vector<std::string> ModelCapabilities::unknown_capabilities() const {
    static constexpr const char* kNames[] = {
        "context_window", "supports_tools", "supports_streaming",
        "supports_json_mode", "reasoning_efforts", "supports_system_prompt",
        "locality", "cost_per_mtok_in", "cost_per_mtok_out", "rpm",
        "logit_contrast", "zdr_compliant", "kv_cache_divergence_class",
        "thinking_mask_policy", "embedding_bridge_tier",
    };
    std::vector<std::string> out;
    for (const char* name : kNames) {
        if (state(name).rfind("NODATA:", 0) == 0) out.emplace_back(name);
    }
    return out;
}

void CapabilityMatrix::set(ModelCapabilities caps) {
    const std::pair<std::string, std::string> key{caps.provider, caps.model};
    entries_[key] = std::move(caps);
}

const ModelCapabilities* CapabilityMatrix::find(std::string_view provider,
                                                std::string_view model) const {
    const auto it = entries_.find({std::string(provider), std::string(model)});
    return it == entries_.end() ? nullptr : &it->second;
}

std::vector<ModelCapabilities> CapabilityMatrix::entries() const {
    std::vector<ModelCapabilities> out;
    out.reserve(entries_.size());
    for (const auto& [key, caps] : entries_) {
        (void)key;
        out.push_back(caps);
    }
    return out;
}

std::size_t CapabilityMatrix::size() const { return entries_.size(); }
uint64_t CapabilityMatrix::version() const { return version_; }
void CapabilityMatrix::set_version(uint64_t version) { version_ = version; }

std::string CapabilityMatrix::to_json() const {
    std::ostringstream out;
    out << "{\"schema\":\"" << kSchema << "\",\"head\":{\"version\":" << version_
        << ",\"entries\":" << entries_.size() << "},\"models\":[";
    bool first = true;
    for (const auto& [key, caps] : entries_) {
        (void)key;
        if (!first) out << ',';
        first = false;
        out << model_capabilities_json(caps);
    }
    out << "]}";
    return out.str();
}

std::string capability_row_json(const ModelCapabilities& row) {
    return model_capabilities_json(row);
}

std::string capability_wal_key(const ModelCapabilities& row) {
    return cyber::core::sha256_hex(row.provider + "\x1f" + row.model);
}

std::string capability_wal_value_json(const ModelCapabilities& row) {
    const std::string row_json = capability_row_json(row);
    const std::string row_sha = cyber::core::sha256_hex(row_json);
    std::ostringstream out;
    out << "{\"provider\":\"" << json_escape(row.provider)
        << "\",\"model\":\"" << json_escape(row.model)
        << "\",\"matrix_row_sha256\":\"" << row_sha
        << "\",\"row\":" << row_json << '}';
    return out.str();
}

namespace {

/* Parses one matrix row object (the "models" array element / the WAL
 * envelope's "row" object). Returns false when the row identity is missing or
 * malformed. Scalar fields that are absent or typed wrong stay nullopt
 * (typed absence), exactly as the sidecar reader has always behaved. */
bool parse_model_capabilities_row(const JVal& item, ModelCapabilities* out) {
    if (out == nullptr || item.type != JVal::Type::Object) return false;
    const JVal* provider = item.find("provider");
    const JVal* model    = item.find("model");
    if (provider == nullptr || provider->type != JVal::Type::String ||
        model == nullptr || model->type != JVal::Type::String) {
        return false;
    }
    ModelCapabilities row;
    row.provider = provider->str;
    row.model    = model->str;
    uint64_t u64 = 0;
    if (const JVal* value = item.find("context_window");
        value != nullptr && value->type != JVal::Type::Null && json_u64(*value, &u64)) {
        row.context_window = u64;
    }
    const auto read_bool = [&item](const char* name) -> std::optional<bool> {
        const JVal* value = item.find(name);
        if (value == nullptr || value->type != JVal::Type::Bool) return std::nullopt;
        return value->b;
    };
    row.supports_tools         = read_bool("supports_tools");
    row.supports_streaming     = read_bool("supports_streaming");
    row.supports_json_mode     = read_bool("supports_json_mode");
    row.supports_system_prompt = read_bool("supports_system_prompt");
    if (const JVal* efforts = item.find("reasoning_efforts");
        efforts != nullptr && efforts->type == JVal::Type::Array) {
        std::vector<std::string> list;
        for (const JVal& effort : efforts->arr) {
            if (effort.type == JVal::Type::String) list.push_back(effort.str);
        }
        row.reasoning_efforts = std::move(list);
    }
    if (const JVal* locality = item.find("locality");
        locality != nullptr && locality->type == JVal::Type::String) {
        if (locality->str == "local") row.locality = ModelLocality::Local;
        else if (locality->str == "cloud") row.locality = ModelLocality::Cloud;
    }
    double d = 0.0;
    if (const JVal* value = item.find("cost_per_mtok_in");
        value != nullptr && json_double(*value, &d)) {
        row.cost_per_mtok_in = d;
    }
    if (const JVal* value = item.find("cost_per_mtok_out");
        value != nullptr && json_double(*value, &d)) {
        row.cost_per_mtok_out = d;
    }
    if (const JVal* value = item.find("rpm"); value != nullptr && json_u64(*value, &u64)) {
        row.rpm = static_cast<uint32_t>(u64);
    }
    row.logit_contrast = read_bool("logit_contrast");
    row.zdr_compliant  = read_bool("zdr_compliant");
    if (const JVal* value = item.find("kv_cache_divergence_class");
        value != nullptr && value->type == JVal::Type::String) {
        const auto parsed_kv = parse_kv_cache_divergence_class(value->str);
        if (parsed_kv != KvCacheDivergenceClass::Unknown) {
            row.kv_cache_divergence_class = parsed_kv;
        }
    }
    if (const JVal* value = item.find("thinking_mask_policy");
        value != nullptr && value->type == JVal::Type::String) {
        const auto parsed_tm = parse_thinking_mask_policy(value->str);
        if (parsed_tm != ThinkingMaskPolicy::Unknown) {
            row.thinking_mask_policy = parsed_tm;
        }
    }
    if (const JVal* value = item.find("embedding_bridge_tier");
        value != nullptr && value->type == JVal::Type::String) {
        const auto parsed_eb = parse_embedding_bridge_tier(value->str);
        if (parsed_eb != EmbeddingBridgeTier::Unknown) {
            row.embedding_bridge_tier = parsed_eb;
        }
    }
    if (const JVal* evidence = item.find("evidence");
        evidence != nullptr && evidence->type == JVal::Type::Object) {
        for (const auto& [capability, token] : evidence->obj) {
            if (token.type == JVal::Type::String) {
                row.evidence[normalized_capability(capability)] = token.str;
            }
        }
    }
    *out = std::move(row);
    return true;
}

} // namespace

bool CapabilityMatrix::from_json(std::string_view text, std::string* err) {
    if (err) err->clear();
    JVal root;
    JsonReader reader(text);
    if (!reader.parse(root) || root.type != JVal::Type::Object) {
        if (err) *err = "EProtocol:capability-matrix-json";
        return false;
    }
    const JVal* schema = root.find("schema");
    if (schema == nullptr || schema->type != JVal::Type::String ||
        schema->str != kSchema) {
        if (err) *err = "NODATA:capability-matrix-schema-unknown";
        return false;
    }
    const JVal* head = root.find("head");
    uint64_t version = 0;
    if (head == nullptr || head->type != JVal::Type::Object ||
        head->find("version") == nullptr ||
        !json_u64(*head->find("version"), &version)) {
        if (err) *err = "NODATA:capability-matrix-head-absent";
        return false;
    }
    const JVal* models = root.find("models");
    if (models == nullptr || models->type != JVal::Type::Array) {
        if (err) *err = "NODATA:capability-matrix-models-absent";
        return false;
    }

    std::map<std::pair<std::string, std::string>, ModelCapabilities> parsed;
    for (const JVal& item : models->arr) {
        if (item.type != JVal::Type::Object) continue;
        ModelCapabilities row;
        if (!parse_model_capabilities_row(item, &row)) {
            if (err) *err = "EProtocol:capability-matrix-row-invalid";
            return false;
        }
        parsed[{row.provider, row.model}] = std::move(row);
    }

    entries_ = std::move(parsed);
    version_ = version;
    return true;
}

std::string capability_matrix_path(const std::string& control_db_path) {
    const std::filesystem::path dir = std::filesystem::path(control_db_path).parent_path();
    return (dir / "provider_capabilities.json").string();
}

namespace {

/* One provider_capabilities KV row read straight from the companion WAL. The
 * FrontierWalStore KV API is key-addressed; a matrix load must enumerate, so
 * this read-only query is the only place that touches the table directly. */
struct WalCapabilityRow {
    std::string key;
    std::string value_json;
    std::string sha256;
    int64_t     ts_ns = 0;
};

std::string wal_column_text(const cyber::sqlite::Api& api, sqlite3_stmt* st, int col) {
    const unsigned char* p = api.column_text(st, col);
    const int            n = api.column_bytes(st, col);
    if (p == nullptr || n <= 0) return std::string();
    return std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(n));
}

bool read_capability_wal_rows(const std::string& frontier_db_path,
                              std::vector<WalCapabilityRow>* rows,
                              std::string* err) {
    if (rows == nullptr) {
        if (err) *err = "NODATA:capability-wal-rows-null";
        return false;
    }
    rows->clear();
    const auto& api = cyber::sqlite::Api::get();
    sqlite3*    db  = nullptr;
    if (api.open_v2(frontier_db_path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) !=
            SQLITE_OK ||
        db == nullptr) {
        if (db != nullptr) api.close_v2(db);
        if (err) *err = "NODATA:capability-wal-open:" + frontier_db_path;
        return false;
    }
    sqlite3_stmt* st = nullptr;
    const char*   sql =
        "SELECT key, value_json, sha256, updated_ts_ns FROM provider_capabilities "
        "ORDER BY key;";
    if (api.prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK || st == nullptr) {
        /* The companion DB exists but has no provider_capabilities table yet:
         * an empty authority, not an error. */
        api.close_v2(db);
        return true;
    }
    int rc = 0;
    while ((rc = api.step(st)) == SQLITE_ROW) {
        WalCapabilityRow row;
        row.key        = wal_column_text(api, st, 0);
        row.value_json = wal_column_text(api, st, 1);
        row.sha256     = wal_column_text(api, st, 2);
        row.ts_ns      = api.column_int64(st, 3);
        rows->push_back(std::move(row));
    }
    api.finalize(st);
    api.close_v2(db);
    if (rc != SQLITE_DONE) {
        if (err) *err = "NODATA:capability-wal-read";
        return false;
    }
    return true;
}

/* Rebuilds and verifies the live matrix snapshot from the WAL rows. This is
 * the tamper barrier:
 *   - the stored sha256 column must match the value bytes (raw SQL tamper);
 *   - the envelope's matrix_row_sha256 must match the embedded row (a stale
 *     envelope replayed through put_kv is rejected);
 *   - the KV key must be sha256(provider U+001F model) of the embedded row (a
 *     row moved under another provider's key is rejected).
 * Rows older than the newest updated_ts_ns are superseded snapshots (removed
 * models, replayed old rows) and are never returned. A wholesale rollback of
 * every row is not detectable from inside the file: that needs an external
 * monotonic anchor. */
bool decode_capability_wal_rows(
    const std::vector<WalCapabilityRow>& rows,
    std::map<std::pair<std::string, std::string>, ModelCapabilities>* out,
    int64_t* snapshot_ts_ns,
    std::string* err) {
    if (out == nullptr) {
        if (err) *err = "NODATA:capability-wal-output-null";
        return false;
    }
    out->clear();
    int64_t newest = 0;
    for (const WalCapabilityRow& row : rows) {
        if (row.ts_ns > newest) newest = row.ts_ns;
    }
    if (snapshot_ts_ns != nullptr) *snapshot_ts_ns = newest;

    for (const WalCapabilityRow& row : rows) {
        if (row.ts_ns != newest) continue; /* superseded snapshot row */
        if (cyber::core::sha256_hex(row.value_json) != row.sha256) {
            if (err) *err = "RED:provider-capability-wal-sha-mismatch:" + row.key;
            return false;
        }
        JVal root;
        JsonReader reader(row.value_json);
        if (!reader.parse(root) || root.type != JVal::Type::Object) {
            if (err) *err = "RED:provider-capability-wal-envelope:" + row.key;
            return false;
        }
        const JVal* provider = root.find("provider");
        const JVal* model    = root.find("model");
        const JVal* row_sha  = root.find("matrix_row_sha256");
        const JVal* payload  = root.find("row");
        if (provider == nullptr || provider->type != JVal::Type::String ||
            model == nullptr || model->type != JVal::Type::String ||
            row_sha == nullptr || row_sha->type != JVal::Type::String ||
            payload == nullptr || payload->type != JVal::Type::Object) {
            if (err) *err = "RED:provider-capability-wal-envelope:" + row.key;
            return false;
        }
        ModelCapabilities caps;
        if (!parse_model_capabilities_row(*payload, &caps)) {
            if (err) *err = "RED:provider-capability-wal-row-invalid:" + row.key;
            return false;
        }
        if (caps.provider != provider->str || caps.model != model->str) {
            if (err) *err = "RED:provider-capability-wal-identity:" + row.key;
            return false;
        }
        if (capability_wal_key(caps) != row.key) {
            if (err) *err = "RED:provider-capability-wal-key-mismatch:" + row.key;
            return false;
        }
        if (cyber::core::sha256_hex(capability_row_json(caps)) != row_sha->str) {
            if (err) *err = "RED:provider-capability-wal-row-mismatch:" + row.key;
            return false;
        }
        (*out)[{caps.provider, caps.model}] = std::move(caps);
    }
    return true;
}

bool mirror_capability_matrix_to_wal_at(const CapabilityMatrix& matrix,
                                        const std::string& frontier_db_path,
                                        int64_t            ts_ns,
                                        std::string*       err) {
    cyber::storage::FrontierWalStore wal;
    if (!wal.open(frontier_db_path, false, err)) return false;
    if (ts_ns == 0) {
        ts_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count();
    }
    for (const ModelCapabilities& row : matrix.entries()) {
        if (!wal.put_kv("provider_capabilities", capability_wal_key(row),
                        capability_wal_value_json(row), ts_ns, nullptr, err)) {
            return false;
        }
    }
    return true;
}

} // namespace

bool mirror_capability_matrix_to_wal(const CapabilityMatrix& matrix,
                                     const std::string&      frontier_db_path,
                                     int64_t                 now_ns,
                                     std::string*            err) {
    if (err) err->clear();
    if (frontier_db_path.empty()) {
        if (err) *err = "NODATA:capability-wal-path-empty";
        return false;
    }
    return mirror_capability_matrix_to_wal_at(matrix, frontier_db_path, now_ns, err);
}

bool persist_capability_matrix(const CapabilityMatrix& matrix,
                               const std::string&      control_db_path,
                               std::string*            err) {
    return persist_capability_matrix(matrix, control_db_path, CapabilityPersistOptions{},
                                     err);
}

bool persist_capability_matrix(const CapabilityMatrix&         matrix,
                               const std::string&              control_db_path,
                               const CapabilityPersistOptions& options,
                               std::string*                    err) {
    if (err) err->clear();
    const std::string frontier = options.frontier_db_path.empty()
                                    ? cyber::storage::derive_frontier_db_path(control_db_path)
                                    : options.frontier_db_path;
    std::error_code ec;
    {
        const std::filesystem::path frontier_dir =
            std::filesystem::path(frontier).parent_path();
        if (!frontier_dir.empty()) std::filesystem::create_directories(frontier_dir, ec);
    }

    /* Law 7: the WAL is the authority. Write it FIRST; a failure is a typed
     * persistence failure and the JSON view is never written. A monotonic
     * snapshot stamp keeps a later snapshot strictly newer than every row it
     * supersedes, so removed models never merge into the live snapshot. */
    int64_t ts_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count();
    if (std::filesystem::exists(frontier, ec)) {
        std::vector<WalCapabilityRow> existing;
        std::string                  read_err;
        if (!read_capability_wal_rows(frontier, &existing, &read_err)) {
            if (err) *err = read_err.empty() ? "NODATA:capability-wal-read" : read_err;
            return false;
        }
        for (const WalCapabilityRow& row : existing) {
            if (row.ts_ns >= ts_ns) ts_ns = row.ts_ns + 1;
        }
    }
    if (!mirror_capability_matrix_to_wal_at(matrix, frontier, ts_ns, err)) {
        if (err && err->empty()) *err = "EIO:capability-matrix-wal-mirror";
        return false;
    }

    /* Readback: a partially applied mirror is never reported as persisted. */
    std::vector<WalCapabilityRow> readback;
    std::string                  back_err;
    if (!read_capability_wal_rows(frontier, &readback, &back_err)) {
        if (err) *err = back_err.empty() ? "EIO:capability-matrix-wal-readback" : back_err;
        return false;
    }
    std::map<std::pair<std::string, std::string>, ModelCapabilities> live;
    int64_t                                                        live_ts = 0;
    if (!decode_capability_wal_rows(readback, &live, &live_ts, err)) return false;
    if (live_ts != ts_ns || live.size() != matrix.size()) {
        if (err) *err = "RED:provider-capability-wal-readback-mismatch";
        return false;
    }
    for (const ModelCapabilities& row : matrix.entries()) {
        const auto it = live.find({row.provider, row.model});
        if (it == live.end() ||
            capability_row_json(it->second) != capability_row_json(row)) {
            if (err) *err = "RED:provider-capability-wal-readback-mismatch";
            return false;
        }
    }

    if (options.wal_authoritative) return true;

    /* Legacy JSON view (read-only for new readers). */
    const std::string path = capability_matrix_path(control_db_path);
    const std::filesystem::path dir = std::filesystem::path(path).parent_path();
    if (!dir.empty()) std::filesystem::create_directories(dir, ec);
    std::ofstream out(path, std::ios::trunc);
    if (!out.is_open()) {
        if (err) *err = "EIO:capability-matrix-open:" + path;
        return false;
    }
    out << matrix.to_json() << '\n';
    if (!out.good()) {
        if (err) *err = "EIO:capability-matrix-write:" + path;
        return false;
    }
    return true;
}

namespace {

bool read_capability_sidecar(const std::string& control_db_path,
                             CapabilityMatrix*  out,
                             std::string*       err) {
    const std::string path = capability_matrix_path(control_db_path);
    std::ifstream     in(path);
    if (!in.is_open()) {
        if (err) *err = "NODATA:capability-matrix-missing:" + path;
        return false;
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return out->from_json(buffer.str(), err);
}

/* The JSON view is never an authority: its head version is accepted only when
 * its rows are exactly the WAL's live rows. Any divergence keeps the WAL
 * content and reports version 1. */
uint64_t consistent_sidecar_version(
    const std::string& control_db_path,
    const std::map<std::pair<std::string, std::string>, ModelCapabilities>& wal_rows) {
    CapabilityMatrix sidecar;
    if (!read_capability_sidecar(control_db_path, &sidecar, nullptr)) return 1;
    if (sidecar.size() != wal_rows.size()) return 1;
    for (const ModelCapabilities& row : sidecar.entries()) {
        const auto it = wal_rows.find({row.provider, row.model});
        if (it == wal_rows.end()) return 1;
        if (capability_row_json(it->second) != capability_row_json(row)) return 1;
    }
    return sidecar.version();
}

} // namespace

bool load_capability_matrix(const std::string& control_db_path,
                            CapabilityMatrix*  out,
                            std::string*       err) {
    if (err) err->clear();
    if (out == nullptr) {
        if (err) *err = "NODATA:capability-matrix-output-null";
        return false;
    }
    const std::string frontier = cyber::storage::derive_frontier_db_path(control_db_path);
    std::error_code   ec;
    if (std::filesystem::exists(frontier, ec)) {
        std::vector<WalCapabilityRow> rows;
        std::string                  read_err;
        if (!read_capability_wal_rows(frontier, &rows, &read_err)) {
            if (err) *err = read_err.empty() ? "NODATA:capability-wal-read" : read_err;
            return false;
        }
        if (!rows.empty()) {
            /* The WAL is the authority. A verification failure is returned as
             * a typed RED: error; it never falls back to the JSON view. */
            std::map<std::pair<std::string, std::string>, ModelCapabilities> live;
            int64_t                                                        live_ts = 0;
            if (!decode_capability_wal_rows(rows, &live, &live_ts, err)) return false;
            CapabilityMatrix matrix;
            matrix.set_version(consistent_sidecar_version(control_db_path, live));
            for (auto& [key, row] : live) {
                (void)key;
                matrix.set(std::move(row));
            }
            *out = std::move(matrix);
            return true;
        }
    }
    /* No WAL rows: the JSON view is a legacy migrated import. */
    return read_capability_sidecar(control_db_path, out, err);
}

/* --------------------------------------------------------- registry --- */

bool ProviderRegistry::load(const std::string&         path,
                            std::string*               err,
                            cyber::ctxm::LimitRegistry* limits,
                            const std::string&         limits_path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        if (err) *err = "NODATA:providers-config-missing:" + path;
        return false;
    }

    std::vector<ProviderSpec>      parsed;
    std::vector<CapabilityRecord>  parsed_caps;
    bool in_provider = false;
    bool in_routing  = false;
    bool probe_capabilities = false;
    std::string default_provider;
    std::string raw_line;
    while (std::getline(file, raw_line)) {
        const std::string line = trim_ascii(strip_toml_comment(raw_line));
        if (line.empty()) continue;
        if (line == "[[provider]]" || line == "[[providers]]") {
            parsed.push_back(ProviderSpec{});
            parsed_caps.push_back(CapabilityRecord{});
            in_provider = true;
            in_routing  = false;
            continue;
        }
        if (line.front() == '[') {
            /* Section header: no nested provider tables. A non-provider
             * section ends the previous provider table (TOML semantics). */
            in_routing  = line == "[routing]";
            in_provider = false;
            continue;
        }
        if (!in_provider) {
            /* [routing] is the only non-provider section read here: the
             * default provider preference and the capability probe switch.
             * Everything else is another plane's. */
            if (in_routing) {
                const size_t eq = line.find('=');
                if (eq != std::string::npos) {
                    const std::string key = trim_ascii(line.substr(0, eq));
                    const std::string value = trim_ascii(line.substr(eq + 1));
                    if (key == "probe_capabilities") {
                        parse_bool(value, &probe_capabilities);
                    } else if (key == "default_provider") {
                        default_provider = parse_toml_string(value);
                        if (lower_ascii(default_provider) == "auto") default_provider.clear();
                    }
                }
            }
            continue;
        }

        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = trim_ascii(line.substr(0, eq));
        const std::string value = trim_ascii(line.substr(eq + 1));
        ProviderSpec& spec = parsed.back();

        /* New capability surface (matrix): provider-wide keys and per-model
         * overrides. Absent keys stay absent. */
        if (apply_model_capability_decl(spec, key, value)) continue;
        if (apply_capability_decl(spec.caps, key, value)) continue;

        if (key == "name") {
            spec.name = parse_toml_string(value);
        } else if (key == "kind") {
            spec.kind = parse_toml_string(value);
        } else if (key == "base_url") {
            spec.base_url = parse_toml_string(value);
        } else if (key == "api_key_env") {
            spec.api_key_env = parse_toml_string(value);
        } else if (key == "model_ids") {
            spec.model_ids = parse_toml_string_array(value);
        } else if (key == "context_window_tokens") {
            parse_u64(value, &spec.context_window_tokens);
        } else if (key == "priority") {
            parse_int(value, &spec.priority);
        } else if (key == "enabled") {
            parse_bool(value, &spec.enabled);
        } else if (key == "free_only") {
            parse_bool(value, &spec.free_only);
        } else if (key == "expires_iso8601") {
            spec.expires_iso8601 = parse_toml_string(value);
        } else if (key == "supports_reasoning_effort") {
            parse_bool(value, &parsed_caps.back().supports_reasoning_effort);
            parsed_caps.back().reasoning_declared = true;
        } else if (key == "allowed_reasoning_efforts") {
            parsed_caps.back().allowed_reasoning_efforts = parse_toml_string_array(value);
        } else if (key == "default_reasoning_effort") {
            parsed_caps.back().default_reasoning_effort = parse_toml_string(value);
        } else if (key == "temperature_fixed") {
            double fixed = 0.0;
            if (parse_double(value, &fixed)) {
                parsed_caps.back().temperature_fixed_set = true;
                parsed_caps.back().temperature_fixed     = fixed;
            }
        } else if (key == "dialect") {
            parsed_caps.back().dialect = parse_dialect(value);
        } else if (key.rfind("model_windows.", 0) == 0) {
            uint64_t window = 0;
            if (parse_u64(value, &window) && window != 0) {
                spec.model_windows[unquote_key(key.substr(14))] = window;
            }
        } else if (key == "model_windows") {
            for (const auto& [model, window] : parse_toml_inline_u64_table(value)) {
                spec.model_windows[model] = window;
            }
        } else if (key.rfind("headers.", 0) == 0) {
            spec.headers[unquote_key(key.substr(8))] = parse_toml_string(value);
        } else if (key == "headers") {
            const std::string v = trim_ascii(value);
            if (v.size() >= 2 && v.front() == '{' && v.back() == '}') {
                for (const std::string& part : split_top_level(v.substr(1, v.size() - 2), ',')) {
                    const size_t peq = part.find('=');
                    if (peq == std::string::npos) continue;
                    const std::string hk = unquote_key(trim_ascii(part.substr(0, peq)));
                    spec.headers[hk] = parse_toml_string(part.substr(peq + 1));
                }
            }
        }
    }

    for (size_t i = 0; i < parsed.size(); ++i) {
        if (parsed[i].name.empty()) {
            if (err) *err = "NODATA:providers-config-invalid:missing-name";
            return false;
        }
        store_capability_record(parsed[i], parsed_caps[i]);
    }

    providers_ = std::move(parsed);
    unavailable_.clear();
    for (ProviderSpec& spec : providers_) {
        if (is_retired_subq_spec(spec)) {
            spec.enabled = false;
            unavailable_[spec.name] = "NODATA:provider-retired:subq";
        }
    }
    probe_capabilities_ = probe_capabilities;
    default_provider_   = default_provider;
    limits_ = limits;
    limits_path_ = limits_path;
    last_requested_.clear();
    last_selected_.clear();
    last_reason_.clear();
    last_skipped_.clear();

    if (limits != nullptr) {
        for (const ProviderSpec& spec : providers_) {
            /* Per-model windows declared in the config are registered first:
             * they are more specific than the provider-wide value below. */
            for (const auto& [model, window] : spec.model_windows) {
                if (window == 0) continue;
                std::string ignored;
                limits->apply_discovered_window(spec.name, model, window, &ignored);
            }
            if (spec.context_window_tokens == 0) continue;
            if (spec.model_ids.empty()) {
                std::string ignored;
                limits->apply_discovered_window(spec.name, "", spec.context_window_tokens, &ignored);
            } else {
                for (const std::string& model : spec.model_ids) {
                    if (spec.model_windows.find(model) != spec.model_windows.end()) continue;
                    std::string ignored;
                    limits->apply_discovered_window(spec.name, model,
                                                    spec.context_window_tokens, &ignored);
                }
            }
        }
    }
    return true;
}

bool ProviderRegistry::load(const std::string&           path,
                            std::string*                 err,
                            cyber::ctxm::LimitRegistry*  limits,
                            const std::string&           limits_path,
                            const HttpClient&            http,
                            std::vector<WindowDiscovery>* report) {
    if (!load(path, err, limits, limits_path)) return false;
    return discover_all(http, err, report);
}

bool ProviderRegistry::discover_all(const HttpClient&            http,
                                    std::string*                 err,
                                    std::vector<WindowDiscovery>* report) {
    if (err) err->clear();
    if (!http) {
        if (err) *err = "NODATA:http-client-missing";
        return false;
    }

    bool        all_ok  = true;
    std::string last_err;
    for (ProviderSpec& spec : providers_) {
        if (!spec.enabled) continue;

        std::string                 discovery_err;
        std::vector<DiscoveredModel> models;
        if (!discover_models(spec, http, &discovery_err, &models)) {
            all_ok   = false;
            last_err = discovery_err.empty() ? "EHttp:models" : discovery_err;
            if (report) report->push_back(WindowDiscovery{spec.name, {}, 0, last_err});
            continue;
        }

        /* free_only may leave a typed note even on success; it is not a
         * window failure (models are still kept). */
        if (report && !discovery_err.empty()) {
            report->push_back(WindowDiscovery{spec.name, {}, 0, discovery_err});
        }

        /* Static per-model windows are kept until a live value replaces them. */
        const std::map<std::string, uint64_t> declared_windows = spec.model_windows;
        uint64_t widest         = 0;
        uint64_t loaded_window  = 0;
        std::string loaded_model;
        for (const DiscoveredModel& model : models) {
            WindowDiscovery row;
            row.provider = spec.name;
            row.model    = model.id;
            uint64_t window = model.window_tokens;
            std::string source = model.window_source;
            if (window == 0) {
                /* No live window: fall back to the declared one, if any. */
                const auto declared = declared_windows.find(model.id);
                if (declared != declared_windows.end() && declared->second != 0) {
                    window = declared->second;
                    source = "config:model_windows";
                }
            }
            if (window == 0) {
                row.status = "NODATA:window-unknown";
            } else {
                widest = std::max(widest, window);
                /* A resident model's LOADED window is the only one a request
                 * can use right now. It outranks the model maximum for the
                 * provider-wide value; per-model rows keep their own value. */
                if (model.loaded || source == "models:loaded_context_length") {
                    if (window >= loaded_window) {
                        loaded_window = window;
                        loaded_model  = model.id;
                    }
                }
                spec.model_windows[model.id] = window;
                row.window_tokens = window;
                row.status        = source.rfind("config:", 0) == 0 ? source : "MODEL:" + source;
                if (limits_ != nullptr) {
                    std::string apply_err;
                    if (!limits_->apply_discovered_window(spec.name, model.id,
                                                          window, &apply_err)) {
                        row.status = apply_err.empty() ? "NODATA:window-rejected" : apply_err;
                    }
                }
            }
            if (report) report->push_back(std::move(row));
        }
        /* The loaded window wins when there is one; otherwise the provider can
         * serve anything its widest detected model can. With no live window
         * the declared provider-wide value stays authoritative. */
        if (!models.empty()) spec.loaded_model = loaded_model;
        if (loaded_window > 0) {
            spec.context_window_tokens = loaded_window;
        } else if (widest > 0) {
            spec.context_window_tokens = widest;
        }
    }
    if (!all_ok && err) *err = last_err;
    return all_ok;
}

bool ProviderRegistry::discover_local_models(const HttpClient&            http,
                                             std::string*                 err,
                                             std::vector<WindowDiscovery>* report) {
    if (err) err->clear();
    if (!http) {
        if (err) *err = "NODATA:http-client-missing";
        return false;
    }

    bool        all_ok = true;
    std::string last_err;
    for (ProviderSpec& spec : providers_) {
        if (!spec.enabled || spec.name != "cyber_llama") continue;
        if (!spec.model_ids.empty() && spec.context_window_tokens > 0) continue;

        std::string                 discovery_err;
        std::vector<DiscoveredModel> models;
        if (!discover_models(spec, http, &discovery_err, &models)) {
            all_ok   = false;
            last_err = discovery_err.empty() ? "EHttp:models" : discovery_err;
            if (report) report->push_back(WindowDiscovery{spec.name, {}, 0, last_err});
            continue;
        }

        uint64_t    widest = 0;
        std::string loaded_model;
        for (const DiscoveredModel& model : models) {
            uint64_t window = 0;
            const auto it = spec.model_windows.find(model.id);
            if (it != spec.model_windows.end()) window = it->second;
            if (report) {
                WindowDiscovery row;
                row.provider = spec.name;
                row.model    = model.id;
                row.window_tokens = window;
                row.status = window == 0
                                 ? std::string("NODATA:window-unknown")
                                 : "MODEL:" + (model.window_source.empty()
                                                   ? std::string("models:window")
                                                   : model.window_source);
                report->push_back(std::move(row));
            }
            if (window == 0) continue;
            if (window > widest) {
                widest       = window;
                loaded_model = model.id;
            }
            if (limits_ != nullptr) {
                std::string apply_err;
                (void)limits_->apply_discovered_window(spec.name, model.id, window,
                                                       &apply_err);
            }
        }
        if (widest > 0) {
            spec.context_window_tokens = widest;
            spec.loaded_model          = loaded_model;
            if (limits_ != nullptr) {
                std::string apply_err;
                (void)limits_->apply_discovered_window(spec.name, loaded_model, widest,
                                                       &apply_err);
            }
        }
    }
    if (!all_ok && err) *err = last_err;
    return all_ok;
}

/* ------------------------------------------------ capability probing --- */

namespace {

/* OpenAI-compatible chat endpoint derived from base_url. Native discovery
 * paths (/api/v0/models) are model-list only; chat is always the compatible
 * surface. */
std::string probe_chat_url(const ProviderSpec& spec) {
    std::string url = spec.base_url;
    while (!url.empty() && url.back() == '/') url.pop_back();
    if (ends_with(url, "/chat/completions")) return url;
    if (ends_with(url, "/models")) {
        url.resize(url.size() - std::string_view("/models").size());
    }
    if (ends_with(url, "/api/v0")) {
        url.resize(url.size() - std::string_view("/api/v0").size());
        url += "/v1";
    }
    return url + "/chat/completions";
}

std::map<std::string, std::string> probe_headers(const ProviderSpec& spec) {
    std::map<std::string, std::string> headers = spec.headers;
    headers["Content-Type"] = "application/json";
    const std::string auth = auth_header(spec);
    if (!auth.empty()) {
        constexpr std::string_view prefix = "Authorization: ";
        headers["Authorization"] = auth.rfind(prefix, 0) == 0
                                       ? auth.substr(prefix.size())
                                       : auth;
    }
    return headers;
}

/* The smallest legal request that isolates ONE capability: one user turn,
 * max_tokens=1, plus exactly the field under test. */
std::string probe_body(const std::string& model, const std::string& capability) {
    std::ostringstream out;
    out << "{\"model\":\"" << json_escape(model) << "\",\"messages\":[";
    if (capability == "system_prompt") {
        out << "{\"role\":\"system\",\"content\":\"capability probe\"},";
    }
    out << "{\"role\":\"user\",\"content\":\"ping\"}],\"max_tokens\":1";
    if (capability == "tools") {
        out << ",\"tools\":[{\"type\":\"function\",\"function\":{\"name\":\"probe_ping\","
               "\"description\":\"Probe\",\"parameters\":{\"type\":\"object\","
               "\"properties\":{}}}}],\"tool_choice\":\"auto\"";
    } else if (capability == "json_mode") {
        out << ",\"response_format\":{\"type\":\"json_object\"}";
    } else if (capability == "streaming") {
        out << ",\"stream\":true";
    }
    out << '}';
    return out.str();
}

std::string short_token(std::string_view raw) {
    std::string out;
    for (const unsigned char c : raw) {
        if (std::isalnum(c)) {
            out.push_back(static_cast<char>(std::tolower(c)));
        } else if (c == '-' || c == '_' || c == '.') {
            out.push_back(static_cast<char>(c));
        } else if (!out.empty() && out.back() != '-') {
            out.push_back('-');
        }
        if (out.size() >= 48) break;
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out;
}

/* Best structured error code in the body: error.code, error.type,
 * error.message, then a top-level message. Empty when none was published. */
std::string probe_error_code(const std::string& body) {
    JVal root;
    JsonReader reader(body);
    if (!reader.parse(root)) return {};
    const JVal* error = root.find("error");
    if (error != nullptr) {
        for (const char* field : {"code", "type", "message"}) {
            const JVal* value = error->find(field);
            if (value != nullptr && value->type == JVal::Type::String &&
                !value->str.empty()) {
                return short_token(value->str);
            }
        }
    }
    const JVal* message = root.find("message");
    if (message != nullptr && message->type == JVal::Type::String) {
        return short_token(message->str);
    }
    return {};
}

/* True only when the body is a rejection OF THE PROBE FIELD (or an explicit
 * unsupported statement that is not about the model or the key). A generic
 * 400 is ambiguous and stays inconclusive. */
bool body_rejects_capability(const std::string& body, const std::string& capability) {
    const std::string lower = lower_ascii(body);
    if (lower.find("api key") != std::string::npos ||
        lower.find("authentication") != std::string::npos ||
        lower.find("unauthorized") != std::string::npos) {
        return false;
    }
    std::vector<const char*> markers;
    if (capability == "tools")              markers = {"tool", "function"};
    else if (capability == "json_mode")     markers = {"response_format", "json"};
    else if (capability == "system_prompt") markers = {"system"};
    else if (capability == "streaming")     markers = {"stream"};
    for (const char* marker : markers) {
        if (lower.find(marker) != std::string::npos) return true;
    }
    const bool explicit_unsupported =
        lower.find("not support") != std::string::npos ||
        lower.find("unsupported") != std::string::npos ||
        lower.find("unrecognized") != std::string::npos ||
        lower.find("not allowed") != std::string::npos;
    if (!explicit_unsupported) return false;
    /* "model not supported" is about the model, not the capability. */
    if (lower.find("model") != std::string::npos) return false;
    return true;
}

struct ProbeOutcome {
    bool        conclusive = false; /* a supported/unsupported verdict */
    bool        supported  = false;
    std::string evidence;
};

ProbeOutcome classify_probe(const ProviderSpec& spec, const std::string& capability,
                            int status, const std::string& body) {
    const std::string dialect = dialect_family_name(provider_dialect(spec));
    const std::string code    = probe_error_code(body);
    const std::string detail  = (code.empty() ? "" : ":" + code) + ":dialect=" + dialect;
    const std::string http   = "http-" + std::to_string(status);

    if (status >= 200 && status < 300) {
        return {true, true, http + detail};
    }
    const auto inconclusive = [&](const char* reason) {
        return ProbeOutcome{false, false,
                            std::string("NODATA:probe-inconclusive:") + reason +
                                ":" + http + detail};
    };
    if (status == 401 || status == 403) return inconclusive("auth");
    if (status == 429)                 return inconclusive("rate-limit");
    if (status == 408)                 return inconclusive("timeout");
    if (status == 0)                   return inconclusive("transport-or-timeout");
    if (status >= 500)                 return inconclusive("server-error");
    if (status == 404)                 return inconclusive("endpoint-or-model-absent");
    if ((status == 400 || status == 422) && body_rejects_capability(body, capability)) {
        return {true, false, http + detail};
    }
    return inconclusive("ambiguous-rejection");
}

/* One measured capability of one model. */
struct ProbeRowResult {
    std::string capability;
    std::string state;     /* supported | unsupported | inconclusive */
    std::string evidence;
    int         status = 0;
};

/* Runs the bounded probe set. only_provider empty means every provider.
 * Returns false only when nothing could be attempted (disabled/missing
 * transport/unknown target/budget). Sets err accordingly. */
bool run_capability_probes(std::vector<ProviderSpec>&       providers,
                           const std::string&               only_provider,
                           const std::string&               only_model,
                           const ProbeTransport&            transport,
                           const CapabilityProbeOptions&    options,
                           bool                             enabled,
                           std::vector<CapabilityProbe>*     report,
                           std::string*                     err) {
    if (err) err->clear();
    if (!enabled) {
        if (err) *err = "NODATA:probe-disabled";
        return false;
    }
    if (!transport) {
        if (err) *err = "NODATA:probe-transport-missing";
        return false;
    }
    if (!only_provider.empty() && only_model.empty()) {
        /* A provider-wide probe still needs a concrete model id to call. */
    }

    const std::size_t budget = std::min<std::size_t>(options.max_requests, 64);
    std::size_t requests = 0;
    bool        ran      = false;
    bool        targeted = false;
    bool        model_seen = only_model.empty();
    static constexpr const char* kCapabilities[] = {
        "tools", "json_mode", "system_prompt", "streaming",
    };

    for (ProviderSpec& spec : providers) {
        if (!only_provider.empty() && spec.name != only_provider) continue;
        targeted = true;

        std::string stop_reason;
        for (const std::string& model : spec.model_ids) {
            if (!only_model.empty() && model != only_model) continue;
            model_seen = true;
            for (const char* capability : kCapabilities) {
                if (!stop_reason.empty()) break;
                const ModelCapabilities row = build_row(spec, model);
                const std::string state = row.state(capability);
                /* Only unknowns are probed, and an existing evidence token
                 * (including an inconclusive one) is not repeated: a probe is
                 * bounded, not a retry loop. */
                if (state.rfind("NODATA:", 0) != 0) continue;
                if (row.evidence.find(capability) != row.evidence.end()) continue;
                if (requests >= budget) {
                    stop_reason = "budget";
                    break;
                }
                ProbeRequest request;
                request.url  = probe_chat_url(spec);
                request.headers = probe_headers(spec);
                request.body = probe_body(model, capability);
                request.abort_after_headers = std::string(capability) == "streaming";

                HttpResponse response;
                try {
                    response = transport(request);
                } catch (...) {
                    response = HttpResponse{};
                    response.status = 0;
                }
                ++requests;
                ran = true;

                const ProbeOutcome outcome =
                    classify_probe(spec, capability, response.status, response.body);
                ProbeRowResult result;
                result.capability = capability;
                result.status     = response.status;
                result.evidence   = outcome.evidence;
                result.state      = outcome.conclusive
                                        ? (outcome.supported ? "supported" : "unsupported")
                                        : "inconclusive";

                spec.model_evidence[model][capability] = outcome.evidence;
                if (outcome.conclusive) {
                    CapabilityDecl& probed = spec.model_probes[model];
                    if (std::string(capability) == "tools") {
                        probed.supports_tools = outcome.supported;
                    } else if (std::string(capability) == "json_mode") {
                        probed.supports_json_mode = outcome.supported;
                    } else if (std::string(capability) == "system_prompt") {
                        probed.supports_system_prompt = outcome.supported;
                    } else if (std::string(capability) == "streaming") {
                        probed.supports_streaming = outcome.supported;
                    }
                }
                if (report != nullptr) {
                    report->push_back(CapabilityProbe{spec.name, model, capability,
                                                      result.state, result.evidence});
                }
                /* Safety circuit: auth, rate-limit and transport failures are
                 * provider-wide conditions; stop instead of hammering. */
                if (result.state == "inconclusive" &&
                    (outcome.evidence.find(":auth:") != std::string::npos ||
                     outcome.evidence.find(":rate-limit:") != std::string::npos ||
                     outcome.evidence.find(":timeout:") != std::string::npos ||
                     outcome.evidence.find(":transport-or-timeout:") != std::string::npos)) {
                    stop_reason = result.state + ":" + outcome.evidence;
                }
            }
            if (!stop_reason.empty()) break;
        }
    }

    if (!targeted) {
        if (err) *err = "NODATA:provider-unknown:" + only_provider;
        return false;
    }
    if (!model_seen) {
        if (err) *err = "NODATA:model-unknown:" + only_model;
        return false;
    }
    if (!ran) {
        if (budget == 0) {
            if (err) *err = "NODATA:probe-budget-exhausted";
            return false;
        }
        /* Every capability was already known or declared: a successful
         * no-op, never a fabricated probe. */
        return true;
    }
    return true;
}

} // namespace

bool ProviderRegistry::probe_capabilities_enabled() const { return probe_capabilities_; }
void ProviderRegistry::set_probe_capabilities(bool enabled) { probe_capabilities_ = enabled; }

bool ProviderRegistry::discover_capabilities(const ProbeTransport&         transport,
                                             const CapabilityProbeOptions& options,
                                             std::vector<CapabilityProbe>* report,
                                             std::string*                  err) {
    const bool ok = run_capability_probes(providers_, {}, {}, transport, options,
                                         probe_capabilities_ || options.force,
                                         report, err);
    if (!ok) return false;
    if (!options.persist_db_path.empty()) {
        std::string persist_err;
        if (!persist_capability_matrix(capability_matrix(), options.persist_db_path,
                                       &persist_err)) {
            if (err) *err = persist_err;
            return false;
        }
    }
    return true;
}

bool ProviderRegistry::discover_capabilities(const std::string&            provider,
                                             const std::string&            model,
                                             const ProbeTransport&         transport,
                                             const CapabilityProbeOptions& options,
                                             std::vector<CapabilityProbe>* report,
                                             std::string*                  err) {
    const bool ok = run_capability_probes(providers_, provider, model, transport, options,
                                         probe_capabilities_ || options.force,
                                         report, err);
    if (!ok) return false;
    if (!options.persist_db_path.empty()) {
        std::string persist_err;
        if (!persist_capability_matrix(capability_matrix(), options.persist_db_path,
                                       &persist_err)) {
            if (err) *err = persist_err;
            return false;
        }
    }
    return true;
}

std::vector<ProviderSpec> ProviderRegistry::providers() const { return providers_; }

CapabilityMatrix ProviderRegistry::capability_matrix() const {
    CapabilityMatrix matrix;
    for (const ProviderSpec& spec : providers_) {
        if (spec.model_ids.empty()) {
            /* No model surface yet (discovery pending): keep one provider-wide
             * row so declared facts are still queryable and the rest stays
             * typed absence. */
            matrix.set(build_row(spec, ""));
            continue;
        }
        for (const std::string& model : spec.model_ids) {
            matrix.set(build_row(spec, model));
        }
    }
    return matrix;
}

ModelCapabilities ProviderRegistry::capability(const std::string& provider,
                                               const std::string& model) const {
    for (const ProviderSpec& spec : providers_) {
        if (spec.name == provider) return build_row(spec, model);
    }
    ModelCapabilities row;
    row.provider = provider;
    row.model    = model;
    return row;
}

const ProviderSpec* ProviderRegistry::find(const std::string& name) const {
    for (const ProviderSpec& spec : providers_) {
        if (spec.name == name) return &spec;
    }
    return nullptr;
}

const char* ProviderRegistry::skip_reason(const ProviderSpec& spec, int64_t now) const {
    if (!spec.enabled) return "disabled";
    if (provider_expired(spec, now)) return "expired";
    if (unavailable_.find(spec.name) != unavailable_.end()) return "unavailable";
    return nullptr;
}

const ProviderSpec* ProviderRegistry::select(const std::string& requested) const {
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    last_requested_ = requested;
    last_skipped_.clear();

    if (!requested.empty()) {
        const ProviderSpec* spec = find(requested);
        if (spec == nullptr) {
            last_skipped_ = "requested-unknown";
        } else if (const char* reason = skip_reason(*spec, now); reason == nullptr) {
            last_selected_ = spec->name;
            last_reason_ = "requested";
            return spec;
        } else {
            last_skipped_ = std::string("requested-") + reason;
        }
    }

    if (!default_provider_.empty()) {
        const ProviderSpec* spec = find(default_provider_);
        if (spec == nullptr) {
            last_skipped_ = "default-unknown";
        } else if (const char* reason = skip_reason(*spec, now); reason == nullptr) {
            last_selected_ = spec->name;
            last_reason_   = "default-provider";
            return spec;
        } else {
            last_skipped_ = std::string("default-") + reason;
        }
    }

    for (const ProviderSpec& spec : failover_order()) {
        last_selected_ = spec.name;
        last_reason_ = requested.empty() ? "priority-failover" : "failover-after-skip";
        return find(spec.name);
    }
    last_selected_.clear();
    last_reason_ = "none-available";
    return nullptr;
}

std::vector<ProviderSpec> ProviderRegistry::failover_order() const {
    /* Local-GPU providers obey the same 21:00-09:00 sleep zone as ModelRouter:
     * this is the init-local path, so the registry itself never wakes a local
     * model at night even when the caller forgot to filter.  The hour goes
     * through the shared resolver (CYBER_LMSTUDIO_HOUR for tests, then the
     * real clock); an unreadable clock stays typed absence and is not quiet. */
    return failover_order_at_hour(cyber::fleet::resolve_lmstudio_local_hour());
}

std::vector<ProviderSpec> ProviderRegistry::failover_order_at_hour(int local_hour_24) const {
    std::vector<ProviderSpec> out =
        provider_failover_order_at_hour(providers_, local_hour_24);
    out.erase(std::remove_if(out.begin(), out.end(),
                             [this](const ProviderSpec& spec) {
                                 return unavailable_.find(spec.name) != unavailable_.end();
                             }),
              out.end());
    return out;
}

void ProviderRegistry::mark_unavailable(const std::string& name, const std::string& reason) {
    unavailable_[name] = reason;
}

std::string ProviderRegistry::receipt() const {
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    std::vector<const ProviderSpec*> sorted;
    sorted.reserve(providers_.size());
    for (const ProviderSpec& spec : providers_) sorted.push_back(&spec);
    std::sort(sorted.begin(), sorted.end(),
              [](const ProviderSpec* a, const ProviderSpec* b) { return a->name < b->name; });

    size_t available = 0;
    for (const ProviderSpec* spec : sorted) {
        if (skip_reason(*spec, now) == nullptr) ++available;
    }

    std::ostringstream out;
    out << "{\"registry\":{\"providers\":" << providers_.size()
        << ",\"available\":" << available
        << ",\"unavailable\":" << unavailable_.size() << "},\"providers\":[";
    for (size_t i = 0; i < sorted.size(); ++i) {
        const ProviderSpec& spec = *sorted[i];
        bool invalid_expiry = false;
        const bool expired = provider_expired(spec, now, &invalid_expiry);
        const char* reason = skip_reason(spec, now);
        if (i != 0) out << ',';
        out << "{\"name\":\"" << json_escape(spec.name)
            << "\",\"kind\":\"" << json_escape(spec.kind)
            << "\",\"priority\":" << spec.priority
            << ",\"enabled\":" << (spec.enabled ? "true" : "false")
            << ",\"expired\":" << (expired ? "true" : "false")
            << ",\"expiry_invalid\":" << (invalid_expiry ? "true" : "false")
            << ",\"available\":" << (reason == nullptr ? "true" : "false")
            << ",\"skip_reason\":\"" << (reason != nullptr ? reason : "") << "\""
            << ",\"unavailable_reason\":\"";
        const auto it = unavailable_.find(spec.name);
        if (it != unavailable_.end()) out << json_escape(it->second);
        out << "\"}";
    }
    out << "],\"selection\":{\"requested\":\"" << json_escape(last_requested_)
        << "\",\"selected\":\"" << json_escape(last_selected_)
        << "\",\"reason\":\"" << json_escape(last_reason_)
        << "\",\"skipped\":\"" << json_escape(last_skipped_) << "\"}}";
    return out.str();
}

/* ------------------------------------------- labels + discovery --- */

bool label_matches(std::string_view label, std::string_view model_id) {
    const std::string a = normalize_label(label);
    const std::string b = normalize_label(model_id);
    if (a.empty() || b.empty()) return false;
    return b.find(a) != std::string::npos;
}

const DiscoveredModel* find_by_label(const std::vector<DiscoveredModel>& models,
                                     std::string_view                   label) {
    for (const DiscoveredModel& model : models) {
        if (label_matches(label, model.id)) return &model;
    }
    return nullptr;
}

/* -------------------------------------------------------- discovery --- */

bool ProviderRegistry::discover_models(ProviderSpec&                spec,
                                       const HttpClient&            http,
                                       std::string*                 err,
                                       std::vector<DiscoveredModel>* out) const {
    if (err) err->clear();
    if (!http) {
        if (err) *err = "NODATA:http-client-missing";
        return false;
    }
    if (spec.base_url.empty()) {
        if (err) *err = "NODATA:base-url-missing";
        return false;
    }

    std::string url = spec.base_url;
    while (!url.empty() && url.back() == '/') url.pop_back();
    /* "Local" is kind OR name (provider_is_local_spec): an entry named
     * lmstudio must use the native surface even when its kind is spelled
     * openai_compatible. */
    if (provider_is_local_spec(spec)) {
        /* LM Studio's OpenAI-compatible surface hides the context window;
         * its native /api/v0/models reports loaded_context_length and
         * max_context_length per model. base_url is normally the /v1
         * endpoint, so normalize every documented spelling to the native
         * one instead of appending a second path. */
        if (ends_with(url, "/v1/models")) {
            url.resize(url.size() - std::string_view("/v1/models").size());
        } else if (ends_with(url, "/v1")) {
            url.resize(url.size() - 3);
        } else if (ends_with(url, "/models")) {
            url.resize(url.size() - std::string_view("/models").size());
        }
        if (!ends_with(url, "/api/v0/models")) {
            if (ends_with(url, "/api/v0")) {
                url.resize(url.size() - std::string_view("/api/v0").size());
            }
            url += "/api/v0/models";
        }
    } else if (!ends_with(url, "/models")) {
        url += "/models";
    }

    std::map<std::string, std::string> headers = spec.headers;
    const std::string auth = auth_header(spec);
    if (!auth.empty()) {
        constexpr std::string_view prefix = "Authorization: ";
        headers["Authorization"] = auth.rfind(prefix, 0) == 0
                                       ? auth.substr(prefix.size())
                                       : auth;
    }

    const HttpResponse response = http(url, headers);
    if (response.status < 200 || response.status >= 300) {
        if (err) *err = "EHttp:models:" + std::to_string(response.status);
        return false;
    }

    JVal root;
    JsonReader reader(response.body);
    if (!reader.parse(root)) {
        if (err) *err = "EProtocol:models-json";
        return false;
    }
    const JVal* data = root.find("data");
    if (data == nullptr && root.type == JVal::Type::Array) data = &root;
    if (data == nullptr || data->type != JVal::Type::Array) {
        if (err) *err = "NODATA:models-list-absent";
        return false;
    }

    /* Real spellings of a context window, in precedence order. LM Studio's
     * native surface also publishes loaded_context_length: the ACTUALLY
     * LOADED window is what a request can use, so it wins over the model
     * maximum (max_context_length). */
    static constexpr const char* kWindowFields[] = {
        "context_length", "max_context_length", "max_model_len",
        "context_window", "max_input_tokens",
    };
    static constexpr const char* kLocalWindowFields[] = {
        "loaded_context_length", "context_length", "max_context_length",
        "max_model_len", "context_window", "max_input_tokens",
    };
    /* Declared output/completion caps. They are recorded separately and are
     * NEVER a context window. */
    static constexpr const char* kOutputFields[] = {
        "max_output_tokens", "max_completion_tokens",
    };
    const bool local_provider = provider_is_local_spec(spec);

    std::vector<DiscoveredModel> parsed;
    std::vector<std::string>     embedding_ids;
    for (const JVal& item : data->arr) {
        if (item.type != JVal::Type::Object) continue;
        const JVal* id = item.find("id");
        if (id == nullptr || id->type != JVal::Type::String || id->str.empty()) continue;

        DiscoveredModel model;
        model.id = id->str;
        model.window_source = "NODATA:window-unknown";
        model.output_source = "NODATA:output-unknown";
        if (local_provider) {
            for (const char* field : kLocalWindowFields) {
                const JVal* value = item.find(field);
                uint64_t window = 0;
                if (value != nullptr && json_u64(*value, &window) && window != 0) {
                    model.window_tokens = window;
                    model.window_source = std::string("models:") + field;
                    break;
                }
            }
            const JVal* state = item.find("state");
            if (state == nullptr) state = item.find("status");
            if (state != nullptr && state->type == JVal::Type::String) {
                /* "not-loaded" must not read as loaded. */
                model.loaded = normalize_label(state->str) == "loaded";
            }
        } else {
            for (const char* field : kWindowFields) {
                const JVal* value = item.find(field);
                uint64_t window = 0;
                if (value != nullptr && json_u64(*value, &window) && window != 0) {
                    model.window_tokens = window;
                    model.window_source = std::string("models:") + field;
                    break;
                }
            }
        }
        const JVal* limit = item.find("limit");
        const bool  limit_object = limit != nullptr && limit->type == JVal::Type::Object;
        /* Nested window: some OpenAI-compatible surfaces (opencode.ai) publish
         * {"limit":{"context":N}} instead of a top-level field. It is read only
         * as a fallback - an explicit top-level window always wins - and a
         * missing/zero/non-numeric context stays typed absence, never a guess. */
        if (model.window_tokens == 0 && limit_object) {
            const JVal* context = limit->find("context");
            uint64_t window = 0;
            if (context != nullptr && json_u64(*context, &window) && window != 0) {
                model.window_tokens = window;
                model.window_source = "models:limit.context";
            }
        }
        /* llama.cpp router mode publishes each preset's cfg-size in
         * status.preset (an INI string). Use it as the loaded window per
         * model so a multi-model router can route by context fit. */
        if (model.window_tokens == 0 && spec.name == "cyber_llama") {
            const JVal* status = item.find("status");
            const JVal* preset = status != nullptr ? status->find("preset") : nullptr;
            if (preset != nullptr && preset->type == JVal::Type::String) {
                std::istringstream ini(preset->str);
                std::string line;
                const auto trim_ws = [](std::string s) {
                    const auto b = s.find_first_not_of(" \t\r\n");
                    if (b == std::string::npos) return std::string();
                    const auto e = s.find_last_not_of(" \t\r\n");
                    return s.substr(b, e - b + 1);
                };
                while (std::getline(ini, line)) {
                    line = trim_ws(line);
                    if (line.empty() || line[0] == '#' || line[0] == ';' ||
                        line[0] == '[') {
                        continue;
                    }
                    const auto eq = line.find('=');
                    if (eq == std::string::npos) continue;
                    std::string key = trim_ws(line.substr(0, eq));
                    std::string val = trim_ws(line.substr(eq + 1));
                    for (char& c : key) {
                        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    }
                    if (key != "ctx-size" && key != "c") continue;
                    uint64_t parsed_ctx = 0;
                    bool digits = !val.empty();
                    for (const char c : val) {
                        if (c < '0' || c > '9') { digits = false; break; }
                        parsed_ctx = parsed_ctx * 10 + static_cast<uint64_t>(c - '0');
                    }
                    if (digits && parsed_ctx != 0) {
                        model.window_tokens = parsed_ctx;
                        model.window_source = "router:preset:" + key;
                    }
                    break;
                }
            }
        }
        for (const char* field : kOutputFields) {
            const JVal* value = item.find(field);
            uint64_t tokens = 0;
            if (value != nullptr && json_u64(*value, &tokens) && tokens != 0) {
                model.max_output_tokens = tokens;
                model.output_source = std::string("models:") + field;
                break;
            }
        }
        if (model.max_output_tokens == 0 && limit_object) {
            const JVal* output = limit->find("output");
            uint64_t tokens = 0;
            if (output != nullptr && json_u64(*output, &tokens) && tokens != 0) {
                model.max_output_tokens = tokens;
                model.output_source = "models:limit.output";
            }
        }

        const JVal* pricing = item.find("pricing");
        if (pricing == nullptr) pricing = item.find("price");
        if (pricing != nullptr) {
            bool known = false;
            const bool free = pricing_free(*pricing, &known);
            model.pricing_known = known;
            model.free = known && free;
        }
        if (is_embedding_model(item, model.id)) embedding_ids.push_back(model.id);
        parsed.push_back(std::move(model));
    }

    /* A non-empty list where not one entry carries a usable string id is a
     * malformed answer, not an empty provider: say so instead of silently
     * returning zero models. A genuinely empty list stays NODATA by absence. */
    if (!data->arr.empty() && parsed.empty()) {
        if (err) *err = "EProtocol:models-entries-invalid";
        return false;
    }

    /* llama.cpp / cyber-llama's OpenAI-compatible /models list publishes the
     * training window (meta.n_ctx_train) but not the loaded server window.
     * When models came back without a usable window, ask /props for the real
     * loaded n_ctx and use it only for entries that published none. This is
     * restricted to the declared cyber_llama provider, never a guessed value,
     * and a failed/absent /props keeps the window typed NODATA. */
    if (spec.name == "cyber_llama" && !parsed.empty()) {
        bool any_missing = false;
        for (const DiscoveredModel& model : parsed) {
            if (model.window_tokens == 0) { any_missing = true; break; }
        }
        if (any_missing) {
            std::string props_url = spec.base_url;
            while (!props_url.empty() && props_url.back() == '/') props_url.pop_back();
            static constexpr const char* kBaseSuffixes[] = {
                "/v1/models", "/models", "/v1",
            };
            bool stripped = false;
            for (const char* suffix : kBaseSuffixes) {
                if (ends_with(props_url, suffix)) {
                    props_url.resize(props_url.size() - std::string_view(suffix).size());
                    stripped = true;
                    break;
                }
            }
            (void)stripped;
            props_url += "/props";
            const HttpResponse props_response = http(props_url, headers);
            if (props_response.status >= 200 && props_response.status < 300) {
                JVal props_root;
                JsonReader props_reader(props_response.body);
                if (props_reader.parse(props_root)) {
                    const JVal* gen = props_root.find("default_generation_settings");
                    const JVal* nctx = gen != nullptr ? gen->find("n_ctx") : nullptr;
                    uint64_t loaded_window = 0;
                    if (nctx != nullptr && json_u64(*nctx, &loaded_window) &&
                        loaded_window != 0) {
                        for (DiscoveredModel& model : parsed) {
                            if (model.window_tokens == 0) {
                                model.window_tokens = loaded_window;
                                model.window_source = "props:default_generation_settings.n_ctx";
                            }
                        }
                    }
                }
            }
        }
    }

    bool any_pricing = false;
    bool any_unknown_pricing = false;
    std::vector<std::string> kept;
    for (const DiscoveredModel& model : parsed) {
        if (model.pricing_known) any_pricing = true;
        else any_unknown_pricing = true;
        const bool paid = spec.free_only && model.pricing_known && !model.free;
        /* Embedding models keep their discovered window (discover_all still
         * registers it) but are never chat-routable. */
        const bool embedding =
            std::find(embedding_ids.begin(), embedding_ids.end(), model.id) !=
            embedding_ids.end();
        if (!paid && !embedding) kept.push_back(model.id);
    }

    /* Merge, never clobber: a live list wins only when it is non-empty, and a
     * live window wins only for the models that actually published one. The
     * declared ids/windows survive a partial answer (e.g. an embedding-only
     * reply or a model with no window field). For the local router, put the
     * primary synthesis/conductor model (Qwen3.5-9B) first so proposer fan-out
     * and generic fallback stay on it; keep escalation rungs next and the
     * 27B model last so routing without a task hint never lands on it just
     * because its filename sorts first. Task affinity hints still select Qwen
     * for synthesis/repair/deliberation; escalation overrides are strict. */
    if (!kept.empty() && spec.name == "cyber_llama") {
        static const char* kPreference[] = {
            "qwen3.5-9b", "lfm2.5", "nemotron-3-nano-4b", "rnj-1",
            "gemma-4-e4b", "gemma-4-12b", "dory2", "bonsai",
        };
        const auto rank_of = [&](const std::string& id) {
            const std::string low = lower_ascii(id);
            for (std::size_t i = 0; i < sizeof(kPreference) / sizeof(kPreference[0]); ++i) {
                if (low.find(kPreference[i]) != std::string::npos) return i;
            }
            return sizeof(kPreference) / sizeof(kPreference[0]);
        };
        std::stable_sort(kept.begin(), kept.end(),
                         [&](const std::string& a, const std::string& b) {
                             return rank_of(a) < rank_of(b);
                         });
    }
    if (!kept.empty()) spec.model_ids = kept;
    for (const DiscoveredModel& model : parsed) {
        if (model.window_tokens != 0) spec.model_windows[model.id] = model.window_tokens;
    }
    if (out != nullptr) *out = parsed;

    if (spec.free_only && !any_pricing) {
        if (err) *err = "NODATA:free-tier-unknown";
    } else if (spec.free_only && any_unknown_pricing) {
        if (err) *err = "NODATA:free-tier-unknown:partial-pricing";
    }
    return true;
}

bool ProviderRegistry::apply_window(const std::string& provider,
                                    const std::string& model,
                                    uint64_t           discovered_window,
                                    std::string*       err) const {
    if (err) err->clear();
    if (limits_ == nullptr) {
        if (err) *err = "NODATA:no-limit-registry";
        return false;
    }
    if (discovered_window == 0) {
        if (err) *err = "NODATA:window-unknown";
        return false;
    }
    std::string reason;
    if (!limits_->apply_discovered_window(provider, model, discovered_window, &reason)) {
        if (err) *err = reason.empty() ? "NODATA:window-rejected" : reason;
        return false;
    }
    return true;
}

bool ProviderRegistry::set_models(const std::string&                    provider,
                                  const std::vector<std::string>&        model_ids,
                                  const std::map<std::string, uint64_t>& model_windows) {
    if (model_ids.empty()) return false;
    for (ProviderSpec& spec : providers_) {
        if (spec.name != provider) continue;
        spec.model_ids = model_ids;
        uint64_t largest = 0;
        for (const auto& [model, window] : model_windows) {
            spec.model_windows[model] = window;
            if (window > largest) largest = window;
        }
        /* The provider-wide window is the resident model when discovery
         * identified one, else the largest model that really exists; a stale
         * hardcoded value never outlives discovery. This keeps the loaded
         * preference when discover_provider_models() re-merges the parsed
         * windows after discover_all(). */
        uint64_t authoritative = largest;
        if (!spec.loaded_model.empty()) {
            const auto loaded = spec.model_windows.find(spec.loaded_model);
            if (loaded != spec.model_windows.end() && loaded->second != 0) {
                authoritative = loaded->second;
            }
        }
        if (authoritative != 0) spec.context_window_tokens = authoritative;
        return true;
    }
    return false;
}

bool ProviderRegistry::tune_window(const std::string& provider,
                                   const std::string& model,
                                   uint64_t           observed_rejection_tokens,
                                   std::string*       err) const {
    if (err) err->clear();
    if (limits_ == nullptr) {
        if (err) *err = "NODATA:no-limit-registry";
        return false;
    }
    if (limits_path_.empty()) {
        if (err) *err = "NODATA:limits-path-unset";
        return false;
    }
    if (observed_rejection_tokens == 0) {
        if (err) *err = "NODATA:rejection-tokens-unset";
        return false;
    }

    const uint64_t safe = observed_rejection_tokens * 9 / 10;
    if (safe == 0) {
        if (err) *err = "NODATA:safe-window-zero";
        return false;
    }

    const cyber::ctxm::ProviderLimit current = limits_->limit(provider, model);
    if (current.window_tokens != 0 && safe >= current.window_tokens) {
        /* Never grow a window without a discovery source. */
        if (err) *err = "NODATA:no-shrink";
        return false;
    }

    limits_->set_limit(provider, model, safe, current.reserve_tokens);
    std::string save_err;
    if (!limits_->save_limits(limits_path_, &save_err)) {
        if (err) *err = save_err.empty() ? "EIO:limits-save" : save_err;
        return false;
    }
    if (err) {
        *err = "MODEL:window-shrunk:" + std::to_string(current.window_tokens) +
               "->" + std::to_string(safe) +
               ":from-rejection:" + std::to_string(observed_rejection_tokens);
    }
    return true;
}

/* ---------------------------------------------------------- session --- */

OwnedSession begin_session(const ProviderSpec& spec, const std::string& model) {
    OwnedSession session;
    session.id = make_session_id();
    session.provider = spec.name;
    session.model = !model.empty() ? model
                                  : (spec.model_ids.empty() ? std::string{} : spec.model_ids.front());
    session.created_ns = now_ns();
    session.headers = spec.headers;
    session.headers["X-Cyber-Session-Id"] = session.id;
    session.headers["X-Cyber-Provider"] = spec.name;
    session.headers["X-Cyber-Session-Started-Ns"] = std::to_string(session.created_ns);
    return session;
}

std::string auth_header(const ProviderSpec& spec) {
    if (spec.api_key_env.empty()) return {};
    const char* key = std::getenv(spec.api_key_env.c_str());
    if (key == nullptr || key[0] == '\0') return {};
    return std::string("Authorization: Bearer ") + key;
}

/* ---------------------------------------------------------- request --- */

uint64_t context_budget_tokens(const ProviderSpec& spec, uint64_t reserve_tokens) noexcept {
    if (spec.context_window_tokens <= reserve_tokens) return 0;
    return spec.context_window_tokens - reserve_tokens;
}

std::string to_request_json(const ProviderSpec& spec, const ChatRequest& request) {
    constexpr uint64_t kGovernedMaxOutputTokens = 8'192;

    uint64_t max_tokens = request.max_tokens;
    const uint64_t budget = context_budget_tokens(spec);
    if (max_tokens == 0) {
        max_tokens = std::min(kGovernedMaxOutputTokens, budget);
    } else if (budget != 0) {
        max_tokens = std::min(max_tokens, budget);
    }

    std::ostringstream out;
    out << "{\"model\":\"" << json_escape(request.model) << "\",\"messages\":[";
    for (size_t i = 0; i < request.messages.size(); ++i) {
        if (i != 0) out << ',';
        out << "{\"role\":\"" << json_escape(request.messages[i].role)
            << "\",\"content\":\"" << json_escape(request.messages[i].content) << "\"}";
    }
    out << "],\"stream\":" << (request.stream ? "true" : "false")
        << ",\"max_tokens\":" << max_tokens;

    /* Capability fields are only emitted when the provider declared them.
     * reasoning_effort additionally requires a dialect that carries it; the
     * Anthropic/Gemini native shapes express thinking differently. */
    const cyber::iso::DialectFamily dialect = provider_dialect(spec);
    const bool dialect_carries_effort =
        dialect == cyber::iso::DialectFamily::SubqSavantReasoning ||
        dialect == cyber::iso::DialectFamily::OpenAiCompatBearer ||
        dialect == cyber::iso::DialectFamily::OpenAiStrictSchema;
    const std::string effort = provider_reasoning_effort(spec);
    if (dialect_carries_effort && !effort.empty()) {
        out << ",\"reasoning_effort\":\"" << json_escape(effort) << '"';
    }
    double fixed_temperature = 0.0;
    if (provider_temperature_fixed(spec, &fixed_temperature)) {
        out << ",\"temperature\":" << fixed_temperature;
    }
    out << '}';
    return out.str();
}

} // namespace cyber::fleet
