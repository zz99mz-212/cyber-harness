#include "cyber/recursive_engine.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace cyber::recursive {

namespace {

using SteadyClock = std::chrono::steady_clock;

[[nodiscard]] double elapsed_ms_since(SteadyClock::time_point start) noexcept {
    const auto now = SteadyClock::now();
    return std::chrono::duration<double, std::milli>(now - start).count();
}

[[nodiscard]] bool wall_budget_exceeded(SteadyClock::time_point start,
                                        const RecursionBudget&  budget) noexcept {
    if (budget.max_wall_ms == 0) {
        return true;
    }
    return elapsed_ms_since(start) >= static_cast<double>(budget.max_wall_ms);
}

[[nodiscard]] std::uint64_t estimate_tokens(std::string_view s) noexcept {
    if (s.empty()) {
        return 0;
    }
    return static_cast<std::uint64_t>((s.size() + 3) / 4);
}

// ---------------------------------------------------------------------------
// Self-contained FIPS 180-4 SHA-256
// ---------------------------------------------------------------------------
constexpr std::array<std::uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

[[nodiscard]] constexpr std::uint32_t rotr32(std::uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32u - n));
}

void sha256_compress(std::array<std::uint32_t, 8>& state, const std::uint8_t block[64]) noexcept {
    std::array<std::uint32_t, 64> w{};
    for (std::size_t i = 0; i < 16; ++i) {
        w[i] = (static_cast<std::uint32_t>(block[i * 4 + 0]) << 24u) |
               (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16u) |
               (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8u)  |
               (static_cast<std::uint32_t>(block[i * 4 + 3]));
    }
    for (std::size_t i = 16; i < 64; ++i) {
        const std::uint32_t s0 = rotr32(w[i - 15], 7u) ^ rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3u);
        const std::uint32_t s1 = rotr32(w[i - 2], 17u) ^ rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10u);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    std::uint32_t a = state[0];
    std::uint32_t b = state[1];
    std::uint32_t c = state[2];
    std::uint32_t d = state[3];
    std::uint32_t e = state[4];
    std::uint32_t f = state[5];
    std::uint32_t g = state[6];
    std::uint32_t h = state[7];

    for (std::size_t i = 0; i < 64; ++i) {
        const std::uint32_t S1    = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        const std::uint32_t ch    = (e & f) ^ ((~e) & g);
        const std::uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        const std::uint32_t S0    = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        const std::uint32_t maj   = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

[[nodiscard]] std::string format_double_exact(double v) {
    if (!std::isfinite(v)) {
        return std::isnan(v) ? "nan" : (v > 0.0 ? "+inf" : "-inf");
    }
    std::ostringstream oss;
    oss << std::setprecision(17) << (v == 0.0 ? 0.0 : v);
    return oss.str();
}

void append_telemetry_for_hash(std::string& out, const RecursionTelemetry& t) {
    out += "|d=";
    out += std::to_string(t.depth_reached);
    out += "|n=";
    out += std::to_string(t.nodes_visited);
    out += "|tok=";
    out += std::to_string(t.tokens_used);
    out += "|cyc=";
    out += std::to_string(t.cycles_blocked);
    out += "|nc=";
    out += (t.aborted_non_contractive ? '1' : '0');
    out += "|edfl=";
    out += (t.stopped_edfl ? '1' : '0');
    out += "|bstop=";
    out += (t.stopped_budget ? '1' : '0');
    out += "|flat=";
    out += (t.flat_control ? '1' : '0');
    out += "|fd=";
    out += format_double_exact(t.final_delta);
    out += "|rho=";
    out += format_double_exact(t.last_rho);
    out += "|ev=";
    out += format_double_exact(t.last_e_value);
    out += "|nd=";
    out += t.nodata_reason;
}

void append_budget_for_hash(std::string& out, const RecursionBudget& b) {
    out += "|b_d=";
    out += std::to_string(b.effective_max_depth());
    out += "|b_n=";
    out += std::to_string(b.max_nodes);
    out += "|b_tok=";
    out += std::to_string(b.max_tokens);
    out += "|b_tol=";
    out += format_double_exact(b.effective_contraction_tol());
    out += "|b_rho=";
    out += format_double_exact(b.effective_max_rho());
    out += "|b_alpha=";
    out += format_double_exact(b.edfl_alpha);
    out += "|b_eth=";
    out += format_double_exact(b.effective_edfl_threshold());
}

// ---------------------------------------------------------------------------
// Regularized incomplete beta I_x(a, b) via Lentz continued fraction
// ---------------------------------------------------------------------------
[[nodiscard]] double betacf(double a, double b, double x) noexcept {
    constexpr int    kMaxIter = 200;
    constexpr double kEps     = 3.0e-14;
    constexpr double kFpMin   = 1.0e-300;

    const double qab = a + b;
    const double qap = a + 1.0;
    const double qam = a - 1.0;
    double       c   = 1.0;
    double       d   = 1.0 - qab * x / qap;
    if (std::fabs(d) < kFpMin) {
        d = kFpMin;
    }
    d        = 1.0 / d;
    double h = d;

    for (int m = 1; m <= kMaxIter; ++m) {
        const double dm = static_cast<double>(m);
        const double m2 = 2.0 * dm;

        double aa = dm * (b - dm) * x / ((qam + m2) * (a + m2));
        d         = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) {
            d = kFpMin;
        }
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) {
            c = kFpMin;
        }
        d = 1.0 / d;
        h *= d * c;

        aa = -(a + dm) * (qab + dm) * x / ((a + m2) * (qap + m2));
        d  = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) {
            d = kFpMin;
        }
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) {
            c = kFpMin;
        }
        d                = 1.0 / d;
        const double del = d * c;
        h *= del;
        if (std::fabs(del - 1.0) <= kEps) {
            break;
        }
    }
    return h;
}

[[nodiscard]] double regularized_incomplete_beta(double a, double b, double x) noexcept {
    if (x <= 0.0) {
        return 0.0;
    }
    if (x >= 1.0) {
        return 1.0;
    }
    const double ln_bt = std::lgamma(a + b) - std::lgamma(a) - std::lgamma(b) +
                         a * std::log(x) + b * std::log(1.0 - x);
    const double bt = std::exp(ln_bt);
    if (x < (a + 1.0) / (a + b + 2.0)) {
        return bt * betacf(a, b, x) / a;
    }
    return 1.0 - bt * betacf(b, a, 1.0 - x) / b;
}

// ---------------------------------------------------------------------------
// State hashing helper for latent settle cycle detection
// ---------------------------------------------------------------------------
[[nodiscard]] std::string hash_latent_state(const LatentState& s) {
    std::string raw;
    raw.reserve(s.size() * sizeof(double) + 16);
    const std::uint64_t n = static_cast<std::uint64_t>(s.size());
    raw.append(reinterpret_cast<const char*>(&n), sizeof(n));
    for (double v : s) {
        // Canonicalize -0.0 to +0.0 before hashing.
        const double c = (v == 0.0) ? 0.0 : v;
        raw.append(reinterpret_cast<const char*>(&c), sizeof(c));
    }
    return sha256_hex(raw);
}

[[nodiscard]] bool all_finite(const LatentState& s) noexcept {
    for (double v : s) {
        if (!std::isfinite(v)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] double l2_diff(const LatentState& a, const LatentState& b) noexcept {
    double sum = 0.0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const double d = a[i] - b[i];
        sum += d * d;
    }
    return std::sqrt(sum);
}

// ---------------------------------------------------------------------------
// C++ Lexing / Deterministic Symbol Extractor for Subsystem 2
// ---------------------------------------------------------------------------
[[nodiscard]] std::string to_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char ch : s) {
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    return out;
}

[[nodiscard]] bool is_ident_start(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

[[nodiscard]] bool is_ident_char(char c) noexcept {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

[[nodiscard]] std::string collapse_ws(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool in_ws = true;
    for (unsigned char ch : s) {
        if (std::isspace(ch)) {
            if (!in_ws) {
                out.push_back(' ');
                in_ws = true;
            }
        } else {
            out.push_back(static_cast<char>(ch));
            in_ws = false;
        }
    }
    if (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    return out;
}

[[nodiscard]] std::string strip_comments_and_strings(std::string_view src) {
    std::string out;
    out.reserve(src.size());
    std::size_t i = 0;
    while (i < src.size()) {
        const char c = src[i];
        if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            i += 2;
            while (i < src.size() && src[i] != '\n') {
                ++i;
            }
            out.push_back('\n');
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < src.size() && !(src[i] == '*' && src[i + 1] == '/')) {
                if (src[i] == '\n') {
                    out.push_back('\n');
                }
                ++i;
            }
            if (i + 1 < src.size()) {
                i += 2;
            }
            out.push_back(' ');
        } else if (c == '"' || c == '\'') {
            const char q = c;
            out.push_back(' ');
            ++i;
            while (i < src.size() && src[i] != q) {
                if (src[i] == '\\' && i + 1 < src.size()) {
                    i += 2;
                } else {
                    if (src[i] == '\n') {
                        out.push_back('\n');
                    }
                    ++i;
                }
            }
            if (i < src.size()) {
                ++i;
            }
            out.push_back(' ');
        } else {
            out.push_back(c);
            ++i;
        }
    }
    return out;
}

[[nodiscard]] const std::unordered_set<std::string>& cpp_keywords() {
    static const std::unordered_set<std::string> kw = {
        "alignas", "alignof", "and", "asm", "auto", "bool", "break", "case", "catch",
        "char", "char8_t", "char16_t", "char32_t", "class", "compl", "concept", "const",
        "consteval", "constexpr", "constinit", "const_cast", "continue", "co_await",
        "co_return", "co_yield", "decltype", "default", "delete", "do", "double",
        "dynamic_cast", "else", "enum", "explicit", "export", "extern", "false", "float",
        "for", "friend", "goto", "if", "inline", "int", "int8_t", "int16_t", "int32_t",
        "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "ptrdiff_t",
        "long", "mutable", "namespace", "new", "noexcept", "not", "nullptr", "operator",
        "or", "override", "final", "private", "protected", "public", "register",
        "reinterpret_cast", "requires", "return", "short", "signed", "sizeof", "static",
        "static_assert", "static_cast", "struct", "switch", "template", "this",
        "thread_local", "throw", "true", "try", "typedef", "typeid", "typename", "union",
        "unsigned", "using", "virtual", "void", "volatile", "wchar_t", "while", "std",
        "string", "string_view", "vector", "map", "set", "unordered_map", "unordered_set",
        "array", "optional", "variant", "pair", "tuple", "unique_ptr", "shared_ptr",
        "function", "move", "forward", "min", "max", "include", "pragma", "once", "define",
        "ifdef", "ifndef", "endif", "elif", "undef", "nodiscard", "maybe_unused"
    };
    return kw;
}

[[nodiscard]] std::vector<std::string> tokenize_query(std::string_view query) {
    std::vector<std::string> terms;
    std::string              cur;
    for (char ch : query) {
        if (std::isalnum(static_cast<unsigned char>(ch)) || ch == '_') {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
        } else if (!cur.empty()) {
            if (cur.size() >= 2) {
                terms.push_back(cur);
            }
            cur.clear();
        }
    }
    if (cur.size() >= 2) {
        terms.push_back(cur);
    }
    return terms;
}

[[nodiscard]] bool content_mentions_ident(std::string_view content, std::string_view ident) {
    if (ident.empty()) {
        return false;
    }
    std::size_t pos = 0;
    while ((pos = content.find(ident, pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !is_ident_char(content[pos - 1]);
        const std::size_t end = pos + ident.size();
        const bool right_ok = (end == content.size()) || !is_ident_char(content[end]);
        if (left_ok && right_ok) {
            return true;
        }
        pos = end;
    }
    return false;
}

[[nodiscard]] std::string parent_dir(std::string_view path) {
    const auto slash = path.find_last_of('/');
    if (slash == std::string_view::npos) {
        return ".";
    }
    if (slash == 0) {
        return "/";
    }
    return std::string(path.substr(0, slash));
}

[[nodiscard]] std::string normalize_func_sig(std::string_view ret_part,
                                             std::string_view params_part) {
    std::string r = collapse_ws(ret_part);
    // Remove leading storage/specifier keywords that differ between header & source.
    auto strip_prefix = [&](std::string_view kw) {
        while (r.rfind(kw, 0) == 0 && r.size() > kw.size() && r[kw.size()] == ' ') {
            r.erase(0, kw.size() + 1);
        }
    };
    bool changed = true;
    while (changed) {
        const std::size_t before = r.size();
        strip_prefix("inline");
        strip_prefix("extern");
        strip_prefix("virtual");
        strip_prefix("static");
        strip_prefix("constexpr");
        strip_prefix("[[nodiscard]]");
        changed = (r.size() != before);
    }

    // Normalize parameter list: strip default values and whitespace around punctuation.
    std::string p;
    p.reserve(params_part.size());
    bool skip_default = false;
    int  angle_depth  = 0;
    for (char ch : params_part) {
        if (ch == '<') {
            ++angle_depth;
        } else if (ch == '>' && angle_depth > 0) {
            --angle_depth;
        }
        if (ch == '=' && angle_depth == 0) {
            skip_default = true;
            continue;
        }
        if (ch == ',' && angle_depth == 0) {
            skip_default = false;
            p.push_back(',');
            continue;
        }
        if (!skip_default) {
            p.push_back(ch);
        }
    }
    p = collapse_ws(p);
    // Strip parameter names: keep only type tokens for each comma-separated parameter
    // when there are 2+ trailing identifier tokens not separated by qualifier keywords.
    std::string norm_params;
    std::size_t start = 0;
    while (start <= p.size()) {
        std::size_t comma = p.size();
        int         ang   = 0;
        for (std::size_t i = start; i < p.size(); ++i) {
            if (p[i] == '<') {
                ++ang;
            } else if (p[i] == '>' && ang > 0) {
                --ang;
            } else if (p[i] == ',' && ang == 0) {
                comma = i;
                break;
            }
        }
        std::string one = collapse_ws(std::string_view(p).substr(start, comma - start));
        if (!one.empty() && one != "void") {
            // If last token is a bare identifier preceded by whitespace or & or *, drop param name
            // only when there is already a type before it.
            std::size_t end_pos = one.size();
            while (end_pos > 0 && is_ident_char(one[end_pos - 1])) {
                --end_pos;
            }
            if (end_pos > 0 && end_pos < one.size()) {
                std::string tail = one.substr(end_pos);
                std::string head = collapse_ws(std::string_view(one).substr(0, end_pos));
                if (!head.empty() && tail != "const" && tail != "volatile" &&
                    tail != "int" && tail != "char" && tail != "long" &&
                    tail != "short" && tail != "double" && tail != "float" &&
                    tail != "bool" && tail != "signed" && tail != "unsigned" &&
                    tail != "size_t" && tail != "void" && tail != "auto" &&
                    !head.ends_with("::")) {
                    one = head;
                }
            }
            if (!norm_params.empty()) {
                norm_params += ", ";
            }
            norm_params += one;
        }
        if (comma == p.size()) {
            break;
        }
        start = comma + 1;
    }
    return r + "(" + norm_params + ")";
}

[[nodiscard]] std::string normalize_int_type_name(std::string_view raw) {
    std::string t = collapse_ws(raw);
    if (t.rfind("std::", 0) == 0) {
        const std::string_view rest = std::string_view(t).substr(5);
        if (rest == "int8_t" || rest == "int16_t" || rest == "int32_t" ||
            rest == "int64_t" || rest == "uint8_t" || rest == "uint16_t" ||
            rest == "uint32_t" || rest == "uint64_t" || rest == "size_t" ||
            rest == "ptrdiff_t" || rest == "intptr_t" || rest == "uintptr_t") {
            return std::string(rest);
        }
    }
    if (t == "signed int") return "int";
    if (t == "unsigned int") return "unsigned";
    return t;
}

[[nodiscard]] std::string canonical_struct_stem(std::string_view name) {
    static constexpr std::string_view kSuffixes[] = {
        "_Mirror", "_mirror", "_ABI", "_abi", "_Abi", "Mirror"};
    for (std::string_view sfx : kSuffixes) {
        if (name.size() > sfx.size() + 2 &&
            name.compare(name.size() - sfx.size(), sfx.size(), sfx) == 0) {
            return std::string(name.substr(0, name.size() - sfx.size()));
        }
    }
    return std::string(name);
}

[[nodiscard]] std::optional<bool> eval_pp_const_expr(std::string_view raw) {
    std::string expr = collapse_ws(raw);
    while (expr.size() >= 2 && expr.front() == '(' && expr.back() == ')') {
        int depth = 0;
        bool outer = true;
        for (std::size_t i = 0; i < expr.size(); ++i) {
            if (expr[i] == '(') ++depth;
            else if (expr[i] == ')') {
                --depth;
                if (depth == 0 && i + 1 < expr.size()) {
                    outer = false;
                    break;
                }
            }
        }
        if (!outer || depth != 0) break;
        expr = collapse_ws(std::string_view(expr).substr(1, expr.size() - 2));
    }
    if (expr.empty()) return std::nullopt;
    if (expr.front() == '!') {
        const auto inner = eval_pp_const_expr(std::string_view(expr).substr(1));
        if (!inner.has_value()) return std::nullopt;
        return !(*inner);
    }
    if (expr == "false") return false;
    if (expr == "true") return true;
    std::string cleaned;
    for (char c : expr) {
        if (c != '\'') cleaned.push_back(c);
    }
    while (!cleaned.empty()) {
        const char lc = static_cast<char>(std::tolower(static_cast<unsigned char>(cleaned.back())));
        if (lc == 'u' || lc == 'l') cleaned.pop_back();
        else break;
    }
    if (cleaned.empty()) return std::nullopt;
    int base = 10;
    std::size_t pos = 0;
    if (cleaned.size() >= 2 && cleaned[0] == '0' && (cleaned[1] == 'x' || cleaned[1] == 'X')) {
        base = 16; pos = 2;
    } else if (cleaned.size() >= 2 && cleaned[0] == '0' && (cleaned[1] == 'b' || cleaned[1] == 'B')) {
        base = 2; pos = 2;
    } else if (cleaned.size() >= 2 && cleaned[0] == '0') {
        base = 8; pos = 1;
    }
    if (pos >= cleaned.size()) return std::nullopt;
    std::uint64_t val = 0;
    for (std::size_t i = pos; i < cleaned.size(); ++i) {
        const char c = cleaned[i];
        int d = -1;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
        else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
        if (d < 0 || d >= base) return std::nullopt;
        val = val * static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(d);
    }
    return val != 0;
}

[[nodiscard]] std::string strip_dead_pp_branches(std::string_view src) {
    struct Frame {
        bool parent_active = true;
        bool cur_active    = true;
        bool any_taken     = false;
        bool known         = false;
    };
    std::vector<Frame> stack;
    std::string out;
    out.reserve(src.size());
    std::size_t at = 0;
    while (at < src.size()) {
        const std::size_t nl = src.find('\n', at);
        const std::string_view raw =
            src.substr(at, nl == std::string_view::npos ? std::string_view::npos : nl - at);
        const std::string line = collapse_ws(raw);
        bool is_cond = false;
        if (!line.empty() && line[0] == '#') {
            std::size_t p = 1;
            while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
            const std::size_t ks = p;
            while (p < line.size() && is_ident_char(line[p])) ++p;
            const std::string_view kw = std::string_view(line).substr(ks, p - ks);
            const std::string rest = collapse_ws(std::string_view(line).substr(p));
            const bool parent = stack.empty() || stack.back().cur_active;
            if (kw == "if") {
                const auto cond = eval_pp_const_expr(rest);
                if (cond.has_value()) {
                    stack.push_back({parent, parent && *cond, *cond, true});
                } else {
                    stack.push_back({parent, parent, false, false});
                }
                is_cond = true;
            } else if (kw == "ifdef" || kw == "ifndef") {
                stack.push_back({parent, parent, false, false});
                is_cond = true;
            } else if (kw == "elif") {
                if (!stack.empty()) {
                    Frame& fr = stack.back();
                    if (!fr.parent_active || (fr.known && fr.any_taken)) {
                        fr.cur_active = false;
                    } else {
                        const auto cond = eval_pp_const_expr(rest);
                        if (cond.has_value()) {
                            fr.cur_active = *cond;
                            fr.any_taken  = fr.any_taken || *cond;
                            fr.known      = true;
                        } else {
                            fr.cur_active = true;
                            fr.known      = false;
                        }
                    }
                }
                is_cond = true;
            } else if (kw == "else") {
                if (!stack.empty()) {
                    Frame& fr = stack.back();
                    if (!fr.parent_active) {
                        fr.cur_active = false;
                    } else if (fr.known) {
                        fr.cur_active = !fr.any_taken;
                        fr.any_taken  = true;
                    } else {
                        fr.cur_active = true;
                    }
                }
                is_cond = true;
            } else if (kw == "endif") {
                if (!stack.empty()) stack.pop_back();
                is_cond = true;
            }
        }
        const bool active = stack.empty() || stack.back().cur_active;
        if (!is_cond && active) {
            out.append(raw.data(), raw.size());
        }
        if (nl != std::string_view::npos) {
            out.push_back('\n');
            at = nl + 1;
        } else {
            break;
        }
    }
    return out;
}

[[nodiscard]] std::string extract_enum_underlying_type(std::string_view sig) {
    const std::size_t colon = sig.find(" : ");
    if (colon == std::string_view::npos) return {};
    const std::size_t start = colon + 3;
    std::size_t end = start;
    while (end < sig.size() && sig[end] != '{' && sig[end] != ';') ++end;
    return normalize_int_type_name(sig.substr(start, end - start));
}

[[nodiscard]] bool is_enum_fwd_signature(std::string_view sig) {
    return sig.size() >= 2 && sig.substr(sig.size() - 2) == " ;";
}

[[nodiscard]] std::vector<std::string> extract_struct_field_types(std::string_view sig) {
    std::vector<std::string> types;
    const std::size_t ob = sig.find('{');
    const std::size_t cb = sig.rfind('}');
    if (ob == std::string_view::npos || cb == std::string_view::npos || cb <= ob) {
        return types;
    }
    const std::string_view body = sig.substr(ob + 1, cb - ob - 1);
    std::size_t start = 0;
    while (start <= body.size()) {
        const std::size_t sc = body.find(';', start);
        std::string stmt = collapse_ws(
            body.substr(start, sc == std::string_view::npos ? std::string_view::npos : sc - start));
        if (!stmt.empty() && stmt.find('(') == std::string::npos &&
            stmt.rfind("public:", 0) != 0 && stmt.rfind("private:", 0) != 0 &&
            stmt.rfind("protected:", 0) != 0 && stmt.rfind("using ", 0) != 0 &&
            stmt.rfind("typedef ", 0) != 0 && stmt.rfind("static ", 0) != 0 &&
            stmt.rfind("constexpr ", 0) != 0 && stmt.rfind("enum ", 0) != 0 &&
            stmt.rfind("friend ", 0) != 0) {
            const std::size_t eq = stmt.find('=');
            if (eq != std::string::npos) stmt = collapse_ws(std::string_view(stmt).substr(0, eq));
            const std::size_t sp = stmt.find_last_of(" \t");
            if (sp != std::string::npos) {
                std::string ftype = normalize_int_type_name(std::string_view(stmt).substr(0, sp));
                std::string fname = collapse_ws(std::string_view(stmt).substr(sp + 1));
                while (!fname.empty() && (fname.front() == '*' || fname.front() == '&')) {
                    ftype.push_back(fname.front());
                    fname.erase(fname.begin());
                }
                const std::size_t brk = fname.find('[');
                if (brk != std::string::npos) {
                    ftype += fname.substr(brk);
                    fname = fname.substr(0, brk);
                }
                if (!ftype.empty() && !fname.empty() && is_ident_char(fname.front())) {
                    types.push_back(std::move(ftype));
                }
            }
        }
        if (sc == std::string_view::npos) break;
        start = sc + 1;
    }
    return types;
}

void extract_file_symbols(const RepoFileUnit&        file,
                          std::vector<SymbolSignature>& defs,
                          std::vector<std::string>&     refs) {
    const std::string clean = strip_dead_pp_branches(strip_comments_and_strings(file.content));
    const auto&       kw    = cpp_keywords();

    // 1. Extract struct / class / enum definitions with bodies.
    std::size_t pos = 0;
    while (pos < clean.size()) {
        std::string found_kind;
        std::size_t kw_pos = std::string::npos;
        for (std::string_view k : {"struct", "class", "enum"}) {
            std::size_t p = clean.find(k, pos);
            while (p != std::string::npos) {
                const bool l_ok = (p == 0) || !is_ident_char(clean[p - 1]);
                const bool r_ok = (p + k.size() < clean.size()) &&
                                  !is_ident_char(clean[p + k.size()]);
                if (l_ok && r_ok) {
                    if (kw_pos == std::string::npos || p < kw_pos) {
                        kw_pos     = p;
                        found_kind = std::string(k);
                    }
                    break;
                }
                p = clean.find(k, p + k.size());
            }
        }
        if (kw_pos == std::string::npos) {
            break;
        }
        std::size_t i = kw_pos + found_kind.size();
        while (i < clean.size() && std::isspace(static_cast<unsigned char>(clean[i]))) {
            ++i;
        }
        // Handle "enum class Name" or "enum struct Name".
        bool is_scoped_enum = false;
        if (found_kind == "enum") {
            if (clean.compare(i, 5, "class") == 0 &&
                (i + 5 < clean.size()) && !is_ident_char(clean[i + 5])) {
                is_scoped_enum = true;
                i += 5;
                while (i < clean.size() && std::isspace(static_cast<unsigned char>(clean[i]))) {
                    ++i;
                }
            } else if (clean.compare(i, 6, "struct") == 0 &&
                       (i + 6 < clean.size()) && !is_ident_char(clean[i + 6])) {
                is_scoped_enum = true;
                i += 6;
                while (i < clean.size() && std::isspace(static_cast<unsigned char>(clean[i]))) {
                    ++i;
                }
            }
        }
        if (i < clean.size() && is_ident_start(clean[i])) {
            const std::size_t name_start = i;
            while (i < clean.size() && is_ident_char(clean[i])) {
                ++i;
            }
            const std::string name = clean.substr(name_start, i - name_start);
            std::size_t j = i;
            while (j < clean.size() && clean[j] != '{' && clean[j] != ';' && clean[j] != ',' &&
                   clean[j] != '>' && clean[j] != ')') {
                ++j;
            }
            // Extract optional enum underlying type ": <type>".
            std::string enum_utype;
            if (found_kind == "enum") {
                const std::string_view between =
                    std::string_view(clean).substr(i, j - i);
                const std::size_t colon = between.find(':');
                if (colon != std::string_view::npos) {
                    enum_utype = normalize_int_type_name(between.substr(colon + 1));
                }
            }
            // Capture enum forward declarations with explicit underlying type:
            //   enum class Foo : uint16_t;   or   enum Foo : int32_t;
            if (found_kind == "enum" && !enum_utype.empty() &&
                j < clean.size() && clean[j] == ';') {
                SymbolSignature sig;
                sig.name      = name;
                sig.kind      = "enum";
                sig.signature = "enum " + name + " : " + enum_utype + " ;";
                sig.file_path = file.path;
                defs.push_back(std::move(sig));
                pos = kw_pos + found_kind.size();
                continue;
            }
            if (j < clean.size() && clean[j] == '{') {
                int         depth      = 1;
                std::size_t body_start = j + 1;
                std::size_t k          = body_start;
                while (k < clean.size() && depth > 0) {
                    if (clean[k] == '{') {
                        ++depth;
                    } else if (clean[k] == '}') {
                        --depth;
                    }
                    ++k;
                }
                if (depth == 0) {
                    const std::string body =
                        collapse_ws(std::string_view(clean).substr(body_start, k - 1 - body_start));
                    SymbolSignature sig;
                    sig.name      = name;
                    sig.kind      = found_kind;
                    if (found_kind == "enum") {
                        const std::string eff_u =
                            !enum_utype.empty() ? enum_utype : (is_scoped_enum ? "int" : "");
                        if (!eff_u.empty()) {
                            sig.signature = "enum " + name + " : " + eff_u + " { " + body + " }";
                        } else {
                            sig.signature = "enum " + name + " { " + body + " }";
                        }
                    } else {
                        sig.signature = found_kind + " " + name + " { " + body + " }";
                    }
                    sig.file_path = file.path;
                    defs.push_back(std::move(sig));
                    pos = kw_pos + found_kind.size();
                    continue;
                }
            }
        }
        pos = kw_pos + found_kind.size();
    }

    // 2. Extract top-level / namespace-level free function declarations and definitions.
    // Track brace depth ignoring namespace bodies so member functions/if/for inside bodies aren't mistaken.
    std::vector<bool> brace_is_namespace;
    int               fn_depth = 0;
    std::size_t       i        = 0;
    std::string       stmt;
    while (i < clean.size()) {
        const char c = clean[i];
        if (c == '#') {
            while (i < clean.size() && clean[i] != '\n') {
                ++i;
            }
            continue;
        }
        if (c == '{') {
            const std::string s = collapse_ws(stmt);
            const bool is_ns = (s.rfind("namespace", 0) == 0);
            const bool is_type = (s.rfind("struct ", 0) == 0 || s.rfind("class ", 0) == 0 ||
                                  s.rfind("enum ", 0) == 0 || s.rfind("union ", 0) == 0);
            if (fn_depth == 0 && !is_ns && !is_type) {
                const auto lparen = s.find('(');
                const auto rparen = s.rfind(')');
                if (lparen != std::string::npos && rparen != std::string::npos && rparen > lparen) {
                    std::string before = collapse_ws(std::string_view(s).substr(0, lparen));
                    // Extract function name at end of `before`.
                    std::size_t ne = before.size();
                    std::size_t ns = ne;
                    while (ns > 0 && (is_ident_char(before[ns - 1]) || before[ns - 1] == ':')) {
                        --ns;
                    }
                    std::string full_name = before.substr(ns, ne - ns);
                    std::string ret_part  = collapse_ws(std::string_view(before).substr(0, ns));
                    if (!full_name.empty() && !ret_part.empty() &&
                        kw.find(full_name) == kw.end() &&
                        ret_part.find('=') == std::string::npos &&
                        ret_part.find("return") == std::string::npos) {
                        const auto col = full_name.rfind("::");
                        const std::string short_name =
                            (col == std::string::npos) ? full_name : full_name.substr(col + 2);
                        const std::string params = s.substr(lparen + 1, rparen - lparen - 1);
                        SymbolSignature sig;
                        sig.name      = short_name;
                        sig.kind      = "func";
                        sig.signature = normalize_func_sig(ret_part, params);
                        sig.file_path = file.path;
                        defs.push_back(std::move(sig));
                    }
                }
            }
            brace_is_namespace.push_back(is_ns);
            if (!is_ns) {
                ++fn_depth;
            }
            stmt.clear();
            ++i;
            continue;
        }
        if (c == '}') {
            if (!brace_is_namespace.empty()) {
                if (!brace_is_namespace.back() && fn_depth > 0) {
                    --fn_depth;
                }
                brace_is_namespace.pop_back();
            }
            stmt.clear();
            ++i;
            continue;
        }
        if (c == ';') {
            if (fn_depth == 0) {
                const std::string s = collapse_ws(stmt);
                const auto lparen = s.find('(');
                const auto rparen = s.rfind(')');
                if (lparen != std::string::npos && rparen != std::string::npos && rparen > lparen &&
                    s.find("using ") != 0 && s.find("typedef ") != 0 && s.find("return ") != 0) {
                    std::string before = collapse_ws(std::string_view(s).substr(0, lparen));
                    std::size_t ne     = before.size();
                    std::size_t ns     = ne;
                    while (ns > 0 && (is_ident_char(before[ns - 1]) || before[ns - 1] == ':')) {
                        --ns;
                    }
                    std::string full_name = before.substr(ns, ne - ns);
                    std::string ret_part  = collapse_ws(std::string_view(before).substr(0, ns));
                    if (!full_name.empty() && !ret_part.empty() &&
                        kw.find(full_name) == kw.end() &&
                        ret_part.find('=') == std::string::npos) {
                        const auto col = full_name.rfind("::");
                        const std::string short_name =
                            (col == std::string::npos) ? full_name : full_name.substr(col + 2);
                        const std::string params = s.substr(lparen + 1, rparen - lparen - 1);
                        SymbolSignature sig;
                        sig.name      = short_name;
                        sig.kind      = "func";
                        sig.signature = normalize_func_sig(ret_part, params);
                        sig.file_path = file.path;
                        defs.push_back(std::move(sig));
                    }
                }
            }
            stmt.clear();
            ++i;
            continue;
        }
        stmt.push_back(c);
        ++i;
    }

    // 3. Collect identifier references (excluding keywords & very short names).
    std::set<std::string> ref_set;
    std::size_t           t = 0;
    while (t < clean.size()) {
        if (clean[t] == '#') {
            while (t < clean.size() && clean[t] != '\n') {
                ++t;
            }
            continue;
        }
        if (is_ident_start(clean[t])) {
            const std::size_t s = t;
            while (t < clean.size() && is_ident_char(clean[t])) {
                ++t;
            }
            const std::string id = clean.substr(s, t - s);
            if (id.size() >= 3 && kw.find(id) == kw.end()) {
                ref_set.insert(id);
            }
        } else {
            ++t;
        }
    }
    refs.assign(ref_set.begin(), ref_set.end());
}

[[nodiscard]] SheafLeafCertificate default_extract_leaf(const std::vector<RepoFileUnit>& files,
                                                        const std::string&               node_id,
                                                        const std::string&               module_key) {
    SheafLeafCertificate cert;
    cert.node_id    = node_id;
    cert.module_key = module_key;

    std::string digest_input;
    std::set<std::string> def_names;
    std::set<std::string> ref_names;

    for (const auto& f : files) {
        cert.files.push_back(f.path);
        cert.total_bytes += f.content.size();
        cert.token_estimate += estimate_tokens(f.content);
        const std::string fsha = f.sha256.empty() ? sha256_hex(f.content) : f.sha256;
        digest_input += f.path;
        digest_input += ':';
        digest_input += fsha;
        digest_input += '\n';

        std::vector<SymbolSignature> fdefs;
        std::vector<std::string>     frefs;
        extract_file_symbols(f, fdefs, frefs);
        for (auto& d : fdefs) {
            def_names.insert(d.name);
            cert.definitions.push_back(std::move(d));
        }
        for (auto& r : frefs) {
            ref_names.insert(std::move(r));
        }
    }
    cert.sha256 = sha256_hex(digest_input);
    cert.references.assign(ref_names.begin(), ref_names.end());
    for (const auto& r : ref_names) {
        if (def_names.find(r) == def_names.end()) {
            cert.unresolved_symbols.push_back(r);
        }
    }

    std::ostringstream sum;
    sum << "[LEAF_CERT id=" << cert.node_id
        << " module=" << cert.module_key
        << " files=" << cert.files.size()
        << " bytes=" << cert.total_bytes
        << " defs=" << cert.definitions.size()
        << " unresolved=" << cert.unresolved_symbols.size()
        << " sha256=" << cert.sha256.substr(0, 16) << "]";
    for (const auto& d : cert.definitions) {
        sum << "\n  def " << d.kind << " " << d.name << " :: " << d.signature
            << " (" << d.file_path << ")";
    }
    cert.summary = sum.str();
    return cert;
}

[[nodiscard]] std::vector<SheafConflict> default_glue_check(const SheafLeafCertificate& left,
                                                            const SheafLeafCertificate& right) {
    std::vector<SheafConflict> out;
    // Group definitions by symbol name and kind on each side.
    std::map<std::pair<std::string, std::string>, std::vector<const SymbolSignature*>> left_map;
    std::map<std::pair<std::string, std::string>, std::vector<const SymbolSignature*>> right_map;

    for (const auto& d : left.definitions) {
        left_map[{d.kind, d.name}].push_back(&d);
    }
    for (const auto& d : right.definitions) {
        right_map[{d.kind, d.name}].push_back(&d);
    }

    for (const auto& [key, lvec] : left_map) {
        const auto rit = right_map.find(key);
        if (rit == right_map.end()) {
            continue;
        }
        const auto& rvec = rit->second;
        const auto& [kind, name] = key;
        if (kind == "struct" || kind == "class") {
            // Types must have identical normalized layout/body across files (H1 == 0).
            const SymbolSignature* ld = lvec.front();
            for (const SymbolSignature* rd : rvec) {
                if (ld->signature != rd->signature) {
                    SheafConflict c;
                    c.symbol_name = name;
                    c.kind        = kind + "-abi-mismatch";
                    c.left_file   = ld->file_path;
                    c.left_sig    = ld->signature;
                    c.right_file  = rd->file_path;
                    c.right_sig   = rd->signature;
                    c.detail      = "Incompatible " + kind + " definition for " + name;
                    out.push_back(std::move(c));
                }
            }
        } else if (kind == "enum") {
            for (const SymbolSignature* ld : lvec) {
                for (const SymbolSignature* rd : rvec) {
                    const bool l_fwd = is_enum_fwd_signature(ld->signature);
                    const bool r_fwd = is_enum_fwd_signature(rd->signature);
                    const std::string lu = extract_enum_underlying_type(ld->signature);
                    const std::string ru = extract_enum_underlying_type(rd->signature);
                    if (l_fwd || r_fwd) {
                        if (!lu.empty() && !ru.empty() && lu != ru) {
                            SheafConflict c;
                            c.symbol_name = name;
                            c.kind        = "enum-abi-mismatch";
                            c.left_file   = ld->file_path;
                            c.left_sig    = ld->signature;
                            c.right_file  = rd->file_path;
                            c.right_sig   = rd->signature;
                            c.detail      = "Conflicting enum underlying type for " + name +
                                            ": " + lu + " vs " + ru;
                            out.push_back(std::move(c));
                        }
                    } else if (ld->signature != rd->signature) {
                        SheafConflict c;
                        c.symbol_name = name;
                        c.kind        = "enum-abi-mismatch";
                        c.left_file   = ld->file_path;
                        c.left_sig    = ld->signature;
                        c.right_file  = rd->file_path;
                        c.right_sig   = rd->signature;
                        c.detail      = "Incompatible enum definition for " + name;
                        out.push_back(std::move(c));
                    }
                }
            }
        } else if (kind == "func") {
            // Cross-file function signatures must share a consistent ABI when single-declared
            // on each side (or no signature overlap at all).
            std::set<std::string> lsigs;
            std::set<std::string> rsigs;
            for (const SymbolSignature* ld : lvec) {
                lsigs.insert(ld->signature);
            }
            for (const SymbolSignature* rd : rvec) {
                rsigs.insert(rd->signature);
            }
            bool any_match = false;
            for (const auto& ls : lsigs) {
                if (rsigs.find(ls) != rsigs.end()) {
                    any_match = true;
                    break;
                }
            }
            if (!any_match) {
                SheafConflict c;
                c.symbol_name = name;
                c.kind        = "function-abi-mismatch";
                c.left_file   = lvec.front()->file_path;
                c.left_sig    = lvec.front()->signature;
                c.right_file  = rvec.front()->file_path;
                c.right_sig   = rvec.front()->signature;
                c.detail      = "Incompatible function signature for " + name;
                out.push_back(std::move(c));
            }
        }
    }

    // Compare canonical mirror / layout-alias struct pairs (e.g. Foo vs Foo_Mirror).
    std::map<std::string, std::vector<const SymbolSignature*>> left_stems;
    std::map<std::string, std::vector<const SymbolSignature*>> right_stems;
    for (const auto& d : left.definitions) {
        if (d.kind == "struct" || d.kind == "class") {
            left_stems[canonical_struct_stem(d.name)].push_back(&d);
        }
    }
    for (const auto& d : right.definitions) {
        if (d.kind == "struct" || d.kind == "class") {
            right_stems[canonical_struct_stem(d.name)].push_back(&d);
        }
    }
    std::set<std::pair<std::string, std::string>> seen_mirror_pairs;
    for (const auto& [stem, lvec] : left_stems) {
        const auto rit = right_stems.find(stem);
        if (rit == right_stems.end()) continue;
        for (const SymbolSignature* ld : lvec) {
            for (const SymbolSignature* rd : rit->second) {
                if (ld->name == rd->name) continue; // Exact match already handled.
                const auto pkey = (ld->name < rd->name)
                                      ? std::make_pair(ld->name, rd->name)
                                      : std::make_pair(rd->name, ld->name);
                if (!seen_mirror_pairs.insert(pkey).second) continue;
                const auto ltypes = extract_struct_field_types(ld->signature);
                const auto rtypes = extract_struct_field_types(rd->signature);
                bool mismatch = (ltypes.size() != rtypes.size());
                std::string detail;
                if (!mismatch) {
                    for (std::size_t idx = 0; idx < ltypes.size(); ++idx) {
                        if (ltypes[idx] != rtypes[idx]) {
                            mismatch = true;
                            detail = "field[" + std::to_string(idx) + "] " +
                                     ltypes[idx] + " vs " + rtypes[idx];
                            break;
                        }
                    }
                } else {
                    detail = "field count " + std::to_string(ltypes.size()) +
                             " vs " + std::to_string(rtypes.size());
                }
                if (mismatch) {
                    SheafConflict c;
                    c.symbol_name = stem;
                    c.kind        = "struct-mirror-abi-mismatch";
                    c.left_file   = ld->file_path;
                    c.left_sig    = ld->signature;
                    c.right_file  = rd->file_path;
                    c.right_sig   = rd->signature;
                    c.detail      = "ABI mirror layout mismatch for " + ld->name +
                                    " vs " + rd->name + ": " + detail;
                    out.push_back(std::move(c));
                }
            }
        }
    }
    return out;
}

[[nodiscard]] SheafLeafCertificate merge_certs(const SheafLeafCertificate& a,
                                                 const SheafLeafCertificate& b,
                                                 const std::string&          node_id) {
    SheafLeafCertificate m;
    m.node_id        = node_id;
    m.module_key     = (a.module_key == b.module_key) ? a.module_key : (a.module_key + "+" + b.module_key);
    m.total_bytes    = a.total_bytes + b.total_bytes;
    m.token_estimate = a.token_estimate + b.token_estimate;
    m.files          = a.files;
    m.files.insert(m.files.end(), b.files.begin(), b.files.end());
    m.definitions = a.definitions;
    m.definitions.insert(m.definitions.end(), b.definitions.begin(), b.definitions.end());

    std::set<std::string> def_names;
    for (const auto& d : m.definitions) {
        def_names.insert(d.name);
    }
    std::set<std::string> ref_set(a.references.begin(), a.references.end());
    ref_set.insert(b.references.begin(), b.references.end());
    m.references.assign(ref_set.begin(), ref_set.end());
    for (const auto& r : ref_set) {
        if (def_names.find(r) == def_names.end()) {
            m.unresolved_symbols.push_back(r);
        }
    }
    m.sha256  = sha256_hex(a.sha256 + "|" + b.sha256);
    m.summary = a.summary + "\n" + b.summary;
    return m;
}

[[nodiscard]] std::string compute_files_sha256(const std::vector<RepoFileUnit>& files) {
    std::string raw;
    for (const auto& f : files) {
        raw += f.path;
        raw += ':';
        raw += f.sha256.empty() ? sha256_hex(f.content) : f.sha256;
        raw += '\n';
    }
    return sha256_hex(raw);
}

[[nodiscard]] std::string make_masked_handle_text(const std::string& id,
                                                  std::size_t        file_count,
                                                  std::uint64_t      bytes,
                                                  const std::string& sha16) {
    std::ostringstream oss;
    oss << "[MASKED_SUBTREE id=" << id
        << " files=" << file_count
        << " bytes=" << bytes
        << " sha256=" << sha16 << "]";
    return oss.str();
}

} // namespace

// ---------------------------------------------------------------------------
// RecursionBudget helpers
// ---------------------------------------------------------------------------
std::uint32_t RecursionBudget::effective_max_depth() const noexcept {
    return std::min(max_depth, kHardMaxDepth);
}

double RecursionBudget::effective_edfl_threshold() const noexcept {
    if (std::isfinite(edfl_stop_threshold) && edfl_stop_threshold > 0.0) {
        return edfl_stop_threshold;
    }
    const double alpha = (std::isfinite(edfl_alpha) && edfl_alpha > 0.0)
                             ? std::min(edfl_alpha, 1.0)
                             : kDefaultEdflAlpha;
    return 1.0 / alpha;
}

double RecursionBudget::effective_max_rho() const noexcept {
    if (std::isfinite(max_rho) && max_rho > 0.0) {
        return max_rho;
    }
    return kDefaultMaxRho;
}

double RecursionBudget::effective_contraction_tol() const noexcept {
    if (std::isfinite(contraction_tol) && contraction_tol >= 0.0) {
        return contraction_tol;
    }
    return kDefaultContractionTol;
}

// ---------------------------------------------------------------------------
// SHA-256 & Clopper-Pearson
// ---------------------------------------------------------------------------
std::string sha256_hex(std::string_view data) {
    std::array<std::uint32_t, 8> state = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };

    const auto*   bytes     = reinterpret_cast<const std::uint8_t*>(data.data());
    std::size_t   remaining = data.size();
    std::size_t   offset    = 0;
    while (remaining >= 64) {
        sha256_compress(state, bytes + offset);
        offset += 64;
        remaining -= 64;
    }

    std::uint8_t tail[128]{};
    if (remaining > 0) {
        std::memcpy(tail, bytes + offset, remaining);
    }
    tail[remaining] = 0x80u;
    const std::size_t padded_len = (remaining < 56) ? 64 : 128;
    const std::uint64_t bit_len  = static_cast<std::uint64_t>(data.size()) * 8u;
    for (int i = 0; i < 8; ++i) {
        tail[padded_len - 1 - i] = static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xffu);
    }
    sha256_compress(state, tail);
    if (padded_len == 128) {
        sha256_compress(state, tail + 64);
    }

    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(64);
    for (std::size_t i = 0; i < 8; ++i) {
        for (int j = 0; j < 4; ++j) {
            const std::uint8_t b =
                static_cast<std::uint8_t>((state[i] >> ((3 - j) * 8)) & 0xffu);
            out[i * 8 + j * 2]     = kHex[(b >> 4u) & 0x0fu];
            out[i * 8 + j * 2 + 1] = kHex[b & 0x0fu];
        }
    }
    return out;
}

double clopper_pearson_lower_bound(std::uint64_t successes,
                                   std::uint64_t trials,
                                   double        alpha) {
    if (trials == 0 || successes == 0 || !std::isfinite(alpha) || alpha <= 0.0 || alpha >= 1.0) {
        return 0.0;
    }
    if (successes >= trials) {
        return std::pow(alpha, 1.0 / static_cast<double>(trials));
    }

    const double a = static_cast<double>(successes);
    const double b = static_cast<double>(trials - successes + 1);

    // Solve I_p(k, n - k + 1) = alpha for p in (0, 1) via bisection.
    double lo = 0.0;
    double hi = 1.0;
    for (int iter = 0; iter < 100; ++iter) {
        const double mid = 0.5 * (lo + hi);
        const double cdf = regularized_incomplete_beta(a, b, mid);
        if (cdf < alpha) {
            lo = mid;
        } else {
            hi = mid;
        }
        if (hi - lo <= 1e-13) {
            break;
        }
    }
    return 0.5 * (lo + hi);
}

// ---------------------------------------------------------------------------
// Subsystem 1: Bounded Recursive Latent Settlement
// ---------------------------------------------------------------------------
LatentSettleResult run_recursive_latent_settle(
    const LatentState&     init_state,
    const RecursionBudget& budget,
    const LatentStepFn&    step_fn,
    const LatentEValueFn&  e_value_fn) {
    const auto start = SteadyClock::now();

    LatentSettleResult res;
    res.final_state = init_state;

    const std::uint32_t max_depth = budget.effective_max_depth();
    const double        tol       = budget.effective_contraction_tol();
    const double        max_rho   = budget.effective_max_rho();
    const double        edfl_th   = budget.effective_edfl_threshold();

    auto finalize = [&]() {
        res.telemetry.elapsed_ms = elapsed_ms_since(start);
        std::string canonical    = "latent_settle";
        append_budget_for_hash(canonical, budget);
        canonical += "|ok=";
        canonical += (res.ok ? '1' : '0');
        canonical += "|conv=";
        canonical += (res.converged ? '1' : '0');
        canonical += "|rounds=";
        canonical += std::to_string(res.rounds_run);
        canonical += "|state=";
        canonical += hash_latent_state(res.final_state);
        for (double d : res.step_norms) {
            canonical += "|sn=";
            canonical += format_double_exact(d);
        }
        for (double r : res.rho_history) {
            canonical += "|rh=";
            canonical += format_double_exact(r);
        }
        for (double ev : res.e_value_history) {
            canonical += "|eh=";
            canonical += format_double_exact(ev);
        }
        append_telemetry_for_hash(canonical, res.telemetry);
        res.telemetry.receipt_sha256 = sha256_hex(canonical);
        return res;
    };

    if (!all_finite(init_state)) {
        res.ok                      = false;
        res.telemetry.nodata_reason = "NODATA:non-finite-state";
        return finalize();
    }

    res.telemetry.nodes_visited = 1;

    if (max_depth == 0) {
        res.telemetry.flat_control = true;
        res.ok                     = true;
        return finalize();
    }

    if (!step_fn) {
        res.ok                      = false;
        res.telemetry.nodata_reason = "NODATA:missing-step-fn";
        return finalize();
    }

    std::unordered_set<std::string> visited_hashes;
    visited_hashes.insert(hash_latent_state(init_state));

    LatentState prev = init_state;
    for (std::uint32_t r = 1; r <= max_depth; ++r) {
        const std::uint64_t step_tokens =
            std::max<std::uint64_t>(1, static_cast<std::uint64_t>(prev.size()));
        if (res.telemetry.nodes_visited >= budget.max_nodes ||
            res.telemetry.tokens_used + step_tokens > budget.max_tokens ||
            wall_budget_exceeded(start, budget)) {
            res.telemetry.stopped_budget = true;
            res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
            break;
        }

        LatentState next = step_fn(prev, r);
        res.telemetry.nodes_visited += 1;
        res.telemetry.tokens_used += step_tokens;
        res.telemetry.depth_reached = r;
        res.rounds_run              = r;

        if (next.size() != prev.size()) {
            res.ok                      = false;
            res.telemetry.nodata_reason = "NODATA:state-dim-mismatch";
            break;
        }
        if (!all_finite(next)) {
            res.ok                      = false;
            res.telemetry.nodata_reason = "NODATA:non-finite-state";
            break;
        }

        const double d_r = l2_diff(prev, next);
        if (!std::isfinite(d_r)) {
            res.ok                      = false;
            res.telemetry.nodata_reason = "NODATA:non-finite-state";
            break;
        }

        res.step_norms.push_back(d_r);
        res.telemetry.final_delta = d_r;

        // Already converged within Banach contraction tolerance.
        if (d_r < tol) {
            if (e_value_fn) {
                const double e_val = e_value_fn(prev, next, r);
                if (std::isfinite(e_val) && e_val >= 0.0) {
                    res.e_value_history.push_back(e_val);
                    res.telemetry.last_e_value = e_val;
                }
            }
            res.converged   = true;
            res.final_state = std::move(next);
            break;
        }

        // After step 2 (r >= 2), check Banach spectral radius rho = d_r / d_{r-1}.
        if (res.step_norms.size() >= 2) {
            const double d_prev = res.step_norms[res.step_norms.size() - 2];
            const double rho    = (d_prev > 0.0)
                                      ? (d_r / d_prev)
                                      : std::numeric_limits<double>::infinity();
            res.rho_history.push_back(rho);
            res.telemetry.last_rho = rho;
            if (!std::isfinite(rho) || rho >= max_rho) {
                res.ok                                = false;
                res.telemetry.aborted_non_contractive = true;
                res.telemetry.nodata_reason           = "NODATA:recursive-non-contractive";
                // Fail-closed: retain previous valid state.
                res.final_state = std::move(prev);
                break;
            }
        }

        // Cycle detection (period >= 2 limit cycles where d_r >= tol).
        const std::string next_hash = hash_latent_state(next);
        if (visited_hashes.find(next_hash) != visited_hashes.end()) {
            res.ok                       = false;
            res.telemetry.cycles_blocked += 1;
            res.telemetry.nodata_reason  = "NODATA:recursive-cycle";
            res.final_state              = std::move(prev);
            break;
        }
        visited_hashes.insert(next_hash);

        // Sequential-EDFL anytime-valid early stop check.
        if (e_value_fn) {
            const double e_val = e_value_fn(prev, next, r);
            if (!std::isfinite(e_val) || e_val < 0.0) {
                res.ok                      = false;
                res.telemetry.nodata_reason = "NODATA:non-finite-e-value";
                res.final_state             = std::move(prev);
                break;
            }
            res.e_value_history.push_back(e_val);
            res.telemetry.last_e_value = e_val;
            if (e_val >= edfl_th) {
                res.converged              = true;
                res.telemetry.stopped_edfl = true;
                res.final_state            = std::move(next);
                break;
            }
        }

        prev            = std::move(next);
        res.final_state = prev;
    }

    return finalize();
}

// ---------------------------------------------------------------------------
// Subsystem 2: Fractal Sheaf Decomposition
// ---------------------------------------------------------------------------
FractalSheafResult run_fractal_sheaf_decompose(
    const std::vector<RepoFileUnit>& files,
    const std::string&               query,
    const RecursionBudget&           budget,
    const SheafLeafExtractFn&        leaf_extract_fn,
    const SheafGlueCheckFn&          glue_check_fn,
    std::size_t                      leaf_file_threshold,
    std::uint64_t                    leaf_token_threshold) {
    const auto start = SteadyClock::now();

    FractalSheafResult res;
    const std::uint32_t max_depth = budget.effective_max_depth();
    const std::size_t   file_cap  = std::max<std::size_t>(1, leaf_file_threshold);
    const std::uint64_t tok_cap   = std::max<std::uint64_t>(1, leaf_token_threshold);

    // Canonicalize input file metadata (sorted by path, SHA-256 populated).
    std::vector<RepoFileUnit> norm_files = files;
    for (auto& f : norm_files) {
        if (f.module_key.empty()) {
            f.module_key = parent_dir(f.path);
        }
        if (f.sha256.empty()) {
            f.sha256 = sha256_hex(f.content);
        }
    }
    std::sort(norm_files.begin(), norm_files.end(),
              [](const RepoFileUnit& a, const RepoFileUnit& b) {
                  return a.path < b.path;
              });

    const std::vector<std::string> query_terms = tokenize_query(query);

    auto finalize = [&]() {
        res.telemetry.elapsed_ms  = elapsed_ms_since(start);
        res.total_h1_obstructions = static_cast<std::uint32_t>(res.conflicts.size());
        std::sort(res.expanded_files.begin(), res.expanded_files.end());
        res.expanded_files.erase(
            std::unique(res.expanded_files.begin(), res.expanded_files.end()),
            res.expanded_files.end());
        std::sort(res.masked_files.begin(), res.masked_files.end());
        res.masked_files.erase(
            std::unique(res.masked_files.begin(), res.masked_files.end()),
            res.masked_files.end());

        std::string canonical = "fractal_sheaf";
        append_budget_for_hash(canonical, budget);
        canonical += "|q=";
        canonical += query;
        canonical += "|files=";
        canonical += compute_files_sha256(norm_files);
        canonical += "|h1=";
        canonical += std::to_string(res.total_h1_obstructions);
        canonical += "|exp=";
        canonical += std::to_string(res.subtrees_expanded);
        canonical += "|msk=";
        canonical += std::to_string(res.subtrees_masked);
        canonical += "|trunc=";
        canonical += (res.any_truncated ? '1' : '0');
        for (const auto& c : res.conflicts) {
            canonical += "|cf=";
            canonical += c.symbol_name + ":" + c.kind + ":" + c.left_file + ":" + c.right_file;
        }
        canonical += "|ctx=";
        canonical += sha256_hex(res.active_context);
        append_telemetry_for_hash(canonical, res.telemetry);
        res.telemetry.receipt_sha256 = sha256_hex(canonical);
        return res;
    };

    if (norm_files.empty()) {
        res.telemetry.nodata_reason = "NODATA:empty-files";
        return finalize();
    }

    auto extract_leaf = [&](const std::vector<RepoFileUnit>& group,
                            const std::string&               node_id,
                            const std::string&               module_key) -> SheafLeafCertificate {
        if (leaf_extract_fn) {
            auto cert = leaf_extract_fn(group, query);
            if (cert.node_id.empty()) {
                cert.node_id = node_id;
            }
            if (cert.module_key.empty()) {
                cert.module_key = module_key;
            }
            if (cert.files.empty()) {
                for (const auto& f : group) {
                    cert.files.push_back(f.path);
                    cert.total_bytes += f.content.size();
                    cert.token_estimate += estimate_tokens(f.content);
                }
            }
            if (cert.sha256.empty()) {
                cert.sha256 = compute_files_sha256(group);
            }
            return cert;
        }
        return default_extract_leaf(group, node_id, module_key);
    };

    auto glue_pair = [&](const SheafLeafCertificate& left,
                         const SheafLeafCertificate& right) -> std::vector<SheafConflict> {
        if (glue_check_fn) {
            return glue_check_fn(left, right);
        }
        return default_glue_check(left, right);
    };

    // Flat control (max_depth == 0): evaluate everything as one flat root leaf without partitioning.
    if (max_depth == 0) {
        res.telemetry.flat_control  = true;
        res.telemetry.depth_reached = 0;
        res.telemetry.nodes_visited = 1;
        std::uint64_t total_tokens  = 0;
        for (const auto& f : norm_files) {
            total_tokens += estimate_tokens(f.content);
        }
        if (res.telemetry.nodes_visited > budget.max_nodes ||
            total_tokens > budget.max_tokens ||
            wall_budget_exceeded(start, budget)) {
            res.any_truncated            = true;
            res.telemetry.stopped_budget = true;
            res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
            return finalize();
        }
        res.telemetry.tokens_used = total_tokens;
        auto flat_cert            = extract_leaf(norm_files, "flat_root", "flat");
        res.active_context        = flat_cert.summary;
        res.expanded_files        = flat_cert.files;
        res.subtrees_expanded     = 1;
        res.subtrees_masked       = 0;
        return finalize();
    }

    auto is_group_salient = [&](const std::vector<RepoFileUnit>& group) -> bool {
        if (query_terms.empty()) {
            return true;
        }
        for (const auto& f : group) {
            const std::string p_low = to_lower(f.path);
            const std::string m_low = to_lower(f.module_key);
            const std::string c_low = to_lower(f.content);
            for (const auto& term : query_terms) {
                if (p_low.find(term) != std::string::npos ||
                    m_low.find(term) != std::string::npos ||
                    c_low.find(term) != std::string::npos) {
                    return true;
                }
            }
        }
        return false;
    };

    struct MaskedEntry {
        MaskedSubtreeHandle       handle;
        std::vector<RepoFileUnit> files;
        std::string               module_key;
    };

    std::vector<MaskedEntry>          masked_entries;
    std::vector<SheafLeafCertificate> active_certs;
    std::unordered_set<std::string>   visited_hashes;
    std::uint32_t                     next_id = 0;

    auto check_budget_before_node = [&]() -> bool {
        if (res.telemetry.nodes_visited >= budget.max_nodes ||
            wall_budget_exceeded(start, budget)) {
            res.any_truncated            = true;
            res.telemetry.stopped_budget = true;
            res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
            return false;
        }
        return true;
    };

    // Recursively partition files along module_key, then balanced bisection.
    std::function<void(const std::vector<RepoFileUnit>&, std::uint32_t, const std::string&)>
        decompose = [&](const std::vector<RepoFileUnit>& group,
                        std::uint32_t                    depth,
                        const std::string&               node_label) {
            if (group.empty()) {
                return;
            }
            if (!check_budget_before_node()) {
                return;
            }

            const std::string g_sha = compute_files_sha256(group);
            if (visited_hashes.find(g_sha) != visited_hashes.end()) {
                res.telemetry.cycles_blocked += 1;
                return;
            }
            visited_hashes.insert(g_sha);

            res.telemetry.nodes_visited += 1;
            res.telemetry.depth_reached = std::max(res.telemetry.depth_reached, depth);

            std::uint64_t g_bytes  = 0;
            std::uint64_t g_tokens = 0;
            for (const auto& f : group) {
                g_bytes += f.content.size();
                g_tokens += estimate_tokens(f.content);
            }

            const std::string mod_key = group.front().module_key;
            bool same_module = true;
            for (const auto& f : group) {
                if (f.module_key != mod_key) {
                    same_module = false;
                    break;
                }
            }

            const bool at_leaf =
                (depth >= max_depth) || (group.size() <= file_cap && g_tokens <= tok_cap) ||
                (group.size() == 1);

            const bool salient = is_group_salient(group);

            // Low-salience subtree: preserve strictly as an opaque masked handle.
            if (!salient && depth > 0) {
                MaskedEntry me;
                me.handle.id        = node_label;
                me.handle.bytes     = g_bytes;
                me.handle.sha256_16 = g_sha.substr(0, 16);
                for (const auto& f : group) {
                    me.handle.files.push_back(f.path);
                }
                me.handle.handle_text = make_masked_handle_text(
                    me.handle.id, me.handle.files.size(), me.handle.bytes, me.handle.sha256_16);
                me.files      = group;
                me.module_key = same_module ? mod_key : "mixed";
                masked_entries.push_back(std::move(me));
                return;
            }

            if (at_leaf) {
                if (res.telemetry.tokens_used + g_tokens > budget.max_tokens) {
                    res.any_truncated            = true;
                    res.telemetry.stopped_budget = true;
                    res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
                    return;
                }
                res.telemetry.tokens_used += g_tokens;
                auto cert = extract_leaf(group, node_label, same_module ? mod_key : "mixed");
                active_certs.push_back(std::move(cert));
                return;
            }

            // Partition into left/right subtrees: first by module_key groups, else balanced bisection.
            std::vector<RepoFileUnit> left;
            std::vector<RepoFileUnit> right;
            if (!same_module) {
                std::map<std::string, std::vector<RepoFileUnit>> by_mod;
                for (const auto& f : group) {
                    by_mod[f.module_key].push_back(f);
                }
                const std::size_t half = by_mod.size() / 2;
                std::size_t       idx  = 0;
                for (auto& [mk, vec] : by_mod) {
                    (void)mk;
                    auto& dst = (idx < half) ? left : right;
                    for (auto& item : vec) {
                        dst.push_back(std::move(item));
                    }
                    ++idx;
                }
            } else {
                const std::size_t mid = group.size() / 2;
                left.assign(group.begin(), group.begin() + static_cast<std::ptrdiff_t>(mid));
                right.assign(group.begin() + static_cast<std::ptrdiff_t>(mid), group.end());
            }

            const std::uint32_t lid = ++next_id;
            const std::uint32_t rid = ++next_id;
            decompose(left, depth + 1, "sub_" + std::to_string(depth + 1) + "_" + std::to_string(lid));
            decompose(right, depth + 1, "sub_" + std::to_string(depth + 1) + "_" + std::to_string(rid));
        };

    decompose(norm_files, 0, "root");

    // Check conflicts across active leaf certificates bottom-up (and cross-file within multi-file leaves).
    auto check_all_conflicts = [&](const std::vector<SheafLeafCertificate>& certs,
                                   std::vector<SheafConflict>&              out_conflicts) {
        out_conflicts.clear();
        if (!glue_check_fn) {
            for (const auto& cert : certs) {
                if (cert.files.size() < 2) {
                    continue;
                }
                std::map<std::string, SheafLeafCertificate> by_file;
                for (const auto& d : cert.definitions) {
                    auto& fc = by_file[d.file_path];
                    fc.files = {d.file_path};
                    fc.definitions.push_back(d);
                }
                std::vector<SheafLeafCertificate> per_file;
                per_file.reserve(by_file.size());
                for (auto& [fp, fc] : by_file) {
                    (void)fp;
                    per_file.push_back(std::move(fc));
                }
                for (std::size_t i = 0; i < per_file.size(); ++i) {
                    for (std::size_t j = i + 1; j < per_file.size(); ++j) {
                        auto cf = default_glue_check(per_file[i], per_file[j]);
                        out_conflicts.insert(out_conflicts.end(), cf.begin(), cf.end());
                    }
                }
            }
        }
        if (certs.size() < 2) {
            return;
        }
        // Bottom-up binary tree gluing mirroring sheaf coboundary checks.
        std::vector<SheafLeafCertificate> level = certs;
        std::uint32_t                     glue_id = 0;
        while (level.size() > 1) {
            std::vector<SheafLeafCertificate> next_level;
            for (std::size_t i = 0; i < level.size(); i += 2) {
                if (i + 1 < level.size()) {
                    auto cf = glue_pair(level[i], level[i + 1]);
                    out_conflicts.insert(out_conflicts.end(), cf.begin(), cf.end());
                    next_level.push_back(merge_certs(
                        level[i], level[i + 1], "glue_" + std::to_string(++glue_id)));
                } else {
                    next_level.push_back(std::move(level[i]));
                }
            }
            level = std::move(next_level);
        }
    };

    check_all_conflicts(active_certs, res.conflicts);

    // Lazy expansion loop: expand masked subtrees ONLY when an unresolved symbol
    // is defined in the masked subtree or an H1 > 0 obstruction references it.
    bool          expanded_any = true;
    std::uint32_t lazy_rounds  = 0;
    while (expanded_any && !res.telemetry.stopped_budget && lazy_rounds < max_depth + 2) {
        expanded_any = false;
        ++lazy_rounds;

        std::set<std::string> unresolved_symbols;
        std::set<std::string> conflict_symbols;
        for (const auto& cert : active_certs) {
            for (const auto& sym : cert.unresolved_symbols) {
                unresolved_symbols.insert(sym);
            }
        }
        for (const auto& cf : res.conflicts) {
            conflict_symbols.insert(cf.symbol_name);
        }
        if (unresolved_symbols.empty() && conflict_symbols.empty()) {
            break;
        }

        for (auto& me : masked_entries) {
            if (me.handle.expanded) {
                continue;
            }
            std::string matched_sym;
            // First check conflict symbols by identifier mention (catches conflicting decls/uses).
            for (const auto& f : me.files) {
                for (const auto& sym : conflict_symbols) {
                    if (content_mentions_ident(f.content, sym)) {
                        matched_sym = sym;
                        break;
                    }
                }
                if (!matched_sym.empty()) {
                    break;
                }
            }
            // Then check whether this masked subtree actually defines an unresolved symbol.
            if (matched_sym.empty() && !unresolved_symbols.empty()) {
                for (const auto& f : me.files) {
                    std::vector<SymbolSignature> fdefs;
                    std::vector<std::string>     frefs;
                    extract_file_symbols(f, fdefs, frefs);
                    for (const auto& d : fdefs) {
                        if (unresolved_symbols.find(d.name) != unresolved_symbols.end()) {
                            matched_sym = d.name;
                            break;
                        }
                    }
                    if (!matched_sym.empty()) {
                        break;
                    }
                }
            }
            if (matched_sym.empty()) {
                continue;
            }

            std::uint64_t g_tokens = 0;
            for (const auto& f : me.files) {
                g_tokens += estimate_tokens(f.content);
            }
            if (res.telemetry.nodes_visited >= budget.max_nodes ||
                res.telemetry.tokens_used + g_tokens > budget.max_tokens ||
                wall_budget_exceeded(start, budget)) {
                res.any_truncated            = true;
                res.telemetry.stopped_budget = true;
                res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
                break;
            }

            res.telemetry.nodes_visited += 1;
            res.telemetry.tokens_used += g_tokens;
            me.handle.expanded        = true;
            me.handle.expanded_reason = "lazy-ref:" + matched_sym;
            auto cert = extract_leaf(me.files, me.handle.id, me.module_key);
            active_certs.push_back(std::move(cert));
            expanded_any = true;
        }

        if (expanded_any) {
            check_all_conflicts(active_certs, res.conflicts);
        }
    }

    // Assemble active_context, expanded/masked counts, and opaque handles.
    std::ostringstream ctx;
    for (const auto& cert : active_certs) {
        if (ctx.tellp() > 0) {
            ctx << "\n";
        }
        ctx << cert.summary;
        for (const auto& fp : cert.files) {
            res.expanded_files.push_back(fp);
        }
    }
    res.subtrees_expanded = static_cast<std::uint32_t>(active_certs.size());

    for (const auto& me : masked_entries) {
        res.masked_handles.push_back(me.handle);
        if (!me.handle.expanded) {
            if (ctx.tellp() > 0) {
                ctx << "\n";
            }
            ctx << me.handle.handle_text;
            res.subtrees_masked += 1;
            for (const auto& fp : me.handle.files) {
                res.masked_files.push_back(fp);
            }
        }
    }

    if (!res.conflicts.empty()) {
        ctx << "\n[SHEAF_OBSTRUCTIONS count=" << res.conflicts.size() << "]";
        for (const auto& c : res.conflicts) {
            ctx << "\n  H1 " << c.kind << " " << c.symbol_name
                << ": " << c.left_file << " [" << c.left_sig << "]"
                << " != " << c.right_file << " [" << c.right_sig << "]";
        }
    }

    res.active_context = ctx.str();
    return finalize();
}

// ---------------------------------------------------------------------------
// Subsystem 3: Bounded Recursive Abduction and Verification
// ---------------------------------------------------------------------------
AbductionResult recursive_abduct_and_verify(
    const std::string&      root_goal,
    const RecursionBudget&  budget,
    const AbductResolveFn&  resolve_fn,
    const AbductDiscoverFn& discover_fn) {
    const auto start = SteadyClock::now();

    AbductionResult     res;
    const std::uint32_t max_depth = budget.effective_max_depth();
    const double        edfl_th   = budget.effective_edfl_threshold();

    auto serialize_node = [](auto&& self, std::string& out, const AbductionTraceNode& n) -> void {
        out += "{g=" + n.goal_sha256 + "|d=" + std::to_string(n.depth) +
               "|s=" + std::to_string(static_cast<int>(n.status)) +
               "|c=" + format_double_exact(n.confidence) +
               "|e=" + n.evidence + "|ch=[";
        for (const auto& ch : n.children) {
            self(self, out, ch);
            out += ",";
        }
        out += "]}";
    };

    auto finalize = [&]() {
        res.telemetry.elapsed_ms = elapsed_ms_since(start);
        std::string canonical    = "abduct_verify";
        append_budget_for_hash(canonical, budget);
        canonical += "|ver=";
        canonical += (res.verified ? '1' : '0');
        canonical += "|rc=";
        canonical += format_double_exact(res.root_confidence);
        canonical += "|tree=";
        serialize_node(serialize_node, canonical, res.root);
        append_telemetry_for_hash(canonical, res.telemetry);
        res.telemetry.receipt_sha256 = sha256_hex(canonical);
        return res;
    };

    res.root.goal        = root_goal;
    res.root.goal_sha256 = sha256_hex(root_goal);

    if (!resolve_fn) {
        res.root.status             = AbductionStatus::Failed;
        res.telemetry.nodata_reason = "NODATA:missing-resolve-fn";
        return finalize();
    }

    if (max_depth == 0) {
        res.telemetry.flat_control  = true;
        res.telemetry.nodes_visited = 1;
        res.telemetry.tokens_used   = std::max<std::uint64_t>(1, estimate_tokens(root_goal));
        const auto outcome          = resolve_fn(root_goal, 0);
        res.root.depth              = 0;
        res.root.status             = outcome.status;
        res.root.evidence           = outcome.evidence;
        res.root.missing_premises   = outcome.missing_premises;
        if (!std::isfinite(outcome.confidence)) {
            res.root.status             = AbductionStatus::Failed;
            res.root.confidence         = 0.0;
            res.telemetry.nodata_reason = "NODATA:non-finite-confidence";
        } else {
            res.root.confidence = std::clamp(outcome.confidence, 0.0, 1.0);
        }
        res.verified        = (res.root.status == AbductionStatus::Verified);
        res.root_confidence = res.verified ? res.root.confidence : 0.0;
        return finalize();
    }

    std::unordered_set<std::string> visited_hashes;

    std::function<AbductionTraceNode(const std::string&, std::uint32_t)> solve =
        [&](const std::string& goal, std::uint32_t depth) -> AbductionTraceNode {
        AbductionTraceNode node;
        node.goal        = goal;
        node.goal_sha256 = sha256_hex(goal);
        node.depth       = depth;

        // Cycle protection via visited_hashes.
        if (visited_hashes.find(node.goal_sha256) != visited_hashes.end()) {
            node.status                  = AbductionStatus::CycleBlocked;
            node.confidence              = 0.0;
            node.evidence                = "cycle-blocked";
            res.telemetry.cycles_blocked += 1;
            return node;
        }

        const std::uint64_t goal_tokens = std::max<std::uint64_t>(1, estimate_tokens(goal));
        if (res.telemetry.nodes_visited >= budget.max_nodes ||
            res.telemetry.tokens_used + goal_tokens > budget.max_tokens ||
            wall_budget_exceeded(start, budget)) {
            node.status                  = AbductionStatus::BudgetExhausted;
            node.confidence              = 0.0;
            res.telemetry.stopped_budget = true;
            res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
            return node;
        }

        visited_hashes.insert(node.goal_sha256);
        res.telemetry.nodes_visited += 1;
        res.telemetry.tokens_used += goal_tokens;
        res.telemetry.depth_reached = std::max(res.telemetry.depth_reached, depth);

        const auto outcome    = resolve_fn(goal, depth);
        node.status           = outcome.status;
        node.evidence         = outcome.evidence;
        node.missing_premises = outcome.missing_premises;
        if (!std::isfinite(outcome.confidence)) {
            node.status                 = AbductionStatus::Failed;
            node.confidence             = 0.0;
            res.telemetry.nodata_reason = "NODATA:non-finite-confidence";
            return node;
        }
        node.confidence = std::clamp(outcome.confidence, 0.0, 1.0);

        if (outcome.status == AbductionStatus::Verified) {
            return node;
        }

        if (outcome.status != AbductionStatus::MissingPremise &&
            outcome.status != AbductionStatus::Conflict) {
            return node;
        }

        if (depth >= max_depth) {
            node.status     = AbductionStatus::DepthExhausted;
            node.confidence = 0.0;
            return node;
        }

        std::vector<std::string> subgoals;
        if (discover_fn) {
            subgoals = discover_fn(goal, outcome.missing_premises, depth);
        } else {
            subgoals = outcome.missing_premises;
        }

        if (subgoals.empty()) {
            node.confidence = 0.0;
            return node;
        }

        // For Conflict resolution, a single high-confidence verified alternative can satisfy EDFL early stop.
        const bool or_semantics = (outcome.status == AbductionStatus::Conflict);
        bool       all_verified = true;
        bool       any_verified = false;
        bool       any_cycle    = false;
        bool       any_budget   = false;
        double     min_conf     = 1.0;
        double     best_conf    = 0.0;

        for (std::size_t i = 0; i < subgoals.size(); ++i) {
            auto child = solve(subgoals[i], depth + 1);
            if (child.status == AbductionStatus::Verified) {
                any_verified = true;
                min_conf     = std::min(min_conf, child.confidence);
                best_conf    = std::max(best_conf, child.confidence);
                if (or_semantics) {
                    const double e_val = 1.0 / std::max(1e-12, 1.0 - child.confidence);
                    res.telemetry.last_e_value = std::max(res.telemetry.last_e_value, e_val);
                    node.children.push_back(std::move(child));
                    if (e_val >= edfl_th && i + 1 < subgoals.size()) {
                        res.telemetry.stopped_edfl = true;
                        break;
                    }
                    continue;
                }
            } else {
                all_verified = false;
                if (child.status == AbductionStatus::CycleBlocked) {
                    any_cycle = true;
                } else if (child.status == AbductionStatus::BudgetExhausted) {
                    any_budget = true;
                }
            }
            node.children.push_back(std::move(child));
        }

        if (or_semantics && any_verified) {
            node.status     = AbductionStatus::Verified;
            node.confidence = best_conf;
        } else if (!or_semantics && all_verified && !node.children.empty()) {
            node.status     = AbductionStatus::Verified;
            node.confidence = min_conf;
        } else if (any_budget) {
            node.status     = AbductionStatus::BudgetExhausted;
            node.confidence = 0.0;
        } else if (any_cycle) {
            node.status     = AbductionStatus::CycleBlocked;
            node.confidence = 0.0;
        } else {
            node.confidence = 0.0;
        }
        return node;
    };

    res.root            = solve(root_goal, 0);
    res.verified        = (res.root.status == AbductionStatus::Verified);
    res.root_confidence = res.verified ? res.root.confidence : 0.0;
    return finalize();
}

// ---------------------------------------------------------------------------
// Subsystem 4: Bounded Recursive Tournament (PDR / RTV, producer != judge)
// ---------------------------------------------------------------------------
TournamentResult run_recursive_tournament_pdr(
    const std::vector<TournamentCandidate>& candidates,
    const RecursionBudget&                  budget,
    const TournamentJudgeFn&                judge_fn,
    const TournamentDistillFn&              distill_fn,
    double                                  entropy_threshold) {
    const auto start = SteadyClock::now();

    TournamentResult    res;
    const std::uint32_t max_depth = budget.effective_max_depth();
    const double        edfl_th   = budget.effective_edfl_threshold();

    auto finalize = [&]() {
        res.telemetry.elapsed_ms = elapsed_ms_since(start);
        std::string canonical    = "tournament_pdr";
        append_budget_for_hash(canonical, budget);
        canonical += "|ok=";
        canonical += (res.ok ? '1' : '0');
        canonical += "|win=";
        canonical += res.winner.sha256;
        canonical += "|ws=";
        canonical += format_double_exact(res.winner.judge_score);
        canonical += "|wp=";
        canonical += (res.winner.judge_pass ? '1' : '0');
        canonical += "|dc=";
        canonical += std::to_string(res.distill_calls);
        canonical += "|jc=";
        canonical += std::to_string(res.judge_calls);
        canonical += "|ce=";
        canonical += format_double_exact(res.consensus_entropy);
        append_telemetry_for_hash(canonical, res.telemetry);
        res.telemetry.receipt_sha256 = sha256_hex(canonical);
        return res;
    };

    if (candidates.empty()) {
        res.ok                      = false;
        res.telemetry.nodata_reason = "NODATA:empty-candidates";
        return finalize();
    }
    if (!judge_fn) {
        res.ok                      = false;
        res.telemetry.nodata_reason = "NODATA:missing-judge";
        return finalize();
    }

    auto better = [](const TournamentCandidate& a, const TournamentCandidate& b) -> bool {
        if (a.judge_pass != b.judge_pass) {
            return a.judge_pass;
        }
        if (a.judge_score != b.judge_score) {
            return a.judge_score > b.judge_score;
        }
        return a.sha256 < b.sha256;
    };

    auto pair_entropy = [](double sa, double sb) -> double {
        const double total = std::max(0.0, sa) + std::max(0.0, sb);
        if (total <= 0.0) {
            return 1.0;
        }
        const double p = std::clamp(std::max(0.0, sa) / total, 0.0, 1.0);
        const double q = 1.0 - p;
        double       h = 0.0;
        if (p > 0.0) {
            h -= p * std::log2(p);
        }
        if (q > 0.0) {
            h -= q * std::log2(q);
        }
        return h;
    };

    auto judge_candidate = [&](TournamentCandidate cand) -> bool {
        cand.sha256 = sha256_hex(cand.id + "\n" + cand.content);
        const auto v = judge_fn(cand);
        res.judge_calls += 1;
        if (!std::isfinite(v.score)) {
            res.ok                      = false;
            res.telemetry.nodata_reason = "NODATA:non-finite-judge-score";
            return false;
        }
        // Producer != judge: strictly overwrite any self-reported score/pass fields.
        cand.judge_score = std::clamp(v.score, 0.0, 1.0);
        cand.judge_pass  = v.pass;
        cand.judge_notes = v.notes;
        res.judged_inputs.push_back(std::move(cand));
        return true;
    };

    // Judge every input candidate unconditionally.
    res.judged_inputs.reserve(candidates.size());
    for (const auto& raw : candidates) {
        const std::uint64_t toks = std::max<std::uint64_t>(1, estimate_tokens(raw.content));
        if (res.telemetry.nodes_visited >= budget.max_nodes ||
            res.telemetry.tokens_used + toks > budget.max_tokens ||
            wall_budget_exceeded(start, budget)) {
            res.telemetry.stopped_budget = true;
            res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
            break;
        }
        res.telemetry.nodes_visited += 1;
        res.telemetry.tokens_used += toks;
        if (!judge_candidate(raw)) {
            return finalize();
        }
    }

    if (res.judged_inputs.empty()) {
        res.ok                      = false;
        res.telemetry.nodata_reason = "NODATA:budget-exhausted";
        return finalize();
    }

    // Compute overall normalized Shannon entropy across judged input scores.
    {
        double sum = 0.0;
        for (const auto& c : res.judged_inputs) {
            sum += std::max(0.0, c.judge_score);
        }
        if (res.judged_inputs.size() == 1) {
            res.consensus_entropy = 0.0;
        } else if (sum <= 0.0) {
            res.consensus_entropy = 1.0;
        } else {
            double h = 0.0;
            for (const auto& c : res.judged_inputs) {
                const double p = std::max(0.0, c.judge_score) / sum;
                if (p > 0.0) {
                    h -= p * std::log2(p);
                }
            }
            const double h_max    = std::log2(static_cast<double>(res.judged_inputs.size()));
            res.consensus_entropy = (h_max > 0.0) ? (h / h_max) : 0.0;
        }
    }

    // Flat control (max_depth == 0): return single top-judged candidate without recursive merge.
    if (max_depth == 0) {
        res.telemetry.flat_control  = true;
        res.telemetry.depth_reached = 0;
        const TournamentCandidate* best = &res.judged_inputs.front();
        for (std::size_t i = 1; i < res.judged_inputs.size(); ++i) {
            if (better(res.judged_inputs[i], *best)) {
                best = &res.judged_inputs[i];
            }
        }
        res.winner = *best;
        return finalize();
    }

    std::unordered_set<std::string> seen_merged_hashes;

    std::function<TournamentCandidate(const std::vector<TournamentCandidate>&, std::uint32_t)>
        reduce = [&](const std::vector<TournamentCandidate>& group,
                     std::uint32_t                           depth) -> TournamentCandidate {
        res.telemetry.depth_reached = std::max(res.telemetry.depth_reached, depth);
        if (group.size() == 1) {
            return group.front();
        }
        if (depth >= max_depth) {
            const TournamentCandidate* best = &group.front();
            for (std::size_t i = 1; i < group.size(); ++i) {
                if (better(group[i], *best)) {
                    best = &group[i];
                }
            }
            return *best;
        }

        const std::size_t                mid = group.size() / 2;
        std::vector<TournamentCandidate> left_group(group.begin(),
                                                    group.begin() + static_cast<std::ptrdiff_t>(mid));
        std::vector<TournamentCandidate> right_group(group.begin() + static_cast<std::ptrdiff_t>(mid),
                                                     group.end());
        TournamentCandidate left  = reduce(left_group, depth + 1);
        TournamentCandidate right = reduce(right_group, depth + 1);

        TournamentCandidate best = better(left, right) ? left : right;
        const TournamentCandidate& runner = better(left, right) ? right : left;

        // Sequential-EDFL early stop on overwhelming verified dominance.
        if (best.judge_pass && !runner.judge_pass) {
            const double e_val = best.judge_score / std::max(1e-12, runner.judge_score);
            res.telemetry.last_e_value = std::max(res.telemetry.last_e_value, e_val);
            if (e_val >= edfl_th) {
                res.telemetry.stopped_edfl = true;
                return best;
            }
        }

        const double h = pair_entropy(left.judge_score, right.judge_score);
        const bool   need_distill =
            distill_fn && ((h > entropy_threshold) || !(left.judge_pass || right.judge_pass));
        if (!need_distill) {
            return best;
        }

        if (res.telemetry.nodes_visited >= budget.max_nodes ||
            wall_budget_exceeded(start, budget)) {
            res.telemetry.stopped_budget = true;
            res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
            return best;
        }

        const std::string pair_key = sha256_hex(left.sha256 + "|" + right.sha256);
        if (seen_merged_hashes.find(pair_key) != seen_merged_hashes.end()) {
            res.telemetry.cycles_blocked += 1;
            return best;
        }
        seen_merged_hashes.insert(pair_key);

        TournamentCandidate merged = distill_fn(left, right, depth + 1);
        merged.sha256              = sha256_hex(merged.id + "\n" + merged.content);
        const std::uint64_t m_toks = std::max<std::uint64_t>(1, estimate_tokens(merged.content));
        if (res.telemetry.tokens_used + m_toks > budget.max_tokens) {
            res.telemetry.stopped_budget = true;
            res.telemetry.nodata_reason  = "NODATA:budget-exhausted";
            return best;
        }
        res.telemetry.nodes_visited += 1;
        res.telemetry.tokens_used += m_toks;
        res.distill_calls += 1;

        if (seen_merged_hashes.find(merged.sha256) != seen_merged_hashes.end() ||
            merged.sha256 == left.sha256 || merged.sha256 == right.sha256) {
            res.telemetry.cycles_blocked += 1;
            return best;
        }
        seen_merged_hashes.insert(merged.sha256);

        // Producer != judge: independently judge every synthesized merge.
        const auto v = judge_fn(merged);
        res.judge_calls += 1;
        if (!std::isfinite(v.score)) {
            res.ok                      = false;
            res.telemetry.nodata_reason = "NODATA:non-finite-judge-score";
            return best;
        }
        merged.judge_score = std::clamp(v.score, 0.0, 1.0);
        merged.judge_pass  = v.pass;
        merged.judge_notes = v.notes;

        if (better(merged, best)) {
            return merged;
        }
        return best;
    };

    // Pass 0 is root level; ensure depth_reached reflects actual recursive tree depth.
    std::vector<TournamentCandidate> working = res.judged_inputs;
    res.winner                               = reduce(working, 0);
    return finalize();
}

// ---------------------------------------------------------------------------
// Subsystem 5: Recursive Skill Trace Compilation & Meta-Composition
// ---------------------------------------------------------------------------
namespace {

[[nodiscard]] std::string hash_skill_step(const SkillStep& s) {
    return sha256_hex(s.name + "\n" + s.action + "\n" + s.precondition + "\n" +
                      s.postcondition + "\n" + s.evidence_sha256 + "\n" +
                      (s.verified ? "1" : "0"));
}

[[nodiscard]] std::string hash_skill_artifact(const RecursiveSkillArtifact& a) {
    std::string raw;
    raw += a.trace_id;
    raw += "|d=" + std::to_string(a.recursion_depth);
    raw += "|hp=" + std::to_string(a.holdout_pass_count);
    raw += "|ht=" + std::to_string(a.holdout_total);
    raw += "|cp95=" + format_double_exact(a.cp95_lb);
    raw += "|ver=" + std::string(a.verified ? "1" : "0");
    for (const auto& ph : a.parent_skill_hashes) {
        raw += "|p=" + ph;
    }
    for (const auto& st : a.steps) {
        raw += "|s=" + hash_skill_step(st);
    }
    return sha256_hex(raw);
}

} // namespace

RecursiveSkillArtifact compile_recursive_skill_trace(
    const std::string&            trace_id,
    const std::vector<SkillStep>& steps,
    std::uint64_t                 holdout_pass_count,
    std::uint64_t                 holdout_total,
    const RecursionBudget&        budget,
    double                        min_cp95_floor) {
    const auto start = SteadyClock::now();

    RecursiveSkillArtifact art;
    art.trace_id           = trace_id;
    art.holdout_pass_count = holdout_pass_count;
    art.holdout_total      = holdout_total;

    const std::uint32_t max_depth = budget.effective_max_depth();

    auto finalize = [&]() {
        art.telemetry.elapsed_ms = elapsed_ms_since(start);
        art.content_sha256       = hash_skill_artifact(art);
        std::string canonical    = "skill_compile";
        append_budget_for_hash(canonical, budget);
        canonical += "|content=";
        canonical += art.content_sha256;
        append_telemetry_for_hash(canonical, art.telemetry);
        art.telemetry.receipt_sha256 = sha256_hex(canonical);
        return art;
    };

    if (steps.empty()) {
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:empty-skill-trace";
        return finalize();
    }

    bool all_steps_verified = true;
    for (const auto& s : steps) {
        if (!s.verified) {
            all_steps_verified = false;
        }
    }

    // Track step duplicates (cycle detection) and budgets.
    std::unordered_set<std::string> seen_steps;
    std::vector<SkillStep>          working;
    working.reserve(steps.size());
    for (const auto& s : steps) {
        const std::uint64_t toks = std::max<std::uint64_t>(
            1, estimate_tokens(s.name) + estimate_tokens(s.action) +
                   estimate_tokens(s.precondition) + estimate_tokens(s.postcondition));
        if (art.telemetry.nodes_visited >= budget.max_nodes ||
            art.telemetry.tokens_used + toks > budget.max_tokens ||
            wall_budget_exceeded(start, budget)) {
            art.telemetry.stopped_budget = true;
            art.telemetry.nodata_reason  = "NODATA:budget-exhausted";
            break;
        }
        art.telemetry.nodes_visited += 1;
        art.telemetry.tokens_used += toks;

        const std::string sh = hash_skill_step(s);
        if (max_depth > 0 && seen_steps.find(sh) != seen_steps.end()) {
            art.telemetry.cycles_blocked += 1;
            continue; // deduplicate repeated cyclic transition during recursive distillation
        }
        seen_steps.insert(sh);
        working.push_back(s);
    }

    if (max_depth == 0) {
        art.telemetry.flat_control  = true;
        art.recursion_depth         = 0;
        art.telemetry.depth_reached = 0;
        art.steps                   = steps;
    } else {
        // Bounded recursive pairwise distillation of adjacent verified steps
        // sharing matching postcondition -> precondition chains.
        std::vector<SkillStep> current = std::move(working);
        std::uint32_t          depth   = 0;
        while (depth < max_depth && current.size() > 1 && !art.telemetry.stopped_budget) {
            if (wall_budget_exceeded(start, budget)) {
                art.telemetry.stopped_budget = true;
                art.telemetry.nodata_reason  = "NODATA:budget-exhausted";
                break;
            }
            bool                   merged_any = false;
            std::vector<SkillStep> next;
            next.reserve((current.size() + 1) / 2);
            for (std::size_t i = 0; i < current.size(); ++i) {
                if (i + 1 < current.size() && current[i].verified && current[i + 1].verified &&
                    !current[i].postcondition.empty() &&
                    current[i].postcondition == current[i + 1].precondition) {
                    SkillStep m;
                    m.name            = current[i].name + "->" + current[i + 1].name;
                    m.action          = current[i].action + "; " + current[i + 1].action;
                    m.precondition    = current[i].precondition;
                    m.postcondition   = current[i + 1].postcondition;
                    m.evidence_sha256 = sha256_hex(current[i].evidence_sha256 + "|" +
                                                   current[i + 1].evidence_sha256);
                    m.verified        = true;
                    next.push_back(std::move(m));
                    merged_any = true;
                    ++i;
                    art.telemetry.nodes_visited += 1;
                } else {
                    next.push_back(std::move(current[i]));
                }
            }
            current = std::move(next);
            if (!merged_any) {
                break;
            }
            ++depth;
            art.telemetry.depth_reached = depth;
        }
        art.recursion_depth = depth;
        art.steps           = std::move(current);
    }

    if (holdout_total == 0) {
        art.cp95_lb                 = 0.0;
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:no-holdout";
        return finalize();
    }
    if (holdout_pass_count > holdout_total) {
        art.cp95_lb                 = 0.0;
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:invalid-holdout-counts";
        return finalize();
    }

    art.cp95_lb = clopper_pearson_lower_bound(holdout_pass_count, holdout_total, 0.05);
    if (!all_steps_verified) {
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:unverified-step";
    } else if (art.telemetry.stopped_budget) {
        art.verified = false;
    } else if (art.cp95_lb < min_cp95_floor) {
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:cp95-below-floor";
    } else {
        art.verified = true;
    }
    return finalize();
}

RecursiveSkillArtifact compose_recursive_skills(
    const std::string&            composite_trace_id,
    const RecursiveSkillArtifact& left,
    const RecursiveSkillArtifact& right,
    std::uint64_t                 composite_holdout_pass,
    std::uint64_t                 composite_holdout_total,
    const RecursionBudget&        budget,
    double                        min_cp95_floor) {
    const auto start = SteadyClock::now();

    RecursiveSkillArtifact art;
    art.trace_id            = composite_trace_id;
    art.holdout_pass_count  = composite_holdout_pass;
    art.holdout_total       = composite_holdout_total;
    art.parent_skill_hashes = {left.content_sha256, right.content_sha256};
    art.recursion_depth     = std::max(left.recursion_depth, right.recursion_depth) + 1;
    art.telemetry.depth_reached = art.recursion_depth;
    art.telemetry.nodes_visited = 1;

    auto finalize = [&]() {
        art.telemetry.elapsed_ms = elapsed_ms_since(start);
        art.content_sha256       = hash_skill_artifact(art);
        std::string canonical    = "skill_compose";
        append_budget_for_hash(canonical, budget);
        canonical += "|content=";
        canonical += art.content_sha256;
        append_telemetry_for_hash(canonical, art.telemetry);
        art.telemetry.receipt_sha256 = sha256_hex(canonical);
        return art;
    };

    const std::uint32_t max_depth = budget.effective_max_depth();
    if (max_depth == 0 || art.recursion_depth > max_depth) {
        art.telemetry.flat_control  = (max_depth == 0);
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:max-depth-exceeded";
        return finalize();
    }

    if (!left.content_sha256.empty() && left.content_sha256 == right.content_sha256) {
        art.telemetry.cycles_blocked += 1;
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:recursive-cycle";
        return finalize();
    }

    if (!left.verified || !right.verified) {
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:unverified-parent-skill";
        return finalize();
    }

    art.steps = left.steps;
    art.steps.insert(art.steps.end(), right.steps.begin(), right.steps.end());

    if (composite_holdout_total == 0) {
        art.cp95_lb                 = 0.0;
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:no-holdout";
        return finalize();
    }
    if (composite_holdout_pass > composite_holdout_total) {
        art.cp95_lb                 = 0.0;
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:invalid-holdout-counts";
        return finalize();
    }

    art.cp95_lb = clopper_pearson_lower_bound(composite_holdout_pass, composite_holdout_total, 0.05);
    const double required_floor = std::max(min_cp95_floor, 0.0);
    if (art.cp95_lb < required_floor) {
        art.verified                = false;
        art.telemetry.nodata_reason = "NODATA:cp95-below-floor";
    } else {
        art.verified = true;
    }
    return finalize();
}

} // namespace cyber::recursive
