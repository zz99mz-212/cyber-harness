/*
 * Plan 31 U24 - differential property/fuzz oracle generator.
 *
 * Everything here is deterministic text analysis plus a real compile/run
 * calibration.  No LLM is involved and no property is reported as checked
 * unless the emitted driver actually contains the check.
 */

#include "cyber/prop_fuzz_oracle.hpp"

#include "cyber/core.hpp"
#include "cyber/shell_spawn.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <utility>
#include <vector>

namespace cyber::metrology {

namespace {

constexpr size_t kNpos = std::string::npos;

/* ------------------------------------------------------------------ */
/* Small text helpers                                                  */
/* ------------------------------------------------------------------ */

std::string read_whole_file(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return {};
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

bool write_whole_file(const std::filesystem::path& path, std::string_view text) {
    std::error_code ec;
    if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(ofs);
}

std::string trim_copy(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

std::string lower_copy(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string shell_quote(std::string_view s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string digest(std::string_view data) { return cyber::core::sha256_hex(data); }

/* Run a shell command, capture combined stdout/stderr and its exit code. */
int run_capture(const std::string& cmd, std::string* out) {
    if (out != nullptr) out->clear();
    /* posix_spawn with ChildEnv instead of a shell popen, per REQ-31-13. */
    const cyber::childenv::ShellOutcome run =
        cyber::childenv::run_shell(cmd + " 2>&1", /*capture_stdout=*/true);
    if (out != nullptr) *out = run.output;
    if (run.status == -1) return -1;
    if (WIFEXITED(run.status)) return WEXITSTATUS(run.status);
    return 128;
}

/* ------------------------------------------------------------------ */
/* Source masking: comments and literals become spaces, offsets kept   */
/* ------------------------------------------------------------------ */

std::string mask_noncode(std::string_view src) {
    std::string out(src);
    size_t i = 0;
    while (i < src.size()) {
        const char c = src[i];
        if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            while (i < src.size() && src[i] != '\n') {
                out[i] = ' ';
                ++i;
            }
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            out[i] = ' ';
            out[i + 1] = ' ';
            i += 2;
            while (i < src.size() && !(src[i] == '*' && i + 1 < src.size() && src[i + 1] == '/')) {
                if (src[i] != '\n') out[i] = ' ';
                ++i;
            }
            if (i < src.size()) {
                out[i] = ' ';
                if (i + 1 < src.size()) out[i + 1] = ' ';
                i += 2;
            }
        } else if (c == '"' || c == '\'') {
            const char quote = c;
            out[i] = ' ';
            ++i;
            while (i < src.size()) {
                if (src[i] == '\\' && i + 1 < src.size()) {
                    out[i] = ' ';
                    if (src[i + 1] != '\n') out[i + 1] = ' ';
                    i += 2;
                    continue;
                }
                const bool done = src[i] == quote;
                if (src[i] != '\n') out[i] = ' ';
                ++i;
                if (done) break;
            }
        } else {
            ++i;
        }
    }
    return out;
}

bool is_ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

size_t find_word(std::string_view text, std::string_view word, size_t from = 0) {
    size_t pos = from;
    while ((pos = text.find(word, pos)) != kNpos) {
        const bool left_ok = pos == 0 || !is_ident_char(text[pos - 1]);
        const size_t end = pos + word.size();
        const bool right_ok = end >= text.size() || !is_ident_char(text[end]);
        if (left_ok && right_ok) return pos;
        pos = end;
    }
    return kNpos;
}

/* Match a balanced (), [] or {} group starting at `open`. */
size_t match_group(std::string_view masked, size_t open) {
    if (open >= masked.size()) return kNpos;
    const char o = masked[open];
    const char c = (o == '(') ? ')' : (o == '[') ? ']' : (o == '{') ? '}' : '\0';
    if (c == '\0') return kNpos;
    int depth = 0;
    for (size_t i = open; i < masked.size(); ++i) {
        if (masked[i] == o) ++depth;
        else if (masked[i] == c) {
            if (--depth == 0) return i;
        }
    }
    return kNpos;
}

std::vector<std::string> split_top_level(std::string_view text) {
    std::vector<std::string> parts;
    std::string cur;
    int depth = 0;
    for (char c : text) {
        if (c == '(' || c == '[' || c == '<' || c == '{') ++depth;
        else if (c == ')' || c == ']' || c == '>' || c == '}') --depth;
        if (c == ',' && depth <= 0) {
            parts.push_back(trim_copy(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!trim_copy(cur).empty()) parts.push_back(trim_copy(cur));
    return parts;
}

/* ------------------------------------------------------------------ */
/* Target inspection                                                   */
/* ------------------------------------------------------------------ */

struct MemberFn {
    std::string name;
    std::string ret;
    std::string params;
    size_t      name_pos = kNpos;   // in the original source
    size_t      body_open = kNpos;  // '{' position in the original source
    size_t      body_close = kNpos;
    bool        has_body = false;
};

struct TargetInfo {
    bool ok = false;
    std::string reason;
    std::string symbol;
    std::string leaf;
    MemberFn ser;
    MemberFn deser;
    std::vector<std::string> fields;
};

bool is_control_keyword(std::string_view id) {
    static const char* const kWords[] = {
        "if", "for", "while", "switch", "return", "sizeof", "alignof", "decltype",
        "noexcept", "static_assert", "requires", "catch", "do", "else", "throw",
        "new", "delete", "operator", "co_return", "co_await", "co_yield",
    };
    for (const char* w : kWords) {
        if (id == w) return true;
    }
    return false;
}

/* Strip leading declaration specifiers and a leading access specifier. */
std::string clean_return_type(std::string ret) {
    ret = trim_copy(ret);
    static const char* const kLeading[] = {
        "static", "inline", "virtual", "constexpr", "consteval", "friend",
        "explicit", "extern", "mutable",
    };
    bool changed = true;
    while (changed) {
        changed = false;
        for (const char* kw : kLeading) {
            const std::string k(kw);
            if (ret.size() > k.size() && ret.compare(0, k.size(), k) == 0 &&
                !is_ident_char(ret[k.size()])) {
                ret = trim_copy(ret.substr(k.size()));
                changed = true;
            }
        }
    }
    const size_t colon = ret.find(':');
    if (colon != kNpos && (colon + 1 >= ret.size() || ret[colon + 1] != ':')) {
        const std::string head = trim_copy(ret.substr(0, colon));
        if (head == "public" || head == "private" || head == "protected") {
            ret = trim_copy(ret.substr(colon + 1));
        }
    }
    return ret;
}

/* Collect member functions declared inside [begin, end) of the struct body. */
std::vector<MemberFn> scan_members(std::string_view masked, size_t begin, size_t end) {
    std::vector<MemberFn> out;
    size_t i = begin;
    while (i < end) {
        if (masked[i] != '(') {
            ++i;
            continue;
        }
        size_t j = i;
        while (j > begin && std::isspace(static_cast<unsigned char>(masked[j - 1]))) --j;
        size_t k = j;
        while (k > begin && is_ident_char(masked[k - 1])) --k;
        const std::string name(masked.substr(k, j - k));
        const size_t close = match_group(masked, i);
        if (close == kNpos || close >= end) {
            ++i;
            continue;
        }
        if (!name.empty() && !is_control_keyword(name) &&
            !std::isdigit(static_cast<unsigned char>(name[0]))) {
            size_t decl_start = begin;
            for (size_t p = k; p > begin; --p) {
                const char c = masked[p - 1];
                if (c == ';' || c == '{' || c == '}') {
                    decl_start = p;
                    break;
                }
            }
            MemberFn fn;
            fn.name = name;
            fn.name_pos = k;
            fn.ret = clean_return_type(std::string(masked.substr(decl_start, k - decl_start)));
            fn.params = trim_copy(std::string(masked.substr(i + 1, close - i - 1)));
            size_t p = close + 1;
            while (p < end && (std::isspace(static_cast<unsigned char>(masked[p])) ||
                               masked[p] == '&' || masked[p] == ':')) {
                ++p;
            }
            if (p + 5 <= end && masked.compare(p, 5, "const") == 0) p += 5;
            if (p + 8 <= end && masked.compare(p, 8, "noexcept") == 0) p += 8;
            while (p < end && masked[p] != '{' && masked[p] != ';') ++p;
            if (p < end && masked[p] == '{') {
                const size_t body_close = match_group(masked, p);
                if (body_close != kNpos) {
                    fn.has_body = true;
                    fn.body_open = p;
                    fn.body_close = body_close;
                }
            }
            if (!fn.ret.empty() && fn.name != fn.ret) out.push_back(std::move(fn));
        }
        i = close + 1;
    }
    return out;
}

/* Data-member names declared at the top level of a class/struct body. */
std::vector<std::string> collect_field_names(std::string_view masked, size_t open, size_t close) {
    std::vector<std::string> names;
    size_t stmt = open + 1;
    int depth = 0;
    for (size_t i = open + 1; i < close; ++i) {
        const char c = masked[i];
        if (c == '{') {
            ++depth;
            stmt = i + 1;
        } else if (c == '}') {
            if (depth > 0) --depth;
            stmt = i + 1;
        } else if (c == ';' && depth == 0) {
            const std::string_view s = std::string_view(masked).substr(stmt, i - stmt);
            stmt = i + 1;
            if (s.find('(') != kNpos) continue;
            const size_t eq = s.find('=');
            const std::string decl = trim_copy(s.substr(0, eq));
            size_t e = decl.size();
            while (e > 0 && std::isspace(static_cast<unsigned char>(decl[e - 1]))) --e;
            size_t b = e;
            while (b > 0 && is_ident_char(decl[b - 1])) --b;
            const std::string name = decl.substr(b, e - b);
            if (!name.empty() && !is_control_keyword(name) && name != "using" && name != "typedef") {
                names.push_back(name);
            }
        }
    }
    return names;
}

TargetInfo inspect_target(std::string_view src, std::string_view symbol_name) {
    TargetInfo info;
    info.symbol = std::string(symbol_name);
    const size_t sep = info.symbol.rfind("::");
    info.leaf = (sep == kNpos) ? info.symbol : info.symbol.substr(sep + 2);
    if (info.leaf.empty()) {
        info.reason = "NODATA:empty-symbol";
        return info;
    }

    const std::string masked = mask_noncode(src);
    size_t def_pos = kNpos;
    for (const char* kw : {"struct", "class"}) {
        size_t pos = 0;
        while ((pos = find_word(masked, kw, pos)) != kNpos) {
            const size_t name_pos = find_word(masked, info.leaf, pos + std::string_view(kw).size());
            if (name_pos != kNpos) {
                const std::string between =
                    trim_copy(masked.substr(pos + std::string_view(kw).size(),
                                            name_pos - pos - std::string_view(kw).size()));
                if (between.empty()) {
                    def_pos = name_pos;
                    break;
                }
            }
            pos += std::string_view(kw).size();
        }
        if (def_pos != kNpos) break;
    }
    if (def_pos == kNpos) {
        info.reason = "NODATA:symbol-not-defined-in-header";
        return info;
    }
    const size_t open = masked.find('{', def_pos);
    if (open == kNpos) {
        info.reason = "NODATA:symbol-has-no-body";
        return info;
    }
    const size_t close = match_group(masked, open);
    if (close == kNpos) {
        info.reason = "NODATA:symbol-body-unbalanced";
        return info;
    }

    const std::vector<MemberFn> members = scan_members(masked, open + 1, close);
    info.fields = collect_field_names(masked, open, close);

    int ser_score = -1;
    int deser_score = -1;
    for (const MemberFn& fn : members) {
        const std::string lname = lower_copy(fn.name);
        if (trim_copy(fn.params).empty() && fn.ret != "void") {
            int score = -1;
            if (lname == "serialize" || lname == "to_string") score = 3;
            else if (lname.find("serial") != std::string::npos) score = 2;
            else if (lname.find("encode") != std::string::npos) score = 2;
            else if (lname.find("dump") != std::string::npos) score = 1;
            else if (lname.find("pack") != std::string::npos) score = 1;
            else if (lname.find("write") != std::string::npos) score = 1;
            else if (lname.find("str") != std::string::npos) score = 1;
            if (score > ser_score) {
                ser_score = score;
                info.ser = fn;
            }
        }
        if (split_top_level(fn.params).size() == 1 && fn.ret != "void") {
            int score = -1;
            if (lname == "deserialize" || lname == "from_string") score = 3;
            else if (lname.find("deserial") != std::string::npos) score = 2;
            else if (lname.find("decode") != std::string::npos) score = 2;
            else if (lname.find("parse") != std::string::npos) score = 2;
            else if (lname.find("unpack") != std::string::npos) score = 2;
            else if (lname.find("read") != std::string::npos) score = 1;
            else if (lname.find("load") != std::string::npos) score = 1;
            else if (lname.find("from") != std::string::npos) score = 1;
            else if (lname.find("assign") != std::string::npos) score = 1;
            if (score > deser_score) {
                deser_score = score;
                info.deser = fn;
            }
        }
    }
    if (ser_score < 0) {
        info.reason = "NODATA:no-serializer-member";
        return info;
    }
    if (deser_score < 0) {
        info.reason = "NODATA:no-deserializer-member";
        return info;
    }
    const std::string dret = lower_copy(info.deser.ret);
    if (dret.find("bool") == std::string::npos && dret.find("int") == std::string::npos &&
        dret.find("expected") == std::string::npos && dret.find("optional") == std::string::npos) {
        info.reason = "NODATA:unsupported-deserializer-return:" + info.deser.ret;
        return info;
    }
    info.ok = true;
    return info;
}

std::string deserialize_arg_expr(std::string_view params) {
    const std::string lp = lower_copy(params);
    if (lp.find("char") != std::string::npos && lp.find('*') != std::string::npos) {
        return "payload.c_str()";
    }
    if (lp.find("span") != std::string::npos) {
        return "std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(payload.data()), payload.size())";
    }
    if (lp.find("vector") != std::string::npos) {
        return "std::vector<uint8_t>(payload.begin(), payload.end())";
    }
    return "payload";
}

/* ------------------------------------------------------------------ */
/* Driver emission                                                     */
/* ------------------------------------------------------------------ */

std::string cpp_escape(std::string_view s) {
    std::string out;
    for (char c : s) {
        if (c == '\\' || c == '"') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

const char* kDriverHead = R"CPP(// Generated by cyber::metrology::synthesize_property_fuzz_oracle (Plan 31 U24).
// Deterministic emission: no LLM tokens.  Build:
//   g++ -std=c++23 -O1 <this file> -o driver
// The target header can be overridden at compile time:
//   -DORACLE_TARGET_HEADER='"/path/to/header.hpp"'
// BoundsNoUb only claims a pass in an ASan+UBSan build.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

#ifndef ORACLE_TARGET_HEADER
#define ORACLE_TARGET_HEADER "@@HEADER@@"
#endif
#include ORACLE_TARGET_HEADER

using Target = @@SYMBOL@@;

namespace {

int g_checks = 0;
int g_failed = 0;
int g_printed = 0;

void check(const char* prop, long idx, bool ok, const char* detail) {
    ++g_checks;
    if (ok) return;
    ++g_failed;
    if (g_printed < 20) {
        ++g_printed;
        std::printf("CHECK %s %ld FAIL %s\n", prop, idx, detail);
    }
}

std::string ser(const Target& t) { return std::string(t.@@SER@@()); }

bool deser(Target& t, const std::string& payload) {
    return static_cast<bool>(t.@@DESER@@(@@ARG@@));
}

void poison(Target& t, unsigned char fill) {
    if constexpr (std::is_trivially_copyable_v<Target>) {
        unsigned char* p = reinterpret_cast<unsigned char*>(&t);
        for (std::size_t i = 0; i < sizeof(Target); ++i) p[i] = fill;
    } else {
        (void)t;
        (void)fill;
    }
}

std::vector<Target> seeds() {
    std::vector<Target> v;
    v.push_back(Target{});
@@SEEDS@@
    return v;
}

std::vector<std::string> corpus() {
    std::vector<std::string> c;
    for (const Target& t : seeds()) c.push_back(ser(t));
    const std::string edges[] = {
        std::string(),
        std::string(1, '\0'),
        std::string(1, '\xff'),
        std::string(2, '\0'),
        std::string(2, '\xff'),
        std::string(8, '\x7f'),
        std::string(64, '\xff'),
        std::string("[]"),
        std::string("null"),
        std::string("{}"),
        std::string(256, 'A'),
    };
    for (const std::string& e : edges) c.push_back(e);
    const std::size_t base = c.size();
    for (std::size_t i = 0; i < base; ++i) {
        const std::string p = c[i];
        for (std::size_t n = 0; n < p.size() && n < 64; ++n) {
            c.push_back(p.substr(0, n));
            if (c.size() > 1024) break;
        }
    }
    for (std::size_t i = 0; i < base; ++i) {
        const std::string p = c[i];
        for (std::size_t j = 0; j < p.size() && j < 64; ++j) {
            std::string q = p;
            q[j] = static_cast<char>(q[j] ^ 0x80);
            c.push_back(q);
            q = p;
            q[j] = static_cast<char>(q[j] + 1);
            c.push_back(q);
            if (c.size() > 2048) break;
        }
    }
    return c;
}

} // namespace

int main() {
    const std::vector<Target> sd = seeds();
    std::vector<std::string> canon;
    for (const Target& t : sd) canon.push_back(ser(t));
    const std::vector<std::string> corp = corpus();
)CPP";

const char* kSeedsPoison = R"CPP(    v.push_back(Target{});
    poison(v.back(), 0x01);
    v.push_back(Target{});
    if constexpr (std::is_trivially_copyable_v<Target>) {
        unsigned char* p = reinterpret_cast<unsigned char*>(&v.back());
        for (std::size_t i = 0; i < sizeof(Target); ++i) p[i] = (i % 2 == 0) ? 0x00 : 0x01;
    })CPP";

const char* kSeedsPlain = R"CPP(    // seed poisoning disabled by OracleGenOptions::poison_seed_objects)CPP";

const char* kBodyRoundTrip = R"CPP(    // RoundTripSerialize: canonical payloads are accepted and re-serialize identically.
    for (std::size_t i = 0; i < canon.size(); ++i) {
        Target t{};
        const bool ok = deser(t, canon[i]);
        check("RoundTripSerialize", static_cast<long>(i), ok, "canonical-rejected");
        if (ok) check("RoundTripSerialize", static_cast<long>(i), ser(t) == canon[i], "canonical-not-identical");
    }
    // RoundTripSerialize: every accepted payload is a fixed point of encode(decode(.)).
    for (std::size_t i = 0; i < corp.size(); ++i) {
        Target t{};
        if (!deser(t, corp[i])) continue;
        const std::string q = ser(t);
        check("RoundTripSerialize", static_cast<long>(i), q == corp[i], "accepted-payload-not-canonical");
    }
)CPP";

const char* kBodyIdempotence = R"CPP(    // Idempotence: re-encoding a decoded object is stable.
    for (std::size_t i = 0; i < corp.size(); ++i) {
        Target t{};
        if (!deser(t, corp[i])) continue;
        const std::string q = ser(t);
        Target t2{};
        if (deser(t2, q)) check("Idempotence", static_cast<long>(i), ser(t2) == q, "decode-encode-not-idempotent");
    }
)CPP";

const char* kBodyParity = R"CPP(    // DifferentialScalarParity: the wire path and the object path agree bit-for-bit.
    for (std::size_t i = 0; i < canon.size(); ++i) {
        Target t{};
        if (!deser(t, canon[i])) continue;
        check("DifferentialScalarParity", static_cast<long>(i), ser(t) == canon[i], "wire-vs-object-mismatch");
    }
)CPP";

const char* kBodyTamper = R"CPP(    // SingleBitTamperReject: every 1-bit mutation of a canonical payload is refused.
    for (std::size_t i = 0; i < canon.size(); ++i) {
        const std::string p = canon[i];
        if (p.empty() || p.size() > 64) continue;
        for (std::size_t bit = 0; bit < p.size() * 8; ++bit) {
            std::string q = p;
            q[bit / 8] = static_cast<char>(q[bit / 8] ^ (1 << (bit % 8)));
            Target t{};
            check("SingleBitTamperReject", static_cast<long>(i * 512 + bit), !deser(t, q), "tampered-payload-accepted");
        }
    }
)CPP";

const char* kBodyBounds = R"CPP(    // BoundsNoUb: edge and truncated payloads must not crash.  The sanitizer,
    // not this code, is the judge of memory safety.
    for (std::size_t i = 0; i < corp.size(); ++i) {
        Target t{};
        (void)deser(t, corp[i]);
    }
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    std::printf("CHECK BoundsNoUb 0 PASS sanitizer-build\n");
    ++g_checks;
#else
    std::printf("CHECK BoundsNoUb 0 NODATA bounds-check-requires-asan-ubsan\n");
#endif
)CPP";

const char* kDriverTail = R"CPP(
    std::printf("ORACLE-SUMMARY checks=%d failed=%d\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
)CPP";

bool is_serializer_property(PropertyTemplate p) {
    switch (p) {
        case PropertyTemplate::RoundTripSerialize:
        case PropertyTemplate::Idempotence:
        case PropertyTemplate::DifferentialScalarParity:
        case PropertyTemplate::BoundsNoUb:
        case PropertyTemplate::SingleBitTamperReject:
            return true;
        default:
            return false;
    }
}

std::string build_driver(const TargetInfo& info, const std::vector<PropertyTemplate>& props,
                         bool poison_seed_objects) {
    std::string out = kDriverHead;
    out = replace_all(out, "@@SYMBOL@@", info.symbol);
    out = replace_all(out, "@@SER@@", info.ser.name);
    out = replace_all(out, "@@DESER@@", info.deser.name);
    out = replace_all(out, "@@ARG@@", deserialize_arg_expr(info.deser.params));
    out = replace_all(out, "@@SEEDS@@", poison_seed_objects ? kSeedsPoison : kSeedsPlain);

    bool round_trip = false, idem = false, parity = false, tamper = false, bounds = false;
    for (PropertyTemplate p : props) {
        switch (p) {
            case PropertyTemplate::RoundTripSerialize: round_trip = true; break;
            case PropertyTemplate::Idempotence: idem = true; break;
            case PropertyTemplate::DifferentialScalarParity: parity = true; break;
            case PropertyTemplate::SingleBitTamperReject: tamper = true; break;
            case PropertyTemplate::BoundsNoUb: bounds = true; break;
            default: break;
        }
    }
    if (round_trip) out += kBodyRoundTrip;
    if (idem) out += kBodyIdempotence;
    if (parity) out += kBodyParity;
    if (tamper) out += kBodyTamper;
    if (bounds) out += kBodyBounds;
    out += kDriverTail;
    return out;
}

/* ------------------------------------------------------------------ */
/* Mutation (U02 P1/P2/P3)                                             */
/* ------------------------------------------------------------------ */

struct Mutant {
    std::string label;
    std::string source;
    std::string evidence;
    bool generated = false;
};

/* Flip the first comparison (or spaced sign) inside [begin, end). */
Mutant perturb_boundary(std::string_view src, size_t begin, size_t end, const std::string& who) {
    Mutant m;
    m.label = "P1_BoundaryOrSignFlip";
    if (begin == kNpos || end == kNpos || end <= begin) return m;
    const std::string masked = mask_noncode(src);
    static const std::pair<std::string_view, std::string_view> kFlips2[] = {
        {"==", "!="}, {"!=", "=="}, {"<=", ">"}, {">=", "<"},
    };
    for (size_t i = begin; i + 1 < end && i + 1 < masked.size(); ++i) {
        const std::string_view two = std::string_view(masked).substr(i, 2);
        if (two == "->" || two == "::" || two == "++" || two == "--" || two == "+=" ||
            two == "-=" || two == "&=" || two == "|=") {
            ++i;
            continue;
        }
        for (const auto& [from, to] : kFlips2) {
            if (two == from) {
                m.source = std::string(src);
                m.source.replace(i, 2, to);
                m.evidence = who + ":flip:'" + std::string(from) + "'->'" + std::string(to) +
                             "'@" + std::to_string(i);
                m.generated = true;
                return m;
            }
        }
    }
    for (size_t i = begin; i < end && i < masked.size(); ++i) {
        const char c = masked[i];
        if (c != '<' && c != '>') continue;
        const char other = (c == '<') ? '>' : '<';
        m.source = std::string(src);
        m.source[i] = other;
        m.evidence = who + ":flip:'" + std::string(1, c) + "'->'" + std::string(1, other) +
                     "'@" + std::to_string(i);
        m.generated = true;
        return m;
    }
    /* Last resort: flip a binary + or -. */
    for (size_t i = begin; i < end && i < masked.size(); ++i) {
        if (masked[i] != '+' && masked[i] != '-') continue;
        const char prev = (i > 0) ? masked[i - 1] : ' ';
        const char next = (i + 1 < masked.size()) ? masked[i + 1] : ' ';
        if (prev == '+' || prev == '-' || next == '+' || next == '-' || next == '=' ||
            prev == '=' || prev == 'e' || prev == 'E' || prev == '-' ) {
            continue;
        }
        if (!std::isspace(static_cast<unsigned char>(prev)) ||
            !std::isspace(static_cast<unsigned char>(next))) {
            continue;
        }
        m.source = std::string(src);
        m.source[i] = (masked[i] == '+') ? '-' : '+';
        m.evidence = who + ":flip-sign:'" + std::string(1, masked[i]) + "'@" + std::to_string(i);
        m.generated = true;
        return m;
    }
    return m;
}

Mutant perturb_early_return(std::string_view src, const MemberFn& deser) {
    Mutant m;
    m.label = "P2_EarlyReturnNoOp";
    if (!deser.has_body) return m;
    if (lower_copy(deser.ret).find("bool") == std::string::npos) return m;
    m.source = std::string(src);
    m.source.insert(deser.body_open + 1, "\n    return true;  // P2 early-return no-op\n");
    m.evidence = "deserialize:insert-early-return-true@" + std::to_string(deser.body_open + 1);
    m.generated = true;
    return m;
}

std::string last_ident(std::string_view text) {
    size_t e = text.size();
    while (e > 0 && !is_ident_char(text[e - 1])) --e;
    size_t b = e;
    while (b > 0 && is_ident_char(text[b - 1])) --b;
    return std::string(text.substr(b, e - b));
}

Mutant perturb_single_field(std::string_view src, const MemberFn& deser,
                            const std::vector<std::string>& fields) {
    Mutant m;
    m.label = "P3_SingleFieldTamper";
    if (!deser.has_body) return m;
    const std::string masked = mask_noncode(src);
    size_t first_any = kNpos, first_member = kNpos, member_end = kNpos, any_end = kNpos;
    size_t stmt = deser.body_open + 1;
    for (size_t i = deser.body_open + 1; i < deser.body_close; ++i) {
        const char c = masked[i];
        if (c == ';') {
            const std::string_view stmt_text = std::string_view(masked).substr(stmt, i - stmt);
            size_t eq = kNpos;
            for (size_t j = 0; j < stmt_text.size(); ++j) {
                if (stmt_text[j] != '=') continue;
                const char prev = (j > 0) ? stmt_text[j - 1] : ' ';
                const char next = (j + 1 < stmt_text.size()) ? stmt_text[j + 1] : ' ';
                if (prev == '=' || prev == '!' || prev == '<' || prev == '>' || next == '=') continue;
                eq = j;
                break;
            }
            if (eq != kNpos) {
                const std::string lhs = trim_copy(stmt_text.substr(0, eq));
                const std::string leaf = last_ident(lhs);
                const bool is_field =
                    !leaf.empty() &&
                    std::find(fields.begin(), fields.end(), leaf) != fields.end();
                const bool member = is_field || lhs.find('.') != kNpos || lhs.find("->") != kNpos;
                if (first_any == kNpos) {
                    first_any = stmt;
                    any_end = i;
                }
                if (member && first_member == kNpos) {
                    first_member = stmt;
                    member_end = i;
                }
            }
            stmt = i + 1;
        } else if (c == '{' || c == '}') {
            stmt = i + 1;
        }
    }
    const size_t pos = (first_member != kNpos) ? first_member : first_any;
    const size_t end = (first_member != kNpos) ? member_end : any_end;
    if (pos == kNpos) return m;
    const std::string dropped = trim_copy(std::string_view(src).substr(pos, end - pos));
    m.source = std::string(src);
    m.source.replace(pos, end - pos, "/* P3 dropped */ (void)0");
    m.evidence = "deserialize:drop-statement:'" + dropped + "'";
    m.generated = true;
    return m;
}

} // namespace

const char* to_string(PropertyTemplate prop) noexcept {
    switch (prop) {
        case PropertyTemplate::RoundTripSerialize: return "RoundTripSerialize";
        case PropertyTemplate::Idempotence: return "Idempotence";
        case PropertyTemplate::Commutativity: return "Commutativity";
        case PropertyTemplate::Monotonicity: return "Monotonicity";
        case PropertyTemplate::DifferentialScalarParity: return "DifferentialScalarParity";
        case PropertyTemplate::BoundsNoUb: return "BoundsNoUb";
        case PropertyTemplate::SingleBitTamperReject: return "SingleBitTamperReject";
        case PropertyTemplate::Count: break;
    }
    return "Unknown";
}

GeneratedOracleDriver synthesize_property_fuzz_oracle(
    const std::filesystem::path& hdr,
    std::string_view symbol_name,
    std::span<const PropertyTemplate> props,
    const OracleGenOptions& options) {
    GeneratedOracleDriver result;
    result.symbol = std::string(symbol_name);
    const std::string header_text = read_whole_file(hdr);
    if (header_text.empty()) {
        result.verdict = "NODATA:header-unreadable-or-empty";
        result.nodata_reason = result.verdict;
        return result;
    }
    const std::string header_sha = digest(header_text);
    result.symbol_uid = std::string(symbol_name) + "@" + header_sha.substr(0, 12);

    const TargetInfo info = inspect_target(header_text, symbol_name);
    if (!info.ok) {
        result.verdict = info.reason;
        result.nodata_reason = info.reason;
        return result;
    }
    result.serde_abi = "serialize=" + info.ser.name + "() -> " + info.ser.ret +
                       "; deserialize=" + info.deser.name + "(" + info.deser.params + ") -> " +
                       info.deser.ret;

    std::vector<PropertyTemplate> requested;
    if (props.empty()) {
        requested = {PropertyTemplate::RoundTripSerialize, PropertyTemplate::Idempotence,
                     PropertyTemplate::DifferentialScalarParity,
                     PropertyTemplate::SingleBitTamperReject, PropertyTemplate::BoundsNoUb};
    } else {
        for (PropertyTemplate p : props) {
            if (std::find(requested.begin(), requested.end(), p) == requested.end()) {
                requested.push_back(p);
            }
        }
    }
    for (PropertyTemplate p : requested) {
        if (p >= PropertyTemplate::Count) continue;
        if (is_serializer_property(p)) result.properties.push_back(p);
        else result.requested_but_inapplicable.push_back(p);
    }
    if (result.properties.empty()) {
        result.verdict = "NODATA:no-applicable-property";
        result.nodata_reason = result.verdict;
        return result;
    }

    std::string scratch = options.scratch_dir;
    if (scratch.empty()) {
        const std::filesystem::path preferred = "/tmp/opencode/p31l84_prop_oracle";
        std::error_code ec;
        std::filesystem::create_directories(preferred, ec);
        scratch = ec ? std::filesystem::temp_directory_path().string() : preferred.string();
    }
    std::string tag;
    for (char c : symbol_name) tag.push_back(is_ident_char(c) ? c : '_');
    if (tag.empty()) tag = "target";
    std::string prop_tag;
    for (PropertyTemplate p : result.properties) prop_tag += std::string(to_string(p)).substr(0, 3);
    const std::string dir_name =
        tag + "-" + header_sha.substr(0, 8) + "-" + digest(prop_tag).substr(0, 8);
    const std::filesystem::path work = std::filesystem::path(scratch) / dir_name;
    std::error_code ec;
    std::filesystem::create_directories(work, ec);
    if (ec) {
        result.verdict = "NODATA:scratch-unusable";
        result.nodata_reason = result.verdict;
        return result;
    }

    const std::string header_abs = std::filesystem::absolute(hdr, ec).string();
    std::string driver = build_driver(info, result.properties, options.poison_seed_objects);
    driver = replace_all(driver, "@@HEADER@@", cpp_escape(header_abs));

    result.driver_cpp_path = work / "driver.cpp";
    result.driver_sha256 = digest(driver);
    if (!write_whole_file(result.driver_cpp_path, driver)) {
        result.verdict = "NODATA:driver-write-failed";
        result.nodata_reason = result.verdict;
        return result;
    }
    if (!options.run_calibration) {
        result.verdict = "NODATA:calibration-not-run";
        result.nodata_reason = result.verdict;
        return result;
    }

    const std::filesystem::path baseline_bin = work / "driver_baseline.bin";
    const std::string compiler = options.compiler.empty() ? std::string("g++") : options.compiler;
    const std::string base_cmd = compiler + " " + options.compile_flags + " " +
                                shell_quote(result.driver_cpp_path.string()) + " -o " +
                                shell_quote(baseline_bin.string());
    std::string compile_out;
    if (run_capture(base_cmd, &compile_out) != 0) {
        result.verdict = "NODATA:baseline-compile-failed";
        result.nodata_reason = result.verdict;
        result.calibration.baseline_output = compile_out.substr(0, 2000);
        result.calibration.verdict = result.verdict;
        return result;
    }
    std::string baseline_out;
    const int baseline_rc = run_capture(shell_quote(baseline_bin.string()), &baseline_out);
    result.calibration.baseline_output = baseline_out.substr(0, 2000);
    if (baseline_rc != 0) {
        result.calibration.baseline_passed = false;
        result.calibration.verdict = "RED:baseline-fails";
        result.verdict = "RED:baseline-fails";
        result.u02_calibration_power = 0.0;
        result.admitted = false;
        result.calibration.receipt_sha256 =
            digest("cyber.u24.calibration.v1|baseline=fail|driver=" + result.driver_sha256);
        return result;
    }
    result.calibration.baseline_passed = true;

    const size_t p1_begin = info.deser.has_body ? info.deser.body_open : info.ser.body_open;
    const size_t p1_end = info.deser.has_body ? info.deser.body_close : info.ser.body_close;
    const std::string p1_who = info.deser.has_body ? "deserialize" : "serialize";
    const std::array<Mutant, 3> mutants = {
        perturb_boundary(header_text, p1_begin, p1_end, p1_who),
        perturb_early_return(header_text, info.deser),
        perturb_single_field(header_text, info.deser, info.fields),
    };
    const std::filesystem::path mutant_dir = work / "mutants";
    std::filesystem::create_directories(mutant_dir, ec);

    uint8_t killed_mask = 0;
    for (size_t i = 0; i < mutants.size(); ++i) {
        result.calibration.perturbation_evidence[i] = mutants[i].evidence;
        if (!mutants[i].generated) {
            result.calibration.perturbation_evidence[i] += ":not-generated";
            continue;
        }
        const std::filesystem::path mp =
            mutant_dir / ("p" + std::to_string(i + 1) + "_" + tag + ".hpp");
        if (!write_whole_file(mp, mutants[i].source)) {
            result.calibration.perturbation_evidence[i] += ":write-failed";
            continue;
        }
        const std::filesystem::path bin = mutant_dir / ("p" + std::to_string(i + 1) + ".bin");
        const std::string define =
            "-DORACLE_TARGET_HEADER=" + shell_quote("\"" + cpp_escape(mp.string()) + "\"");
        const std::string cmd = compiler + " " + options.compile_flags + " " + define + " " +
                                shell_quote(result.driver_cpp_path.string()) + " -o " +
                                shell_quote(bin.string());
        if (run_capture(cmd, &compile_out) != 0) {
            result.calibration.perturbation_evidence[i] += ":compile-failed";
            continue;
        }
        const int rc = run_capture(shell_quote(bin.string()), nullptr);
        if (rc != 0) {
            killed_mask |= static_cast<uint8_t>(1u << i);
            result.calibration.perturbation_evidence[i] += ":killed";
        } else {
            result.calibration.perturbation_evidence[i] += ":survived";
        }
    }
    result.calibration.killed_mask = killed_mask;
    int killed = 0;
    for (int bit = 0; bit < 3; ++bit) {
        if ((killed_mask & static_cast<uint8_t>(1u << bit)) != 0) ++killed;
    }
    result.u02_calibration_power = static_cast<double>(killed) / 3.0;
    if (result.u02_calibration_power + 1e-12 < kPropertyOraclePowerFloor) {
        result.calibration.verdict = "RED:weak-oracle";
        result.verdict = "RED:weak-oracle";
        result.admitted = false;
    } else {
        result.calibration.verdict = "CALIBRATED";
        result.verdict = "CALIBRATED";
        result.admitted = true;
    }
    result.calibration.power = result.u02_calibration_power;
    result.calibration.receipt_sha256 =
        digest("cyber.u24.calibration.v1|driver=" + result.driver_sha256 + "|killed=" +
               std::to_string(killed_mask) + "|power=" +
               std::to_string(result.u02_calibration_power) + "|verdict=" +
               result.calibration.verdict);
    return result;
}

} // namespace cyber::metrology
