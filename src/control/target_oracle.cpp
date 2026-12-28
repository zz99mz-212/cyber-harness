#include "cyber/target_oracle.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/shell_spawn.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <string_view>
#include <vector>

namespace cyber::oracle {
namespace {

namespace fs = std::filesystem;

std::string read_text(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string read_text_capped(const fs::path& p, std::size_t max_bytes) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    std::string out;
    out.resize(max_bytes);
    in.read(out.data(), static_cast<std::streamsize>(max_bytes));
    const std::streamsize got = in.gcount();
    if (got < 0) return {};
    out.resize(static_cast<std::size_t>(got));
    return out;
}

std::string trim(std::string s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

bool is_ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

/* Case-sensitive keyword/type words that can never be a parameter name. */
bool is_type_word(const std::string& w) {
    static const char* kWords[] = {
        "bool", "char", "short", "int", "long", "unsigned", "signed", "float",
        "double", "void", "const", "volatile", "size_t", "auto", "wchar_t",
        "char8_t", "char16_t", "char32_t", "std", "int8_t", "int16_t", "int32_t",
        "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "noexcept"
    };
    for (const char* k : kWords) {
        if (w == k) return true;
    }
    return false;
}

/* Word-boundary occurrence of `word` in `text`. */
bool contains_word(const std::string& text, const std::string& word) {
    size_t pos = 0;
    while ((pos = text.find(word, pos)) != std::string::npos) {
        const bool left = pos == 0 || !is_ident_char(text[pos - 1]);
        const size_t after = pos + word.size();
        const bool right = after >= text.size() || !is_ident_char(text[after]);
        if (left && right) return true;
        pos = after;
    }
    return false;
}

/* Drop comments from a signature fragment: a doc comment that sits between the
 * previous declaration and the return type is not part of the type. */
std::string strip_comments(std::string s) {
    size_t a = 0;
    while ((a = s.find("/*", a)) != std::string::npos) {
        const size_t b = s.find("*/", a + 2);
        if (b == std::string::npos) {
            s.erase(a);
            break;
        }
        s.erase(a, b + 2 - a);
    }
    std::istringstream lines(s);
    std::string line;
    std::string out;
    while (std::getline(lines, line)) {
        char quote = 0;
        for (size_t i = 0; i + 1 < line.size(); ++i) {
            const char c = line[i];
            if (quote != 0) {
                if (c == '\\') { ++i; continue; }
                if (c == quote) quote = 0;
                continue;
            }
            if (c == '"' || c == '\'') { quote = c; continue; }
            if (c == '/' && line[i + 1] == '/') {
                line.erase(i);
                break;
            }
        }
        out += line;
        out.push_back('\n');
    }
    return out;
}

std::string last_component(const std::string& qualified) {
    const size_t sep = qualified.rfind("::");
    return sep == std::string::npos ? qualified : qualified.substr(sep + 2);
}

std::string file_tag(const std::string& symbol) {
    std::string out;
    for (char c : symbol) {
        out.push_back(is_ident_char(c) ? c : '_');
    }
    if (out.empty()) out = "symbol";
    return out;
}

std::string shell_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

/* A C++ type spelling interpolated into a probe must stay a type, never a
 * declaration/body fragment. This is a fail-closed lexical guard: bounded
 * length, no statement/brace/quote/operator characters, balanced `<...>`. */
bool safe_type_spelling(const std::string& t) {
    constexpr size_t kMaxTypeBytes = 256;
    if (t.empty() || t.size() > kMaxTypeBytes) return false;
    int angle = 0;
    for (char c : t) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f) return false;
        if (c == '{' || c == '}' || c == ';' || c == '=' || c == '(' || c == ')' ||
            c == '[' || c == ']' || c == '"' || c == '\'' || c == '\\' || c == '#' ||
            c == '/' || c == '|') {
            return false;
        }
        if (c == '<') {
            ++angle;
        } else if (c == '>') {
            if (--angle < 0) return false;
        } else if (!(std::isalnum(u) != 0 || c == '_' || c == ':' || c == ' ' ||
                     c == '\t' || c == ',' || c == '*' || c == '&' || c == '~' ||
                     c == '.')) {
            return false;
        }
    }
    return angle == 0;
}

std::string bounded_field(const std::string& s, std::size_t max_bytes = 96) {
    if (s.size() <= max_bytes) return s;
    if (max_bytes <= 3) return s.substr(0, max_bytes);
    return s.substr(0, max_bytes - 3) + "...";
}

/* Run a probe compile with bounded stderr capture and a wall-clock cap. The
 * compiler can be made to print gigabytes for a pathological generated TU;
 * piping through `head -c` bounds the file before it can fill memory/disk.
 * `set -o pipefail` keeps the compiler's non-zero exit status observable. */
int run_bounded_probe_cmd(const std::string& cmd, const fs::path& err_path,
                          std::size_t max_err_bytes = 262144,
                          unsigned timeout_s = 300) {
    std::error_code ec;
    fs::remove(err_path, ec);
    const std::string script =
        "set -o pipefail; timeout " + std::to_string(timeout_s) + "s " + cmd +
        " 2>&1 | head -c " + std::to_string(max_err_bytes) + " > " +
        shell_quote(err_path.string());
    return cyber::childenv::run_shell("bash -c " + shell_quote(script), false).exit_code;
}

/* `text` with comments and string/char literal bodies replaced by spaces
 * (newlines kept) so token-shape scanning never reads prose. */
std::string blank_noncode(const std::string& text) {
    std::string out = text;
    bool line_c = false, block_c = false, in_str = false, in_chr = false, esc = false;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        const char n = (i + 1 < text.size()) ? text[i + 1] : '\0';
        if (line_c) {
            if (c == '\n') line_c = false;
            else out[i] = ' ';
            continue;
        }
        if (block_c) {
            if (c == '*' && n == '/') {
                out[i] = ' ';
                out[i + 1] = ' ';
                ++i;
                block_c = false;
            } else if (c != '\n') {
                out[i] = ' ';
            }
            continue;
        }
        if (in_str || in_chr) {
            if (c != '\n') out[i] = ' ';
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (in_str && c == '"') {
                in_str = false;
            } else if (in_chr && c == '\'') {
                in_chr = false;
            }
            continue;
        }
        if (c == '/' && n == '/') {
            out[i] = ' ';
            out[i + 1] = ' ';
            ++i;
            line_c = true;
            continue;
        }
        if (c == '/' && n == '*') {
            out[i] = ' ';
            out[i + 1] = ' ';
            ++i;
            block_c = true;
            continue;
        }
        if (c == '"') {
            out[i] = ' ';
            in_str = true;
            continue;
        }
        if (c == '\'') {
            out[i] = ' ';
            in_chr = true;
            continue;
        }
    }
    return out;
}

/* A real call/use of `ident` outside comments and string/char literals. A
 * bare member-field spelling (`plan.compile_command`, `p->compile_command`)
 * is not a reference to a free function or qualified target; require a call
 * shape (`ident(...)`, `ident<...>(...)`), an address-of (`&ident`) or a
 * clear function-pointer/callback value use (e.g. `std::function f = ident;`). */
bool references_identifier(const std::string& text, const std::string& ident) {
    if (ident.empty()) return false;
    const std::string code = blank_noncode(text);
    auto prev_word = [&](size_t before, std::string* word) {
        size_t e = before;
        while (e > 0 && is_ident_char(code[e - 1])) --e;
        *word = code.substr(e, before - e);
        return !word->empty();
    };
    auto expression_keyword = [](const std::string& w) {
        static const char* kWords[] = {
            "return", "co_return", "throw", "case", "else", "do", "delete", "new",
            "co_await", "co_yield", "noexcept", "decltype", "sizeof", "alignof",
            "typeid"};
        for (const char* k : kWords) {
            if (w == k) return true;
        }
        return false;
    };
    size_t pos = 0;
    while ((pos = code.find(ident, pos)) != std::string::npos) {
        const size_t start = pos;
        const size_t after = start + ident.size();
        pos = after;
        const bool left_ok = start == 0 || !is_ident_char(code[start - 1]);
        const bool right_ok = after >= code.size() || !is_ident_char(code[after]);
        if (!left_ok || !right_ok) continue;

        size_t p = start;
        while (p > 0 && std::isspace(static_cast<unsigned char>(code[p - 1]))) --p;
        const char prev = p > 0 ? code[p - 1] : '\0';
        /* Member access: `.ident` or `->ident` (even followed by `(`) is a
         * member name, not a free/qualified target reference. */
        if (prev == '.') continue;
        if (prev == '>' && p >= 2 && code[p - 2] == '-') continue;

        size_t q = after;
        while (q < code.size() && std::isspace(static_cast<unsigned char>(code[q]))) ++q;
        const char next = q < code.size() ? code[q] : '\0';

        /* Address-of function reference: `&ident` / `& ns::ident`. */
        if (prev == '&') return true;

        bool call = false;
        if (next == '(') {
            call = true;
        } else if (next == '<') {
            int depth = 0;
            size_t k = q;
            for (; k < code.size(); ++k) {
                const char ch = code[k];
                if (ch == '<') ++depth;
                else if (ch == '>') {
                    --depth;
                    if (depth == 0) { ++k; break; }
                } else if (ch == ';' || ch == '{' || ch == '}') {
                    break;
                }
            }
            if (depth == 0 && k > q) {
                while (k < code.size() && std::isspace(static_cast<unsigned char>(code[k]))) ++k;
                if (k < code.size() && code[k] == '(') call = true;
            }
        }
        if (call) {
            if (prev == '\0' || !is_ident_char(prev)) return true;
            std::string w;
            prev_word(p, &w);
            if (expression_keyword(w)) return true;
            /* `Type ident(` is a declaration/definition, not a call/use. */
            continue;
        }

        /* Bare function-reference use (function pointer / std::function). It
         * must sit in a value-initialization context, never a declaration. */
        const bool value_end = next == '\0' || next == ';' || next == ',' || next == ')' ||
                               next == '}' || next == ']';
        if (value_end && prev != '\0') {
            if (is_ident_char(prev)) {
                std::string w;
                prev_word(p, &w);
                if (expression_keyword(w)) return true;
                continue;
            }
            if (prev == '=' || prev == '(' || prev == '{' || prev == ',' || prev == '[' ||
                prev == ':' || prev == '?' || prev == ';') {
                return true;
            }
        }
    }
    return false;
}

/* Label of the scope opened by the `{` at `brace`: "namespace a::b", "class C",
 * ... The full namespace path is kept (a `namespace a::b {` shorthand must not
 * collapse to `a`), and an unnamed namespace is labelled explicitly so callers
 * can skip it instead of silently losing a scope level. */
std::string scope_label(const std::string& code, size_t brace) {
    size_t j = brace;
    while (j > 0) {
        const char c = code[j - 1];
        if (c == ';' || c == '}' || c == '{') break;
        --j;
    }
    const std::string decl = strip_comments(code.substr(j, brace - j));
    struct Keyword { const char* word; size_t len; };
    static const Keyword kKeywords[] = {
        {"namespace", 9}, {"class", 5}, {"struct", 6}, {"union", 5}};
    size_t best = std::string::npos;
    std::string kw;
    for (const Keyword& k : kKeywords) {
        size_t at = 0;
        size_t pos = std::string::npos;
        while ((at = decl.find(k.word, at)) != std::string::npos) {
            const bool left = at == 0 || !is_ident_char(decl[at - 1]);
            const size_t after = at + k.len;
            const bool right = after >= decl.size() || !is_ident_char(decl[after]);
            if (left && right) pos = at;
            at = after;
        }
        /* The rightmost keyword wins: `template <class T> struct Foo` is a
         * struct scope, not the class of the template parameter. */
        if (pos != std::string::npos && (best == std::string::npos || pos > best)) {
            best = pos;
            kw = k.word;
        }
    }
    if (best == std::string::npos) return {};
    const std::string rest = decl.substr(best + kw.size());
    if (kw == "namespace") {
        std::string name;
        size_t i = 0;
        while (i < rest.size()) {
            const char c = rest[i];
            if (std::isspace(static_cast<unsigned char>(c)) || c == ':') { ++i; continue; }
            if (c == '[') break; /* attribute after the name */
            if (!is_ident_char(c)) break;
            size_t b = i;
            while (i < rest.size() && is_ident_char(rest[i])) ++i;
            const std::string tok = rest.substr(b, i - b);
            if (tok == "inline") continue;
            if (!name.empty()) name += "::";
            name += tok;
        }
        return "namespace " + (name.empty() ? std::string("<anonymous>") : name);
    }
    /* Class-like: ignore attributes/alignas(...), a base clause and anything
     * after '='. Then the last surviving identifier is the class name. */
    std::string head;
    for (size_t i = 0; i < rest.size(); ++i) {
        const char c = rest[i];
        if (c == '(') {
            int depth = 1;
            size_t k = i + 1;
            for (; k < rest.size() && depth > 0; ++k) {
                if (rest[k] == '(') ++depth;
                else if (rest[k] == ')') --depth;
            }
            i = k;
            continue;
        }
        if (c == '[') {
            const size_t k = rest.find(']', i);
            if (k != std::string::npos) { i = k; continue; }
        }
        if (c == '=') break;
        if (c == ':') {
            if (i + 1 < rest.size() && rest[i + 1] == ':') { head.push_back(':'); head.push_back(':'); ++i; continue; }
            break;
        }
        head.push_back(c);
    }
    static const char* kSkip[] = {"final", "alignas", "__attribute__", "public",
                                  "private", "protected", "virtual", "inline",
                                  "template", "typename", "using", "typedef", "enum"};
    std::string name;
    size_t i = 0;
    while (i < head.size()) {
        if (!is_ident_char(head[i])) { ++i; continue; }
        size_t b = i;
        while (i < head.size() && is_ident_char(head[i])) ++i;
        const std::string tok = head.substr(b, i - b);
        bool skip = tok == "class" || tok == "struct" || tok == "union";
        for (const char* s : kSkip) if (tok == s) skip = true;
        if (!skip) name = tok; /* keep the last candidate */
    }
    if (name.empty()) return {};
    return kw + " " + name;
}

/* Namespace components of a scope label ("namespace a::b" -> {"a","b"}). An
 * anonymous namespace contributes no component: its members are reachable by
 * qualified lookup through the implicit using-directive of the enclosing
 * namespace. */
std::vector<std::string> namespace_components(const std::string& label) {
    std::vector<std::string> out;
    if (label.rfind("namespace ", 0) != 0) return out;
    const std::string rest = label.substr(std::strlen("namespace "));
    if (rest == "<anonymous>") return out;
    size_t i = 0;
    while (i < rest.size()) {
        if (!is_ident_char(rest[i])) { ++i; continue; }
        size_t b = i;
        while (i < rest.size() && is_ident_char(rest[i])) ++i;
        const std::string tok = rest.substr(b, i - b);
        if (tok != "inline") out.push_back(tok);
    }
    return out;
}

/* A class/struct/union scope label's bare name ("class C" -> "C"). */
std::string class_scope_name(const std::string& label) {
    const size_t sp = label.find(' ');
    return sp == std::string::npos ? std::string() : label.substr(sp + 1);
}

std::vector<std::string> enclosing_scopes(const std::string& code, size_t upto) {
    struct Scope { std::string label; int depth; };
    std::vector<Scope> stack;
    int depth = 0;
    bool in_str = false, in_chr = false, esc = false, line_c = false, block_c = false;
    const size_t limit = std::min(upto, code.size());
    for (size_t i = 0; i < limit; ++i) {
        const char c = code[i];
        const char n = (i + 1 < code.size()) ? code[i + 1] : '\0';
        if (line_c) { if (c == '\n') line_c = false; continue; }
        if (block_c) { if (c == '*' && n == '/') { block_c = false; ++i; } continue; }
        if (in_str || in_chr) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (in_str && c == '"') in_str = false;
            else if (in_chr && c == '\'') in_chr = false;
            continue;
        }
        if (c == '/' && n == '/') { line_c = true; ++i; continue; }
        if (c == '/' && n == '*') { block_c = true; ++i; continue; }
        if (c == '"') { in_str = true; continue; }
        if (c == '\'') { in_chr = true; continue; }
        if (c == '{') {
            ++depth;
            const std::string label = scope_label(code, i);
            if (!label.empty()) stack.push_back({label, depth});
        } else if (c == '}') {
            --depth;
            while (!stack.empty() && stack.back().depth > depth) stack.pop_back();
        }
    }
    std::vector<std::string> out;
    for (const auto& s : stack) out.push_back(s.label);
    return out;
}

size_t definition_signature_start(const std::string& code, size_t name_pos) {
    /* Walk upward from the line containing the declared name (never from the
     * opening brace: a default argument such as `= {}` on an earlier line
     * must not make the start land after the name and underflow the return
     * type slice). Multi-line signatures and immediately preceding template
     * headers are included; blank lines, access labels, comments and any
     * previous statement/brace stop the walk. */
    size_t start = code.rfind('\n', name_pos);
    start = (start == std::string::npos) ? 0 : start + 1;
    while (start > 0) {
        const size_t prev_nl = (start >= 2) ? code.rfind('\n', start - 2)
                                           : std::string::npos;
        const size_t prev_start = (prev_nl == std::string::npos) ? 0 : prev_nl + 1;
        size_t prev_end = start;
        while (prev_end > prev_start &&
               (code[prev_end - 1] == '\n' || code[prev_end - 1] == '\r')) {
            --prev_end;
        }
        const std::string prev = trim(code.substr(prev_start, prev_end - prev_start));
        if (prev.empty()) break;
        if (prev.find(';') != std::string::npos ||
            prev.find('}') != std::string::npos ||
            prev.find('{') != std::string::npos || prev[0] == '#' ||
            prev == "public:" || prev == "private:" || prev == "protected:" ||
            prev.rfind("//", 0) == 0 || prev.rfind("/*", 0) == 0 ||
            prev.rfind("*", 0) == 0) {
            break;
        }
        start = prev_start;
    }
    return start;
}

struct Definition {
    bool        found = false;
    size_t      sig_start = 0;
    size_t      name_pos = 0;
    size_t      open_paren = 0;
    size_t      close_paren = 0;
    size_t      open_brace = 0;
    size_t      close_brace = 0;
};

/* True when `upto` sits in code, not in a comment or string/char literal. */
bool code_context_at(const std::string& text, size_t upto) {
    bool line_c = false, block_c = false, in_str = false, in_chr = false, esc = false;
    const size_t limit = std::min(upto, text.size());
    for (size_t i = 0; i < limit;) {
        const char c = text[i];
        const char n = (i + 1 < text.size()) ? text[i + 1] : '\0';
        if (line_c) { if (c == '\n') line_c = false; ++i; continue; }
        if (block_c) { if (c == '*' && n == '/') { block_c = false; i += 2; } else { ++i; } continue; }
        if (in_str || in_chr) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (in_str && c == '"') in_str = false;
            else if (in_chr && c == '\'') in_chr = false;
            ++i;
            continue;
        }
        if (c == '/' && n == '/') { line_c = true; i += 2; continue; }
        if (c == '/' && n == '*') { block_c = true; i += 2; continue; }
        if (c == '"') { in_str = true; ++i; continue; }
        if (c == '\'') { in_chr = true; ++i; continue; }
        ++i;
    }
    return !(line_c || block_c || in_str || in_chr);
}

/* Matches one literal spelling of `symbol` (used directly, and as the bare
 * last component of a qualified name in find_definition below). */
Definition find_definition_literal(const std::string& src, const std::string& symbol) {
    Definition d;
    size_t pos = 0;
    while ((pos = src.find(symbol, pos)) != std::string::npos) {
        const size_t after = pos + symbol.size();
        const bool left_ok = pos == 0 || !is_ident_char(src[pos - 1]);
        const bool right_ok = after >= src.size() || !is_ident_char(src[after]);
        pos = after;
        if (!left_ok || !right_ok) continue;
        /* A name inside a comment or string is not a definition. */
        if (!code_context_at(src, pos - symbol.size())) continue;
        size_t j = after;
        while (j < src.size() && std::isspace(static_cast<unsigned char>(src[j]))) ++j;
        if (j >= src.size() || src[j] != '(') continue;
        int paren = 0;
        bool in_str = false, in_chr = false, line_c = false, block_c = false, esc = false;
        size_t k = j;
        for (; k < src.size(); ++k) {
            const char c = src[k];
            const char n = (k + 1 < src.size()) ? src[k + 1] : '\0';
            if (line_c) { if (c == '\n') line_c = false; continue; }
            if (block_c) { if (c == '*' && n == '/') { block_c = false; ++k; } continue; }
            if (in_str || in_chr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (in_str && c == '"') in_str = false;
                else if (in_chr && c == '\'') in_chr = false;
                continue;
            }
            if (c == '/' && n == '/') { line_c = true; ++k; continue; }
            if (c == '/' && n == '*') { block_c = true; ++k; continue; }
            if (c == '"') { in_str = true; continue; }
            if (c == '\'') { in_chr = true; continue; }
            if (c == '(') ++paren;
            else if (c == ')') { --paren; if (paren == 0) { ++k; break; } }
        }
        if (paren != 0) continue;
        size_t m = k;
        while (m < src.size() && std::isspace(static_cast<unsigned char>(src[m]))) ++m;
        /* Skip trailing qualifiers (noexcept, const, override, ...). */
        while (m < src.size() && src[m] != '{' && src[m] != ';') ++m;
        if (m >= src.size() || src[m] != '{') continue;
        int depth = 0;
        bool s2 = false, c2 = false, lc2 = false, bc2 = false, e2 = false;
        size_t end = m;
        for (; end < src.size(); ++end) {
            const char c = src[end];
            const char n = (end + 1 < src.size()) ? src[end + 1] : '\0';
            if (lc2) { if (c == '\n') lc2 = false; continue; }
            if (bc2) { if (c == '*' && n == '/') { bc2 = false; ++end; } continue; }
            if (s2 || c2) {
                if (e2) e2 = false;
                else if (c == '\\') e2 = true;
                else if (s2 && c == '"') s2 = false;
                else if (c2 && c == '\'') c2 = false;
                continue;
            }
            if (c == '/' && n == '/') { lc2 = true; ++end; continue; }
            if (c == '/' && n == '*') { bc2 = true; ++end; continue; }
            if (c == '"') { s2 = true; continue; }
            if (c == '\'') { c2 = true; continue; }
            if (c == '{') ++depth;
            else if (c == '}') { --depth; if (depth == 0) break; }
        }
        if (depth != 0) continue;
        d.found = true;
        d.name_pos = pos - symbol.size();
        d.open_paren = j;
        d.close_paren = k - 1;
        d.open_brace = m;
        d.close_brace = end;
        d.sig_start = definition_signature_start(src, d.name_pos);
        if (d.sig_start > d.name_pos) d.sig_start = d.name_pos;
        return d;
    }
    return d;
}

/* True when the innermost enclosing scopes of `name_pos` end with the
 * components of `prefix` ("cyber", "cyber::Foo", ...). Used to disambiguate a
 * bare last component: `bar` inside `namespace cyber` matches
 * `cyber::bar`, while an unrelated `bar` in another namespace does not. */
bool scope_matches_prefix(const std::string& src, size_t name_pos,
                          const std::string& prefix, bool require_exact = false) {
    std::vector<std::string> enclosing;
    for (const std::string& label : enclosing_scopes(src, name_pos)) {
        if (label.rfind("namespace ", 0) == 0) {
            for (const std::string& comp : namespace_components(label)) {
                enclosing.push_back(comp);
            }
        } else if (label.rfind("class ", 0) == 0 || label.rfind("struct ", 0) == 0 ||
                   label.rfind("union ", 0) == 0) {
            enclosing.push_back(class_scope_name(label));
        }
    }
    std::vector<std::string> want;
    size_t start = 0;
    while (true) {
        const size_t sep = prefix.find("::", start);
        if (sep == std::string::npos) {
            want.push_back(prefix.substr(start));
            break;
        }
        want.push_back(prefix.substr(start, sep - start));
        start = sep + 2;
    }
    if (require_exact ? enclosing.size() != want.size() : enclosing.size() < want.size()) {
        return false;
    }
    return std::equal(want.begin(), want.end(), enclosing.end() - want.size());
}

Definition find_definition(const std::string& src, const std::string& symbol) {
    Definition d;
    if (symbol.empty()) return d;
    d = find_definition_literal(src, symbol);
    if (d.found) return d;

    /* The workspace index stores qualified names (cyber::foo), while the
     * definition usually spells only the last component inside its namespace.
     * Try the bare component, but accept a candidate only when its enclosing
     * scopes match the requested prefix: a bare name alone is ambiguous. An
     * exact scope chain is preferred over a suffix match, so A::bar does not
     * bind to outer::A::bar when a real A::bar exists.
     */
    const size_t sep = symbol.rfind("::");
    if (sep == std::string::npos || sep + 2 >= symbol.size()) return d;
    const std::string prefix = symbol.substr(0, sep);
    const std::string bare = symbol.substr(sep + 2);

    for (const bool require_exact : {true, false}) {
        size_t offset = 0;
        while (offset < src.size()) {
            Definition cand = find_definition_literal(src.substr(offset), bare);
            if (!cand.found) break;
            const size_t abs_name = offset + cand.name_pos;
            if (scope_matches_prefix(src, abs_name, prefix, require_exact)) {
                cand.sig_start += offset;
                cand.name_pos += offset;
                cand.open_paren += offset;
                cand.close_paren += offset;
                cand.open_brace += offset;
                cand.close_brace += offset;
                return cand;
            }
            offset = abs_name + bare.size();
        }
    }
    return d;
}

std::vector<std::string> split_top_level(const std::string& text, char sep) {
    std::vector<std::string> out;
    int paren = 0, angle = 0, bracket = 0, brace = 0;
    bool in_str = false, in_chr = false, esc = false;
    std::string cur;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (in_str || in_chr) {
            cur.push_back(c);
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (in_str && c == '"') in_str = false;
            else if (in_chr && c == '\'') in_chr = false;
            continue;
        }
        if (c == '"') { in_str = true; cur.push_back(c); continue; }
        if (c == '\'') { in_chr = true; cur.push_back(c); continue; }
        if (c == '(') ++paren;
        else if (c == ')') --paren;
        else if (c == '<') ++angle;
        else if (c == '>') { if (angle > 0) --angle; }
        else if (c == '[') ++bracket;
        else if (c == ']') --bracket;
        else if (c == '{') ++brace;
        else if (c == '}') --brace;
        if (c == sep && paren == 0 && angle == 0 && bracket == 0 && brace == 0) {
            out.push_back(cur);
            cur.clear();
            continue;
        }
        cur.push_back(c);
    }
    if (!trim(cur).empty()) out.push_back(cur);
    return out;
}

std::string strip_default_arg(const std::string& s) {
    int paren = 0, angle = 0, bracket = 0, brace = 0;
    bool in_str = false, in_chr = false, esc = false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (in_str || in_chr) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (in_str && c == '"') in_str = false;
            else if (in_chr && c == '\'') in_chr = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '\'') { in_chr = true; continue; }
        if (c == '(') ++paren;
        else if (c == ')') --paren;
        else if (c == '<') ++angle;
        else if (c == '>') { if (angle > 0) --angle; }
        else if (c == '[') ++bracket;
        else if (c == ']') --bracket;
        else if (c == '{') ++brace;
        else if (c == '}') --brace;
        else if (c == '=' && paren == 0 && angle == 0 && bracket == 0 && brace == 0) {
            return trim(s.substr(0, i));
        }
    }
    return trim(s);
}

/* Remove one word-boundary occurrence of `word` (plus trailing spaces). */
void remove_word(std::string& s, const std::string& word) {
    size_t pos = 0;
    while ((pos = s.find(word, pos)) != std::string::npos) {
        const bool left = pos == 0 || !is_ident_char(s[pos - 1]);
        const size_t after = pos + word.size();
        const bool right = after >= s.size() || !is_ident_char(s[after]);
        if (left && right) {
            s.erase(pos, word.size());
            while (pos < s.size() && s[pos] == ' ') s.erase(pos, 1);
            return;
        }
        pos = after;
    }
}

/* Content between the '<' at `open` and its matching '>'. */
std::optional<std::string> matching_angle(const std::string& s, size_t open) {
    if (open >= s.size() || s[open] != '<') return std::nullopt;
    int depth = 0;
    bool in_str = false, in_chr = false, esc = false;
    for (size_t i = open; i < s.size(); ++i) {
        const char c = s[i];
        if (in_str || in_chr) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (in_str && c == '"') in_str = false;
            else if (in_chr && c == '\'') in_chr = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '\'') { in_chr = true; continue; }
        if (c == '<') ++depth;
        else if (c == '>') {
            --depth;
            if (depth == 0) return s.substr(open + 1, i - open - 1);
        }
    }
    return std::nullopt;
}

/* Strip a leading `template <...>` from `text` and collect the parameter
 * names (the last identifier of each parameter). Returns false when there is
 * no parseable template header. */
bool extract_template_header(std::string& text, std::vector<std::string>& names) {
    const size_t t = text.find("template");
    if (t == std::string::npos) return false;
    const size_t lt = text.find('<', t);
    if (lt == std::string::npos) return false;
    const auto inner = matching_angle(text, lt);
    if (!inner.has_value()) return false;
    names.clear();
    for (const std::string& part : split_top_level(*inner, ',')) {
        size_t e = part.size();
        while (e > 0 && !is_ident_char(part[e - 1])) --e;
        size_t b = e;
        while (b > 0 && is_ident_char(part[b - 1])) --b;
        if (e > b) names.push_back(part.substr(b, e - b));
    }
    text.erase(t, (lt + 1 + inner->size() + 1) - t);
    return !names.empty();
}

std::string collapse_space(const std::string& s);

/* Type declared for `ident` before `before_pos`, from the nearest
 * `;{}()`-delimited declaration fragment ("unsigned long x = 3" -> "unsigned
 * long"). Empty when no declaration is found. */
std::string find_identifier_type(const std::string& source, const std::string& ident,
                                 size_t before_pos) {
    if (ident.empty()) return {};
    size_t pos = std::min(before_pos, source.size());
    while (true) {
        const size_t at = source.rfind(ident, pos);
        if (at == std::string::npos) return {};
        const bool left = at == 0 || !is_ident_char(source[at - 1]);
        const size_t after = at + ident.size();
        const bool right = after >= source.size() || !is_ident_char(source[after]);
        const auto retreat = [&]() -> bool {
            if (at == 0) return false;
            pos = at - 1;
            return true;
        };
        if (!left || !right) { if (!retreat()) return {}; continue; }
        size_t start = at;
        while (start > 0 && source[start - 1] != ';' && source[start - 1] != '{' &&
               source[start - 1] != '}' && source[start - 1] != '(' &&
               source[start - 1] != ')' && source[start - 1] != '\n') {
            --start;
        }
        std::string decl = trim(source.substr(start, at - start));
        const size_t eq = decl.find('=');
        if (eq != std::string::npos) decl = trim(decl.substr(0, eq));
        while (!decl.empty() && (decl.back() == ',' || decl.back() == ' ')) decl.pop_back();
        if (decl.empty() || decl.find("return") != std::string::npos ||
            decl.find("::") == 0) {
            if (!retreat()) return {};
            continue;
        }
        return collapse_space(decl);
    }
}

/* Infer the concrete template arguments for a function template from a call
 * site in `source`. Explicit `name<T>(...)` wins; otherwise the first
 * argument's literal or declared type is used. Returns false when no
 * unambiguous instantiation is found. */
bool infer_template_args(const std::string& source, const std::string& name,
                         const std::vector<std::string>& param_names,
                         std::vector<std::string>* out) {
    out->clear();
    auto as_int_literal = [](const std::string& a) -> std::string {
        std::string digits;
        std::string suffix;
        for (char c : a) {
            if (std::isdigit(static_cast<unsigned char>(c))) digits.push_back(c);
            else suffix.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (digits.empty() || suffix.find_first_not_of("ul") != std::string::npos) return {};
        if (suffix.find("ll") != std::string::npos) return "long long";
        if (suffix.find('u') != std::string::npos) return "unsigned int";
        return "int";
    };

    /* Explicit instantiation: name<...>( */
    size_t pos = 0;
    while ((pos = source.find(name, pos)) != std::string::npos) {
        const bool left = pos == 0 || !is_ident_char(source[pos - 1]);
        size_t j = pos + name.size();
        while (j < source.size() && std::isspace(static_cast<unsigned char>(source[j]))) ++j;
        if (left && j < source.size() && source[j] == '<') {
            const auto inner = matching_angle(source, j);
            if (inner.has_value()) {
                std::vector<std::string> args = split_top_level(*inner, ',');
                if (args.size() == param_names.size()) {
                    for (auto& a : args) out->push_back(collapse_space(a));
                    return true;
                }
            }
        }
        pos += name.size();
    }

    /* Implicit: name( first-arg ) */
    pos = 0;
    while ((pos = source.find(name + "(", pos)) != std::string::npos) {
        const bool left = pos == 0 || !is_ident_char(source[pos - 1]);
        if (!left) { pos += name.size(); continue; }
        const size_t arg_start = pos + name.size() + 1;
        int depth = 1;
        size_t arg_end = source.size();
        for (size_t j = arg_start; j < source.size(); ++j) {
            const char c = source[j];
            if (c == '(') {
                ++depth;
            } else if (c == ')') {
                if (--depth == 0) { arg_end = j; break; }
            } else if (c == ',' && depth == 1) {
                arg_end = j;
                break;
            }
        }
        const std::string arg = trim(source.substr(arg_start, arg_end - arg_start));
        if (arg.empty()) { pos += name.size(); continue; }
        std::string inferred;
        if (!arg.empty() && (std::isdigit(static_cast<unsigned char>(arg[0])) || arg[0] == '-')) {
            inferred = as_int_literal(arg.front() == '-' ? arg.substr(1) : arg);
        } else if (arg.find('.') != std::string::npos &&
                   (std::isdigit(static_cast<unsigned char>(arg[0])) || arg[0] == '-')) {
            inferred = "double";
        } else {
            bool ident = true;
            for (char c : arg) {
                if (!is_ident_char(c)) { ident = false; break; }
            }
            if (ident) inferred = find_identifier_type(source, arg, pos);
        }
        if (!inferred.empty()) {
            if (param_names.size() == 1) {
                out->push_back(inferred);
                return true;
            }
        }
        pos += name.size();
    }
    return false;
}

std::string collapse_space(const std::string& s) {
    std::string out;
    bool ws = false;
    for (char c : s) {
        if (std::isspace(static_cast<unsigned char>(c))) { ws = true; continue; }
        if (ws && !out.empty()) out.push_back(' ');
        ws = false;
        out.push_back(c);
    }
    return trim(out);
}

/* ---- expanded C++23 type grammar --------------------------------------- */

bool is_std_string(const std::string& t) { return t == "std::string"; }

bool is_std_string_view(const std::string& t) { return t == "std::string_view"; }

/* `std::vector<E>` with the matching '>' as the final character. */
bool vector_element(const std::string& t, std::string* elem) {
    if (t.rfind("std::vector<", 0) != 0) return false;
    const size_t lt = t.find('<');
    const auto inner = matching_angle(t, lt);
    if (!inner.has_value()) return false;
    if (lt + 1 + inner->size() + 1 != t.size()) return false;
    *elem = trim(*inner);
    return !elem->empty();
}

/* Remove every reference marker ('&&' and '&'). */
std::string strip_reference(std::string t) {
    t.erase(std::remove(t.begin(), t.end(), '&'), t.end());
    return collapse_space(t);
}

std::string first_error_line(const std::string& err) {
    std::istringstream lines(err);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.find("error:") != std::string::npos) return trim(line);
    }
    return "probe-compile-failed";
}

bool is_scalar_type(const std::string& t) {
    static const char* kTypes[] = {
        "bool", "char", "signed char", "unsigned char", "short", "short int",
        "unsigned short", "unsigned short int", "int", "signed", "signed int",
        "unsigned", "unsigned int", "long", "long int", "unsigned long",
        "unsigned long int", "long long", "long long int", "unsigned long long",
        "unsigned long long int", "float", "double", "long double", "size_t",
        "std::size_t", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t",
        "uint16_t", "uint32_t", "uint64_t", "std::int8_t", "std::int16_t",
        "std::int32_t", "std::int64_t", "std::uint8_t", "std::uint16_t",
        "std::uint32_t", "std::uint64_t"
    };
    for (const char* k : kTypes) {
        if (t == k) return true;
    }
    return false;
}

bool is_integral_type(const std::string& t) {
    if (t == "float" || t == "double" || t == "long double") return false;
    return is_scalar_type(t);
}

std::string canonical_type(std::string t) {
    t = collapse_space(t);
    /* Drop cv-qualifiers and reference markers for classification only. */
    std::string out;
    std::istringstream is(t);
    std::string w;
    while (is >> w) {
        if (w == "const" || w == "volatile") continue;
        if (!out.empty()) out.push_back(' ');
        out += w;
    }
    return out;
}

/* Replace every standalone occurrence of the identifier `from` in `text` with
 * `to`. A longer qualified spelling never matches on a partial token. */
std::string replace_type_word(std::string text, const std::string& from,
                              const std::string& to) {
    if (from.empty()) return text;
    size_t pos = 0;
    while ((pos = text.find(from, pos)) != std::string::npos) {
        const bool left = pos == 0 || !is_ident_char(text[pos - 1]);
        const size_t after = pos + from.size();
        const bool right = after >= text.size() || !is_ident_char(text[after]);
        if (left && right) {
            text.replace(pos, from.size(), to);
            pos += to.size();
        } else {
            pos = after;
        }
    }
    return text;
}

/* Does the source text declare `type` as an enum? Used only to admit enum
 * returns; an enum that lives in a header stays a typed NODATA rather than
 * being guessed at. */
bool source_declares_enum(const std::string& source, const std::string& type) {
    const std::string name = last_component(canonical_type(type));
    if (name.empty()) return false;
    size_t pos = 0;
    while ((pos = source.find("enum", pos)) != std::string::npos) {
        const bool left = pos == 0 || !is_ident_char(source[pos - 1]);
        const size_t after = pos + 4;
        const bool right = after >= source.size() || !is_ident_char(source[after]);
        pos = after;
        if (!left || !right) continue;
        size_t p = after;
        auto skip_ws = [&]() {
            while (p < source.size() && std::isspace(static_cast<unsigned char>(source[p]))) ++p;
        };
        skip_ws();
        for (const char* kw : {"class", "struct"}) {
            const size_t kl = std::strlen(kw);
            if (source.compare(p, kl, kw) == 0 &&
                (p + kl >= source.size() || !is_ident_char(source[p + kl]))) {
                p += kl;
                skip_ws();
                break;
            }
        }
        size_t e = p;
        while (e < source.size() && is_ident_char(source[e])) ++e;
        if (e > p && source.substr(p, e - p) == name) return true;
    }
    return false;
}

/* ---- real type classification (header-aware) -------------------------- */

/* What an unknown (non-standard, non-scalar) type spelling really is. The
 * compiler is the judge: a probe TU includes the target source and asserts a
 * mutually exclusive classification tag, so exactly one message can fail. */
enum class TypeClass { Scalar, Enum, TrivialStruct, Class, NotAType, Failed };

struct TypeInfo {
    TypeClass   cls = TypeClass::Failed;
    std::string detail;
};

/* A static_assert classification message counts only when a diagnostic line
 * really reports the failed assertion. The compiler also echoes the source
 * line of a *different* error (e.g. an undeclared type), and that echo carries
 * every message string on that line - matching those would classify a type by
 * the text of an assertion that never failed. */
bool assertion_message(const std::string& err, const char* msg) {
    std::istringstream lines(err);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.find(msg) == std::string::npos) continue;
        if (line.find("error:") == std::string::npos &&
            line.find("error :") == std::string::npos) {
            continue;
        }
        if (line.find("assert") != std::string::npos) return true;
    }
    return false;
}

TypeInfo classify_unknown_type(const std::string& type, const fs::path& source,
                               const OracleOptions& opt, const fs::path& scratch) {
    TypeInfo info;
    if (!safe_type_spelling(type)) {
        info.cls = TypeClass::NotAType;
        info.detail = "invalid-type-spelling";
        return info;
    }
    const fs::path probe_src = scratch / "oracle_type_probe.cpp";
    const fs::path probe_err = scratch / "oracle_type_probe.err";
    {
        std::ofstream out(probe_src, std::ios::binary | std::ios::trunc);
        if (!out) {
            info.detail = "type-probe-write-failed";
            return info;
        }
        out << "#include \"" << source.string() << "\"\n"
            << "#include <type_traits>\n"
            << "template <class T> constexpr int cyber_type_tag() {\n"
            << "    if constexpr (std::is_enum_v<T>) return 1;\n"
            << "    else if constexpr (std::is_arithmetic_v<T>) return 2;\n"
            << "    else if constexpr ((std::is_class_v<T> || std::is_union_v<T>) &&\n"
            << "                         std::is_trivially_copyable_v<T>) return 3;\n"
            << "    else if constexpr (std::is_class_v<T> || std::is_union_v<T>) return 4;\n"
            << "    else return 0;\n"
            << "}\n"
            << "static_assert(cyber_type_tag<" << type << ">() != 1, \"cyber-oracle:is-enum\");\n"
            << "static_assert(cyber_type_tag<" << type
            << ">() != 2, \"cyber-oracle:is-arithmetic\");\n"
            << "static_assert(cyber_type_tag<" << type
            << ">() != 3, \"cyber-oracle:is-trivial-struct\");\n"
            << "static_assert(cyber_type_tag<" << type << ">() != 4, \"cyber-oracle:is-class\");\n"
            << "static_assert(cyber_type_tag<" << type << ">() != 0, \"cyber-oracle:is-other\");\n";
    }
    const std::string cmd = opt.compiler + " " + opt.compile_flags + " -fsyntax-only " +
                            shell_quote(probe_src.string());
    if (run_bounded_probe_cmd(cmd, probe_err) == 0) {
        info.cls = TypeClass::TrivialStruct;
        return info;
    }
    const std::string err = read_text_capped(probe_err, 262144);
    if (assertion_message(err, "cyber-oracle:is-enum")) {
        info.cls = TypeClass::Enum;
    } else if (assertion_message(err, "cyber-oracle:is-arithmetic")) {
        info.cls = TypeClass::Scalar;
    } else if (assertion_message(err, "cyber-oracle:is-trivial-struct")) {
        info.cls = TypeClass::TrivialStruct;
    } else if (assertion_message(err, "cyber-oracle:is-class")) {
        info.cls = TypeClass::Class;
    } else if (assertion_message(err, "cyber-oracle:is-other")) {
        info.detail = "not-a-class-enum-or-scalar:" + type;
    } else {
        info.cls = TypeClass::NotAType;
        info.detail = first_error_line(err);
    }
    return info;
}

/* Candidate spellings for an unqualified type name, in C++ lookup order:
 * the name as written, then the innermost enclosing class scope outwards, then
 * the full namespace path and each shorter prefix of it. A type that already
 * carries a scope (or template arguments) has exactly one spelling. */
std::vector<std::string> type_spelling_candidates(const std::string& type,
                                                  const std::vector<std::string>& ns,
                                                  const std::vector<std::string>& classes) {
    std::vector<std::string> out{type};
    if (type.find("::") != std::string::npos || type.find('<') != std::string::npos) {
        return out;
    }
    const auto joined = [](const std::vector<std::string>& parts, size_t count) {
        std::string s;
        for (size_t i = 0; i < count; ++i) {
            if (i != 0) s += "::";
            s += parts[i];
        }
        return s;
    };
    for (size_t i = classes.size(); i-- > 0;) {
        out.push_back(joined(classes, i + 1) + "::" + type);
        if (!ns.empty()) out.push_back(joined(ns, ns.size()) + "::" +
                                      joined(classes, i + 1) + "::" + type);
    }
    for (size_t i = ns.size(); i-- > 0;) {
        out.push_back(joined(ns, i + 1) + "::" + type);
    }
    /* Deduplicate preserving lookup order: the as-written spelling is first
     * (it needs no qualification at global scope), then the class scopes, then
     * the namespace paths. */
    std::vector<std::string> unique;
    for (const std::string& cand : out) {
        if (std::find(unique.begin(), unique.end(), cand) == unique.end()) {
            unique.push_back(cand);
        }
    }
    return unique;
}

/* Classify `core`, trying each candidate spelling until one really names a
 * type. On success *resolved is the spelling the compiler accepted, so the
 * generated driver can name the type from its own (global) scope. */
TypeInfo classify_resolved_type(const std::string& core, const fs::path& source,
                                const OracleOptions& opt, const fs::path& scratch,
                                const std::vector<std::string>& ns,
                                const std::vector<std::string>& classes,
                                std::string* resolved) {
    if (resolved != nullptr) *resolved = core;
    std::vector<std::string> candidates = type_spelling_candidates(core, ns, classes);
    TypeInfo last;
    for (const std::string& cand : candidates) {
        TypeInfo info = classify_unknown_type(cand, source, opt, scratch);
        if (info.cls != TypeClass::NotAType) {
            if (resolved != nullptr) *resolved = cand;
            return info;
        }
        if (last.detail.empty()) last = info;
    }
    return last;
}

/* ---- header discovery and enum enumerators ---------------------------- */

std::vector<std::string> compile_include_dirs(const std::string& compile_flags) {
    std::vector<std::string> out;
    std::istringstream is(compile_flags);
    std::string tok;
    while (is >> tok) {
        if (tok == "-I") {
            if (is >> tok) out.push_back(tok);
        } else if (tok.rfind("-I", 0) == 0 && tok.size() > 2) {
            out.push_back(tok.substr(2));
        }
    }
    return out;
}

/* ---- project build evidence (compile_commands.json) -------------------- */

/* True when `path` ends with the path component sequence `suffix`. Compared
 * on '/' separators, with a component boundary, so "src/a.cpp" matches
 * "/repo/src/a.cpp" but not "/repo/xsrc/a.cpp". */
bool path_has_suffix(const std::string& path, const std::string& suffix) {
    if (suffix.empty() || path.size() < suffix.size()) return false;
    if (path.compare(path.size() - suffix.size(), suffix.size(), suffix) != 0) return false;
    return path.size() == suffix.size() || path[path.size() - suffix.size() - 1] == '/';
}

/* True when `path` is `prefix` or a descendant of it, on component boundaries. */
bool path_has_prefix(const std::string& path, const std::string& prefix) {
    if (prefix.empty()) return true;
    if (path.size() < prefix.size() ||
        path.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    return path.size() == prefix.size() || path[prefix.size()] == '/';
}

/* Split a compdb "command" string into argv. Whitespace separates arguments;
 * single/double quotes and backslash group them. This is not a shell: no
 * expansion, no globbing - it only recovers the argv the build actually used. */
std::vector<std::string> split_command_line(const std::string& cmd) {
    std::vector<std::string> out;
    std::string cur;
    bool have = false;
    char quote = 0;
    for (size_t i = 0; i < cmd.size(); ++i) {
        const char c = cmd[i];
        if (quote != 0) {
            if (c == quote) {
                quote = 0;
            } else if (c == '\\' && quote == '"' && i + 1 < cmd.size()) {
                cur.push_back(cmd[++i]);
            } else {
                cur.push_back(c);
            }
            have = true;
        } else if (c == '\'' || c == '"') {
            quote = c;
            have = true;
        } else if (c == '\\' && i + 1 < cmd.size()) {
            cur.push_back(cmd[++i]);
            have = true;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (have) { out.push_back(cur); cur.clear(); have = false; }
        } else {
            cur.push_back(c);
            have = true;
        }
    }
    if (have) out.push_back(cur);
    return out;
}

/* Compiler flags for the target TU taken from the repository's own
 * compile_commands.json, if it has one.
 *
 * Why: an external repository is not built with our defaults. The reference
 * TU is the target source verbatim, so it must see the same include roots,
 * preprocessor defines and ISA flags the project uses - a header that needs
 * -mf16c or a -D switches from "compiles" to "target specific option
 * mismatch" / "#error" without them, and the oracle then refuses with a
 * generic "generated-driver-does-not-compile". The project's build evidence is
 * the authority for those flags; this never invents an include root.
 *
 * Only well-understood, non-diagnostic flags are adopted: include/search
 * roots, -D/-U, -m<isa> and -pthread. Warning flags (including -Werror),
 * dependency flags, the optimization/-o/-c arguments and -std= are dropped:
 * the oracle owns its own diagnostics and language level. A compdb entry is
 * matched to the target by relative path suffix, and absolute paths are
 * rewritten from the build's source root onto `root`, so a scratch MIRROR of
 * the repo resolves its own headers, not the originals. */
std::string project_build_flags(const fs::path& root, const fs::path& src_path,
                                const std::string& existing_flags) {
    std::error_code ec;
    const fs::path rel = fs::relative(src_path, root, ec);
    if (ec || rel.empty() || rel.native().rfind("..", 0) == 0) return {};
    const std::string rel_str = rel.generic_string();

    /* Locate compile_commands.json deterministically and cheaply: the root,
     * the conventional build dir, then immediate child dirs (depth 2, capped).
     */
    std::vector<fs::path> dbs;
    auto add_db = [&](const fs::path& p) {
        if (fs::is_regular_file(p, ec) &&
            std::find(dbs.begin(), dbs.end(), p) == dbs.end()) {
            dbs.push_back(p);
        }
        ec.clear();
    };
    add_db(root / "compile_commands.json");
    add_db(root / "build" / "compile_commands.json");
    if (dbs.empty()) {
        /* No conventional location: a shallow, hard-bounded scan. Every cap
         * hit simply stops the search (a missing compdb is not an error). */
        std::vector<fs::path> level{root};
        size_t visited = 0;
        for (int depth = 0; depth < 2 && !level.empty() && visited < 256; ++depth) {
            std::vector<fs::path> next;
            for (const fs::path& d : level) {
                if (++visited > 256) break;
                size_t entries = 0;
                for (auto it = fs::directory_iterator(
                         d, fs::directory_options::skip_permission_denied, ec);
                     !ec && it != fs::directory_iterator(); it.increment(ec)) {
                    if (++entries > 4096) break;
                    if (!it->is_directory(ec)) continue;
                    if (it->path().filename() == ".git") continue;
                    next.push_back(it->path());
                }
                ec.clear();
            }
            for (const fs::path& d : next) add_db(d / "compile_commands.json");
            level = std::move(next);
        }
    }
    if (dbs.empty()) return {};

    const std::vector<std::string> existing_dirs = compile_include_dirs(existing_flags);
    for (const fs::path& db : dbs) {
        const std::string text = read_text(db);
        if (text.empty()) continue;
        const cyber::json::ParseResult parsed = cyber::json::parse(text, 128);
        if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Array) continue;

        for (const cyber::json::Value& entry : parsed.value.items) {
            if (entry.kind != cyber::json::Value::Kind::Object) continue;
            const cyber::json::Value* file_v = entry.find("file");
            if (file_v == nullptr || file_v->kind != cyber::json::Value::Kind::String) continue;
            const fs::path entry_file = fs::path(file_v->text).lexically_normal();
            const std::string entry_str = entry_file.generic_string();
            if (!path_has_suffix(entry_str, rel_str)) continue;

            std::string directory;
            if (const cyber::json::Value* dir_v = entry.find("directory");
                dir_v != nullptr && dir_v->kind == cyber::json::Value::Kind::String) {
                directory = dir_v->text;
            }
            std::vector<std::string> args;
            if (const cyber::json::Value* argv_v = entry.find("arguments");
                argv_v != nullptr && argv_v->kind == cyber::json::Value::Kind::Array) {
                for (const cyber::json::Value& a : argv_v->items) {
                    if (a.kind == cyber::json::Value::Kind::String) args.push_back(a.text);
                }
            } else if (const cyber::json::Value* cmd_v = entry.find("command");
                       cmd_v != nullptr && cmd_v->kind == cyber::json::Value::Kind::String) {
                args = split_command_line(cmd_v->text);
            }
            if (args.empty()) continue;

            /* The build's source root: the entry file minus the relative path.
             * Everything absolute under it is remapped onto `root`. */
            fs::path original_root;
            if (path_has_suffix(entry_str, rel_str)) {
                std::string prefix = entry_str.substr(0, entry_str.size() - rel_str.size());
                while (!prefix.empty() && prefix.back() == '/') prefix.pop_back();
                if (!prefix.empty()) original_root = fs::path(prefix);
            }

            std::string flags;
            std::vector<std::string> added_dirs = existing_dirs;
            auto add_include = [&](const std::string& spelling, std::string dir) {
                if (dir.empty()) return;
                fs::path p(dir);
                if (p.is_relative()) {
                    p = (!directory.empty() ? fs::path(directory) : root) / p;
                }
                p = p.lexically_normal();
                if (!original_root.empty()) {
                    const std::string ps = p.generic_string();
                    const std::string os = original_root.generic_string();
                    if (path_has_prefix(ps, os)) {
                        p = fs::path(root.generic_string() + ps.substr(os.size()))
                                .lexically_normal();
                    }
                }
                std::error_code e2;
                if (!fs::is_directory(p, e2)) return;
                const std::string s = p.string();
                if (std::find(added_dirs.begin(), added_dirs.end(), s) != added_dirs.end()) {
                    return;
                }
                added_dirs.push_back(s);
                flags += " " + spelling + s;
            };

            for (size_t i = 0; i < args.size(); ++i) {
                const std::string& a = args[i];
                if (a == "-o" || a == "-MF" || a == "-MT" || a == "-MQ") { ++i; continue; }
                if (a == "-c" || a == "-w") continue;
                if (a.rfind("-W", 0) == 0) continue;
                if (a.rfind("-M", 0) == 0) continue;
                if (a.rfind("-std=", 0) == 0) continue;
                if (a.rfind("-fdiagnostics", 0) == 0) continue;
                if (a == entry_str || a == entry_file.string()) continue;
                if (a == "-I" || a == "-isystem" || a == "-iquote" || a == "-idirafter") {
                    if (i + 1 < args.size()) add_include(a == "-isystem" ? "-isystem " : "-I",
                                                         args[++i]);
                    continue;
                }
                if (a.rfind("-isystem", 0) == 0 && a.size() > 8) {
                    add_include("-isystem ", a.substr(8));
                    continue;
                }
                if (a.rfind("-I", 0) == 0 && a.size() > 2) {
                    add_include("-I", a.substr(2));
                    continue;
                }
                if (a == "-D" || a == "-U") {
                    if (i + 1 < args.size()) flags += " " + a + args[++i];
                    continue;
                }
                if (a.rfind("-D", 0) == 0 || a.rfind("-U", 0) == 0) {
                    flags += " " + a;
                    continue;
                }
                if ((a.rfind("-m", 0) == 0 && a.size() > 2) || a == "-pthread") {
                    flags += " " + a;
                    continue;
                }
            }
            if (!flags.empty()) return flags;
        }
    }
    return {};
}

/* The generated driver is a harness consumer: it includes
 * "cyber/verifier.hpp" and links libcyber_harness.so. A caller normally puts
 * the harness include path in compile_flags (test_target_oracle does exactly
 * that), but cyberd derives it from --repo, so a target repo that is not the
 * harness itself leaves the verifier header unresolvable and every generated
 * driver fails to compile. When the caller's flags cannot resolve the header,
 * fall back to the include tree that ships beside the harness library we are
 * already linking. The caller always wins: nothing is appended when
 * compile_flags already resolves cyber/verifier.hpp. */
std::string harness_include_fallback(const OracleOptions& opt) {
    std::error_code ec;
    for (const std::string& dir : compile_include_dirs(opt.compile_flags)) {
        if (fs::is_regular_file(fs::path(dir) / "cyber" / "verifier.hpp", ec)) return {};
    }
    const fs::path lib = fs::path(opt.build_dir) / "libcyber_harness.so";
    fs::path base = fs::is_regular_file(lib, ec)
                        ? fs::absolute(lib, ec).parent_path()
                        : fs::absolute(fs::path(opt.build_dir), ec);
    if (base.empty()) return {};
    /* Source tree (build/<lane>), plain build dir, nested build dir or an
     * installed lib dir: the include tree ships at or above the build/lib
     * directory. Walk the ancestors instead of guessing one fixed depth. */
    for (int depth = 0; depth < 8; ++depth) {
        const fs::path cand = base / "include";
        if (fs::is_regular_file(cand / "cyber" / "verifier.hpp", ec)) {
            const fs::path abs = fs::weakly_canonical(cand, ec);
            return " -I" + (ec ? cand.lexically_normal() : abs).string();
        }
        const fs::path parent = base.parent_path();
        if (parent.empty() || parent == base) break;
        base = parent;
    }
    return {};
}

/* The target source and every header it (transitively) includes through the
 * project include path, in discovery order. System headers are not followed. */
std::vector<std::pair<fs::path, std::string>> include_closure(const fs::path& src_path,
                                                             const OracleOptions& opt) {
    std::vector<std::pair<fs::path, std::string>> out;
    std::vector<fs::path> queue;
    std::vector<fs::path> seen;
    std::error_code ec;
    queue.push_back(fs::absolute(src_path, ec));
    const std::vector<std::string> idirs = compile_include_dirs(opt.compile_flags);
    constexpr size_t kFileBudget = 256;
    for (size_t qi = 0; qi < queue.size() && out.size() < kFileBudget; ++qi) {
        const fs::path p = queue[qi];
        if (std::find(seen.begin(), seen.end(), p) != seen.end()) continue;
        seen.push_back(p);
        if (!fs::is_regular_file(p, ec)) continue;
        const std::string text = read_text(p);
        out.emplace_back(p, text);
        std::istringstream lines(text);
        std::string line;
        while (std::getline(lines, line)) {
            const std::string t = trim(line);
            if (t.rfind("#include", 0) != 0) continue;
            size_t b = t.find_first_of("\"<", 8);
            if (b == std::string::npos) continue;
            const char close = t[b] == '"' ? '"' : '>';
            const size_t e = t.find(close, b + 1);
            if (e == std::string::npos) continue;
            const std::string inc = t.substr(b + 1, e - b - 1);
            std::vector<fs::path> tries;
            if (t[b] == '"') {
                tries.push_back(p.parent_path() / inc);
                tries.push_back(fs::path(opt.repo_root) / inc);
            }
            for (const auto& d : idirs) tries.push_back(fs::path(d) / inc);
            for (const auto& cand : tries) {
                if (fs::is_regular_file(cand, ec)) {
                    queue.push_back(fs::absolute(cand, ec));
                    break;
                }
            }
        }
    }
    return out;
}

struct EnumInfo {
    bool                     found = false;
    std::vector<std::string> enumerators;
};

/* Parses `enum [class|struct] WANT [: underlying] { ... }` at enum_pos. */
bool extract_enum_at(const std::string& text, size_t enum_pos, const std::string& want,
                     EnumInfo* info) {
    size_t p = enum_pos + 4; /* strlen("enum") */
    auto skip_ws = [&]() {
        while (p < text.size() && std::isspace(static_cast<unsigned char>(text[p]))) ++p;
    };
    skip_ws();
    for (const char* kw : {"class", "struct"}) {
        const size_t kl = std::strlen(kw);
        if (text.compare(p, kl, kw) == 0 &&
            (p + kl >= text.size() || !is_ident_char(text[p + kl]))) {
            p += kl;
            skip_ws();
            break;
        }
    }
    size_t e = p;
    while (e < text.size() && is_ident_char(text[e])) ++e;
    if (e == p) return false; /* anonymous enum: not nameable as a type */
    if (text.substr(p, e - p) != want) return false;
    p = e;
    skip_ws();
    if (p < text.size() && text[p] == ':') {
        ++p;
        if (p < text.size() && text[p] == ':') ++p;
        while (p < text.size() && text[p] != '{' && text[p] != ';') ++p;
    }
    if (p >= text.size() || text[p] != '{') return false;
    int depth = 0;
    size_t end = p;
    for (; end < text.size(); ++end) {
        if (text[end] == '{') ++depth;
        else if (text[end] == '}') {
            --depth;
            if (depth == 0) { ++end; break; }
        }
    }
    if (depth != 0) return false;
    const std::string body = text.substr(p + 1, end - p - 2);
    info->enumerators.clear();
    for (const std::string& part : split_top_level(body, ',')) {
        const std::string t = trim(part);
        if (t.empty()) continue;
        size_t b = 0;
        while (b < t.size() && !is_ident_char(t[b])) ++b;
        size_t ee = b;
        while (ee < t.size() && is_ident_char(t[ee])) ++ee;
        if (ee > b && t.substr(b, ee - b) != "size_t") {
            info->enumerators.push_back(t.substr(b, ee - b));
        }
    }
    info->found = !info->enumerators.empty();
    return true;
}

/* Enumerator names of `type_name`, found in the source or in a header it
 * includes. Empty => the caller emits a typed NODATA rather than guessing 0. */
EnumInfo find_enum_info(const std::string& source, const fs::path& src_path,
                        const std::string& type_name, const OracleOptions& opt) {
    EnumInfo info;
    const std::string want = last_component(type_name);
    if (want.empty()) return info;
    auto scan = [&](const std::string& text) {
        size_t pos = 0;
        while ((pos = text.find("enum", pos)) != std::string::npos) {
            const bool left = pos == 0 || !is_ident_char(text[pos - 1]);
            const size_t after = pos + 4;
            const bool right = after >= text.size() || !is_ident_char(text[after]);
            if (left && right && code_context_at(text, pos) &&
                extract_enum_at(text, pos, want, &info)) {
                return true;
            }
            pos = after;
        }
        return false;
    };
    if (scan(source)) return info;
    const fs::path abs_src = fs::absolute(src_path);
    for (const auto& [path, text] : include_closure(src_path, opt)) {
        if (path == abs_src) continue;
        if (scan(text)) return info;
    }
    return info;
}

/* ---- bare class targets ----------------------------------------------- */

struct ClassDefinition {
    bool   found = false;
    size_t name_pos = 0;
    size_t open_brace = 0;
    size_t close_brace = 0;
    std::string keyword; /* class | struct | union */
};

ClassDefinition find_class_definition(const std::string& src, const std::string& symbol) {
    ClassDefinition out;
    if (symbol.empty()) return out;
    const std::string bare = last_component(symbol);
    if (bare.empty()) return out;
    const size_t sep = symbol.rfind("::");
    const std::string prefix = sep == std::string::npos ? std::string() : symbol.substr(0, sep);
    size_t pos = 0;
    while ((pos = src.find(bare, pos)) != std::string::npos) {
        const size_t after = pos + bare.size();
        const bool left = pos == 0 || !is_ident_char(src[pos - 1]);
        const bool right = after >= src.size() || !is_ident_char(src[after]);
        const size_t name_at = pos;
        pos = after;
        if (!left || !right) continue;
        if (!code_context_at(src, name_at)) continue;
        /* Walk back over whitespace-separated words (attributes, export
         * macros) until the defining keyword is found. */
        size_t b = name_at;
        bool is_class = false;
        std::string keyword;
        for (int k = 0; k < 5 && b > 0; ++k) {
            while (b > 0 && std::isspace(static_cast<unsigned char>(src[b - 1]))) --b;
            size_t w_end = b;
            while (b > 0 && is_ident_char(src[b - 1])) --b;
            if (b == w_end) break;
            const std::string prev = src.substr(b, w_end - b);
            if (prev == "class" || prev == "struct" || prev == "union") {
                is_class = true;
                keyword = prev;
                break;
            }
            if (prev != "__attribute__" && prev.find("API") == std::string::npos &&
                prev.find("EXPORT") == std::string::npos && prev != "alignas" &&
                prev != "final") {
                /* keep walking: attributes may span several words */
            }
        }
        if (!is_class) continue;
        /* `enum class Foo` is an enumeration, not a class target. */
        {
            size_t q = b;
            while (q > 0 && std::isspace(static_cast<unsigned char>(src[q - 1]))) --q;
            size_t qe = q;
            while (q > 0 && is_ident_char(src[q - 1])) --q;
            if (qe > q && src.substr(q, qe - q) == "enum") continue;
        }
        if (!prefix.empty() && !scope_matches_prefix(src, name_at, prefix, false)) continue;
        size_t p = after;
        while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
        while (p < src.size() && src[p] != '{' && src[p] != ';') ++p;
        if (p >= src.size() || src[p] != '{') continue;
        int depth = 0;
        size_t end = p;
        for (; end < src.size(); ++end) {
            if (src[end] == '{') ++depth;
            else if (src[end] == '}') {
                --depth;
                if (depth == 0) { ++end; break; }
            }
        }
        if (depth != 0) continue;
        out.found = true;
        out.name_pos = name_at;
        out.open_brace = p;
        out.close_brace = end;
        out.keyword = keyword;
        return out;
    }
    return out;
}

/* Method names declared in the public section of a class body, in source
 * order. A `struct`/`union` is public by default, a `class` is private. */
std::vector<std::string> class_method_candidates(const std::string& src,
                                                const ClassDefinition& cd) {
    std::vector<std::string> out;
    const size_t begin = cd.open_brace + 1;
    const size_t end = cd.close_brace > 0 ? std::min(cd.close_brace - 1, src.size()) : src.size();
    std::string access = cd.keyword == "class" ? "private" : "public";
    static const char* kNotMethod[] = {
        "if", "for", "while", "switch", "return", "sizeof", "decltype", "noexcept",
        "static_assert", "alignof", "requires", "throw", "new", "delete", "operator",
        "explicit", "constexpr", "consteval", "inline", "static", "virtual", "friend",
        "using", "typedef", "template", "struct", "class", "union", "enum", "namespace",
        "co_await", "co_return", "co_yield", "public", "private", "protected"};
    int depth = 0;
    bool line_c = false, block_c = false, in_str = false, in_chr = false, esc = false;
    for (size_t i = begin; i < end;) {
        const char c = src[i];
        const char n = (i + 1 < src.size()) ? src[i + 1] : '\0';
        if (line_c) { if (c == '\n') line_c = false; ++i; continue; }
        if (block_c) { if (c == '*' && n == '/') { block_c = false; i += 2; } else { ++i; } continue; }
        if (in_str || in_chr) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (in_str && c == '"') in_str = false;
            else if (in_chr && c == '\'') in_chr = false;
            ++i;
            continue;
        }
        if (c == '/' && n == '/') { line_c = true; i += 2; continue; }
        if (c == '/' && n == '*') { block_c = true; i += 2; continue; }
        if (c == '"') { in_str = true; ++i; continue; }
        if (c == '\'') { in_chr = true; ++i; continue; }
        if (c == '{') { ++depth; ++i; continue; }
        if (c == '}') { --depth; ++i; continue; }
        if (depth == 0 && (std::isalpha(static_cast<unsigned char>(c)) || c == '_')) {
            size_t e = i;
            while (e < end && is_ident_char(src[e])) ++e;
            const std::string ident = src.substr(i, e - i);
            size_t j = e;
            while (j < end && std::isspace(static_cast<unsigned char>(src[j]))) ++j;
            if ((ident == "public" || ident == "private" || ident == "protected") &&
                j < end && src[j] == ':') {
                access = ident;
                i = j + 1;
                continue;
            }
            bool skip = false;
            for (const char* k : kNotMethod) {
                if (ident == k) { skip = true; break; }
            }
            const bool dtor = i > begin && src[i - 1] == '~';
            if (!skip && !dtor && access == "public" && j < end && src[j] == '(' &&
                std::find(out.begin(), out.end(), ident) == out.end()) {
                out.push_back(ident);
            }
            i = e;
            continue;
        }
        ++i;
    }
    return out;
}

/* ---- header-defined aggregate fields ---------------------------------- */

struct AggregateFields {
    bool ok = false;
    std::vector<std::pair<std::string, std::string>> fields; /* (type, name) */
};

/* Top-level public data members of `type_name`'s definition in `text`, in
 * declaration order. Only fields whose type is a materialisable scalar are
 * accepted: a nested class, array, pointer or reference field makes the
 * aggregate non-drivable, and the caller falls back to the raw-byte path.
 * The caller still probes the emitted initializer with the compiler. */
AggregateFields extract_aggregate_fields(const std::string& text,
                                        const std::string& type_name,
                                        bool scalar_only = true) {
    AggregateFields out;
    const ClassDefinition cd = find_class_definition(text, type_name);
    if (!cd.found) return out;
    const size_t body_begin = cd.open_brace + 1;
    const size_t body_len =
        cd.close_brace > body_begin ? cd.close_brace - body_begin : 0;
    const std::string body = strip_comments(text.substr(body_begin, body_len));
    std::string access = cd.keyword == "class" ? "private" : "public";
    bool ok = true;
    std::string stmt;
    int brace = 0, paren = 0, bracket = 0, angle = 0;
    bool in_str = false, in_chr = false, esc = false;

    auto flush = [&]() {
        std::string s = trim(stmt);
        stmt.clear();
        if (s.empty() || access != "public") return;
        for (;;) {
            const size_t a = s.find("[[");
            if (a == std::string::npos) break;
            const size_t b = s.find("]]", a + 2);
            if (b == std::string::npos) break;
            s.erase(a, b - a + 2);
            s = trim(s);
        }
        auto starts = [&](const char* w) {
            const size_t n = std::strlen(w);
            return s.rfind(w, 0) == 0 && (s.size() == n || !is_ident_char(s[n]));
        };
        if (s.find('(') != std::string::npos) { ok = false; return; }
        if (starts("using") || starts("typedef") || starts("static") ||
            starts("friend") || starts("template") || starts("enum") ||
            starts("struct") || starts("class") || starts("union") ||
            starts("namespace") || starts("constexpr") || starts("consteval") ||
            starts("inline") || starts("operator")) {
            return;
        }
        /* Strip a bit-field width or a default member initializer. */
        int d1 = 0, d2 = 0, d3 = 0;
        for (size_t i = 0; i < s.size(); ++i) {
            const char c = s[i];
            if (c == '<') ++d1;
            else if (c == '>' && d1 > 0) --d1;
            else if (c == '(') ++d2;
            else if (c == ')' && d2 > 0) --d2;
            else if (c == '[') ++d3;
            else if (c == ']' && d3 > 0) --d3;
            else if ((c == '=' || c == ':') && d1 == 0 && d2 == 0 && d3 == 0) {
                /* `::` is scope, not a bit-field width or default initializer. */
                if (c == ':' && ((i > 0 && s[i - 1] == ':') ||
                                 (i + 1 < s.size() && s[i + 1] == ':'))) {
                    continue;
                }
                s = trim(s.substr(0, i));
                break;
            }
        }
        if (s.empty() || s.find('[') != std::string::npos) { ok = false; return; }
        size_t e = s.size();
        while (e > 0 && !is_ident_char(s[e - 1])) --e;
        if (e == 0) { ok = false; return; }
        size_t b = e;
        while (b > 0 && is_ident_char(s[b - 1])) --b;
        const std::string name = s.substr(b, e - b);
        const std::string before = trim(s.substr(0, b));
        if (before.empty() || is_type_word(name) || before.back() == '<' ||
            before.back() == ',' || (b >= 2 && s.compare(b - 2, 2, "::") == 0)) {
            ok = false;
            return;
        }
        const std::string type = canonical_type(before);
        if (type.empty() || (!scalar_only && type.find('[') != std::string::npos)) {
            ok = false;
            return;
        }
        if (scalar_only && !is_scalar_type(type)) { ok = false; return; }
        out.fields.emplace_back(type, name);
    };

    for (size_t i = 0; i < body.size(); ++i) {
        const char c = body[i];
        if (in_str || in_chr) {
            stmt.push_back(c);
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (in_str && c == '"') in_str = false;
            else if (in_chr && c == '\'') in_chr = false;
            continue;
        }
        if (c == '"') { in_str = true; stmt.push_back(c); continue; }
        if (c == '\'') { in_chr = true; stmt.push_back(c); continue; }
        if (c == '{') ++brace;
        else if (c == '}' && brace > 0) --brace;
        else if (c == '(') ++paren;
        else if (c == ')' && paren > 0) --paren;
        else if (c == '[') ++bracket;
        else if (c == ']' && bracket > 0) --bracket;
        else if (c == '<') ++angle;
        else if (c == '>' && angle > 0) --angle;
        if (brace == 0 && paren == 0 && bracket == 0 && angle == 0) {
            if (c == ';') { flush(); continue; }
            if (c == ':') {
                const std::string t = trim(stmt);
                if (t == "public" || t == "private" || t == "protected") {
                    access = t;
                    stmt.clear();
                    continue;
                }
            }
        }
        stmt.push_back(c);
    }
    out.ok = ok && !out.fields.empty();
    if (!out.ok) out.fields.clear();
    return out;
}

/* Aggregate fields of `type_name`, found in the target source or a header it
 * includes. Empty => the caller keeps the raw-byte initialisation. */
AggregateFields find_aggregate_fields(const std::string& source, const fs::path& src_path,
                                      const std::string& type_name,
                                      const OracleOptions& opt) {
    AggregateFields out;
    auto scan = [&](const std::string& text) {
        AggregateFields f = extract_aggregate_fields(text, type_name);
        if (f.ok) { out = std::move(f); return true; }
        return false;
    };
    if (scan(source)) return out;
    const fs::path abs_src = fs::absolute(src_path);
    for (const auto& [path, text] : include_closure(src_path, opt)) {
        if (path == abs_src) continue;
        if (scan(text)) return out;
    }
    return out;
}

/* Public data members of `type_name` regardless of member type. Used only to
 * observe a returned/fixtured object, never to construct one: the caller still
 * proves the access compiles and that each member is safe to encode. */
AggregateFields find_observable_fields(const std::string& source, const fs::path& src_path,
                                       const std::string& type_name,
                                       const OracleOptions& opt) {
    AggregateFields out;
    auto scan = [&](const std::string& text) {
        AggregateFields f = extract_aggregate_fields(text, type_name, false);
        if (f.ok) { out = std::move(f); return true; }
        return false;
    };
    if (scan(source)) return out;
    const fs::path abs_src = fs::absolute(src_path);
    for (const auto& [path, text] : include_closure(src_path, opt)) {
        if (path == abs_src) continue;
        if (scan(text)) return out;
    }
    return out;
}

/* The compiler is the judge of whether the field-wise initializer is a legal
 * aggregate initialization (a user-declared constructor, a base class or a
 * private member makes it fail). */
bool aggregate_init_compiles(const std::string& resolved_type,
                             const AggregateFields& af, const fs::path& source,
                             const OracleOptions& opt, const fs::path& scratch) {
    const fs::path probe_src = scratch / "oracle_aggregate_probe.cpp";
    const fs::path probe_err = scratch / "oracle_aggregate_probe.err";
    {
        std::ofstream out(probe_src, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << "#include \"" << source.string() << "\"\n"
            << "void cyber_aggregate_probe() {\n"
            << "    " << resolved_type << " v{";
        for (size_t i = 0; i < af.fields.size(); ++i) {
            if (i != 0) out << ", ";
            out << "static_cast<" << af.fields[i].first << ">(0)";
        }
        out << "};\n"
            << "    (void)v;\n"
            << "}\n";
    }
    const std::string cmd = opt.compiler + " " + opt.compile_flags + " -fsyntax-only " +
                            shell_quote(probe_src.string());
    return run_bounded_probe_cmd(cmd, probe_err) == 0;
}

/* ---- observation planning for class-typed values ----------------------- */

/* Compile `body` (a function body) in a TU that includes the target source.
 * True only when the compiler accepts it. `tag` keeps probe files distinct. */
bool probe_body_compiles(const fs::path& source, const OracleOptions& opt,
                         const fs::path& scratch, const std::string& tag,
                         const std::string& body) {
    const fs::path probe_src = scratch / ("oracle_" + tag + ".cpp");
    const fs::path probe_err = scratch / ("oracle_" + tag + ".err");
    {
        std::ofstream out(probe_src, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << "#include \"" << source.string() << "\"\n"
            << "#include <functional>\n"
            << "#include <type_traits>\n"
            << "#include <utility>\n"
            << body;
    }
    const std::string cmd = opt.compiler + " " + opt.compile_flags + " -fsyntax-only " +
                            shell_quote(probe_src.string());
    return run_bounded_probe_cmd(cmd, probe_err) == 0;
}

bool field_access_compiles(const std::string& type, const AggregateFields& af,
                           const fs::path& source, const OracleOptions& opt,
                           const fs::path& scratch) {
    std::string body = "void cyber_field_probe(" + type + "& v) {\n";
    for (const auto& f : af.fields) body += "    (void)v." + f.second + ";\n";
    body += "}\n";
    return probe_body_compiles(source, opt, scratch, "field_probe", body);
}

bool probe_has_hash(const std::string& type, const fs::path& source,
                    const OracleOptions& opt, const fs::path& scratch) {
    const std::string body =
        "template <class T, class = void> struct cyber_has_hash : std::false_type {};\n"
        "template <class T> struct cyber_has_hash<T, std::void_t<decltype(std::hash<T>{}(std::declval<const T&>()))>> : std::true_type {};\n"
        "static_assert(cyber_has_hash<" + type + ">::value, \"cyber-oracle:no-hash\");\n";
    return probe_body_compiles(source, opt, scratch, "hash_probe", body);
}

bool probe_has_eq(const std::string& type, const fs::path& source,
                  const OracleOptions& opt, const fs::path& scratch) {
    const std::string body =
        "template <class T, class = void> struct cyber_has_eq : std::false_type {};\n"
        "template <class T> struct cyber_has_eq<T, std::void_t<decltype(std::declval<const T&>() == std::declval<const T&>())>> : std::true_type {};\n"
        "static_assert(cyber_has_eq<" + type + ">::value, \"cyber-oracle:no-eq\");\n";
    return probe_body_compiles(source, opt, scratch, "eq_probe", body);
}

bool probe_default_constructible(const std::string& type, const fs::path& source,
                                 const OracleOptions& opt, const fs::path& scratch) {
    const std::string body =
        "static_assert(std::is_default_constructible_v<" + type +
        ">, \"cyber-oracle:no-default\");\n";
    return probe_body_compiles(source, opt, scratch, "default_probe", body);
}

/* Can `type` be encoded deterministically by cyber_effect()? Scalar, enum,
 * string, string_view, vector of those and trivially-copyable values all can;
 * anything else is judged by the compiler. */
bool field_effect_safe(const std::string& type, const std::string& source,
                       const fs::path& src_path, const OracleOptions& opt,
                       const fs::path& scratch, const std::vector<std::string>& ns,
                       const std::vector<std::string>& classes) {
    if (is_scalar_type(type) || is_std_string(type) || is_std_string_view(type)) return true;
    if (source_declares_enum(source, type)) return true;
    std::string elem;
    if (vector_element(type, &elem) &&
        (is_scalar_type(elem) || is_std_string(elem) || is_std_string_view(elem))) {
        return true;
    }
    std::string resolved;
    const TypeInfo ti =
        classify_resolved_type(type, src_path, opt, scratch, ns, classes, &resolved);
    return ti.cls == TypeClass::Scalar || ti.cls == TypeClass::Enum ||
           ti.cls == TypeClass::TrivialStruct;
}

struct EffectPlan {
    enum class Kind { None, Plain, Fields, Hash, Equality };
    Kind kind = Kind::None;
    std::vector<std::pair<std::string, std::string>> fields;
    std::string detail;
};

/* Choose a deterministic encoding for a value of `type`:
 *   1. plain cyber_effect() for scalar/enum/string/vector/trivial values;
 *   2. public field-wise encoding when every field is itself safe;
 *   3. std::hash<T> when the standard library provides it;
 *   4. operator== against a default-constructed value (a coarse but real
 *      equality encoding) when the type is default constructible;
 *   5. otherwise None - the caller keeps a typed NODATA. */
EffectPlan plan_effect(const std::string& type, const std::string& source,
                       const fs::path& src_path, const OracleOptions& opt,
                       const fs::path& scratch, const std::vector<std::string>& ns,
                       const std::vector<std::string>& classes) {
    EffectPlan plan;
    if (is_scalar_type(type) || is_std_string(type) || is_std_string_view(type) ||
        source_declares_enum(source, type)) {
        plan.kind = EffectPlan::Kind::Plain;
        return plan;
    }
    if (std::string elem; vector_element(type, &elem) &&
                          (is_scalar_type(elem) || is_std_string(elem))) {
        plan.kind = EffectPlan::Kind::Plain;
        return plan;
    }
    std::string resolved = type;
    TypeInfo ti;
    {
        std::string r;
        ti = classify_resolved_type(type, src_path, opt, scratch, ns, classes, &r);
        if (ti.cls != TypeClass::NotAType) resolved = r;
    }
    if (ti.cls == TypeClass::Scalar || ti.cls == TypeClass::Enum ||
        ti.cls == TypeClass::TrivialStruct) {
        plan.kind = EffectPlan::Kind::Plain;
        return plan;
    }
    if (ti.cls == TypeClass::Class) {
        const AggregateFields af = find_observable_fields(source, src_path, resolved, opt);
        if (af.ok) {
            bool safe = true;
            for (const auto& f : af.fields) {
                if (!field_effect_safe(f.first, source, src_path, opt, scratch, ns, classes)) {
                    safe = false;
                    break;
                }
            }
            if (safe && field_access_compiles(resolved, af, src_path, opt, scratch)) {
                plan.kind = EffectPlan::Kind::Fields;
                plan.fields = af.fields;
                return plan;
            }
        }
        if (probe_has_hash(resolved, src_path, opt, scratch)) {
            plan.kind = EffectPlan::Kind::Hash;
            return plan;
        }
        if (probe_has_eq(resolved, src_path, opt, scratch) &&
            probe_default_constructible(resolved, src_path, opt, scratch)) {
            plan.kind = EffectPlan::Kind::Equality;
            return plan;
        }
    }
    plan.kind = EffectPlan::Kind::None;
    plan.detail = "value-not-observable:" + type;
    return plan;
}

/* ---- non-default-constructible fixtures -------------------------------- */

struct FixtureInference {
    bool        found = false;
    std::string decl;    /* full declaration statement binding `obj` */
    std::vector<std::string> prelude;
    std::string detail;
};

/* The nearest preceding single-line declaration statement of `ident`
 * (`int v = 3;`). Conservative: a multi-line or non-statement declaration is
 * not reconstructible and returns empty rather than guessing. */
std::string declaration_for_identifier(const std::string& src, const std::string& ident,
                                       size_t before) {
    if (ident.empty()) return {};
    size_t pos = std::min(before, src.size());
    while (true) {
        const size_t at = src.rfind(ident, pos);
        if (at == std::string::npos) return {};
        const bool left = at == 0 || !is_ident_char(src[at - 1]);
        const size_t after = at + ident.size();
        const bool right = after >= src.size() || !is_ident_char(src[after]);
        const auto retreat = [&]() -> bool {
            if (at == 0) return false;
            pos = at - 1;
            return true;
        };
        if (!left || !right) { if (!retreat()) return {}; continue; }
        size_t line_start = src.rfind('\n', at);
        line_start = line_start == std::string::npos ? 0 : line_start + 1;
        size_t line_end = src.find('\n', at);
        if (line_end == std::string::npos) line_end = src.size();
        const std::string line = trim(src.substr(line_start, line_end - line_start));
        if (line.empty() || line.back() != ';') {
            if (!retreat()) return {};
            continue;
        }
        if (line.find('(') != std::string::npos || line.find(')') != std::string::npos ||
            line.find('{') != std::string::npos) {
            if (!retreat()) return {};
            continue;
        }
        if (find_identifier_type(src, ident, at).empty()) {
            if (!retreat()) return {};
            continue;
        }
        return line;
    }
}

FixtureInference infer_fixture(const std::string& source, const std::string& class_name,
                               const fs::path& src_path, const OracleOptions& opt,
                               const fs::path& scratch) {
    FixtureInference out;
    const std::string bare = last_component(class_name);
    enum class Form { Ctor, Braced, StaticFactory, FreeFactory };
    struct Cand {
        Form        form = Form::Ctor;
        std::string name;  /* factory name or local name */
        std::string args;
        size_t      pos = 0;
    };
    std::vector<Cand> cands;
    constexpr size_t kMaxCands = 8;

    auto take_paren = [&](size_t open, char oc, char cc, std::string* inner) -> bool {
        int depth = 0;
        bool in_str = false, in_chr = false, esc = false;
        for (size_t k = open; k < source.size(); ++k) {
            const char c = source[k];
            if (in_str || in_chr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (in_str && c == '"') in_str = false;
                else if (in_chr && c == '\'') in_chr = false;
                continue;
            }
            if (c == '"') { in_str = true; continue; }
            if (c == '\'') { in_chr = true; continue; }
            if (c == oc) ++depth;
            else if (c == cc) {
                --depth;
                if (depth == 0) {
                    *inner = source.substr(open + 1, k - open - 1);
                    return true;
                }
            }
        }
        return false;
    };

    size_t pos = 0;
    while (cands.size() < kMaxCands && (pos = source.find(bare, pos)) != std::string::npos) {
        const size_t after = pos + bare.size();
        const bool left = pos == 0 || !is_ident_char(source[pos - 1]);
        const bool right = after >= source.size() || !is_ident_char(source[after]);
        const size_t at = pos;
        pos = after;
        if (!left || !right || !code_context_at(source, at)) continue;
        size_t j = after;
        while (j < source.size() && std::isspace(static_cast<unsigned char>(source[j]))) ++j;
        if (j >= source.size()) continue;
        std::string inner;
        Cand c;
        c.pos = at;
        if (source[j] == '(') {
            if (!take_paren(j, '(', ')', &inner)) continue;
            c.form = Form::Ctor;
            c.args = inner;
        } else if (source[j] == '{') {
            if (!take_paren(j, '{', '}', &inner)) continue;
            c.form = Form::Braced;
            c.args = inner;
        } else if (is_ident_char(source[j])) {
            size_t e = j;
            while (e < source.size() && is_ident_char(source[e])) ++e;
            const std::string id = source.substr(j, e - j);
            size_t k = e;
            while (k < source.size() && std::isspace(static_cast<unsigned char>(source[k]))) ++k;
            if (k < source.size() && source[k] == '(') {
                if (!take_paren(k, '(', ')', &inner)) continue;
                c.form = Form::Ctor;
                c.name = id;
                c.args = inner;
            } else if (k < source.size() && source[k] == '{') {
                if (!take_paren(k, '{', '}', &inner)) continue;
                c.form = Form::Braced;
                c.name = id;
                c.args = inner;
            } else {
                continue;
            }
        } else if (source[j] == ':' && j + 1 < source.size() && source[j + 1] == ':') {
            size_t k = j + 2;
            while (k < source.size() && std::isspace(static_cast<unsigned char>(source[k]))) ++k;
            size_t e = k;
            while (e < source.size() && is_ident_char(source[e])) ++e;
            const std::string fn = source.substr(k, e - k);
            if (fn.empty() || fn == bare) continue; /* the constructor definition itself */
            size_t m = e;
            while (m < source.size() && std::isspace(static_cast<unsigned char>(source[m]))) ++m;
            if (m >= source.size() || source[m] != '(') continue;
            if (!take_paren(m, '(', ')', &inner)) continue;
            c.form = Form::StaticFactory;
            c.name = fn;
            c.args = inner;
        } else {
            continue;
        }
        cands.push_back(std::move(c));
    }

    /* Free factory functions whose return type is the class. */
    {
        std::vector<std::string> tried;
        size_t p = 0;
        size_t scanned = 0;
        while (scanned < 64 && (p = source.find('(', p)) != std::string::npos) {
            size_t e = p;
            while (e > 0 && std::isspace(static_cast<unsigned char>(source[e - 1]))) --e;
            size_t b = e;
            while (b > 0 && is_ident_char(source[b - 1])) --b;
            const std::string name = source.substr(b, e - b);
            const size_t open = p;
            ++p;
            ++scanned;
            if (name.empty() || name == "if" || name == "for" || name == "while" ||
                name == "switch" || name == "return" || name == "sizeof") {
                continue;
            }
            std::string inner;
            if (!take_paren(open, '(', ')', &inner)) continue;
            const std::string key = name + "(" + trim(inner) + ")";
            if (std::find(tried.begin(), tried.end(), key) != tried.end()) continue;
            tried.push_back(key);
            const Definition d = find_definition(source, name);
            if (!d.found) continue;
            const std::string ret = strip_reference(canonical_type(
                trim(source.substr(d.sig_start, d.name_pos - d.sig_start))));
            if (ret != class_name) continue;
            Cand c;
            c.form = Form::FreeFactory;
            c.name = name;
            c.args = inner;
            c.pos = b;
            cands.push_back(std::move(c));
            if (cands.size() >= kMaxCands) break;
        }
    }

    for (const Cand& c : cands) {
        std::vector<std::string> prelude;
        std::string args;
        bool ok = true;
        for (const std::string& raw : split_top_level(c.args, ',')) {
            const std::string a = trim(raw);
            if (a.empty()) continue;
            bool simple = false;
            if (!a.empty() && (std::isdigit(static_cast<unsigned char>(a[0])) || a[0] == '-' ||
                               a[0] == '\'' || a[0] == '"' || a == "true" || a == "false" ||
                               a == "nullptr")) {
                simple = true;
            } else {
                bool ident = true;
                for (char ch : a) {
                    if (!is_ident_char(ch)) { ident = false; break; }
                }
                if (ident && a != bare) {
                    const std::string decl = declaration_for_identifier(source, a, c.pos);
                    if (!decl.empty()) {
                        if (std::find(prelude.begin(), prelude.end(), decl) == prelude.end()) {
                            prelude.push_back(decl);
                        }
                        simple = true;
                    }
                }
            }
            if (!simple) { ok = false; break; }
            if (!args.empty()) args += ", ";
            args += a;
        }
        if (!ok) continue;
        /* Every candidate declaration is probed before it is accepted; the
         * first one that really declares an object of the class wins. Several
         * spellings are tried because a call site like `Type x(3);` and a
         * factory like `make(3)` are textually identical after the class name:
         * only the compiler can tell which reading is legal here. */
        std::vector<std::string> decls;
        switch (c.form) {
            case Form::Ctor:
                if (!c.name.empty()) {
                    /* A zero-argument factory must never become `Class obj();`
                     * (the most vexing parse: that declares a function, and the
                     * entry body then fails on `obj.method()`). Try the factory
                     * call first, then a direct construction from the arguments
                     * (the call site may have been a variable declaration). */
                    decls.push_back("auto obj = " + c.name + "(" + args + ");");
                    decls.push_back(class_name + " obj(" + args + ");");
                } else if (args.empty()) {
                    decls.push_back(class_name + " obj{};");
                    decls.push_back(class_name + " obj;");
                } else {
                    decls.push_back(class_name + " obj(" + args + ");");
                    decls.push_back(class_name + " obj{" + args + "};");
                }
                break;
            case Form::Braced:
                decls.push_back(class_name + " obj{" + args + "};");
                break;
            case Form::StaticFactory:
                decls.push_back("auto obj = " + class_name + "::" + c.name + "(" + args + ");");
                break;
            case Form::FreeFactory:
                decls.push_back("auto obj = " + c.name + "(" + args + ");");
                break;
        }
        const fs::path probe_src = scratch / "oracle_fixture_probe.cpp";
        const fs::path probe_err = scratch / "oracle_fixture_probe.err";
        for (const std::string& decl : decls) {
            {
                std::ofstream out_file(probe_src, std::ios::binary | std::ios::trunc);
                if (!out_file) continue;
                out_file << "#include \"" << src_path.string() << "\"\n"
                         << "void cyber_fixture_probe() {\n";
                for (const std::string& line : prelude) out_file << "    " << line << "\n";
                out_file << "    " << decl << "\n"
                         /* sizeof rejects the most vexing parse: a function
                          * name has no size, so `Class obj();` never passes. */
                         << "    (void)sizeof(obj);\n"
                         << "}\n";
            }
            const std::string cmd = opt.compiler + " " + opt.compile_flags +
                                    " -fsyntax-only " + shell_quote(probe_src.string());
            if (run_bounded_probe_cmd(cmd, probe_err) == 0) {
                out.found = true;
                out.decl = decl;
                out.prelude = prelude;
                return out;
            }
        }
    }
    out.detail = "class-not-default-constructible:no-factory-call-site:" + class_name;
    return out;
}

enum class RetKind { Void, Scalar, Enum, String, StringView, VectorScalar, Trivial, Class };

/* How a parameter is materialised from the corpus. Every kind binds a local
 * `a<i>` (or `buf<i>` for a byte buffer), so the call expression is uniform. */
enum class ParamKind : uint8_t {
    Scalar,        /* arithmetic value (also const T& of an arithmetic T) */
    Buffer,        /* T* + paired length */
    StdString,     /* std::string by value or const& */
    StdStringView, /* std::string_view by value or const& */
    VectorScalar,  /* std::vector<E> by value or const& */
    Enum,          /* enumeration type: a named enumerator is passed */
    Trivial,       /* trivially-copyable struct: raw corpus bytes */
    ClassObject,   /* non-trivial class: fixture inferred from a call site */
    MultiPointer   /* T** : a pointee and a pointer to it */
};

struct Param {
    std::string decl;      /* type + name, no default */
    std::string type;      /* type only */
    std::string base;      /* canonical scalar/pointee/element/enum type */
    std::string name;
    ParamKind   kind = ParamKind::Scalar;
    std::vector<std::string> enumerators; /* for ParamKind::Enum */
    /* For ParamKind::Trivial when the aggregate was parsed: (type, name) of
     * each public data member, in declaration order. Empty => raw bytes. */
    std::vector<std::pair<std::string, std::string>> fields;
    bool        pointer = false;
    bool        buffer = false;
    bool        scalar = false;
    bool        integral = false;
    bool        from_prev_buffer = false;
    std::string cast_expr;  /* for buffers */
    /* Reference and observation shape. */
    bool        mutable_ref = false; /* non-const T& */
    bool        rvalue_ref = false;  /* T&& */
    bool        pointee_trivial = false; /* MultiPointer pointee is a trivial struct */
    int         pointer_depth = 0;      /* MultiPointer: 1 => T*, 2 => T** */
    std::string fixture_decl;           /* ClassObject materialisation */
    std::vector<std::string> fixture_prelude;
    /* Post-call observation of a mutated parameter. */
    EffectPlan::Kind observe = EffectPlan::Kind::None;
    std::vector<std::pair<std::string, std::string>> observe_fields;
};

struct Signature {
    bool        supported = false;
    std::string reason;
    std::string ret;         /* canonical return type */
    RetKind     ret_kind = RetKind::Void;
    EffectPlan::Kind ret_effect = EffectPlan::Kind::None;
    std::vector<std::pair<std::string, std::string>> ret_fields;
    std::string qualifiers;  /* noexcept etc. */
    std::string namespaces;  /* a::b */
    std::string symbol;      /* the symbol exactly as requested */
    bool        member = false;
    bool        static_member = false; /* call through the class, no object */
    bool        constructor = false;    /* construct and compare object bytes */
    bool        object_observable = false; /* encode the fixture object after the call */
    bool        void_needs_object = false; /* void return whose only effect is the object */
    std::string class_name;  /* possibly qualified */
    std::string method_name; /* bare target name */
    std::string template_args; /* concrete "<int>" when a template was instantiated */
    std::string rename_token;/* single identifier renamed in the reference TU */
    std::string fixture_decl;    /* full object declaration; empty => `Class obj{};` */
    std::vector<std::string> fixture_prelude; /* declarations the fixture needs first */
    std::vector<Param> params;
};

Signature parse_signature(const std::string& source, const Definition& d,
                          const std::string& symbol, const fs::path& src_path,
                          const OracleOptions& opt, const fs::path& scratch) {
    Signature sig;
    sig.symbol = symbol;
    std::string ret_text =
        trim(strip_comments(source.substr(d.sig_start, d.name_pos - d.sig_start)));
    const std::string params_text =
        source.substr(d.open_paren + 1, d.close_paren - d.open_paren - 1);
    sig.qualifiers = trim(source.substr(d.close_paren + 1, d.open_brace - d.close_paren - 1));

    /* Enclosing scopes are known before any type is classified: a parameter or
     * return type written unqualified inside `namespace a::b { class C { ... } }`
     * must be probed as the compiler would see it, and the generated driver
     * (which lives at global scope) must name it fully qualified. */
    const auto scopes = enclosing_scopes(source, d.name_pos);
    std::vector<std::string> ns;
    std::vector<std::string> classes;
    for (const auto& label : scopes) {
        if (label.rfind("namespace ", 0) == 0) {
            for (const std::string& comp : namespace_components(label)) ns.push_back(comp);
        } else if (label.rfind("class ", 0) == 0 || label.rfind("struct ", 0) == 0 ||
                   label.rfind("union ", 0) == 0) {
            classes.push_back(class_scope_name(label));
        }
    }
    for (size_t i = 0; i < ns.size(); ++i) {
        if (i != 0) sig.namespaces += "::";
        sig.namespaces += ns[i];
    }

    sig.method_name = last_component(symbol);
    sig.rename_token = sig.method_name;
    if (sig.method_name.empty() || sig.method_name.find("operator") != std::string::npos ||
        sig.method_name.find('~') != std::string::npos) {
        sig.reason = "unsupported-symbol-form";
        return sig;
    }

    /* Out-of-line member with a bare symbol: `int Scm::add(...)` leaves the
     * class prefix in ret_text. Peel it off before classifying the return. */
    std::string derived_class;
    if (ret_text.size() >= 2 && ret_text.compare(ret_text.size() - 2, 2, "::") == 0) {
        const std::string lhs = trim(ret_text.substr(0, ret_text.size() - 2));
        const size_t cut = lhs.rfind(' ');
        if (cut == std::string::npos) {
            derived_class = lhs;
            ret_text.clear();
        } else {
            derived_class = trim(lhs.substr(cut + 1));
            ret_text = trim(lhs.substr(0, cut));
        }
    }

    /* A function template is instantiated at a concrete type inferred from a
     * call site in the target TU. The template parameter names are substituted
     * through the return type, the parameters and the call expression, so the
     * generated driver is an ordinary concrete call. */
    std::vector<std::string> tnames;
    std::vector<std::string> targs;
    if (extract_template_header(ret_text, tnames)) {
        if (!infer_template_args(source, sig.method_name, tnames, &targs)) {
            sig.reason = "template-instantiation-not-found:" + sig.method_name;
            return sig;
        }
        for (size_t i = 0; i < tnames.size(); ++i) {
            sig.template_args += (i == 0 ? "<" : ", ") + targs[i] +
                                 (i + 1 == tnames.size() ? ">" : "");
        }
        for (size_t i = 0; i < tnames.size(); ++i) {
            size_t pos = 0;
            while ((pos = ret_text.find(tnames[i], pos)) != std::string::npos) {
                const bool left = pos == 0 || !is_ident_char(ret_text[pos - 1]);
                const size_t after = pos + tnames[i].size();
                const bool right = after >= ret_text.size() || !is_ident_char(ret_text[after]);
                if (left && right) {
                    ret_text.replace(pos, tnames[i].size(), targs[i]);
                    pos += targs[i].size();
                } else {
                    pos = after;
                }
            }
        }
    }

    sig.static_member = contains_word(ret_text, "static");
    if (sig.static_member) remove_word(ret_text, "static");

    /* inline/constexpr at namespace scope keep external linkage: they are
     * callable from the driver TU. `consteval` is different: it may only be
     * called in an immediate context, and the driver calls with runtime
     * corpus values, so it stays a typed NODATA. A free `static` function is
     * refused below (internal linkage). */
    if (contains_word(ret_text, "consteval")) {
        sig.reason = "consteval-unsupported";
        return sig;
    }
    remove_word(ret_text, "inline");
    remove_word(ret_text, "constexpr");

    sig.ret = strip_reference(canonical_type(ret_text));
    if (!sig.ret.empty() && !safe_type_spelling(sig.ret)) {
        sig.reason = "unsupported-return-type:invalid-type-spelling";
        return sig;
    }
    const bool maybe_ctor = sig.ret.empty();
    if (!maybe_ctor) {
        std::string vec_elem;
        if (sig.ret == "void") {
            sig.ret_kind = RetKind::Void;
        } else if (is_std_string(sig.ret)) {
            sig.ret_kind = RetKind::String;
        } else if (is_std_string_view(sig.ret)) {
            sig.ret_kind = RetKind::StringView;
        } else if (vector_element(sig.ret, &vec_elem) && is_scalar_type(vec_elem)) {
            sig.ret_kind = RetKind::VectorScalar;
        } else if (is_scalar_type(sig.ret)) {
            sig.ret_kind = RetKind::Scalar;
        } else if (source_declares_enum(source, sig.ret)) {
            sig.ret_kind = RetKind::Enum;
        } else {
            std::string resolved;
            const TypeInfo ti = classify_resolved_type(sig.ret, src_path, opt, scratch, ns,
                                                       classes, &resolved);
            if (ti.cls == TypeClass::Enum) sig.ret_kind = RetKind::Enum;
            else if (ti.cls == TypeClass::Scalar) sig.ret_kind = RetKind::Scalar;
            else if (ti.cls == TypeClass::TrivialStruct) sig.ret_kind = RetKind::Trivial;
            else if (ti.cls == TypeClass::Class) {
                /* Non-trivially-copyable class return: only admitted when a
                 * deterministic observation exists (field-wise, hash, or
                 * equality). Byte-copying such an object would encode heap
                 * addresses and differ between the two arms for equal values. */
                const EffectPlan plan =
                    plan_effect(resolved, source, src_path, opt, scratch, ns, classes);
                if (plan.kind == EffectPlan::Kind::None ||
                    plan.kind == EffectPlan::Kind::Plain) {
                    sig.reason = "unsupported-return-type:" + bounded_field(sig.ret);
                    return sig;
                }
                sig.ret_kind = RetKind::Class;
                sig.ret_effect = plan.kind;
                sig.ret_fields = plan.fields;
            } else {
                sig.reason = "unsupported-return-type:" + bounded_field(sig.ret);
                return sig;
            }
            /* The driver is at global scope: name the return type exactly as
             * the compiler resolved it, never by a surrounding-scope shorthand
             * it cannot see. */
            sig.ret = resolved;
        }
    }

    /* Member detection: an enclosing class scope, or a qualified symbol whose
     * prefix is (probed later to be) a class rather than a namespace. */
    const size_t sep = symbol.rfind("::");
    std::string class_name;
    if (!derived_class.empty()) {
        class_name = derived_class;
        sig.member = true;
    } else if (!classes.empty()) {
        for (size_t i = 0; i < classes.size(); ++i) {
            if (i != 0) class_name += "::";
            class_name += classes[i];
        }
        sig.member = true;
    } else if (sep != std::string::npos) {
        class_name = symbol.substr(0, sep);
        sig.member = true;  /* may be reclassified as free by the probe */
    }
    if (!class_name.empty() && !sig.namespaces.empty() &&
        class_name.rfind(sig.namespaces + "::", 0) != 0 && class_name != sig.namespaces) {
        /* A relative class spelling ("Cls" or "detail::Cls") is anchored at the
         * exact named namespace chain of the definition. An already absolute
         * spelling (it starts with the outermost namespace component) is kept
         * verbatim. */
        const std::string first_ns = ns.empty() ? std::string() : ns.front();
        const std::string first_cls =
            class_name.substr(0, class_name.find("::"));
        if (first_ns.empty() || first_cls != first_ns) {
            class_name = sig.namespaces + "::" + class_name;
        }
    }
    sig.class_name = class_name;

    if (sig.static_member && sig.class_name.empty()) {
        /* A free static function has internal linkage: it cannot be linked
         * from the reference TU. */
        sig.reason = "static-function-unsupported";
        return sig;
    }

    if (maybe_ctor) {
        /* A constructor is `Cls::Cls(...)` (or an in-class `Cls(...)`): no
         * return type, and the object representation is the observable. */
        if (sig.member && !sig.class_name.empty() &&
            sig.method_name == last_component(sig.class_name)) {
            sig.constructor = true;
            sig.ret_kind = RetKind::Void;
        } else {
            sig.reason = "constructor-or-declaration-unsupported";
            return sig;
        }
    }

    std::vector<std::string> raw = split_top_level(params_text, ',');
    if (raw.size() == 1 && trim(raw[0]) == "void") raw.clear();
    std::vector<std::string> decls;
    for (size_t i = 0; i < raw.size(); ++i) {
        std::string p = strip_default_arg(raw[i]);
        if (p.empty()) continue;
        /* Drop [[...]] attributes. */
        for (;;) {
            const size_t a = p.find("[[");
            if (a == std::string::npos) break;
            const size_t b = p.find("]]", a + 2);
            if (b == std::string::npos) break;
            p.erase(a, b - a + 2);
        }
        p = trim(p);
        for (size_t ti = 0; ti < tnames.size(); ++ti) {
            size_t at = 0;
            while ((at = p.find(tnames[ti], at)) != std::string::npos) {
                const bool left = at == 0 || !is_ident_char(p[at - 1]);
                const size_t after = at + tnames[ti].size();
                const bool right = after >= p.size() || !is_ident_char(p[after]);
                if (left && right) {
                    p.replace(at, tnames[ti].size(), targs[ti]);
                    at += targs[ti].size();
                } else {
                    at = after;
                }
            }
        }
        Param prm;
        /* Last identifier token, if any. A parameter written as a bare type
         * (`int&&`, `T*`) has no name: bind a generated one instead of
         * refusing, since the type is still drivable. */
        size_t e = p.size();
        while (e > 0 && !is_ident_char(p[e - 1])) --e;
        if (e == 0) {
            prm.name = "p" + std::to_string(i);
            prm.type = trim(p);
        } else {
            size_t b = e;
            while (b > 0 && is_ident_char(p[b - 1])) --b;
            const std::string last = p.substr(b, e - b);
            const std::string before = trim(p.substr(0, b));
            const bool last_is_name = !before.empty() && !is_type_word(last) &&
                                      before.find_last_not_of(" *&") != std::string::npos &&
                                      before.back() != '<' && before.back() != ',' &&
                                      !(b >= 2 && p.compare(b - 2, 2, "::") == 0);
            if (last_is_name) {
                prm.name = last;
                prm.type = trim(p.substr(0, b));
            } else {
                prm.name = "p" + std::to_string(i);
                prm.type = trim(p);
            }
        }
        if (prm.type.empty()) {
            sig.reason = "unnamed-parameter-unsupported";
            return sig;
        }
        prm.decl = collapse_space(prm.type + " " + prm.name);
        /* An array parameter (including `T (&)[N]` and `T[static N]`) has no
         * unambiguous driver materialisation: it is not a buffer unless the
         * element is a byte, and a reference-to-array is not a pointer. Refuse
         * it by name instead of letting a mangled declarator reach the
         * compiler as a broken driver. */
        if (prm.type.find('[') != std::string::npos) {
            sig.reason = "unsupported-parameter-type:array-parameter";
            return sig;
        }
        if (!safe_type_spelling(canonical_type(prm.type))) {
            sig.reason = "unsupported-parameter-type:invalid-type-spelling";
            return sig;
        }
        std::string canon = canonical_type(prm.type);

        /* References: const T& is read-only; T& is passed as a mutable lvalue;
         * T&& is passed with std::move. Mutations are observed after the call
         * (see `observe` below) so a mutable/rvalue reference stays a real
         * oracle instead of a silently unobservable call. */
        if (canon.find('&') != std::string::npos) {
            if (canon.find("&&") != std::string::npos) prm.rvalue_ref = true;
            else if (!contains_word(prm.type, "const")) prm.mutable_ref = true;
            canon = strip_reference(canon);
        }
        const size_t stars =
            static_cast<size_t>(std::count(canon.begin(), canon.end(), '*'));
        if (stars > 0) {
            prm.pointer = true;
            std::string pointee = canon.substr(0, canon.find('*'));
            pointee = trim(pointee);
            if (stars > 2) {
                sig.reason = "multi-level-pointer-unsupported";
                return sig;
            }
            const bool byte_pointee =
                pointee == "void" || pointee == "char" || pointee == "unsigned char" ||
                pointee == "signed char" || pointee == "uint8_t" || pointee == "int8_t" ||
                pointee == "std::uint8_t" || pointee == "std::int8_t";
            if (stars == 1 && byte_pointee) {
                /* `T*&` (a non-const lvalue reference to the pointer) cannot
                 * be driven: the entry passes a prvalue cast of the buffer, and
                 * a prvalue never binds to a non-const lvalue reference. A
                 * reference to a *const pointer* (`T* const&`) is fine. Refuse
                 * the unsupported shape by name instead of emitting a driver
                 * that fails to compile. */
                const size_t amp = prm.type.find('&');
                if (amp != std::string::npos && prm.type.find("&&") == std::string::npos) {
                    const std::string before = trim(prm.type.substr(0, amp));
                    const bool const_pointer =
                        before.size() >= 5 && before.compare(before.size() - 5, 5, "const") == 0;
                    if (!const_pointer) {
                        sig.reason = "unsupported-parameter-type:pointer-reference";
                        return sig;
                    }
                }
                prm.kind = ParamKind::Buffer;
                prm.buffer = true;
                prm.base = pointee;
                if (pointee == "void") prm.cast_expr = "static_cast<void*>(buf.data())";
                else prm.cast_expr = "reinterpret_cast<" + pointee + "*>(buf.data())";
            } else {
                /* T* / T**: a real pointee object is allocated locally and its
                 * address (or the address of a pointer to it) is passed. The
                 * pointee stays observable after the call even when the callee
                 * writes through the pointer. */
                if (pointee.empty() || pointee == "void") {
                    sig.reason = "unsupported-pointer-pointee:" + pointee;
                    return sig;
                }
                prm.kind = ParamKind::MultiPointer;
                prm.pointer_depth = static_cast<int>(stars);
                prm.base = pointee;
                prm.pointee_trivial = false;
                if (!is_scalar_type(pointee)) {
                    std::string resolved;
                    const TypeInfo pti = classify_resolved_type(
                        pointee, src_path, opt, scratch, ns, classes, &resolved);
                    if (pti.cls != TypeClass::TrivialStruct) {
                        sig.reason = "unsupported-pointer-pointee:" + pointee;
                        return sig;
                    }
                    prm.base = resolved;
                    prm.pointee_trivial = true;
                }
                prm.observe = EffectPlan::Kind::Plain; /* pointee, see entry_body */
            }
        } else if (is_std_string(canon)) {
            prm.kind = ParamKind::StdString;
            prm.base = canon;
        } else if (is_std_string_view(canon)) {
            prm.kind = ParamKind::StdStringView;
            prm.base = canon;
        } else if (std::string elem; vector_element(canon, &elem)) {
            /* std::vector<E>: E may be scalar, std::string, an enum, a
             * trivially-copyable struct, or a default-constructible class. */
            std::string resolved_elem = elem;
            bool elem_ok = false;
            if (is_scalar_type(elem) || is_std_string(elem)) {
                elem_ok = true;
            } else if (is_std_string_view(elem)) {
                elem_ok = false; /* a view into a temporary would dangle */
            } else {
                std::string r;
                const TypeInfo eti = classify_resolved_type(elem, src_path, opt, scratch,
                                                            ns, classes, &r);
                if (eti.cls == TypeClass::Enum || eti.cls == TypeClass::TrivialStruct) {
                    resolved_elem = r;
                    elem_ok = true;
                } else if (eti.cls == TypeClass::Class &&
                           probe_default_constructible(r, src_path, opt, scratch)) {
                    resolved_elem = r;
                    elem_ok = true;
                }
            }
            if (!elem_ok) {
                sig.reason = "unsupported-vector-element:" + elem;
                return sig;
            }
            prm.kind = ParamKind::VectorScalar;
            prm.base = resolved_elem;
        } else if (is_scalar_type(canon)) {
            prm.kind = ParamKind::Scalar;
            prm.scalar = true;
            prm.base = canon;
            prm.integral = is_integral_type(canon);
        } else {
            std::string resolved;
            const TypeInfo ti = classify_resolved_type(canon, src_path, opt, scratch, ns,
                                                       classes, &resolved);
            /* The generated driver is at global scope. When the type was only
             * nameable through an enclosing class/namespace, rewrite the
             * declaration to the spelling the compiler accepted. */
            if (resolved != canon) {
                prm.type = replace_type_word(prm.type, last_component(canon), resolved);
                prm.decl = collapse_space(prm.type + " " + prm.name);
                canon = resolved;
            }
            if (ti.cls == TypeClass::Enum) {
                const EnumInfo ei = find_enum_info(source, src_path, canon, opt);
                if (!ei.found) {
                    sig.reason = "enum-enumerators-not-found:" + canon;
                    return sig;
                }
                prm.kind = ParamKind::Enum;
                prm.base = canon;
                prm.enumerators = ei.enumerators;
            } else if (ti.cls == TypeClass::TrivialStruct) {
                prm.kind = ParamKind::Trivial;
                prm.base = canon;
                const AggregateFields af =
                    find_aggregate_fields(source, src_path, canon, opt);
                if (af.ok && aggregate_init_compiles(canon, af, src_path, opt, scratch)) {
                    prm.fields = af.fields;
                }
            } else if (ti.cls == TypeClass::Scalar) {
                prm.kind = ParamKind::Scalar;
                prm.scalar = true;
                prm.base = canon;
                prm.integral = is_integral_type(canon);
            } else if (ti.cls == TypeClass::Class) {
                /* A non-trivial/non-aggregate class parameter reuses the same
                 * call-site fixture inference as a member object. */
                const FixtureInference fx =
                    infer_fixture(source, canon, src_path, opt, scratch);
                if (!fx.found) {
                    sig.reason = "unsupported-parameter-type:" + canon;
                    return sig;
                }
                prm.kind = ParamKind::ClassObject;
                prm.base = canon;
                prm.fixture_decl =
                    replace_type_word(fx.decl, "obj", "a" + std::to_string(i));
                prm.fixture_prelude = fx.prelude;
            } else {
                sig.reason = "unsupported-parameter-type:" + canon;
                return sig;
            }
        }

        /* A mutable or rvalue reference is only admitted when its post-call
         * state (or a write through a multi-level pointer) can be observed. */
        if ((prm.mutable_ref || prm.rvalue_ref) && prm.kind != ParamKind::MultiPointer) {
            const EffectPlan plan =
                plan_effect(canon, source, src_path, opt, scratch, ns, classes);
            prm.observe = plan.kind;
            prm.observe_fields = plan.fields;
            if (prm.observe == EffectPlan::Kind::None) {
                sig.reason = "reference-parameter-not-observable:" + canon;
                return sig;
            }
        }

        decls.push_back(prm.decl);
        sig.params.push_back(std::move(prm));
    }

    /* Pair a byte buffer with the integral length that follows it. */
    for (size_t i = 0; i + 1 < sig.params.size(); ++i) {
        if (sig.params[i].buffer && sig.params[i + 1].scalar && sig.params[i + 1].integral) {
            sig.params[i + 1].from_prev_buffer = true;
        }
    }

    if (sig.ret_kind == RetKind::Void && !sig.constructor) {
        bool observable = false;
        for (const auto& p : sig.params) {
            if (p.buffer || p.observe != EffectPlan::Kind::None) observable = true;
        }
        if (!observable) {
            if (!sig.member) {
                sig.reason = "void-return-no-observable-effect";
                return sig;
            }
            /* A member call is still observable through the fixture object's
             * bytes; resolve_oracle confirms the class is trivially copyable
             * before accepting this. */
            sig.void_needs_object = true;
        }
    }

    sig.supported = true;
    return sig;
}

std::string link_flags(const OracleOptions& opt) {
    std::string flags;
    const fs::path lib = fs::path(opt.build_dir) / "libcyber_harness.so";
    std::error_code ec;
    if (fs::is_regular_file(lib, ec)) {
        const fs::path dir = fs::absolute(lib, ec).parent_path();
        flags = " -L" + dir.string() + " -Wl,-rpath," + dir.string() + " -lcyber_harness";
    }
    flags += opt.extra_link_flags;
    return flags;
}

/* Build (once) a monotonic timer that runs a child command and prints the
 * pipeline's bench contract line `metric_ns=<value>` measured with
 * std::chrono::steady_clock. Returns the timer path, or empty when it cannot
 * be built (then no timing workload is claimed). */
std::string ensure_bench_timer(const fs::path& scratch, const OracleOptions& opt) {
    std::error_code ec;
    const fs::path src = scratch / "cyber_bench_timer.cpp";
    const fs::path bin = scratch / "cyber_bench_timer";
    if (fs::is_regular_file(bin, ec)) return bin.string();
    fs::create_directories(scratch, ec);
    if (ec) return {};
    {
        std::ofstream out(src, std::ios::binary | std::ios::trunc);
        if (!out) return {};
        out << "#include <chrono>\n"
               "#include <cstdio>\n"
               "#include <cstdlib>\n"
               "#include <cstring>\n"
               "#include <spawn.h>\n"
               "#include <sys/types.h>\n"
               "#include <sys/wait.h>\n"
               "#include <unistd.h>\n"
               "extern char** environ;\n"
               "int main(int argc, char** argv) {\n"
               "    if (argc < 2) { std::fprintf(stderr, \"usage: %s <cmd> [args...]\\n\", argv[0]); return 2; }\n"
               "    const auto t0 = std::chrono::steady_clock::now();\n"
               "    posix_spawn_file_actions_t fa;\n"
               "    (void)::posix_spawn_file_actions_init(&fa);\n"
               "    pid_t pid = -1;\n"
               "    const int spawn_rc = ::posix_spawnp(&pid, argv[1], &fa, nullptr, argv + 1, environ);\n"
               "    ::posix_spawn_file_actions_destroy(&fa);\n"
               "    if (spawn_rc != 0) { std::fprintf(stderr, \"spawn: %s\\n\", std::strerror(spawn_rc)); return 2; }\n"
               "    int status = 0;\n"
               "    if (::waitpid(pid, &status, 0) < 0) { std::perror(\"waitpid\"); return 2; }\n"
               "    const auto t1 = std::chrono::steady_clock::now();\n"
               "    const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count();\n"
               "    std::printf(\"metric_ns=%.0f\\n\", ns);\n"
               "    if (WIFEXITED(status)) return WEXITSTATUS(status);\n"
               "    return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);\n"
               "}\n";
    }
    const std::string cmd = opt.compiler + " " + opt.compile_flags + " -o " +
                            shell_quote(bin.string()) + " " + shell_quote(src.string()) +
                            " >/dev/null 2>&1";
    if (cyber::childenv::run_shell(cmd, false).exit_code != 0) return {};
    if (!fs::is_regular_file(bin, ec)) return {};
    return bin.string();
}

/* Derive a bench command from a runnable covering test: time the test binary
 * with the monotonic timer. `plain_main` is required because the oracle does
 * not know the arguments a parameterised test main expects. */
std::string derive_bench_cmd(const fs::path& scratch, const OracleOptions& opt,
                             bool plain_main, std::string* reason) {
    if (!plain_main) {
        if (reason) *reason = "NODATA:bench-underivable:test-main-requires-args";
        return {};
    }
    const std::string timer = ensure_bench_timer(scratch, opt);
    if (timer.empty()) {
        if (reason) *reason = "NODATA:bench-underivable:timer-build-failed";
        return {};
    }
    if (reason) reason->clear();
    return shell_quote(timer) + " {BIN}";
}

std::string oracle_sha(const std::string& kind, const std::string& source_digest,
                       const std::string& symbol, const Oracle& o) {
    std::ostringstream canonical;
    canonical << "cyber.oracle.v1\n"
              << "kind=" << kind << "\n"
              << "source_sha256=" << source_digest << "\n"
              << "symbol=" << symbol << "\n"
              << "compile=" << o.compile_cmd << "\n"
              << "test=" << o.test_cmd << "\n"
              << "bench=" << o.bench_cmd << "\n"
              << "reason=" << o.reason << "\n";
    for (const auto& t : o.covering_tests) canonical << "test_tu=" << t << "\n";
    return cyber::core::sha256_hex(canonical.str());
}

/* ---- generated differential driver ------------------------------------- */

/* Shared helpers compiled into both the reference TU and the candidate TU.
 * Everything lives in an anonymous namespace so the two TUs never collide. */
std::string helper_block() {
    std::ostringstream h;
    h << "namespace {\n"
      << "struct CyberBuf {\n"
      << "    std::vector<uint8_t> bytes;\n"
      << "    size_t len = 0;\n"
      << "    uint8_t* data() { return bytes.data(); }\n"
      << "};\n"
      << "template <class T> T cyber_read_scalar(const std::vector<uint8_t>& in, size_t& off) {\n"
      << "    unsigned char raw[sizeof(T)] = {};\n"
      << "    const size_t n = in.empty() ? 1 : in.size();\n"
      << "    for (size_t i = 0; i < sizeof(T); ++i) raw[i] = in[(off + i) % n];\n"
      << "    off += sizeof(T);\n"
      << "    if constexpr (std::is_same_v<T, bool>) {\n"
      << "        /* A bool with any byte value other than 0/1 has an invalid\n"
      << "         * representation; reading it at all would be UB. */\n"
      << "        return raw[0] != 0;\n"
      << "    } else if constexpr (std::is_integral_v<T>) {\n"
      << "        /* A differential must never invoke UB. An arbitrary byte\n"
      << "         * pattern gives a signed operand its full range, and ordinary\n"
      << "         * target arithmetic (a + b, a * b, -a) then overflows. Every\n"
      << "         * integral operand is restricted to a small symmetric domain\n"
      << "         * instead; unsigned types use the same domain so mixed\n"
      << "         * signed/unsigned expressions stay far from the edges too. */\n"
      << "        if constexpr (std::is_signed_v<T>) {\n"
      << "            return static_cast<T>(static_cast<std::int8_t>(raw[0]));\n"
      << "        } else {\n"
      << "            return static_cast<T>(raw[0]);\n"
      << "        }\n"
      << "    } else if constexpr (std::is_floating_point_v<T>) {\n"
      << "        /* Finite, bounded and fractional: never a NaN/Inf bit pattern\n"
      << "         * and never a value whose conversion to an integer is UB. */\n"
      << "        const std::int16_t q = static_cast<std::int16_t>(\n"
      << "            static_cast<std::uint16_t>(raw[0]) |\n"
      << "            static_cast<std::uint16_t>(static_cast<std::uint16_t>(raw[1]) << 8));\n"
      << "        return static_cast<T>(q) / static_cast<T>(256);\n"
      << "    } else {\n"
      << "        T v{};\n"
      << "        std::memcpy(&v, raw, sizeof(T));\n"
      << "        return v;\n"
      << "    }\n"
      << "}\n"
      << "template <class T> T cyber_read_trivial(const std::vector<uint8_t>& in, size_t& off) {\n"
      << "    alignas(T) unsigned char storage[sizeof(T)] = {};\n"
      << "    const size_t n = in.empty() ? 1 : in.size();\n"
      << "    for (size_t i = 0; i < sizeof(T); ++i) storage[i] = in[(off + i) % n];\n"
      << "    off += sizeof(T);\n"
      << "    return *std::launder(reinterpret_cast<T*>(storage));\n"
      << "}\n"
      << "inline CyberBuf cyber_read_buffer(const std::vector<uint8_t>& in, size_t& off) {\n"
      << "    CyberBuf b;\n"
      << "    b.len = cyber_read_scalar<size_t>(in, off) % 257u;\n"
      << "    b.bytes.assign(b.len + 16, 0);\n"
      << "    const size_t n = in.empty() ? 1 : in.size();\n"
      << "    for (size_t i = 0; i < b.len; ++i) b.bytes[i] = in[(off + i) % n];\n"
      << "    for (size_t i = 0; i < 16; ++i) b.bytes[b.len + i] = 0xA5;\n"
      << "    off += b.len;\n"
      << "    return b;\n"
      << "}\n"
      << "inline std::string cyber_read_string(const std::vector<uint8_t>& in, size_t& off) {\n"
      << "    const size_t len = cyber_read_scalar<size_t>(in, off) % 257u;\n"
      << "    const size_t n = in.empty() ? 1 : in.size();\n"
      << "    std::string s(len, '\\0');\n"
      << "    for (size_t i = 0; i < len; ++i) s[i] = static_cast<char>(in[(off + i) % n]);\n"
      << "    off += len;\n"
      << "    return s;\n"
      << "}\n"
      << "template <class T> T cyber_read_value(const std::vector<uint8_t>& in, size_t& off) {\n"
      << "    if constexpr (std::is_same_v<T, std::string>) {\n"
      << "        return cyber_read_string(in, off);\n"
      << "    } else if constexpr (std::is_enum_v<T>) {\n"
      << "        return static_cast<T>(cyber_read_scalar<std::underlying_type_t<T>>(in, off));\n"
      << "    } else if constexpr (std::is_arithmetic_v<T>) {\n"
      << "        return cyber_read_scalar<T>(in, off);\n"
      << "    } else if constexpr (std::is_trivially_copyable_v<T>) {\n"
      << "        return cyber_read_trivial<T>(in, off);\n"
      << "    } else {\n"
      << "        /* Default-constructible class element: no per-field input, but\n"
      << "         * the element is a valid object of its type. */\n"
      << "        return T{};\n"
      << "    }\n"
      << "}\n"
      << "template <class E> std::vector<E> cyber_read_vector(const std::vector<uint8_t>& in, size_t& off) {\n"
      << "    const size_t n_elems = cyber_read_scalar<size_t>(in, off) % 65u;\n"
      << "    std::vector<E> v;\n"
      << "    v.reserve(n_elems);\n"
      << "    for (size_t i = 0; i < n_elems; ++i) v.push_back(cyber_read_value<E>(in, off));\n"
      << "    return v;\n"
      << "}\n"
      << "template <class T> struct cyber_is_vector : std::false_type {};\n"
      << "template <class T> struct cyber_is_vector<std::vector<T>> : std::true_type {};\n"
      << "template <class T> void cyber_effect(std::vector<uint8_t>& out, const T& v) {\n"
      << "    if constexpr (std::is_same_v<T, std::string> || std::is_same_v<T, std::string_view>) {\n"
      << "        const uint64_t n = static_cast<uint64_t>(v.size());\n"
      << "        const uint8_t* p = reinterpret_cast<const uint8_t*>(&n);\n"
      << "        out.insert(out.end(), p, p + sizeof(n));\n"
      << "        out.insert(out.end(), v.begin(), v.end());\n"
      << "    } else if constexpr (cyber_is_vector<T>::value) {\n"
      << "        using E = typename T::value_type;\n"
      << "        const uint64_t n = static_cast<uint64_t>(v.size());\n"
      << "        const uint8_t* p = reinterpret_cast<const uint8_t*>(&n);\n"
      << "        out.insert(out.end(), p, p + sizeof(n));\n"
      << "        for (size_t i = 0; i < v.size(); ++i) cyber_effect(out, static_cast<E>(v[i]));\n"
      << "    } else {\n"
      << "        const uint8_t* p = reinterpret_cast<const uint8_t*>(&v);\n"
      << "        out.insert(out.end(), p, p + sizeof(T));\n"
      << "    }\n"
      << "}\n"
      << "template <class T, class = void> struct cyber_has_hash : std::false_type {};\n"
      << "template <class T> struct cyber_has_hash<T, std::void_t<decltype(std::hash<T>{}(std::declval<const T&>()))>> : std::true_type {};\n"
      << "template <class T, class = void> struct cyber_has_eq : std::false_type {};\n"
      << "template <class T> struct cyber_has_eq<T, std::void_t<decltype(std::declval<const T&>() == std::declval<const T&>())>> : std::true_type {};\n"
      << "template <class T> void cyber_effect_hash(std::vector<uint8_t>& out, const T& v) {\n"
      << "    const auto h = std::hash<T>{}(v);\n"
      << "    const uint8_t* p = reinterpret_cast<const uint8_t*>(&h);\n"
      << "    out.insert(out.end(), p, p + sizeof(h));\n"
      << "}\n"
      << "template <class T> void cyber_effect_equality(std::vector<uint8_t>& out, const T& v) {\n"
      << "    const bool eq = (v == T{});\n"
      << "    out.push_back(eq ? 1 : 0);\n"
      << "}\n"
      << "inline void cyber_effect_buf(std::vector<uint8_t>& out, const CyberBuf& b) {\n"
      << "    const uint64_t n = static_cast<uint64_t>(b.len);\n"
      << "    const uint8_t* p = reinterpret_cast<const uint8_t*>(&n);\n"
      << "    out.insert(out.end(), p, p + sizeof(n));\n"
      << "    out.insert(out.end(), b.bytes.begin(), b.bytes.end());\n"
      << "}\n"
      << "} // namespace\n\n";
    return h.str();
}

std::string includes_block() {
    return "#include <cstddef>\n"
           "#include <cstdint>\n"
           "#include <cstdio>\n"
           "#include <cstring>\n"
           "#include <functional>\n"
           "#include <string>\n"
           "#include <string_view>\n"
           "#include <type_traits>\n"
           "#include <utility>\n"
           "#include <vector>\n"
           "#include \"cyber/verifier.hpp\"\n\n";
}

/* Emit the body shared by the reference and candidate entries. When
 * `reference` is true the code is compiled with the rename macro, so writing
 * the original names is correct: the preprocessor renames them consistently
 * with the baseline copy. */
std::string entry_body(const Signature& sig, const std::string& entry_name) {
    std::ostringstream d;
    d << "extern \"C\" std::vector<uint8_t> " << entry_name
      << "(const std::vector<uint8_t>& in) {\n"
      << "    size_t off = 0;\n"
      << "    (void)off;\n";
    for (size_t i = 0; i < sig.params.size(); ++i) {
        const auto& p = sig.params[i];
        const std::string cv =
            (p.mutable_ref || p.rvalue_ref) ? std::string() : std::string("const ");
        switch (p.kind) {
            case ParamKind::Buffer:
                d << "    CyberBuf buf" << i << " = cyber_read_buffer(in, off);\n";
                break;
            case ParamKind::Scalar:
                if (p.from_prev_buffer) {
                    d << "    " << p.base << " a" << i << " = static_cast<" << p.base
                      << ">(buf" << (i - 1) << ".len);\n";
                } else {
                    d << "    " << p.base << " a" << i << " = cyber_read_scalar<" << p.base
                      << ">(in, off);\n";
                }
                break;
            case ParamKind::StdString:
                d << "    " << cv << "std::string a" << i
                  << " = cyber_read_string(in, off);\n";
                break;
            case ParamKind::StdStringView:
                d << "    const std::string s" << i << " = cyber_read_string(in, off);\n"
                  << "    " << cv << "std::string_view a" << i << "(s" << i << ");\n";
                break;
            case ParamKind::VectorScalar:
                d << "    " << cv << "std::vector<" << p.base << "> a" << i
                  << " = cyber_read_vector<" << p.base << ">(in, off);\n";
                break;
            case ParamKind::Enum: {
                d << "    static const " << p.base << " a" << i << "_vals[] = {";
                for (size_t k = 0; k < p.enumerators.size(); ++k) {
                    if (k != 0) d << ", ";
                    d << p.base << "::" << p.enumerators[k];
                }
                d << "};\n"
                  << "    " << cv << p.base << " a" << i << " = a" << i
                  << "_vals[cyber_read_scalar<size_t>(in, off) % (sizeof(a" << i
                  << "_vals) / sizeof(a" << i << "_vals[0]))];\n";
                break;
            }
            case ParamKind::Trivial:
                if (!p.fields.empty()) {
                    /* Field-wise initialization: every member receives a valid
                     * value of its own type (padding stays value-initialized),
                     * never an arbitrary byte pattern reinterpreted as the
                     * aggregate. */
                    for (size_t k = 0; k < p.fields.size(); ++k) {
                        d << "    " << p.fields[k].first << " a" << i << "_f" << k
                          << " = cyber_read_scalar<" << p.fields[k].first
                          << ">(in, off);\n";
                    }
                    d << "    " << cv << p.base << " a" << i << "{";
                    for (size_t k = 0; k < p.fields.size(); ++k) {
                        if (k != 0) d << ", ";
                        d << "a" << i << "_f" << k;
                    }
                    d << "};\n";
                } else {
                    d << "    " << cv << p.base << " a" << i << " = cyber_read_trivial<"
                      << p.base << ">(in, off);\n";
                }
                break;
            case ParamKind::ClassObject:
                for (const std::string& line : p.fixture_prelude) d << "    " << line << "\n";
                d << "    " << p.fixture_decl << "\n";
                break;
            case ParamKind::MultiPointer:
                /* A pointee object, and the pointer (or pointer-to-pointer)
                 * the callee receives. */
                d << "    " << p.base << " a" << i << "_v = "
                  << (p.pointee_trivial ? "cyber_read_trivial<" : "cyber_read_scalar<")
                  << p.base << ">(in, off);\n";
                if (p.pointer_depth >= 2) {
                    d << "    " << p.base << "* a" << i << "_p = &a" << i << "_v;\n"
                      << "    " << p.base << "** a" << i << " = &a" << i << "_p;\n";
                } else {
                    d << "    " << p.base << "* a" << i << " = &a" << i << "_v;\n";
                }
                break;
        }
    }
    std::string args;
    for (size_t i = 0; i < sig.params.size(); ++i) {
        if (i != 0) args += ", ";
        const auto& p = sig.params[i];
        if (p.buffer) {
            std::string cast = p.cast_expr;
            const std::string from = "buf.data()";
            const size_t at = cast.find(from);
            if (at != std::string::npos) cast.replace(at, from.size(), "buf" + std::to_string(i) + ".data()");
            args += cast;
        } else if (p.rvalue_ref) {
            args += "std::move(a" + std::to_string(i) + ")";
        } else {
            args += "a" + std::to_string(i);
        }
    }
    if (sig.member && !sig.static_member && !sig.constructor) {
        for (const std::string& line : sig.fixture_prelude) {
            d << "    " << line << "\n";
        }
        if (!sig.fixture_decl.empty()) {
            d << "    " << sig.fixture_decl << "\n";
        } else {
            d << "    " << sig.class_name << " obj{};\n";
        }
    }
    std::string callee;
    if (sig.constructor) {
        callee = sig.class_name;
    } else if (sig.static_member) {
        callee = sig.class_name + "::" + sig.method_name + sig.template_args;
    } else if (sig.member) {
        callee = "obj." + sig.method_name + sig.template_args;
    } else {
        /* Exact qualified name from the definition's own scope chain, never
         * from the caller's spelling: the workspace index may store a name
         * with a namespace prefix that is only a suffix of the real chain (or
         * omit an anonymous namespace, whose members stay reachable through
         * the enclosing namespace's implicit using-directive). */
        callee = sig.method_name;
        if (!sig.namespaces.empty()) callee = sig.namespaces + "::" + callee;
        callee += sig.template_args;
    }
    d << "    std::vector<uint8_t> out;\n";
    if (sig.constructor) {
        /* Construct the object and encode its complete object
         * representation. Both arms build the same shape, so a changed
         * member value (or a skipped initializer) is observable. */
        if (args.empty()) {
            /* Avoid the most vexing parse: `Cls obj();` declares a function. */
            d << "    " << sig.class_name << " obj;\n";
        } else {
            d << "    " << sig.class_name << " obj(" << args << ");\n";
        }
        d << "    {\n"
          << "        const uint8_t* p = reinterpret_cast<const uint8_t*>(&obj);\n"
          << "        out.insert(out.end(), p, p + sizeof(obj));\n"
          << "    }\n";
    } else if (sig.ret_kind == RetKind::Void) {
        d << "    (void)" << callee << "(" << args << ");\n";
    } else {
        d << "    auto cyber_ret = " << callee << "(" << args << ");\n";
        if (sig.ret_kind == RetKind::Class) {
            switch (sig.ret_effect) {
                case EffectPlan::Kind::Fields:
                    for (const auto& f : sig.ret_fields) {
                        d << "    cyber_effect(out, cyber_ret." << f.second << ");\n";
                    }
                    break;
                case EffectPlan::Kind::Hash:
                    d << "    cyber_effect_hash(out, cyber_ret);\n";
                    break;
                case EffectPlan::Kind::Equality:
                    d << "    cyber_effect_equality(out, cyber_ret);\n";
                    break;
                default:
                    break;
            }
        } else {
            d << "    cyber_effect(out, cyber_ret);\n";
        }
    }
    if (sig.member && !sig.static_member && !sig.constructor && sig.object_observable) {
        /* The post-call object state is part of the observable effect. Only
         * emitted for trivially-copyable classes, whose bytes are stable
         * across the two arms (no heap pointers). */
        d << "    {\n"
          << "        const uint8_t* p = reinterpret_cast<const uint8_t*>(&obj);\n"
          << "        out.insert(out.end(), p, p + sizeof(obj));\n"
          << "    }\n";
    }
    for (size_t i = 0; i < sig.params.size(); ++i) {
        const auto& p = sig.params[i];
        if (p.observe == EffectPlan::Kind::None) continue;
        if (p.kind == ParamKind::MultiPointer) {
            /* The pointee value and whether the callee repointed the pointer
             * are both observable; never dereference a possibly-repointed
             * pointer. */
            d << "    cyber_effect(out, a" << i << "_v);\n";
            if (p.pointer_depth >= 2) {
                d << "    out.push_back(a" << i << "_p == &a" << i << "_v ? 1 : 0);\n";
            } else {
                d << "    out.push_back(a" << i << " == &a" << i << "_v ? 1 : 0);\n";
            }
            continue;
        }
        switch (p.observe) {
            case EffectPlan::Kind::Plain:
                d << "    cyber_effect(out, a" << i << ");\n";
                break;
            case EffectPlan::Kind::Fields:
                for (const auto& f : p.observe_fields) {
                    d << "    cyber_effect(out, a" << i << "." << f.second << ");\n";
                }
                break;
            case EffectPlan::Kind::Hash:
                d << "    cyber_effect_hash(out, a" << i << ");\n";
                break;
            case EffectPlan::Kind::Equality:
                d << "    cyber_effect_equality(out, a" << i << ");\n";
                break;
            default:
                break;
        }
    }
    for (size_t i = 0; i < sig.params.size(); ++i) {
        if (sig.params[i].buffer) {
            d << "    cyber_effect_buf(out, buf" << i << ");\n";
        }
    }
    d << "    return out;\n"
      << "}\n";
    return d.str();
}

std::string main_block(const Signature& sig, const std::string& cand_entry,
                       const OracleOptions& opt) {
    std::ostringstream d;
    d << "extern \"C\" std::vector<uint8_t> cyber_oracle_ref_entry(const std::vector<uint8_t>&);\n\n"
      << "int main() {\n"
      << "    cyber::verify::Claim claim;\n"
      << "    claim.id = \"oracle:" << sig.method_name << "\";\n"
      << "    claim.producer = \"target\";\n"
      << "    claim.statement = \"differential-vs-baseline-revision\";\n"
      << "    claim.unit = \"case\";\n"
      << "    cyber::verify::CaseGen gen = [](uint64_t seed, size_t count) {\n"
      << "        std::vector<std::vector<uint8_t>> out;\n"
      << "        out.reserve(count);\n"
      << "        for (size_t i = 0; i < count; ++i) {\n"
      << "            uint64_t x = seed ^ (0x9E3779B97F4A7C15ull * (i + 1));\n"
      << "            std::vector<uint8_t> v(256);\n"
      << "            const bool boundary = (i & 1u) != 0u;\n"
      << "            for (size_t j = 0; j < v.size(); ++j) {\n"
      << "                x += 0x9E3779B97F4A7C15ull;\n"
      << "                uint64_t z = x;\n"
      << "                z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;\n"
      << "                z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;\n"
      << "                uint8_t b = static_cast<uint8_t>(z ^ (z >> 31));\n"
      << "                if (boundary) {\n"
      << "                    /* Half the cases drive comparisons and loops to\n"
      << "                     * their edges instead of sampling uniformly,\n"
      << "                     * so branch lines are actually executed. */\n"
      << "                    switch ((z >> 8) & 3u) {\n"
      << "                        case 0: b = 0; break;\n"
      << "                        case 1: b = 0xFF; break;\n"
      << "                        case 2: b = 1; break;\n"
      << "                        default: break;\n"
      << "                    }\n"
      << "                }\n"
      << "                v[j] = b;\n"
      << "            }\n"
      << "            out.push_back(std::move(v));\n"
      << "        }\n"
      << "        return out;\n"
      << "    };\n"
      << "    cyber::verify::Executor reference = [](const std::vector<uint8_t>& in) {\n"
      << "        return cyber_oracle_ref_entry(in);\n"
      << "    };\n"
      << "    cyber::verify::Executor candidate = [](const std::vector<uint8_t>& in) {\n"
      << "        return " << cand_entry << "(in);\n"
      << "    };\n"
      << "    const cyber::verify::Verdict v = cyber::verify::differential(\n"
      << "        claim, reference, candidate, gen, " << opt.seed << "ull, "
      << opt.corpus_cases << ");\n"
      << "    std::printf(\"oracle symbol=" << sig.method_name
      << " status=%d cases=%llu failures=%llu\\n\", static_cast<int>(v.status),\n"
      << "                static_cast<unsigned long long>(v.cases),\n"
      << "                static_cast<unsigned long long>(v.failures));\n"
      << "    return v.status == cyber::verify::VerdictStatus::Pass ? 0 : 1;\n"
      << "}\n";
    return d.str();
}

/* ---- default-constructibility probe ------------------------------------ */

enum class ProbeKind { Member, Free, NotDefaultConstructible, Failed };

struct Probe {
    ProbeKind   kind = ProbeKind::Failed;
    bool        trivially_copyable = false;
    std::string detail;
};

Probe probe_fixture(const fs::path& source, const std::string& class_name,
                    const OracleOptions& opt, const fs::path& scratch) {
    Probe probe;
    if (class_name.empty()) {
        probe.kind = ProbeKind::Free;
        return probe;
    }
    if (!safe_type_spelling(class_name)) {
        probe.kind = ProbeKind::Failed;
        probe.detail = "invalid-class-name";
        return probe;
    }
    const fs::path probe_src = scratch / "oracle_probe.cpp";
    const fs::path probe_err = scratch / "oracle_probe.err";
    {
        std::ofstream out(probe_src, std::ios::binary | std::ios::trunc);
        if (!out) {
            probe.detail = "probe-write-failed";
            return probe;
        }
        out << "#include " << '"' << source.string() << '"' << "\n"
            << "#include <type_traits>\n"
            << "static_assert(std::is_class_v<" << class_name
            << "> || std::is_union_v<" << class_name
            << ">, \"cyber-oracle:not-a-class\");\n"
            << "static_assert(!(std::is_class_v<" << class_name
            << "> || std::is_union_v<" << class_name
            << ">) || std::is_default_constructible_v<" << class_name
            << ">, \"cyber-oracle:class-not-default-constructible\");\n"
            << "static_assert(!(std::is_class_v<" << class_name
            << "> || std::is_union_v<" << class_name
            << ">) || std::is_trivially_copyable_v<" << class_name
            << ">, \"cyber-oracle:class-not-trivially-copyable\");\n"
            << "int main() { return 0; }\n";
    }
    const std::string cmd = opt.compiler + " " + opt.compile_flags + " -fsyntax-only " +
                            shell_quote(probe_src.string());
    const int rc = run_bounded_probe_cmd(cmd, probe_err);
    if (rc == 0) {
        probe.kind = ProbeKind::Member;
        probe.trivially_copyable = true;
        return probe;
    }
    const std::string err = read_text_capped(probe_err, 262144);
    /* A namespace (or any non-type) fails the first assertion. Check that
     * before the default-constructibility message: a compiler may report both
     * assertions, and misreading a namespace as a class is the worse error. */
    if (err.find("not-a-class") != std::string::npos ||
        err.find("is not a type") != std::string::npos ||
        err.find("is not a class") != std::string::npos) {
        probe.kind = ProbeKind::Free;
    } else if (err.find("class-not-default-constructible") != std::string::npos) {
        probe.kind = ProbeKind::NotDefaultConstructible;
        probe.trivially_copyable = err.find("class-not-trivially-copyable") == std::string::npos;
        probe.detail = "class-not-default-constructible:" + class_name;
    } else if (err.find("class-not-trivially-copyable") != std::string::npos) {
        probe.kind = ProbeKind::Member;
        probe.trivially_copyable = false;
    } else {
        probe.kind = ProbeKind::Failed;
        std::istringstream lines(err);
        std::string line;
        while (std::getline(lines, line)) {
            if (line.find("error:") != std::string::npos) {
                probe.detail = trim(line);
                break;
            }
        }
        if (probe.detail.empty()) probe.detail = "probe-compile-failed";
    }
    return probe;
}

/* Targeted baseline check for a covering test candidate: compile the target
 * source together with the candidate test TU and, when its main takes no
 * arguments, run the baseline binary. A candidate that fails to build or whose
 * baseline fails is not a correctness oracle. */
bool baseline_covering_test_ok(const fs::path& test_path, const fs::path& src_path,
                               const OracleOptions& opt, const std::string& link,
                               const fs::path& scratch, bool run_baseline) {
    std::error_code ec;
    fs::create_directories(scratch, ec);
    if (ec) return false;
    /* A large target TU + test pair can be referenced by dozens of candidate
     * symbols. Compiling it once per symbol turns a target ranking into an
     * hours-long loop; cache the boolean by content identity (paths, flags,
     * sizes, mtimes) so each distinct pair is compiled at most once. */
    const auto file_sig = [](const fs::path& p) {
        std::error_code fec;
        const auto mt = fs::last_write_time(p, fec);
        const auto sz = fs::file_size(p, fec);
        return std::to_string(mt.time_since_epoch().count()) + ":" +
               std::to_string(static_cast<unsigned long long>(fec ? 0 : sz));
    };
    const std::string cache_key =
        test_path.string() + "\x1f" + src_path.string() + "\x1f" + opt.compiler +
        "\x1f" + opt.compile_flags + "\x1f" + link + "\x1f" +
        (run_baseline ? "1" : "0") + "\x1f" + file_sig(test_path) + "\x1f" +
        file_sig(src_path);
    thread_local std::map<std::string, bool> cache;
    if (const auto hit = cache.find(cache_key); hit != cache.end()) return hit->second;
    const auto remember = [&](bool value) {
        if (cache.size() >= 512) cache.clear();
        cache.emplace(cache_key, value);
        return value;
    };
    const std::string tag =
        cyber::core::sha256_hex(test_path.string()).substr(0, 12);
    const fs::path bin = scratch / ("oracle_cover_check_" + tag + ".bin");
    fs::remove(bin, ec);
    const std::string build = "timeout 300s " + opt.compiler + " " + opt.compile_flags +
                              " -o " + shell_quote(bin.string()) + " " +
                              shell_quote(src_path.string()) + " " +
                              shell_quote(test_path.string()) + link + " >/dev/null 2>&1";
    bool ok = cyber::childenv::run_shell(build, false).exit_code == 0 &&
              fs::is_regular_file(bin, ec);
    if (ok && run_baseline) {
        const std::string run =
            "timeout 60s " + shell_quote(bin.string()) + " >/dev/null 2>&1";
        ok = cyber::childenv::run_shell(run, false).exit_code == 0;
    }
    fs::remove(bin, ec);
    return remember(ok);
}

} // namespace

Oracle resolve_oracle(const std::string& source_file, const std::string& symbol,
                      const OracleOptions& options_in, std::string* err) {
    Oracle o;
    /* Keep the caller's flags first. The project's own build evidence then
     * supplies the include roots/defines/ISA flags the target TU was really
     * built with (an external repo is not built with our defaults), and the
     * harness fallback only supplies the verifier include tree when the
     * caller's flags cannot resolve it. */
    OracleOptions options = options_in;
    const fs::path root(options.repo_root.empty() ? fs::path(".")
                                                  : fs::absolute(fs::path(options.repo_root)));
    fs::path src_path(source_file);
    if (src_path.is_relative()) src_path = root / src_path;
    options.compile_flags += project_build_flags(root, src_path, options.compile_flags);
    options.compile_flags += harness_include_fallback(options);
    std::error_code ec;
    if (!fs::is_regular_file(src_path, ec)) {
        o.reason = "NODATA:no-oracle:" + symbol;
        if (err) *err = "source-file-missing:" + src_path.string();
        return o;
    }
    /* The generated differential oracle is C++: it splices the target source
     * into a C++ TU and links it against the harness. For a source in another
     * language there is no honest C++ oracle, and parsing it as C++ yields a
     * misleading type error (and an expensive, meaningless compile probe).
     * Name the language instead; the reason shape stays the documented one. */
    {
        struct Lang { const char* ext; const char* name; };
        static const Lang kNonCpp[] = {
            {".rs", "rust"},    {".py", "python"},  {".pyi", "python"},
            {".go", "go"},      {".js", "javascript"},{".jsx", "javascript"},
            {".ts", "typescript"},{".tsx", "typescript"},{".java", "java"},
            {".kt", "kotlin"},  {".rb", "ruby"},    {".cs", "csharp"},
            {".swift", "swift"},{".php", "php"},    {".scala", "scala"},
            {".lua", "lua"}};
        const std::string ext = src_path.extension().string();
        for (const Lang& l : kNonCpp) {
            if (ext == l.ext) {
                o.reason = "NODATA:no-oracle:" + symbol;
                if (err) *err = std::string("unsupported-language:") + l.name;
                return o;
            }
        }
    }
    const std::string source = read_text(src_path);
    const std::string source_digest = cyber::core::sha256_hex(source);
    const std::string link = link_flags(options);
    const fs::path scratch =
        options.scratch_dir.empty() ? (root / ".cyber" / "oracle")
                                    : fs::path(options.scratch_dir);

    /* (a) Existing test TU that references the symbol. */
    {
        std::vector<fs::path> tests;
        const fs::path tests_root = root / options.tests_dir;
        if (fs::is_directory(tests_root, ec)) {
            for (auto it = fs::recursive_directory_iterator(
                     tests_root, fs::directory_options::skip_permission_denied, ec);
                 it != fs::recursive_directory_iterator(); it.increment(ec)) {
                if (ec) break;
                if (!it->is_regular_file()) continue;
                const std::string ext = it->path().extension().string();
                if (ext != ".cpp" && ext != ".cc" && ext != ".cxx") continue;
                tests.push_back(it->path());
            }
        }
        std::sort(tests.begin(), tests.end());
        std::vector<std::string> covering;
        struct CoverCandidate {
            fs::path path;
            bool     plain_main = false;
        };
        std::vector<CoverCandidate> candidates;
        for (const auto& t : tests) {
            const std::string text = read_text(t);
            if (!references_identifier(text, symbol)) continue;
            if (text.find("main(") == std::string::npos &&
                text.find("main (") == std::string::npos) {
                continue;
            }
            covering.push_back(fs::relative(t, root, ec).string());
            /* Prefer a TU whose main takes no arguments: a bench driver that
             * needs `--bench <symbol>` is not a runnable correctness oracle. */
            const bool plain_main = text.find("int main()") != std::string::npos ||
                                    text.find("int main(void)") != std::string::npos ||
                                    text.find("int main ()") != std::string::npos;
            candidates.push_back({t, plain_main});
        }
        std::stable_sort(candidates.begin(), candidates.end(),
                         [](const CoverCandidate& a, const CoverCandidate& b) {
                             return a.plain_main && !b.plain_main;
                         });
        fs::path chosen;
        bool chosen_plain_main = false;
        for (const CoverCandidate& c : candidates) {
            if (!baseline_covering_test_ok(c.path, src_path, options, link, scratch,
                                           c.plain_main)) {
                continue;
            }
            chosen = c.path;
            chosen_plain_main = c.plain_main;
            break;
        }
        if (!chosen.empty()) {
            o.ok = true;
            o.covering_tests = covering;
            o.compile_cmd = options.compiler + " " + options.compile_flags + " -o {BIN} {SRC} " +
                            chosen.string() + link;
            o.test_cmd = "{BIN}";
            /* The covering test is the timing workload: wrap its binary with
             * the monotonic timer so every resolvable goal has an axis. */
            const fs::path bench_scratch =
                options.scratch_dir.empty() ? (root / ".cyber" / "oracle")
                                            : fs::path(options.scratch_dir);
            o.bench_cmd = derive_bench_cmd(bench_scratch, options, chosen_plain_main,
                                           &o.bench_reason);
            o.sha256 = oracle_sha("existing-test", source_digest, symbol, o);
            return o;
        }
    }

    /* (b) Generated bounded differential test against the baseline revision.
     * Factored so a bare class target can expand into its drivable methods. */
    auto resolve_generated = [&](const std::string& sym, const Definition& d,
                                 std::string* detail) -> Oracle {
        Oracle g;
        g.reason = "NODATA:no-oracle:" + sym;
        auto refuse = [&](const std::string& why) {
            if (detail) *detail = why;
            g.sha256 = oracle_sha("none", source_digest, sym, g);
            return g;
        };
        fs::create_directories(scratch, ec);
        if (ec) return refuse("scratch-dir-unusable:" + scratch.string());
        Signature sig = parse_signature(source, d, sym, src_path, options, scratch);
        if (!sig.supported) return refuse(sig.reason);
        if (link.find("-lcyber_harness") == std::string::npos) {
            return refuse("verifier-unavailable:libcyber_harness.so-not-found");
        }

        /* A qualified symbol may name a namespace rather than a class. The
         * probe decides with the compiler; it never guesses. */
        if (sig.member && !sig.static_member && !sig.constructor) {
            const Probe probe = probe_fixture(src_path, sig.class_name, options, scratch);
            if (probe.kind == ProbeKind::Free) {
                sig.member = false;
                sig.class_name.clear();
            } else if (probe.kind == ProbeKind::NotDefaultConstructible) {
                /* No default constructor: infer a fixture from a call site in
                 * the target TU (the same call edges the MAG records). */
                const FixtureInference fx =
                    infer_fixture(source, sig.class_name, src_path, options, scratch);
                if (!fx.found) return refuse(fx.detail);
                sig.fixture_decl = fx.decl;
                sig.fixture_prelude = fx.prelude;
                sig.object_observable = probe.trivially_copyable;
            } else if (probe.kind == ProbeKind::Failed) {
                return refuse("member-probe:" + probe.detail);
            } else {
                sig.object_observable = probe.trivially_copyable;
            }
        }
        if (sig.void_needs_object && !sig.object_observable) {
            return refuse("void-return-no-observable-effect:class-not-trivially-copyable:" +
                          sig.class_name);
        }

        const std::string tag = file_tag(sym);
        const fs::path ref_src = scratch / ("oracle_ref_" + tag + ".cpp");
        const fs::path ref_obj = scratch / ("oracle_ref_" + tag + ".o");
        const fs::path cand_src = scratch / ("oracle_cand_" + tag + ".cpp");
        const fs::path cand_obj = scratch / ("oracle_cand_" + tag + ".o");
        const fs::path driver_src = scratch / ("oracle_driver_" + tag + ".cpp");
        const std::string ref_entry = "cyber_oracle_ref_entry";
        const std::string cand_entry = "cyber_oracle_cand_entry";
        {
            std::ofstream r(ref_src, std::ios::binary | std::ios::trunc);
            std::ofstream cand(cand_src, std::ios::binary | std::ios::trunc);
            std::ofstream drv(driver_src, std::ios::binary | std::ios::trunc);
            if (!r || !cand || !drv) return refuse("generated-driver-write-failed");
            r.write(source.data(), static_cast<std::streamsize>(source.size()));
            r << "\n" << includes_block() << helper_block()
              << entry_body(sig, ref_entry);
            cand << includes_block() << helper_block()
                 << entry_body(sig, cand_entry);
            drv << includes_block()
                << "extern \"C\" std::vector<uint8_t> " << cand_entry
                << "(const std::vector<uint8_t>&);\n\n"
                << main_block(sig, cand_entry, options);
        }
        /* Three translation units: the renamed baseline, the candidate entry
         * (compiled with -include {SRC} so a mutation of the target is what it
         * exercises) and the differential main. The main lives in its own TU
         * because {SRC} may itself define main(): splicing it into the driver
         * TU would be a redefinition, not a differential. Both spliced TUs
         * rename their copy of main away, so the driver's main is the only
         * entry point. */
        const std::string ref_compile_cmd =
            options.compiler + " " + options.compile_flags + " -D" + sig.rename_token +
            "=" + sig.rename_token + "__oracle_ref -Dmain=cyber_oracle_ref_main -c " +
            ref_src.string() + " -o " + ref_obj.string();
        const std::string cand_link_cmd =
            options.compiler + " " + options.compile_flags +
            " -Dmain=cyber_oracle_cand_main -include {SRC} -c " + cand_src.string() +
            " -o " + cand_obj.string() + " && " + options.compiler + " " +
            options.compile_flags + " -o {BIN} " + driver_src.string() + " " +
            cand_obj.string() + " " + ref_obj.string() + link +
            " -Wl,--allow-multiple-definition";
        const std::string compile_cmd = ref_compile_cmd + " && " + cand_link_cmd;

        auto subst = [](std::string s, const std::string& from, const std::string& to) {
            size_t pos = 0;
            while ((pos = s.find(from, pos)) != std::string::npos) {
                s.replace(pos, from.size(), to);
                pos += to.size();
            }
            return s;
        };

        /* The reference TU is the one that names the target. Compile it alone
         * first: when the name cannot be referenced legally the result is a
         * typed NODATA:oracle-symbol-not-referenceable, never a broken driver
         * claimed as an oracle. Errors located in the spliced source (or in the
         * driver includes) keep the generic compile refusal. */
        const fs::path ref_err = scratch / ("oracle_ref_" + tag + ".err");
        const fs::path probe_bin = scratch / ("oracle_probe_" + tag + ".bin");
        {
            const std::string ref_cmd = subst(ref_compile_cmd, "{SRC}", src_path.string());
            if (run_bounded_probe_cmd(ref_cmd, ref_err) != 0) {
                const std::string errtext = read_text_capped(ref_err, 262144);
                size_t entry_line = 1;
                {
                    std::string prefix = source;
                    prefix += "\n";
                    prefix += includes_block();
                    prefix += helper_block();
                    for (char c : prefix) {
                        if (c == '\n') ++entry_line;
                    }
                }
                bool entry_error = false;
                {
                    std::istringstream lines(errtext);
                    std::string line;
                    while (std::getline(lines, line)) {
                        if (line.find("error:") == std::string::npos) continue;
                        if (line.find(sig.rename_token + "__oracle_ref") !=
                            std::string::npos) {
                            entry_error = true;
                        }
                        const size_t colon = line.find(':');
                        if (colon == std::string::npos) continue;
                        if (line.substr(0, colon) != ref_src.string()) continue;
                        size_t p = colon + 1;
                        size_t n = 0;
                        while (p < line.size() &&
                               std::isdigit(static_cast<unsigned char>(line[p]))) {
                            n = n * 10 + static_cast<size_t>(line[p] - '0');
                            ++p;
                        }
                        if (n >= entry_line) entry_error = true;
                    }
                }
                if (entry_error) {
                    std::string why = "reference-tu-does-not-compile";
                    if (errtext.find("is private") != std::string::npos) {
                        why = "inaccessible-member";
                    } else if (errtext.find("is not a member of") != std::string::npos) {
                        why = "not-a-member-of-named-scope";
                    } else if (errtext.find("has not been declared") != std::string::npos) {
                        why = "scope-not-visible";
                    } else if (errtext.find("no matching function") != std::string::npos) {
                        why = "no-matching-call";
                    } else if (errtext.find("incomplete type") != std::string::npos) {
                        why = "incomplete-type";
                    }
                    g.reason = "NODATA:oracle-symbol-not-referenceable:" + why;
                    if (detail) *detail = g.reason + ":" + first_error_line(errtext);
                    g.sha256 = oracle_sha("none", source_digest, sym, g);
                    return g;
                }
                return refuse("generated-driver-does-not-compile");
            }
        }
        {
            std::string probe_cmd = subst(cand_link_cmd, "{SRC}", src_path.string());
            probe_cmd = subst(probe_cmd, "{BIN}", probe_bin.string());
            probe_cmd += " >/dev/null 2>&1";
            if (cyber::childenv::run_shell(probe_cmd, false).exit_code != 0) {
                return refuse("generated-driver-does-not-compile");
            }
            std::error_code rec;
            fs::remove(probe_bin, rec);
        }
        g.ok = true;
        g.reason.clear();
        g.covering_tests = {"<generated:differential:" + sym + ">"};
        g.compile_cmd = compile_cmd;
        g.test_cmd = "{BIN}";
        /* The differential driver is itself a deterministic workload, so the
         * generated oracle also carries a measurable timing axis. */
        g.bench_cmd = derive_bench_cmd(scratch, options, true, &g.bench_reason);
        g.sha256 = oracle_sha("generated-differential", source_digest, sym, g);
        return g;
    };

    const Definition def = find_definition(source, symbol);
    if (def.found) {
        std::string detail;
        const Oracle g = resolve_generated(symbol, def, &detail);
        if (g.ok) return g;
        o.reason = g.reason.rfind("NODATA:oracle-symbol-not-referenceable", 0) == 0
                       ? g.reason
                       : "NODATA:no-oracle:" + symbol;
        if (err) *err = detail;
        o.sha256 = oracle_sha("none", source_digest, symbol, o);
        return o;
    }

    /* A bare class target expands into its drivable methods, in declaration
     * order. Each method is resolved through the exact same generated path. */
    {
        const ClassDefinition cd = find_class_definition(source, symbol);
        if (cd.found) {
            std::string class_name = symbol;
            if (class_name.find("::") == std::string::npos) {
                std::string ns;
                for (const std::string& label : enclosing_scopes(source, cd.name_pos)) {
                    if (label.rfind("namespace ", 0) != 0) continue;
                    for (const std::string& comp : namespace_components(label)) {
                        if (!ns.empty()) ns += "::";
                        ns += comp;
                    }
                }
                if (!ns.empty()) class_name = ns + "::" + class_name;
            }
            std::string last_detail;
            for (const std::string& method : class_method_candidates(source, cd)) {
                const std::string qualified = class_name + "::" + method;
                const Definition md = find_definition(source, qualified);
                if (!md.found) continue;
                std::string detail;
                const Oracle g = resolve_generated(qualified, md, &detail);
                if (g.ok) return g;
                if (last_detail.empty() && !detail.empty()) last_detail = detail;
            }
            o.reason = "NODATA:no-oracle:" + symbol;
            if (err) {
                *err = "bare-class-no-drivable-method:" + symbol;
                if (!last_detail.empty()) *err += ":" + last_detail;
            }
            o.sha256 = oracle_sha("none", source_digest, symbol, o);
            return o;
        }
    }

    o.reason = "NODATA:no-oracle:" + symbol;
    if (err) *err = "symbol-definition-not-found";
    o.sha256 = oracle_sha("none", source_digest, symbol, o);
    return o;
}

std::vector<OracleScore> suggest_target(const std::vector<std::string>& symbols,
                                        const std::string& source_file,
                                        const OracleOptions& options) {
    std::vector<OracleScore> scores;
    std::vector<std::string> seen;
    size_t probes = 0;
    for (const auto& symbol : symbols) {
        if (std::find(seen.begin(), seen.end(), symbol) != seen.end()) continue;
        seen.push_back(symbol);
        std::string detail;
        const Oracle o = resolve_oracle(source_file, symbol, options, &detail);
        ++probes;
        OracleScore s;
        s.symbol = symbol;
        s.ok = o.ok;
        s.sha256 = o.sha256;
        if (o.ok) {
            const bool generated = !o.covering_tests.empty() &&
                                   o.covering_tests[0].rfind("<generated:", 0) == 0;
            s.tier = generated ? OracleTier::Generatable : OracleTier::Resolvable;
            s.reason = generated ? "generatable:differential" : "resolvable:existing-test";
        } else {
            s.tier = OracleTier::NoOracle;
            s.reason = o.reason;
            if (!detail.empty()) s.reason += ":" + detail;
        }
        scores.push_back(std::move(s));
        const bool resolved = scores.back().tier == OracleTier::Resolvable;
        if ((options.stop_at_first_resolvable && resolved) ||
            (options.max_probes != 0 && probes >= options.max_probes)) {
            break;
        }
    }
    std::stable_sort(scores.begin(), scores.end(),
                     [](const OracleScore& a, const OracleScore& b) {
                         if (a.tier != b.tier) return a.tier < b.tier;
                         return a.symbol < b.symbol;
                     });
    return scores;
}

} // namespace cyber::oracle
