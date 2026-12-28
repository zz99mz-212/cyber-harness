/*
 * Coverage accounting engine (Plan 24 wiring conformance / anti-smokescreen).
 *
 * Deterministic rules, in order:
 *
 *  1. Files.  Every regular file under every root with a C/C++ header or source
 *     extension is enumerated, sorted by display path (relative to its root,
 *     prefixed with "rN/" when more than one root is configured).  Headers are
 *     ".h .hpp .hh .hxx .hpp .inl"; sources are ".c .cc .cpp .cxx .c++".
 *     `include_headers == false` skips headers and reports a SKIPPED summary.
 *  2. Exclusions.  An excluded file is emitted as a NoData entity
 *     "EXCLUDED:<file>:<pattern>"; it is never invisible.
 *  3. Truncation.  Files beyond `max_files` are not parsed; a
 *     "TRUNCATED:max_files=<n>:skipped=<k>" line is added to `nodata`.
 *  4. Parse failure.  An unreadable file, a file containing NUL, a file bigger
 *     than 16 MiB, or a file with unbalanced (), {}, [] becomes a NoData entity
 *     with "NoData:<file>:<reason>".  Its declarations are not invented.
 *  5. Declarations.  A lightweight C++ tokenizer (comments and string bodies
 *     removed) recognises namespaces, class/struct/union/enum, functions and
 *     methods (declaration vs definition by the token after the parameter
 *     list), variables and macros.  An occurrence is Declared; a definition
 *     adds Defined.  Enum bodies are skipped (enumerators are not entities).
 *     Overloads collapse onto one entity (kind + name + scope).
 *  6. References.  For every entity, its unqualified name is searched in every
 *     other parsed file (files that already contain an occurrence are "own"
 *     files and do not count).  Functions/methods require a call-shaped token
 *     (name followed by '('); other kinds use a bare identifier.  A match in a
 *     test path sets Tested; a match in a production path sets Referenced and
 *     Wired.  Name-level evidence only -- never a semantic edge.
 *  7. Orphan.  A declaration with no definition and no reference/test/wire gets
 *     Orphaned.  It is the thing that must never be silent.
 *  8. File entities.  Every parsed file is an entity (Header/Source) with
 *     Defined; a header additionally gets Referenced/Wired/Tested when another
 *     file includes it.
 *  9. Digest.  `sha256` is SHA-256 over the canonical JSON payload with the
 *     sha field removed; `write_ledger` emits the same canonical ordering.
 *
 * Documented limitations (typed, not hidden): preprocessor branches are both
 * parsed; raw string literals are not special-cased; `operator` overloads,
 * function pointers and multi-declarator variables ("int a, b;") are not
 * enumerated as separate entities; reference matching is name-level and can
 * over-approximate very short names.  An unparsable file is NoData, not a pass.
 */

#include "cyber/accounting.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

namespace fs = std::filesystem;

namespace cyber::acct {
namespace {

constexpr uint32_t bit(Disposition d) noexcept {
    return 1u << static_cast<unsigned>(d);
}

constexpr uint32_t kAccountingMask =
    bit(Disposition::Defined) | bit(Disposition::Referenced) | bit(Disposition::Tested) |
    bit(Disposition::Wired) | bit(Disposition::Quarantined) | bit(Disposition::NoData);

bool is_accounted(const Entity& e) noexcept {
    return (e.flags & kAccountingMask) != 0 || !e.nodata.empty();
}

bool is_header_ext(std::string_view ext) {
    return ext == ".h" || ext == ".hpp" || ext == ".hh" || ext == ".hxx" || ext == ".inl";
}

bool is_source_ext(std::string_view ext) {
    return ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".c++";
}

bool is_test_path(const std::string& rel) {
    std::string base = fs::path(rel).filename().string();
    if (base.rfind("test_", 0) == 0) return true;
    if (base.size() >= 9 && base.compare(base.size() - 9, 9, "_test.cpp") == 0) return true;
    std::string::size_type start = 0;
    while (start <= rel.size()) {
        auto end = rel.find('/', start);
        std::string comp = rel.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (comp == "tests" || comp == "test") return true;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}

bool glob_match(std::string_view pat, std::string_view text) {
    size_t p = 0, t = 0, star = std::string_view::npos, mark = 0;
    while (t < text.size()) {
        if (p < pat.size() && (pat[p] == '?' || pat[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pat.size() && pat[p] == '*') {
            star = p++;
            mark = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

bool excluded_by(const std::string& rel, const std::string& base,
                 const std::vector<std::string>& excludes, std::string* which) {
    for (const auto& pat : excludes) {
        bool hit = false;
        if (pat.find('*') != std::string::npos || pat.find('?') != std::string::npos) {
            hit = glob_match(pat, rel) || glob_match(pat, base);
        } else if (pat.find('/') != std::string::npos) {
            hit = rel == pat || rel.rfind(pat + "/", 0) == 0;
        } else {
            hit = base == pat;
            std::string::size_type start = 0;
            while (!hit && start <= rel.size()) {
                auto end = rel.find('/', start);
                std::string comp =
                    rel.substr(start, end == std::string::npos ? std::string::npos : end - start);
                hit = comp == pat;
                if (end == std::string::npos) break;
                start = end + 1;
            }
        }
        if (hit) {
            if (which) *which = pat;
            return true;
        }
    }
    return false;
}

bool read_file(const fs::path& path, std::string& out, std::string& why) {
    std::error_code ec;
    auto size = fs::file_size(path, ec);
    if (ec) {
        why = ec.message();
        return false;
    }
    if (size > (16u << 20)) {
        why = "too-large";
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        why = std::strerror(errno);
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    if (in.bad()) {
        why = "read-error";
        return false;
    }
    return true;
}

enum class Tk { Ident, Punct, Number };

struct Token {
    Tk          kind = Tk::Punct;
    std::string text;
    int         line = 0;
};

std::vector<Token> tokenize(std::string_view src) {
    std::vector<Token> out;
    int line = 1;
    size_t i = 0;
    const size_t n = src.size();
    enum class State { Normal, LineComment, BlockComment, Str, Chr } st = State::Normal;
    while (i < n) {
        char c = src[i];
        if (st == State::LineComment) {
            if (c == '\n') {
                st = State::Normal;
                ++line;
            }
            ++i;
            continue;
        }
        if (st == State::BlockComment) {
            if (c == '*' && i + 1 < n && src[i + 1] == '/') {
                st = State::Normal;
                i += 2;
                continue;
            }
            if (c == '\n') ++line;
            ++i;
            continue;
        }
        if (st == State::Str || st == State::Chr) {
            char quote = st == State::Str ? '"' : '\'';
            if (c == '\\') {
                i += 2;
                continue;
            }
            if (c == quote) st = State::Normal;
            if (c == '\n') {
                ++line;
                st = State::Normal;
            }
            ++i;
            continue;
        }
        if (c == '\n') {
            ++line;
            ++i;
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(c))) {
            ++i;
            continue;
        }
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            st = State::LineComment;
            i += 2;
            continue;
        }
        if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            st = State::BlockComment;
            i += 2;
            continue;
        }
        if (c == '"') {
            st = State::Str;
            ++i;
            continue;
        }
        if (c == '\'') {
            st = State::Chr;
            ++i;
            continue;
        }
        if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
            size_t j = i;
            while (j < n && (std::isalnum(static_cast<unsigned char>(src[j])) || src[j] == '_')) ++j;
            out.push_back(Token{Tk::Ident, std::string(src.substr(i, j - i)), line});
            i = j;
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(c))) {
            size_t j = i;
            while (j < n && (std::isalnum(static_cast<unsigned char>(src[j])) || src[j] == '_' ||
                             src[j] == '.' || src[j] == '\''))
                ++j;
            out.push_back(Token{Tk::Number, std::string(src.substr(i, j - i)), line});
            i = j;
            continue;
        }
        if (i + 1 < n) {
            std::string two(src.substr(i, 2));
            if (two == "::" || two == "->" || two == "&&" || two == "||" || two == "==" ||
                two == "!=" || two == "<=" || two == ">=" || two == "++" || two == "--" ||
                two == "<<" || two == ">>" || two == "+=" || two == "-=") {
                out.push_back(Token{Tk::Punct, two, line});
                i += 2;
                continue;
            }
        }
        out.push_back(Token{Tk::Punct, std::string(1, c), line});
        ++i;
    }
    return out;
}

bool balanced(const std::vector<Token>& t) {
    int par = 0, brace = 0, bracket = 0;
    for (const auto& tok : t) {
        if (tok.kind != Tk::Punct) continue;
        if (tok.text == "(") ++par;
        else if (tok.text == ")") --par;
        else if (tok.text == "{") ++brace;
        else if (tok.text == "}") --brace;
        else if (tok.text == "[") ++bracket;
        else if (tok.text == "]") --bracket;
        if (par < 0 || brace < 0 || bracket < 0) return false;
    }
    return par == 0 && brace == 0 && bracket == 0;
}

struct Occurrence {
    EntityKind  kind = EntityKind::Function;
    std::string name;
    std::string scope;
    std::string file;
    int         line = 0;
    bool        header = false;
    bool        is_definition = false;
    bool        is_declaration = true;
};

struct ParsedFile {
    std::string              rel;
    std::string              abs;
    bool                     header = false;
    bool                     test_path = false;
    std::string              sha256;
    std::set<std::string>     idents;
    std::set<std::string>     called;
    std::set<std::string>     includes;
    std::vector<Occurrence>   occ;
    std::string              nodata;
};

std::string join_scope(const std::vector<std::pair<int, std::string>>& scopes) {
    std::string out;
    for (const auto& s : scopes) {
        if (s.first != 0 && s.first != 1) break; /* namespace / class only */
        if (s.second.empty()) continue;
        if (!out.empty()) out += "::";
        out += s.second;
    }
    return out;
}

bool is_control_word(const std::string& s) {
    static const std::set<std::string> words = {
        "if",          "for",        "while",     "switch",      "catch",
        "return",      "sizeof",     "alignof",   "decltype",    "static_assert",
        "noexcept",    "throw",      "new",       "delete",      "case",
        "do",          "else",       "requires",  "assert",      "static_cast",
        "dynamic_cast", "const_cast", "reinterpret_cast", "typeid", "co_await",
        "co_return",   "co_yield",   "defined",   "__attribute__", "alignas",
        "operator",    "template",   "typename",  "using",       "typedef"};
    return words.count(s) != 0;
}

size_t match_paren(const std::vector<Token>& t, size_t open) {
    int depth = 0;
    for (size_t q = open; q < t.size(); ++q) {
        if (t[q].kind != Tk::Punct) continue;
        if (t[q].text == "(") ++depth;
        else if (t[q].text == ")") {
            --depth;
            if (depth == 0) return q;
        }
    }
    return t.size();
}

std::string qualified_prefix(const std::vector<Token>& t, size_t name_index) {
    std::string prefix;
    size_t p = name_index;
    while (p >= 2 && t[p - 1].kind == Tk::Punct && t[p - 1].text == "::" &&
           t[p - 2].kind == Tk::Ident) {
        prefix = t[p - 2].text + (prefix.empty() ? std::string() : "::" + prefix);
        p -= 2;
    }
    return prefix;
}

bool scope_suffix(const std::string& longer, const std::string& shorter) {
    if (shorter.empty() || longer.size() <= shorter.size()) return false;
    size_t off = longer.size() - shorter.size();
    if (longer.compare(off, shorter.size(), shorter) != 0) return false;
    return off >= 1 && longer[off - 1] == ':';
}

void parse_tokens(const std::vector<Token>& t, ParsedFile& pf) {
    struct Scope {
        int         kind = 0; /* 0 namespace, 1 class, 2 function, 3 block */
        std::string name;
    };
    std::vector<Scope> scopes;
    auto scope_pairs = [&]() {
        std::vector<std::pair<int, std::string>> v;
        v.reserve(scopes.size());
        for (const auto& s : scopes) v.emplace_back(s.kind, s.name);
        return v;
    };
    auto in_code = [&]() {
        for (const auto& s : scopes)
            if (s.kind == 2 || s.kind == 3) return true;
        return false;
    };
    auto has_class = [&]() {
        for (const auto& s : scopes) {
            if (s.kind == 2 || s.kind == 3) break;
            if (s.kind == 1) return true;
        }
        return false;
    };

    const size_t n = t.size();
    size_t i = 0;
    size_t stmt_start = 0;
    while (i < n) {
        const Token& tok = t[i];

        if (tok.kind == Tk::Punct && tok.text == "#") {
            int cur_line = tok.line;
            bool cont = false;
            std::vector<std::string> words;
            size_t j = i + 1;
            while (j < n) {
                if (t[j].line != cur_line) {
                    if (!cont) break;
                    cur_line = t[j].line;
                }
                cont = t[j].kind == Tk::Punct && t[j].text == "\\";
                words.push_back(t[j].text);
                ++j;
            }
            if (words.size() >= 2 && words[0] == "define") {
                Occurrence o;
                o.kind = EntityKind::Macro;
                o.name = words[1];
                o.scope = join_scope(scope_pairs());
                o.file = pf.rel;
                o.line = tok.line;
                o.header = pf.header;
                o.is_definition = true;
                o.is_declaration = false;
                pf.occ.push_back(o);
            }
            i = j;
            stmt_start = i;
            continue;
        }

        if (tok.kind == Tk::Ident && tok.text == "namespace") {
            size_t j = i + 1;
            std::string name;
            while (j < n && t[j].kind == Tk::Ident) {
                if (!name.empty()) name += "::";
                name += t[j].text;
                ++j;
                if (j < n && t[j].kind == Tk::Punct && t[j].text == "::") {
                    ++j;
                    continue;
                }
                break;
            }
            size_t k = j;
            while (k < n && !(t[k].kind == Tk::Punct &&
                              (t[k].text == "{" || t[k].text == ";" || t[k].text == "=")))
                ++k;
            if (k < n && t[k].text == "{") {
                if (!name.empty()) {
                    Occurrence o;
                    o.kind = EntityKind::Namespace;
                    o.name = name;
                    o.scope = join_scope(scope_pairs());
                    o.file = pf.rel;
                    o.line = tok.line;
                    o.header = pf.header;
                    o.is_definition = true;
                    pf.occ.push_back(o);
                }
                scopes.push_back(Scope{0, name});
                i = k + 1;
                stmt_start = i;
                continue;
            }
            i = k < n ? k + 1 : n;
            stmt_start = i;
            continue;
        }

        if (tok.kind == Tk::Ident &&
            (tok.text == "class" || tok.text == "struct" || tok.text == "union" ||
             tok.text == "enum")) {
            EntityKind ek = EntityKind::Enum;
            if (tok.text == "class") ek = EntityKind::Class;
            else if (tok.text == "struct" || tok.text == "union") ek = EntityKind::Struct;
            size_t j = i + 1;
            if (ek == EntityKind::Enum && j < n && t[j].kind == Tk::Ident &&
                (t[j].text == "class" || t[j].text == "struct"))
                ++j;
            while (j < n && t[j].kind == Tk::Punct && (t[j].text == "[" || t[j].text == "]")) ++j;
            if (j < n && t[j].kind == Tk::Ident) {
                /* `template <class T>`: T is a parameter, not an entity. */
                if (j + 1 < n && t[j + 1].kind == Tk::Punct &&
                    (t[j + 1].text == "," || t[j + 1].text == ">" || t[j + 1].text == "=")) {
                    i = j + 1;
                    continue;
                }
                std::string name = t[j].text;
                size_t k = j + 1;
                int par = 0;
                while (k < n) {
                    if (t[k].kind == Tk::Punct) {
                        if (t[k].text == "(") ++par;
                        else if (t[k].text == ")") --par;
                        else if (par == 0 && t[k].text == "{") break;
                        else if (par == 0 && (t[k].text == ";" || t[k].text == "}")) break;
                    }
                    ++k;
                }
                bool has_body = k < n && t[k].text == "{";
                Occurrence o;
                o.kind = ek;
                o.name = name;
                o.scope = join_scope(scope_pairs());
                o.file = pf.rel;
                o.line = tok.line;
                o.header = pf.header;
                o.is_definition = has_body;
                pf.occ.push_back(o);
                if (has_body) {
                    if (ek == EntityKind::Enum) {
                        int depth = 0;
                        size_t m = k;
                        for (; m < n; ++m) {
                            if (t[m].kind != Tk::Punct) continue;
                            if (t[m].text == "{") ++depth;
                            else if (t[m].text == "}") {
                                --depth;
                                if (depth == 0) break;
                            }
                        }
                        i = m < n ? m + 1 : n;
                        stmt_start = i;
                        continue;
                    }
                    scopes.push_back(Scope{1, name});
                    i = k + 1;
                    stmt_start = i;
                    continue;
                }
                i = k < n ? k + 1 : n;
                stmt_start = i;
                continue;
            }
        }

        if (tok.kind == Tk::Punct && tok.text == "{") {
            scopes.push_back(Scope{3, std::string()});
            ++i;
            stmt_start = i;
            continue;
        }
        if (tok.kind == Tk::Punct && tok.text == "}") {
            if (!scopes.empty()) scopes.pop_back();
            ++i;
            stmt_start = i;
            continue;
        }

        if (!in_code() && tok.kind == Tk::Ident && !is_control_word(tok.text) &&
            i + 1 < n && t[i + 1].kind == Tk::Punct && t[i + 1].text == "(") {
            bool prev_blocks =
                i > 0 && t[i - 1].kind == Tk::Punct &&
                (t[i - 1].text == "=" || t[i - 1].text == "," || t[i - 1].text == "(" ||
                 t[i - 1].text == "." || t[i - 1].text == "->" || t[i - 1].text == ":" ||
                 t[i - 1].text == "?" || t[i - 1].text == "!") ;
            bool prev_return = i > 0 && t[i - 1].kind == Tk::Ident && t[i - 1].text == "return";
            bool looks_pointer = i + 2 < n && t[i + 2].kind == Tk::Punct && t[i + 2].text == "*";
            size_t close = match_paren(t, i + 1);
            if (close < n && !prev_blocks && !prev_return && !looks_pointer) {
                size_t k = close + 1;
                while (k < n) {
                    if (t[k].kind == Tk::Ident &&
                        (t[k].text == "const" || t[k].text == "noexcept" ||
                         t[k].text == "override" || t[k].text == "final" ||
                         t[k].text == "volatile" || t[k].text == "mutable")) {
                        ++k;
                        continue;
                    }
                    if (t[k].kind == Tk::Punct && (t[k].text == "&" || t[k].text == "&&")) {
                        ++k;
                        continue;
                    }
                    break;
                }
                bool is_def = false;
                bool is_decl = false;
                if (k < n) {
                    if (t[k].text == "{") is_def = true;
                    else if (t[k].text == ":") is_def = true; /* ctor init list */
                    else if (t[k].text == ";") is_decl = true;
                    else if (t[k].text == "=") {
                        if (k + 1 < n &&
                            (t[k + 1].text == "0" || t[k + 1].text == "default" ||
                             t[k + 1].text == "delete"))
                            is_decl = true;
                    } else if (t[k].text == "->") {
                        size_t m = k + 1;
                        while (m < n && t[m].text != "{" && t[m].text != ";") ++m;
                        if (m < n) {
                            if (t[m].text == "{") is_def = true;
                            else is_decl = true;
                            k = m;
                        }
                    } else if (t[k].text == "try") {
                        is_def = true;
                    }
                }
                if (is_def || is_decl) {
                    std::string prefix = qualified_prefix(t, i);
                    Occurrence o;
                    o.kind = has_class() ? EntityKind::Method : EntityKind::Function;
                    if (o.kind == EntityKind::Function && !scopes.empty() &&
                        scopes.back().kind == 1 && scopes.back().name == tok.text)
                        o.kind = EntityKind::Method;
                    o.name = tok.text;
                    o.scope = prefix.empty() ? join_scope(scope_pairs()) : prefix;
                    o.file = pf.rel;
                    o.line = tok.line;
                    o.header = pf.header;
                    o.is_definition = is_def;
                    o.is_declaration = is_decl;
                    pf.occ.push_back(o);
                    if (is_def) {
                        size_t b = close + 1;
                        int par = 0;
                        while (b < n) {
                            if (t[b].kind == Tk::Punct) {
                                if (t[b].text == "(") ++par;
                                else if (t[b].text == ")") --par;
                                else if (par == 0 && t[b].text == "{") break;
                                else if (par == 0 && t[b].text == ";") break;
                            }
                            ++b;
                        }
                        if (b < n && t[b].text == "{") {
                            scopes.push_back(Scope{2, tok.text});
                            i = b + 1;
                            stmt_start = i;
                            continue;
                        }
                    } else {
                        i = k + 1;
                        stmt_start = i;
                        continue;
                    }
                }
            }
        }

        if (tok.kind == Tk::Punct && tok.text == ";" && !in_code()) {
            bool has_eq = false;
            bool has_extern = false;
            bool skip = false;
            size_t eq_pos = i;
            std::vector<std::pair<std::string, size_t>> ids;
            for (size_t q = stmt_start; q < i; ++q) {
                if (t[q].kind == Tk::Ident) ids.emplace_back(t[q].text, q);
                else if (t[q].kind == Tk::Punct && t[q].text == "=" && !has_eq) {
                    has_eq = true;
                    eq_pos = q;
                }
            }
            for (const auto& id : ids) {
                if (id.first == "extern") has_extern = true;
                if (id.first == "using" || id.first == "typedef" || id.first == "return" ||
                    id.first == "friend" || id.first == "template" ||
                    id.first == "static_assert" || id.first == "namespace" ||
                    id.first == "class" || id.first == "struct" || id.first == "enum" ||
                    id.first == "union" || id.first == "goto" || id.first == "break" ||
                    id.first == "continue" || id.first == "throw" || id.first == "delete" ||
                    id.first == "new" || id.first == "case" || id.first == "default" ||
                    id.first == "public" || id.first == "private" || id.first == "protected" ||
                    id.first == "else" || id.first == "do")
                    skip = true;
            }
            if (!skip && ids.size() >= 2) {
                std::string name = ids.back().first;
                if (has_eq) {
                    name.clear();
                    for (const auto& id : ids)
                        if (id.second < eq_pos) name = id.first;
                }
                if (!name.empty()) {
                    Occurrence o;
                    o.kind = EntityKind::Variable;
                    o.name = name;
                    o.scope = join_scope(scope_pairs());
                    o.file = pf.rel;
                    o.line = tok.line;
                    o.header = pf.header;
                    o.is_definition = !has_extern;
                    o.is_declaration = true;
                    pf.occ.push_back(o);
                }
            }
            i += 1;
            stmt_start = i;
            continue;
        }

        ++i;
    }
}

void collect_includes(const std::string& content, std::set<std::string>& out) {
    std::istringstream in(content);
    std::string line;
    while (std::getline(in, line)) {
        size_t p = line.find_first_not_of(" \t");
        if (p == std::string::npos || line[p] != '#') continue;
        size_t q = line.find("include", p + 1);
        if (q == std::string::npos) continue;
        q += 7;
        while (q < line.size() && (line[q] == ' ' || line[q] == '\t')) ++q;
        if (q >= line.size()) continue;
        std::string inc;
        if (line[q] == '<') {
            size_t e = line.find('>', q + 1);
            if (e != std::string::npos) inc = line.substr(q + 1, e - q - 1);
        } else if (line[q] == '"') {
            size_t e = line.find('"', q + 1);
            if (e != std::string::npos) inc = line.substr(q + 1, e - q - 1);
        }
        if (!inc.empty()) out.insert(fs::path(inc).filename().string());
    }
}

std::string entity_sha(EntityKind kind, const std::string& scope, const std::string& name,
                       const std::string& file, int line) {
    std::string s = entity_kind_name(kind);
    s += '|';
    s += scope;
    s += '|';
    s += name;
    s += '|';
    s += file;
    s += '|';
    s += std::to_string(line);
    return core::sha256_hex(s);
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out += '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    out += '"';
    return out;
}

std::vector<std::string> dispositions_of(const Entity& e) {
    std::vector<std::string> out;
    for (unsigned d = 0; d < static_cast<unsigned>(Disposition::Count); ++d) {
        if (e.flags & (1u << d)) out.emplace_back(disposition_name(static_cast<Disposition>(d)));
    }
    return out;
}

std::string entity_json(const Entity& e) {
    std::ostringstream o;
    o << "{\"dispositions\":[";
    auto ds = dispositions_of(e);
    for (size_t i = 0; i < ds.size(); ++i) {
        if (i) o << ',';
        o << json_escape(ds[i]);
    }
    o << "],\"file\":" << json_escape(e.file);
    o << ",\"kind\":" << json_escape(entity_kind_name(e.kind));
    o << ",\"line\":" << e.line;
    o << ",\"name\":" << json_escape(e.name);
    o << ",\"nodata\":" << json_escape(e.nodata);
    o << ",\"scope\":" << json_escape(e.scope);
    o << ",\"sha256\":" << json_escape(e.sha256);
    o << '}';
    return o.str();
}

std::string build_json(const AccountingReport& r, const std::string* sha) {
    std::ostringstream o;
    o << '{';
    o << "\"by_disposition\":{";
    {
        bool first = true;
        for (const auto& kv : r.by_disposition) {
            if (!first) o << ',';
            first = false;
            o << json_escape(kv.first) << ':' << kv.second;
        }
    }
    o << "},";
    o << "\"by_kind\":{";
    {
        bool first = true;
        for (const auto& kv : r.by_kind) {
            if (!first) o << ',';
            first = false;
            o << json_escape(kv.first) << ':' << kv.second;
        }
    }
    o << "},";
    o << "\"entities\":[";
    for (size_t i = 0; i < r.entities.size(); ++i) {
        if (i) o << ',';
        o << entity_json(r.entities[i]);
    }
    o << "],";
    o << "\"nodata\":[";
    for (size_t i = 0; i < r.nodata.size(); ++i) {
        if (i) o << ',';
        o << json_escape(r.nodata[i]);
    }
    o << "],";
    if (sha) o << "\"sha256\":" << json_escape(*sha) << ',';
    o << "\"unaccounted\":[";
    for (size_t i = 0; i < r.unaccounted.size(); ++i) {
        if (i) o << ',';
        o << entity_json(r.unaccounted[i]);
    }
    o << "]}";
    return o.str();
}

} // namespace

const char* entity_kind_name(EntityKind kind) noexcept {
    switch (kind) {
        case EntityKind::Header: return "Header";
        case EntityKind::Source: return "Source";
        case EntityKind::Namespace: return "Namespace";
        case EntityKind::Class: return "Class";
        case EntityKind::Struct: return "Struct";
        case EntityKind::Enum: return "Enum";
        case EntityKind::Function: return "Function";
        case EntityKind::Method: return "Method";
        case EntityKind::Variable: return "Variable";
        case EntityKind::Macro: return "Macro";
        case EntityKind::Count: break;
    }
    return "Unknown";
}

const char* disposition_name(Disposition disposition) noexcept {
    switch (disposition) {
        case Disposition::Declared: return "Declared";
        case Disposition::Defined: return "Defined";
        case Disposition::Referenced: return "Referenced";
        case Disposition::Tested: return "Tested";
        case Disposition::Wired: return "Wired";
        case Disposition::Orphaned: return "Orphaned";
        case Disposition::Quarantined: return "Quarantined";
        case Disposition::NoData: return "NoData";
        case Disposition::Count: break;
    }
    return "Unknown";
}

bool has_disposition(const Entity& entity, Disposition disposition) noexcept {
    return (entity.flags & bit(disposition)) != 0;
}

AccountingReport account(const AccountingConfig& cfg, std::string* err) {
    AccountingReport rep;
    if (err) err->clear();

    struct FileRef {
        std::string abs;
        std::string display;
        std::string rel;
        std::string base;
        bool        header = false;
    };
    std::vector<FileRef> files;
    for (size_t ri = 0; ri < cfg.roots.size(); ++ri) {
        const fs::path root(cfg.roots[ri]);
        std::error_code ec;
        auto status = fs::status(root, ec);
        if (ec || !fs::exists(status)) {
            if (err) *err = "root not found: " + cfg.roots[ri];
            return rep;
        }
        auto add = [&](const fs::path& p) {
            std::string ext = p.extension().string();
            bool header = is_header_ext(ext);
            bool source = is_source_ext(ext);
            if (!header && !source) return;
            std::error_code rec;
            fs::path rel = fs::relative(p, root, rec);
            std::string rels = rec ? p.filename().generic_string() : rel.generic_string();
            FileRef f;
            f.abs = p.lexically_normal().generic_string();
            f.rel = rels;
            f.base = p.filename().string();
            f.header = header;
            f.display = (cfg.roots.size() > 1 ? "r" + std::to_string(ri) + "/" : std::string()) + rels;
            files.push_back(std::move(f));
        };
        if (fs::is_regular_file(status)) {
            add(root);
        } else if (fs::is_directory(status)) {
            fs::recursive_directory_iterator it(
                root, fs::directory_options::skip_permission_denied, ec);
            const fs::recursive_directory_iterator end;
            while (!ec && it != end) {
                std::error_code sec;
                if (it->is_regular_file(sec)) add(it->path());
                it.increment(ec);
            }
            if (ec) {
                if (err) *err = "cannot walk root " + cfg.roots[ri] + ": " + ec.message();
                return rep;
            }
        }
    }
    std::sort(files.begin(), files.end(),
              [](const FileRef& a, const FileRef& b) { return a.display < b.display; });

    std::vector<ParsedFile> parsed;
    std::vector<Entity> extra;
    std::vector<std::string> summaries;
    size_t processed = 0;
    size_t skipped = 0;
    size_t headers_skipped = 0;

    for (const auto& f : files) {
        std::string pattern;
        if (excluded_by(f.rel, f.base, cfg.excludes, &pattern)) {
            Entity e;
            e.kind = f.header ? EntityKind::Header : EntityKind::Source;
            e.name = f.display;
            e.file = f.display;
            e.line = 0;
            e.flags = bit(Disposition::NoData);
            e.nodata = "EXCLUDED:" + f.display + ":" + pattern;
            extra.push_back(std::move(e));
            continue;
        }
        if (f.header && !cfg.include_headers) {
            ++headers_skipped;
            continue;
        }
        if (processed >= cfg.max_files) {
            ++skipped;
            continue;
        }
        ++processed;
        ParsedFile pf;
        pf.rel = f.display;
        pf.abs = f.abs;
        pf.header = f.header;
        pf.test_path = is_test_path(f.rel);
        std::string content;
        std::string why;
        if (!read_file(fs::path(f.abs), content, why)) {
            pf.nodata = "NoData:" + f.display + ":" + why;
            parsed.push_back(std::move(pf));
            continue;
        }
        pf.sha256 = core::sha256_hex(content);
        if (content.find('\0') != std::string::npos) {
            pf.nodata = "NoData:" + f.display + ":binary";
            parsed.push_back(std::move(pf));
            continue;
        }
        collect_includes(content, pf.includes);
        std::vector<Token> tokens = tokenize(content);
        if (!balanced(tokens)) {
            pf.nodata = "NoData:" + f.display + ":unbalanced-delimiters";
            parsed.push_back(std::move(pf));
            continue;
        }
        for (size_t q = 0; q < tokens.size(); ++q) {
            if (tokens[q].kind != Tk::Ident) continue;
            pf.idents.insert(tokens[q].text);
            if (q + 1 < tokens.size() && tokens[q + 1].kind == Tk::Punct &&
                tokens[q + 1].text == "(")
                pf.called.insert(tokens[q].text);
        }
        parse_tokens(tokens, pf);
        parsed.push_back(std::move(pf));
    }

    if (skipped > 0) {
        summaries.push_back("TRUNCATED:max_files=" + std::to_string(cfg.max_files) +
                            ":skipped=" + std::to_string(skipped));
    }
    if (headers_skipped > 0) {
        summaries.push_back("SKIPPED:headers:include_headers=false:count=" +
                            std::to_string(headers_skipped));
    }

    struct Accum {
        Entity              e;
        bool                defined = false;
        std::set<std::string> own_files;
    };
    std::map<std::string, Accum> groups;
    std::map<std::string, std::vector<std::string>> by_name_kind;

    auto key_for = [](const Occurrence& o) {
        std::string k = std::to_string(static_cast<int>(o.kind));
        k += '|';
        k += o.name;
        k += '|';
        k += o.scope;
        return k;
    };

    for (const auto& pf : parsed) {
        if (!pf.nodata.empty()) continue;
        for (const auto& o : pf.occ) {
            std::string key = key_for(o);
            auto it = groups.find(key);
            if (it == groups.end() && o.is_definition && !o.scope.empty()) {
                std::string nk = std::to_string(static_cast<int>(o.kind)) + '|' + o.name;
                auto cand = by_name_kind.find(nk);
                if (cand != by_name_kind.end()) {
                    std::string match;
                    size_t count = 0;
                    for (const auto& ck : cand->second) {
                        auto ci = groups.find(ck);
                        if (ci == groups.end()) continue;
                        if (scope_suffix(ci->second.e.scope, o.scope) ||
                            scope_suffix(o.scope, ci->second.e.scope)) {
                            match = ck;
                            ++count;
                        }
                    }
                    if (count == 1) {
                        key = match;
                        it = groups.find(key);
                    }
                }
            }
            if (it == groups.end()) {
                Accum a;
                a.e.kind = o.kind;
                a.e.name = o.name;
                a.e.scope = o.scope;
                a.e.file = o.file;
                a.e.line = o.line;
                a.e.sha256 = entity_sha(o.kind, o.scope, o.name, o.file, o.line);
                a.e.flags = bit(Disposition::Declared);
                groups.emplace(key, std::move(a));
                by_name_kind[std::to_string(static_cast<int>(o.kind)) + '|' + o.name].push_back(key);
                it = groups.find(key);
            }
            Accum& a = it->second;
            a.e.flags |= bit(Disposition::Declared);
            if (o.is_definition) {
                a.e.flags |= bit(Disposition::Defined);
                a.defined = true;
            }
            a.own_files.insert(o.file);
        }
    }

    for (auto& kv : groups) {
        Accum& a = kv.second;
        bool referenced = false;
        bool tested = false;
        bool wired = false;
        bool call_shaped = a.e.kind == EntityKind::Function || a.e.kind == EntityKind::Method;
        for (const auto& pf : parsed) {
            if (!pf.nodata.empty()) continue;
            if (a.own_files.count(pf.rel)) continue;
            bool present = call_shaped ? pf.called.count(a.e.name) != 0
                                       : pf.idents.count(a.e.name) != 0;
            if (!present) continue;
            referenced = true;
            if (pf.test_path) tested = true;
            else wired = true;
        }
        if (referenced) a.e.flags |= bit(Disposition::Referenced);
        if (tested) a.e.flags |= bit(Disposition::Tested);
        if (wired) a.e.flags |= bit(Disposition::Wired);
        if (!a.defined && !referenced && !tested && !wired)
            a.e.flags |= bit(Disposition::Orphaned);
    }

    /* File entities. */
    std::vector<Entity> file_entities;
    for (const auto& pf : parsed) {
        Entity e;
        e.kind = pf.header ? EntityKind::Header : EntityKind::Source;
        e.name = pf.rel;
        e.file = pf.rel;
        e.line = 1;
        e.sha256 = pf.sha256;
        e.flags = bit(Disposition::Defined);
        if (!pf.nodata.empty()) {
            e.flags |= bit(Disposition::NoData);
            e.nodata = pf.nodata;
        }
        file_entities.push_back(std::move(e));
    }
    for (const auto& pf : parsed) {
        if (!pf.header || !pf.nodata.empty()) continue;
        std::string base = fs::path(pf.rel).filename().string();
        Entity* fe = nullptr;
        for (auto& e : file_entities)
            if (e.name == pf.rel) {
                fe = &e;
                break;
            }
        if (!fe) continue;
        for (const auto& other : parsed) {
            if (other.rel == pf.rel || other.nodata.size() != 0) continue;
            if (!other.includes.count(base)) continue;
            fe->flags |= bit(Disposition::Referenced);
            if (other.test_path) fe->flags |= bit(Disposition::Tested);
            else fe->flags |= bit(Disposition::Wired);
        }
    }

    for (auto& kv : groups) rep.entities.push_back(std::move(kv.second.e));
    for (auto& e : file_entities) rep.entities.push_back(std::move(e));
    for (auto& e : extra) rep.entities.push_back(std::move(e));

    std::sort(rep.entities.begin(), rep.entities.end(), [](const Entity& a, const Entity& b) {
        if (a.file != b.file) return a.file < b.file;
        if (a.line != b.line) return a.line < b.line;
        if (a.kind != b.kind) return static_cast<int>(a.kind) < static_cast<int>(b.kind);
        if (a.scope != b.scope) return a.scope < b.scope;
        return a.name < b.name;
    });

    for (const auto& e : rep.entities) {
        rep.by_kind[entity_kind_name(e.kind)] += 1;
        for (unsigned d = 0; d < static_cast<unsigned>(Disposition::Count); ++d)
            if (e.flags & (1u << d))
                rep.by_disposition[disposition_name(static_cast<Disposition>(d))] += 1;
        if (!is_accounted(e)) rep.unaccounted.push_back(e);
        if (!e.nodata.empty()) rep.nodata.push_back(e.nodata);
    }
    for (const auto& s : summaries) rep.nodata.push_back(s);
    std::sort(rep.nodata.begin(), rep.nodata.end());
    rep.nodata.erase(std::unique(rep.nodata.begin(), rep.nodata.end()), rep.nodata.end());

    std::string payload = build_json(rep, nullptr);
    rep.sha256 = core::sha256_hex(payload);
    return rep;
}

bool write_ledger(const AccountingReport& report, const std::string& path, std::string* err) {
    if (err) err->clear();
    std::string sha = report.sha256;
    if (sha.empty()) sha = core::sha256_hex(build_json(report, nullptr));
    std::string json = build_json(report, &sha);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (err) *err = "cannot open " + path + ": " + std::strerror(errno);
        return false;
    }
    out.write(json.data(), static_cast<std::streamsize>(json.size()));
    out.put('\n');
    if (!out) {
        if (err) *err = "cannot write " + path;
        return false;
    }
    return true;
}

bool verify_zero_unaccounted(const AccountingReport& report, std::string* why) {
    /* Zero-orphan gate (U20, Plan 30 §6.20). A declaration with no definition
     * and no reference/test/wire is the exact sprawl the entropy ratchet
     * exists to stop, so it is rejected by name before the generic
     * unaccounted check - even if a future disposition change would otherwise
     * make it look "accounted". */
    for (const Entity& e : report.entities) {
        if (!has_disposition(e, Disposition::Orphaned)) continue;
        if (why) {
            std::string s = "RED:orphaned-symbol: ";
            s += entity_kind_name(e.kind);
            s += ' ';
            if (!e.scope.empty()) {
                s += e.scope;
                s += "::";
            }
            s += e.name;
            s += " at ";
            s += e.file;
            s += ':';
            s += std::to_string(e.line);
            *why = s;
        }
        return false;
    }
    if (report.unaccounted.empty()) {
        if (why) why->clear();
        return true;
    }
    if (why) {
        const Entity& e = report.unaccounted.front();
        std::string s = "unaccounted: ";
        s += entity_kind_name(e.kind);
        s += ' ';
        if (!e.scope.empty()) {
            s += e.scope;
            s += "::";
        }
        s += e.name;
        s += " at ";
        s += e.file;
        s += ':';
        s += std::to_string(e.line);
        *why = s;
    }
    return false;
}

/* --------------------- removed-symbol disposition audit ------------------- */

namespace {

bool is_symbol_entity(const Entity& e) noexcept {
    return e.kind != EntityKind::Header && e.kind != EntityKind::Source;
}

const SymbolDispositionRecord* find_record(const DispositionLedger& ledger,
                                           const std::string& key, const std::string& name) {
    for (const SymbolDispositionRecord& r : ledger.records) {
        if (r.symbol == key || r.symbol == name) return &r;
    }
    return nullptr;
}

bool same_record(const SymbolDispositionRecord& a, const SymbolDispositionRecord& b) {
    return a.symbol == b.symbol && a.disposition == b.disposition && a.target == b.target &&
           a.receipt == b.receipt;
}

} // namespace

const char* symbol_disposition_name(SymbolDisposition disposition) noexcept {
    switch (disposition) {
        case SymbolDisposition::Migrated: return "migrated";
        case SymbolDisposition::Unified: return "unified";
        case SymbolDisposition::RetiredWithReceipt: return "retired-with-receipt";
    }
    return "unknown";
}

bool is_valid_receipt_sha(std::string_view receipt) noexcept {
    if (receipt.size() != 64) return false;
    for (char c : receipt) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

bool disposition_valid(const SymbolDispositionRecord& record, std::string* why) {
    switch (record.disposition) {
        case SymbolDisposition::Migrated:
        case SymbolDisposition::Unified:
            if (record.target.empty()) {
                if (why) *why = "missing-target";
                return false;
            }
            return true;
        case SymbolDisposition::RetiredWithReceipt:
            if (record.receipt.empty()) {
                if (why) *why = "missing-receipt";
                return false;
            }
            if (!is_valid_receipt_sha(record.receipt)) {
                if (why) *why = "invalid-receipt-sha";
                return false;
            }
            return true;
    }
    if (why) *why = "unknown-disposition";
    return false;
}

RecordResult record_disposition(DispositionLedger& ledger,
                                const SymbolDispositionRecord& record) {
    RecordResult result;
    if (record.symbol.empty()) {
        result.detail = "INVALID:missing-symbol";
        return result;
    }
    std::string why;
    if (!disposition_valid(record, &why)) {
        result.detail = "INVALID:" + why;
        return result;
    }
    for (size_t i = 0; i < ledger.records.size(); ++i) {
        const SymbolDispositionRecord& existing = ledger.records[i];
        if (existing.symbol != record.symbol) continue;
        result.index = i;
        if (same_record(existing, record)) {
            result.outcome = RecordOutcome::Duplicate;
            result.detail = "DUPLICATE:kept-existing";
            return result;
        }
        result.outcome = RecordOutcome::Conflict;
        result.detail = std::string("CONFLICT:kept-first:") +
                        symbol_disposition_name(existing.disposition);
        if (!existing.target.empty()) result.detail += ":target=" + existing.target;
        if (!existing.receipt.empty()) result.detail += ":receipt=" + existing.receipt;
        return result;
    }
    ledger.records.push_back(record);
    result.outcome = RecordOutcome::Recorded;
    result.detail = "RECORDED";
    result.index = ledger.records.size() - 1;
    return result;
}

std::string ledger_digest(const DispositionLedger& ledger) {
    /* Length-delimited so no field value can impersonate a separator. */
    std::string canon;
    for (const SymbolDispositionRecord& r : ledger.records) {
        auto field = [&canon](std::string_view v) {
            canon += std::to_string(v.size());
            canon += ':';
            canon.append(v);
            canon += '\x1f';
        };
        field(r.symbol);
        field(symbol_disposition_name(r.disposition));
        field(r.target);
        field(r.receipt);
        canon += '\n';
    }
    return core::sha256_hex(canon);
}

std::string ledger_to_json(const DispositionLedger& ledger) {
    std::string out = "{\"dispositions\":[";
    for (size_t i = 0; i < ledger.records.size(); ++i) {
        const SymbolDispositionRecord& r = ledger.records[i];
        if (i) out += ',';
        out += "{\"symbol\":";
        out += json_escape(r.symbol);
        out += ",\"disposition\":";
        out += json_escape(symbol_disposition_name(r.disposition));
        out += ",\"target\":";
        out += json_escape(r.target);
        out += ",\"receipt\":";
        out += json_escape(r.receipt);
        out += '}';
    }
    out += "]}";
    return out;
}

std::string symbol_key(const Entity& entity) {
    std::string key = entity_kind_name(entity.kind);
    key += '|';
    key += entity.scope;
    key += '|';
    key += entity.name;
    return key;
}

std::optional<DispositionLedger> load_disposition_ledger(const std::string& path,
                                                         std::string* err) {
    if (err) err->clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err) *err = "NODATA:disposition-ledger-unreadable:" + path;
        return std::nullopt;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const json::ParseResult parsed = json::parse(text);
    if (!parsed.ok) {
        if (err) {
            *err = std::string("NODATA:disposition-ledger-unparsable:") +
                   json::parse_error_name(parsed.error);
        }
        return std::nullopt;
    }
    const json::Value* rows = parsed.value.find("dispositions");
    if (rows == nullptr || rows->kind != json::Value::Kind::Array) {
        if (err) *err = "NODATA:disposition-ledger-missing-dispositions:" + path;
        return std::nullopt;
    }
    DispositionLedger ledger;
    for (const json::Value& row : rows->items) {
        SymbolDispositionRecord rec;
        if (!json::read_string(row, "symbol", &rec.symbol) || rec.symbol.empty()) {
            if (err) *err = "NODATA:disposition-ledger-record-without-symbol:" + path;
            return std::nullopt;
        }
        std::string mode;
        if (!json::read_string(row, "disposition", &mode)) {
            if (err) *err = "NODATA:disposition-ledger-record-without-disposition:" + rec.symbol;
            return std::nullopt;
        }
        if (mode == "migrated") {
            rec.disposition = SymbolDisposition::Migrated;
        } else if (mode == "unified") {
            rec.disposition = SymbolDisposition::Unified;
        } else if (mode == "retired-with-receipt") {
            rec.disposition = SymbolDisposition::RetiredWithReceipt;
        } else {
            if (err) *err = "NODATA:disposition-ledger-unknown-disposition:" + mode;
            return std::nullopt;
        }
        (void)json::read_string(row, "target", &rec.target);
        (void)json::read_string(row, "receipt", &rec.receipt);
        ledger.records.push_back(std::move(rec));
    }
    return ledger;
}

DispositionAudit audit_removed_symbols(const AccountingReport& base,
                                       const AccountingReport& changed,
                                       const DispositionLedger& ledger) {
    DispositionAudit audit;
    std::set<std::string> changed_keys;
    for (const Entity& e : changed.entities) {
        if (is_symbol_entity(e)) changed_keys.insert(symbol_key(e));
    }
    std::set<std::string> seen;
    for (const Entity& e : base.entities) {
        if (!is_symbol_entity(e)) continue;
        const std::string key = symbol_key(e);
        if (!seen.insert(key).second) continue;
        if (changed_keys.count(key) != 0) continue;
        audit.removed.push_back(key);
        const SymbolDispositionRecord* rec = find_record(ledger, key, e.name);
        if (rec == nullptr) {
            audit.undisposed.push_back(key);
        } else if (!disposition_valid(*rec)) {
            audit.invalid.push_back(key);
            audit.undisposed.push_back(key);
        }
    }
    std::sort(audit.removed.begin(), audit.removed.end());
    std::sort(audit.undisposed.begin(), audit.undisposed.end());
    std::sort(audit.invalid.begin(), audit.invalid.end());
    audit.accounted = audit.removed.size() - audit.undisposed.size();
    for (const std::string& sym : audit.undisposed)
        audit.refusals.push_back("RED:unaccounted-drop:" + sym);
    return audit;
}

} // namespace cyber::acct
