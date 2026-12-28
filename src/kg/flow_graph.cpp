#include "cyber/flow_graph.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <tuple>
#include <utility>

namespace cyber::arch {

const char* to_string(EntryKind k) noexcept {
    switch (k) {
        case EntryKind::Main:       return "Main";
        case EntryKind::DaemonMode: return "DaemonMode";
        case EntryKind::CliCommand: return "CliCommand";
        case EntryKind::McpTool:    return "McpTool";
        case EntryKind::AbiExport:  return "AbiExport";
        case EntryKind::PythonMain: return "PythonMain";
        case EntryKind::CSharpMain: return "CSharpMain";
        case EntryKind::Unknown:    return "Unknown";
    }
    return "Unknown";
}

namespace {

constexpr std::size_t kNpos = static_cast<std::size_t>(-1);

/* ---------------------------------------------------------------- filesystem */

bool read_file(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

std::string join_path(const std::string& root, const std::string& rel) {
    if (root.empty()) return rel;
    if (!root.empty() && root.back() == '/') return root + rel;
    return root + "/" + rel;
}

std::string lower_extension(const std::string& path) {
    const std::size_t dot = path.find_last_of('.');
    if (dot == std::string::npos) return {};
    std::string ext = path.substr(dot);
    for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ext;
}

/* Plan 30 L7.4: every language the workspace index parses gets an explicit
 * scanner, never a silent fall-through to the C-like one.  CLike remains the
 * bounded fallback for the remaining brace languages (Java, C#, ...). */
enum class Lang { CLike, Python, CSharp, Rust, TypeScript, Go };

Lang language_of(const std::string& path) {
    const std::string ext = lower_extension(path);
    if (ext == ".py" || ext == ".pyi") return Lang::Python;
    if (ext == ".cs") return Lang::CSharp;
    if (ext == ".rs") return Lang::Rust;
    if (ext == ".ts" || ext == ".tsx" || ext == ".mts" || ext == ".cts" ||
        ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs") {
        return Lang::TypeScript;
    }
    if (ext == ".go") return Lang::Go;
    return Lang::CLike;
}

bool path_ends_with(const std::string& path, std::string_view suffix) {
    return path.size() >= suffix.size() &&
           path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0;
}

/* ---------------------------------------------------------------- stripping */

// Removes comments and string/char literals, preserving newlines so that line
// numbers stay exact. Python additionally understands `#` and triple quotes.
std::string strip_source(std::string_view src, bool python) {
    std::string out;
    out.reserve(src.size());
    const std::size_t n = src.size();
    std::size_t i = 0;
    while (i < n) {
        const char c = src[i];
        if (c == '\n') { out.push_back('\n'); ++i; continue; }

        if (!python && c == '/' && i + 1 < n && src[i + 1] == '/') {
            while (i < n && src[i] != '\n') { out.push_back(' '); ++i; }
            continue;
        }
        if (!python && c == '/' && i + 1 < n && src[i + 1] == '*') {
            out += "  ";
            i += 2;
            while (i < n && !(src[i] == '*' && i + 1 < n && src[i + 1] == '/')) {
                out.push_back(src[i] == '\n' ? '\n' : ' ');
                ++i;
            }
            if (i < n) { out += "  "; i += 2; }
            continue;
        }
        if (python && c == '#') {
            while (i < n && src[i] != '\n') { out.push_back(' '); ++i; }
            continue;
        }
        if (c == '"' || c == '\'') {
            const char q = c;
            if (python && i + 2 < n && src[i + 1] == q && src[i + 2] == q) {
                out += "   ";
                i += 3;
                while (i < n) {
                    if (src[i] == q && i + 2 < n && src[i + 1] == q && src[i + 2] == q) {
                        out += "   ";
                        i += 3;
                        break;
                    }
                    if (src[i] == '\\' && i + 1 < n) {
                        out.push_back(' ');
                        out.push_back(src[i + 1] == '\n' ? '\n' : ' ');
                        i += 2;
                        continue;
                    }
                    out.push_back(src[i] == '\n' ? '\n' : ' ');
                    ++i;
                }
                continue;
            }
            out.push_back(' ');
            ++i;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) {
                    out.push_back(' ');
                    out.push_back(src[i + 1] == '\n' ? '\n' : ' ');
                    i += 2;
                    continue;
                }
                if (src[i] == q) { out.push_back(' '); ++i; break; }
                if (src[i] == '\n') { out.push_back('\n'); ++i; break; }
                out.push_back(' ');
                ++i;
            }
            continue;
        }
        out.push_back(c);
        ++i;
    }
    return out;
}

/* ---------------------------------------------------------------- tokenizer */

struct Token {
    std::string text;
    int line = 0;
};

bool ident_start(unsigned char c) {
    return std::isalpha(c) != 0 || c == '_';
}
bool ident_cont(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
}

std::vector<Token> tokenize(std::string_view s) {
    std::vector<Token> toks;
    std::size_t i = 0;
    const std::size_t n = s.size();
    int line = 1;
    bool line_start = true;
    while (i < n) {
        const char c = s[i];
        if (c == '\n') { ++line; ++i; line_start = true; continue; }
        if (std::isspace(static_cast<unsigned char>(c)) != 0) { ++i; continue; }
        if (c == '#' && line_start) {           // preprocessor directive
            while (i < n && s[i] != '\n') ++i;
            continue;
        }
        line_start = false;
        if (ident_start(static_cast<unsigned char>(c))) {
            std::size_t j = i;
            while (j < n && ident_cont(static_cast<unsigned char>(s[j]))) ++j;
            toks.push_back({std::string(s.substr(i, j - i)), line});
            i = j;
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(c)) != 0) {
            std::size_t j = i;
            while (j < n && (std::isalnum(static_cast<unsigned char>(s[j])) != 0 ||
                             s[j] == '.' || s[j] == '_' || s[j] == '\'')) {
                ++j;
            }
            toks.push_back({std::string(s.substr(i, j - i)), line});
            i = j;
            continue;
        }
        if (i + 1 < n) {
            const std::string two = std::string(s.substr(i, 2));
            if (two == "::" || two == "->" || two == "&&" || two == "||" ||
                two == "==" || two == "!=" || two == "<=" || two == ">=" ||
                two == "++" || two == "--" || two == "+=" || two == "-=") {
                toks.push_back({two, line});
                i += 2;
                continue;
            }
        }
        toks.push_back({std::string(1, c), line});
        ++i;
    }
    return toks;
}

/* ---------------------------------------------------------------- helpers */

std::size_t match_delim(const std::vector<Token>& t, std::size_t open,
                        std::string_view o, std::string_view c) {
    int depth = 0;
    for (std::size_t k = open; k < t.size(); ++k) {
        if (t[k].text == o) {
            ++depth;
        } else if (t[k].text == c) {
            --depth;
            if (depth == 0) return k;
        }
    }
    return kNpos;
}

// Matching `>` for a template-argument list opened at `open`. Bails on a
// token that cannot occur inside template arguments, so `a < b;` is not
// mistaken for a template.
std::size_t match_angle(const std::vector<Token>& t, std::size_t open) {
    int depth = 0;
    for (std::size_t k = open; k < t.size(); ++k) {
        const std::string& x = t[k].text;
        if (x == "<") {
            ++depth;
        } else if (x == ">") {
            --depth;
            if (depth == 0) return k;
        } else if (x == ";" || x == "{" || x == "}" || x == ")" || x == "&&" || x == "||") {
            return kNpos;
        }
    }
    return kNpos;
}

bool is_ident(std::string_view s) {
    if (s.empty() || ident_start(static_cast<unsigned char>(s[0])) == false) return false;
    for (char c : s) {
        if (ident_cont(static_cast<unsigned char>(c)) == false) return false;
    }
    return true;
}

bool in_set(std::string_view s, const std::set<std::string_view>& set) {
    return set.find(s) != set.end();
}

// Things that look like `kw(...)` but are not function calls/definitions.
const std::set<std::string_view>& control_keywords() {
    static const std::set<std::string_view> k = {
        "if", "for", "while", "switch", "catch", "return", "sizeof", "alignof",
        "decltype", "noexcept", "new", "delete", "throw", "operator", "defined",
        "do", "else", "case", "static_assert", "typeid", "requires", "co_await",
        "co_yield", "co_return", "assert"};
    return k;
}

// Holders whose `operator->` exposes the template argument directly, so
// `p->m()` can be attributed to the argument type. Containers that do not
// forward `->` to their element (vector, map, ...) are deliberately absent.
const std::set<std::string_view>& wrapper_types() {
    static const std::set<std::string_view> k = {
        "unique_ptr", "shared_ptr", "weak_ptr", "optional", "reference_wrapper"};
    return k;
}

const std::set<std::string_view>& non_call_words() {
    static const std::set<std::string_view> k = {
        "if", "for", "while", "switch", "catch", "return", "sizeof", "alignof",
        "decltype", "noexcept", "new", "delete", "throw", "operator", "defined",
        "do", "else", "case", "static_assert", "typeid", "requires", "co_await",
        "co_yield", "co_return",
        // type-ish words used in C-style casts / declarations
        "int", "long", "short", "unsigned", "signed", "float", "double", "char",
        "bool", "void", "auto", "const", "static", "struct", "class", "enum",
        "union", "template", "typename", "using", "namespace", "extern", "inline",
        "virtual", "explicit", "friend", "public", "private", "protected",
        "constexpr", "consteval", "constinit", "mutable", "volatile", "register"};
    return k;
}

/* ---------------------------------------------------------------- C-like defs */

struct Def {
    std::string name;
    int line = 0;
    std::size_t name_index = 0;
    std::size_t open = 0;
    std::size_t close = 0;
};

std::vector<Def> scan_definitions(const std::vector<Token>& t) {
    std::vector<Def> defs;
    const std::size_t n = t.size();

    /* One-pass delimiter matching. match_delim per candidate made this
     * O(n^2), which effectively hung on very large files. */
    std::vector<std::size_t> paren_close(n, kNpos);
    std::vector<std::size_t> brace_close(n, kNpos);
    {
        std::vector<std::size_t> ps;
        std::vector<std::size_t> bs;
        for (std::size_t k = 0; k < n; ++k) {
            if (t[k].text == "(") {
                ps.push_back(k);
            } else if (t[k].text == ")") {
                if (!ps.empty()) {
                    paren_close[ps.back()] = k;
                    ps.pop_back();
                }
            } else if (t[k].text == "{") {
                bs.push_back(k);
            } else if (t[k].text == "}") {
                if (!bs.empty()) {
                    brace_close[bs.back()] = k;
                    bs.pop_back();
                }
            }
        }
    }

    for (std::size_t i = 0; i + 1 < n; ++i) {
        if (!is_ident(t[i].text)) continue;
        if (t[i + 1].text != "(") continue;
        if (in_set(t[i].text, control_keywords())) continue;

        const std::size_t close_paren = paren_close[i + 1];
        if (close_paren == kNpos) continue;

        // A definition's `)` is followed by cv/ref/exception/trailing-return
        // tokens and then `{`. A call is followed by `;`, `)`, `,`, `=`...
        bool is_def = false;
        std::size_t brace = kNpos;
        int trailing_depth = 0; // (), [] nesting in a trailing return type
        int angle_depth = 0;    // <> nesting in a trailing return type
        for (std::size_t k = close_paren + 1; k < n; ++k) {
            const std::string& x = t[k].text;
            if (x == "(" || x == "[") { ++trailing_depth; continue; }
            if (x == ")" || x == "]") {
                if (trailing_depth == 0) break;
                --trailing_depth;
                continue;
            }
            if (x == "<") { ++angle_depth; continue; }
            if (x == ">") { if (angle_depth > 0) --angle_depth; continue; }
            if (x == ",") {
                if (trailing_depth > 0 || angle_depth > 0) continue;
                // A constructor initializer list continues after the comma
                // (`: a_(x), b_(y) {`). Any other top-level comma ends the
                // declarator, so a later `{` belongs to something else - most
                // often a lambda argument (`wait_for(lk, ms(20), [&]{ ... })`),
                // which must not be mistaken for this call's body.
                if (k + 2 < n && is_ident(t[k + 1].text) &&
                    (t[k + 2].text == "(" || t[k + 2].text == "{" || t[k + 2].text == "<")) {
                    continue;
                }
                break;
            }
            if (x == ":" || x == "?" || x == "!" || x == "'") {
                continue;
            }
            if (x == "{") {
                if (trailing_depth == 0) { is_def = true; brace = k; }
                break;
            }
            if (trailing_depth > 0) continue; // any token inside a type group
            if (is_ident(x) || x == "::" || x == "&" || x == "&&" || x == "*" ||
                x == "~" || x == "->" || x == "=" ||
                x == "where" || x == "impl" || x == "dyn") {
                continue;
            }
            break;
        }
        if (!is_def) continue;
        // `Foo::Foo(int x) : member_(x) {`: member_ is a member initializer,
        // not a function. An initializer follows the parameter list's `)` (or
        // a previous initializer's `)` after a comma).
        if (i >= 2 && (t[i - 1].text == ":" || t[i - 1].text == ",") &&
            (t[i - 2].text == ")" || t[i - 2].text == ">")) {
            continue;
        }

        const std::size_t close = brace_close[brace];
        if (close == kNpos) continue;

        std::string name = t[i].text;
        std::size_t k = i;
        // Destructor: the `~` binds to the method name and the class scope
        // follows it (`Foo::~Foo`), so peel it before the `::` chain.
        if (k >= 1 && t[k - 1].text == "~") {
            name = "~" + name;
            --k;
        }
        while (k >= 2 && t[k - 1].text == "::" && is_ident(t[k - 2].text)) {
            name = t[k - 2].text + "::" + name;
            k -= 2;
        }
        defs.push_back({name, t[i].line, i, brace, close});
    }
    return defs;
}

/* ------------------------------------------------- Rust / TypeScript / Go defs */

struct ScopeRange {
    std::size_t open = 0;
    std::size_t close = 0;
    std::string name;
};

/* Rust: `fn name(...)`, qualified by the enclosing `impl Type` / `impl Trait
 * for Type` block.  Only genuine `fn` definitions survive: a `match` arm such
 * as `Foo(x) => { ... }` looks like `name(...) {` to the C-like scanner but is
 * never a function. */
std::vector<Def> scan_rust_defs(const std::vector<Token>& t) {
    std::vector<Def> defs;
    std::vector<ScopeRange> impls;
    for (std::size_t i = 0; i + 1 < t.size(); ++i) {
        if (t[i].text != "impl") continue;
        std::size_t b = i + 1;
        int angle = 0;
        std::string last_type;
        for (; b < t.size(); ++b) {
            const std::string& x = t[b].text;
            if (x == "{") break;
            if (x == ";") { b = t.size(); break; }
            if (x == "<") { ++angle; continue; }
            if (x == ">") { if (angle > 0) --angle; continue; }
            if (angle > 0) continue;
            if (x == "for") { last_type.clear(); continue; }
            if (is_ident(x) && x != "impl") last_type = x;
        }
        if (b >= t.size() || t[b].text != "{") continue;
        const std::size_t e = match_delim(t, b, "{", "}");
        if (e == kNpos) continue;
        if (!last_type.empty()) impls.push_back({b, e, last_type});
    }
    for (const Def& raw : scan_definitions(t)) {
        if (raw.name_index < 1 || t[raw.name_index - 1].text != "fn") continue;
        Def d = raw;
        for (const ScopeRange& s : impls) {
            if (d.name_index > s.open && d.name_index < s.close) {
                d.name = s.name + "::" + d.name;
                break;
            }
        }
        defs.push_back(std::move(d));
    }
    return defs;
}

/* TypeScript/JavaScript: `function name(...)`, class methods qualified by the
 * enclosing `class`, and arrow / function-expression bindings assigned to a
 * name (`const f = (a) => { ... }`, `const g = function (a) { ... }`). */
std::vector<Def> scan_ts_defs(const std::vector<Token>& t) {
    std::vector<Def> defs = scan_definitions(t);
    std::vector<ScopeRange> classes;
    for (std::size_t i = 0; i + 1 < t.size(); ++i) {
        if (t[i].text != "class" && t[i].text != "interface" && t[i].text != "namespace") {
            continue;
        }
        if (!is_ident(t[i + 1].text)) continue;
        std::size_t b = i + 2;
        while (b < t.size() && t[b].text != "{" && t[b].text != ";") ++b;
        if (b >= t.size() || t[b].text != "{") continue;
        const std::size_t e = match_delim(t, b, "{", "}");
        if (e != kNpos) classes.push_back({b, e, t[i + 1].text});
    }
    for (Def& d : defs) {
        for (const ScopeRange& s : classes) {
            if (d.name_index > s.open && d.name_index < s.close) {
                d.name = s.name + "::" + d.name;
                break;
            }
        }
    }
    for (std::size_t i = 0; i + 3 < t.size(); ++i) {
        if (t[i].text != "const" && t[i].text != "let" && t[i].text != "var") continue;
        if (!is_ident(t[i + 1].text) || t[i + 2].text != "=") continue;
        std::size_t k = i + 3;
        if (k < t.size() && t[k].text == "async") ++k;
        if (k < t.size() && t[k].text == "function") {
            ++k;
            if (k < t.size() && is_ident(t[k].text)) ++k;
        }
        if (k < t.size() && t[k].text == "<") {
            const std::size_t c = match_angle(t, k);
            if (c == kNpos) continue;
            k = c + 1;
        }
        if (k >= t.size() || t[k].text != "(") continue;
        const std::size_t cp = match_delim(t, k, "(", ")");
        if (cp == kNpos) continue;
        std::size_t j = cp + 1;
        while (j < t.size() && t[j].text != "{" && t[j].text != ";" && t[j].text != "=>") {
            ++j;
        }
        if (j < t.size() && t[j].text == "=>") {
            ++j;
            while (j < t.size() && t[j].text != "{" && t[j].text != ";" && t[j].text != "(") {
                ++j;
            }
        }
        if (j >= t.size() || t[j].text != "{") continue;
        const std::size_t close = match_delim(t, j, "{", "}");
        if (close == kNpos) continue;
        defs.push_back({t[i + 1].text, t[i + 1].line, i + 1, j, close});
    }
    return defs;
}

/* Go: `func name(...)` and receiver methods `func (r *Type) Method(...)`,
 * qualified as `Type::Method`.  Anonymous `func(...) { ... }` closures are not
 * named definitions and are dropped. */
std::vector<Def> scan_go_defs(const std::vector<Token>& t) {
    std::vector<Def> defs;
    for (const Def& raw : scan_definitions(t)) {
        if (raw.name == "func") continue;
        Def d = raw;
        if (d.name_index >= 1 && t[d.name_index - 1].text == ")") {
            std::size_t depth = 0;
            std::size_t open = kNpos;
            for (std::size_t k = d.name_index - 1;; --k) {
                if (t[k].text == ")") {
                    ++depth;
                } else if (t[k].text == "(") {
                    if (--depth == 0) { open = k; break; }
                }
                if (k == 0) break;
            }
            if (open == kNpos || open == 0 || t[open - 1].text != "func") continue;
            std::string recv;
            for (std::size_t k = open + 1; k + 1 < d.name_index; ++k) {
                if (is_ident(t[k].text)) recv = t[k].text;
            }
            if (!recv.empty()) d.name = recv + "::" + d.name;
        } else if (d.name_index < 1 || t[d.name_index - 1].text != "func") {
            continue;
        }
        defs.push_back(std::move(d));
    }
    return defs;
}

std::vector<Def> scan_defs_for(Lang lang, const std::vector<Token>& toks) {
    switch (lang) {
        case Lang::Rust:       return scan_rust_defs(toks);
        case Lang::TypeScript: return scan_ts_defs(toks);
        case Lang::Go:         return scan_go_defs(toks);
        default:               return scan_definitions(toks);
    }
}

/* ---------------------------------------------------------------- Python */

struct PyDef {
    std::string name;
    int line = 0;
    int indent = 0;
    std::size_t begin = 0; // 0-based first body line
    std::size_t end = 0;   // 0-based exclusive
};

std::vector<std::string> split_lines(const std::string& s) {
    std::vector<std::string> lines;
    std::string cur;
    for (char c : s) {
        if (c == '\n') { lines.push_back(cur); cur.clear(); }
        else { cur.push_back(c); }
    }
    if (!cur.empty()) lines.push_back(cur);
    return lines;
}

int leading_indent(const std::string& line) {
    int n = 0;
    for (char c : line) {
        if (c == ' ') ++n;
        else if (c == '\t') n += 4;
        else break;
    }
    return n;
}

std::vector<PyDef> scan_py_defs(const std::vector<std::string>& lines) {
    std::vector<PyDef> defs;
    for (std::size_t i = 0; i < lines.size(); ++i) {
        const std::string& line = lines[i];
        std::size_t p = line.find_first_not_of(" \t");
        if (p == std::string::npos) continue;
        std::string_view rest(line.data() + p, line.size() - p);
        if (rest.rfind("async ", 0) == 0) rest.remove_prefix(6);
        if (rest.rfind("def ", 0) != 0) continue;

        std::size_t q = 4; // after "def "
        while (q < rest.size() && (std::isalnum(static_cast<unsigned char>(rest[q])) != 0 ||
                                  rest[q] == '_')) {
            ++q;
        }
        if (q == 4) continue;
        std::string name(rest.substr(4, q - 4));

        const int indent = leading_indent(line);
        std::size_t end = lines.size();
        for (std::size_t j = i + 1; j < lines.size(); ++j) {
            std::size_t t = lines[j].find_first_not_of(" \t");
            if (t == std::string::npos) continue;
            if (leading_indent(lines[j]) <= indent) { end = j; break; }
        }
        defs.push_back({std::move(name), static_cast<int>(i) + 1, indent, i + 1, end});
    }
    return defs;
}

const std::set<std::string_view>& python_non_calls() {
    static const std::set<std::string_view> k = {
        "if", "elif", "for", "while", "return", "def", "class", "with", "except",
        "lambda", "in", "not", "and", "or", "is", "yield", "assert", "del",
        "import", "from", "as", "raise", "try", "finally", "pass", "global",
        "nonlocal", "await", "async", "match", "case"};
    return k;
}

void scan_py_calls(const std::vector<std::string>& lines, const std::vector<PyDef>& defs,
                   const std::string& file,
                   std::set<std::tuple<std::string, std::string, std::string>>& out) {
    for (std::size_t li = 0; li < lines.size(); ++li) {
        const std::string& line = lines[li];
        for (std::size_t i = 0; i + 1 < line.size(); ++i) {
            if (ident_start(static_cast<unsigned char>(line[i])) == false) continue;
            if (i > 0 && ident_cont(static_cast<unsigned char>(line[i - 1])) != 0) continue;
            std::size_t j = i;
            while (j < line.size() && ident_cont(static_cast<unsigned char>(line[j])) != 0) ++j;
            std::string word = line.substr(i, j - i);
            std::size_t k = j;
            while (k < line.size() && (line[k] == ' ' || line[k] == '\t')) ++k;
            if (k >= line.size() || line[k] != '(') { i = j - 1; continue; }
            if (in_set(word, python_non_calls())) { i = j - 1; continue; }

            const PyDef* owner = nullptr;
            for (const PyDef& d : defs) {
                if (li < d.begin || li >= d.end) continue;
                if (owner == nullptr || (d.end - d.begin) < (owner->end - owner->begin)) {
                    owner = &d;
                }
            }
            if (owner != nullptr) {
                out.insert({"sym:" + file + "::" + owner->name, word, ""});
            }
            i = j - 1;
        }
    }
}

/* ---------------------------------------------------------------- literals */

struct Literal {
    std::string text;
    int line = 0;
};

// Contents of every string literal in source order. The scanner tracks the
// states that can hide a quote, so a quote inside one of them never flips the
// string state:
//   - character literals: `'"'`, `'\''`, `'\\'`, `'\n'`, `'\x41'`, `'ab'`
//   - comments: line and block (a lone quote there is not a literal)
//   - raw strings: R"delim( ... )delim"
//   - the `'` digit separator in `1'000'000`
// Escape sequences are kept verbatim (line continuations included) and line
// numbers stay exact across multi-line literals.
std::vector<Literal> collect_string_literals(const std::string& src) {
    std::vector<Literal> out;
    const std::size_t n = src.size();
    int line = 1;
    std::size_t i = 0;
    while (i < n) {
        const char c = src[i];
        if (c == '\n') { ++line; ++i; continue; }
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            while (i < n && src[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            i += 2;
            while (i < n && !(src[i] == '*' && i + 1 < n && src[i + 1] == '/')) {
                if (src[i] == '\n') ++line;
                ++i;
            }
            if (i < n) i += 2;
            continue;
        }
        if (c == 'R' && i + 1 < n && src[i + 1] == '"') {
            std::size_t j = i + 2;
            std::string delim;
            while (j < n && src[j] != '(' && src[j] != '"' && src[j] != ')' &&
                   src[j] != '\\' && src[j] != '\n' && delim.size() < 16) {
                delim.push_back(src[j]);
                ++j;
            }
            if (j < n && src[j] == '(') {
                const int start_line = line;
                const std::string close = ")" + delim + "\"";
                ++j;
                std::string lit;
                while (j < n && src.compare(j, close.size(), close) != 0) {
                    if (src[j] == '\n') ++line;
                    lit.push_back(src[j]);
                    ++j;
                }
                if (j < n) j += close.size();
                out.push_back({std::move(lit), start_line});
                i = j;
                continue;
            }
            // Not a well-formed raw string: fall through and treat `R` as text.
        }
        if (c == '\'' &&
            i > 0 && std::isdigit(static_cast<unsigned char>(src[i - 1])) != 0 &&
            i + 1 < n && std::isdigit(static_cast<unsigned char>(src[i + 1])) != 0) {
            ++i; // digit separator, not a character literal
            continue;
        }
        if (c == '\'') {
            ++i;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) {
                    if (src[i + 1] == '\n') ++line;
                    i += 2;
                    continue;
                }
                if (src[i] == '\'') { ++i; break; }
                if (src[i] == '\n') break; // unterminated: outer loop counts it
                ++i;
            }
            continue;
        }
        if (c == '"') {
            const int start_line = line;
            std::string lit;
            ++i;
            while (i < n && src[i] != '"') {
                if (src[i] == '\\' && i + 1 < n) {
                    if (src[i + 1] == '\n') ++line;
                    lit.push_back(src[i]);
                    lit.push_back(src[i + 1]);
                    i += 2;
                    continue;
                }
                if (src[i] == '\n') ++line;
                lit.push_back(src[i]);
                ++i;
            }
            if (i < n) ++i; // closing quote
            out.push_back({std::move(lit), start_line});
            continue;
        }
        ++i;
    }
    return out;
}

/* ---------------------------------------------------------------- entry ids */

std::string main_id(const std::string& file) { return "entry:main:" + file; }
std::string daemon_id(const std::string& flag) { return "entry:daemon:" + flag; }
std::string mcp_id(const std::string& tool) { return "entry:mcp:" + tool; }
std::string abi_id(const std::string& name) { return "entry:abi:" + name; }
std::string py_main_id(const std::string& file) { return "entry:python-main:" + file; }
std::string cs_main_id(const std::string& file) { return "entry:csharp-main:" + file; }

std::string simple_name(const std::string& qualified) {
    const std::size_t p = qualified.rfind("::");
    return p == std::string::npos ? qualified : qualified.substr(p + 2);
}

// `a::b::c` -> {a, b, c}. An empty scope is the empty vector.
std::vector<std::string> split_scope(const std::string& scope) {
    std::vector<std::string> out;
    if (scope.empty()) return out;
    std::size_t i = 0;
    while (i <= scope.size()) {
        const std::size_t p = scope.find("::", i);
        if (p == std::string::npos) {
            out.push_back(scope.substr(i));
            break;
        }
        out.push_back(scope.substr(i, p - i));
        i = p + 2;
    }
    return out;
}

// True when `shorter` names the tail of `longer` component-wise:
// detail is a suffix of cyber::project::detail, cyber::web of cyber::web.
bool is_scope_suffix(const std::string& shorter, const std::string& longer) {
    const std::vector<std::string> a = split_scope(shorter);
    const std::vector<std::string> b = split_scope(longer);
    if (a.empty() || a.size() > b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[a.size() - 1 - i] != b[b.size() - 1 - i]) return false;
    }
    return true;
}

// The class component of a qualified method name: `ns::Foo::bar` -> `Foo`,
// `Foo::~Foo` -> `Foo`. Empty for a free function.
std::string class_of(const std::string& qualified) {
    const std::size_t p = qualified.rfind("::");
    if (p == std::string::npos) return {};
    const std::string prefix = qualified.substr(0, p);
    const std::size_t q = prefix.rfind("::");
    return q == std::string::npos ? prefix : prefix.substr(q + 2);
}

// `class Derived : public Base, ns::Other<T>` -> {Derived: {Base, Other}}.
// Token-level and deliberately approximate: templates are reduced to their
// last name component and access specifiers are ignored.
void scan_inheritance(const std::vector<Token>& t,
                      std::map<std::string, std::set<std::string>>& bases) {
    const std::size_t n = t.size();
    for (std::size_t i = 0; i + 1 < n; ++i) {
        if (t[i].text != "class" && t[i].text != "struct") continue;
        if (i > 0 && t[i - 1].text == "enum") continue;
        std::size_t j = i + 1;
        while (j < n && !is_ident(t[j].text)) ++j;
        if (j >= n) continue;
        const std::string name = t[j].text;

        bool colon = false;
        std::size_t k = j + 1;
        for (; k < n; ++k) {
            if (t[k].text == "{" || t[k].text == ";") break;
            if (t[k].text == ":") { colon = true; ++k; break; }
        }
        if (!colon) continue;

        bool expect_base = true;
        int angle = 0;
        for (; k < n; ++k) {
            const std::string& x = t[k].text;
            if (x == "{") break;
            if (x == "<") { ++angle; continue; }
            if (x == ">") { if (angle > 0) --angle; continue; }
            if (angle > 0) continue;
            if (x == ",") { expect_base = true; continue; }
            if (x == "public" || x == "private" || x == "protected" || x == "virtual") {
                continue;
            }
            if (expect_base && is_ident(x)) {
                std::string base = x;
                std::size_t m = k;
                while (m + 2 < n && t[m + 1].text == "::" && is_ident(t[m + 2].text)) {
                    base = t[m + 2].text;
                    m += 2;
                }
                bases[name].insert(base);
                expect_base = false;
                k = m;
            }
        }
    }
}

// Every namespace path a file declares, including enclosing paths:
// `namespace cyber::project { namespace detail {` ->
// {cyber::project, cyber::project::detail}. An anonymous namespace keeps its
// parent path (it adds no name). Aliases (`namespace fs = ...`) are skipped.
std::set<std::string> scan_namespace_paths(const std::vector<Token>& t) {
    std::set<std::string> out;
    std::vector<std::pair<std::size_t, std::string>> open; // (close index, path)
    for (std::size_t i = 0; i < t.size(); ++i) {
        while (!open.empty() && open.back().first < i) open.pop_back();
        if (t[i].text != "namespace") continue;
        std::size_t b = i + 1;
        if (b < t.size() && t[b].text == "=") continue; // namespace alias
        std::string path;
        while (b < t.size() && t[b].text != "{" && t[b].text != ";" && t[b].text != "(") {
            if (is_ident(t[b].text)) path += (path.empty() ? "" : "::") + t[b].text;
            ++b;
        }
        if (b >= t.size() || t[b].text != "{") continue;
        const std::size_t close = match_delim(t, b, "{", "}");
        if (close == kNpos) continue;
        std::string full = path;
        if (!open.empty() && !open.back().second.empty()) {
            full = path.empty() ? open.back().second : open.back().second + "::" + path;
        }
        if (!full.empty()) out.insert(full);
        open.push_back({close, full});
    }
    return out;
}

} // namespace

/* ============================================================================
 * Entrypoint detection
 * ========================================================================== */

std::vector<EntryPoint> detect_entrypoints(const std::string& repo_root,
                                           const std::vector<std::string>& rel_files) {
    std::vector<EntryPoint> entries;
    std::error_code ec;
    if (!std::filesystem::is_directory(repo_root, ec)) return entries;

    static const std::set<std::string_view> kDaemonFlags = {
        "--pipeline-cycle", "--meta-once", "--meta-daemon", "--daemon", "--once"};

    for (const std::string& rel : rel_files) {
        std::string src;
        if (!read_file(join_path(repo_root, rel), src)) continue;
        const Lang lang = language_of(rel);

        if (lang == Lang::Python) {
            const std::vector<std::string> raw_lines = split_lines(src);
            for (std::size_t i = 0; i < raw_lines.size(); ++i) {
                std::size_t p = raw_lines[i].find_first_not_of(" \t");
                if (p == std::string::npos) continue;
                if (raw_lines[i][p] == '#') continue;
                if (raw_lines[i].find("if __name__", p) == p &&
                    raw_lines[i].find("__main__") != std::string::npos) {
                    entries.push_back({py_main_id(rel), "__main__", rel,
                                       static_cast<int>(i) + 1, EntryKind::PythonMain});
                }
            }
            continue;
        }

        const std::string cleaned = strip_source(src, false);
        const std::vector<Token> toks = tokenize(cleaned);
        const std::vector<Def> defs = scan_defs_for(lang, toks);

        for (const Def& d : defs) {
            const std::string base = simple_name(d.name);
            if (lang == Lang::CSharp) {
                if (base == "Main") {
                    entries.push_back({cs_main_id(rel), d.name, rel, d.line,
                                       EntryKind::CSharpMain});
                }
            } else if (base == "main") {
                entries.push_back({main_id(rel), d.name, rel, d.line, EntryKind::Main});
            }
        }

        if (path_ends_with(rel, "src/surfaces/cyberd.cpp")) {
            for (const Literal& lit : collect_string_literals(src)) {
                if (kDaemonFlags.count(lit.text) != 0) {
                    entries.push_back({daemon_id(lit.text), lit.text, rel, lit.line,
                                       EntryKind::DaemonMode});
                }
            }
        }

        if (path_ends_with(rel, "src/surfaces/cyber_mcp.cpp")) {
            for (const Literal& lit : collect_string_literals(src)) {
                if (lit.text.rfind("harness_", 0) == 0) {
                    entries.push_back({mcp_id(lit.text), lit.text, rel, lit.line,
                                       EntryKind::McpTool});
                }
            }
        }

        // Library ABI exports: every definition inside an `extern "C"` block is
        // a shipped entrypoint (the .so is consumed by P/Invoke callers that
        // have no C++ call site in this tree). harness_abi.cpp additionally
        // exports cyber_* names outside an explicit extern block.
        {
            std::vector<std::pair<std::size_t, std::size_t>> extern_regions;
            for (std::size_t i = 0; i + 1 < toks.size(); ++i) {
                if (toks[i].text == "extern" && toks[i + 1].text == "{") {
                    const std::size_t close = match_delim(toks, i + 1, "{", "}");
                    if (close != kNpos) extern_regions.push_back({i + 1, close});
                }
            }
            const bool abi_surface = path_ends_with(rel, "src/surfaces/harness_abi.cpp");
            for (const Def& d : defs) {
                bool in_extern = false;
                for (const auto& [lo, hi] : extern_regions) {
                    if (d.name_index > lo && d.name_index < hi) { in_extern = true; break; }
                }
                if (in_extern || (abi_surface && simple_name(d.name).rfind("cyber_", 0) == 0)) {
                    entries.push_back({abi_id(d.name), d.name, rel, d.line,
                                       EntryKind::AbiExport});
                }
            }
        }
    }

    std::sort(entries.begin(), entries.end(), [](const EntryPoint& a, const EntryPoint& b) {
        if (a.file != b.file) return a.file < b.file;
        if (a.line != b.line) return a.line < b.line;
        return a.id < b.id;
    });
    // Deduplicate by id while keeping the first occurrence in sorted order.
    std::set<std::string> seen_ids;
    entries.erase(std::remove_if(entries.begin(), entries.end(),
                                 [&](const EntryPoint& e) {
                                     return !seen_ids.insert(e.id).second;
                                 }),
                  entries.end());
    return entries;
}

/* ============================================================================
 * Call graph + reachability
 * ========================================================================== */

bool extract_call_graph(const std::string& repo_root,
                        const std::vector<std::string>& rel_files,
                        MacroArchGraph& out,
                        FlowStats* stats,
                        std::string* err) {
    FlowStats local;
    FlowStats* st = stats != nullptr ? stats : &local;
    *st = FlowStats{};
    if (err != nullptr) err->clear();

    std::error_code ec;
    if (!std::filesystem::is_directory(repo_root, ec)) {
        st->nodata_reason = "NODATA:repo-unavailable";
        if (err != nullptr) *err = st->nodata_reason;
        return false;
    }

    struct Func {
        std::string file;
        std::string name;
        std::string id;
        int line = 0;
    };
    std::vector<Func> funcs;
    std::set<std::pair<std::string, std::string>> seen_funcs; // (file, name)
    std::set<std::string> files_read;

    // Raw call sites, distinct: (caller id, callee text, receiver class).
    // The receiver class is non-empty only for `obj.method()` / `p->method()`
    // where the local declaration makes the type inferable.
    std::set<std::tuple<std::string, std::string, std::string>> raw_calls;

    // Simple class name -> directly declared base classes, from
    // `class X : public Y` in any scanned file.
    std::map<std::string, std::set<std::string>> class_bases;

    // Pre-pass: collect every type name that is a class/struct or the scope of
    // a method definition. Receiver-type inference in the main pass needs the
    // complete set (headers may sort after the .cpp that uses them).
    std::set<std::string> class_names;
    // Root components of every namespace declared in the tree (`namespace
    // cyber::capability {` -> "cyber"). A qualified call whose root is one of
    // these is a call into a namespace-local free function; the definition's
    // name carries no namespace, so exact matching alone cannot see the edge.
    std::set<std::string> namespace_roots;
    // Every namespace path declared by a file. A qualified call is matched
    // against the namespace path of the file that defines the candidate, so
    // `cyber::research::run` prefers research_phase.cpp over an unrelated
    // `run` in another file, and `detail::portfolio_open` resolves to
    // cyber::project::detail even though the definition is unqualified.
    std::map<std::string, std::set<std::string>> file_namespaces;
    for (const std::string& rel : rel_files) {
        std::string src;
        if (!read_file(join_path(repo_root, rel), src)) continue;
        if (language_of(rel) == Lang::Python) continue;
        const std::vector<Token> toks = tokenize(strip_source(src, false));
        for (const Def& d : scan_defs_for(language_of(rel), toks)) {
            const std::string cls = class_of(d.name);
            if (!cls.empty()) class_names.insert(cls);
        }
        file_namespaces[rel] = scan_namespace_paths(toks);
        for (std::size_t k = 0; k + 1 < toks.size(); ++k) {
            if ((toks[k].text == "class" || toks[k].text == "struct") &&
                is_ident(toks[k + 1].text)) {
                class_names.insert(toks[k + 1].text);
            }
            // `namespace fs = std::filesystem;` is an alias, not a namespace
            // declaration, so it must not whitelist `fs::` as repo-local.
            if (toks[k].text == "namespace" && toks[k + 1].text != "=" &&
                is_ident(toks[k + 1].text)) {
                namespace_roots.insert(toks[k + 1].text);
            }
        }
    }

    const std::vector<EntryPoint> entries = detect_entrypoints(repo_root, rel_files);

    for (const std::string& rel : rel_files) {
        std::string src;
        if (!read_file(join_path(repo_root, rel), src)) continue;
        files_read.insert(rel);
        const Lang lang = language_of(rel);

        if (lang == Lang::Python) {
            const std::string cleaned = strip_source(src, true);
            const std::vector<std::string> lines = split_lines(cleaned);
            const std::vector<PyDef> defs = scan_py_defs(lines);
            for (const PyDef& d : defs) {
                if (seen_funcs.insert({rel, d.name}).second) {
                    funcs.push_back({rel, d.name, "sym:" + rel + "::" + d.name, d.line});
                }
            }
            scan_py_calls(lines, defs, rel, raw_calls);
            continue;
        }

        const std::string cleaned = strip_source(src, false);
        const std::vector<Token> toks = tokenize(cleaned);
        const std::vector<Def> defs = scan_defs_for(lang, toks);
        for (const Def& d : defs) {
            if (seen_funcs.insert({rel, d.name}).second) {
                funcs.push_back({rel, d.name, "sym:" + rel + "::" + d.name, d.line});
            }
        }

        scan_inheritance(toks, class_bases);

        auto owner_of = [&](std::size_t k) -> const Def* {
            const Def* owner = nullptr;
            for (const Def& d : defs) {
                if (k <= d.open || k >= d.close) continue;
                if (owner == nullptr || d.open > owner->open) owner = &d;
            }
            return owner;
        };
        auto owner_index = [&](const Def* d) -> std::size_t {
            for (std::size_t i = 0; i < defs.size(); ++i) {
                if (&defs[i] == d) return i;
            }
            return kNpos;
        };

        // Local/parameter declarations: variable -> class type. Also records
        // direct (non-pointer) class-typed locals as constructor call sites.
        std::map<std::pair<std::size_t, std::string>, std::string> var_type;
        std::set<std::pair<std::size_t, std::string>> ctor_decls; // (def, class)
        for (std::size_t di = 0; di < defs.size(); ++di) {
            const Def& d = defs[di];
            for (std::size_t k = d.name_index; k < d.close && k < toks.size(); ++k) {
                if (!is_ident(toks[k].text)) continue;
                if (class_names.count(toks[k].text) == 0) continue;
                // `storage::PcsrGraph p;`: the last component of a qualified
                // name is the type. A component followed by `::` is a
                // namespace/outer class, not the type itself, so it is skipped.
                if (k + 1 < toks.size() && toks[k + 1].text == "::") continue;
                std::size_t j = k + 1;
                bool pointer = false;
                while (j < toks.size() &&
                       (toks[j].text == "*" || toks[j].text == "&" || toks[j].text == "&&")) {
                    pointer = true;
                    ++j;
                }
                if (j >= toks.size() || !is_ident(toks[j].text)) continue;
                const std::string var = toks[j].text;
                const std::string next = j + 1 < toks.size() ? toks[j + 1].text : "";
                if (!(next == ";" || next == "=" || next == "," || next == ")" ||
                      next == "(" || next == "{" || next == "[" || next == ":" ||
                      next == "->")) {
                    continue;
                }
                var_type[{di, var}] = toks[k].text;
                if (!pointer && (next == ";" || next == "=" || next == "(")) {
                    ctor_decls.insert({di, toks[k].text});
                }
            }
            // `auto x = Class(...)` infers the receiver type too.
            for (std::size_t k = d.name_index; k + 4 < d.close; ++k) {
                if (toks[k].text != "auto" || !is_ident(toks[k + 1].text) ||
                    toks[k + 2].text != "=" || class_names.count(toks[k + 3].text) == 0 ||
                    toks[k + 4].text != "(") {
                    continue;
                }
                var_type[{di, toks[k + 1].text}] = toks[k + 3].text;
            }
            // Smart-pointer / optional wrappers: for `unique_ptr<Foo> p;`,
            // `p->m()` is a Foo call. Only a single (optionally qualified)
            // template argument is accepted; `vector<Foo>` and friends are
            // not wrappers, so their element type is never attributed.
            for (std::size_t k = d.name_index; k + 3 < d.close; ++k) {
                if (!in_set(toks[k].text, wrapper_types()) || toks[k + 1].text != "<") {
                    continue;
                }
                const std::size_t close = match_angle(toks, k + 1);
                if (close == kNpos) continue;
                std::size_t var = close + 1;
                while (var < toks.size() &&
                       (toks[var].text == "*" || toks[var].text == "&" ||
                        toks[var].text == "&&")) {
                    ++var;
                }
                if (var >= toks.size() || !is_ident(toks[var].text)) continue;
                std::string inner;
                bool single_name = true;
                for (std::size_t m = k + 2; m < close; ++m) {
                    if (is_ident(toks[m].text)) {
                        inner = toks[m].text;
                    } else if (toks[m].text != "::") {
                        single_name = false;
                        break;
                    }
                }
                if (!single_name || inner.empty() || class_names.count(inner) == 0) continue;
                var_type[{di, toks[var].text}] = inner;
            }
            // `make_unique<Class>(...)` / `make_shared<Class>(...)` constructs
            // Class, exactly like `Class x(...)` does.
            for (std::size_t k = d.name_index; k + 2 < d.close; ++k) {
                if (toks[k].text != "make_unique" && toks[k].text != "make_shared") continue;
                if (toks[k + 1].text != "<") continue;
                const std::size_t close = match_angle(toks, k + 1);
                if (close == kNpos) continue;
                std::string inner;
                bool single_name = true;
                for (std::size_t m = k + 2; m < close; ++m) {
                    if (is_ident(toks[m].text)) {
                        inner = toks[m].text;
                    } else if (toks[m].text != "::") {
                        single_name = false;
                        break;
                    }
                }
                if (single_name && !inner.empty() && class_names.count(inner) != 0) {
                    ctor_decls.insert({di, inner});
                }
            }
        }

        // Class members: `Type member_;` at class-body depth 1. This lets
        // `member_.method()` / `this->member_.method()` infer a receiver type
        // even though the member is declared outside any method body.
        std::map<std::pair<std::string, std::string>, std::string> member_type;
        for (std::size_t k = 0; k + 1 < toks.size(); ++k) {
            if (toks[k].text != "class" && toks[k].text != "struct") continue;
            if (k > 0 && toks[k - 1].text == "enum") continue;
            if (!is_ident(toks[k + 1].text)) continue;
            const std::string cname = toks[k + 1].text;
            std::size_t b = k + 2;
            while (b < toks.size() && toks[b].text != "{" && toks[b].text != ";") ++b;
            if (b >= toks.size() || toks[b].text != "{") continue;
            const std::size_t e = match_delim(toks, b, "{", "}");
            if (e == kNpos) continue;
            int depth = 1;
            for (std::size_t m = b + 1; m < e; ++m) {
                if (toks[m].text == "{") { ++depth; continue; }
                if (toks[m].text == "}") { --depth; continue; }
                if (depth != 1) continue;
                if (!is_ident(toks[m].text) || class_names.count(toks[m].text) == 0) continue;
                // Same qualified-name rule as locals: `storage::PcsrGraph x;`
                // names PcsrGraph; a component followed by `::` is a scope.
                if (m + 1 < toks.size() && toks[m + 1].text == "::") continue;
                std::size_t j = m + 1;
                while (j < toks.size() &&
                       (toks[j].text == "*" || toks[j].text == "&" || toks[j].text == "&&")) {
                    ++j;
                }
                if (j >= toks.size() || !is_ident(toks[j].text)) continue;
                const std::string next = j + 1 < toks.size() ? toks[j + 1].text : "";
                if (!(next == ";" || next == "=" || next == "{" || next == "[" ||
                      next == "(")) {
                    continue;
                }
                member_type[{cname, toks[j].text}] = toks[m].text;
            }
        }

        // Registered callback tables: `T ops[] = {&a, &b};` and
        // `std::function<void()> t[] = {a, b};`. The table variable is keyed by
        // its owning function (kNpos at namespace scope); a later mention of
        // the variable inside a function makes every registered target a
        // may-call of that function (`for (auto& op : ops) op.fn();`,
        // `jobs[i].fn(...)`). Only callable tables are followed: an explicit
        // `&fn` entry, or bare names when the element type names
        // `std::function`.
        std::map<std::pair<std::size_t, std::string>, std::set<std::string>> table_targets;
        for (std::size_t k = 1; k + 1 < toks.size(); ++k) {
            if (toks[k].text != "=" || toks[k + 1].text != "{") continue;
            std::size_t var = kNpos;
            if (is_ident(toks[k - 1].text)) {
                var = k - 1;
            } else if (toks[k - 1].text == "]") {
                int depth = 0;
                std::size_t q = k - 1;
                for (;; --q) {
                    if (toks[q].text == "]") {
                        ++depth;
                    } else if (toks[q].text == "[") {
                        if (--depth == 0) break;
                    }
                    if (q == 0) break;
                }
                if (q >= 1 && is_ident(toks[q - 1].text)) var = q - 1;
            }
            if (var == kNpos) continue;
            const std::size_t close = match_delim(toks, k + 1, "{", "}");
            if (close == kNpos) continue;
            bool function_typed = false;
            for (std::size_t s = k; s > 0 && toks[s - 1].text != ";" &&
                                    toks[s - 1].text != "{" && toks[s - 1].text != "}";
                 --s) {
                if (toks[s - 1].text == "function") { function_typed = true; break; }
            }
            std::set<std::string> targets;
            for (std::size_t m = k + 2; m < close; ++m) {
                if (toks[m].text == "&" && m + 1 < close && is_ident(toks[m + 1].text)) {
                    // `&handler` or `&Class::method`: keep the full chain.
                    std::string target = toks[m + 1].text;
                    std::size_t q = m + 1;
                    while (q + 2 < close && toks[q + 1].text == "::" &&
                           is_ident(toks[q + 2].text)) {
                        target += "::" + toks[q + 2].text;
                        q += 2;
                    }
                    targets.insert(target);
                } else if (function_typed && is_ident(toks[m].text) &&
                           (toks[m - 1].text == "{" || toks[m - 1].text == ",") &&
                           (toks[m + 1].text == "," || toks[m + 1].text == "}")) {
                    targets.insert(toks[m].text);
                }
            }
            if (targets.empty()) continue;
            const Def* owner = owner_of(k);
            const std::size_t di = owner == nullptr ? kNpos : owner_index(owner);
            std::set<std::string>& slot = table_targets[{di, toks[var].text}];
            slot.insert(targets.begin(), targets.end());
        }

        // Function-valued variables: `auto cb = handler;`,
        // `std::function<...> cb = handler;`, `p = &handler;` and lambdas
        // assigned to a named variable (`auto f = [&]{ ... };`). Invoking the
        // variable later is then an edge to every callee it can hold.
        std::map<std::pair<std::size_t, std::string>, std::set<std::string>> var_callees;
        // Class-scoped function-valued members: assigned in a constructor,
        // invoked from a different method of the same class.
        std::map<std::pair<std::string, std::string>, std::set<std::string>> member_callees;
        for (std::size_t k = 0; k + 2 < toks.size(); ++k) {
            if (!is_ident(toks[k].text) || toks[k + 1].text != "=") continue;
            const Def* owner = owner_of(k);
            if (owner == nullptr) continue;
            const std::size_t di = owner_index(owner);
            const std::string owner_class = class_of(owner->name);
            const std::size_t rhs = k + 2;
            std::set<std::string> targets;
            // `fn = handler;`, `fn = &handler;`, `fn = Foo::bar;` and
            // `fn = &Foo::bar;` all bind a callable to the variable. The full
            // qualified chain is kept so resolution can prefer the exact
            // method over an ambiguous simple name.
            std::size_t t = rhs;
            if (t < toks.size() && toks[t].text == "&") ++t;
            std::string bound;
            if (t < toks.size() && is_ident(toks[t].text)) {
                bound = toks[t].text;
                ++t;
                while (t + 1 < toks.size() && toks[t].text == "::" &&
                       is_ident(toks[t + 1].text)) {
                    bound += "::" + toks[t + 1].text;
                    t += 2;
                }
            }
            if (!bound.empty() && (t >= toks.size() || toks[t].text != "(")) {
                targets.insert(bound);
            } else if (toks[rhs].text == "[") {
                const std::size_t close_bracket = match_delim(toks, rhs, "[", "]");
                if (close_bracket != kNpos) {
                    std::size_t p = close_bracket + 1;
                    if (p < toks.size() && toks[p].text == "(") {
                        const std::size_t cp = match_delim(toks, p, "(", ")");
                        if (cp != kNpos) p = cp + 1;
                    }
                    while (p < toks.size() && toks[p].text != "{" && toks[p].text != ";") {
                        ++p;
                    }
                    if (p < toks.size() && toks[p].text == "{") {
                        const std::size_t cb = match_delim(toks, p, "{", "}");
                        if (cb != kNpos) {
                            for (std::size_t m = p + 1; m + 1 < cb; ++m) {
                                if (is_ident(toks[m].text) && toks[m + 1].text == "(" &&
                                    !in_set(toks[m].text, non_call_words())) {
                                    targets.insert(toks[m].text);
                                }
                            }
                        }
                    }
                }
            }
            for (const std::string& target : targets) {
                var_callees[{di, toks[k].text}].insert(target);
                if (!owner_class.empty() &&
                    member_type.count({owner_class, toks[k].text}) != 0) {
                    member_callees[{owner_class, toks[k].text}].insert(target);
                }
            }
        }

        for (const auto& [di, cls] : ctor_decls) {
            if (di == kNpos || di >= defs.size()) continue;
            raw_calls.insert({"sym:" + rel + "::" + defs[di].name, cls, ""});
        }

        // Calls inside a definition body, attributed to the innermost body.
        for (std::size_t k = 0; k + 1 < toks.size(); ++k) {
            if (!is_ident(toks[k].text)) continue;
            // `foo(...)` or `foo<T>(...)`: a template argument list between
            // the name and the call parens is still a call.
            std::size_t call_paren = k + 1;
            if (toks[k + 1].text == "<") {
                const std::size_t close_angle = match_angle(toks, k + 1);
                if (close_angle == kNpos || close_angle + 1 >= toks.size() ||
                    toks[close_angle + 1].text != "(") {
                    continue;
                }
                call_paren = close_angle + 1;
            } else if (toks[k + 1].text != "(") {
                continue;
            }
            if (in_set(toks[k].text, non_call_words())) continue;

            const Def* owner = owner_of(k);
            if (owner == nullptr) continue;
            const std::size_t di = owner_index(owner);
            const std::string owner_class = class_of(owner->name);

            std::string callee = toks[k].text;
            std::string recv_type;
            if (k >= 2 && (toks[k - 1].text == "." || toks[k - 1].text == "->")) {
                const std::string& recv = toks[k - 2].text;
                if (recv == "this") {
                    recv_type = owner_class;
                } else {
                    const auto it = var_type.find({di, recv});
                    if (it != var_type.end()) recv_type = it->second;
                    if (recv_type.empty() && !owner_class.empty()) {
                        const auto mit = member_type.find({owner_class, recv});
                        if (mit != member_type.end()) recv_type = mit->second;
                    }
                }
                if (!recv_type.empty()) callee = recv_type + "::" + toks[k].text;
            } else if (k >= 1 && toks[k - 1].text == "~") {
                callee = "~" + toks[k].text; // destructor; class scope resolved later
            } else {
                std::size_t q = k;
                while (q >= 2 && toks[q - 1].text == "::" && is_ident(toks[q - 2].text)) {
                    callee = toks[q - 2].text + "::" + callee;
                    q -= 2;
                }
            }
            raw_calls.insert({"sym:" + rel + "::" + owner->name, callee, recv_type});

            // Callback registration: a bare function name passed as an
            // argument (`register(handler)`, `std::sort(..., cmp)`) is a call
            // edge even though it is not followed by `(`. Only single-token
            // arguments that are not local/member variables are candidates;
            // resolution still has to find a matching function.
            const std::size_t close_paren = match_delim(toks, call_paren, "(", ")");
            if (close_paren != kNpos) {
                std::size_t a = call_paren + 1;
                while (a < close_paren) {
                    std::size_t b = a;
                    int depth = 0;
                    for (; b < close_paren; ++b) {
                        const std::string& x = toks[b].text;
                        if (x == "(" || x == "[" || x == "{") {
                            ++depth;
                        } else if (x == ")" || x == "]" || x == "}") {
                            if (depth > 0) --depth;
                        } else if (x == "," && depth == 0) {
                            break;
                        }
                    }
                    std::size_t t0 = a;
                    if (t0 < b && toks[t0].text == "&") ++t0;
                    if (t0 + 1 == b && is_ident(toks[t0].text)) {
                        const std::string& cand = toks[t0].text;
                        const bool is_local = var_type.count({di, cand}) != 0;
                        const bool is_member =
                            !owner_class.empty() && member_type.count({owner_class, cand}) != 0;
                        if (!is_local && !is_member && class_names.count(cand) == 0) {
                            raw_calls.insert({"sym:" + rel + "::" + owner->name, cand, ""});
                        }
                    } else {
                        // `&Foo::method` (std::thread, std::bind, std::function
                        // assignment, ...): a qualified chain whose last
                        // component is a method of the leading class.
                        std::size_t t1 = t0;
                        std::string scope;
                        while (t1 + 2 < b && is_ident(toks[t1].text) &&
                               toks[t1 + 1].text == "::" && is_ident(toks[t1 + 2].text)) {
                            scope = toks[t1].text;
                            t1 += 2;
                        }
                        if (!scope.empty() && t1 + 1 == b && is_ident(toks[t1].text)) {
                            raw_calls.insert({"sym:" + rel + "::" + owner->name,
                                              scope + "::" + toks[t1].text, scope});
                        }
                    }
                    a = b + 1;
                }
            }

            // Invoking a function-valued variable / named lambda.
            if (recv_type.empty()) {
                const auto it = var_callees.find({di, toks[k].text});
                if (it != var_callees.end()) {
                    for (const std::string& target : it->second) {
                        raw_calls.insert({"sym:" + rel + "::" + owner->name, target, ""});
                    }
                }
                if (!owner_class.empty()) {
                    const auto mit = member_callees.find({owner_class, toks[k].text});
                    if (mit != member_callees.end()) {
                        for (const std::string& target : mit->second) {
                            raw_calls.insert({"sym:" + rel + "::" + owner->name, target, ""});
                        }
                    }
                }
            }
        }

        // Any mention of a callback table (its declaration, a range-for, an
        // index) makes every registered entry a may-call of the mentioning
        // function. Local tables are keyed by owner; a namespace-scope table
        // is visible to every function in the file.
        for (std::size_t k = 0; k < toks.size(); ++k) {
            if (!is_ident(toks[k].text)) continue;
            const Def* owner = owner_of(k);
            if (owner == nullptr) continue;
            const std::size_t di = owner_index(owner);
            for (const std::size_t key_di : {di, kNpos}) {
                const auto tit = table_targets.find({key_di, toks[k].text});
                if (tit == table_targets.end()) continue;
                for (const std::string& target : tit->second) {
                    raw_calls.insert({"sym:" + rel + "::" + owner->name, target, ""});
                }
            }
        }
    }

    // --- name resolution ---------------------------------------------------
    // Ordered, documented heuristics (first hit wins for the *base* target,
    // then virtual dispatch widens the target set):
    //   1. receiver class: `obj.m()`/`p->m()` with an inferred local type ->
    //      m in that class and every class derived from it;
    //   2. caller class: an unqualified `m()` inside `C::f` prefers `C::m`;
    //   3. exact qualified name (unique);
    //   4. unique qualified suffix (the original name-only rule);
    //   5. virtual dispatch: a resolved `Base::m` also reaches `Derived::m`.
    std::map<std::string, std::vector<std::size_t>> by_full;
    std::map<std::string, std::vector<std::size_t>> by_simple;
    std::map<std::string, std::vector<std::size_t>> by_class_method; // "C::m" -> defs
    std::map<std::string, std::size_t> index_of_id;
    for (std::size_t i = 0; i < funcs.size(); ++i) {
        by_full[funcs[i].name].push_back(i);
        by_simple[simple_name(funcs[i].name)].push_back(i);
        index_of_id[funcs[i].id] = i;
        const std::string cls = class_of(funcs[i].name);
        if (!cls.empty()) {
            by_class_method[cls + "::" + simple_name(funcs[i].name)].push_back(i);
        }
    }

    // Transitive reverse inheritance: derived[C] = C and every class that
    // (transitively) derives from C.
    std::map<std::string, std::set<std::string>> derived;
    for (const auto& [cls, bases] : class_bases) {
        (void)bases;
        std::set<std::string> seen;
        std::vector<std::string> queue{cls};
        for (std::size_t q = 0; q < queue.size(); ++q) {
            const std::string cur = queue[q];
            if (!seen.insert(cur).second) continue;
            derived[cur].insert(cls);
            const auto it = class_bases.find(cur);
            if (it != class_bases.end()) {
                for (const std::string& b : it->second) queue.push_back(b);
            }
        }
        derived[cls].insert(cls);
    }
    auto classes_for = [&](const std::string& cls) {
        std::vector<std::string> out;
        const auto it = derived.find(cls);
        if (it != derived.end()) out.assign(it->second.begin(), it->second.end());
        if (std::find(out.begin(), out.end(), cls) == out.end()) out.push_back(cls);
        std::sort(out.begin(), out.end());
        return out;
    };

    // Does `file` declare a namespace path whose tail is `scope`? This is how
    // an unqualified definition is credited to a namespace-qualified call.
    auto file_has_scope = [&](const std::string& file, const std::string& scope) {
        if (scope.empty()) return false;
        const auto it = file_namespaces.find(file);
        if (it == file_namespaces.end()) return false;
        for (const std::string& ns : it->second) {
            if (is_scope_suffix(scope, ns)) return true;
        }
        return false;
    };

    auto resolve = [&](const std::string& raw, const std::string& recv_type,
                       const std::string& caller) -> std::set<std::string> {
        std::set<std::string> ids;
        const std::string method = simple_name(raw);
        auto add_class = [&](const std::string& cls) {
            const auto it = by_class_method.find(cls + "::" + method);
            if (it == by_class_method.end()) return;
            for (std::size_t idx : it->second) ids.insert(funcs[idx].id);
        };
        if (!recv_type.empty()) {
            for (const std::string& cls : classes_for(recv_type)) add_class(cls);
        }
        if (ids.empty() && raw.find("::") == std::string::npos) {
            const auto cit = index_of_id.find(caller);
            if (cit != index_of_id.end()) {
                const std::string cls = class_of(funcs[cit->second].name);
                if (!cls.empty()) add_class(cls);
            }
        }
        if (ids.empty()) {
            const auto it = by_full.find(raw);
            if (it != by_full.end() && it->second.size() == 1) {
                ids.insert(funcs[it->second.front()].id);
            }
        }
        // `ns::Class(...)` / `Class(...)`: the call names a type, so it is the
        // constructor even though the definition is spelled `Class::Class`.
        if (ids.empty() && class_names.count(method) != 0) {
            const auto it = by_class_method.find(method + "::" + method);
            if (it != by_class_method.end()) {
                for (std::size_t idx : it->second) ids.insert(funcs[idx].id);
            }
        }
        // A call spelled `Derived::m` where only `Base::m` is defined still
        // targets the base method (and virtual dispatch then widens it).
        if (ids.empty() && raw.find("::") != std::string::npos) {
            const std::string cls = class_of(raw);
            if (!cls.empty()) {
                for (const auto& [ancestor, descendants] : derived) {
                    if (ancestor == cls || descendants.count(cls) == 0) continue;
                    add_class(ancestor);
                }
            }
        }
        if (ids.empty()) {
            const auto it = by_simple.find(method);
            if (it != by_simple.end()) {
                // `cyber::capability::build_default_registry()` calls the free
                // function `build_default_registry`: the call is namespace
                // qualified, the definition's name is not. That reverse
                // suffix is accepted when the call is repo-local: its root is
                // a declared namespace, the component before the method is a
                // known class (`ProjectRegistry::attach_portfolio` for an
                // inline method), or the definition's file declares a matching
                // namespace path (`detail::portfolio_open`). Never `std::`.
                const bool qualified = raw.find("::") != std::string::npos;
                const std::string qualifier =
                    qualified ? raw.substr(0, raw.rfind("::")) : std::string();
                const std::string root =
                    qualified ? raw.substr(0, raw.find("::")) : std::string();
                const std::size_t last_sep = qualifier.rfind("::");
                const std::string prefix_last =
                    last_sep == std::string::npos ? qualifier : qualifier.substr(last_sep + 2);
                std::vector<std::size_t> hits;
                for (std::size_t idx : it->second) {
                    const std::string& full = funcs[idx].name;
                    bool suffix_ok = full == raw;
                    if (!suffix_ok && full.size() > raw.size() + 2 &&
                        full.compare(full.size() - raw.size() - 2, raw.size() + 2,
                                     "::" + raw) == 0) {
                        suffix_ok = true;
                    }
                    if (!suffix_ok && qualified && raw.size() > full.size() + 2 &&
                        raw.compare(raw.size() - full.size() - 2, full.size() + 2,
                                    "::" + full) == 0) {
                        suffix_ok = namespace_roots.count(root) != 0 ||
                                    class_names.count(prefix_last) != 0 ||
                                    file_has_scope(funcs[idx].file, qualifier);
                    }
                    if (suffix_ok) hits.push_back(idx);
                }
                if (hits.size() == 1) {
                    ids.insert(funcs[hits.front()].id);
                } else if (hits.size() > 1) {
                    // Ambiguous by name: a qualified call belongs to the file
                    // whose declared namespace path matches the qualifier.
                    // Otherwise prefer a definition in the caller's own file,
                    // but only when that leaves exactly one.
                    std::vector<std::size_t> scoped;
                    if (qualified) {
                        for (std::size_t idx : hits) {
                            if (file_has_scope(funcs[idx].file, qualifier)) {
                                scoped.push_back(idx);
                            }
                        }
                    }
                    const std::vector<std::size_t>& pool = scoped.size() > 1 ? scoped : hits;
                    if (scoped.size() == 1) {
                        ids.insert(funcs[scoped.front()].id);
                    } else {
                        const auto cit = index_of_id.find(caller);
                        if (cit != index_of_id.end()) {
                            const std::string& file = funcs[cit->second].file;
                            std::vector<std::size_t> same;
                            for (std::size_t idx : pool) {
                                if (funcs[idx].file == file) same.push_back(idx);
                            }
                            if (same.size() == 1) ids.insert(funcs[same.front()].id);
                        }
                    }
                }
            }
        }
        // Virtual dispatch: widen every resolved method to its overrides.
        std::set<std::string> expanded = ids;
        for (const std::string& id : ids) {
            const auto iit = index_of_id.find(id);
            if (iit == index_of_id.end()) continue;
            const std::string cls = class_of(funcs[iit->second].name);
            if (cls.empty()) continue;
            for (const std::string& d : classes_for(cls)) {
                const auto it = by_class_method.find(d + "::" + method);
                if (it == by_class_method.end()) continue;
                for (std::size_t idx : it->second) expanded.insert(funcs[idx].id);
            }
        }
        return expanded;
    };

    std::set<std::pair<std::string, std::string>> call_edges; // (from id, to id)
    std::size_t resolved = 0;
    for (const auto& [caller, callee, recv] : raw_calls) {
        const std::set<std::string> targets = resolve(callee, recv, caller);
        if (targets.empty()) continue;
        ++resolved;
        for (const std::string& target : targets) {
            if (caller != target) call_edges.insert({caller, target});
        }
    }

    // --- entry -> function edges -------------------------------------------
    std::set<std::pair<std::string, std::string>> entry_edges; // (entry id, func id)
    auto funcs_in_file = [&](const std::string& file) {
        std::vector<std::string> ids;
        for (const Func& f : funcs) {
            if (f.file == file) ids.push_back(f.id);
        }
        return ids;
    };
    auto find_in_file = [&](const std::string& file, const std::string& base)
        -> std::optional<std::string> {
        for (const Func& f : funcs) {
            if (f.file == file && simple_name(f.name) == base) return f.id;
        }
        return std::nullopt;
    };

    for (const EntryPoint& e : entries) {
        switch (e.kind) {
            case EntryKind::Main: {
                const auto t = find_in_file(e.file, "main");
                if (t.has_value()) entry_edges.insert({e.id, *t});
                break;
            }
            case EntryKind::CSharpMain: {
                const auto t = find_in_file(e.file, "Main");
                if (t.has_value()) entry_edges.insert({e.id, *t});
                break;
            }
            case EntryKind::DaemonMode: {
                const auto t = find_in_file(e.file, "main");
                if (t.has_value()) entry_edges.insert({e.id, *t});
                break;
            }
            case EntryKind::McpTool: {
                const auto t = find_in_file(e.file, "main");
                if (t.has_value()) entry_edges.insert({e.id, *t});
                break;
            }
            case EntryKind::AbiExport: {
                const auto t = find_in_file(e.file, simple_name(e.name));
                if (t.has_value()) entry_edges.insert({e.id, *t});
                break;
            }
            case EntryKind::PythonMain: {
                const auto main = find_in_file(e.file, "main");
                if (main.has_value()) {
                    entry_edges.insert({e.id, *main});
                } else {
                    for (const std::string& id : funcs_in_file(e.file)) {
                        entry_edges.insert({e.id, id});
                    }
                }
                break;
            }
            case EntryKind::CliCommand:
            case EntryKind::Unknown: {
                const auto t = find_in_file(e.file, "main");
                if (t.has_value()) entry_edges.insert({e.id, *t});
                break;
            }
        }
    }

    // --- reachability BFS ---------------------------------------------------
    std::map<std::string, std::vector<std::string>> adj;
    for (const auto& [from, to] : entry_edges) adj[from].push_back(to);
    for (const auto& [from, to] : call_edges) adj[from].push_back(to);

    std::set<std::string> visited;
    std::set<std::string> reached_funcs;
    std::vector<std::string> queue;
    for (const EntryPoint& e : entries) {
        if (visited.insert(e.id).second) queue.push_back(e.id);
    }
    std::set<std::string> func_ids;
    for (const Func& f : funcs) func_ids.insert(f.id);
    for (std::size_t q = 0; q < queue.size(); ++q) {
        const std::string cur = queue[q];
        const auto it = adj.find(cur);
        if (it == adj.end()) continue;
        for (const std::string& next : it->second) {
            if (!visited.insert(next).second) continue;
            if (func_ids.count(next) != 0) reached_funcs.insert(next);
            queue.push_back(next);
        }
    }

    // --- materialize the graph ---------------------------------------------
    std::string graph_err;
    for (const std::string& file : files_read) {
        Node n;
        n.id = "file:" + file;
        n.name = file;
        n.kind = NodeKind::SourceUnit;
        n.evidence = EvidenceState::Observed;
        n.attrs["path"] = file;
        if (!out.add_node(std::move(n), &graph_err)) {
            if (err != nullptr) *err = graph_err;
            return false;
        }
    }
    for (const Func& f : funcs) {
        Node n;
        n.id = f.id;
        n.name = f.name;
        n.kind = NodeKind::Symbol;
        n.evidence = reached_funcs.count(f.id) != 0 ? EvidenceState::Reachable
                                                   : EvidenceState::Observed;
        n.attrs["file"] = f.file;
        n.attrs["line"] = std::to_string(f.line);
        if (!out.add_node(std::move(n), &graph_err)) {
            if (err != nullptr) *err = graph_err;
            return false;
        }
    }
    for (const EntryPoint& e : entries) {
        Node n;
        n.id = e.id;
        n.name = e.name;
        n.kind = NodeKind::Component;
        n.evidence = EvidenceState::Observed;
        n.attrs["entrypoint"] = "true";
        n.attrs["entry_kind"] = to_string(e.kind);
        n.attrs["file"] = e.file;
        n.attrs["line"] = std::to_string(e.line);
        if (!out.add_node(std::move(n), &graph_err)) {
            if (err != nullptr) *err = graph_err;
            return false;
        }
    }

    for (const Func& f : funcs) {
        Edge e;
        e.from = "file:" + f.file;
        e.to = f.id;
        e.kind = EdgeKind::Owns;
        e.attrs["relation"] = "defines";
        if (!out.add_edge(std::move(e), &graph_err)) {
            if (err != nullptr) *err = graph_err;
            return false;
        }
    }
    for (const auto& [from, to] : call_edges) {
        Edge e;
        e.from = from;
        e.to = to;
        e.kind = EdgeKind::DependsOn;
        e.attrs["relation"] = "calls";
        if (!out.add_edge(std::move(e), &graph_err)) {
            if (err != nullptr) *err = graph_err;
            return false;
        }
    }
    for (const auto& [from, to] : entry_edges) {
        Edge e;
        e.from = from;
        e.to = to;
        e.kind = EdgeKind::WiredTo;
        e.attrs["relation"] = "entry";
        if (!out.add_edge(std::move(e), &graph_err)) {
            if (err != nullptr) *err = graph_err;
            return false;
        }
    }

    st->files = files_read.size();
    st->functions = funcs.size();
    st->calls = raw_calls.size();
    st->resolved_calls = resolved;
    st->entrypoints = entries.size();
    st->reachable = reached_funcs.size();
    st->unreachable = funcs.size() - reached_funcs.size();
    return true;
}

std::vector<std::string> unreachable_symbols(const MacroArchGraph& g) {
    std::vector<std::string> out;
    for (const Node* n : g.nodes()) {
        if (n->kind == NodeKind::Symbol && n->evidence != EvidenceState::Reachable) {
            out.push_back(n->id);
        }
    }
    return out;
}

std::vector<std::string> unreachable_from_entrypoints(const MacroArchGraph& g) {
    return unreachable_symbols(g);
}

namespace {

// Only the two flow relations count; a MAG may carry unrelated WiredTo or
// DependsOn edges (capabilities, plans), and following those would fabricate
// reachability.
bool is_flow_edge(const Edge& e) {
    const auto it = e.attrs.find("relation");
    if (it == e.attrs.end()) return false;
    if (e.kind == EdgeKind::WiredTo) return it->second == "entry";
    if (e.kind == EdgeKind::DependsOn) return it->second == "calls";
    return false;
}

std::string attr_or(const Node& n, std::string_view key, std::string_view fallback) {
    const auto it = n.attrs.find(key);
    return it == n.attrs.end() ? std::string(fallback) : it->second;
}

} // namespace

std::vector<std::string> reachable_from(const MacroArchGraph& g, std::string_view entry_id) {
    if (g.node(entry_id) == nullptr) return {};

    std::map<std::string, std::vector<std::string>> adj;
    for (const Edge* e : g.edges()) {
        if (!is_flow_edge(*e)) continue;
        adj[e->from].push_back(e->to);
    }

    std::set<std::string> seen;
    std::set<std::string> symbols;
    std::vector<std::string> queue;
    seen.insert(std::string(entry_id));
    queue.push_back(std::string(entry_id));
    for (std::size_t q = 0; q < queue.size(); ++q) {
        const auto it = adj.find(queue[q]);
        if (it == adj.end()) continue;
        for (const std::string& next : it->second) {
            if (!seen.insert(next).second) continue;
            const Node* n = g.node(next);
            if (n != nullptr && n->kind == NodeKind::Symbol) symbols.insert(next);
            queue.push_back(next);
        }
    }
    return {symbols.begin(), symbols.end()};
}

FlowSummary summarize_flow(const MacroArchGraph& g) {
    FlowSummary s;
    for (const Node* n : g.nodes()) {
        if (n->kind == NodeKind::Symbol) {
            ++s.functions;
            if (n->evidence == EvidenceState::Reachable) {
                ++s.reachable;
            } else {
                ++s.unreachable;
            }
        } else if (n->kind == NodeKind::Component &&
                   attr_or(*n, "entrypoint", "false") == "true") {
            ++s.entrypoints;
            ++s.entrypoints_by_kind[attr_or(*n, "entry_kind", "Unknown")];
        }
    }
    for (const Edge* e : g.edges()) {
        if (e->kind != EdgeKind::DependsOn) continue;
        const auto it = e->attrs.find("relation");
        if (it != e->attrs.end() && it->second == "calls") ++s.calls;
    }
    if (s.entrypoints == 0) {
        s.nodata_reason = s.functions == 0 ? "NODATA:no-symbols" : "NODATA:no-entrypoints";
    }
    return s;
}

std::string FlowSummary::to_text() const {
    std::ostringstream ss;
    ss << "flow entrypoints=" << entrypoints << " functions=" << functions
       << " calls=" << calls << " reachable=" << reachable
       << " unreachable=" << unreachable;
    if (!nodata_reason.empty()) ss << " " << nodata_reason;
    ss << "\n";
    for (const auto& [kind, count] : entrypoints_by_kind) {
        ss << "flow entrypoint_kind " << kind << "=" << count << "\n";
    }
    return ss.str();
}

} // namespace cyber::arch
