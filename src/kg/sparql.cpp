// Plan 30 L7.3 (DSC-09): SQL-compiled SPARQL read-only engine over the
// PCSR/RDF projection.
//
// The lexer/parser are the documented Plan 17 subset (include/cyber/rdf.hpp);
// the evaluator is replaced by a compiler from the parsed algebra to SQL over
// an in-memory `quad(s,p,o,g)` table, executed with SQLite. The hand-written
// nested-loop evaluator is gone: graph patterns, OPTIONAL (LEFT JOIN), FILTER
// (SQL three-valued logic, which is exactly SPARQL's error propagation),
// projection, DISTINCT, ORDER BY and LIMIT are all compiled.

#include "cyber/rdf.hpp"
#include "cyber/sparql.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace cyber::rdf {

namespace {

std::string escape_literal(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

constexpr std::string_view kXsdString = "http://www.w3.org/2001/XMLSchema#string";

std::string sp_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) out.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
    return out;
}

bool sp_is_update_keyword(std::string_view w) {
    static constexpr std::string_view kUpdate[] = {
        "insert", "delete", "load", "clear", "drop", "create", "add", "move", "copy", "with",
    };
    for (auto k : kUpdate) {
        if (w == k) return true;
    }
    return false;
}

bool sp_is_numeric_datatype(std::string_view dt) {
    constexpr std::string_view kXsd = "http://www.w3.org/2001/XMLSchema#";
    if (!dt.starts_with(kXsd)) return false;
    const std::string_view t = dt.substr(kXsd.size());
    static constexpr std::string_view kNum[] = {
        "integer", "int", "long", "short", "byte", "decimal", "double", "float",
        "unsignedInt", "unsignedLong", "unsignedShort", "unsignedByte",
        "nonNegativeInteger", "positiveInteger", "nonPositiveInteger", "negativeInteger",
    };
    for (auto n : kNum) {
        if (t == n) return true;
    }
    return false;
}

/* ---- lexer ------------------------------------------------------------- */

enum class SpTok {
    End, Word, Var, Iri, Literal, PName,
    LBrace, RBrace, LParen, RParen,
    Dot, Semicolon, Comma,
    Eq, Ne, Lt, Gt, AndAnd, OrOr, Star, Other,
};

struct SpToken {
    SpTok       kind = SpTok::End;
    std::string text;
};

struct SpLexer {
    std::string_view s;
    size_t           i = 0;
    std::string      error;

    explicit SpLexer(std::string_view src) : s(src) {}

    static bool ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
    static bool name_start(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    }
    static bool name_char(char c) {
        return name_start(c) || (c >= '0' && c <= '9');
    }
    static bool word_char(char c) {
        return name_char(c) || c == '-';
    }

    void skip() {
        while (i < s.size()) {
            if (ws(s[i])) { ++i; continue; }
            if (s[i] == '#') {
                while (i < s.size() && s[i] != '\n') ++i;
                continue;
            }
            break;
        }
    }

    SpToken lex_literal(SpToken t) {
        size_t j = i + 1;
        std::string raw;
        bool closed = false;
        while (j < s.size()) {
            const char d = s[j];
            if (d == '\\') {
                if (j + 1 >= s.size()) break;
                raw.push_back(d);
                raw.push_back(s[j + 1]);
                j += 2;
                continue;
            }
            if (d == '"') { closed = true; ++j; break; }
            raw.push_back(d);
            ++j;
        }
        if (!closed) {
            error = "unterminated literal";
            i = s.size();
            t.kind = SpTok::End;
            return t;
        }
        std::string suffix;
        if (j < s.size() && s[j] == '@') {
            size_t k = j + 1;
            while (k < s.size() && (name_char(s[k]) || s[k] == '-')) ++k;
            suffix = std::string(s.substr(j, k - j));
            j = k;
        } else if (j + 1 < s.size() && s[j] == '^' && s[j + 1] == '^') {
            size_t k = j + 2;
            if (k < s.size() && s[k] == '<') {
                const size_t e = s.find('>', k + 1);
                if (e != std::string_view::npos) {
                    suffix = "^^" + std::string(s.substr(k, e - k + 1));
                    j = e + 1;
                }
            }
        }
        std::string lex;
        for (size_t k = 0; k < raw.size(); ++k) {
            const char d = raw[k];
            if (d == '\\') {
                if (k + 1 >= raw.size()) {
                    error = "dangling literal escape";
                    i = s.size();
                    t.kind = SpTok::End;
                    return t;
                }
                const char n = raw[++k];
                switch (n) {
                    case 'n': lex.push_back('\n'); break;
                    case 'r': lex.push_back('\r'); break;
                    case 't': lex.push_back('\t'); break;
                    case '\\': lex.push_back('\\'); break;
                    case '"': lex.push_back('"'); break;
                    default:
                        error = std::string("unsupported literal escape \\") + n;
                        i = s.size();
                        t.kind = SpTok::End;
                        return t;
                }
            } else {
                lex.push_back(d);
            }
        }
        t.kind = SpTok::Literal;
        t.text = "\"" + escape_literal(lex) + "\"" + suffix;
        i = j;
        return t;
    }

    SpToken next() {
        skip();
        SpToken t;
        if (i >= s.size()) return t;

        const char c = s[i];
        auto single = [&](SpTok k) {
            ++i;
            t.kind = k;
            return t;
        };
        switch (c) {
            case '{': return single(SpTok::LBrace);
            case '}': return single(SpTok::RBrace);
            case '(': return single(SpTok::LParen);
            case ')': return single(SpTok::RParen);
            case '.': return single(SpTok::Dot);
            case ';': return single(SpTok::Semicolon);
            case ',': return single(SpTok::Comma);
            case '*': return single(SpTok::Star);
            default: break;
        }
        if (c == '=') return single(SpTok::Eq);
        if (c == '&') {
            if (i + 1 < s.size() && s[i + 1] == '&') { i += 2; t.kind = SpTok::AndAnd; return t; }
            ++i; t.kind = SpTok::Other; t.text = "&"; return t;
        }
        if (c == '|') {
            if (i + 1 < s.size() && s[i + 1] == '|') { i += 2; t.kind = SpTok::OrOr; return t; }
            ++i; t.kind = SpTok::Other; t.text = "|"; return t;
        }
        if (c == '>') {
            if (i + 1 < s.size() && s[i + 1] == '=') { i += 2; t.kind = SpTok::Other; t.text = ">="; return t; }
            return single(SpTok::Gt);
        }
        if (c == '!') {
            if (i + 1 < s.size() && s[i + 1] == '=') { i += 2; t.kind = SpTok::Ne; return t; }
            ++i; t.kind = SpTok::Other; t.text = "!"; return t;
        }
        if (c == '<') {
            if (i + 1 < s.size() && s[i + 1] == '=') { i += 2; t.kind = SpTok::Other; t.text = "<="; return t; }
            size_t j = i + 1;
            while (j < s.size() && s[j] != '>' && !ws(s[j]) && s[j] != '<') ++j;
            if (j < s.size() && s[j] == '>' && j > i + 1) {
                t.kind = SpTok::Iri;
                t.text = std::string(s.substr(i, j - i + 1));
                i = j + 1;
                return t;
            }
            return single(SpTok::Lt);
        }
        if (c == '?' || c == '$') {
            size_t j = i + 1;
            if (j < s.size() && name_start(s[j])) {
                ++j;
                while (j < s.size() && name_char(s[j])) ++j;
                t.kind = SpTok::Var;
                t.text = std::string(s.substr(i + 1, j - i - 1));
                i = j;
                return t;
            }
            ++i; t.kind = SpTok::Other; t.text = std::string(1, c); return t;
        }
        if (c == '"') return lex_literal(t);
        if (c == '\'') { ++i; t.kind = SpTok::Other; t.text = "'"; return t; }
        if (c == '_' && i + 1 < s.size() && s[i + 1] == ':') {
            size_t j = i + 2;
            while (j < s.size() && !ws(s[j]) && s[j] != '.' && s[j] != ';' && s[j] != ',' && s[j] != '}') ++j;
            t.kind = SpTok::Other;
            t.text = std::string(s.substr(i, j - i));
            i = j;
            return t;
        }
        if (word_char(c)) {
            size_t j = i;
            while (j < s.size() && word_char(s[j])) ++j;
            /* Prefixed name: `label:local`. The local part is a conservative
             * PN_LOCAL subset (no percent escapes beyond '%', no '\\'); a
             * trailing '.' belongs to the triple separator, not the name. */
            if (j < s.size() && s[j] == ':') {
                size_t k = j + 1;
                while (k < s.size() &&
                       (name_char(s[k]) || s[k] == '-' || s[k] == '.' ||
                        s[k] == '%' || s[k] == '~')) {
                    ++k;
                }
                while (k > j + 1 && s[k - 1] == '.') --k;
                t.kind = SpTok::PName;
                t.text = std::string(s.substr(i, k - i));
                i = k;
                return t;
            }
            t.kind = SpTok::Word;
            t.text = std::string(s.substr(i, j - i));
            i = j;
            return t;
        }
        ++i;
        t.kind = SpTok::Other;
        t.text = std::string(1, c);
        return t;
    }
};

/* ---- AST --------------------------------------------------------------- */

struct SpPatTerm {
    bool        is_var = false;
    std::string text; // variable name (no '?') or serialized N-Triples term
};

struct SpTriplePat {
    SpPatTerm s, p, o;
};

struct SpExpr;
using SpExprPtr = std::unique_ptr<SpExpr>;

struct SpExpr {
    enum class Kind { Var, Term, Bound, Eq, Ne, Lt, Gt, And, Or } kind = Kind::Var;
    std::string text;
    SpExprPtr   l, r;
};

struct SpGroup;
using SpGroupPtr = std::unique_ptr<SpGroup>;

struct SpElem {
    enum class Kind { Triple, Optional, Filter } kind = Kind::Triple;
    SpTriplePat triple;
    SpGroupPtr  group;
    SpExprPtr   filter;
};

struct SpGroup {
    std::vector<SpElem> elems;
};

struct SpQuery {
    bool                     distinct = false;
    std::vector<std::string> projection;
    SpGroupPtr               group;
    std::vector<std::string> order_by;
    bool                     has_limit = false;
    size_t                   limit = 0;
};

/* ---- parser ------------------------------------------------------------ */

class SpParser {
public:
    explicit SpParser(std::string_view q) : lex_(q) { advance(); }

    bool parse(SpQuery& q) {
        if (!error_.empty()) return false;
        /* PREFIX declarations: resolved lexically, never guessed. A prefixed
         * name whose label was not declared is a typed parse error (see
         * resolve_pname), never a silently empty pattern. */
        while (is_word("prefix")) {
            advance();
            if (cur_.kind != SpTok::PName || cur_.text.empty() || cur_.text.back() != ':') {
                return fail("NODATA:sparql-parse:expected prefix label");
            }
            const std::string label = cur_.text.substr(0, cur_.text.size() - 1);
            advance();
            if (cur_.kind != SpTok::Iri) {
                return fail("NODATA:sparql-parse:expected prefix IRI");
            }
            prefixes_[label] = cur_.text.substr(1, cur_.text.size() - 2);
            advance();
        }
        if (cur_.kind == SpTok::Word) {
            const std::string w = sp_lower(cur_.text);
            if (sp_is_update_keyword(w)) return fail("NODATA:sparql-update-signed-abi-only");
            if (w == "base" || w == "ask" || w == "construct" || w == "describe") {
                return unsupported(w);
            }
        }
        if (!eat_word("select")) return fail("NODATA:sparql-parse:expected SELECT");
        if (eat_word("distinct")) q.distinct = true;
        else if (is_word("reduced")) return unsupported("reduced");
        if (cur_.kind == SpTok::Star) return unsupported("select-star");
        if (cur_.kind == SpTok::LParen) return unsupported("projection-expression");
        while (cur_.kind == SpTok::Var) {
            q.projection.push_back(cur_.text);
            advance();
            if (!error_.empty()) return false;
        }
        if (q.projection.empty()) return fail("NODATA:sparql-parse:expected projection variable");
        eat_word("where");
        if (cur_.kind != SpTok::LBrace) return fail("NODATA:sparql-parse:expected '{'");
        q.group = parse_group();
        if (!q.group) return false;

        while (cur_.kind != SpTok::End) {
            if (!error_.empty()) return false;
            if (is_word("order")) {
                advance();
                if (!eat_word("by")) return fail("NODATA:sparql-parse:expected BY");
                if (is_word("asc") || is_word("desc") || cur_.kind == SpTok::LParen) {
                    return unsupported("order-modifier");
                }
                while (cur_.kind == SpTok::Var) {
                    q.order_by.push_back(cur_.text);
                    advance();
                }
                if (q.order_by.empty()) return fail("NODATA:sparql-parse:expected ORDER BY variable");
            } else if (is_word("limit")) {
                advance();
                if (cur_.kind != SpTok::Word || cur_.text.empty()) {
                    return fail("NODATA:sparql-parse:expected LIMIT count");
                }
                for (char c : cur_.text) {
                    if (c < '0' || c > '9') {
                        return fail("NODATA:sparql-parse:LIMIT must be a non-negative integer");
                    }
                }
                q.limit = static_cast<size_t>(std::strtoull(cur_.text.c_str(), nullptr, 10));
                q.has_limit = true;
                advance();
            } else if (is_word("offset")) {
                return unsupported("offset");
            } else if (is_word("group")) {
                return unsupported("group-by");
            } else if (is_word("having")) {
                return unsupported("having");
            } else {
                return unsupported(cur_.text.empty() ? std::string("token") : cur_.text);
            }
        }
        return error_.empty();
    }

    const std::string& error() const { return error_; }

private:
    SpLexer     lex_;
    SpToken     cur_;
    std::string error_;
    std::map<std::string, std::string> prefixes_;

    void advance() {
        cur_ = lex_.next();
        if (!lex_.error.empty() && error_.empty()) {
            error_ = "NODATA:sparql-parse:" + lex_.error;
        }
    }
    bool fail(const std::string& reason) {
        if (error_.empty()) error_ = reason;
        return false;
    }
    bool unsupported(std::string_view construct) {
        return fail("NODATA:sparql-unsupported:" + std::string(construct));
    }
    bool is_word(std::string_view w) const {
        return cur_.kind == SpTok::Word && sp_lower(cur_.text) == w;
    }
    bool eat_word(std::string_view w) {
        if (!is_word(w)) return false;
        advance();
        return true;
    }

    /* Expand `label:local` against the declared prefixes. Undeclared labels
     * are a typed parse error, never an empty result. */
    bool resolve_pname(const SpToken& tok, std::string& out) {
        const size_t colon = tok.text.find(':');
        const std::string label = tok.text.substr(0, colon);
        const auto it = prefixes_.find(label);
        if (it == prefixes_.end()) {
            return fail("NODATA:sparql-parse:unknown-prefix:" + label);
        }
        out = "<" + it->second + tok.text.substr(colon + 1) + ">";
        return true;
    }

    SpGroupPtr parse_group() {
        if (cur_.kind != SpTok::LBrace) {
            fail("NODATA:sparql-parse:expected '{'");
            return nullptr;
        }
        advance();
        auto g = std::make_unique<SpGroup>();
        while (true) {
            if (!error_.empty()) return nullptr;
            if (cur_.kind == SpTok::RBrace) { advance(); return g; }
            if (cur_.kind == SpTok::End) {
                fail("NODATA:sparql-parse:unterminated group");
                return nullptr;
            }
            if (eat_word("optional")) {
                if (cur_.kind != SpTok::LBrace) {
                    fail("NODATA:sparql-parse:expected '{' after OPTIONAL");
                    return nullptr;
                }
                SpElem e;
                e.kind  = SpElem::Kind::Optional;
                e.group = parse_group();
                if (!e.group) return nullptr;
                g->elems.push_back(std::move(e));
                if (cur_.kind == SpTok::Dot) advance();
                continue;
            }
            if (eat_word("filter")) {
                SpElem e;
                e.kind = SpElem::Kind::Filter;
                if (!parse_filter(e.filter)) return nullptr;
                g->elems.push_back(std::move(e));
                if (cur_.kind == SpTok::Dot) advance();
                continue;
            }
            if (cur_.kind == SpTok::Word) {
                const std::string w = sp_lower(cur_.text);
                if (w == "union" || w == "minus" || w == "bind" || w == "values" ||
                    w == "graph" || w == "service" || w == "from") {
                    unsupported(w);
                    return nullptr;
                }
                if (w == "select") {
                    unsupported("subquery");
                    return nullptr;
                }
            }
            if (cur_.kind == SpTok::LBrace) {
                // A nested group only has a role we could name here as the left
                // operand of UNION; anything else is plain group nesting.
                SpGroupPtr nested = parse_group();
                if (!nested) return nullptr;
                if (is_word("union")) {
                    unsupported("union");
                    return nullptr;
                }
                unsupported("group-nesting");
                return nullptr;
            }
            SpElem e;
            e.kind = SpElem::Kind::Triple;
            if (!parse_triple(e.triple)) return nullptr;
            g->elems.push_back(std::move(e));
            if (cur_.kind == SpTok::Dot) advance();
        }
    }

    bool parse_triple(SpTriplePat& tp) {
        if (!parse_term(tp.s, false)) return false;
        if (cur_.kind == SpTok::Var) {
            tp.p.is_var = true;
            tp.p.text   = cur_.text;
            advance();
        } else if (cur_.kind == SpTok::Iri) {
            tp.p.text = cur_.text;
            advance();
        } else if (cur_.kind == SpTok::PName) {
            if (!resolve_pname(cur_, tp.p.text)) return false;
            advance();
        } else if (is_word("a")) {
            return unsupported("rdf-type-shorthand");
        } else {
            return fail("NODATA:sparql-parse:expected predicate");
        }
        if (cur_.kind == SpTok::Star ||
            (cur_.kind == SpTok::Other &&
             (cur_.text == "+" || cur_.text == "?" || cur_.text == "/" ||
              cur_.text == "|" || cur_.text == "^" || cur_.text == "*"))) {
            return unsupported("property-path");
        }
        if (!parse_term(tp.o, true)) return false;
        if (cur_.kind == SpTok::Semicolon) return unsupported("property-list");
        if (cur_.kind == SpTok::Comma) return unsupported("object-list");
        return true;
    }

    bool parse_term(SpPatTerm& t, bool object_position) {
        if (cur_.kind == SpTok::Var) {
            t.is_var = true;
            t.text   = cur_.text;
            advance();
            return true;
        }
        if (cur_.kind == SpTok::Iri) {
            t.text = cur_.text;
            advance();
            return true;
        }
        if (cur_.kind == SpTok::PName) {
            if (!resolve_pname(cur_, t.text)) return false;
            advance();
            return true;
        }
        if (cur_.kind == SpTok::Literal) {
            if (!object_position) return fail("NODATA:sparql-parse:literal not allowed here");
            t.text = cur_.text;
            advance();
            return true;
        }
        if (cur_.kind == SpTok::Other && cur_.text.rfind("_:", 0) == 0) {
            return unsupported("blank-node");
        }
        if (cur_.kind == SpTok::Other && cur_.text == "[") {
            return unsupported("blank-node-property-list");
        }
        if (cur_.kind == SpTok::Other && cur_.text == "'") {
            return unsupported("single-quoted-literal");
        }
        if (cur_.kind == SpTok::Word) {
            return unsupported("bare-term:" + sp_lower(cur_.text));
        }
        return fail("NODATA:sparql-parse:expected term");
    }

    bool parse_filter(SpExprPtr& out) {
        if (cur_.kind == SpTok::LParen) {
            advance();
            out = parse_or();
            if (!out) return false;
            if (cur_.kind != SpTok::RParen) return fail("NODATA:sparql-parse:expected ')'");
            advance();
            return true;
        }
        if (is_word("bound")) {
            out = parse_primary();
            return out != nullptr;
        }
        if (cur_.kind == SpTok::Word) return unsupported("filter-function:" + sp_lower(cur_.text));
        if (cur_.kind == SpTok::Other) return unsupported("filter-operator:" + cur_.text);
        return fail("NODATA:sparql-parse:expected filter constraint");
    }

    SpExprPtr parse_or() {
        SpExprPtr l = parse_and();
        if (!l) return nullptr;
        while (cur_.kind == SpTok::OrOr) {
            advance();
            SpExprPtr r = parse_and();
            if (!r) return nullptr;
            auto e = std::make_unique<SpExpr>();
            e->kind = SpExpr::Kind::Or;
            e->l    = std::move(l);
            e->r    = std::move(r);
            l       = std::move(e);
        }
        return l;
    }

    SpExprPtr parse_and() {
        SpExprPtr l = parse_rel();
        if (!l) return nullptr;
        while (cur_.kind == SpTok::AndAnd) {
            advance();
            SpExprPtr r = parse_rel();
            if (!r) return nullptr;
            auto e = std::make_unique<SpExpr>();
            e->kind = SpExpr::Kind::And;
            e->l    = std::move(l);
            e->r    = std::move(r);
            l       = std::move(e);
        }
        return l;
    }

    SpExprPtr parse_rel() {
        SpExprPtr l = parse_primary();
        if (!l) return nullptr;
        SpExpr::Kind k;
        if (cur_.kind == SpTok::Eq) k = SpExpr::Kind::Eq;
        else if (cur_.kind == SpTok::Ne) k = SpExpr::Kind::Ne;
        else if (cur_.kind == SpTok::Lt) k = SpExpr::Kind::Lt;
        else if (cur_.kind == SpTok::Gt) k = SpExpr::Kind::Gt;
        else {
            if (cur_.kind == SpTok::Other && (cur_.text == "<=" || cur_.text == ">=")) {
                unsupported("filter-operator:" + cur_.text);
                return nullptr;
            }
            return l;
        }
        advance();
        SpExprPtr r = parse_primary();
        if (!r) return nullptr;
        auto e = std::make_unique<SpExpr>();
        e->kind = k;
        e->l    = std::move(l);
        e->r    = std::move(r);
        return e;
    }

    SpExprPtr parse_primary() {
        if (cur_.kind == SpTok::LParen) {
            advance();
            SpExprPtr e = parse_or();
            if (!e) return nullptr;
            if (cur_.kind != SpTok::RParen) {
                fail("NODATA:sparql-parse:expected ')'");
                return nullptr;
            }
            advance();
            return e;
        }
        if (cur_.kind == SpTok::Var) {
            auto e = std::make_unique<SpExpr>();
            e->kind = SpExpr::Kind::Var;
            e->text = cur_.text;
            advance();
            return e;
        }
        if (cur_.kind == SpTok::Iri || cur_.kind == SpTok::Literal) {
            auto e = std::make_unique<SpExpr>();
            e->kind = SpExpr::Kind::Term;
            e->text = cur_.text;
            advance();
            return e;
        }
        if (cur_.kind == SpTok::PName) {
            std::string iri;
            if (!resolve_pname(cur_, iri)) return nullptr;
            auto e = std::make_unique<SpExpr>();
            e->kind = SpExpr::Kind::Term;
            e->text = iri;
            advance();
            return e;
        }
        if (is_word("bound")) {
            advance();
            if (cur_.kind != SpTok::LParen) {
                fail("NODATA:sparql-parse:expected '(' after bound");
                return nullptr;
            }
            advance();
            if (cur_.kind != SpTok::Var) {
                fail("NODATA:sparql-parse:bound() takes a variable");
                return nullptr;
            }
            auto e = std::make_unique<SpExpr>();
            e->kind = SpExpr::Kind::Bound;
            e->text = cur_.text;
            advance();
            if (cur_.kind != SpTok::RParen) {
                fail("NODATA:sparql-parse:expected ')' after bound()");
                return nullptr;
            }
            advance();
            return e;
        }
        if (cur_.kind == SpTok::Word) {
            unsupported("filter-function:" + sp_lower(cur_.text));
            return nullptr;
        }
        if (cur_.kind == SpTok::Other) {
            unsupported("filter-operator:" + cur_.text);
            return nullptr;
        }
        fail("NODATA:sparql-parse:expected expression");
        return nullptr;
    }
};
/* ---- SQL compilation ---------------------------------------------------- */

/* The flat projection table. One row per distinct default-graph triple; the
 * named-graph column is kept so provenance is not silently discarded. */
inline constexpr std::string_view kQuadDdl =
    "CREATE TABLE quad(s TEXT NOT NULL, p TEXT NOT NULL, o TEXT NOT NULL, g TEXT NOT NULL)";

std::string sql_quote(std::string_view s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    out += "'";
    return out;
}

struct SqlExpr {
    std::string sql;
    bool        is_bool = false;
};

/* One compiled group: a FROM clause (comma joins plus LEFT JOINs) and a WHERE
 * conjunction. `local` are the variables this group itself binds, `visible`
 * additionally carries the outer scope for FILTER correlation. */
struct SqlGroup {
    std::string                       from;
    std::string                       where = "1";
    std::map<std::string, std::string> local;   // var -> SQL column of this group
    std::vector<std::string>          own;      // deterministic binding order
    std::map<std::string, std::string> visible; // local + inherited (filter scope)
    std::vector<const SpExpr*>        deferred; // OPTIONAL filters, compiled into ON
};

class SqlCompiler {
public:
    SqlGroup compile_group(const SpGroup& g,
                           const std::map<std::string, std::string>& inherited,
                           bool defer_filters) {
        SqlGroup out;
        out.visible = inherited;
        std::vector<const SpExpr*> filters;
        for (const auto& e : g.elems) {
            switch (e.kind) {
                case SpElem::Kind::Triple:   bind_triple(out, e.triple); break;
                case SpElem::Kind::Optional: bind_optional(out, *e.group); break;
                case SpElem::Kind::Filter:   filters.push_back(e.filter.get()); break;
            }
        }
        for (const auto& [name, expr] : out.local) {
            (void)expr;
            out.visible[name] = out.local[name];
        }
        if (defer_filters) {
            out.deferred = std::move(filters);
        } else {
            for (const SpExpr* f : filters) {
                const SqlExpr ex = compile_expr(*f, out.visible);
                out.where += " AND (" + (ex.is_bool ? ex.sql : std::string("NULL")) + ")";
            }
        }
        return out;
    }

    std::string compile_query(const SpQuery& q) {
        SqlGroup g = compile_group(*q.group, {}, false);

        std::string sql = "SELECT ";
        if (q.distinct) sql += "DISTINCT ";
        for (size_t i = 0; i < q.projection.size(); ++i) {
            const auto it = g.local.find(q.projection[i]);
            if (i) sql += ", ";
            sql += (it == g.local.end() ? std::string("NULL") : it->second) +
                   " AS \"" + q.projection[i] + "\"";
        }
        sql += " FROM ";
        sql += g.from.empty() ? std::string("(SELECT 1)") : g.from;
        sql += " WHERE ";
        sql += g.where;

        if (!order_is_pushable(q)) {
            error_ = "NODATA:sparql-unsupported:order-by-unprojected";
            return std::string();
        }
        std::vector<std::string> order_vars = q.order_by;
        if (order_vars.empty()) order_vars = q.projection;
        if (!order_vars.empty()) {
            sql += " ORDER BY ";
            for (size_t i = 0; i < order_vars.size(); ++i) {
                if (i) sql += ", ";
                /* Order by the qualified projection expression, never by the
                 * output alias: a variable named like a base column (`?s`)
                 * would otherwise be an ambiguous column name as soon as two
                 * quad aliases (join / LEFT JOIN) are in scope. */
                const auto it = g.local.find(order_vars[i]);
                const std::string expr =
                    (it == g.local.end()) ? std::string("NULL") : it->second;
                sql += "(" + expr + " IS NULL), " + expr + " COLLATE SPARQL_TERM";
            }
        }
        if (q.has_limit) sql += " LIMIT " + std::to_string(q.limit);
        return sql;
    }

    const std::string& error() const { return error_; }

    /* ORDER BY on a variable that is not projected cannot be pushed into the
     * SQL select list; it is a typed refusal, never a silent reordering. */
    static bool order_is_pushable(const SpQuery& q) {
        if (q.order_by.empty()) return true;
        for (const auto& v : q.order_by) {
            if (std::find(q.projection.begin(), q.projection.end(), v) == q.projection.end()) {
                return false;
            }
        }
        return true;
    }

    SqlExpr compile_expr(const SpExpr& e,
                         const std::map<std::string, std::string>& vars) const {
        switch (e.kind) {
            case SpExpr::Kind::Var: {
                const auto it = vars.find(e.text);
                return {(it == vars.end()) ? std::string("NULL") : it->second, false};
            }
            case SpExpr::Kind::Term:
                return {sql_quote(e.text), false};
            case SpExpr::Kind::Bound: {
                const auto it = vars.find(e.text);
                const std::string col = (it == vars.end()) ? std::string("NULL") : it->second;
                return {"((" + col + ") IS NOT NULL)", true};
            }
            case SpExpr::Kind::Eq:
            case SpExpr::Kind::Ne: {
                const SqlExpr l = compile_expr(*e.l, vars);
                const SqlExpr r = compile_expr(*e.r, vars);
                std::string core;
                if (!l.is_bool && !r.is_bool) {
                    core = "sp_eq(" + l.sql + ", " + r.sql + ")";
                } else if (l.is_bool && r.is_bool) {
                    core = "((" + l.sql + ") = (" + r.sql + "))";
                } else {
                    core = "NULL";
                }
                if (e.kind == SpExpr::Kind::Ne) {
                    core = "(CASE WHEN (" + core + ") IS NULL THEN NULL ELSE 1 - (" + core + ") END)";
                }
                return {core, true};
            }
            case SpExpr::Kind::Lt:
            case SpExpr::Kind::Gt: {
                const SqlExpr l = compile_expr(*e.l, vars);
                const SqlExpr r = compile_expr(*e.r, vars);
                if (l.is_bool || r.is_bool) return {"NULL", true};
                return {(e.kind == SpExpr::Kind::Lt)
                            ? "sp_lt(" + l.sql + ", " + r.sql + ")"
                            : "sp_lt(" + r.sql + ", " + l.sql + ")",
                        true};
            }
            case SpExpr::Kind::And:
            case SpExpr::Kind::Or: {
                const SqlExpr l = compile_expr(*e.l, vars);
                const SqlExpr r = compile_expr(*e.r, vars);
                const auto as_bool = [](const SqlExpr& x) {
                    return x.is_bool ? "(" + x.sql + ")" : std::string("NULL");
                };
                const char* op = (e.kind == SpExpr::Kind::And) ? " AND " : " OR ";
                return {"(" + as_bool(l) + op + as_bool(r) + ")", true};
            }
        }
        return {"NULL", true};
    }

private:
    uint32_t    alias_ = 0;
    std::string error_;

    void bind_triple(SqlGroup& g, const SpTriplePat& tp) {
        const std::string t = "t" + std::to_string(alias_++);
        g.from += (g.from.empty() ? "" : ", ") + std::string("quad ") + t;
        const auto term = [&](const SpPatTerm& pt, char col) {
            const std::string colref = t + "." + col;
            if (pt.is_var) {
                const auto it = g.local.find(pt.text);
                if (it != g.local.end()) {
                    g.where += " AND " + colref + " = " + it->second;
                } else {
                    g.local[pt.text] = colref;
                    g.visible[pt.text] = colref;
                    g.own.push_back(pt.text);
                }
            } else {
                g.where += " AND " + colref + " = " + sql_quote(pt.text);
            }
        };
        term(tp.s, 's');
        term(tp.p, 'p');
        term(tp.o, 'o');
    }

    void bind_optional(SqlGroup& g, const SpGroup& sub_group) {
        SqlGroup sub = compile_group(sub_group, g.visible, true);
        const std::string opt = "o" + std::to_string(alias_++);

        std::string sel;
        for (const auto& v : sub.own) {
            if (!sel.empty()) sel += ", ";
            sel += sub.local[v] + " AS \"" + v + "\"";
        }
        if (sel.empty()) sel = "1 AS \"__unit\"";

        std::string on = "1";
        for (const auto& v : sub.own) {
            const auto it = g.visible.find(v);
            if (it != g.visible.end()) {
                on += " AND " + opt + ".\"" + v + "\" = " + it->second;
            }
        }
        std::map<std::string, std::string> on_scope = g.visible;
        for (const auto& v : sub.own) on_scope[v] = opt + ".\"" + v + "\"";
        for (const SpExpr* f : sub.deferred) {
            const SqlExpr ex = compile_expr(*f, on_scope);
            on += " AND (" + (ex.is_bool ? ex.sql : std::string("NULL")) + ")";
        }
        g.from += " LEFT JOIN (SELECT " + sel + " FROM " +
                  (sub.from.empty() ? std::string("(SELECT 1)") : sub.from) +
                  " WHERE " + sub.where + ") AS " + opt + " ON " + on;

        for (const auto& v : sub.own) {
            if (g.local.find(v) == g.local.end()) {
                g.local[v] = opt + ".\"" + v + "\"";
                g.visible[v] = g.local[v];
                g.own.push_back(v);
            }
        }
    }
};

/* ---- term semantics shared by the SQL functions and the collation -------- */

struct SpLit {
    bool        is_lit = false;
    bool        numeric = false;
    long double num = 0;
    std::string lex;
    std::string dt;
    std::string lang;
};

SpLit sp_lit(std::string_view t) {
    SpLit p;
    if (t.empty() || t.front() != '"') return p;
    p.is_lit = true;
    size_t i = 1;
    while (i < t.size()) {
        const char c = t[i];
        if (c == '\\' && i + 1 < t.size()) {
            const char n = t[i + 1];
            p.lex.push_back(n == 'n' ? '\n' : n == 'r' ? '\r' : n == 't' ? '\t' : n);
            i += 2;
            continue;
        }
        if (c == '"') { ++i; break; }
        p.lex.push_back(c);
        ++i;
    }
    if (i < t.size() && t[i] == '@') {
        p.lang = std::string(t.substr(i + 1));
    } else if (i + 2 < t.size() && t[i] == '^' && t[i + 1] == '^' && t[i + 2] == '<') {
        const size_t e = t.find('>', i + 3);
        if (e != std::string_view::npos) p.dt = std::string(t.substr(i + 3, e - (i + 3)));
    }
    if (sp_is_numeric_datatype(p.dt)) {
        std::string s(p.lex);
        char* end = nullptr;
        const long double v = std::strtold(s.c_str(), &end);
        if (end && *end == '\0' && end != s.c_str()) {
            p.numeric = true;
            p.num     = v;
        }
    }
    return p;
}

bool sp_equal_terms(const std::string& a, const std::string& b) {
    if (a == b) return true;
    const SpLit la = sp_lit(a);
    const SpLit lb = sp_lit(b);
    if (!la.is_lit || !lb.is_lit) return false;
    if (la.numeric && lb.numeric) return la.num == lb.num;
    const std::string da = la.dt.empty() ? std::string(kXsdString) : la.dt;
    const std::string db = lb.dt.empty() ? std::string(kXsdString) : lb.dt;
    return la.lex == lb.lex && da == db && la.lang == lb.lang;
}

std::optional<bool> sp_less_terms(const std::string& a, const std::string& b) {
    const SpLit la = sp_lit(a);
    const SpLit lb = sp_lit(b);
    if (la.is_lit && lb.is_lit) {
        if (la.numeric && lb.numeric) return la.num < lb.num;
        return la.lex < lb.lex;
    }
    if (!la.is_lit && !lb.is_lit) return a < b;
    return std::nullopt;
}

int sp_cmp_terms(const std::string& a, const std::string& b) {
    const SpLit la = sp_lit(a);
    const SpLit lb = sp_lit(b);
    if (la.is_lit && lb.is_lit && la.numeric && lb.numeric) {
        if (la.num < lb.num) return -1;
        if (la.num > lb.num) return 1;
        return 0;
    }
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}

/* ---- SQLite scalar functions and collation ------------------------------- */

const char* sql_text(sqlite3_value* v) {
    return reinterpret_cast<const char*>(sqlite3_value_text(v));
}

bool sql_null(sqlite3_value* v) {
    return sqlite3_value_type(v) == SQLITE_NULL;
}

void fn_sp_eq(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
    if (argc != 2 || sql_null(argv[0]) || sql_null(argv[1])) {
        sqlite3_result_null(ctx);
        return;
    }
    sqlite3_result_int(ctx, sp_equal_terms(sql_text(argv[0]), sql_text(argv[1])) ? 1 : 0);
}

void fn_sp_ne(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
    if (argc != 2 || sql_null(argv[0]) || sql_null(argv[1])) {
        sqlite3_result_null(ctx);
        return;
    }
    sqlite3_result_int(ctx, sp_equal_terms(sql_text(argv[0]), sql_text(argv[1])) ? 0 : 1);
}

void fn_sp_lt(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
    if (argc != 2 || sql_null(argv[0]) || sql_null(argv[1])) {
        sqlite3_result_null(ctx);
        return;
    }
    const std::optional<bool> c = sp_less_terms(sql_text(argv[0]), sql_text(argv[1]));
    if (!c) sqlite3_result_null(ctx);
    else sqlite3_result_int(ctx, *c ? 1 : 0);
}

int coll_sparql_term(void*, int na, const void* a, int nb, const void* b) {
    const std::string sa(static_cast<const char*>(a), static_cast<size_t>(na));
    const std::string sb(static_cast<const char*>(b), static_cast<size_t>(nb));
    return sp_cmp_terms(sa, sb);
}

bool register_sql_semantics(sqlite3* db) {
    const int flags = SQLITE_UTF8 | SQLITE_DETERMINISTIC;
    bool ok = true;
    ok = ok && sqlite3_create_function(db, "sp_eq", 2, flags, nullptr, fn_sp_eq, nullptr, nullptr) == SQLITE_OK;
    ok = ok && sqlite3_create_function(db, "sp_ne", 2, flags, nullptr, fn_sp_ne, nullptr, nullptr) == SQLITE_OK;
    ok = ok && sqlite3_create_function(db, "sp_lt", 2, flags, nullptr, fn_sp_lt, nullptr, nullptr) == SQLITE_OK;
    ok = ok && sqlite3_create_collation(db, "SPARQL_TERM", SQLITE_UTF8, nullptr, coll_sparql_term) == SQLITE_OK;
    return ok;
}

} // namespace

std::string sparql_quad_ddl() { return std::string(kQuadDdl); }

SparqlSqlPlan compile_sparql_to_sql(std::string_view query) {
    SparqlSqlPlan plan;
    SpQuery q;
    SpParser parser(query);
    if (!parser.parse(q)) {
        plan.error = parser.error();
        return plan;
    }
    SqlCompiler compiler;
    plan.sql       = compiler.compile_query(q);
    plan.variables = q.projection;
    if (!compiler.error().empty()) {
        plan.error = compiler.error();
        plan.sql.clear();
        return plan;
    }
    plan.ok = true;
    return plan;
}

SparqlResult sparql_query(const std::vector<Quad>& quads, std::string_view query) {
    SparqlResult res;
    const SparqlSqlPlan plan = compile_sparql_to_sql(query);
    res.variables = plan.variables;
    if (!plan.ok) {
        res.error = plan.error;
        return res;
    }

    sqlite3* db = nullptr;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        res.error = "NODATA:sparql-sql:open";
        if (db) sqlite3_close(db);
        return res;
    }
    const auto fail = [&](const std::string& detail) {
        res.error = "NODATA:sparql-sql:" + detail;
        sqlite3_close(db);
        return res;
    };
    const std::string ddl(kQuadDdl);
    if (sqlite3_exec(db, ddl.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK) {
        return fail(sqlite3_errmsg(db));
    }
    if (!register_sql_semantics(db)) return fail("function-registration");

    /* Default graph = union of every quad's triple, deduplicated. */
    {
        sqlite3_stmt* ins = nullptr;
        if (sqlite3_prepare_v2(db, "INSERT INTO quad(s,p,o,g) VALUES(?1,?2,?3,?4)", -1, &ins,
                              nullptr) != SQLITE_OK) {
            return fail(sqlite3_errmsg(db));
        }
        std::set<std::tuple<std::string, std::string, std::string>> seen;
        for (const auto& q : quads) {
            if (!seen.insert(std::make_tuple(q.t.s, q.t.p, q.t.o)).second) continue;
            sqlite3_bind_text(ins, 1, q.t.s.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(ins, 2, q.t.p.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(ins, 3, q.t.o.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(ins, 4, q.graph.c_str(), -1, SQLITE_TRANSIENT);
            const int rc = sqlite3_step(ins);
            sqlite3_reset(ins);
            if (rc != SQLITE_DONE) {
                sqlite3_finalize(ins);
                return fail(sqlite3_errmsg(db));
            }
        }
        sqlite3_finalize(ins);
    }

    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, plan.sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return fail(sqlite3_errmsg(db));
    }
    while (true) {
        const int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            SparqlBinding b;
            for (int c = 0; c < sqlite3_column_count(stmt); ++c) {
                if (sqlite3_column_type(stmt, c) == SQLITE_NULL) continue;
                const char* name = sqlite3_column_name(stmt, c);
                const char* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, c));
                if (name && text) b.values[name] = text;
            }
            res.rows.push_back(std::move(b));
            continue;
        }
        if (rc == SQLITE_DONE) break;
        sqlite3_finalize(stmt);
        return fail(sqlite3_errmsg(db));
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    res.ok = true;
    return res;
}

SparqlResult sparql_update(const std::vector<Quad>& quads, std::string_view update) {
    (void)quads;
    (void)update;
    SparqlResult res;
    res.error = "NODATA:sparql-update-signed-abi-only";
    return res;
}

SparqlResult sparql_query_kg(const cyber::kg::HyperKG& kg, const IriMap& iri,
                             std::string_view query) {
    const std::vector<Quad> quads = export_quads(kg, iri);
    return sparql_query(quads, query);
}

void cap_sparql_rows(SparqlResult& result, std::size_t limit, bool& truncated) {
    truncated = result.rows.size() > limit;
    if (truncated) result.rows.resize(limit);
}

std::string sparql_rows_to_turtle(const SparqlResult& result) {
    /* Turtle is a superset of N-Triples and every binding value is already an
     * N-Triples term, so a row is emitted as a blank-node subject carrying one
     * predicate per bound variable. This keeps the result set lossless without
     * inventing RDF terms that were not in the query answer. */
    std::string out;
    out.reserve(result.rows.size() * 80);
    for (std::size_t r = 0; r < result.rows.size(); ++r) {
        const std::string subject = "_:row" + std::to_string(r);
        for (const auto& [name, value] : result.rows[r].values) {
            out += subject;
            out += " <urn:cyber:sparql:var:";
            out += name; // the lexer only admits [A-Za-z0-9_] variable names
            out += "> ";
            out += value;
            out += " .\n";
        }
    }
    return out;
}

} // namespace cyber::rdf
