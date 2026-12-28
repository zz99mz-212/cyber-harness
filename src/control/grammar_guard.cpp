#include "cyber/grammar_guard.hpp"

#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <utility>

namespace cyber::guard {
namespace {

bool is_space(char c) noexcept {
    return std::isspace(static_cast<unsigned char>(c)) != 0;
}

/* Decode one escape sequence starting at s[i] == '\\'. Advances i past it. */
bool decode_escape(std::string_view s, std::size_t& i, unsigned char* out) {
    if (i + 1 >= s.size()) return false;
    const char e = s[i + 1];
    i += 2;
    switch (e) {
        case 'n': *out = static_cast<unsigned char>('\n'); return true;
        case 'r': *out = static_cast<unsigned char>('\r'); return true;
        case 't': *out = static_cast<unsigned char>('\t'); return true;
        case '0': *out = 0; return true;
        case 'x': {
            if (i + 1 >= s.size()) return false;
            const int hi = std::isxdigit(static_cast<unsigned char>(s[i])) ? s[i] : -1;
            const int lo = std::isxdigit(static_cast<unsigned char>(s[i + 1])) ? s[i + 1] : -1;
            if (hi < 0 || lo < 0) return false;
            auto nib = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                return c - 'A' + 10;
            };
            *out = static_cast<unsigned char>((nib(static_cast<char>(hi)) << 4) |
                                              nib(static_cast<char>(lo)));
            i += 2;
            return true;
        }
        default: *out = static_cast<unsigned char>(e); return true;
    }
}

/* Split an alternative into symbols. Quoted literals and classes may contain
 * spaces, so they are scanned to their closing delimiter. */
std::vector<std::string> tokenize(std::string_view alt) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < alt.size()) {
        while (i < alt.size() && is_space(alt[i])) ++i;
        if (i >= alt.size()) break;
        const std::size_t start = i;
        if (alt[i] == '\'') {
            ++i;
            while (i < alt.size()) {
                if (alt[i] == '\\' && i + 1 < alt.size()) {
                    i += 2;
                    continue;
                }
                if (alt[i] == '\'') {
                    ++i;
                    break;
                }
                ++i;
            }
        } else if (alt[i] == '[') {
            ++i;
            while (i < alt.size()) {
                if (alt[i] == '\\' && i + 1 < alt.size()) {
                    i += 2;
                    continue;
                }
                if (alt[i] == ']') {
                    ++i;
                    break;
                }
                ++i;
            }
        } else {
            while (i < alt.size() && !is_space(alt[i])) ++i;
        }
        out.emplace_back(alt.substr(start, i - start));
    }
    return out;
}

bool parse_class(std::string_view src, std::array<bool, 256>* out,
                 std::string* err) {
    if (src.size() < 2 || src.front() != '[' || src.back() != ']') {
        *err = "invalid grammar: unterminated byte class '" + std::string(src) + "'";
        return false;
    }
    std::array<bool, 256> set{};
    set.fill(false);
    std::size_t i = 1;
    bool negate = false;
    if (i + 1 < src.size() && src[i] == '^') {
        negate = true;
        ++i;
    }
    bool any = false;
    while (i + 1 < src.size()) {
        if (src[i] == ']') break; /* only the final ']' is unescaped */
        unsigned char lo = 0;
        if (src[i] == '\\') {
            if (!decode_escape(src, i, &lo)) {
                *err = "invalid grammar: bad escape in class '" + std::string(src) + "'";
                return false;
            }
        } else {
            lo = static_cast<unsigned char>(src[i]);
            ++i;
        }
        if (i + 1 < src.size() && src[i] == '-' && src[i + 1] != ']') {
            ++i;
            unsigned char hi = 0;
            if (src[i] == '\\') {
                if (!decode_escape(src, i, &hi)) {
                    *err = "invalid grammar: bad escape in class '" + std::string(src) + "'";
                    return false;
                }
            } else {
                hi = static_cast<unsigned char>(src[i]);
                ++i;
            }
            if (hi < lo) {
                *err = "invalid grammar: reversed range in class '" + std::string(src) + "'";
                return false;
            }
            for (int b = static_cast<int>(lo); b <= static_cast<int>(hi); ++b) {
                set[static_cast<std::size_t>(b)] = true;
            }
        } else {
            set[lo] = true;
        }
        any = true;
    }
    if (!any) {
        *err = "invalid grammar: empty byte class '" + std::string(src) + "'";
        return false;
    }
    if (negate) {
        for (auto&& b : set) b = !b;
    }
    *out = set;
    return true;
}

std::string escape_display(unsigned char c) {
    switch (c) {
        case '\n': return "\\n";
        case '\r': return "\\r";
        case '\t': return "\\t";
        case '\\': return "\\\\";
        case '\'': return "\\'";
        case '"': return "\\\"";
        default:
            if (c >= 0x20 && c < 0x7f) return std::string(1, static_cast<char>(c));
            return "\\x" + std::string(1, "0123456789abcdef"[c >> 4]) +
                   std::string(1, "0123456789abcdef"[c & 0xf]);
    }
}

char closer_for(char opener) noexcept {
    switch (opener) {
        case '(': return ')';
        case '{': return '}';
        case '[': return ']';
        default: return '?';
    }
}

} // namespace

GrammarGuard::GrammarGuard(Grammar grammar, GrammarLimits limits)
    : grammar_(std::move(grammar)), limits_(limits) {
    std::string err;
    if (!compile(&err)) compile_error_ = err;
}

std::size_t GrammarGuard::StateHash::operator()(const State& s) const noexcept {
    std::size_t h = s.prod;
    h = h * 1000003u + s.dot;
    h = h * 1000003u + s.origin;
    return h;
}

bool GrammarGuard::StateEq::operator()(const State& a, const State& b) const noexcept {
    return a.prod == b.prod && a.dot == b.dot && a.origin == b.origin;
}

bool GrammarGuard::terminal_matches(const Terminal& t, std::string_view input,
                                    std::size_t pos) noexcept {
    if (t.literal) {
        if (pos + t.text.size() > input.size()) return false;
        return input.compare(pos, t.text.size(), t.text) == 0;
    }
    return t.bytes[static_cast<unsigned char>(input[pos])];
}

std::uint32_t GrammarGuard::intern_terminal(const std::string& key, bool literal,
                                           const std::string& text,
                                           const std::array<bool, 256>& bytes) {
    const auto it = terminal_by_key_.find(key);
    if (it != terminal_by_key_.end()) return it->second;
    Terminal t;
    t.literal = literal;
    t.text = text;
    t.bytes = bytes;
    const auto idx = static_cast<std::uint32_t>(terminals_.size());
    terminals_.push_back(std::move(t));
    terminal_by_key_.emplace(key, idx);
    return idx;
}

bool GrammarGuard::parse_symbol(std::string_view tok, Symbol* out, std::string* err) {
    if (tok.empty()) {
        *err = "invalid grammar: empty symbol";
        return false;
    }
    if (tok.front() == '\'') {
        if (tok.size() < 2 || tok.back() != '\'') {
            *err = "invalid grammar: unterminated literal '" + std::string(tok) + "'";
            return false;
        }
        std::string lit;
        std::size_t i = 1;
        const std::size_t end = tok.size() - 1;
        while (i < end) {
            if (tok[i] == '\\') {
                unsigned char b = 0;
                if (!decode_escape(tok, i, &b)) {
                    *err = "invalid grammar: bad escape in literal '" + std::string(tok) + "'";
                    return false;
                }
                lit.push_back(static_cast<char>(b));
            } else {
                lit.push_back(tok[i]);
                ++i;
            }
        }
        if (lit.empty()) {
            *err = "invalid grammar: empty literal (use an empty alternative for epsilon)";
            return false;
        }
        out->terminal = true;
        out->index = intern_terminal("L:" + lit, true, lit, {});
        return true;
    }
    if (tok.front() == '[') {
        std::array<bool, 256> cls{};
        if (!parse_class(tok, &cls, err)) return false;
        out->terminal = true;
        out->index = intern_terminal("C:" + std::string(tok), false, std::string(tok), cls);
        return true;
    }
    const auto it = nonterminals_.find(std::string(tok));
    if (it == nonterminals_.end()) {
        *err = "invalid grammar: unknown nonterminal '" + std::string(tok) + "'";
        return false;
    }
    out->terminal = false;
    out->index = it->second;
    return true;
}

bool GrammarGuard::compile(std::string* err) {
    if (grammar_.rules.empty()) {
        *err = "invalid grammar: no rules";
        return false;
    }
    for (const auto& r : grammar_.rules) {
        if (r.lhs.empty()) {
            *err = "invalid grammar: empty rule lhs";
            return false;
        }
        if (r.alternatives.empty()) {
            *err = "invalid grammar: rule '" + r.lhs + "' has no alternatives";
            return false;
        }
        nonterminals_.emplace(r.lhs, static_cast<std::uint32_t>(nonterminals_.size()));
    }
    start_nt_ = nonterminals_.at(grammar_.rules.front().lhs);

    /* Production 0 is the augmentation  __start -> start. */
    const auto aug = static_cast<std::uint32_t>(nonterminals_.size());
    productions_.push_back(Production{aug, {Symbol{false, start_nt_}}});
    start_prod_ = 0;

    for (const auto& r : grammar_.rules) {
        const std::uint32_t lhs = nonterminals_.at(r.lhs);
        for (const auto& alt : r.alternatives) {
            Production p;
            p.lhs = lhs;
            for (const auto& tok : tokenize(alt)) {
                Symbol sym;
                if (!parse_symbol(tok, &sym, err)) return false;
                p.rhs.push_back(sym);
            }
            if (p.rhs.size() > limits_.max_rhs) {
                *err = "invalid grammar: rhs longer than limit";
                return false;
            }
            productions_.push_back(std::move(p));
            if (productions_.size() > limits_.max_productions) {
                *err = "invalid grammar: too many productions";
                return false;
            }
        }
    }

    auto has_literal = [this](std::string_view s) {
        for (const auto& t : terminals_) {
            if (t.literal && t.text == s) return true;
        }
        return false;
    };
    has_paren_        = has_literal("(");
    has_brace_        = has_literal("{");
    has_bracket_      = has_literal("[");
    has_dquote_       = has_literal("\"");
    has_squote_       = has_literal("'");
    has_line_comment_ = has_literal("/");
    has_block_comment_ = has_literal("/") && has_literal("*");
    has_fence_        = has_literal("```");
    return true;
}

bool GrammarGuard::grammar_ok(std::string* err) const {
    if (compile_error_.empty()) {
        if (err != nullptr) err->clear();
        return true;
    }
    if (err != nullptr) *err = compile_error_;
    return false;
}

bool GrammarGuard::parse_earley(std::string_view input, std::size_t* furthest,
                                std::vector<std::uint32_t>* expected,
                                std::array<bool, 256>* next_mask,
                                std::string* err) const {
    const std::size_t n = input.size();
    if (n > limits_.max_input) {
        *err = "NODATA:input-too-large";
        return false;
    }

    struct ItemSet {
        std::vector<State>                                 items;
        std::unordered_set<State, StateHash, StateEq>      seen;
        /* lhs of every completed item whose origin is this position: an
         * epsilon derivation. A waiter added AFTER that completion still has
         * to advance over it, which a plain worklist misses. */
        std::unordered_set<std::uint32_t>                  nullable_completed;
    };
    std::vector<ItemSet> sets(n + 1);
    std::size_t total = 0;
    bool cap_hit = false;

    auto add = [&](std::size_t pos, const State& s) {
        ItemSet& set = sets[pos];
        if (set.seen.insert(s).second) {
            set.items.push_back(s);
            ++total;
            if (total > limits_.max_states) cap_hit = true;
        }
    };

    add(0, State{start_prod_, 0, 0});

    for (std::size_t i = 0; i <= n && !cap_hit; ++i) {
        ItemSet& set = sets[i];
        for (std::size_t k = 0; k < set.items.size() && !cap_hit; ++k) {
            const State st = set.items[k];
            const Production& p = productions_[st.prod];
            if (st.dot < p.rhs.size()) {
                const Symbol sym = p.rhs[st.dot];
                if (!sym.terminal) {
                    for (std::uint32_t pi = 0; pi < productions_.size() && !cap_hit; ++pi) {
                        if (productions_[pi].lhs == sym.index) {
                            add(i, State{pi, 0, static_cast<std::uint32_t>(i)});
                        }
                    }
                    /* The prediction above is a no-op when every production of
                     * sym is already in the set. If sym has ALREADY completed
                     * here as an epsilon derivation, this later-added waiter
                     * still has to skip over it. */
                    if (set.nullable_completed.count(sym.index) != 0) {
                        add(i, State{st.prod, st.dot + 1, st.origin});
                    }
                } else if (i < n && terminal_matches(terminals_[sym.index], input, i)) {
                    /* Literal terminals may span several bytes; the next
                     * Earley position is the end of the matched token. */
                    const Terminal& t = terminals_[sym.index];
                    const std::size_t len = t.literal ? t.text.size() : 1;
                    add(i + len, State{st.prod, st.dot + 1, st.origin});
                }
            } else {
                /* Completion: advance every item in the origin set that was
                 * waiting for this nonterminal. The origin set is stable for
                 * origin < i and grows in place for origin == i (nullable /
                 * left recursion), so index rather than iterate a copy. */
                const std::uint32_t lhs = p.lhs;
                const std::uint32_t origin = st.origin;
                if (origin == i) set.nullable_completed.insert(lhs);
                for (std::size_t q = 0; q < sets[origin].items.size() && !cap_hit; ++q) {
                    const State w = sets[origin].items[q];
                    const Production& wp = productions_[w.prod];
                    if (w.dot < wp.rhs.size() && !wp.rhs[w.dot].terminal &&
                        wp.rhs[w.dot].index == lhs) {
                        add(i, State{w.prod, w.dot + 1, w.origin});
                    }
                }
            }
        }
    }

    last_states_ = total;
    if (cap_hit) {
        *err = "NODATA:state-cap";
        return false;
    }

    std::size_t far = 0;
    for (std::size_t i = 0; i <= n; ++i) {
        if (!sets[i].items.empty()) far = i;
    }
    *furthest = far;

    expected->clear();
    std::unordered_set<std::uint32_t> seen_expected;
    for (const State& s : sets[far].items) {
        const Production& p = productions_[s.prod];
        if (s.dot < p.rhs.size() && p.rhs[s.dot].terminal &&
            seen_expected.insert(p.rhs[s.dot].index).second) {
            expected->push_back(p.rhs[s.dot].index);
        }
    }

    /* Next-byte mask: a byte is allowed when some live Earley item can consume
     * it. Items waiting on a literal may sit at an earlier position than
     * `far` when the input only partly matched that literal (the recognizer
     * advances on whole literals), so every position is inspected: at p the
     * remaining input must be a proper prefix of the literal. A byte class
     * consumes exactly one byte, so it only counts at the end of the input. */
    if (next_mask != nullptr) {
        next_mask->fill(false);
        for (std::size_t p = 0; p <= n; ++p) {
            if (sets[p].items.empty()) continue;
            const std::string_view rem = input.substr(p);
            for (const State& s : sets[p].items) {
                const Production& prod = productions_[s.prod];
                if (s.dot >= prod.rhs.size() || !prod.rhs[s.dot].terminal) continue;
                const Terminal& t = terminals_[prod.rhs[s.dot].index];
                if (t.literal) {
                    if (rem.size() < t.text.size() &&
                        t.text.compare(0, rem.size(), rem) == 0) {
                        (*next_mask)[static_cast<unsigned char>(t.text[rem.size()])] = true;
                    }
                } else if (p == n) {
                    for (std::size_t b = 0; b < 256; ++b) {
                        if (t.bytes[b]) (*next_mask)[b] = true;
                    }
                }
            }
        }
    }

    if (sets[n].seen.count(State{start_prod_, 1, 0}) != 0) {
        *err = "";
        return true;
    }
    *err = "parse-error: no derivation";
    return false;
}

bool GrammarGuard::matches(std::string_view input, std::string* err) const {
    if (!grammar_ok(err)) return false;
    std::size_t furthest = 0;
    std::vector<std::uint32_t> expected;
    std::string perr;
    const bool ok = parse_earley(input, &furthest, &expected, nullptr, &perr);
    if (ok) {
        if (err != nullptr) err->clear();
        return true;
    }
    if (err != nullptr) {
        if (perr.rfind("NODATA:", 0) == 0) {
            *err = perr;
        } else {
            *err = "parse-error: no derivation (furthest byte " +
                   std::to_string(furthest) + ")";
        }
    }
    return false;
}

std::string GrammarGuard::scan_hint(std::string_view input) const {
    std::vector<std::pair<char, std::size_t>> stack;
    bool in_line = false;
    bool in_block = false;
    bool in_str = false;
    bool in_chr = false;
    char quote = 0;
    std::size_t lit_start = 0;
    std::size_t block_start = 0;
    bool fence_open = false;
    std::size_t fence_start = 0;
    bool at_line_start = true;

    const std::size_t n = input.size();
    for (std::size_t i = 0; i < n;) {
        const char c = input[i];
        if (in_line) {
            if (c == '\n') {
                in_line = false;
                at_line_start = true;
            }
            ++i;
            continue;
        }
        if (in_block) {
            if (c == '*' && i + 1 < n && input[i + 1] == '/') {
                in_block = false;
                i += 2;
            } else {
                if (c == '\n') at_line_start = true;
                ++i;
            }
            continue;
        }
        if (in_str || in_chr) {
            if (c == '\\' && i + 1 < n) {
                i += 2;
                continue;
            }
            if (c == '\n') {
                /* A bare newline cannot be part of a C++ literal. Report it
                 * as unterminated at the newline so the hint points at the
                 * literal that was left open. */
                return std::string("unterminated ") + (in_str ? "string" : "char") +
                       " literal: missing closing '" + quote + "' (opened at byte " +
                       std::to_string(lit_start) + ")";
            }
            if (c == quote) {
                in_str = false;
                in_chr = false;
            }
            ++i;
            at_line_start = false;
            continue;
        }

        if (has_line_comment_ && c == '/' && i + 1 < n && input[i + 1] == '/') {
            in_line = true;
            i += 2;
            continue;
        }
        if (has_block_comment_ && c == '/' && i + 1 < n && input[i + 1] == '*') {
            in_block = true;
            block_start = i;
            i += 2;
            continue;
        }
        if (has_dquote_ && c == '"') {
            in_str = true;
            quote = '"';
            lit_start = i;
            ++i;
            at_line_start = false;
            continue;
        }
        if (has_squote_ && c == '\'') {
            in_chr = true;
            quote = '\'';
            lit_start = i;
            ++i;
            at_line_start = false;
            continue;
        }
        if (has_fence_ && c == '`' && i + 2 < n && input[i + 1] == '`' &&
            input[i + 2] == '`' && at_line_start) {
            fence_open = !fence_open;
            if (fence_open) fence_start = i;
            i += 3;
            at_line_start = false;
            continue;
        }
        if (c == '\n') {
            at_line_start = true;
            ++i;
            continue;
        }
        at_line_start = false;

        const bool opener = (has_paren_ && c == '(') || (has_brace_ && c == '{') ||
                            (has_bracket_ && c == '[');
        const bool closer = (has_paren_ && c == ')') || (has_brace_ && c == '}') ||
                            (has_bracket_ && c == ']');
        if (opener) {
            stack.emplace_back(c, i);
        } else if (closer) {
            const char want = c == ')' ? '(' : (c == ']' ? '[' : '{');
            if (stack.empty()) {
                return "unexpected closing '" + std::string(1, c) + "' at byte " +
                       std::to_string(i) + " (no matching opener)";
            }
            if (stack.back().first != want) {
                const auto& top = stack.back();
                return "mismatched closing '" + std::string(1, c) + "' at byte " +
                       std::to_string(i) + ": expected '" +
                       std::string(1, closer_for(top.first)) + "' to close '" +
                       std::string(1, top.first) + "' opened at byte " +
                       std::to_string(top.second);
            }
            stack.pop_back();
        }
        ++i;
    }

    if (in_str) {
        return "unterminated string literal: missing closing '\"' (opened at byte " +
               std::to_string(lit_start) + ")";
    }
    if (in_chr) {
        return "unterminated char literal: missing closing '\\'' (opened at byte " +
               std::to_string(lit_start) + ")";
    }
    if (in_block) {
        return "unterminated block comment: missing closing '*/' (opened at byte " +
               std::to_string(block_start) + ")";
    }
    if (fence_open) {
        return "missing closing code fence ``` (opened at byte " +
               std::to_string(fence_start) + ")";
    }
    if (!stack.empty()) {
        const auto& top = stack.back();
        return "missing closing '" + std::string(1, closer_for(top.first)) +
               "' for '" + std::string(1, top.first) + "' opened at byte " +
               std::to_string(top.second);
    }
    return {};
}

bool GrammarGuard::next_token_mask(std::span<const std::uint8_t> prefix,
                                   std::span<std::uint8_t> mask_out,
                                   std::string* err) const {
    if (mask_out.size() < 256) {
        if (err != nullptr) *err = "NODATA:mask-size";
        return false;
    }
    std::string gerr;
    if (!grammar_ok(&gerr)) {
        if (err != nullptr) *err = gerr;
        return false;
    }
    const std::string_view input(reinterpret_cast<const char*>(prefix.data()), prefix.size());
    std::array<bool, 256> mask{};
    std::size_t furthest = 0;
    std::vector<std::uint32_t> expected;
    std::string perr;
    const bool complete = parse_earley(input, &furthest, &expected, &mask, &perr);
    if (perr.rfind("NODATA:", 0) == 0) {
        if (err != nullptr) *err = perr;
        return false;
    }
    std::size_t allowed = 0;
    for (const bool b : mask) allowed += b ? 1u : 0u;
    if (!complete && allowed == 0) {
        if (err != nullptr) {
            *err = "parse-error: no derivation (prefix dead at byte " +
                   std::to_string(furthest) + ")";
        }
        return false;
    }
    for (std::size_t i = 0; i < 256; ++i) mask_out[i] = mask[i] ? 1 : 0;
    for (std::size_t i = 256; i < mask_out.size(); ++i) mask_out[i] = 0;
    if (err != nullptr) err->clear();
    return true;
}

bool GrammarGuard::next_token_mask(std::string_view prefix, std::span<std::uint8_t> mask_out,
                                   std::string* err) const {
    return next_token_mask(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(prefix.data()),
                                      prefix.size()),
        mask_out, err);
}

std::vector<TokenMaskEntry> GrammarGuard::next_token_mask(
    std::string_view prefix, std::span<const VocabToken> vocab,
    std::span<const std::string> banned_tokens, std::string* err) const {
    std::vector<TokenMaskEntry> out;
    out.reserve(vocab.size());
    std::string gerr;
    if (!grammar_ok(&gerr)) {
        if (err != nullptr) *err = gerr;
        return {};
    }

    for (const VocabToken& tok : vocab) {
        TokenMaskEntry entry;
        entry.id = tok.id;

        bool banned = tok.text.empty();
        for (const std::string& b : banned_tokens) {
            if (!b.empty() && tok.text.find(b) != std::string::npos) {
                banned = true;
                break;
            }
        }

        bool viable = !banned;
        std::string current(prefix);
        for (std::size_t i = 0; i < tok.text.size() && viable; ++i) {
            std::array<std::uint8_t, 256> mask{};
            std::string merr;
            if (!next_token_mask(current, mask, &merr)) {
                if (merr.rfind("NODATA:", 0) == 0) {
                    if (err != nullptr) *err = merr;
                    return {};
                }
                viable = false; /* ordinary dead prefix */
                break;
            }
            const unsigned char b = static_cast<unsigned char>(tok.text[i]);
            if (mask[b] == 0) {
                viable = false;
                break;
            }
            current.push_back(tok.text[i]);
        }
        entry.allowed = viable;
        out.push_back(std::move(entry));
    }
    if (err != nullptr) err->clear();
    return out;
}

GrammarPrefixTracker::GrammarPrefixTracker(const GrammarGuard& guard) : guard_(&guard) {}

bool GrammarPrefixTracker::viable(std::size_t length, std::string* why) const {
    std::array<std::uint8_t, 256> mask{};
    const std::string_view prefix(prefix_.data(), length);
    std::string err;
    if (guard_->next_token_mask(prefix, mask, &err)) return true;
    if (why != nullptr) *why = err;
    return false;
}

bool GrammarPrefixTracker::feed(std::string_view bytes, std::string* err) {
    if (failed_) {
        if (err != nullptr) *err = violation_;
        return false;
    }
    const std::size_t old_size = prefix_.size();
    prefix_.append(bytes);

    std::string why;
    if (viable(prefix_.size(), &why)) {
        if (err != nullptr) err->clear();
        return true;
    }

    /* A NODATA is not a dead prefix: report it as-is and stop. */
    if (why.rfind("NODATA:", 0) == 0) {
        failed_    = true;
        violation_ = "grammar-violation:" + why;
        prefix_.resize(old_size);
        if (err != nullptr) *err = violation_;
        return false;
    }

    /* Viability is monotone (a viable prefix has every prefix viable), so
     * binary-search the first dead length in (old_size, prefix_.size()]. */
    std::size_t lo = old_size;                 /* known viable */
    std::size_t hi = prefix_.size();           /* known dead   */
    while (hi - lo > 1) {
        const std::size_t mid = lo + (hi - lo) / 2;
        if (viable(mid, nullptr)) lo = mid; else hi = mid;
    }
    const std::size_t bad_index = hi - 1;
    const unsigned char bad = static_cast<unsigned char>(prefix_[bad_index]);

    std::array<std::uint8_t, 256> mask{};
    std::string mask_err;
    std::string detail;
    if (guard_->next_token_mask(std::string_view(prefix_.data(), bad_index), mask, &mask_err)) {
        detail = "forbidden byte 0x";
        detail += "0123456789abcdef"[bad >> 4];
        detail += "0123456789abcdef"[bad & 0xf];
    } else {
        detail = mask_err;
    }

    failed_    = true;
    violation_ = "grammar-violation:byte " + std::to_string(bad_index) + ":" + detail;
    prefix_.resize(lo);
    if (err != nullptr) *err = violation_;
    return false;
}

bool GrammarPrefixTracker::complete(std::string* err) const {
    std::string merr;
    if (guard_->matches(prefix_, &merr)) {
        if (err != nullptr) err->clear();
        return true;
    }
    if (err != nullptr) *err = merr;
    return false;
}

std::string GrammarGuard::repair_hint(std::string_view input) const {
    std::string gerr;
    if (!grammar_ok(&gerr)) return gerr;
    if (input.size() > limits_.max_input) return "NODATA:input-too-large";

    std::size_t furthest = 0;
    std::vector<std::uint32_t> expected;
    std::string perr;
    if (parse_earley(input, &furthest, &expected, nullptr, &perr)) return {};
    if (perr.rfind("NODATA:", 0) == 0) return perr;

    std::string hint = scan_hint(input);
    if (!hint.empty()) return hint;

    if (furthest >= input.size()) {
        std::string out = "unexpected end of input at byte " + std::to_string(furthest);
        if (!expected.empty()) {
            out += "; expected one of:";
            std::size_t shown = 0;
            for (const std::uint32_t idx : expected) {
                if (shown++ == 6) {
                    out += " ...";
                    break;
                }
                const Terminal& t = terminals_[idx];
                out += " ";
                if (t.literal) out += "'" + t.text + "'";
                else out += t.text;
            }
        }
        return out;
    }
    const unsigned char bad = static_cast<unsigned char>(input[furthest]);
    std::string out = "unexpected byte '" + escape_display(bad) + "' at byte " +
                      std::to_string(furthest);
    if (!expected.empty()) {
        out += "; expected one of:";
        std::size_t shown = 0;
        for (const std::uint32_t idx : expected) {
            if (shown++ == 6) {
                out += " ...";
                break;
            }
            const Terminal& t = terminals_[idx];
            out += " ";
            if (t.literal) out += "'" + t.text + "'";
            else out += t.text;
        }
    }
    return out;
}

Grammar balanced_cpp_body() {
    Grammar g;
    g.name = "balanced_cpp_body";
    g.rules = {
        {"body", {"element body", ""}},
        {"element",
         {"'(' body ')'", "'{' body '}'", "'[' body ']'", "string", "char_lit",
          "slash", "star", "other"}},
        {"other", {"[^(){}[\\]\"'/*\\n]", "'\\n'"}},
        /* '/' and '*' are routed through pair-consuming rules so a slash
         * followed by star can only be an (eventually terminated) block
         * comment and a double slash a line comment; they cannot be split
         * into ordinary bytes. */
        {"slash", {"'/' slash_tail"}},
        {"slash_tail", {"'/' line_tail", "'*' blk_tail", "[^/*]"}},
        {"star", {"'*' [^/]"}},
        {"string", {"'\"' str_tail"}},
        {"str_tail", {"str_char str_tail", "'\"'"}},
        {"str_char", {"'\\\\' [^\\n]", "[^\"\\\\\\n]"}},
        {"char_lit", {"'\\'' chr_tail"}},
        {"chr_tail", {"chr_char chr_tail", "'\\''"}},
        {"chr_char", {"'\\\\' [^\\n]", "[^'\\\\\\n]"}},
        {"line_tail", {"[^\\n] line_tail", ""}},
        {"blk_tail", {"[^*] blk_tail", "'*' blk_after"}},
        {"blk_after", {"'/'", "[^/] blk_tail"}},
    };
    return g;
}

Grammar fenced_code() {
    Grammar g;
    g.name = "fenced_code";
    g.rules = {
        {"fenced", {"fence_open content fence_close"}},
        {"fence_open", {"'```' '\\n'", "'```' lang '\\n'"}},
        {"lang", {"lang_char lang_tail"}},
        {"lang_tail", {"lang_char lang_tail", ""}},
        {"lang_char", {"[A-Za-z0-9_+-]"}},
        {"content", {"fenced_line content", ""}},
        {"fenced_line", {"line_body '\\n'"}},
        {"line_body", {"line_char line_body", ""}},
        {"line_char", {"[^\\n]"}},
        {"fence_close", {"'```'", "'```' '\\n'"}},
    };
    return g;
}

/* Strict JSON (RFC 8259): one value surrounded by optional whitespace.
 * Numbers require a digit after '.' and after an exponent; strings reject
 * raw control bytes and accept only the seven named escapes plus \uXXXX. */
Grammar balanced_json() {
    Grammar g;
    g.name = "balanced_json";
    g.rules = {
        {"json", {"ws value ws"}},
        {"ws", {"' ' ws", "'\\t' ws", "'\\n' ws", "'\\r' ws", ""}},
        {"value", {"object", "array", "string", "number", "'true'", "'false'", "'null'"}},
        {"object", {"'{' ws '}'", "'{' ws members ws '}'"}},
        {"members", {"member rest_member"}},
        {"rest_member", {"ws ',' ws member rest_member", ""}},
        {"member", {"string ws ':' ws value"}},
        {"array", {"'[' ws ']'", "'[' ws elements ws ']'"}},
        {"elements", {"value rest_element"}},
        {"rest_element", {"ws ',' ws value rest_element", ""}},
        {"string", {"'\"' str_chars '\"'"}},
        {"str_chars", {"str_char str_chars", ""}},
        {"str_char", {"'\\\\' escape", "[^\"\\x00-\\x1f\\\\]"}},
        {"escape", {"[\"\\\\/bfnrt]", "'u' hex hex hex hex"}},
        {"hex", {"[0-9a-fA-F]"}},
        {"number", {"'-' int frac exp", "'-' int frac", "'-' int exp", "'-' int",
                    "int frac exp", "int frac", "int exp", "int"}},
        {"int", {"'0'", "[1-9] digits"}},
        {"digits", {"[0-9] digits", ""}},
        {"digits1", {"[0-9] digits"}},
        {"frac", {"'.' digits1"}},
        {"exp", {"[eE] digits1", "[eE] sign digits1"}},
        {"sign", {"'+'", "'-'"}},
    };
    return g;
}

/* ===================== GBNF text <-> Grammar ===================== */

namespace {

std::string hex2(unsigned char c) {
    std::string out("00");
    out[0] = "0123456789abcdef"[c >> 4];
    out[1] = "0123456789abcdef"[c & 0xf];
    return out;
}

/* Bytes -> the single-quoted literal syntax this Grammar uses. */
std::string grammar_literal(const std::string& bytes) {
    std::string out = "'";
    for (const unsigned char c : bytes) {
        switch (c) {
            case '\'': out += "\\'"; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            case 0:    out += "\\0"; break;
            default:
                if (c < 0x20 || c >= 0x7f) out += "\\x" + hex2(c);
                else out.push_back(static_cast<char>(c));
                break;
        }
    }
    out += '\'';
    return out;
}

/* Bytes -> a GBNF double-quoted string (llama.cpp grammar syntax). */
std::string gbnf_string(const std::string& bytes) {
    std::string out = "\"";
    for (const unsigned char c : bytes) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c == 0x7f) out += "\\x" + hex2(c);
                else out.push_back(static_cast<char>(c));
                break;
        }
    }
    out += '"';
    return out;
}

/* Body of one single-quoted literal token (quotes included) -> bytes. */
std::string decode_literal(const std::string& tok) {
    std::string out;
    std::size_t i = 1;
    const std::size_t end = tok.size() > 0 ? tok.size() - 1 : 0;
    while (i < end) {
        if (tok[i] == '\\') {
            unsigned char b = 0;
            if (!decode_escape(tok, i, &b)) {
                out.push_back(tok[i]);
                ++i;
                continue;
            }
            out.push_back(static_cast<char>(b));
        } else {
            out.push_back(tok[i]);
            ++i;
        }
    }
    return out;
}

struct GbnfToken {
    enum class Kind { Ident, Literal, Class, Assign, Bar } kind = Kind::Ident;
    std::string text;
};

bool gbnf_lex(std::string_view s, std::vector<GbnfToken>* out, std::string* err) {
    std::size_t i = 0;
    while (i < s.size()) {
        const char c = s[i];
        if (is_space(c)) {
            ++i;
            continue;
        }
        if (c == '#') {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (c == ':' && i + 2 < s.size() && s[i + 1] == ':' && s[i + 2] == '=') {
            out->push_back(GbnfToken{GbnfToken::Kind::Assign, "::="});
            i += 3;
            continue;
        }
        if (c == '|') {
            out->push_back(GbnfToken{GbnfToken::Kind::Bar, "|"});
            ++i;
            continue;
        }
        if (c == '"') {
            ++i;
            std::string bytes;
            bool closed = false;
            while (i < s.size()) {
                if (s[i] == '"') {
                    ++i;
                    closed = true;
                    break;
                }
                if (s[i] == '\\') {
                    unsigned char b = 0;
                    if (!decode_escape(s, i, &b)) {
                        *err = "NODATA:gbnf-bad-escape";
                        return false;
                    }
                    bytes.push_back(static_cast<char>(b));
                } else {
                    bytes.push_back(s[i]);
                    ++i;
                }
            }
            if (!closed) {
                *err = "NODATA:gbnf-unterminated-string";
                return false;
            }
            out->push_back(GbnfToken{GbnfToken::Kind::Literal, std::move(bytes)});
            continue;
        }
        if (c == '[') {
            const std::size_t start = i;
            ++i;
            while (i < s.size()) {
                if (s[i] == '\\' && i + 1 < s.size()) {
                    i += 2;
                    continue;
                }
                if (s[i] == ']') {
                    ++i;
                    break;
                }
                ++i;
            }
            out->push_back(GbnfToken{GbnfToken::Kind::Class,
                                     std::string(s.substr(start, i - start))});
            continue;
        }
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-') {
            const std::size_t start = i;
            while (i < s.size() &&
                   (std::isalnum(static_cast<unsigned char>(s[i])) || s[i] == '_' ||
                    s[i] == '-')) {
                ++i;
            }
            out->push_back(GbnfToken{GbnfToken::Kind::Ident,
                                     std::string(s.substr(start, i - start))});
            continue;
        }
        *err = "NODATA:gbnf-unsupported:";
        *err += c;
        return false;
    }
    return true;
}

} // namespace

std::string to_gbnf(const Grammar& grammar) {
    std::string out;
    for (const Rule& rule : grammar.rules) {
        out += rule.lhs;
        out += " ::= ";
        for (std::size_t a = 0; a < rule.alternatives.size(); ++a) {
            if (a != 0) out += " | ";
            const std::vector<std::string> tokens = tokenize(rule.alternatives[a]);
            if (tokens.empty()) {
                out += "\"\"";
                continue;
            }
            for (std::size_t t = 0; t < tokens.size(); ++t) {
                if (t != 0) out += ' ';
                const std::string& tok = tokens[t];
                if (tok.front() == '\'') out += gbnf_string(decode_literal(tok));
                else out += tok;
            }
        }
        out += '\n';
    }
    return out;
}

GbnfParseResult parse_gbnf(std::string_view text) {
    GbnfParseResult res;
    std::vector<GbnfToken> toks;
    if (!gbnf_lex(text, &toks, &res.error)) return res;

    std::size_t i = 0;
    while (i < toks.size()) {
        if (toks[i].kind != GbnfToken::Kind::Ident) {
            res.error = "NODATA:gbnf-expected-rule-name";
            return res;
        }
        Rule rule;
        rule.lhs = toks[i].text;
        ++i;
        if (i >= toks.size() || toks[i].kind != GbnfToken::Kind::Assign) {
            res.error = "NODATA:gbnf-expected-assign:" + rule.lhs;
            return res;
        }
        ++i;

        std::string alt;
        for (;;) {
            if (i >= toks.size()) {
                rule.alternatives.push_back(alt);
                break;
            }
            const GbnfToken& t = toks[i];
            if (t.kind == GbnfToken::Kind::Bar) {
                rule.alternatives.push_back(alt);
                alt.clear();
                ++i;
                continue;
            }
            if (t.kind == GbnfToken::Kind::Ident && i + 1 < toks.size() &&
                toks[i + 1].kind == GbnfToken::Kind::Assign) {
                rule.alternatives.push_back(alt);
                break;
            }
            if (t.kind == GbnfToken::Kind::Ident || t.kind == GbnfToken::Kind::Class) {
                if (!alt.empty()) alt += ' ';
                alt += t.text;
                ++i;
                continue;
            }
            if (t.kind == GbnfToken::Kind::Literal) {
                /* An empty GBNF string is the epsilon production. */
                if (!t.text.empty()) {
                    if (!alt.empty()) alt += ' ';
                    alt += grammar_literal(t.text);
                }
                ++i;
                continue;
            }
            res.error = "NODATA:gbnf-unexpected-token";
            return res;
        }
        res.grammar.rules.push_back(std::move(rule));
    }
    if (res.grammar.rules.empty()) {
        res.error = "NODATA:gbnf-empty";
        return res;
    }
    res.grammar.name = "gbnf";
    res.ok = true;
    return res;
}

/* ===================== JSON-Schema -> Grammar ===================== */

namespace {

std::string json_string_of(const std::string& bytes) {
    std::string out = "\"";
    for (const unsigned char c : bytes) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) out += "\\u" + std::string("00") + hex2(c);
                else out.push_back(static_cast<char>(c));
                break;
        }
    }
    out += '"';
    return out;
}

class SchemaCompiler {
public:
    SchemaGrammar run(std::string_view text);

private:
    static constexpr int         kMaxDepth             = 32;
    static constexpr std::size_t kMaxProductions       = 4096;
    static constexpr std::size_t kMaxObjectProperties  = 6;

    bool fail(const std::string& why) {
        if (err_.empty()) err_ = why;
        return false;
    }
    bool check_keys(const json::Value& schema, const std::string& path);
    bool compile(const json::Value& schema, const std::string& path, int depth,
                 std::string* nt);
    bool compile_object(const json::Value& schema, const std::string& path, int depth,
                        std::string* nt);
    bool compile_array(const json::Value& schema, const std::string& path, int depth,
                       std::string* nt);
    bool compile_enum(const json::Value& e, const std::string& type,
                      const std::string& path, std::string* nt);
    void add_rule(const std::string& lhs, std::vector<std::string> alternatives);
    void add_shared_rules();
    std::string fresh(const char* prefix) {
        return std::string(prefix) + std::to_string(next_++);
    }

    Grammar     g_;
    std::string err_;
    int         next_        = 0;
    std::size_t productions_ = 0;
    bool        too_large_   = false;
};

void SchemaCompiler::add_rule(const std::string& lhs,
                              std::vector<std::string> alternatives) {
    productions_ += alternatives.size();
    if (productions_ > kMaxProductions) too_large_ = true;
    g_.rules.push_back(Rule{lhs, std::move(alternatives)});
}

void SchemaCompiler::add_shared_rules() {
    add_rule("ws", {"' ' ws", "'\\t' ws", "'\\n' ws", "'\\r' ws", ""});
    add_rule("string", {"'\"' str_chars '\"'"});
    add_rule("str_chars", {"str_char str_chars", ""});
    add_rule("str_char", {"'\\\\' escape", "[^\"\\x00-\\x1f\\\\]"});
    add_rule("escape", {"[\"\\\\/bfnrt]", "'u' hex hex hex hex"});
    add_rule("hex", {"[0-9a-fA-F]"});
    add_rule("integer", {"'-' int", "int"});
    add_rule("int", {"'0'", "[1-9] digits"});
    add_rule("digits", {"[0-9] digits", ""});
    add_rule("digits1", {"[0-9] digits"});
    add_rule("number", {"'-' num", "num"});
    add_rule("num", {"int frac exp", "int frac", "int exp", "int"});
    add_rule("frac", {"'.' digits1"});
    add_rule("exp", {"[eE] digits1", "[eE] sign digits1"});
    add_rule("sign", {"'+'", "'-'"});
    add_rule("boolean", {"'true'", "'false'"});
}

bool SchemaCompiler::check_keys(const json::Value& schema, const std::string& path) {
    static const std::unordered_set<std::string> kAllowed = {
        "type", "enum", "properties", "required", "additionalProperties", "items",
        "description", "title", "$schema", "$id", "default", "examples",
    };
    for (const auto& [key, value] : schema.fields) {
        (void)value;
        if (kAllowed.count(key) == 0) {
            /* Unknown/unsupported keyword: refuse, never compile a permissive
             * grammar that silently drops the constraint. */
            return fail("NODATA:schema-unsupported-keyword:" + key + ":" + path);
        }
    }
    return true;
}

bool SchemaCompiler::compile_enum(const json::Value& e, const std::string& type,
                                  const std::string& path, std::string* nt) {
    if (e.kind != json::Value::Kind::Array || e.items.empty()) {
        return fail("NODATA:schema-invalid:enum:" + path);
    }
    std::vector<std::string> alts;
    for (const json::Value& item : e.items) {
        std::string text;
        switch (item.kind) {
            case json::Value::Kind::String:
                if (!type.empty() && type != "string") {
                    return fail("NODATA:schema-invalid:enum-member-type:" + path);
                }
                text = json_string_of(item.text);
                break;
            case json::Value::Kind::Bool:
                if (!type.empty() && type != "boolean") {
                    return fail("NODATA:schema-invalid:enum-member-type:" + path);
                }
                text = item.boolean ? "true" : "false";
                break;
            case json::Value::Kind::Number: {
                if (!type.empty() && type != "integer" && type != "number") {
                    return fail("NODATA:schema-invalid:enum-member-type:" + path);
                }
                const double whole = std::floor(item.number);
                if (type == "integer" && whole != item.number) {
                    return fail("NODATA:schema-invalid:integer-enum-member:" + path);
                }
                char buf[40];
                if (whole == item.number && std::fabs(item.number) < 1e15) {
                    std::snprintf(buf, sizeof(buf), "%lld",
                                  static_cast<long long>(item.number));
                } else {
                    std::snprintf(buf, sizeof(buf), "%.17g", item.number);
                }
                text = buf;
                break;
            }
            default:
                return fail("NODATA:schema-unsupported:enum-value:" + path);
        }
        alts.push_back(grammar_literal(text));
    }
    *nt = fresh("v");
    add_rule(*nt, std::move(alts));
    return true;
}

bool SchemaCompiler::compile_object(const json::Value& schema, const std::string& path,
                                    int depth, std::string* nt) {
    const json::Value* ap = schema.find("additionalProperties");
    if (ap == nullptr) {
        /* JSON Schema defaults to true (anything allowed). A grammar cannot
         * express that without silently dropping the declared properties, so
         * it is a typed refusal instead of a permissive object rule. */
        return fail("NODATA:schema-unsupported:additionalProperties:" + path);
    }
    if (ap->kind != json::Value::Kind::Bool || ap->boolean) {
        return fail("NODATA:schema-unsupported:additionalProperties-not-false:" + path);
    }

    struct Prop {
        std::string       name;
        const json::Value* schema;
    };
    std::vector<Prop> props;
    if (const json::Value* p = schema.find("properties")) {
        if (p->kind != json::Value::Kind::Object) {
            return fail("NODATA:schema-invalid:properties:" + path);
        }
        for (const auto& [name, value] : p->fields) props.push_back(Prop{name, &value});
    }
    std::sort(props.begin(), props.end(),
              [](const Prop& a, const Prop& b) { return a.name < b.name; });
    for (std::size_t i = 1; i < props.size(); ++i) {
        if (props[i].name == props[i - 1].name) {
            return fail("NODATA:schema-invalid:duplicate-property:" + props[i].name);
        }
    }
    if (props.size() > kMaxObjectProperties) {
        return fail("NODATA:schema-too-large:properties:" + path);
    }

    std::vector<std::string> required;
    if (const json::Value* r = schema.find("required")) {
        if (r->kind != json::Value::Kind::Array) {
            return fail("NODATA:schema-invalid:required:" + path);
        }
        for (const json::Value& item : r->items) {
            if (item.kind != json::Value::Kind::String) {
                return fail("NODATA:schema-invalid:required:" + path);
            }
            if (std::find(required.begin(), required.end(), item.text) == required.end()) {
                required.push_back(item.text);
            }
        }
    }
    for (const std::string& name : required) {
        const bool declared = std::any_of(props.begin(), props.end(),
                                         [&](const Prop& p) { return p.name == name; });
        if (!declared) {
            return fail("NODATA:schema-invalid:required-unknown:" + name + ":" + path);
        }
    }

    std::vector<std::string> value_nt(props.size());
    for (std::size_t i = 0; i < props.size(); ++i) {
        if (!compile(*props[i].schema, path + "/" + props[i].name, depth + 1,
                     &value_nt[i])) {
            return false;
        }
    }

    const std::string base = fresh("o");
    const std::size_t n    = props.size();
    const std::uint32_t full = (n >= 32) ? 0u : (1u << n);
    for (std::uint32_t mask = 0; mask < full; ++mask) {
        bool all_required = true;
        for (const std::string& name : required) {
            for (std::size_t i = 0; i < n; ++i) {
                if (props[i].name == name && (mask & (1u << i)) == 0) all_required = false;
            }
        }
        std::vector<std::string> body_alts;
        std::vector<std::string> more_alts;
        if (all_required) {
            body_alts.push_back("ws '}'");
            more_alts.push_back("ws '}'");
        }
        for (std::size_t i = 0; i < n; ++i) {
            if ((mask & (1u << i)) != 0) continue;
            const std::string member =
                grammar_literal(json_string_of(props[i].name)) + " ws ':' ws " + value_nt[i];
            const std::string next = base + "_m" + std::to_string(mask | (1u << i));
            body_alts.push_back("ws " + member + " " + next);
            more_alts.push_back("ws ',' ws " + member + " " + next);
        }
        add_rule(base + "_b" + std::to_string(mask), std::move(body_alts));
        add_rule(base + "_m" + std::to_string(mask), std::move(more_alts));
    }
    if (too_large_) return fail("NODATA:schema-too-large:productions:" + path);

    *nt = fresh("v");
    add_rule(*nt, {"'{' " + base + "_b0"});
    return true;
}

bool SchemaCompiler::compile_array(const json::Value& schema, const std::string& path,
                                   int depth, std::string* nt) {
    const json::Value* items = schema.find("items");
    if (items == nullptr) {
        return fail("NODATA:schema-unsupported:items-missing:" + path);
    }
    if (items->kind != json::Value::Kind::Object) {
        return fail("NODATA:schema-unsupported:tuple-items:" + path);
    }
    std::string item_nt;
    if (!compile(*items, path + "/items", depth + 1, &item_nt)) return false;

    const std::string rest  = fresh("v");
    const std::string elems = fresh("v");
    add_rule(elems, {item_nt + " " + rest});
    add_rule(rest, {"ws ',' ws " + item_nt + " " + rest, ""});
    *nt = fresh("v");
    add_rule(*nt, {"'[' ws ']'", "'[' ws " + elems + " ws ']'"});
    return true;
}

bool SchemaCompiler::compile(const json::Value& schema, const std::string& path,
                             int depth, std::string* nt) {
    if (depth > kMaxDepth) return fail("NODATA:schema-too-deep:" + path);
    if (schema.kind != json::Value::Kind::Object) {
        return fail("NODATA:schema-not-object:" + path);
    }
    if (!check_keys(schema, path)) return false;

    const json::Value* type_v = schema.find("type");
    std::string type;
    if (type_v != nullptr) {
        if (type_v->kind != json::Value::Kind::String) {
            return fail("NODATA:schema-unsupported:type-union:" + path);
        }
        type = type_v->text;
    }

    if (const json::Value* e = schema.find("enum")) {
        /* A structural keyword next to an enum would be silently dropped by
         * the enum branch: refuse instead. */
        if (schema.find("properties") != nullptr || schema.find("required") != nullptr ||
            schema.find("additionalProperties") != nullptr ||
            schema.find("items") != nullptr) {
            return fail("NODATA:schema-invalid:structural-key-with-enum:" + path);
        }
        return compile_enum(*e, type, path, nt);
    }
    if (type.empty()) return fail("NODATA:schema-unsupported:missing-type:" + path);

    const bool object_keys = schema.find("properties") != nullptr ||
                             schema.find("required") != nullptr ||
                             schema.find("additionalProperties") != nullptr;
    if (type != "object" && object_keys) {
        return fail("NODATA:schema-invalid:object-key-on-" + type + ":" + path);
    }
    if (type != "array" && schema.find("items") != nullptr) {
        return fail("NODATA:schema-invalid:items-on-" + type + ":" + path);
    }

    if (type == "object") return compile_object(schema, path, depth, nt);
    if (type == "array") return compile_array(schema, path, depth, nt);
    if (type == "string") {
        *nt = "string";
        return true;
    }
    if (type == "integer") {
        *nt = "integer";
        return true;
    }
    if (type == "number") {
        *nt = "number";
        return true;
    }
    if (type == "boolean") {
        *nt = "boolean";
        return true;
    }
    return fail("NODATA:schema-unsupported:type:" + type + ":" + path);
}

SchemaGrammar SchemaCompiler::run(std::string_view text) {
    SchemaGrammar res;
    const json::ParseResult parsed = json::parse(text, 64);
    if (!parsed.ok) {
        res.error = "NODATA:schema-json:" + std::string(json::parse_error_name(parsed.error)) +
                    "@" + std::to_string(parsed.offset);
        return res;
    }
    add_shared_rules();
    std::string root_nt;
    if (!compile(parsed.value, "$", 0, &root_nt)) {
        res.error = err_;
        return res;
    }
    /* The start symbol is the lhs of the FIRST rule, so the root rule must
     * lead even though the shared rules were emitted first. */
    g_.rules.insert(g_.rules.begin(), Rule{"root", {"ws " + root_nt + " ws"}});
    if (too_large_) {
        res.error = "NODATA:schema-too-large:productions";
        return res;
    }
    res.grammar      = std::move(g_);
    res.grammar.name = "json_schema";
    res.gbnf         = to_gbnf(res.grammar);
    res.ok           = true;
    return res;
}

} // namespace

SchemaGrammar compile_json_schema(std::string_view schema_json) {
    SchemaCompiler compiler;
    return compiler.run(schema_json);
}

} // namespace cyber::guard
