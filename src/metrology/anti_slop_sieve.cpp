/*
 * CW_31_46 · strength-aware `anti_slop` sieve + 13-gram `anti_goodhart`
 * train/eval leakage detector (Plan 31 Appendix F.3, L5).
 *
 * anti_slop is a structural-lexical classifier, not a compiler-AST pass: it
 * masks comments and string/char literals while preserving byte offsets,
 * balances parentheses, extracts every `assert(...)` expression (never
 * `static_assert`) and classifies it STRONG / WEAK_GUARD / TAUTOLOGY.  A
 * clamped-before-assert smokescreen is caught both inline
 * (`std::min(cap, x) <= cap`) and through simple intra-source data flow
 * (`y = std::min(cap, x); assert(y <= cap);`).
 *
 * anti_goodhart counts shared 13-token windows between a train shard and an
 * eval task.  Absence is typed: fewer than 13 tokens on either side is
 * `NODATA:insufficient-tokens`, never a clean 0.0 masquerading as a pass.
 */

#include "cyber/cutwire_synth.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::metrology {

namespace {

bool is_space(char ch) { return std::isspace(static_cast<unsigned char>(ch)) != 0; }

bool is_id_char(char ch) {
    const unsigned char u = static_cast<unsigned char>(ch);
    return std::isalnum(u) != 0 || ch == '_';
}

std::string_view trim(std::string_view text) {
    while (!text.empty() && is_space(text.front())) text.remove_prefix(1);
    while (!text.empty() && is_space(text.back())) text.remove_suffix(1);
    return text;
}

/* Removes all whitespace so `x <= cap`, `x<=cap` and `x < = cap` compare alike. */
std::string compact(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char ch : text) {
        if (!is_space(ch)) out.push_back(ch);
    }
    return out;
}

/* Drops // and block comments while keeping the rest of the expression. */
std::string strip_comments(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        if (text[i] == '/' && i + 1 < text.size() && text[i + 1] == '/') {
            while (i < text.size() && text[i] != '\n') ++i;
        } else if (text[i] == '/' && i + 1 < text.size() && text[i + 1] == '*') {
            i += 2;
            while (i + 1 < text.size() && !(text[i] == '*' && text[i + 1] == '/')) ++i;
            i = std::min(i + 2, text.size());
        } else {
            out.push_back(text[i]);
            ++i;
        }
    }
    return out;
}

/* Same-length copy of `src` where every byte inside a comment, string or char
 * literal is replaced by a space (newlines are preserved).  Offsets therefore
 * still line up with the original source. */
std::string mask_non_code(std::string_view src) {
    enum class State { Code, LineComment, BlockComment, String, Char };
    std::string out(src);
    State state = State::Code;
    for (size_t i = 0; i < src.size(); ++i) {
        const char ch = src[i];
        switch (state) {
            case State::Code:
                if (ch == '/' && i + 1 < src.size() && src[i + 1] == '/') {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    ++i;
                    state = State::LineComment;
                } else if (ch == '/' && i + 1 < src.size() && src[i + 1] == '*') {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    ++i;
                    state = State::BlockComment;
                } else if (ch == '"') {
                    out[i] = ' ';
                    state = State::String;
                } else if (ch == '\'') {
                    out[i] = ' ';
                    state = State::Char;
                }
                break;
            case State::LineComment:
                if (ch == '\n') {
                    state = State::Code;
                } else {
                    out[i] = ' ';
                }
                break;
            case State::BlockComment:
                if (ch == '*' && i + 1 < src.size() && src[i + 1] == '/') {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    ++i;
                    state = State::Code;
                } else if (ch != '\n') {
                    out[i] = ' ';
                }
                break;
            case State::String:
                if (ch == '\\' && i + 1 < src.size()) {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    ++i;
                } else if (ch == '"') {
                    out[i] = ' ';
                    state = State::Code;
                } else if (ch != '\n') {
                    out[i] = ' ';
                }
                break;
            case State::Char:
                if (ch == '\\' && i + 1 < src.size()) {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    ++i;
                } else if (ch == '\'') {
                    out[i] = ' ';
                    state = State::Code;
                } else if (ch != '\n') {
                    out[i] = ' ';
                }
                break;
        }
    }
    return out;
}

/* Index of the ')' matching the '(' at `open`, or npos. */
size_t matching_paren(std::string_view text, size_t open) {
    if (open >= text.size() || text[open] != '(') return std::string_view::npos;
    int depth = 0;
    for (size_t i = open; i < text.size(); ++i) {
        if (text[i] == '(') {
            ++depth;
        } else if (text[i] == ')') {
            --depth;
            if (depth == 0) return i;
        }
    }
    return std::string_view::npos;
}

std::vector<std::string> split_top_level_args(std::string_view args) {
    std::vector<std::string> out;
    if (trim(args).empty()) return out;
    int depth = 0;
    size_t start = 0;
    for (size_t i = 0; i < args.size(); ++i) {
        const char ch = args[i];
        if (ch == '(' || ch == '[' || ch == '{') {
            ++depth;
        } else if (ch == ')' || ch == ']' || ch == '}') {
            --depth;
        } else if (ch == ',' && depth == 0) {
            out.emplace_back(trim(args.substr(start, i - start)));
            start = i + 1;
        }
    }
    out.emplace_back(trim(args.substr(start)));
    return out;
}

struct CallExpr {
    std::string callee;
    std::vector<std::string> args;
    size_t close = 0;
};

/* First `name(...)` call in `expr`, with top-level-comma-split arguments. */
std::optional<CallExpr> extract_call(std::string_view expr, std::string_view name) {
    const size_t pos = expr.find(name);
    if (pos == std::string_view::npos) return std::nullopt;
    const size_t open = expr.find('(', pos + name.size());
    if (open == std::string_view::npos) return std::nullopt;
    const size_t close = matching_paren(expr, open);
    if (close == std::string_view::npos) return std::nullopt;
    CallExpr call;
    call.callee = std::string(name);
    call.args = split_top_level_args(expr.substr(open + 1, close - open - 1));
    call.close = close;
    return call;
}

struct TopLevelOp {
    std::string_view op;
    size_t pos = 0;
};

/* First operator from `ops` (checked in the given order) at parenthesis depth
 * zero.  Longest operators must come first in the list. */
std::optional<TopLevelOp> find_top_level_op(std::string_view expr,
                                           std::initializer_list<std::string_view> ops) {
    int depth = 0;
    for (size_t i = 0; i < expr.size(); ++i) {
        const char ch = expr[i];
        if (ch == '(' || ch == '[' || ch == '{') {
            ++depth;
        } else if (ch == ')' || ch == ']' || ch == '}') {
            --depth;
        } else if (depth == 0) {
            for (const std::string_view op : ops) {
                if (expr.compare(i, op.size(), op) == 0) return TopLevelOp{op, i};
            }
        }
    }
    return std::nullopt;
}

/* An operand with no call, assignment or comparison: safe to treat `a OP a`
 * as a pure tautology when OP is ==, <= or >=. */
bool simple_operand(std::string_view text) {
    if (text.empty()) return false;
    for (const char ch : text) {
        const bool ok = is_id_char(ch) || is_space(ch) || ch == '.' || ch == ':' || ch == '-' ||
                        ch == '+';
        if (!ok) return false;
    }
    return true;
}

bool is_literal_true(std::string_view compact_expr) {
    return compact_expr == "true" || compact_expr == "1" || compact_expr == "True" ||
           compact_expr == "0==0" || compact_expr == "1==1" || compact_expr == "!false" ||
           compact_expr == "true==true" || compact_expr == "false==false";
}

/* `cond || true`, `cond && false` and friends are constant regardless of
 * `cond`; the reverse (`cond || false`) is not. */
bool has_constant_short_circuit(std::string_view compact_expr) {
    auto ends_with = [compact_expr](std::string_view suffix) {
        return compact_expr.size() >= suffix.size() &&
               compact_expr.compare(compact_expr.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    return ends_with("||true") || ends_with("||1") || ends_with("&&false") || ends_with("&&0");
}

bool bound_matches(std::string_view bound, const std::vector<std::string>& args) {
    const std::string needle = compact(bound);
    for (const std::string& arg : args) {
        if (compact(arg) == needle) return true;
    }
    return false;
}

/* Inline clamp tautology: std::min(a,b) <= a|b, std::max(a,b) >= a|b,
 * std::clamp(x,lo,hi) <= hi, std::clamp(x,lo,hi) >= lo. */
bool is_inline_clamp_tautology(std::string_view expr) {
    if (const auto min_call = extract_call(expr, "std::min")) {
        if (const auto op = find_top_level_op(expr, {"<="})) {
            const std::string_view rhs = std::string_view(expr).substr(op->pos + 2);
            if (bound_matches(rhs, min_call->args)) return true;
        }
    }
    if (const auto max_call = extract_call(expr, "std::max")) {
        if (const auto op = find_top_level_op(expr, {">="})) {
            const std::string_view rhs = std::string_view(expr).substr(op->pos + 2);
            if (bound_matches(rhs, max_call->args)) return true;
        }
    }
    if (const auto clamp_call = extract_call(expr, "std::clamp")) {
        if (clamp_call->args.size() >= 3) {
            if (const auto op = find_top_level_op(expr, {"<="})) {
                const std::string_view rhs = std::string_view(expr).substr(op->pos + 2);
                if (compact(rhs) == compact(clamp_call->args[2])) return true;
            }
            if (const auto op = find_top_level_op(expr, {">="})) {
                const std::string_view rhs = std::string_view(expr).substr(op->pos + 2);
                if (compact(rhs) == compact(clamp_call->args[1])) return true;
            }
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Clamp data flow: `y = std::min(cap, x); assert(y <= cap);`           */
/* ------------------------------------------------------------------ */

struct ClampFact {
    size_t pos = 0; // index just past the closing ')'
    std::string var;
    std::vector<std::string> upper_bounds;
    std::vector<std::string> lower_bounds;
};

std::vector<ClampFact> collect_clamp_facts(std::string_view masked) {
    std::vector<ClampFact> facts;
    for (const std::string_view name : {std::string_view("std::min"), std::string_view("std::max"),
                                       std::string_view("std::clamp")}) {
        size_t pos = 0;
        while ((pos = masked.find(name, pos)) != std::string_view::npos) {
            const size_t open = masked.find('(', pos + name.size());
            if (open == std::string_view::npos) break;
            const size_t close = matching_paren(masked, open);
            if (close == std::string_view::npos) break;

            /* Assignment target immediately before the call: `IDENT = ...`. */
            size_t eq = pos;
            while (eq > 0 && is_space(masked[eq - 1])) --eq;
            if (eq == 0 || masked[eq - 1] != '=') {
                pos = close;
                continue;
            }
            --eq;
            if (eq > 0 && (masked[eq - 1] == '=' || masked[eq - 1] == '!' ||
                           masked[eq - 1] == '<' || masked[eq - 1] == '>')) {
                pos = close;
                continue;
            }
            size_t var_end = eq;
            while (var_end > 0 && is_space(masked[var_end - 1])) --var_end;
            size_t var_begin = var_end;
            while (var_begin > 0 && is_id_char(masked[var_begin - 1])) --var_begin;
            if (var_begin == var_end) {
                pos = close;
                continue;
            }

            ClampFact fact;
            fact.pos = close + 1;
            fact.var = std::string(masked.substr(var_begin, var_end - var_begin));
            const std::vector<std::string> args =
                split_top_level_args(masked.substr(open + 1, close - open - 1));
            if (name == "std::min") {
                for (const std::string& arg : args) fact.upper_bounds.push_back(compact(arg));
            } else if (name == "std::max") {
                for (const std::string& arg : args) fact.lower_bounds.push_back(compact(arg));
            } else if (args.size() >= 3) {
                fact.upper_bounds.push_back(compact(args[2]));
                fact.lower_bounds.push_back(compact(args[1]));
            }
            facts.push_back(std::move(fact));
            pos = close + 1;
        }
    }
    std::sort(facts.begin(), facts.end(),
              [](const ClampFact& a, const ClampFact& b) { return a.pos < b.pos; });
    return facts;
}

bool clamped_before_assert(std::string_view expr, const std::vector<ClampFact>& facts,
                           size_t site_pos) {
    const std::string c = compact(strip_comments(expr));
    const auto op = find_top_level_op(c, {"<=", ">="});
    if (!op) return false;
    const std::string lhs = compact(std::string_view(c).substr(0, op->pos));
    const std::string rhs = compact(std::string_view(c).substr(op->pos + op->op.size()));
    if (!simple_operand(lhs) || rhs.empty()) return false;
    for (const ClampFact& fact : facts) {
        if (fact.pos > site_pos || fact.var != lhs) continue;
        const std::vector<std::string>& bounds =
            op->op == "<=" ? fact.upper_bounds : fact.lower_bounds;
        if (std::find(bounds.begin(), bounds.end(), rhs) != bounds.end()) return true;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* assert site extraction                                             */
/* ------------------------------------------------------------------ */

struct AssertSite {
    std::string expr;
    size_t pos = 0; // index of the `assert` keyword
};

std::vector<AssertSite> find_assert_sites(std::string_view src, std::string_view masked) {
    std::vector<AssertSite> sites;
    size_t i = 0;
    while (i + 6 <= masked.size()) {
        const size_t pos = masked.find("assert", i);
        if (pos == std::string_view::npos) break;
        const bool left_boundary = pos == 0 || !is_id_char(masked[pos - 1]);
        const bool right_boundary =
            pos + 6 >= masked.size() || !is_id_char(masked[pos + 6]);
        if (!left_boundary || !right_boundary) {
            i = pos + 6;
            continue;
        }
        size_t open = pos + 6;
        while (open < masked.size() && is_space(masked[open])) ++open;
        if (open >= masked.size() || masked[open] != '(') {
            i = pos + 6;
            continue;
        }
        const size_t close = matching_paren(masked, open);
        if (close == std::string_view::npos) break;
        sites.push_back(AssertSite{std::string(src.substr(open + 1, close - open - 1)), pos});
        i = close + 1;
    }
    return sites;
}

} // namespace

const char* assert_strength_name(AssertStrength strength) noexcept {
    switch (strength) {
        case AssertStrength::Strong: return "STRONG";
        case AssertStrength::WeakGuard: return "WEAK_GUARD";
        case AssertStrength::Tautology: return "TAUTOLOGY";
    }
    return "NODATA:unknown-strength";
}

AssertStrength classify_assert_expression(std::string_view expr) {
    const std::string stripped = strip_comments(expr);
    const std::string c = compact(stripped);

    if (is_literal_true(c)) return AssertStrength::Tautology;
    if (has_constant_short_circuit(c)) return AssertStrength::Tautology;
    if (is_inline_clamp_tautology(stripped)) return AssertStrength::Tautology;

    if (const auto op = find_top_level_op(c, {"==", "<=", ">=", "!=", "<", ">"})) {
        if (op->op == "==" || op->op == "<=" || op->op == ">=") {
            const std::string lhs = compact(std::string_view(c).substr(0, op->pos));
            const std::string rhs = compact(std::string_view(c).substr(op->pos + op->op.size()));
            if (!lhs.empty() && lhs == rhs && simple_operand(lhs)) {
                return AssertStrength::Tautology;
            }
        }
    }

    if (c.find("!=nullptr") != std::string::npos || c.find("!=NULL") != std::string::npos ||
        c.find("!=None") != std::string::npos || c.find("isnotNone") != std::string::npos) {
        return AssertStrength::WeakGuard;
    }
    return AssertStrength::Strong;
}

AntiSlopReport audit_test_source_anti_slop(std::string_view src) {
    AntiSlopReport report;
    const std::string masked = mask_non_code(src);
    const std::vector<ClampFact> facts = collect_clamp_facts(masked);

    for (const AssertSite& site : find_assert_sites(src, masked)) {
        AssertStrength strength = classify_assert_expression(site.expr);
        if (strength == AssertStrength::Strong && clamped_before_assert(site.expr, facts, site.pos)) {
            strength = AssertStrength::Tautology;
        }
        switch (strength) {
            case AssertStrength::Strong: ++report.strong_asserts; break;
            case AssertStrength::WeakGuard: ++report.weak_guard_asserts; break;
            case AssertStrength::Tautology: ++report.tautology_asserts; break;
        }
    }

    report.pass = report.tautology_asserts == 0 && report.strong_asserts >= 1;
    report.verdict = report.pass
                         ? "PASS:anti-slop-clean"
                         : (report.tautology_asserts > 0 ? "RED:tautology-or-clamped-assert"
                                                        : "RED:zero-strong-asserts");
    return report;
}

/* ------------------------------------------------------------------ */
/* 13-gram anti_goodhart leakage                                      */
/* ------------------------------------------------------------------ */

std::vector<std::string> split_whitespace_tokens(std::string_view text) {
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && is_space(text[i])) ++i;
        const size_t begin = i;
        while (i < text.size() && !is_space(text[i])) ++i;
        if (i > begin) tokens.emplace_back(text.substr(begin, i - begin));
    }
    return tokens;
}

namespace {

std::string join_window(const std::vector<std::string>& tokens, size_t offset, size_t n) {
    std::string key;
    for (size_t k = 0; k < n; ++k) {
        if (k != 0) key.push_back('\x1f');
        key += tokens[offset + k];
    }
    return key;
}

struct NgramCounts {
    size_t train_windows = 0;
    size_t eval_windows = 0;
    size_t shared_windows = 0;
};

NgramCounts count_ngram_overlap(const std::vector<std::string>& train_tokens,
                               const std::vector<std::string>& eval_tokens, size_t n) {
    NgramCounts counts;
    if (n == 0 || train_tokens.size() < n || eval_tokens.size() < n) return counts;
    counts.train_windows = train_tokens.size() - n + 1;
    counts.eval_windows = eval_tokens.size() - n + 1;

    std::unordered_set<std::string> train_set;
    train_set.reserve(counts.train_windows);
    for (size_t i = 0; i + n <= train_tokens.size(); ++i) {
        train_set.insert(join_window(train_tokens, i, n));
    }
    for (size_t i = 0; i + n <= eval_tokens.size(); ++i) {
        if (train_set.count(join_window(eval_tokens, i, n)) != 0) ++counts.shared_windows;
    }
    return counts;
}

} // namespace

double compute_13gram_leakage_rate(const std::vector<std::string>& train_tokens,
                                  const std::vector<std::string>& eval_tokens) {
    const NgramCounts counts = count_ngram_overlap(train_tokens, eval_tokens, kLeakageNgram);
    if (counts.eval_windows == 0) return 0.0;
    return static_cast<double>(counts.shared_windows) / static_cast<double>(counts.eval_windows);
}

NgramLeakageReport audit_13gram_leakage(const std::vector<std::string>& train_tokens,
                                       const std::vector<std::string>& eval_tokens, size_t n) {
    NgramLeakageReport report;
    report.ngram = n;
    const NgramCounts counts = count_ngram_overlap(train_tokens, eval_tokens, n);
    report.train_windows = counts.train_windows;
    report.eval_windows = counts.eval_windows;
    report.shared_windows = counts.shared_windows;
    report.measurable = n != 0 && !train_tokens.empty() && !eval_tokens.empty() &&
                        train_tokens.size() >= n && eval_tokens.size() >= n;
    if (!report.measurable) {
        report.verdict = "NODATA:insufficient-tokens";
        return report;
    }
    report.leakage_rate =
        static_cast<double>(counts.shared_windows) / static_cast<double>(counts.eval_windows);
    report.verdict =
        counts.shared_windows > 0 ? "RED:13gram-contamination" : "PASS:13gram-clean";
    return report;
}

/* ------------------------------------------------------------------ */
/* Counterfactual rotation detector (anti-Goodhart)                   */
/* ------------------------------------------------------------------ */

RotationOverfitReport audit_rotation_overfit(double score_main, double score_rotated,
                                             double tolerance) {
    RotationOverfitReport report;
    report.score_main = score_main;
    report.score_rotated = score_rotated;
    report.tolerance = tolerance;
    if (!std::isfinite(score_main) || !std::isfinite(score_rotated) ||
        !std::isfinite(tolerance)) {
        report.verdict = "NODATA:non-finite-score";
        return report;
    }
    if (tolerance < 0.0) {
        report.verdict = "NODATA:invalid-tolerance";
        return report;
    }
    report.measurable = true;
    report.delta = std::abs(score_main - score_rotated);
    report.verdict =
        report.delta > tolerance ? "HELD:GOODHART_OVERFIT" : "PASS:rotation-stable";
    return report;
}

} // namespace cyber::metrology
