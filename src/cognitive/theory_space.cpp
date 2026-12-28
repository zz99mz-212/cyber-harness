#include "cyber/theory_space.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <limits>
#include <numeric>
#include <set>
#include <sstream>
#include <thread>
#include <utility>

namespace cyber::theory {

namespace {

using ExprVec = std::vector<Expr>;

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();
constexpr double kInf = std::numeric_limits<double>::infinity();

Expr num(double v) {
    Expr e;
    e.kind = Expr::Kind::Number;
    e.number = v;
    return e;
}

Expr nary(Expr::Kind kind, ExprVec args) {
    Expr e;
    e.kind = kind;
    e.args = std::move(args);
    return e;
}

Expr unary(Expr::Kind kind, Expr arg) {
    Expr e;
    e.kind = kind;
    e.args.push_back(std::move(arg));
    return e;
}

std::string number_text(double v) {
    if (v == 0.0) v = 0.0; /* normalise -0 */
    std::ostringstream os;
    os << std::setprecision(17) << std::defaultfloat << v;
    return os.str();
}

bool is_number(const Expr& e, double* out = nullptr) {
    if (e.kind != Expr::Kind::Number) return false;
    if (out) *out = e.number;
    return true;
}

bool is_zero(const Expr& e) {
    double v = 0.0;
    return is_number(e, &v) && v == 0.0;
}

Expr symbol(const std::string& name) {
    Expr e;
    e.kind = Expr::Kind::Symbol;
    e.symbol = name;
    return e;
}

Expr formal_integral(const Expr& body, const std::string& var) {
    Expr r;
    r.kind = Expr::Kind::Integral;
    r.symbol = var;
    r.args.push_back(body);
    return canonical(r);
}

/*
 * Symbolic antiderivative with respect to `var`. It handles constants,
 * variables, sums, constant multiples, powers with a linear inner derivative
 * and sin/cos/exp with a linear inner argument. Anything it does not know is
 * left as a formal Integral, which eval refuses as a typed non-number instead
 * of inventing a value.
 */
Expr integrate(const Expr& e, const std::string& var) {
    switch (e.kind) {
    case Expr::Kind::Number:
        return canonical(nary(Expr::Kind::Mul, {e, symbol(var)}));
    case Expr::Kind::Symbol:
        if (e.symbol == var) {
            return canonical(nary(Expr::Kind::Mul,
                                  {num(0.5),
                                   nary(Expr::Kind::Pow, {e, num(2.0)})}));
        }
        return canonical(nary(Expr::Kind::Mul, {e, symbol(var)}));
    case Expr::Kind::Add: {
        ExprVec terms;
        terms.reserve(e.args.size());
        for (const Expr& a : e.args) terms.push_back(integrate(a, var));
        return canonical(nary(Expr::Kind::Add, std::move(terms)));
    }
    case Expr::Kind::Mul: {
        ExprVec constant_factors;
        ExprVec dependent;
        for (const Expr& a : e.args) {
            if (contains_symbol(a, var)) {
                dependent.push_back(a);
            } else {
                constant_factors.push_back(a);
            }
        }
        if (dependent.size() == 1) {
            ExprVec out = std::move(constant_factors);
            out.push_back(integrate(dependent.front(), var));
            return canonical(nary(Expr::Kind::Mul, std::move(out)));
        }
        return formal_integral(e, var);
    }
    case Expr::Kind::Pow: {
        if (e.args.size() == 2) {
            double n = 0.0;
            const Expr& base = e.args[0];
            const Expr expo = canonical(e.args[1]);
            const Expr dbase = derivative(base, var);
            double slope = 0.0;
            if (is_number(expo, &n) && is_number(dbase, &slope) &&
                slope != 0.0 && n != -1.0) {
                return canonical(nary(
                    Expr::Kind::Mul,
                    {num(1.0 / ((n + 1.0) * slope)),
                     nary(Expr::Kind::Pow, {base, num(n + 1.0)})}));
            }
        }
        return formal_integral(e, var);
    }
    case Expr::Kind::Sin:
    case Expr::Kind::Cos:
    case Expr::Kind::Exp: {
        if (e.args.size() != 1) return formal_integral(e, var);
        const Expr& inner = e.args[0];
        const Expr d = derivative(inner, var);
        double slope = 0.0;
        if (!is_number(d, &slope) || slope == 0.0) {
            return formal_integral(e, var);
        }
        Expr outer;
        double sign = 1.0;
        if (e.kind == Expr::Kind::Sin) {
            outer = unary(Expr::Kind::Cos, inner);
            sign = -1.0;
        } else if (e.kind == Expr::Kind::Cos) {
            outer = unary(Expr::Kind::Sin, inner);
        } else {
            outer = unary(Expr::Kind::Exp, inner);
        }
        return canonical(
            nary(Expr::Kind::Mul, {num(sign / slope), std::move(outer)}));
    }
    case Expr::Kind::Differential:
        if (e.symbol == var && e.args.size() == 1) {
            return canonical(e.args[0]);
        }
        return formal_integral(e, var);
    case Expr::Kind::Integral:
    case Expr::Kind::Commutator:
    case Expr::Kind::Count:
        return formal_integral(e, var);
    }
    return formal_integral(e, var);
}

std::string join(const std::vector<std::string>& parts, const char* sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i) out += sep;
        out += parts[i];
    }
    return out;
}

std::uint64_t splitmix64(std::uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

/* Regularised incomplete gamma helpers (series + continued fraction). */
double gamma_series(double a, double x) {
    constexpr int kMaxIter = 1000;
    constexpr double kEps = 1e-15;
    double ap = a;
    double sum = 1.0 / a;
    double del = sum;
    for (int n = 1; n <= kMaxIter; ++n) {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if (std::abs(del) < std::abs(sum) * kEps) break;
    }
    return sum * std::exp(-x + a * std::log(x) - std::lgamma(a));
}

double gamma_cf(double a, double x) {
    constexpr int kMaxIter = 1000;
    constexpr double kEps = 1e-15;
    constexpr double kFpMin = 1e-300;
    double b = x + 1.0 - a;
    double c = 1.0 / kFpMin;
    double d = 1.0 / b;
    double h = d;
    for (int i = 1; i <= kMaxIter; ++i) {
        const double an = -static_cast<double>(i) * (static_cast<double>(i) - a);
        b += 2.0;
        d = an * d + b;
        if (std::abs(d) < kFpMin) d = kFpMin;
        c = b + an / c;
        if (std::abs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        const double del = d * c;
        h *= del;
        if (std::abs(del - 1.0) < kEps) break;
    }
    return std::exp(-x + a * std::log(x) - std::lgamma(a)) * h;
}

/* Upper regularised incomplete gamma Q(a, x). */
double gamma_q(double a, double x) {
    if (!(a > 0.0) || !(x >= 0.0)) return kNaN;
    if (x == 0.0) return 1.0;
    if (x < a + 1.0) return 1.0 - gamma_series(a, x);
    return gamma_cf(a, x);
}

} // namespace

/* ------------------------------------------------------------------ */
/* Expression algebra                                                 */
/* ------------------------------------------------------------------ */

bool contains_symbol(const Expr& e, const std::string& var) {
    if (e.kind == Expr::Kind::Symbol) return e.symbol == var;
    for (const Expr& a : e.args) {
        if (contains_symbol(a, var)) return true;
    }
    return false;
}

double eval(const Expr& e, const std::map<std::string, double>& env) {
    switch (e.kind) {
    case Expr::Kind::Number:
        return e.number;
    case Expr::Kind::Symbol: {
        const auto it = env.find(e.symbol);
        return it == env.end() ? kNaN : it->second;
    }
    case Expr::Kind::Add: {
        double s = 0.0;
        for (const Expr& a : e.args) s += eval(a, env);
        return s;
    }
    case Expr::Kind::Mul: {
        double p = 1.0;
        for (const Expr& a : e.args) p *= eval(a, env);
        return p;
    }
    case Expr::Kind::Pow: {
        if (e.args.size() != 2) return kNaN;
        return std::pow(eval(e.args[0], env), eval(e.args[1], env));
    }
    case Expr::Kind::Sin:
        return e.args.size() == 1 ? std::sin(eval(e.args[0], env)) : kNaN;
    case Expr::Kind::Cos:
        return e.args.size() == 1 ? std::cos(eval(e.args[0], env)) : kNaN;
    case Expr::Kind::Exp:
        return e.args.size() == 1 ? std::exp(eval(e.args[0], env)) : kNaN;
    case Expr::Kind::Differential: {
        if (e.args.size() != 1 || e.symbol.empty()) return kNaN;
        return eval(derivative(e.args[0], e.symbol), env);
    }
    case Expr::Kind::Integral: {
        if (e.args.size() != 1 || e.symbol.empty()) return kNaN;
        const Expr anti = integrate(e.args[0], e.symbol);
        if (anti.kind == Expr::Kind::Integral) {
            /* No closed form in this algebra: typed absence, not a guess. */
            return kNaN;
        }
        return eval(anti, env);
    }
    case Expr::Kind::Commutator: {
        if (e.args.size() != 2) return kNaN;
        const Expr ab =
            canonical(nary(Expr::Kind::Mul, {e.args[0], e.args[1]}));
        const Expr ba =
            canonical(nary(Expr::Kind::Mul, {e.args[1], e.args[0]}));
        return eval(ab, env) - eval(ba, env);
    }
    case Expr::Kind::Count:
        return kNaN;
    }
    return kNaN;
}

EvalResult eval_typed(const Expr& e, const std::map<std::string, double>& env) {
    EvalResult out;
    const auto finish = [&out](double v) {
        if (!std::isfinite(v)) {
            out.nodata = "NODATA:non-finite";
            return out;
        }
        out.has_value = true;
        out.value = v;
        return out;
    };
    switch (e.kind) {
    case Expr::Kind::Number:
        return finish(e.number);
    case Expr::Kind::Symbol: {
        const auto it = env.find(e.symbol);
        if (it == env.end()) {
            out.nodata = "NODATA:unresolved-symbol:" + e.symbol;
            return out;
        }
        return finish(it->second);
    }
    case Expr::Kind::Add: {
        if (e.args.empty()) {
            out.nodata = "NODATA:malformed-arity";
            return out;
        }
        double s = 0.0;
        for (const Expr& a : e.args) {
            const EvalResult r = eval_typed(a, env);
            if (!r.has_value) return r;
            s += r.value;
        }
        return finish(s);
    }
    case Expr::Kind::Mul: {
        if (e.args.empty()) {
            out.nodata = "NODATA:malformed-arity";
            return out;
        }
        double p = 1.0;
        for (const Expr& a : e.args) {
            const EvalResult r = eval_typed(a, env);
            if (!r.has_value) return r;
            p *= r.value;
        }
        return finish(p);
    }
    case Expr::Kind::Pow: {
        if (e.args.size() != 2) {
            out.nodata = "NODATA:malformed-arity";
            return out;
        }
        const EvalResult base = eval_typed(e.args[0], env);
        if (!base.has_value) return base;
        const EvalResult expo = eval_typed(e.args[1], env);
        if (!expo.has_value) return expo;
        return finish(std::pow(base.value, expo.value));
    }
    case Expr::Kind::Sin:
    case Expr::Kind::Cos:
    case Expr::Kind::Exp: {
        if (e.args.size() != 1) {
            out.nodata = "NODATA:malformed-arity";
            return out;
        }
        const EvalResult a = eval_typed(e.args[0], env);
        if (!a.has_value) return a;
        if (e.kind == Expr::Kind::Sin) return finish(std::sin(a.value));
        if (e.kind == Expr::Kind::Cos) return finish(std::cos(a.value));
        return finish(std::exp(a.value));
    }
    case Expr::Kind::Differential: {
        if (e.args.size() != 1 || e.symbol.empty()) {
            out.nodata = "NODATA:malformed-arity";
            return out;
        }
        const Expr d = derivative(e.args[0], e.symbol);
        if (d.kind == Expr::Kind::Differential) {
            out.nodata = "NODATA:no-closed-form-derivative";
            return out;
        }
        return eval_typed(d, env);
    }
    case Expr::Kind::Integral: {
        if (e.args.size() != 1 || e.symbol.empty()) {
            out.nodata = "NODATA:malformed-arity";
            return out;
        }
        const Expr anti = integrate(e.args[0], e.symbol);
        if (anti.kind == Expr::Kind::Integral) {
            out.nodata = "NODATA:no-closed-form-integral";
            return out;
        }
        return eval_typed(anti, env);
    }
    case Expr::Kind::Commutator: {
        if (e.args.size() != 2) {
            out.nodata = "NODATA:malformed-arity";
            return out;
        }
        const EvalResult ab = eval_typed(
            canonical(nary(Expr::Kind::Mul, {e.args[0], e.args[1]})), env);
        if (!ab.has_value) return ab;
        const EvalResult ba = eval_typed(
            canonical(nary(Expr::Kind::Mul, {e.args[1], e.args[0]})), env);
        if (!ba.has_value) return ba;
        return finish(ab.value - ba.value);
    }
    case Expr::Kind::Count:
        out.nodata = "NODATA:formal-operator";
        return out;
    }
    out.nodata = "NODATA:malformed-arity";
    return out;
}

std::string to_string(const Expr& e) {
    switch (e.kind) {
    case Expr::Kind::Number:
        return number_text(e.number);
    case Expr::Kind::Symbol:
        return e.symbol;
    case Expr::Kind::Add: {
        std::vector<std::string> parts;
        parts.reserve(e.args.size());
        for (const Expr& a : e.args) parts.push_back(to_string(a));
        return "(" + join(parts, " + ") + ")";
    }
    case Expr::Kind::Mul: {
        std::vector<std::string> parts;
        parts.reserve(e.args.size());
        for (const Expr& a : e.args) parts.push_back(to_string(a));
        return "(" + join(parts, " * ") + ")";
    }
    case Expr::Kind::Pow:
        return "(" + to_string(e.args.at(0)) + " ^ " + to_string(e.args.at(1)) + ")";
    case Expr::Kind::Sin:
        return "sin(" + to_string(e.args.at(0)) + ")";
    case Expr::Kind::Cos:
        return "cos(" + to_string(e.args.at(0)) + ")";
    case Expr::Kind::Exp:
        return "exp(" + to_string(e.args.at(0)) + ")";
    case Expr::Kind::Differential:
        return "d/d" + e.symbol + "(" + to_string(e.args.at(0)) + ")";
    case Expr::Kind::Integral:
        return "integral(" + to_string(e.args.at(0)) + ", d" + e.symbol + ")";
    case Expr::Kind::Commutator:
        return "[" + to_string(e.args.at(0)) + ", " + to_string(e.args.at(1)) + "]";
    case Expr::Kind::Count:
        return "?";
    }
    return "?";
}

Expr canonical(const Expr& e) {
    switch (e.kind) {
    case Expr::Kind::Number: {
        Expr r = e;
        if (r.number == 0.0) r.number = 0.0;
        return r;
    }
    case Expr::Kind::Symbol:
        return e;
    case Expr::Kind::Add: {
        ExprVec terms;
        double constant = 0.0;
        for (const Expr& a : e.args) {
            Expr c = canonical(a);
            if (c.kind == Expr::Kind::Add) {
                for (Expr& t : c.args) terms.push_back(std::move(t));
            } else {
                terms.push_back(std::move(c));
            }
        }
        ExprVec kept;
        for (Expr& t : terms) {
            if (t.kind == Expr::Kind::Number) {
                constant += t.number;
            } else {
                kept.push_back(std::move(t));
            }
        }
        if (constant != 0.0) kept.push_back(num(constant));
        std::sort(kept.begin(), kept.end(), [](const Expr& a, const Expr& b) {
            return to_string(a) < to_string(b);
        });
        if (kept.empty()) return num(0.0);
        if (kept.size() == 1) return kept.front();
        return nary(Expr::Kind::Add, std::move(kept));
    }
    case Expr::Kind::Mul: {
        ExprVec factors;
        double constant = 1.0;
        for (const Expr& a : e.args) {
            Expr c = canonical(a);
            if (c.kind == Expr::Kind::Mul) {
                for (Expr& f : c.args) factors.push_back(std::move(f));
            } else {
                factors.push_back(std::move(c));
            }
        }
        ExprVec kept;
        for (Expr& f : factors) {
            if (f.kind == Expr::Kind::Number) {
                constant *= f.number;
            } else {
                kept.push_back(std::move(f));
            }
        }
        if (constant == 0.0) return num(0.0);
        if (constant != 1.0) kept.push_back(num(constant));
        std::sort(kept.begin(), kept.end(), [](const Expr& a, const Expr& b) {
            return to_string(a) < to_string(b);
        });
        if (kept.empty()) return num(1.0);
        if (kept.size() == 1) return kept.front();
        return nary(Expr::Kind::Mul, std::move(kept));
    }
    case Expr::Kind::Pow: {
        if (e.args.size() != 2) return e;
        Expr base = canonical(e.args[0]);
        Expr expo = canonical(e.args[1]);
        double b = 0.0, p = 0.0;
        if (is_number(base, &b) && is_number(expo, &p)) {
            const double v = std::pow(b, p);
            if (std::isfinite(v)) return num(v);
        }
        if (is_number(expo, &p)) {
            if (p == 1.0) return base;
            if (p == 0.0) return num(1.0);
        }
        return nary(Expr::Kind::Pow, {std::move(base), std::move(expo)});
    }
    case Expr::Kind::Sin:
    case Expr::Kind::Cos:
    case Expr::Kind::Exp: {
        if (e.args.size() != 1) return e;
        Expr a = canonical(e.args[0]);
        double v = 0.0;
        if (is_number(a, &v)) {
            double r = 0.0;
            if (e.kind == Expr::Kind::Sin) r = std::sin(v);
            if (e.kind == Expr::Kind::Cos) r = std::cos(v);
            if (e.kind == Expr::Kind::Exp) r = std::exp(v);
            if (std::isfinite(r)) return num(r);
        }
        return unary(e.kind, std::move(a));
    }
    case Expr::Kind::Differential:
    case Expr::Kind::Integral: {
        if (e.args.size() != 1) return e;
        Expr r = e;
        r.args[0] = canonical(e.args[0]);
        return r;
    }
    case Expr::Kind::Commutator: {
        if (e.args.size() != 2) return e;
        Expr a = canonical(e.args[0]);
        Expr b = canonical(e.args[1]);
        if (to_string(a) > to_string(b)) {
            Expr comm = nary(Expr::Kind::Commutator, {std::move(b), std::move(a)});
            return canonical(nary(Expr::Kind::Mul, {num(-1.0), std::move(comm)}));
        }
        return nary(Expr::Kind::Commutator, {std::move(a), std::move(b)});
    }
    case Expr::Kind::Count:
        return e;
    }
    return e;
}

Expr derivative(const Expr& e, const std::string& var) {
    switch (e.kind) {
    case Expr::Kind::Number:
        return num(0.0);
    case Expr::Kind::Symbol:
        return num(e.symbol == var ? 1.0 : 0.0);
    case Expr::Kind::Add: {
        ExprVec terms;
        terms.reserve(e.args.size());
        for (const Expr& a : e.args) terms.push_back(derivative(a, var));
        return canonical(nary(Expr::Kind::Add, std::move(terms)));
    }
    case Expr::Kind::Mul: {
        ExprVec sum;
        sum.reserve(e.args.size());
        for (std::size_t i = 0; i < e.args.size(); ++i) {
            ExprVec prod;
            prod.reserve(e.args.size());
            for (std::size_t j = 0; j < e.args.size(); ++j) {
                prod.push_back(i == j ? derivative(e.args[j], var) : e.args[j]);
            }
            sum.push_back(nary(Expr::Kind::Mul, std::move(prod)));
        }
        return canonical(nary(Expr::Kind::Add, std::move(sum)));
    }
    case Expr::Kind::Pow: {
        if (e.args.size() != 2) return num(0.0);
        const Expr& base = e.args[0];
        const Expr& expo = e.args[1];
        const Expr dbase = derivative(base, var);
        const Expr dexpo = derivative(expo, var);
        double n = 0.0;
        if (is_number(expo, &n)) {
            return canonical(nary(Expr::Kind::Mul,
                                  {num(n), nary(Expr::Kind::Pow,
                                                {base, num(n - 1.0)}),
                                   dbase}));
        }
        if (is_zero(canonical(dexpo))) {
            /* d(a^b) = b a^(b-1) a' when b does not depend on var. */
            return canonical(nary(Expr::Kind::Mul,
                                  {expo,
                                   nary(Expr::Kind::Pow,
                                        {base, nary(Expr::Kind::Add,
                                                    {expo, num(-1.0)})}),
                                   dbase}));
        }
        /* A general variable exponent needs ln, which is not in the algebra. */
        Expr formal;
        formal.kind = Expr::Kind::Differential;
        formal.symbol = var;
        formal.args.push_back(e);
        return canonical(formal);
    }
    case Expr::Kind::Sin:
        return canonical(nary(Expr::Kind::Mul,
                              {unary(Expr::Kind::Cos, e.args[0]),
                               derivative(e.args[0], var)}));
    case Expr::Kind::Cos:
        return canonical(nary(Expr::Kind::Mul,
                              {num(-1.0), unary(Expr::Kind::Sin, e.args[0]),
                               derivative(e.args[0], var)}));
    case Expr::Kind::Exp:
        return canonical(nary(Expr::Kind::Mul,
                              {unary(Expr::Kind::Exp, e.args[0]),
                               derivative(e.args[0], var)}));
    case Expr::Kind::Differential: {
        Expr r = e;
        r.args[0] = derivative(e.args[0], var);
        return canonical(r);
    }
    case Expr::Kind::Integral: {
        if (e.symbol == var) return canonical(e.args[0]);
        Expr r = e;
        r.args[0] = derivative(e.args[0], var);
        return canonical(r);
    }
    case Expr::Kind::Commutator:
        return canonical(nary(Expr::Kind::Add,
                              {nary(Expr::Kind::Commutator,
                                    {derivative(e.args[0], var), e.args[1]}),
                               nary(Expr::Kind::Commutator,
                                    {e.args[0], derivative(e.args[1], var)})}));
    case Expr::Kind::Count:
        return num(0.0);
    }
    return num(0.0);
}

/* ------------------------------------------------------------------ */
/* Axioms and theories                                                */
/* ------------------------------------------------------------------ */

const char* axiom_kind_name(AxiomKind kind) noexcept {
    switch (kind) {
    case AxiomKind::Symmetry: return "symmetry";
    case AxiomKind::Conservation: return "conservation";
    case AxiomKind::Dynamics: return "dynamics";
    case AxiomKind::Geometry: return "geometry";
    case AxiomKind::Information: return "information";
    case AxiomKind::Unknown: return "unknown";
    case AxiomKind::Count: return "count";
    }
    return "count";
}

std::string theory_label(const Theory& t) {
    for (const Axiom& a : t.axioms) {
        if (a.kind == AxiomKind::Unknown) return "MODEL:unknown-axioms";
    }
    return "MODEL";
}

std::string theory_sha(const Theory& t) {
    std::vector<std::string> sigs;
    sigs.reserve(t.axioms.size());
    for (const Axiom& a : t.axioms) {
        std::vector<std::string> params = a.parameters;
        std::sort(params.begin(), params.end());
        sigs.push_back(a.id + "|" + axiom_kind_name(a.kind) + "|" +
                       to_string(canonical(a.relation)) + "|" + join(params, ","));
    }
    std::sort(sigs.begin(), sigs.end());
    return core::sha256_hex(join(sigs, "\n"));
}

/* ------------------------------------------------------------------ */
/* Consistency                                                        */
/* ------------------------------------------------------------------ */

Consistency check(const Theory& t,
                  const std::map<std::string, double>& env,
                  double tol) {
    Consistency result;
    result.sha = theory_sha(t);

    std::map<std::string, double> base = t.constants;
    for (const auto& kv : env) base[kv.first] = kv.second;

    std::set<std::string> free_params;
    for (const Axiom& a : t.axioms) {
        for (const std::string& p : a.parameters) {
            if (base.find(p) == base.end()) free_params.insert(p);
        }
    }
    const std::vector<std::string> names(free_params.begin(), free_params.end());

    std::vector<std::map<std::string, double>> grid;
    {
        /* Point 0 is the caller environment with free coordinates at the
         * centre of the grid (0), so it is always a complete environment. */
        std::map<std::string, double> centre = base;
        for (const std::string& n : names) centre[n] = 0.0;
        grid.push_back(std::move(centre));
    }
    if (!names.empty()) {
        constexpr double kValues[5] = {-1.0, -0.5, 0.0, 0.5, 1.0};
        constexpr std::size_t kValuesCount = 5;
        std::vector<std::size_t> idx(names.size(), 0);
        bool done = false;
        while (!done && grid.size() < 256) {
            std::map<std::string, double> point = base;
            for (std::size_t i = 0; i < names.size(); ++i) {
                point[names[i]] = kValues[idx[i]];
            }
            if (point != grid.front()) grid.push_back(std::move(point));

            std::size_t k = names.size();
            while (k > 0) {
                --k;
                if (++idx[k] < kValuesCount) break;
                idx[k] = 0;
                if (k == 0) done = true;
            }
        }
    }

    for (const Axiom& a : t.axioms) {
        if (a.kind == AxiomKind::Unknown &&
            (a.parameters.empty() || a.statement.empty())) {
            result.violations.push_back(
                "axiom " + a.id + ": unknown axiom must declare parameters and a domain");
            continue;
        }
        for (std::size_t i = 0; i < grid.size(); ++i) {
            const double v = eval(a.relation, grid[i]);
            if (!std::isfinite(v)) {
                std::ostringstream os;
                os << "axiom " << a.id << ": non-finite relation at grid point " << i;
                result.violations.push_back(os.str());
            } else if (std::abs(v) > tol) {
                std::ostringstream os;
                os << "axiom " << a.id << ": |relation| = " << std::abs(v)
                   << " > " << tol << " at grid point " << i;
                result.violations.push_back(os.str());
            }
        }
    }
    result.ok = result.violations.empty();
    return result;
}

/* ------------------------------------------------------------------ */
/* Prediction and falsification                                       */
/* ------------------------------------------------------------------ */

std::vector<Prediction> derive(const Theory& t,
                               const std::vector<std::string>& observables,
                               const std::map<std::string, double>& env) {
    std::map<std::string, double> base = t.constants;
    for (const auto& kv : env) base[kv.first] = kv.second;

    std::vector<Prediction> out;
    out.reserve(observables.size());
    for (const std::string& obs : observables) {
        Prediction p;
        p.observable = obs;
        p.value = kNaN;
        p.uncertainty = kInf;

        const Axiom* chosen = nullptr;
        for (const Axiom& a : t.axioms) {
            if (contains_symbol(a.relation, obs)) {
                chosen = &a;
                break;
            }
        }
        if (chosen != nullptr) {
            const Expr& rel = chosen->relation;
            const auto r = [&](double o) {
                std::map<std::string, double> e = base;
                e[obs] = o;
                return eval(rel, e);
            };
            /*
             * Damped Levenberg-Marquardt on the scalar residual r(o) = 0.
             * The old solver only accepted relations affine in o; LM solves
             * any smooth relation (sin, exp, powers, composed forms) from a
             * handful of deterministic starts. The uncertainty keeps the old
             * meaning: tol / |dr/do| at the solution, tol = 1e-9.
             */
            double best_o = 0.0;
            double best_res = std::numeric_limits<double>::infinity();
            double best_slope = 0.0;
            /*
             * Optional root anchor: when the caller supplies `qa` in the
             * environment, numerically equivalent roots (equal residual to
             * round-off) are tie-broken by distance to `qa`. An energy shell,
             * for example, has symmetric +/- roots and the observed value is
             * the only honest way to choose between them.
             */
            const auto anchor = base.find("qa");
            const bool have_anchor = anchor != base.end();
            constexpr double kStarts[5] = {-2.0, -1.0, 0.0, 1.0, 2.0};
            std::vector<double> starts(kStarts, kStarts + 5);
            if (have_anchor) starts.push_back(anchor->second);
            for (double start : starts) {
                double o = start;
                double lambda = 1e-3;
                double res = std::abs(r(o));
                if (!std::isfinite(res)) continue;
                for (int it = 0; it < 200; ++it) {
                    const double h = 1e-6 * std::max(1.0, std::abs(o));
                    const double r0 = r(o);
                    const double rp = r(o + h);
                    const double rm = r(o - h);
                    if (!std::isfinite(r0) || !std::isfinite(rp) ||
                        !std::isfinite(rm)) {
                        break;
                    }
                    const double slope = (rp - rm) / (2.0 * h);
                    if (!std::isfinite(slope) || slope == 0.0) break;
                    const double delta =
                        -slope * r0 / (slope * slope + lambda);
                    if (!std::isfinite(delta)) break;
                    const double trial = o + delta;
                    const double trial_res = std::abs(r(trial));
                    if (std::isfinite(trial_res) && trial_res < res) {
                        o = trial;
                        res = trial_res;
                        lambda = std::max(lambda * 0.3, 1e-12);
                        if (res <= 1e-14 * (1.0 + std::abs(o))) break;
                    } else {
                        lambda *= 10.0;
                        if (lambda > 1e12) break;
                    }
                }
                const double h = 1e-6 * std::max(1.0, std::abs(o));
                const double slope = (r(o + h) - r(o - h)) / (2.0 * h);
                const bool better_res = res < best_res;
                const bool tied =
                    have_anchor &&
                    std::abs(res - best_res) <= 1e-12 * (1.0 + best_res);
                if (better_res ||
                    (tied && std::abs(o - anchor->second) <
                                 std::abs(best_o - anchor->second))) {
                    best_res = res;
                    best_o = o;
                    best_slope = slope;
                }
            }
            if (std::isfinite(best_res) &&
                best_res <= 1e-7 * (1.0 + std::abs(best_o)) &&
                std::isfinite(best_slope) && best_slope != 0.0) {
                p.value = best_o;
                p.uncertainty = 1e-9 / std::abs(best_slope);
            }
        }
        out.push_back(std::move(p));
    }
    return out;
}

Fit falsify(const Theory& t,
            const std::vector<Prediction>& model,
            const std::vector<std::array<double, 2>>& data) {
    Fit fit;
    fit.chi2 = kInf;
    fit.dof = 0;
    fit.p_value = kNaN;

    const std::size_t matched = std::min(model.size(), data.size());
    if (matched == 0) return fit;

    double chi2 = 0.0;
    int dof = 0;
    for (std::size_t i = 0; i < matched; ++i) {
        const Prediction& p = model[i];
        double sigma = p.uncertainty;
        const auto sys = t.constants.find("sigma:" + p.observable);
        if (sys != t.constants.end()) sigma = std::hypot(sigma, sys->second);
        sigma = std::hypot(sigma, data[i][1]);

        if (!std::isfinite(p.value) || !std::isfinite(data[i][0]) ||
            !std::isfinite(sigma) || !(sigma > 0.0)) {
            return fit; /* NODATA:insufficient-data */
        }
        const double residual = (p.value - data[i][0]) / sigma;
        chi2 += residual * residual;
        ++dof;
    }
    if (dof == 0) return fit;

    fit.chi2 = chi2;
    fit.dof = dof;
    fit.p_value = gamma_q(0.5 * static_cast<double>(dof), 0.5 * chi2);
    return fit;
}

/* ------------------------------------------------------------------ */
/* Exact worker-invariant checksums                                   */
/* ------------------------------------------------------------------ */

namespace {

/*
 * 128-bit two's-complement value as 32 lowercase hex digits. The pair
 * (sum, sum-of-squares) is the "(i128, i128)" checksum of the Tessera-NX rule.
 */
std::string i128_hex(__int128 v) {
    unsigned __int128 u = static_cast<unsigned __int128>(v);
    char digits[33];
    for (int i = 31; i >= 0; --i) {
        const unsigned nibble = static_cast<unsigned>(u & 0xF);
        digits[i] = static_cast<char>(nibble < 10
                                         ? static_cast<int>('0') +
                                               static_cast<int>(nibble)
                                         : static_cast<int>('a') +
                                               static_cast<int>(nibble - 10));
        u >>= 4;
    }
    digits[32] = '\0';
    return std::string(digits);
}

/* Fixed-point (2^20) quantization of one residual. A non-finite residual is
 * mapped to zero and saturated values clamp, so the checksum is total. */
std::int64_t quantize_residual(double residual) {
    if (!std::isfinite(residual)) return 0;
    const double scaled = residual * 1048576.0; /* 2^20 */
    constexpr double kLimit = 9.0e18;
    if (scaled > kLimit) return std::numeric_limits<std::int64_t>::max();
    if (scaled < -kLimit) {
        return std::numeric_limits<std::int64_t>::min() + 1;
    }
    return static_cast<std::int64_t>(std::llround(scaled));
}

} // namespace

/*
 * Exact (i128, i128) checksum of the residuals of `t`'s predictions against
 * `data`, computed with `workers` threads.
 *
 * Work is partitioned into a FIXED 64-chunk layout of the matched residuals.
 * Each chunk accumulates two exact 128-bit integers (signed residual sum and
 * residual sum of squares) in int64-quantized units; the total is the
 * fixed-order sum over chunks. Integer addition is exact and associative, so
 * the result is bit-identical for every worker count (W = 1, 2, 4, 8, ...).
 * Returns "" (typed absence) when there is nothing matched to checksum.
 */
std::string exact_fit_checksum(const Theory& t,
                              const std::vector<std::array<double, 2>>& data,
                              std::uint32_t workers) {
    if (workers == 0) workers = 1;
    const std::vector<Prediction> model = derive(t, t.observables, t.constants);
    const std::size_t matched = std::min(model.size(), data.size());
    if (matched == 0) return std::string();

    constexpr std::size_t kChunks = 64;
    std::vector<__int128> chunk_sum(kChunks, 0);
    std::vector<__int128> chunk_sq(kChunks, 0);

    const auto run_chunk = [&](std::size_t c) {
        const std::size_t lo = c * matched / kChunks;
        const std::size_t hi = (c + 1) * matched / kChunks;
        __int128 sum = 0;
        __int128 sq = 0;
        for (std::size_t i = lo; i < hi; ++i) {
            double sigma = model[i].uncertainty;
            const auto sys = t.constants.find("sigma:" + model[i].observable);
            if (sys != t.constants.end()) {
                sigma = std::hypot(sigma, sys->second);
            }
            sigma = std::hypot(sigma, data[i][1]);
            double residual = 0.0;
            if (std::isfinite(model[i].value) && std::isfinite(data[i][0]) &&
                std::isfinite(sigma) && sigma > 0.0) {
                residual = (model[i].value - data[i][0]) / sigma;
            }
            const std::int64_t q = quantize_residual(residual);
            sum += static_cast<__int128>(q);
            sq += static_cast<__int128>(q) * static_cast<__int128>(q);
        }
        chunk_sum[c] = sum;
        chunk_sq[c] = sq;
    };

    const std::uint32_t w =
        static_cast<std::uint32_t>(std::min<std::size_t>(workers, kChunks));
    if (w <= 1) {
        for (std::size_t c = 0; c < kChunks; ++c) run_chunk(c);
    } else {
        std::vector<std::thread> pool;
        pool.reserve(w);
        for (std::uint32_t worker = 0; worker < w; ++worker) {
            pool.emplace_back([&, worker]() {
                for (std::size_t c = worker; c < kChunks; c += w) run_chunk(c);
            });
        }
        for (std::thread& th : pool) th.join();
    }

    __int128 sum = 0;
    __int128 sq = 0;
    for (std::size_t c = 0; c < kChunks; ++c) {
        sum += chunk_sum[c];
        sq += chunk_sq[c];
    }
    return "i128:" + i128_hex(sum) + ":i128:" + i128_hex(sq);
}

/* ------------------------------------------------------------------ */
/* Search                                                             */
/* ------------------------------------------------------------------ */

std::vector<Theory> enumerate_theories(const std::vector<Axiom>& pool,
                                       SearchConfig config) {
    std::vector<Theory> out;
    if (config.max_theories == 0 || config.max_axioms == 0 || pool.empty()) {
        return out;
    }

    std::vector<std::size_t> order(pool.size());
    std::iota(order.begin(), order.end(), 0);
    if (config.seed != 0) {
        std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
            const std::uint64_t ka = splitmix64(config.seed ^ static_cast<std::uint64_t>(a));
            const std::uint64_t kb = splitmix64(config.seed ^ static_cast<std::uint64_t>(b));
            if (ka != kb) return ka < kb;
            return a < b;
        });
    }

    std::set<std::string> seen;
    const std::size_t max_k = std::min(config.max_axioms, order.size());
    for (std::size_t k = 1; k <= max_k; ++k) {
        std::vector<std::size_t> comb(k);
        std::iota(comb.begin(), comb.end(), 0);
        while (true) {
            Theory theory;
            theory.axioms.reserve(k);
            for (std::size_t i = 0; i < k; ++i) {
                theory.axioms.push_back(pool[order[comb[i]]]);
            }
            std::sort(theory.axioms.begin(), theory.axioms.end(),
                      [](const Axiom& a, const Axiom& b) {
                          if (a.id != b.id) return a.id < b.id;
                          return to_string(canonical(a.relation)) <
                                 to_string(canonical(b.relation));
                      });

            std::set<std::string> obs;
            for (const Axiom& a : theory.axioms) {
                for (const std::string& p : a.parameters) obs.insert(p);
            }
            theory.observables.assign(obs.begin(), obs.end());
            theory.name = "T-" + theory_sha(theory).substr(0, 12);

            const std::string sha = theory_sha(theory);
            if (!seen.insert(sha).second) {
                /* duplicate axiom set */
            } else if (check(theory, {}).ok) {
                out.push_back(theory);
                if (out.size() >= config.max_theories) return out;
            }

            std::size_t i = k;
            while (i > 0) {
                --i;
                if (comb[i] < order.size() - k + i) break;
            }
            if (i == 0 && comb[0] == order.size() - k) break;
            ++comb[i];
            for (std::size_t j = i + 1; j < k; ++j) comb[j] = comb[j - 1] + 1;
        }
    }
    return out;
}

std::vector<RankedTheory> rank_theories_detailed(
    const std::vector<Theory>& theories,
    const std::vector<std::array<double, 2>>& data) {
    std::vector<RankedTheory> ranked;
    ranked.reserve(theories.size());
    for (const Theory& t : theories) {
        RankedTheory r;
        r.theory = t;
        r.sha = theory_sha(t);
        r.label = theory_label(t);
        r.complexity = t.axioms.size();
        const std::vector<Prediction> model = derive(t, t.observables, t.constants);
        r.fit = falsify(t, model, data);
        r.no_data = (r.fit.dof == 0) || !std::isfinite(r.fit.chi2);
        r.chi2_per_dof = r.no_data
                             ? kInf
                             : r.fit.chi2 / static_cast<double>(r.fit.dof);
        ranked.push_back(std::move(r));
    }

    /* Pareto layers on (chi2/dof, complexity) among fitted theories. */
    std::vector<int> layer(ranked.size(), -1);
    std::vector<std::size_t> pending;
    for (std::size_t i = 0; i < ranked.size(); ++i) {
        if (!ranked[i].no_data) pending.push_back(i);
    }
    int current_layer = 0;
    while (!pending.empty()) {
        std::vector<std::size_t> next;
        for (std::size_t i : pending) {
            bool dominated = false;
            for (std::size_t j : pending) {
                if (i == j) continue;
                const bool le = ranked[j].chi2_per_dof <= ranked[i].chi2_per_dof &&
                                ranked[j].complexity <= ranked[i].complexity;
                const bool lt = ranked[j].chi2_per_dof < ranked[i].chi2_per_dof ||
                                ranked[j].complexity < ranked[i].complexity;
                if (le && lt) {
                    dominated = true;
                    break;
                }
            }
            if (dominated) {
                next.push_back(i);
            } else {
                layer[i] = current_layer;
            }
        }
        pending.swap(next);
        ++current_layer;
    }

    std::vector<std::size_t> idx(ranked.size());
    std::iota(idx.begin(), idx.end(), 0);
    std::sort(idx.begin(), idx.end(), [&](std::size_t a, std::size_t b) {
        const RankedTheory& ra = ranked[a];
        const RankedTheory& rb = ranked[b];
        if (ra.no_data != rb.no_data) return !ra.no_data;
        if (ra.no_data) {
            if (ra.complexity != rb.complexity) return ra.complexity < rb.complexity;
            return ra.sha < rb.sha;
        }
        if (layer[a] != layer[b]) return layer[a] < layer[b];
        if (ra.chi2_per_dof != rb.chi2_per_dof) {
            return ra.chi2_per_dof < rb.chi2_per_dof;
        }
        if (ra.complexity != rb.complexity) return ra.complexity < rb.complexity;
        return ra.sha < rb.sha;
    });

    std::vector<RankedTheory> out;
    out.reserve(ranked.size());
    for (std::size_t i : idx) out.push_back(std::move(ranked[i]));
    return out;
}

std::vector<Theory> rank_theories(
    const std::vector<Theory>& theories,
    const std::vector<std::array<double, 2>>& data) {
    std::vector<Theory> out;
    for (RankedTheory& r : rank_theories_detailed(theories, data)) {
        out.push_back(std::move(r.theory));
    }
    return out;
}

} // namespace cyber::theory
