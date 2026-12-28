/*
 * Standalone tests for cyber::theory.
 *
 * Build:
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_theory_space.cpp \
 *       src/cognitive/theory_space.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/opencode/theory_test && /tmp/opencode/theory_test
 *
 * Every identity is checked over 96 deterministic points *and* (for
 * polynomial forms) by canonical structural equality. Neither check is a
 * proof: the first is a finite sample, the second is a normal-form
 * coincidence. They are reported as such.
 */

#include "cyber/theory_space.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

namespace {

using cyber::theory::Axiom;
using cyber::theory::AxiomKind;
using cyber::theory::Expr;
using cyber::theory::Prediction;
using cyber::theory::Theory;

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", name);
    }
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

Expr number(double v) {
    Expr e;
    e.kind = Expr::Kind::Number;
    e.number = v;
    return e;
}

Expr symbol(const std::string& s) {
    Expr e;
    e.kind = Expr::Kind::Symbol;
    e.symbol = s;
    return e;
}

Expr op(Expr::Kind k, std::vector<Expr> args) {
    Expr e;
    e.kind = k;
    e.args = std::move(args);
    return e;
}

Expr add(std::vector<Expr> a) { return op(Expr::Kind::Add, std::move(a)); }
Expr mul(std::vector<Expr> a) { return op(Expr::Kind::Mul, std::move(a)); }
Expr power(Expr b, Expr e) { return op(Expr::Kind::Pow, {std::move(b), std::move(e)}); }

Expr integral(Expr body, const std::string& var) {
    Expr e;
    e.kind = Expr::Kind::Integral;
    e.symbol = var;
    e.args.push_back(std::move(body));
    return e;
}

Expr differential(Expr body, const std::string& var) {
    Expr e;
    e.kind = Expr::Kind::Differential;
    e.symbol = var;
    e.args.push_back(std::move(body));
    return e;
}

Expr commutator(Expr a, Expr b) {
    return op(Expr::Kind::Commutator, {std::move(a), std::move(b)});
}

/*
 * Check lhs == rhs as functions of `var` over 96 deterministic points in
 * [-2.4, 2.4]. When `polynomial` is true the canonical normal forms must also
 * agree. Returns true when every required check passes.
 */
bool identity(const char* name, const Expr& lhs, const Expr& rhs,
              const std::string& var, bool polynomial) {
    constexpr int kPoints = 96;
    double max_err = 0.0;
    bool numeric = true;
    for (int i = 0; i < kPoints; ++i) {
        const double x = -2.4 + 4.8 * static_cast<double>(i) /
                                    static_cast<double>(kPoints - 1);
        const std::map<std::string, double> env{{var, x}};
        const double a = cyber::theory::eval(lhs, env);
        const double b = cyber::theory::eval(rhs, env);
        if (!std::isfinite(a) || !std::isfinite(b)) {
            numeric = false;
            break;
        }
        max_err = std::max(max_err, std::abs(a - b));
        if (!near(a, b, 1e-10)) {
            numeric = false;
            break;
        }
    }
    const bool canonical_ok =
        cyber::theory::to_string(cyber::theory::canonical(lhs)) ==
        cyber::theory::to_string(cyber::theory::canonical(rhs));
    const bool ok = numeric && (!polynomial || canonical_ok);
    std::printf("[%s] identity %s: numeric(96 pts, max_err=%.3e)=%s canonical=%s%s\n",
                ok ? "PASS" : "FAIL", name, max_err,
                numeric ? "yes" : "no", canonical_ok ? "yes" : "no",
                polynomial ? " (polynomial: canonical required)" : "");
    if (ok) {
        ++g_pass;
    } else {
        ++g_fail;
    }
    return ok;
}

Axiom axiom(const std::string& id, AxiomKind kind, Expr relation,
            std::vector<std::string> params, std::string statement = {}) {
    Axiom a;
    a.id = id;
    a.statement = std::move(statement);
    a.kind = kind;
    a.relation = std::move(relation);
    a.parameters = std::move(params);
    return a;
}

Theory make_theory(const std::string& name, std::vector<Axiom> axioms,
                   std::vector<std::string> observables) {
    Theory t;
    t.name = name;
    t.axioms = std::move(axioms);
    t.observables = std::move(observables);
    return t;
}

void print_ranked(const std::vector<Theory>& theories,
                  const std::vector<std::array<double, 2>>& data) {
    const auto ranked =
        cyber::theory::rank_theories_detailed(theories, data);
    std::printf("\n  %-10s %6s %10s %8s %-12s %s\n", "name", "axioms",
                "chi2/dof", "p", "sha12", "label");
    for (const auto& r : ranked) {
        if (r.no_data) {
            std::printf("  %-10s %6zu %10s %8s %-12s %s\n",
                        r.theory.name.c_str(), r.complexity, "NODATA", "-",
                        r.sha.substr(0, 12).c_str(), r.label.c_str());
        } else {
            char ratio[32];
            std::snprintf(ratio, sizeof ratio, "%.4f", r.chi2_per_dof);
            std::printf("  %-10s %6zu %10s %8.4f %-12s %s\n",
                        r.theory.name.c_str(), r.complexity, ratio,
                        r.fit.p_value, r.sha.substr(0, 12).c_str(),
                        r.label.c_str());
        }
    }
    std::printf("\n");
}

} // namespace

int main() {
    using namespace cyber::theory;

    /* ---------------- canonical normal form ---------------- */
    {
        const Expr x = symbol("x");
        const Expr y = symbol("y");
        const Expr lhs = mul({x, add({y, number(1.0)})});
        const Expr rhs = mul({add({y, number(1.0)}), x});
        check(to_string(canonical(lhs)) == to_string(canonical(rhs)),
              "canonical: x*(y+1) == (y+1)*x");
        check(to_string(canonical(add({number(2.0), number(3.0)}))) == "5",
              "canonical: constant folding 2+3 -> 5");
        check(to_string(canonical(mul({number(1.0), x}))) == "x",
              "canonical: 1*x -> x");
        check(to_string(canonical(power(x, number(1.0)))) == "x",
              "canonical: x^1 -> x");

        const Expr comm_ab = op(Expr::Kind::Commutator, {symbol("A"), symbol("B")});
        const Expr comm_ba = op(Expr::Kind::Commutator, {symbol("B"), symbol("A")});
        check(to_string(canonical(comm_ab)) ==
                  to_string(canonical(mul({number(-1.0), comm_ba}))),
              "canonical: [A,B] == -[B,A]");
    }

    /* ---------------- differentiation identities ---------------- */
    {
        const Expr x = symbol("x");
        identity("d(x^2)/dx == 2x", derivative(power(x, number(2.0)), "x"),
                 mul({number(2.0), x}), "x", true);
        identity("d(x^3+2x)/dx == 3x^2+2",
                 derivative(add({power(x, number(3.0)), mul({number(2.0), x})}), "x"),
                 add({mul({number(3.0), power(x, number(2.0))}), number(2.0)}),
                 "x", true);
        identity("d(sin x)/dx == cos x", derivative(op(Expr::Kind::Sin, {x}), "x"),
                 op(Expr::Kind::Cos, {x}), "x", false);
        identity("d(cos x)/dx == -sin x",
                 derivative(op(Expr::Kind::Cos, {x}), "x"),
                 mul({number(-1.0), op(Expr::Kind::Sin, {x})}), "x", false);
        identity("d(exp x)/dx == exp x", derivative(op(Expr::Kind::Exp, {x}), "x"),
                 op(Expr::Kind::Exp, {x}), "x", false);
        identity("d(exp(x)*x)/dx == exp(x)*(x+1)",
                 derivative(mul({op(Expr::Kind::Exp, {x}), x}), "x"),
                 mul({op(Expr::Kind::Exp, {x}), add({x, number(1.0)})}),
                 "x", false);
        identity("d/dx integral(x^2 dx) == x^2",
                 derivative(integral(power(x, number(2.0)), "x"), "x"),
                 power(x, number(2.0)), "x", true);
    }

    /* ---------------- consistency ---------------- */
    {
        Theory consistent = make_theory(
            "consistent",
            {axiom("id-x", AxiomKind::Symmetry,
                   add({symbol("x"), mul({number(-1.0), symbol("x")})}), {"x"})},
            {"x"});
        const Consistency c = check(consistent, {});
        check(c.ok, "consistent axiom set passes");
        check(!c.sha.empty() && c.sha.size() == 64, "consistency sha is 64 hex chars");

        Theory inconsistent = make_theory(
            "inconsistent",
            {axiom("x2-1", AxiomKind::Dynamics,
                   add({power(symbol("x"), number(2.0)), number(-1.0)}),
                   {"x", "y", "z"})},
            {"x"});
        const Consistency ic = check(inconsistent, {});
        check(!ic.ok, "inconsistent axiom set detected");
        /* 5^3 = 125 grid points; x^2-1 != 0 for x in {-0.5, 0, 0.5}. */
        check(ic.violations.size() == 75,
              "consistency grid covers 125 points (>= 64)");

        Theory unknown_bad = make_theory(
            "unknown-bad",
            {axiom("u", AxiomKind::Unknown, number(0.0), {})}, {});
        check(!check(unknown_bad, {}).ok,
              "unknown axiom without parameters/domain is a violation");

        Theory unknown_ok = make_theory(
            "unknown-ok",
            {axiom("u", AxiomKind::Unknown, number(0.0), {"q"},
                   "domain: q in [-1, 1]")},
            {"q"});
        check(check(unknown_ok, {}).ok, "unknown axiom with parameters/domain passes");
        check(theory_label(unknown_ok).rfind("MODEL", 0) == 0,
              "unknown-axiom theory labelled MODEL");
        check(theory_label(consistent) == "MODEL", "plain theory labelled MODEL");
    }

    /* ---------------- chi-square fixture (hand computed) ---------------- */
    {
        Theory t;
        std::vector<Prediction> model(2);
        model[0].observable = "a";
        model[0].value = 1.0;
        model[0].uncertainty = 0.0;
        model[1].observable = "b";
        model[1].value = 2.0;
        model[1].uncertainty = 0.0;
        /* residuals: (1-1.5)/0.5 = -1, (2-1.5)/0.5 = +1 -> chi2 = 2. */
        const std::vector<std::array<double, 2>> data{{1.5, 0.5}, {1.5, 0.5}};
        const Fit f = falsify(t, model, data);
        check(near(f.chi2, 2.0, 1e-12), "chi-square fixture: chi2 == 2");
        check(f.dof == 2, "chi-square fixture: dof == 2");
        /* p = Q(1, 1) = exp(-1). */
        check(near(f.p_value, std::exp(-1.0), 1e-12),
              "chi-square fixture: p == exp(-1)");

        const Fit nodata = falsify(t, model, {});
        check(nodata.dof == 0 && std::isinf(nodata.chi2) &&
                  std::isnan(nodata.p_value),
              "insufficient data => NODATA (dof 0, chi2 inf, p NaN)");
    }

    /* ---------------- ranking determinism / Pareto ---------------- */
    {
        Theory a = make_theory(
            "A", {axiom("o-1", AxiomKind::Dynamics,
                        add({symbol("o"), number(-1.0)}), {"o"})}, {"o"});
        Theory b = make_theory(
            "B", {axiom("o-2", AxiomKind::Dynamics,
                        add({symbol("o"), number(-2.0)}), {"o"})}, {"o"});
        Theory c = make_theory("C", {}, {});
        const std::vector<Theory> theories{a, b, c};
        const std::vector<std::array<double, 2>> data{{1.0, 0.1}};

        const auto r1 = rank_theories(theories, data);
        const auto r2 = rank_theories(theories, data);
        bool same = r1.size() == r2.size();
        for (std::size_t i = 0; same && i < r1.size(); ++i) {
            same = r1[i].name == r2[i].name;
        }
        check(same, "ranking is deterministic");
        check(r1.size() == 3 && r1[0].name == "A" && r1[1].name == "B" &&
                  r1[2].name == "C",
              "ranking: Pareto/fit order A, B, then NODATA C");
        print_ranked(theories, data);
    }

    /* ---------------- enumeration ---------------- */
    {
        std::vector<Axiom> pool{
            axiom("a1", AxiomKind::Symmetry,
                  add({symbol("x"), mul({number(-1.0), symbol("x")})}), {"x"}),
            axiom("a2", AxiomKind::Conservation,
                  add({symbol("y"), mul({number(-1.0), symbol("y")})}), {"y"}),
            axiom("a1", AxiomKind::Symmetry,
                  add({symbol("x"), mul({number(-1.0), symbol("x")})}), {"x"}),
            axiom("bad", AxiomKind::Dynamics,
                  add({power(symbol("z"), number(2.0)), number(-1.0)}), {"z"}),
        };
        SearchConfig cfg;
        cfg.max_axioms = 2;
        cfg.max_theories = 64;
        const auto theories = enumerate_theories(pool, cfg);
        bool bounded = true;
        std::vector<std::string> shas;
        for (const Theory& t : theories) {
            bounded = bounded && t.axioms.size() <= cfg.max_axioms;
            shas.push_back(theory_sha(t));
            for (const Axiom& a : t.axioms) {
                bounded = bounded && a.id != "bad";
            }
        }
        std::sort(shas.begin(), shas.end());
        check(bounded, "enumeration respects max_axioms and skips inconsistent");
        check(std::adjacent_find(shas.begin(), shas.end()) == shas.end(),
              "enumeration dedupes by axiom-set sha");

        cfg.max_theories = 2;
        check(enumerate_theories(pool, cfg).size() == 2,
              "enumeration respects max_theories");

        cfg.seed = 12345;
        cfg.max_theories = 64;
        const auto s1 = enumerate_theories(pool, cfg);
        const auto s2 = enumerate_theories(pool, cfg);
        bool same = s1.size() == s2.size();
        for (std::size_t i = 0; same && i < s1.size(); ++i) {
            same = theory_sha(s1[i]) == theory_sha(s2[i]);
        }
        check(same, "enumeration with seed is deterministic");
    }

    /* ---------------- formal-operator numeric semantics ---------------- */
    {
        const Expr x = symbol("x");
        const std::map<std::string, double> env{
            {"x", 0.7}, {"A", 1.5}, {"B", -2.0}};

        const Expr d = differential(
            add({power(x, number(2.0)), op(Expr::Kind::Sin, {x})}), "x");
        const double dv = eval(d, env);
        check(std::isfinite(dv) && near(dv, 2.0 * 0.7 + std::cos(0.7), 1e-12),
              "Differential evaluates numerically (never NaN on a well-formed input)");

        const double iv = eval(integral(power(x, number(2.0)), "x"), env);
        check(std::isfinite(iv) && near(iv, 0.7 * 0.7 * 0.7 / 3.0, 1e-12),
              "Integral of x^2 evaluates numerically");

        const double isin = eval(integral(op(Expr::Kind::Sin, {x}), "x"), env);
        check(std::isfinite(isin) && near(isin, -std::cos(0.7), 1e-12),
              "Integral of sin(x) evaluates numerically");

        const double iexp = eval(integral(op(Expr::Kind::Exp, {x}), "x"), env);
        check(std::isfinite(iexp) && near(iexp, std::exp(0.7), 1e-12),
              "Integral of exp(x) evaluates numerically");

        const double comm = eval(commutator(symbol("A"), symbol("B")), env);
        check(std::isfinite(comm) && near(comm, 0.0, 0.0),
              "Commutator of scalars is the finite scalar commutator 0");

        const double nested =
            eval(commutator(mul({symbol("A"), symbol("B")}),
                            add({symbol("A"), symbol("B")})),
                 env);
        check(std::isfinite(nested),
              "a nested Commutator expression evaluates to a finite number");

        /* Typed NODATA instead of a silent NaN. */
        const EvalResult good = eval_typed(d, env);
        check(good.has_value && std::isfinite(good.value),
              "eval_typed: well-formed Differential has a value");
        const EvalResult missing = eval_typed(symbol("q"), env);
        check(!missing.has_value &&
                  missing.nodata == "NODATA:unresolved-symbol:q",
              "eval_typed: unresolved symbol is typed NODATA");
        const EvalResult bad_sin = eval_typed(op(Expr::Kind::Sin, {}), env);
        check(!bad_sin.has_value &&
                  bad_sin.nodata == "NODATA:malformed-arity",
              "eval_typed: sin with no argument is typed NODATA");
        const EvalResult bad_pow = eval_typed(op(Expr::Kind::Pow, {x}), env);
        check(!bad_pow.has_value &&
                  bad_pow.nodata == "NODATA:malformed-arity",
              "eval_typed: pow with one argument is typed NODATA");
        const EvalResult nonelementary = eval_typed(
            integral(op(Expr::Kind::Exp, {power(x, number(2.0))}), "x"), env);
        check(!nonelementary.has_value &&
                  nonelementary.nodata == "NODATA:no-closed-form-integral",
              "eval_typed: non-elementary integral is typed NODATA");
        Expr count;
        count.kind = Expr::Kind::Count;
        const EvalResult formal = eval_typed(count, env);
        check(!formal.has_value && formal.nodata == "NODATA:formal-operator",
              "eval_typed: the Count sentinel is a typed formal operator");
    }

    /* ---------------- Levenberg-Marquardt on nonlinear relations -------- */
    {
        const Expr o = symbol("o");
        struct RootCase {
            const char* name;
            Expr relation;
            double expected;
        };
        const std::vector<RootCase> cases{
            {"sin(o) = 0.5", add({op(Expr::Kind::Sin, {o}), number(-0.5)}),
             0.5235987755982988},
            {"o^3 + o = 5",
             add({power(o, number(3.0)), o, number(-5.0)}),
             1.5159802276928205},
            {"exp(o) = 2", add({op(Expr::Kind::Exp, {o}), number(-2.0)}),
             0.6931471805599453},
        };
        for (const RootCase& rc : cases) {
            const Theory t = make_theory(
                rc.name,
                {axiom("rel", AxiomKind::Dynamics, rc.relation, {"o"})},
                {"o"});
            const std::vector<Prediction> p = derive(t, {"o"}, {});
            const bool solved =
                p.size() == 1 && std::isfinite(p[0].value);
            check(solved, "LM converges on a synthetic nonlinear relation");
            if (!solved) continue;
            const double error = std::abs(p[0].value - rc.expected);
            const double residual = std::abs(eval(rc.relation, {{"o", p[0].value}}));
            std::printf(
                "  LM %-12s o=%.12f expected=%.12f |err|=%.3e residual=%.3e\n",
                rc.name, p[0].value, rc.expected, error, residual);
            check(error <= 1e-6, "LM recovers the known root within tolerance");
            check(residual <= 1e-7, "LM solution has a vanishing residual");
            check(std::isfinite(p[0].uncertainty) && p[0].uncertainty > 0.0,
                  "LM solution carries a finite uncertainty from its slope");
        }

        /* Matched null control: the same data, the same observable and the
         * same uncertainty, but a null relation (o = 0).  The separation is
         * the relative RMSE improvement of the nonlinear model over the null,
         * and it must clear the 0.02 control-separation margin. */
        const Theory model_t = make_theory(
            "cubic-root",
            {axiom("rel", AxiomKind::Dynamics,
                   add({power(o, number(3.0)), o,
                        mul({number(-1.0), symbol("c")})}),
                   {"o", "c"})},
            {"o"});
        const Theory null_t = make_theory(
            "null", {axiom("rel", AxiomKind::Dynamics, o, {"o"})}, {"o"});

        double sse_model = 0.0;
        double sse_null = 0.0;
        int n = 0;
        for (int i = 0; i <= 20; ++i) {
            const double c = 1.0 + 5.0 * static_cast<double>(i) / 20.0;
            double lo = 0.0, hi = 3.0;
            for (int it = 0; it < 200; ++it) {
                const double mid = 0.5 * (lo + hi);
                if (mid * mid * mid + mid - c <= 0.0) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            const double root = 0.5 * (lo + hi);
            const double measured = root + 1e-4 * std::sin(31.0 * root);
            const std::vector<Prediction> pm = derive(model_t, {"o"}, {{"c", c}});
            const std::vector<Prediction> pn = derive(null_t, {"o"}, {{"c", c}});
            if (pm.size() != 1 || pn.size() != 1 ||
                !std::isfinite(pm[0].value) || !std::isfinite(pn[0].value)) {
                continue;
            }
            sse_model += (pm[0].value - measured) * (pm[0].value - measured);
            sse_null += (pn[0].value - measured) * (pn[0].value - measured);
            ++n;
        }
        const double rmse_model =
            n > 0 ? std::sqrt(sse_model / static_cast<double>(n)) : 0.0;
        const double rmse_null =
            n > 0 ? std::sqrt(sse_null / static_cast<double>(n)) : 0.0;
        const double separation =
            rmse_null > 0.0 ? (rmse_null - rmse_model) / rmse_null : 0.0;
        std::printf(
            "  LM matched-null-control: n=%d rmse_model=%.6f rmse_null=%.6f "
            "separation=%.6f (margin 0.02)\n",
            n, rmse_model, rmse_null, separation);
        check(n == 21, "the matched null control covers every synthetic point");
        check(separation >= 0.02,
              "LM model separates from the matched null control by >= 0.02");
    }

    /* ---------------- exact worker-invariant checksum ------------------- */
    {
        const Expr o = symbol("o");
        const Theory t = make_theory(
            "cubic-root",
            {axiom("rel", AxiomKind::Dynamics,
                   add({power(o, number(3.0)), o, number(-5.0)}), {"o"})},
            {"o"});
        const std::vector<std::array<double, 2>> data{
            {1.5160, 0.010}, {1.5159, 0.020}, {1.5161, 0.005},
            {1.5155, 0.015}, {1.5165, 0.030}, {1.5150, 0.010}};
        const std::string w1 = exact_fit_checksum(t, data, 1);
        const std::string w2 = exact_fit_checksum(t, data, 2);
        const std::string w4 = exact_fit_checksum(t, data, 4);
        const std::string w0 = exact_fit_checksum(t, data, 0); /* 0 => 1 */
        std::printf(
            "  checksum W=1 %s\n  checksum W=2 %s\n  checksum W=4 %s\n",
            w1.c_str(), w2.c_str(), w4.c_str());
        check(!w1.empty() && w1.rfind("i128:", 0) == 0,
              "checksum is a typed (i128, i128) pair");
        check(w1 == w2 && w2 == w4,
              "checksum is bit-identical for W = 1, 2, 4 workers");
        check(w0 == w1, "W = 0 falls back to one worker and the same checksum");
        check(exact_fit_checksum(t, {}, 4).empty(),
              "no matched data yields the typed absence (empty checksum)");
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
