/*
 * cyber::physics - implementation of the theory-agnostic substrate.
 *
 * No model here claims to be a correct or complete theory. The built-ins are
 * standard textbook systems used to exercise the dimensional algebra, the
 * open registry and the invariant checker.
 */

#include "cyber/physics.hpp"
#include "cyber/core.hpp"
#include "cyber/theory_space.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <limits>
#include <map>
#include <optional>
#include <sstream>
#include <string_view>
#include <utility>

namespace cyber::physics {

using cyber::science::make_nodata;
using cyber::science::make_ok;
using cyber::science::NoData;
using cyber::science::Result;

std::string tunable_parameter_violation(
    const std::vector<TunableParameter>& tunables,
    const std::map<std::string, double>& params) {
    for (const auto& entry : params) {
        const auto tunable = std::find_if(
            tunables.begin(), tunables.end(),
            [&entry](const TunableParameter& t) { return t.name == entry.first; });
        if (tunable == tunables.end()) {
            return "unknown-parameter:" + entry.first;
        }
        const double value = entry.second;
        if (!std::isfinite(value)) {
            const char* text = std::isnan(value)
                                   ? "nan"
                                   : (value < 0.0 ? "-inf" : "inf");
            return "non-finite-parameter:" + entry.first + "=" + text;
        }
        if (value < tunable->lower || value > tunable->upper) {
            char buf[192];
            std::snprintf(buf, sizeof(buf),
                          "parameter-out-of-range:%s=%.10g not in [%.10g,%.10g]",
                          entry.first.c_str(), value, tunable->lower,
                          tunable->upper);
            return buf;
        }
    }
    return {};
}

namespace {

constexpr Dimension kSpringConstant{0, 1, -2, 0};      /* M T^-2       */
constexpr Dimension kSpecificEnergy{2, 0, -2, 0};      /* L^2 T^-2     */
constexpr Dimension kSpecificAngularMomentum{2, 0, -1, 0}; /* L^2 T^-1  */

bool all_finite(const std::vector<double>& v) {
    for (double x : v) {
        if (!std::isfinite(x)) return false;
    }
    return true;
}

/* Minimal constructors for cyber::theory expressions. The theory-space
 * algebra has no builder API, so the generated-theory adapter below assembles
 * its axioms node by node. */
cyber::theory::Expr ts_number(double value) {
    cyber::theory::Expr e;
    e.kind = cyber::theory::Expr::Kind::Number;
    e.number = value;
    return e;
}

cyber::theory::Expr ts_symbol(std::string name) {
    cyber::theory::Expr e;
    e.kind = cyber::theory::Expr::Kind::Symbol;
    e.symbol = std::move(name);
    return e;
}

cyber::theory::Expr ts_add(std::vector<cyber::theory::Expr> args) {
    cyber::theory::Expr e;
    e.kind = cyber::theory::Expr::Kind::Add;
    e.args = std::move(args);
    return e;
}

cyber::theory::Expr ts_mul(std::vector<cyber::theory::Expr> args) {
    cyber::theory::Expr e;
    e.kind = cyber::theory::Expr::Kind::Mul;
    e.args = std::move(args);
    return e;
}

cyber::theory::Expr ts_pow(cyber::theory::Expr base, cyber::theory::Expr expo) {
    cyber::theory::Expr e;
    e.kind = cyber::theory::Expr::Kind::Pow;
    e.args.push_back(std::move(base));
    e.args.push_back(std::move(expo));
    return e;
}

/* ------------------------------------------------------------------ */
/* Discovery helpers                                                  */
/* ------------------------------------------------------------------ */

/*
 * MDL-style penalty. 0.01 per fitted parameter: small enough that a genuinely
 * better fit wins, large enough that a redundant parameter is a real cost.
 */
constexpr double kComplexityPenalty = 0.01;
constexpr double kMaxIntegrationStep = 0.01;
constexpr std::size_t kMaxStepsPerInterval = 2000;

double clamp_param(double v, double lo, double hi) {
    return std::min(std::max(v, lo), hi);
}

std::size_t model_state_size(const TheoryModel& model) {
    std::size_t n = 0;
    for (const FieldSpec& field : model.fields()) {
        if (field.components > 0) {
            n += static_cast<std::size_t>(field.components);
        }
    }
    return n;
}

bool observation_usable(const Observation& obs) {
    if (obs.t.size() < 2 || obs.state.size() != obs.t.size()) return false;
    const std::size_t dim = obs.state.front().size();
    if (dim == 0) return false;
    for (std::size_t i = 0; i < obs.t.size(); ++i) {
        if (!std::isfinite(obs.t[i])) return false;
        if (i > 0 && !(obs.t[i] > obs.t[i - 1])) return false;
        if (obs.state[i].size() != dim) return false;
        if (!all_finite(obs.state[i])) return false;
    }
    return true;
}

std::map<std::string, double> make_params(
    const std::vector<TunableParameter>& tunables,
    const std::vector<double>& values) {
    std::map<std::string, double> params;
    for (std::size_t i = 0; i < tunables.size(); ++i) {
        params[tunables[i].name] = values[i];
    }
    return params;
}

/*
 * RMSE of the simulated state against the observation, integrating forward
 * from state[0] across each observation interval. Any non-finite or failed
 * integration is +infinity (never a fabricated zero error).
 */
double state_rmse(const TheoryModel& model, const Observation& obs) {
    std::vector<double> state = obs.state.front();
    double sse = 0.0;
    std::size_t count = 0;
    const cyber::science::OdeFunc ode =
        [&model](double t, const std::vector<double>& y) {
            return model.derivative(t, y);
        };
    for (std::size_t i = 1; i < obs.t.size(); ++i) {
        const double dt = obs.t[i] - obs.t[i - 1];
        if (!(dt > 0.0)) return std::numeric_limits<double>::infinity();
        std::size_t steps = static_cast<std::size_t>(
            std::ceil(dt / kMaxIntegrationStep));
        if (steps < 1) steps = 1;
        if (steps > kMaxStepsPerInterval) steps = kMaxStepsPerInterval;
        const double h = dt / static_cast<double>(steps);
        const cyber::science::OdeResult integrated =
            cyber::science::rk4(ode, state, obs.t[i - 1], obs.t[i], h);
        if (!integrated.ok) return std::numeric_limits<double>::infinity();
        state = integrated.y;
        if (state.size() != obs.state[i].size()) {
            return std::numeric_limits<double>::infinity();
        }
        for (std::size_t j = 0; j < state.size(); ++j) {
            const double d = state[j] - obs.state[i][j];
            sse += d * d;
            ++count;
        }
    }
    if (count == 0) return std::numeric_limits<double>::infinity();
    const double rmse = std::sqrt(sse / static_cast<double>(count));
    return std::isfinite(rmse) ? rmse : std::numeric_limits<double>::infinity();
}

double evaluate_params(const TheoryModel& model,
                       const std::vector<TunableParameter>& tunables,
                       const std::vector<double>& values,
                       const Observation& obs) {
    const std::shared_ptr<TheoryModel> candidate =
        model.with_parameters(make_params(tunables, values));
    if (!candidate) return std::numeric_limits<double>::infinity();
    if (model_state_size(*candidate) != obs.state.front().size()) {
        return std::numeric_limits<double>::infinity();
    }
    return state_rmse(*candidate, obs);
}

CandidateTheory fit_candidate(const std::string& key,
                              const TheoryModel& model,
                              const Observation& obs,
                              std::uint32_t refine_steps) {
    CandidateTheory candidate;
    candidate.key = key;
    candidate.rmse = std::numeric_limits<double>::quiet_NaN();
    candidate.score = std::numeric_limits<double>::infinity();

    const std::vector<TunableParameter> tunables = model.tunables();
    candidate.complexity = static_cast<double>(tunables.size());
    if (tunables.empty() ||
        model_state_size(model) != obs.state.front().size()) {
        candidate.verdict = "NODATA:fit-failed";
        return candidate;
    }

    std::vector<double> best_values;
    best_values.reserve(tunables.size());
    for (const TunableParameter& t : tunables) {
        best_values.push_back(clamp_param(t.nominal, t.lower, t.upper));
    }
    double best_rmse = evaluate_params(model, tunables, best_values, obs);

    /* Coarse grid: 7 points per axis for 1-2 knobs, 5 above that. */
    const std::size_t per_dim = tunables.size() <= 2 ? 7 : 5;
    std::vector<std::size_t> index(tunables.size(), 0);
    bool done = false;
    while (!done) {
        std::vector<double> values(tunables.size(), 0.0);
        for (std::size_t p = 0; p < tunables.size(); ++p) {
            const double lo = tunables[p].lower;
            const double hi = tunables[p].upper;
            const double frac =
                per_dim == 1
                    ? 0.0
                    : static_cast<double>(index[p]) /
                          static_cast<double>(per_dim - 1);
            values[p] = lo + frac * (hi - lo);
        }
        const double rmse = evaluate_params(model, tunables, values, obs);
        if (rmse < best_rmse) {
            best_rmse = rmse;
            best_values = values;
        }
        std::size_t p = 0;
        while (p < tunables.size()) {
            ++index[p];
            if (index[p] < per_dim) break;
            index[p] = 0;
            ++p;
        }
        if (p == tunables.size()) done = true;
    }

    /* Coordinate refinement with a step that halves when no move helps. */
    if (std::isfinite(best_rmse)) {
        std::vector<double> step(tunables.size());
        for (std::size_t p = 0; p < tunables.size(); ++p) {
            step[p] = 0.25 * (tunables[p].upper - tunables[p].lower);
        }
        for (std::uint32_t it = 0; it < refine_steps; ++it) {
            bool improved = false;
            bool tiny = true;
            for (std::size_t p = 0; p < tunables.size(); ++p) {
                const double span = tunables[p].upper - tunables[p].lower;
                if (!(step[p] > 1e-9 * (span + 1.0))) continue;
                tiny = false;
                for (double dir : {-1.0, 1.0}) {
                    std::vector<double> trial = best_values;
                    trial[p] = clamp_param(best_values[p] + dir * step[p],
                                           tunables[p].lower,
                                           tunables[p].upper);
                    if (trial[p] == best_values[p]) continue;
                    const double rmse =
                        evaluate_params(model, tunables, trial, obs);
                    if (rmse < best_rmse) {
                        best_rmse = rmse;
                        best_values = trial;
                        improved = true;
                    }
                }
            }
            if (tiny) break;
            if (!improved) {
                for (double& s : step) s *= 0.5;
            }
        }
    }

    if (std::isfinite(best_rmse)) {
        candidate.params = make_params(tunables, best_values);
        candidate.rmse = best_rmse;
        candidate.score = best_rmse + kComplexityPenalty * candidate.complexity;
        candidate.verdict = "CANDIDATE";
    } else {
        candidate.verdict = "NODATA:fit-failed";
    }
    return candidate;
}

/* ------------------------------------------------------------------ */
/* Gnostic-search helpers                                             */
/* ------------------------------------------------------------------ */

/*
 * Numerical tolerances are deliberately explicit:
 *  - kAssumptionTolerance is a relative error for an algebraic identity
 *    (superposition, homogeneity, time independence) on exact arithmetic;
 *  - kInvariantTolerance is the relative drift allowed on a sampled
 *    trajectory before a claimed conservation law is called refuted. It is
 *    generous because the observation itself is finite precision.
 */
constexpr double kAssumptionTolerance = 1e-6;
constexpr double kInvariantTolerance = 1e-2;

std::size_t observation_residual_count(const Observation& obs) {
    if (obs.t.size() < 2) return 0;
    return (obs.t.size() - 1) * obs.state.front().size();
}

double aic_from_rmse(double rmse, double n, double k) {
    if (!std::isfinite(rmse)) return std::numeric_limits<double>::infinity();
    double s2 = rmse * rmse;
    if (!(s2 > 0.0)) s2 = std::numeric_limits<double>::min();
    return n * std::log(s2) + 2.0 * k;
}

double bic_from_rmse(double rmse, double n, double k) {
    if (!std::isfinite(rmse)) return std::numeric_limits<double>::infinity();
    double s2 = rmse * rmse;
    if (!(s2 > 0.0)) s2 = std::numeric_limits<double>::min();
    return n * std::log(s2) + k * std::log(std::max(n, 1.0));
}

/* ||got - want|| / max(||want||, 1); +infinity on a shape mismatch. */
double relative_error(const std::vector<double>& got,
                      const std::vector<double>& want) {
    if (got.size() != want.size() || got.empty()) {
        return std::numeric_limits<double>::infinity();
    }
    double diff = 0.0;
    double scale = 0.0;
    for (std::size_t i = 0; i < got.size(); ++i) {
        const double d = got[i] - want[i];
        diff += d * d;
        scale += want[i] * want[i];
    }
    return std::sqrt(diff) / std::max(std::sqrt(scale), 1.0);
}

enum class AssumptionState { Satisfied, Violated, Unadjudicated };

/*
 * Linearity test: the derivative is compared against the baseline linear
 * prediction at two observed states. Nonlinearity shows up either as
 * f(a + b) != f(a) + f(b) (superposition) or f(2a) != 2 f(a) (homogeneity).
 */
AssumptionState adjudicate_linearity(const TheoryModel& model,
                                     const Observation& obs) {
    if (obs.state.size() < 2) return AssumptionState::Unadjudicated;
    const std::vector<double>& a = obs.state[0];
    const std::vector<double>& b = obs.state[1];
    if (a.empty() || a.size() != b.size()) return AssumptionState::Unadjudicated;
    std::vector<double> sum(a.size(), 0.0);
    std::vector<double> twice(a.size(), 0.0);
    for (std::size_t i = 0; i < a.size(); ++i) {
        sum[i] = a[i] + b[i];
        twice[i] = 2.0 * a[i];
    }
    const double t = obs.t.empty() ? 0.0 : obs.t[0];
    const std::vector<double> fa = model.derivative(t, a);
    const std::vector<double> fb = model.derivative(t, b);
    const std::vector<double> fs = model.derivative(t, sum);
    const std::vector<double> f2 = model.derivative(t, twice);
    if (fa.size() != a.size() || fb.size() != a.size() ||
        fs.size() != a.size() || f2.size() != a.size()) {
        return AssumptionState::Unadjudicated;
    }
    std::vector<double> lin_sum(a.size(), 0.0);
    std::vector<double> lin_2(a.size(), 0.0);
    for (std::size_t i = 0; i < a.size(); ++i) {
        lin_sum[i] = fa[i] + fb[i];
        lin_2[i] = 2.0 * fa[i];
    }
    if (relative_error(fs, lin_sum) > kAssumptionTolerance ||
        relative_error(f2, lin_2) > kAssumptionTolerance) {
        return AssumptionState::Violated;
    }
    return AssumptionState::Satisfied;
}

/* Invariant drift along the observed samples, relative to the first sample. */
AssumptionState adjudicate_conservation(const TheoryModel& model,
                                        const Observation& obs) {
    if (obs.state.size() < 2) return AssumptionState::Unadjudicated;
    const std::map<std::string, double> ref =
        model.invariants(obs.state.front());
    if (ref.empty()) return AssumptionState::Unadjudicated;
    double max_drift = 0.0;
    bool finite = true;
    for (std::size_t i = 1; i < obs.state.size(); ++i) {
        const std::map<std::string, double> cur = model.invariants(obs.state[i]);
        for (const auto& entry : ref) {
            const auto it = cur.find(entry.first);
            if (it == cur.end()) return AssumptionState::Unadjudicated;
            const double denom =
                std::abs(entry.second) > 0.0 ? std::abs(entry.second) : 1.0;
            const double drift = std::abs(it->second - entry.second) / denom;
            if (!std::isfinite(drift)) {
                finite = false;
            } else {
                max_drift = std::max(max_drift, drift);
            }
        }
    }
    if (!finite) return AssumptionState::Violated;
    return max_drift <= kInvariantTolerance ? AssumptionState::Satisfied
                                            : AssumptionState::Violated;
}

AssumptionState adjudicate_time_invariance(const TheoryModel& model,
                                           const Observation& obs) {
    if (obs.state.empty() || obs.t.size() < 2) {
        return AssumptionState::Unadjudicated;
    }
    const std::vector<double>& s = obs.state.front();
    const std::vector<double> f0 = model.derivative(obs.t.front(), s);
    const std::vector<double> f1 = model.derivative(obs.t.back(), s);
    if (f0.empty() || f1.size() != f0.size()) {
        return AssumptionState::Unadjudicated;
    }
    return relative_error(f1, f0) > kAssumptionTolerance
               ? AssumptionState::Violated
               : AssumptionState::Satisfied;
}

AssumptionState adjudicate_assumption(const Assumption& assumption,
                                      const TheoryModel& model,
                                      const Observation& obs) {
    const std::string& id = assumption.id;
    if (id == "linearity" || id == "linear-superposition" ||
        id == "superposition") {
        return adjudicate_linearity(model, obs);
    }
    if (id == "conservation" || id == "energy-conservation" ||
        id == "invariant-conservation") {
        return adjudicate_conservation(model, obs);
    }
    if (id == "time-invariance" || id == "time-translation") {
        return adjudicate_time_invariance(model, obs);
    }
    if (id == "determinism") return AssumptionState::Satisfied;
    return AssumptionState::Unadjudicated;
}

/*
 * The restricted proof engine: it can only certify a claim over the finite
 * observed domain. If the theory declares invariants and every one stays
 * within tolerance on every observed sample, the claim
 * "these are conserved on the observed domain" is certified. A single
 * out-of-tolerance or non-finite drift refutes it. No invariants means no
 * claim to certify.
 */
struct InvariantAudit {
    bool has_claim = false;
    bool finite = true;
    double max_drift = 0.0;
    std::string worst;
    std::vector<std::string> conserved;
};

InvariantAudit audit_invariants(const TheoryModel& model,
                                const Observation& obs) {
    InvariantAudit audit;
    if (obs.state.empty()) return audit;
    const std::map<std::string, double> ref =
        model.invariants(obs.state.front());
    if (ref.empty()) return audit;
    audit.has_claim = true;

    std::map<std::string, double> max_drift;
    for (const auto& entry : ref) max_drift[entry.first] = 0.0;
    for (std::size_t i = 1; i < obs.state.size(); ++i) {
        const std::map<std::string, double> cur = model.invariants(obs.state[i]);
        for (const auto& entry : ref) {
            const auto it = cur.find(entry.first);
            if (it == cur.end()) {
                audit.finite = false;
                continue;
            }
            const double denom =
                std::abs(entry.second) > 0.0 ? std::abs(entry.second) : 1.0;
            const double drift = std::abs(it->second - entry.second) / denom;
            if (!std::isfinite(drift)) {
                audit.finite = false;
                continue;
            }
            max_drift[entry.first] = std::max(max_drift[entry.first], drift);
        }
    }
    for (const auto& entry : max_drift) {
        if (entry.second <= kInvariantTolerance) {
            audit.conserved.push_back(entry.first);
        }
        if (entry.second > audit.max_drift) {
            audit.max_drift = entry.second;
            audit.worst = entry.first;
        }
    }
    return audit;
}

} // namespace

/* ------------------------------------------------------------------ */
/* Dimensions                                                         */
/* ------------------------------------------------------------------ */

std::string Dimension::to_string() const {
    struct Term {
        int exponent;
        const char* symbol;
    };
    const Term terms[4] = {{M, "M"}, {L, "L"}, {T, "T"}, {Q, "Q"}};
    std::string out;
    for (const Term& term : terms) {
        if (term.exponent == 0) continue;
        if (!out.empty()) out += ' ';
        out += term.symbol;
        if (term.exponent != 1) {
            out += '^';
            out += std::to_string(term.exponent);
        }
    }
    return out.empty() ? "1" : out;
}

/* ------------------------------------------------------------------ */
/* N18 SI dimensions                                                  */
/* ------------------------------------------------------------------ */

std::string Rational::to_string() const {
    if (den == 1) return std::to_string(num);
    return std::to_string(num) + "/" + std::to_string(den);
}

std::string DimensionSI::to_string() const {
    struct Term {
        const Rational* exponent;
        const char* symbol;
    };
    const Term terms[5] = {{&M, "M"},
                           {&L, "L"},
                           {&T, "T"},
                           {&Q, "Q"},
                           {&Theta, "Theta"}};
    std::string out;
    for (const Term& term : terms) {
        if (term.exponent->is_zero()) continue;
        if (!out.empty()) out += ' ';
        out += term.symbol;
        if (!(*term.exponent == Rational{1, 1})) {
            out += '^';
            out += term.exponent->to_string();
        }
    }
    return out.empty() ? "1" : out;
}

DimensionSI to_si(const Dimension& d) {
    return {Rational::normalise(d.L, 1), Rational::normalise(d.M, 1),
            Rational::normalise(d.T, 1), Rational::normalise(d.Q, 1),
            Rational{0, 1}};
}

namespace {

double numeric_value(const SiExpr& e) {
    switch (e.kind) {
    case SiExpr::Kind::Number:
        return e.value;
    case SiExpr::Kind::Add: {
        double sum = 0.0;
        for (const SiExpr& a : e.args) {
            const double v = numeric_value(a);
            if (!std::isfinite(v)) return std::numeric_limits<double>::quiet_NaN();
            sum += v;
        }
        return sum;
    }
    case SiExpr::Kind::Mul: {
        double product = 1.0;
        for (const SiExpr& a : e.args) {
            const double v = numeric_value(a);
            if (!std::isfinite(v)) return std::numeric_limits<double>::quiet_NaN();
            product *= v;
        }
        return product;
    }
    case SiExpr::Kind::Pow:
        if (e.args.size() == 2) {
            return std::pow(numeric_value(e.args[0]), numeric_value(e.args[1]));
        }
        return std::numeric_limits<double>::quiet_NaN();
    default:
        return std::numeric_limits<double>::quiet_NaN();
    }
}

/* ---- Evaluator A: exact rational vectors, normalised at every step. ---- */

struct SiEval {
    bool ok = false;
    DimensionSI dim;
    std::string refusal;
};

SiEval eval_si_direct(const SiExpr& e,
                      const std::map<std::string, DimensionSI>& env) {
    SiEval out;
    switch (e.kind) {
    case SiExpr::Kind::Number:
        out.ok = true;
        return out;
    case SiExpr::Kind::Symbol: {
        const auto it = env.find(e.symbol);
        if (it == env.end()) {
            out.refusal = "NODATA:unknown-symbol:" + e.symbol;
            return out;
        }
        out.ok = true;
        out.dim = it->second;
        return out;
    }
    case SiExpr::Kind::Add: {
        if (e.args.empty()) {
            out.ok = true;
            return out;
        }
        SiEval first = eval_si_direct(e.args[0], env);
        if (!first.ok) return first;
        for (std::size_t i = 1; i < e.args.size(); ++i) {
            SiEval term = eval_si_direct(e.args[i], env);
            if (!term.ok) return term;
            if (!(term.dim == first.dim)) {
                out.refusal = "NODATA:dim-mismatch";
                return out;
            }
        }
        out.ok = true;
        out.dim = first.dim;
        return out;
    }
    case SiExpr::Kind::Mul: {
        DimensionSI acc;
        for (const SiExpr& a : e.args) {
            SiEval factor = eval_si_direct(a, env);
            if (!factor.ok) return factor;
            acc = acc + factor.dim;
        }
        out.ok = true;
        out.dim = acc;
        return out;
    }
    case SiExpr::Kind::Pow: {
        if (e.args.size() != 2) {
            out.refusal = "NODATA:dim-mismatch:pow-arity";
            return out;
        }
        SiEval base = eval_si_direct(e.args[0], env);
        if (!base.ok) return base;
        SiEval expo = eval_si_direct(e.args[1], env);
        if (!expo.ok) return expo;
        if (!expo.dim.is_dimensionless()) {
            out.refusal = "NODATA:dim-mismatch:exponent-not-dimensionless";
            return out;
        }
        const double p = numeric_value(e.args[1]);
        const double rounded = std::round(p);
        if (!std::isfinite(p) || std::abs(p - rounded) > 1e-12) {
            out.refusal = "NODATA:dim-mismatch:non-integer-power";
            return out;
        }
        out.ok = true;
        out.dim = base.dim * static_cast<int>(rounded);
        return out;
    }
    case SiExpr::Kind::Sin:
    case SiExpr::Kind::Cos:
    case SiExpr::Kind::Exp:
    case SiExpr::Kind::Log: {
        if (e.args.size() != 1) {
            out.refusal = "NODATA:dim-mismatch:transcendental-arity";
            return out;
        }
        SiEval arg = eval_si_direct(e.args[0], env);
        if (!arg.ok) return arg;
        if (!arg.dim.is_dimensionless()) {
            out.refusal = "NODATA:dim-mismatch:transcendental-argument";
            return out;
        }
        out.ok = true;
        return out;
    }
    case SiExpr::Kind::Count:
        out.refusal = "NODATA:invalid-expression";
        return out;
    }
    return out;
}

/* ---- Evaluator B: un-normalised exact rationals, cross-multiplied. ----
 * Deliberately a different representation and a different equality test from
 * evaluator A, so agreement is an independent recomputation rather than the
 * same code path twice. */

struct RawSI {
    __int128 num[5] = {0, 0, 0, 0, 0};
    __int128 den[5] = {1, 1, 1, 1, 1};
};

RawSI raw_from(const DimensionSI& d) {
    const Rational r[5] = {d.L, d.M, d.T, d.Q, d.Theta};
    RawSI out;
    for (int i = 0; i < 5; ++i) {
        out.num[i] = r[i].num;
        out.den[i] = r[i].den;
    }
    return out;
}

RawSI raw_mul(const RawSI& a, const RawSI& b) {
    RawSI out;
    for (int i = 0; i < 5; ++i) {
        out.num[i] = a.num[i] * b.den[i] + b.num[i] * a.den[i];
        out.den[i] = a.den[i] * b.den[i];
    }
    return out;
}

RawSI raw_pow(const RawSI& a, int p) {
    RawSI out;
    for (int i = 0; i < 5; ++i) {
        out.num[i] = a.num[i] * p;
        out.den[i] = a.den[i];
    }
    return out;
}

bool raw_equal(const RawSI& a, const RawSI& b) {
    for (int i = 0; i < 5; ++i) {
        if (a.num[i] * b.den[i] != b.num[i] * a.den[i]) return false;
    }
    return true;
}

bool raw_zero(const RawSI& a) {
    for (int i = 0; i < 5; ++i) {
        if (a.num[i] != 0) return false;
    }
    return true;
}

struct RawEval {
    bool ok = false;
    RawSI dim;
    std::string refusal;
};

RawEval eval_si_raw(const SiExpr& e,
                    const std::map<std::string, DimensionSI>& env) {
    RawEval out;
    switch (e.kind) {
    case SiExpr::Kind::Number:
        out.ok = true;
        return out;
    case SiExpr::Kind::Symbol: {
        const auto it = env.find(e.symbol);
        if (it == env.end()) {
            out.refusal = "NODATA:unknown-symbol:" + e.symbol;
            return out;
        }
        out.ok = true;
        out.dim = raw_from(it->second);
        return out;
    }
    case SiExpr::Kind::Add: {
        if (e.args.empty()) {
            out.ok = true;
            return out;
        }
        RawEval first = eval_si_raw(e.args[0], env);
        if (!first.ok) return first;
        for (std::size_t i = 1; i < e.args.size(); ++i) {
            RawEval term = eval_si_raw(e.args[i], env);
            if (!term.ok) return term;
            if (!raw_equal(term.dim, first.dim)) {
                out.refusal = "NODATA:dim-mismatch";
                return out;
            }
        }
        out.ok = true;
        out.dim = first.dim;
        return out;
    }
    case SiExpr::Kind::Mul: {
        RawSI acc;
        for (const SiExpr& a : e.args) {
            RawEval factor = eval_si_raw(a, env);
            if (!factor.ok) return factor;
            acc = raw_mul(acc, factor.dim);
        }
        out.ok = true;
        out.dim = acc;
        return out;
    }
    case SiExpr::Kind::Pow: {
        if (e.args.size() != 2) {
            out.refusal = "NODATA:dim-mismatch:pow-arity";
            return out;
        }
        RawEval base = eval_si_raw(e.args[0], env);
        if (!base.ok) return base;
        RawEval expo = eval_si_raw(e.args[1], env);
        if (!expo.ok) return expo;
        if (!raw_zero(expo.dim)) {
            out.refusal = "NODATA:dim-mismatch:exponent-not-dimensionless";
            return out;
        }
        const double p = numeric_value(e.args[1]);
        const double rounded = std::round(p);
        if (!std::isfinite(p) || std::abs(p - rounded) > 1e-12) {
            out.refusal = "NODATA:dim-mismatch:non-integer-power";
            return out;
        }
        out.ok = true;
        out.dim = raw_pow(base.dim, static_cast<int>(rounded));
        return out;
    }
    case SiExpr::Kind::Sin:
    case SiExpr::Kind::Cos:
    case SiExpr::Kind::Exp:
    case SiExpr::Kind::Log: {
        if (e.args.size() != 1) {
            out.refusal = "NODATA:dim-mismatch:transcendental-arity";
            return out;
        }
        RawEval arg = eval_si_raw(e.args[0], env);
        if (!arg.ok) return arg;
        if (!raw_zero(arg.dim)) {
            out.refusal = "NODATA:dim-mismatch:transcendental-argument";
            return out;
        }
        out.ok = true;
        return out;
    }
    case SiExpr::Kind::Count:
        out.refusal = "NODATA:invalid-expression";
        return out;
    }
    return out;
}

} // namespace

DimCheckReceipt check_dimensions(
    const SiExpr& lhs, const SiExpr& rhs,
    const std::map<std::string, DimensionSI>& cached_env,
    const std::map<std::string, DimensionSI>& primitive_env) {
    DimCheckReceipt receipt;

    /* Evaluator A: the cached fast path over the caller's exponent table. */
    const SiEval direct_lhs = eval_si_direct(lhs, cached_env);
    const SiEval direct_rhs = eval_si_direct(rhs, cached_env);
    receipt.lhs_si_dim = direct_lhs.ok ? direct_lhs.dim.to_string() : "NODATA";
    receipt.rhs_si_dim = direct_rhs.ok ? direct_rhs.dim.to_string() : "NODATA";
    const bool direct_ok =
        direct_lhs.ok && direct_rhs.ok && direct_lhs.dim == direct_rhs.dim;

    /* Evaluator B: an independent re-derivation from the primitive symbol
     * table. It shares no intermediate value with evaluator A; it uses a
     * different rational representation and a different equality test. */
    const RawEval raw_lhs = eval_si_raw(lhs, primitive_env);
    const RawEval raw_rhs = eval_si_raw(rhs, primitive_env);
    const bool independent_ok =
        raw_lhs.ok && raw_rhs.ok && raw_equal(raw_lhs.dim, raw_rhs.dim);

    /* A passing receipt needs both evaluators: no claim from one path alone. */
    receipt.dimensionally_consistent = direct_ok && independent_ok;
    receipt.identity_independently_recomputed =
        receipt.dimensionally_consistent;
    if (receipt.dimensionally_consistent) {
        return receipt;
    }
    if (!direct_lhs.ok) {
        receipt.refusal_code = direct_lhs.refusal;
    } else if (!direct_rhs.ok) {
        receipt.refusal_code = direct_rhs.refusal;
    } else if (!direct_ok) {
        receipt.refusal_code = "NODATA:dim-mismatch";
    } else {
        /* The cached path accepted what the primitive path refused (or the
         * primitive path could not even be evaluated): the cache is not a
         * trustworthy summary of the primitive table. */
        receipt.refusal_code = "NODATA:dim-cross-check-disagreement";
    }
    return receipt;
}

DimCheckReceipt check_dimensions(
    const SiExpr& lhs, const SiExpr& rhs,
    const std::map<std::string, DimensionSI>& env) {
    return check_dimensions(lhs, rhs, env, env);
}


/* ------------------------------------------------------------------ */
/* Quantities                                                         */
/* ------------------------------------------------------------------ */

Result<Quantity> add(const Quantity& a, const Quantity& b) {
    if (!(a.dim == b.dim)) {
        return make_nodata<Quantity>(
            NoData::DimensionMismatch,
            a.dim.to_string() + " vs " + b.dim.to_string());
    }
    return make_ok(Quantity{a.value + b.value, a.dim});
}

Result<Quantity> sub(const Quantity& a, const Quantity& b) {
    if (!(a.dim == b.dim)) {
        return make_nodata<Quantity>(
            NoData::DimensionMismatch,
            a.dim.to_string() + " vs " + b.dim.to_string());
    }
    return make_ok(Quantity{a.value - b.value, a.dim});
}

Result<int> compare(const Quantity& a, const Quantity& b) {
    if (!(a.dim == b.dim)) {
        return make_nodata<int>(NoData::DimensionMismatch,
                                a.dim.to_string() + " vs " +
                                    b.dim.to_string());
    }
    if (a.value < b.value) return make_ok(-1);
    if (a.value > b.value) return make_ok(1);
    return make_ok(0);
}

Quantity mul(const Quantity& a, const Quantity& b) {
    return Quantity{a.value * b.value, a.dim + b.dim};
}

Quantity div(const Quantity& a, const Quantity& b) {
    return Quantity{a.value / b.value, a.dim - b.dim};
}

Quantity scale(const Quantity& a, double s) {
    return Quantity{a.value * s, a.dim};
}

/* ------------------------------------------------------------------ */
/* Registry                                                           */
/* ------------------------------------------------------------------ */

void TheoryRegistry::register_model(std::string key,
                                    std::shared_ptr<TheoryModel> model) {
    if (key.empty() || !model) return;
    models_[std::move(key)] = std::move(model);
}

std::shared_ptr<TheoryModel> TheoryRegistry::create(
    const std::string& key) const {
    const auto it = models_.find(key);
    if (it == models_.end()) return nullptr;
    return it->second;
}

std::vector<std::string> TheoryRegistry::list() const {
    std::vector<std::string> keys;
    keys.reserve(models_.size());
    for (const auto& entry : models_) keys.push_back(entry.first);
    return keys;
}

/* ------------------------------------------------------------------ */
/* Harmonic oscillator                                                */
/* ------------------------------------------------------------------ */

HarmonicOscillator::HarmonicOscillator(double k, double m) : k_(k), m_(m) {}

std::string HarmonicOscillator::name() const {
    return "harmonic-oscillator";
}

std::vector<FieldSpec> HarmonicOscillator::fields() const {
    return {{"x", kLength, 1}, {"v", kVelocity, 1}};
}

std::vector<ParameterSpec> HarmonicOscillator::parameters() const {
    return {{"k", k_, kSpringConstant}, {"m", m_, kMass}};
}

std::vector<double> HarmonicOscillator::derivative(
    double, const std::vector<double>& state) const {
    if (state.size() != 2) return {};
    return {state[1], -(k_ / m_) * state[0]};
}

std::vector<Quantity> HarmonicOscillator::observables(
    const std::vector<double>& state) const {
    if (state.size() != 2) return {};
    const double energy =
        0.5 * k_ * state[0] * state[0] + 0.5 * m_ * state[1] * state[1];
    return {{state[0], kLength}, {state[1], kVelocity}, {energy, kEnergy}};
}

std::map<std::string, double> HarmonicOscillator::invariants(
    const std::vector<double>& state) const {
    if (state.size() != 2) return {};
    return {{"energy", 0.5 * k_ * state[0] * state[0] +
                           0.5 * m_ * state[1] * state[1]}};
}

std::vector<TunableParameter> HarmonicOscillator::tunables() const {
    return {{"k", k_, 0.1, 10.0}, {"m", m_, 0.1, 10.0}};
}

std::shared_ptr<TheoryModel> HarmonicOscillator::with_parameters(
    const std::map<std::string, double>& params) const {
    if (!tunable_parameter_violation(tunables(), params).empty()) {
        return nullptr;
    }
    double k = k_;
    double m = m_;
    if (const auto it = params.find("k"); it != params.end()) k = it->second;
    if (const auto it = params.find("m"); it != params.end()) m = it->second;
    return std::make_shared<HarmonicOscillator>(k, m);
}

/* ------------------------------------------------------------------ */
/* Kepler two-body                                                    */
/* ------------------------------------------------------------------ */

KeplerTwoBody::KeplerTwoBody(double mu) : mu_(mu) {}

std::string KeplerTwoBody::name() const {
    return "kepler-two-body";
}

std::vector<FieldSpec> KeplerTwoBody::fields() const {
    return {{"x", kLength, 1},
            {"y", kLength, 1},
            {"vx", kVelocity, 1},
            {"vy", kVelocity, 1}};
}

std::vector<ParameterSpec> KeplerTwoBody::parameters() const {
    return {{"mu", mu_, kLength * 3 - kTime * 2}}; /* L^3 T^-2 */
}

std::vector<double> KeplerTwoBody::derivative(
    double, const std::vector<double>& state) const {
    if (state.size() != 4) return {};
    const double x = state[0];
    const double y = state[1];
    const double vx = state[2];
    const double vy = state[3];
    const double r2 = x * x + y * y;
    if (!(r2 > 0.0)) return {}; /* undefined at the singularity */
    const double r = std::sqrt(r2);
    const double a = -mu_ / (r2 * r);
    return {vx, vy, a * x, a * y};
}

std::vector<Quantity> KeplerTwoBody::observables(
    const std::vector<double>& state) const {
    if (state.size() != 4) return {};
    const double x = state[0];
    const double y = state[1];
    const double vx = state[2];
    const double vy = state[3];
    const double r = std::sqrt(x * x + y * y);
    const double speed = std::sqrt(vx * vx + vy * vy);
    const double energy = 0.5 * speed * speed - mu_ / r;
    const double angular = x * vy - y * vx;
    return {{r, kLength},
            {speed, kVelocity},
            {energy, kSpecificEnergy},
            {angular, kSpecificAngularMomentum}};
}

std::map<std::string, double> KeplerTwoBody::invariants(
    const std::vector<double>& state) const {
    if (state.size() != 4) return {};
    const double x = state[0];
    const double y = state[1];
    const double vx = state[2];
    const double vy = state[3];
    const double r = std::sqrt(x * x + y * y);
    return {{"energy", 0.5 * (vx * vx + vy * vy) - mu_ / r},
            {"angular_momentum", x * vy - y * vx}};
}

std::vector<TunableParameter> KeplerTwoBody::tunables() const {
    return {{"mu", mu_, 0.1, 10.0}};
}

std::shared_ptr<TheoryModel> KeplerTwoBody::with_parameters(
    const std::map<std::string, double>& params) const {
    if (!tunable_parameter_violation(tunables(), params).empty()) {
        return nullptr;
    }
    double mu = mu_;
    if (const auto it = params.find("mu"); it != params.end()) mu = it->second;
    return std::make_shared<KeplerTwoBody>(mu);
}

/* ------------------------------------------------------------------ */
/* Charged particle in a uniform magnetic field                        */
/* ------------------------------------------------------------------ */

ChargedParticleMagnetic::ChargedParticleMagnetic(double q, double m, double b)
    : q_(q), m_(m), b_(b) {}

std::string ChargedParticleMagnetic::name() const {
    return "charged-particle-uniform-b";
}

std::vector<FieldSpec> ChargedParticleMagnetic::fields() const {
    return {{"x", kLength, 1},
            {"y", kLength, 1},
            {"vx", kVelocity, 1},
            {"vy", kVelocity, 1}};
}

std::vector<ParameterSpec> ChargedParticleMagnetic::parameters() const {
    return {{"q", q_, kCharge}, {"m", m_, kMass}, {"B", b_, kMagneticField}};
}

std::vector<double> ChargedParticleMagnetic::derivative(
    double, const std::vector<double>& state) const {
    if (state.size() != 4) return {};
    const double vx = state[2];
    const double vy = state[3];
    const double omega = q_ * b_ / m_;
    /* m dv/dt = q v x B, with B along z. */
    return {vx, vy, omega * vy, -omega * vx};
}

std::vector<Quantity> ChargedParticleMagnetic::observables(
    const std::vector<double>& state) const {
    if (state.size() != 4) return {};
    const double vx = state[2];
    const double vy = state[3];
    const double speed = std::sqrt(vx * vx + vy * vy);
    return {{speed, kVelocity},
            {0.5 * m_ * speed * speed, kEnergy}};
}

std::map<std::string, double> ChargedParticleMagnetic::invariants(
    const std::vector<double>& state) const {
    if (state.size() != 4) return {};
    const double vx = state[2];
    const double vy = state[3];
    const double speed = std::sqrt(vx * vx + vy * vy);
    return {{"speed", speed}, {"kinetic_energy", 0.5 * m_ * speed * speed}};
}

std::vector<TunableParameter> ChargedParticleMagnetic::tunables() const {
    /* Only q/m is identifiable from the dynamics; B is held fixed and the
     * sign of q/m is not searched (it would only reverse the gyration). */
    const double ratio = m_ != 0.0 ? q_ / m_ : 0.0;
    return {{"q/m", ratio, 0.1, 10.0}};
}

std::shared_ptr<TheoryModel> ChargedParticleMagnetic::with_parameters(
    const std::map<std::string, double>& params) const {
    if (!tunable_parameter_violation(tunables(), params).empty()) {
        return nullptr;
    }
    double ratio = m_ != 0.0 ? q_ / m_ : 0.0;
    if (const auto it = params.find("q/m"); it != params.end()) {
        ratio = it->second;
    }
    return std::make_shared<ChargedParticleMagnetic>(ratio, 1.0, b_);
}

/* ------------------------------------------------------------------ */
/* 1+1D scalar wave                                                   */
/* ------------------------------------------------------------------ */

ScalarWave1D::ScalarWave1D(std::size_t n, double dx, double mu, double tension)
    : n_(n), dx_(dx), mu_(mu), tension_(tension) {}

std::string ScalarWave1D::name() const {
    return "scalar-wave-1d";
}

std::vector<FieldSpec> ScalarWave1D::fields() const {
    return {{"u", kLength, static_cast<int>(n_)},
            {"v", kVelocity, static_cast<int>(n_)}};
}

std::vector<ParameterSpec> ScalarWave1D::parameters() const {
    return {{"mu", mu_, kMass - kLength},          /* M L^-1 */
            {"tension", tension_, kForce},        /* M L T^-2 */
            {"dx", dx_, kLength}};
}

std::vector<double> ScalarWave1D::derivative(
    double, const std::vector<double>& state) const {
    if (n_ < 3 || state.size() != 2 * n_) return {};
    const double c2 = tension_ / mu_;
    const double inv_dx2 = 1.0 / (dx_ * dx_);
    std::vector<double> out(2 * n_, 0.0);
    for (std::size_t i = 0; i < n_; ++i) {
        const std::size_t prev = (i + n_ - 1) % n_;
        const std::size_t next = (i + 1) % n_;
        const double laplacian =
            (state[next] - 2.0 * state[i] + state[prev]) * inv_dx2;
        out[i] = state[n_ + i];
        out[n_ + i] = c2 * laplacian;
    }
    return out;
}

std::vector<Quantity> ScalarWave1D::observables(
    const std::vector<double>& state) const {
    if (n_ < 3 || state.size() != 2 * n_) return {};
    double energy = 0.0;
    double momentum = 0.0;
    for (std::size_t i = 0; i < n_; ++i) {
        const std::size_t next = (i + 1) % n_;
        const double stretch = (state[next] - state[i]) / dx_;
        energy += 0.5 * mu_ * state[n_ + i] * state[n_ + i] +
                  0.5 * tension_ * stretch * stretch;
        momentum += mu_ * state[n_ + i];
    }
    return {{energy * dx_, kEnergy}, {momentum * dx_, kMomentum}};
}

std::map<std::string, double> ScalarWave1D::invariants(
    const std::vector<double>& state) const {
    if (n_ < 3 || state.size() != 2 * n_) return {};
    double energy = 0.0;
    double momentum = 0.0;
    for (std::size_t i = 0; i < n_; ++i) {
        const std::size_t next = (i + 1) % n_;
        const double stretch = (state[next] - state[i]) / dx_;
        energy += 0.5 * mu_ * state[n_ + i] * state[n_ + i] +
                  0.5 * tension_ * stretch * stretch;
        momentum += mu_ * state[n_ + i];
    }
    return {{"energy", energy * dx_}, {"momentum", momentum * dx_}};
}

/* ------------------------------------------------------------------ */
/* Standard registry                                                  */
/* ------------------------------------------------------------------ */

TheoryRegistry standard_registry() {
    TheoryRegistry registry;
    registry.register_model("harmonic-oscillator",
                            std::make_shared<HarmonicOscillator>());
    registry.register_model("kepler-two-body",
                            std::make_shared<KeplerTwoBody>());
    registry.register_model("charged-particle-uniform-b",
                            std::make_shared<ChargedParticleMagnetic>());
    registry.register_model("scalar-wave-1d", std::make_shared<ScalarWave1D>());
    return registry;
}

/* ------------------------------------------------------------------ */
/* Simulation                                                         */
/* ------------------------------------------------------------------ */

SimulationResult simulate(const TheoryRegistry& registry,
                          const SimulationRequest& request) {
    SimulationResult result;
    result.final_t = request.t0;

    const std::shared_ptr<TheoryModel> model = registry.create(request.model);
    if (!model) {
        result.nodata_reason = std::string("NODATA:") +
                               cyber::science::to_string(NoData::Unsupported) +
                               ":unknown-model:" + request.model;
        return result;
    }

    std::size_t expected = 0;
    for (const FieldSpec& field : model->fields()) {
        if (field.components < 0) {
            result.nodata_reason =
                std::string("NODATA:") +
                cyber::science::to_string(NoData::InvalidInput) +
                ":negative-components:" + field.name;
            return result;
        }
        expected += static_cast<std::size_t>(field.components);
    }
    if (request.initial_state.size() != expected) {
        result.nodata_reason =
            std::string("NODATA:") +
            cyber::science::to_string(NoData::InvalidInput) +
            ":state-size:" + std::to_string(request.initial_state.size()) +
            "!=" + std::to_string(expected);
        return result;
    }
    if (!all_finite(request.initial_state)) {
        result.nodata_reason = std::string("NODATA:") +
                               cyber::science::to_string(NoData::NonFinite) +
                               ":initial-state";
        return result;
    }

    const cyber::science::OdeFunc ode =
        [model](double t, const std::vector<double>& state) {
            return model->derivative(t, state);
        };
    const cyber::science::OdeResult integrated =
        cyber::science::rk4(ode, request.initial_state, request.t0, request.t1,
                            request.h);
    if (!integrated.ok) {
        result.nodata_reason = integrated.nodata_reason;
        return result;
    }

    result.ok = true;
    result.final_t = request.t1;
    result.observables = model->observables(integrated.y);

    const std::map<std::string, double> before =
        model->invariants(request.initial_state);
    const std::map<std::string, double> after = model->invariants(integrated.y);
    for (const auto& entry : before) {
        const auto it = after.find(entry.first);
        if (it == after.end()) continue;
        const double denom =
            std::abs(entry.second) > 0.0 ? std::abs(entry.second) : 1.0;
        result.invariant_drift[entry.first] =
            std::abs(it->second - entry.second) / denom;
    }
    return result;
}

/* ------------------------------------------------------------------ */
/* Invariant verification                                             */
/* ------------------------------------------------------------------ */

InvariantCheck check_invariants(const TheoryRegistry& registry,
                                const SimulationRequest& request,
                                double tolerance) {
    InvariantCheck out;
    if (!std::isfinite(tolerance) || tolerance < 0.0) {
        out.nodata_reason = std::string("NODATA:") +
                            cyber::science::to_string(NoData::InvalidInput) +
                            ":tolerance";
        return out;
    }

    const SimulationResult sim = simulate(registry, request);
    if (!sim.ok) {
        out.nodata_reason = sim.nodata_reason;
        return out;
    }
    if (sim.invariant_drift.empty()) {
        out.nodata_reason = std::string("NODATA:") +
                            cyber::science::to_string(NoData::Unsupported) +
                            ":no-invariants:" + request.model;
        return out;
    }

    double max_drift = 0.0;
    for (const auto& entry : sim.invariant_drift) {
        if (!std::isfinite(entry.second)) {
            out.nodata_reason = std::string("NODATA:") +
                                cyber::science::to_string(NoData::NonFinite) +
                                ":invariant-drift:" + entry.first;
            return out;
        }
        max_drift = std::max(max_drift, entry.second);
    }
    out.ok = true;
    out.drift = sim.invariant_drift;
    out.max_relative_drift = max_drift;
    out.within_tolerance = max_drift <= tolerance;
    return out;
}

/* ------------------------------------------------------------------ */
/* Theory discovery                                                   */
/* ------------------------------------------------------------------ */

std::vector<CandidateTheory> discover_theories(const TheoryRegistry& registry,
                                               const Observation& obs,
                                               std::size_t max_candidates,
                                               std::uint32_t refine_steps) {
    std::vector<CandidateTheory> out;
    const bool usable = observation_usable(obs);

    for (const std::string& key : registry.list()) {
        const std::shared_ptr<TheoryModel> model = registry.create(key);
        if (!model) continue;
        if (!usable) {
            CandidateTheory candidate;
            candidate.key = key;
            candidate.rmse = std::numeric_limits<double>::quiet_NaN();
            candidate.score = std::numeric_limits<double>::infinity();
            candidate.verdict = "NODATA:insufficient-data";
            out.push_back(std::move(candidate));
            continue;
        }
        if (model->tunables().empty()) continue;
        out.push_back(fit_candidate(key, *model, obs, refine_steps));
    }

    std::sort(out.begin(), out.end(),
              [](const CandidateTheory& a, const CandidateTheory& b) {
                  if (a.score < b.score) return true;
                  if (b.score < a.score) return false;
                  return a.key < b.key;
              });
    if (out.size() > max_candidates) out.resize(max_candidates);
    return out;
}

/* ------------------------------------------------------------------ */
/* Gnostic search                                                    */
/* ------------------------------------------------------------------ */

std::vector<GnosticCandidate> gnostic_search(
    const TheoryRegistry& registry, const Observation& obs,
    const std::vector<Assumption>& field_assumptions,
    std::size_t max_candidates) {
    std::vector<GnosticCandidate> out;
    const bool usable = observation_usable(obs);
    const double n = usable
                         ? static_cast<double>(observation_residual_count(obs))
                         : 0.0;

    for (const std::string& key : registry.list()) {
        const std::shared_ptr<TheoryModel> model = registry.create(key);
        if (!model) continue;

        GnosticCandidate candidate;
        candidate.theory_key = key;
        candidate.assumptions = field_assumptions;
        candidate.rmse = std::numeric_limits<double>::quiet_NaN();
        candidate.aic = std::numeric_limits<double>::infinity();
        candidate.bic = std::numeric_limits<double>::infinity();
        candidate.proof_status = "NODATA";

        if (!usable) {
            candidate.verdict = "NODATA:insufficient-data";
            out.push_back(std::move(candidate));
            continue;
        }
        if (model->tunables().empty()) continue;

        const CandidateTheory fitted = fit_candidate(key, *model, obs, 64);
        candidate.complexity = fitted.complexity;
        if (fitted.verdict != "CANDIDATE" || !std::isfinite(fitted.rmse)) {
            candidate.verdict = "NODATA:fit-failed";
            out.push_back(std::move(candidate));
            continue;
        }
        candidate.rmse = fitted.rmse;
        candidate.aic = aic_from_rmse(fitted.rmse, n, fitted.complexity);
        candidate.bic = bic_from_rmse(fitted.rmse, n, fitted.complexity);

        const std::shared_ptr<TheoryModel> fitted_model =
            model->with_parameters(fitted.params);
        if (!fitted_model) {
            candidate.verdict = "NODATA:fit-failed";
            out.push_back(std::move(candidate));
            continue;
        }

        /* Assumption ledger: broken ids are recorded, never hidden. */
        std::string unadjudicated;
        for (Assumption& assumption : candidate.assumptions) {
            const AssumptionState state =
                adjudicate_assumption(assumption, *fitted_model, obs);
            if (state == AssumptionState::Violated) {
                assumption.is_broken = true;
                candidate.violated.push_back(assumption.id);
            } else if (state == AssumptionState::Unadjudicated &&
                       unadjudicated.empty()) {
                unadjudicated = assumption.id;
            }
        }

        /* Restricted proof audit over the observed finite domain. */
        const InvariantAudit audit = audit_invariants(*fitted_model, obs);
        bool invariant_violated = false;
        if (audit.has_claim) {
            if (!audit.finite || audit.max_drift > kInvariantTolerance) {
                candidate.proof_status = "REFUTED";
                invariant_violated = true;
            } else {
                candidate.proof_status = "PROVED_RESTRICTED:observed-domain";
                candidate.conserved = audit.conserved;
            }
        }

        /*
         * A broken assumption is NOT a discovery: it stays a CANDIDATE. Only
         * a refuted invariant claim, an unadjudicable assumption, or a failed
         * fit produces a typed NODATA verdict.
         */
        if (invariant_violated) {
            const std::string name =
                audit.worst.empty() ? "non-finite" : audit.worst;
            candidate.verdict = "NODATA:invariant-violated:" + name;
        } else if (!unadjudicated.empty()) {
            candidate.verdict =
                "NODATA:assumption-unadjudicated:" + unadjudicated;
        } else {
            candidate.verdict = "CANDIDATE";
        }
        out.push_back(std::move(candidate));
    }

    std::sort(out.begin(), out.end(),
              [](const GnosticCandidate& a, const GnosticCandidate& b) {
                  if (a.aic < b.aic) return true;
                  if (b.aic < a.aic) return false;
                  return a.theory_key < b.theory_key;
              });
    if (out.size() > max_candidates) out.resize(max_candidates);
    return out;
}

/* ------------------------------------------------------------------ */
/* Generated theory space                                             */
/* ------------------------------------------------------------------ */

namespace {

/*
 * A synthesized polynomial vector field. Ontology tags are stored verbatim
 * and never interpreted: the class has no notion of "classical" or "quantum".
 */
class GeneratedPolynomialTheory final : public TheoryModel {
public:
    struct Term {
        std::size_t output = 0;      /* position index the term drives */
        std::vector<int> powers;    /* exponents over position components */
        std::string param;          /* coefficient name */
    };

    GeneratedPolynomialTheory(std::string name, std::vector<FieldSpec> fields,
                              std::vector<Dimension> state_dims, int order,
                              std::size_t position_count,
                              std::vector<Term> terms,
                              std::map<std::string, double> coefficients,
                              std::vector<ParameterSpec> parameters,
                              std::vector<TunableParameter> tunables,
                              std::vector<std::string> ontology)
        : name_(std::move(name)),
          fields_(std::move(fields)),
          state_dims_(std::move(state_dims)),
          order_(order),
          position_count_(position_count),
          terms_(std::move(terms)),
          coefficients_(std::move(coefficients)),
          parameters_(std::move(parameters)),
          tunables_(std::move(tunables)),
          ontology_(std::move(ontology)) {}

    std::string name() const override { return name_; }

    std::vector<FieldSpec> fields() const override { return fields_; }

    std::vector<ParameterSpec> parameters() const override {
        return parameters_;
    }

    std::vector<double> derivative(
        double, const std::vector<double>& state) const override {
        if (state.size() != state_dims_.size()) return {};
        std::vector<double> out(state.size(), 0.0);
        if (order_ == 2) {
            for (std::size_t i = 0; i < position_count_; ++i) {
                out[i] = state[position_count_ + i];
            }
        }
        for (const Term& term : terms_) {
            const auto it = coefficients_.find(term.param);
            if (it == coefficients_.end()) return {};
            double value = it->second;
            for (std::size_t j = 0; j < term.powers.size(); ++j) {
                for (int e = 0; e < term.powers[j]; ++e) value *= state[j];
            }
            const std::size_t index =
                order_ == 2 ? position_count_ + term.output : term.output;
            out[index] += value;
        }
        return out;
    }

    std::vector<Quantity> observables(
        const std::vector<double>& state) const override {
        if (state.size() != state_dims_.size()) return {};
        std::vector<Quantity> out;
        for (std::size_t i = 0; i < state.size(); ++i) {
            out.push_back({state[i], state_dims_[i]});
        }
        double energy = 0.0;
        if (potential_energy(state, energy)) {
            out.push_back({energy, state_dims_[1] * 2});
        }
        return out;
    }

    std::map<std::string, double> invariants(
        const std::vector<double>& state) const override {
        double energy = 0.0;
        if (!potential_energy(state, energy)) return {};
        return {{"energy", energy}};
    }

    std::vector<TunableParameter> tunables() const override {
        return tunables_;
    }

    std::shared_ptr<TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override {
        if (!tunable_parameter_violation(tunables_, params).empty()) {
            return nullptr;
        }
        std::map<std::string, double> coefficients = coefficients_;
        std::vector<TunableParameter> tunables = tunables_;
        std::vector<ParameterSpec> parameters = parameters_;
        for (auto& entry : coefficients) {
            const auto it = params.find(entry.first);
            if (it != params.end()) entry.second = it->second;
        }
        for (TunableParameter& tunable : tunables) {
            const auto it = params.find(tunable.name);
            if (it != params.end()) tunable.nominal = it->second;
        }
        for (ParameterSpec& parameter : parameters) {
            const auto it = params.find(parameter.name);
            if (it != params.end()) {
                parameter.value = it->second;
            }
        }
        return std::make_shared<GeneratedPolynomialTheory>(
            name_, fields_, state_dims_, order_, position_count_, terms_,
            std::move(coefficients), std::move(parameters), std::move(tunables),
            ontology_);
    }

    std::vector<std::string> ontology() const override { return ontology_; }

    /*
     * Symbolic energy-shell axiom for this generated theory, in the
     * cyber::theory algebra:
     *
     *   E - (1/2) v^2 - V(q) + eps (q - qa) = 0,
     *   V(q) = -integral F(q) dq = sum_t c_t q^(p_t+1) / (p_t+1).
     *
     * Only a scalar second-order system has this form, so anything else is a
     * typed absence (nullopt). The eps term (eps = 1e-9) is a deterministic
     * root selector: the energy shell can have several q roots and the one
     * nearest the observed qa must win. It is not physics.
     */
    std::optional<cyber::theory::Theory> energy_theory() const {
        if (order_ != 2 || position_count_ != 1 || state_dims_.size() < 2) {
            return std::nullopt;
        }
        const cyber::theory::Expr q = ts_symbol("q");
        const cyber::theory::Expr v = ts_symbol("v");
        const cyber::theory::Expr E = ts_symbol("E");
        const cyber::theory::Expr qa = ts_symbol("qa");

        std::vector<cyber::theory::Expr> terms;
        terms.push_back(E);
        terms.push_back(ts_mul(
            {ts_number(-0.5), ts_pow(v, ts_number(2.0))}));
        for (const Term& term : terms_) {
            if (term.powers.empty()) continue;
            const auto it = coefficients_.find(term.param);
            if (it == coefficients_.end()) continue;
            const int p = term.powers[0];
            terms.push_back(ts_mul(
                {ts_number(it->second / static_cast<double>(p + 1)),
                 ts_pow(q, ts_number(static_cast<double>(p + 1)))}));
        }
        terms.push_back(ts_mul(
            {ts_number(1e-9),
             ts_add({q, ts_mul({ts_number(-1.0), qa})})}));

        cyber::theory::Axiom axiom;
        axiom.id = "energy-conservation";
        axiom.statement =
            "E is constant on the observed trajectory, so a state lies on "
            "the energy shell E = v^2/2 + V(q)";
        axiom.kind = cyber::theory::AxiomKind::Conservation;
        axiom.relation = ts_add(std::move(terms));
        axiom.parameters = {"q", "v", "E", "qa"};

        cyber::theory::Theory theory;
        theory.name = name_ + ":energy-shell";
        theory.axioms.push_back(std::move(axiom));
        theory.observables = {"q"};
        return theory;
    }

private:
    /* Energy is only defined for a scalar second-order system, where the
     * force is the (negative) gradient of a polynomial potential. */
    bool potential_energy(const std::vector<double>& state,
                          double& energy) const {
        if (order_ != 2 || position_count_ != 1 || state.size() < 2) {
            return false;
        }
        const double q = state[0];
        const double v = state[1];
        double potential = 0.0;
        for (const Term& term : terms_) {
            const auto it = coefficients_.find(term.param);
            if (it == coefficients_.end()) return false;
            const int p = term.powers[0];
            potential -= it->second * std::pow(q, p + 1) /
                         static_cast<double>(p + 1);
        }
        energy = 0.5 * v * v + potential;
        return true;
    }

    std::string name_;
    std::vector<FieldSpec> fields_;
    std::vector<Dimension> state_dims_;
    int order_;
    std::size_t position_count_;
    std::vector<Term> terms_;
    std::map<std::string, double> coefficients_;
    std::vector<ParameterSpec> parameters_;
    std::vector<TunableParameter> tunables_;
    std::vector<std::string> ontology_;
};

/* ------------------------------------------------------------------ */
/* Theory-space screening of a generated candidate                    */
/* ------------------------------------------------------------------ */

/*
 * The science-plane production loop evaluates a synthesized theory with the
 * nonlinear theory-space solver: derive() solves the energy-shell axiom with
 * damped Levenberg-Marquardt for the observable q at every observed time, and
 * falsify() turns the predictions into a chi-square. When LM does not converge
 * for a point, the affine-only solve (the pre-LM behaviour) is tried on the
 * same relation; the receipt records how many points each solver produced.
 * A fit is evidence of nothing stronger than MODEL.
 */
struct TheorySpaceScreen {
    std::string receipt;
    bool fit_ok = false;
};

TheorySpaceScreen screen_energy_shell(const GeneratedPolynomialTheory& model,
                                      const Observation& obs) {
    TheorySpaceScreen out;
    const std::optional<cyber::theory::Theory> theory = model.energy_theory();
    if (!theory) {
        out.receipt =
            "theory_space:NODATA:not-scalar-second-order;grade=MODEL";
        return out;
    }

    double energy0 = 0.0;
    bool have_energy = false;
    for (const auto& entry : model.invariants(obs.state.front())) {
        if (entry.first == "energy" && std::isfinite(entry.second)) {
            energy0 = entry.second;
            have_energy = true;
        }
    }
    if (!have_energy) {
        out.receipt = "theory_space:NODATA:no-energy-invariant;grade=MODEL";
        return out;
    }

    std::vector<cyber::theory::Prediction> predictions;
    std::vector<std::array<double, 2>> data;
    std::size_t lm_roots = 0;
    std::size_t affine_roots = 0;
    std::size_t skipped = 0;
    for (std::size_t i = 0; i < obs.t.size(); ++i) {
        if (obs.state[i].size() < 2) {
            ++skipped;
            continue;
        }
        const double q_obs = obs.state[i][0];
        const double v_obs = obs.state[i][1];
        const std::map<std::string, double> env{
            {"E", energy0}, {"v", v_obs}, {"qa", q_obs}};

        std::vector<cyber::theory::Prediction> solved =
            cyber::theory::derive(*theory, {"q"}, env);
        cyber::theory::Prediction prediction;
        bool ok = false;
        if (!solved.empty() && std::isfinite(solved.front().value)) {
            prediction = solved.front();
            ++lm_roots;
            ok = true;
        } else {
            const cyber::theory::Expr& relation = theory->axioms.front().relation;
            const auto residual = [&](double q) {
                std::map<std::string, double> e = env;
                e["q"] = q;
                return cyber::theory::eval(relation, e);
            };
            const double r0 = residual(0.0);
            const double r1 = residual(1.0);
            const double r2 = residual(2.0);
            const double slope = r1 - r0;
            if (std::isfinite(r0) && std::isfinite(r1) && std::isfinite(r2) &&
                slope != 0.0 &&
                std::abs(r2 - 2.0 * r1 + r0) <= 1e-7 * (1.0 + std::abs(r2))) {
                prediction.observable = "q";
                prediction.value = -r0 / slope;
                prediction.uncertainty = 1e-9 / std::abs(slope);
                ++affine_roots;
                ok = true;
            }
        }
        if (!ok) {
            ++skipped;
            continue;
        }
        predictions.push_back(std::move(prediction));
        data.push_back({q_obs, std::max(1e-3, 1e-3 * std::abs(q_obs))});
    }

    if (predictions.empty()) {
        out.receipt = "theory_space:NODATA:no-converged-root;grade=MODEL";
        return out;
    }
    const cyber::theory::Fit fit =
        cyber::theory::falsify(*theory, predictions, data);
    if (fit.dof == 0 || !std::isfinite(fit.chi2)) {
        out.receipt = "theory_space:NODATA:insufficient-data;grade=MODEL";
        return out;
    }
    std::ostringstream os;
    os << "theory_space:chi2=" << fit.chi2 << ";dof=" << fit.dof
       << ";p=" << fit.p_value << ";lm_roots=" << lm_roots
       << ";affine_fallback=" << affine_roots << ";skipped=" << skipped
       << ";grade=MODEL";
    out.receipt = os.str();
    out.fit_ok = true;
    return out;
}

std::vector<int> symmetry_degrees(const std::string& symmetry) {
    if (symmetry == "linear") return {1};
    if (symmetry == "quadratic") return {1, 2};
    if (symmetry == "cubic") return {1, 3};
    return {1, 2, 3}; /* mixed, and the default for an unknown class */
}

bool dimension_member(const Dimension& d,
                      const std::vector<Dimension>& set) {
    for (const Dimension& candidate : set) {
        if (candidate == d) return true;
    }
    return false;
}

void enumerate_monomials(std::size_t vars, const std::vector<int>& degrees,
                         std::vector<std::vector<int>>& out) {
    if (vars == 0 || degrees.empty()) return;
    int max_degree = 0;
    for (int d : degrees) max_degree = std::max(max_degree, d);
    std::vector<int> current(vars, 0);
    std::function<void(std::size_t, int)> recurse =
        [&](std::size_t index, int remaining) {
            if (index == vars) {
                int total = 0;
                for (int e : current) total += e;
                if (total > 0 &&
                    std::find(degrees.begin(), degrees.end(), total) !=
                        degrees.end()) {
                    out.push_back(current);
                }
                return;
            }
            for (int e = 0; e <= remaining; ++e) {
                current[index] = e;
                recurse(index + 1, remaining - e);
            }
        };
    recurse(0, max_degree);
    std::sort(out.begin(), out.end(),
              [](const std::vector<int>& a, const std::vector<int>& b) {
                  int sa = 0;
                  int sb = 0;
                  for (int e : a) sa += e;
                  for (int e : b) sb += e;
                  if (sa != sb) return sa < sb;
                  return a < b;
              });
}

GeneratedTheory plan_generated_theory(const TheoryGrammar& grammar,
                                     std::size_t index) {
    GeneratedTheory gen;
    gen.index = index;
    gen.seed = grammar.seed;
    gen.key = "generated-" + std::to_string(grammar.seed) + "-" +
              std::to_string(index);

    auto fail = [&](const std::string& reason) {
        gen.dimensionally_consistent = false;
        gen.nodata_reason = reason;
        return gen;
    };

    if (grammar.field_components.empty() ||
        grammar.field_components.size() != grammar.field_dimensions.size()) {
        return fail("NODATA:dimension-mismatch:field-dimensions");
    }
    if (grammar.coefficient_dimensions.empty()) {
        return fail("NODATA:dimension-mismatch:no-coefficient-dimensions");
    }
    if (grammar.derivative_order != 1 && grammar.derivative_order != 2) {
        return fail("NODATA:invalid-input:derivative-order");
    }
    if (!(grammar.parameter_lower <= grammar.parameter_upper) ||
        grammar.max_terms_per_output == 0) {
        return fail("NODATA:invalid-input:grammar");
    }
    for (int components : grammar.field_components) {
        if (components <= 0) {
            return fail("NODATA:invalid-input:field-components");
        }
    }

    std::vector<Dimension> position_dims;
    for (std::size_t i = 0; i < grammar.field_components.size(); ++i) {
        for (int c = 0; c < grammar.field_components[i]; ++c) {
            position_dims.push_back(grammar.field_dimensions[i]);
        }
    }
    const std::size_t position_count = position_dims.size();
    if (position_count == 0) return fail("NODATA:invalid-input:no-fields");

    const int order = grammar.derivative_order;
    std::vector<Dimension> state_dims = position_dims;
    if (order == 2) {
        for (const Dimension& d : position_dims) {
            state_dims.push_back(d - kTime);
        }
    }

    const std::vector<int> degrees = symmetry_degrees(grammar.symmetry_class);
    std::vector<std::vector<int>> monomials;
    enumerate_monomials(position_count, degrees, monomials);

    cyber::science::Xoshiro256 rng(
        grammar.seed * 0x9E3779B97F4A7C15ULL +
        index * 0xD1B54A32D192ED03ULL + 1ULL);

    std::vector<FieldSpec> fields;
    for (std::size_t i = 0; i < position_count; ++i) {
        fields.push_back({"q" + std::to_string(i), position_dims[i], 1});
    }
    if (order == 2) {
        for (std::size_t i = 0; i < position_count; ++i) {
            fields.push_back(
                {"v" + std::to_string(i), position_dims[i] - kTime, 1});
        }
    }

    std::vector<GeneratedPolynomialTheory::Term> terms;
    std::vector<ParameterSpec> parameters;
    std::vector<TunableParameter> tunables;
    std::map<std::string, double> coefficients;

    for (std::size_t output = 0; output < position_count; ++output) {
        const Dimension target = position_dims[output] - kTime * order;
        std::size_t added = 0;
        bool dimension_match = false;
        for (const std::vector<int>& powers : monomials) {
            Dimension monomial_dim{};
            for (std::size_t j = 0; j < position_count; ++j) {
                monomial_dim = monomial_dim + position_dims[j] * powers[j];
            }
            const Dimension required = target - monomial_dim;
            if (!dimension_member(required, grammar.coefficient_dimensions)) {
                continue;
            }
            /*
             * N18 SI dimensional gate (exact rational exponents). The integer
             * lattice above is the generator's filter; this is the independent
             * gate every admitted equation must also pass before it reaches
             * the fit. A refusal is typed and never silently fitted.
             */
            std::map<std::string, DimensionSI> si_env;
            si_env["target"] = to_si(target);
            for (std::size_t j = 0; j < position_count; ++j) {
                si_env["q" + std::to_string(j)] = to_si(position_dims[j]);
            }
            const std::string coefficient_symbol =
                "c" + std::to_string(output) + "_" + std::to_string(added);
            si_env[coefficient_symbol] = to_si(required);
            std::vector<SiExpr> rhs_factors{si_symbol(coefficient_symbol)};
            for (std::size_t j = 0; j < position_count; ++j) {
                if (powers[j] == 0) continue;
                rhs_factors.push_back(
                    si_op(SiExpr::Kind::Pow,
                          {si_symbol("q" + std::to_string(j)),
                           si_number(static_cast<double>(powers[j]))}));
            }
            const SiExpr si_rhs =
                rhs_factors.size() == 1
                    ? rhs_factors.front()
                    : si_op(SiExpr::Kind::Mul, std::move(rhs_factors));
            const DimCheckReceipt si_receipt =
                check_dimensions(si_symbol("target"), si_rhs, si_env);
            if (!si_receipt.dimensionally_consistent ||
                !si_receipt.identity_independently_recomputed) {
                return fail(
                    "NODATA:dim-mismatch:si-gate:" +
                    (si_receipt.refusal_code.empty()
                         ? std::string("not-independently-recomputed")
                         : si_receipt.refusal_code));
            }
            dimension_match = true;
            if (added >= grammar.max_terms_per_output) continue;
            const double magnitude =
                grammar.parameter_lower +
                rng.uniform() *
                    (grammar.parameter_upper - grammar.parameter_lower);
            const double sign = rng.uniform() < 0.5 ? -1.0 : 1.0;
            const double coefficient = sign * magnitude;
            const std::string name =
                "c" + std::to_string(output) + "_" + std::to_string(added);
            terms.push_back({output, powers, name});
            parameters.push_back({name, coefficient, required});
            /*
             * The sign is a fit freedom, not a generator decision: a
             * restoring term must be allowed to cross zero even when the
             * seeded draw was positive. The range is symmetric.
             */
            tunables.push_back({name, coefficient,
                                -grammar.parameter_upper,
                                grammar.parameter_upper});
            coefficients[name] = coefficient;
            ++added;
        }
        if (!dimension_match) {
            return fail("NODATA:dim-mismatch:no-consistent-term");
        }
    }

    gen.model = std::make_shared<GeneratedPolynomialTheory>(
        gen.key, std::move(fields), std::move(state_dims), order,
        position_count, std::move(terms), std::move(coefficients),
        std::move(parameters), std::move(tunables), grammar.ontology_tags);
    return gen;
}

std::string join_names(const std::vector<std::string>& names) {
    std::string out;
    for (std::size_t i = 0; i < names.size(); ++i) {
        if (i > 0) out += ',';
        out += names[i];
    }
    return out;
}

} // namespace

std::vector<GeneratedTheory> generate_theories(const TheoryGrammar& grammar,
                                              std::size_t count) {
    std::vector<GeneratedTheory> out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        out.push_back(plan_generated_theory(grammar, i));
    }
    return out;
}

GenerationReport gnostic_generate(
    const TheoryRegistry& baseline, const Observation& obs,
    const TheoryGrammar& grammar, std::size_t count,
    const std::vector<Assumption>& field_assumptions) {
    GenerationReport report;
    const bool usable = observation_usable(obs);
    const double n = usable
                         ? static_cast<double>(observation_residual_count(obs))
                         : 0.0;

    /* Matched control and the baseline assumption ledger. */
    double control_aic = std::numeric_limits<double>::infinity();
    std::vector<std::string> baseline_violated;
    if (usable) {
        const std::vector<GnosticCandidate> control = gnostic_search(
            baseline, obs, field_assumptions, baseline.list().size());
        for (const GnosticCandidate& candidate : control) {
            control_aic = std::min(control_aic, candidate.aic);
            for (const std::string& id : candidate.violated) {
                if (std::find(baseline_violated.begin(),
                              baseline_violated.end(),
                              id) == baseline_violated.end()) {
                    baseline_violated.push_back(id);
                }
            }
        }
    }

    const std::vector<GeneratedTheory> generated =
        generate_theories(grammar, count);
    for (const GeneratedTheory& gen : generated) {
        ++report.generated;
        GeneratedTheoryRecord record;
        record.theory_key = gen.key;
        record.seed = gen.seed;
        record.index = gen.index;
        record.control_aic = control_aic;
        record.assumptions = field_assumptions;
        record.proof_status = "NODATA";
        record.certificate = "NODATA";
        if (gen.model) record.ontology = gen.model->ontology();

        auto archive = [&](const std::string& verdict) {
            record.verdict = verdict;
            report.records.push_back(std::move(record));
        };

        if (!gen.dimensionally_consistent) {
            ++report.quarantined;
            record.certificate =
                gen.nodata_reason.empty() ? "NODATA:dim-mismatch"
                                          : gen.nodata_reason;
            archive("QUARANTINED:dimension-mismatch");
            continue;
        }
        if (!usable) {
            ++report.nodata;
            archive("NODATA:insufficient-data");
            continue;
        }

        /*
         * Science-plane production wiring: evaluate the generated candidate
         * with the nonlinear theory-space solver (damped Levenberg-Marquardt)
         * before the gnostic fit. The receipt is graded MODEL and is never a
         * proof; a non-converging point falls back to the affine solve.
         */
        const auto* polynomial =
            dynamic_cast<const GeneratedPolynomialTheory*>(gen.model.get());
        if (polynomial != nullptr) {
            const TheorySpaceScreen screen = screen_energy_shell(*polynomial, obs);
            record.certificate = screen.receipt;
        } else {
            record.certificate =
                "theory_space:NODATA:model-not-generated-polynomial;grade=MODEL";
        }

        TheoryRegistry temp = baseline;
        temp.register_model(gen.key, gen.model);

        if (obs.state.front().size() != model_state_size(*gen.model)) {
            ++report.quarantined;
            archive("QUARANTINED:state-size");
            continue;
        }
        const SimulationRequest request{gen.key, obs.state.front(),
                                        obs.t.front(), obs.t.back(), 1e-2};
        const SimulationResult sim = simulate(temp, request);
        if (!sim.ok) {
            ++report.quarantined;
            archive("QUARANTINED:ill-posed");
            continue;
        }

        const std::vector<GnosticCandidate> results = gnostic_search(
            temp, obs, field_assumptions, temp.list().size());
        const GnosticCandidate* candidate = nullptr;
        for (const GnosticCandidate& c : results) {
            if (c.theory_key == gen.key) candidate = &c;
        }
        if (!candidate) {
            ++report.quarantined;
            archive("QUARANTINED:not-evaluated");
            continue;
        }

        record.rmse = candidate->rmse;
        record.aic = candidate->aic;
        record.bic = bic_from_rmse(candidate->rmse, n,
                                   candidate->complexity);
        record.proof_status = candidate->proof_status;
        record.violated = candidate->violated;
        record.conserved = candidate->conserved;
        record.assumptions = candidate->assumptions;
        for (const std::string& id : candidate->violated) {
            if (std::find(baseline_violated.begin(), baseline_violated.end(),
                          id) == baseline_violated.end()) {
                record.assumption_delta.push_back(id);
            }
        }

        if (candidate->verdict == "CANDIDATE") {
            record.candidate_id = "cand-" + gen.key;
            if (candidate->proof_status.rfind("PROVED_RESTRICTED:", 0) == 0) {
                record.certificate =
                    "domain=observed-domain;n=" +
                    std::to_string(static_cast<long long>(n)) + ";t=[" +
                    std::to_string(obs.t.front()) + "," +
                    std::to_string(obs.t.back()) +
                    "];premises=invariants:" +
                    join_names(candidate->conserved) + ";tolerance=1e-2;" +
                    record.certificate;
                ++report.proved_restricted;
                ++report.checked;
                archive(candidate->proof_status);
            } else {
                ++report.consistent;
                ++report.checked;
                archive(kVerdictConsistentUnproven);
            }
        } else if (candidate->verdict.rfind(
                       "NODATA:invariant-violated:", 0) == 0) {
            record.certificate =
                "domain=observed-domain;refuted=" +
                candidate->verdict.substr(
                    std::string("NODATA:invariant-violated:").size());
            ++report.refuted;
            ++report.checked;
            archive(kVerdictRefuted);
        } else if (candidate->verdict.rfind("NODATA:insufficient-data", 0) ==
                   0) {
            ++report.nodata;
            archive("NODATA:insufficient-data");
        } else if (candidate->verdict.rfind("NODATA:fit-failed", 0) == 0) {
            ++report.quarantined;
            archive("QUARANTINED:not-identifiable");
        } else if (candidate->verdict.rfind(
                       "NODATA:assumption-unadjudicated", 0) == 0) {
            ++report.quarantined;
            archive("QUARANTINED:assumption-unadjudicated");
        } else {
            ++report.quarantined;
            archive("QUARANTINED:" + candidate->verdict);
        }
    }
    return report;
}

/* ------------------------------------------------------------------ */
/* Plan 25 §11 - assumption ledger                                    */
/* ------------------------------------------------------------------ */

namespace {

bool is_hex64(std::string_view value) noexcept {
    if (value.size() != 64) return false;
    for (char c : value) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

const char* proof_class_name(cyber::proof::ProofClass cls) noexcept {
    switch (cls) {
        case cyber::proof::ProofClass::FiniteExhaustion:
            return "FiniteExhaustion";
        case cyber::proof::ProofClass::Induction:
            return "Induction";
        case cyber::proof::ProofClass::InvariantMonotone:
            return "InvariantMonotone";
        case cyber::proof::ProofClass::RewriteNormalization:
            return "RewriteNormalization";
        case cyber::proof::ProofClass::CounterexampleSearch:
            return "CounterexampleSearch";
        case cyber::proof::ProofClass::NoData:
            return "NoData";
    }
    return "NoData";
}

std::string json_escape(std::string_view value) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(value.size() + 2);
    out.push_back('"');
    for (const unsigned char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(HEX[(c >> 4) & 0x0F]);
                    out.push_back(HEX[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

std::string json_number(double value) {
    if (!std::isfinite(value)) return "null";
    char buffer[64];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value,
                                      std::chars_format::general, 17);
    if (result.ec != std::errc()) return "null";
    return std::string(buffer, result.ptr);
}

std::string json_bool(bool value) { return value ? "true" : "false"; }

bool close_double(double a, double b) noexcept {
    if (!std::isfinite(a) || !std::isfinite(b)) return false;
    const double scale = std::max({1.0, std::abs(a), std::abs(b)});
    return std::abs(a - b) <= 1e-9 * scale;
}

/* Canonical row content shared by candidate id, receipt and JSON. */
std::string row_content_json(const AssumptionLedgerRow& row) {
    std::string out = "{";
    bool first = true;
    auto add = [&out, &first](const char* key, const std::string& raw) {
        if (!first) out.push_back(',');
        first = false;
        out.push_back('"');
        out += key;
        out += "\":";
        out += raw;
    };
    add("field", json_escape(row.field));
    add("assumption_id", json_escape(row.assumption_id));
    add("statement", json_escape(row.statement));
    add("source_anchor", json_escape(row.source_anchor));
    add("assumption_class",
        json_escape(assumption_class_name(row.assumption_class)));
    std::string delta = "{\"vector\":" + json_escape(row.delta.vector) +
                        ",\"bit_index\":" +
                        std::to_string(row.delta.bit_index) +
                        ",\"bit_value\":" + json_bool(row.delta.bit_value) +
                        "}";
    add("delta", delta);
    add("claim", json_escape(row.claim));
    add("refutes_if", json_escape(row.refutes_if));
    add("consistency_checked", json_bool(row.consistency_checked));
    add("consistency_certificate_sha256",
        json_escape(row.consistency_certificate_sha256));
    std::string fit = "{\"recorded\":" + json_bool(row.fit.recorded) +
                      ",\"control_recorded\":" +
                      json_bool(row.fit.control_recorded) +
                      ",\"control\":" + json_escape(row.fit.control) +
                      ",\"rmse\":" + json_number(row.fit.rmse) +
                      ",\"n\":" + json_number(row.fit.n) +
                      ",\"k\":" + json_number(row.fit.k) +
                      ",\"aic\":" + json_number(row.fit.aic) +
                      ",\"bic\":" + json_number(row.fit.bic) +
                      ",\"has_delta_aic\":" +
                      json_bool(row.fit.has_delta_aic) +
                      ",\"delta_aic\":" + json_number(row.fit.delta_aic) +
                      ",\"has_delta_bic\":" +
                      json_bool(row.fit.has_delta_bic) +
                      ",\"delta_bic\":" + json_number(row.fit.delta_bic) +
                      "}";
    add("fit", fit);
    add("proof_class", json_escape(proof_class_name(row.proof_class)));
    add("proof_domain", json_escape(row.proof_domain));
    add("proof_premises", json_escape(row.proof_premises));
    add("certificate_sha256", json_escape(row.certificate_sha256));
    std::string evidence = "[";
    for (std::size_t i = 0; i < row.evidence.size(); ++i) {
        if (i > 0) evidence.push_back(',');
        evidence += json_escape(row.evidence[i]);
    }
    evidence.push_back(']');
    add("evidence", evidence);
    add("status", json_escape(assumption_status_name(row.status)));
    add("witness", json_escape(row.witness));
    add("retired", json_bool(row.retired));
    add("retire_reason", json_escape(row.retire_reason));
    add("reopen_condition", json_escape(row.reopen_condition));
    add("reopened", json_bool(row.reopened));
    add("producer_plane", json_escape(row.producer_plane));
    add("judge_plane", json_escape(row.judge_plane));
    add("producer_sha256", json_escape(row.producer_sha256));
    add("judge_sha256", json_escape(row.judge_sha256));
    add("prev_row", json_escape(row.prev_row));
    out.push_back('}');
    return out;
}

std::string plane_sha256(const std::string& plane) {
    return cyber::core::sha256_hex(std::string("cyber.plane.v1:") + plane);
}

bool has_independent_judge(const AssumptionLedgerRow& row) {
    if (row.producer_plane.empty() || row.judge_plane.empty()) return false;
    if (row.producer_plane == row.judge_plane) return false;
    if (!row.producer_sha256.empty() && !row.judge_sha256.empty() &&
        row.producer_sha256 == row.judge_sha256) {
        return false;
    }
    return true;
}

bool has_consistency_evidence(const AssumptionLedgerRow& row) {
    return row.consistency_checked &&
           is_hex64(row.consistency_certificate_sha256);
}

bool has_controlled_fit(const AssumptionLedgerRow& row) {
    if (!row.fit.recorded || !row.fit.control_recorded ||
        row.fit.control.empty()) {
        return false;
    }
    if (!row.fit.has_delta_aic && !row.fit.has_delta_bic) return false;
    if (row.fit.has_delta_aic && !std::isfinite(row.fit.delta_aic)) return false;
    if (row.fit.has_delta_bic && !std::isfinite(row.fit.delta_bic)) return false;
    const InformationCriteria criteria =
        compute_aic_bic(row.fit.rmse, row.fit.n, row.fit.k);
    if (!criteria.ok) return false;
    if (std::isfinite(row.fit.aic) &&
        !close_double(row.fit.aic, criteria.aic)) {
        return false;
    }
    if (std::isfinite(row.fit.bic) &&
        !close_double(row.fit.bic, criteria.bic)) {
        return false;
    }
    return true;
}

bool has_restricted_proof(const AssumptionLedgerRow& row) {
    if (!has_independent_judge(row)) return false;
    if (row.proof_class == cyber::proof::ProofClass::NoData) return false;
    if (row.proof_domain.empty() || row.proof_premises.empty()) return false;
    if (!is_hex64(row.certificate_sha256)) return false;
    if (row.evidence.empty()) return false;
    return true;
}

AssumptionValidation validation_fail(std::string reason) {
    return AssumptionValidation{false, std::move(reason)};
}

} // namespace

const char* assumption_class_name(AssumptionClass c) noexcept {
    switch (c) {
        case AssumptionClass::Axiom: return "axiom";
        case AssumptionClass::Dimension: return "dimension";
        case AssumptionClass::Symmetry: return "symmetry";
        case AssumptionClass::Conservation: return "conservation";
        case AssumptionClass::Prior: return "prior";
        case AssumptionClass::Modelling: return "modelling";
    }
    return "axiom";
}

bool assumption_class_from_name(std::string_view name,
                                AssumptionClass* out) noexcept {
    if (out == nullptr) return false;
    if (name == "axiom") { *out = AssumptionClass::Axiom; return true; }
    if (name == "dimension") { *out = AssumptionClass::Dimension; return true; }
    if (name == "symmetry") { *out = AssumptionClass::Symmetry; return true; }
    if (name == "conservation") {
        *out = AssumptionClass::Conservation;
        return true;
    }
    if (name == "prior") { *out = AssumptionClass::Prior; return true; }
    if (name == "modelling") { *out = AssumptionClass::Modelling; return true; }
    return false;
}

const char* assumption_status_name(AssumptionStatus s) noexcept {
    switch (s) {
        case AssumptionStatus::Quarantined: return "quarantined";
        case AssumptionStatus::ConsistentButUnproven:
            return "consistent-but-unproven";
        case AssumptionStatus::ProvedRestricted: return "proved-restricted";
        case AssumptionStatus::Refuted: return "refuted";
    }
    return "quarantined";
}

bool assumption_status_from_name(std::string_view name,
                                 AssumptionStatus* out) noexcept {
    if (out == nullptr) return false;
    if (name == "quarantined") {
        *out = AssumptionStatus::Quarantined;
        return true;
    }
    if (name == "consistent-but-unproven") {
        *out = AssumptionStatus::ConsistentButUnproven;
        return true;
    }
    if (name == "proved-restricted") {
        *out = AssumptionStatus::ProvedRestricted;
        return true;
    }
    if (name == "refuted") { *out = AssumptionStatus::Refuted; return true; }
    return false;
}

int assumption_status_rank(AssumptionStatus s) noexcept {
    switch (s) {
        case AssumptionStatus::Quarantined: return 0;
        case AssumptionStatus::ConsistentButUnproven: return 1;
        case AssumptionStatus::ProvedRestricted: return 2;
        case AssumptionStatus::Refuted: return 3;
    }
    return 0;
}

AssumptionStatus assumption_status_meet(AssumptionStatus a,
                                        AssumptionStatus b) noexcept {
    if (a == AssumptionStatus::Refuted || b == AssumptionStatus::Refuted) {
        return AssumptionStatus::Refuted;
    }
    return assumption_status_rank(a) <= assumption_status_rank(b) ? a : b;
}

bool assumption_status_transition_allowed(AssumptionStatus from,
                                          AssumptionStatus to) noexcept {
    if (from == AssumptionStatus::Refuted) {
        return to == AssumptionStatus::Refuted;
    }
    return true;
}

DeltaValidation validate_delta_vector(std::string_view delta_vector) {
    DeltaValidation out;
    if (delta_vector.empty()) {
        out.reason = "RED:CW_A25_MULTI_ASSUMPTION_LEAP:l1=0";
        return out;
    }
    std::size_t ones = 0;
    std::size_t index = 0;
    for (std::size_t i = 0; i < delta_vector.size(); ++i) {
        const char c = delta_vector[i];
        if (c != '0' && c != '1') {
            out.ones = ones;
            out.reason =
                "RED:CW_A25_MULTI_ASSUMPTION_LEAP:delta-vector-not-binary";
            return out;
        }
        if (c == '1') {
            ++ones;
            if (ones == 1) index = i;
        }
    }
    out.ones = ones;
    if (ones != 1) {
        out.reason =
            "RED:CW_A25_MULTI_ASSUMPTION_LEAP:l1=" + std::to_string(ones);
        return out;
    }
    out.ok = true;
    out.bit_index = index;
    out.bit_value = true;
    out.reason.clear();
    return out;
}

DeltaValidation validate_one_bit_delta(const OneBitDelta& delta) {
    DeltaValidation out = validate_delta_vector(delta.vector);
    if (!out.ok) return out;
    if (delta.bit_index != out.bit_index) {
        out.ok = false;
        out.reason =
            "RED:CW_A25_MULTI_ASSUMPTION_LEAP:bit-index-mismatch";
        return out;
    }
    if (!delta.bit_value) {
        out.ok = false;
        out.reason = "RED:CW_A25_MULTI_ASSUMPTION_LEAP:bit-value-not-set";
        return out;
    }
    return out;
}

OneBitDelta make_one_bit_delta(std::size_t width,
                               std::size_t changed_index) {
    OneBitDelta out;
    if (width == 0 || changed_index >= width) return out;
    out.vector.assign(width, '0');
    out.vector[changed_index] = '1';
    out.bit_index = changed_index;
    out.bit_value = true;
    return out;
}

InformationCriteria compute_aic_bic(double rmse, double n,
                                    double k) noexcept {
    InformationCriteria out;
    if (std::isnan(rmse) || !std::isfinite(rmse)) {
        out.reason = "NODATA:aic-nonfinite:rmse";
        return out;
    }
    if (rmse < 0.0) {
        out.reason = "NODATA:aic-invalid:rmse-negative";
        return out;
    }
    if (std::isnan(n) || !std::isfinite(n)) {
        out.reason = "NODATA:aic-nonfinite:n";
        return out;
    }
    if (!(n > 0.0)) {
        out.reason = "NODATA:aic-invalid:n";
        return out;
    }
    if (std::isnan(k) || !std::isfinite(k)) {
        out.reason = "NODATA:aic-nonfinite:k";
        return out;
    }
    if (k < 0.0) {
        out.reason = "NODATA:aic-invalid:k";
        return out;
    }
    double s2 = rmse * rmse;
    if (!std::isfinite(s2)) {
        out.reason = "NODATA:aic-overflow:rmse";
        return out;
    }
    if (!(s2 > 0.0)) s2 = std::numeric_limits<double>::min();
    const double aic = n * std::log(s2) + 2.0 * k;
    const double bic = n * std::log(s2) + k * std::log(n);
    if (!std::isfinite(aic) || !std::isfinite(bic)) {
        out.reason = "NODATA:aic-overflow";
        return out;
    }
    out.ok = true;
    out.aic = aic;
    out.bic = bic;
    out.reason.clear();
    return out;
}

AssumptionValidation validate_assumption_row(const AssumptionLedgerRow& row) {
    if (row.field.empty()) {
        return validation_fail(
            "RED:CW_A25_UNLEDGERED_ASSUMPTION:field-missing");
    }
    if (row.assumption_id.empty()) {
        return validation_fail(
            "RED:CW_A25_UNLEDGERED_ASSUMPTION:assumption-id-missing");
    }
    if (row.statement.empty()) {
        return validation_fail(
            "RED:CW_A25_UNLEDGERED_ASSUMPTION:statement-missing");
    }
    if (row.source_anchor.empty()) {
        return validation_fail(
            "RED:CW_A25_UNLEDGERED_ASSUMPTION:source-anchor-missing");
    }
    if (row.claim.empty()) {
        return validation_fail(
            "RED:CW_A25_UNLEDGERED_ASSUMPTION:claim-missing");
    }
    if (row.refutes_if.empty()) {
        return validation_fail(
            "RED:CW_A25_UNLEDGERED_ASSUMPTION:refutes-if-missing");
    }
    if (row.reopen_condition.empty()) {
        return validation_fail(
            "RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:reopen-missing");
    }
    if (row.producer_plane.empty()) {
        return validation_fail(
            "RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:producer-missing");
    }

    const DeltaValidation delta = validate_one_bit_delta(row.delta);
    if (!delta.ok) return validation_fail(delta.reason);

    if (!row.judge_plane.empty() &&
        row.judge_plane == row.producer_plane) {
        return validation_fail(
            "RED:CW_D25_SELF_JUDGE:judge-equals-producer");
    }
    if (!row.producer_sha256.empty() && !row.judge_sha256.empty() &&
        row.producer_sha256 == row.judge_sha256) {
        return validation_fail(
            "RED:CW_D25_SELF_JUDGE:judge-sha-equals-producer-sha");
    }

    if (row.retired) {
        if (row.retire_reason.empty()) {
            return validation_fail("NODATA:retire-reason-missing");
        }
        if (row.status != AssumptionStatus::Quarantined) {
            return validation_fail(
                "RED:CW_A25_QUARANTINE_LEAK:retired-row-not-quarantined");
        }
    } else if (!row.retire_reason.empty()) {
        return validation_fail(
            "RED:CW_A25_QUARANTINE_LEAK:retire-reason-without-retirement");
    }

    if (row.consistency_checked &&
        row.consistency_certificate_sha256.empty()) {
        return validation_fail("NODATA:consistency-certificate-missing");
    }
    if (!row.consistency_certificate_sha256.empty() &&
        !is_hex64(row.consistency_certificate_sha256)) {
        return validation_fail(
            "RED:CW_A25_INCONSISTENT_ADMISSION:consistency-cert-sha-invalid");
    }

    const bool fit_claimed =
        row.fit.recorded || row.fit.control_recorded ||
        row.fit.has_delta_aic || row.fit.has_delta_bic;
    if (fit_claimed) {
        if (!row.fit.recorded) {
            return validation_fail(
                "RED:CW_A25_UNCONTROLLED_FIT:fit-not-recorded");
        }
        const InformationCriteria criteria =
            compute_aic_bic(row.fit.rmse, row.fit.n, row.fit.k);
        if (!criteria.ok) return validation_fail(criteria.reason);
        if (std::isnan(row.fit.aic)) {
            /* unset; append will fill from rmse/n/k */
        } else if (!std::isfinite(row.fit.aic)) {
            return validation_fail("NODATA:aic-nonfinite:stored-aic");
        } else if (!close_double(row.fit.aic, criteria.aic)) {
            return validation_fail("RED:assumption-ledger:aic-mismatch");
        }
        if (std::isnan(row.fit.bic)) {
            /* unset; append will fill from rmse/n/k */
        } else if (!std::isfinite(row.fit.bic)) {
            return validation_fail("NODATA:aic-nonfinite:stored-bic");
        } else if (!close_double(row.fit.bic, criteria.bic)) {
            return validation_fail("RED:assumption-ledger:bic-mismatch");
        }
        if (!row.fit.control_recorded || row.fit.control.empty()) {
            return validation_fail(
                "RED:CW_A25_UNCONTROLLED_FIT:control-missing");
        }
        if (!row.fit.has_delta_aic && !row.fit.has_delta_bic) {
            return validation_fail(
                "RED:CW_A25_UNCONTROLLED_FIT:penalty-missing");
        }
        if (row.fit.has_delta_aic &&
            !std::isfinite(row.fit.delta_aic)) {
            return validation_fail("NODATA:aic-nonfinite:delta-aic");
        }
        if (row.fit.has_delta_bic &&
            !std::isfinite(row.fit.delta_bic)) {
            return validation_fail("NODATA:aic-nonfinite:delta-bic");
        }
    }

    if (!row.certificate_sha256.empty() &&
        !is_hex64(row.certificate_sha256)) {
        return validation_fail(
            "RED:CW_A25_UNBOUNDED_PROOF_CLAIM:certificate-sha-invalid");
    }

    if (!row.witness.empty() && row.status != AssumptionStatus::Refuted) {
        return validation_fail(
            "RED:CW_A25_QUARANTINE_LEAK:witness-requires-refuted-status");
    }

    const auto require_independent_judge = [&]() -> AssumptionValidation {
        if (!has_independent_judge(row)) {
            if (row.judge_plane.empty()) {
                return validation_fail(
                    "RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:"
                    "independent-judge-required");
            }
            return validation_fail(
                "RED:CW_D25_SELF_JUDGE:judge-equals-producer");
        }
        return AssumptionValidation{true, {}};
    };

    switch (row.status) {
        case AssumptionStatus::Quarantined:
            break;
        case AssumptionStatus::Refuted:
            if (row.witness.empty()) {
                return validation_fail("NODATA:witness-missing");
            }
            if (const auto judge = require_independent_judge();
                !judge.ok) {
                return judge;
            }
            break;
        case AssumptionStatus::ProvedRestricted: {
            if (const auto judge = require_independent_judge();
                !judge.ok) {
                return judge;
            }
            if (row.proof_class == cyber::proof::ProofClass::NoData) {
                return validation_fail(
                    "RED:CW_A25_UNBOUNDED_PROOF_CLAIM:proof-class-nodata");
            }
            if (row.proof_domain.empty()) {
                return validation_fail(
                    "RED:CW_A25_UNBOUNDED_PROOF_CLAIM:domain-missing");
            }
            if (row.proof_premises.empty()) {
                return validation_fail(
                    "RED:CW_A25_UNBOUNDED_PROOF_CLAIM:premises-missing");
            }
            if (row.certificate_sha256.empty()) {
                return validation_fail(
                    "RED:CW_A25_UNBOUNDED_PROOF_CLAIM:certificate-missing");
            }
            if (row.evidence.empty()) {
                return validation_fail(
                    "RED:CW_A25_UNBOUNDED_PROOF_CLAIM:evidence-missing");
            }
            break;
        }
        case AssumptionStatus::ConsistentButUnproven: {
            if (const auto judge = require_independent_judge();
                !judge.ok) {
                return judge;
            }
            if (!has_consistency_evidence(row) &&
                !has_controlled_fit(row)) {
                return validation_fail(
                    "RED:CW_A25_UNCONTROLLED_FIT:"
                    "control-penalty-or-consistency-required");
            }
            break;
        }
    }
    return AssumptionValidation{true, {}};
}

AssumptionStatus strongest_supported_status(
    const AssumptionLedgerRow& row) noexcept {
    if (!row.witness.empty() && has_independent_judge(row)) {
        return AssumptionStatus::Refuted;
    }
    if (has_restricted_proof(row)) return AssumptionStatus::ProvedRestricted;
    if ((has_consistency_evidence(row) || has_controlled_fit(row)) &&
        has_independent_judge(row)) {
        return AssumptionStatus::ConsistentButUnproven;
    }
    return AssumptionStatus::Quarantined;
}

AssumptionStatus enforce_quarantine_default(
    AssumptionLedgerRow& row) noexcept {
    if (!row.producer_plane.empty() && !row.judge_plane.empty() &&
        row.producer_plane == row.judge_plane) {
        row.status = AssumptionStatus::Quarantined;
        row.witness.clear();
        return row.status;
    }
    if (!row.producer_sha256.empty() && !row.judge_sha256.empty() &&
        row.producer_sha256 == row.judge_sha256) {
        row.status = AssumptionStatus::Quarantined;
        row.witness.clear();
        return row.status;
    }
    if (row.retired) {
        row.status = AssumptionStatus::Quarantined;
        row.witness.clear();
        return row.status;
    }
    const AssumptionStatus supported = strongest_supported_status(row);
    if (supported == AssumptionStatus::Refuted) {
        row.status = AssumptionStatus::Refuted;
        return row.status;
    }
    if (row.status == AssumptionStatus::Refuted) {
        row.status = supported;
        row.witness.clear();
        return row.status;
    }
    if (assumption_status_rank(row.status) >
        assumption_status_rank(supported)) {
        row.status = supported;
    }
    return row.status;
}

std::string assumption_row_json(const AssumptionLedgerRow& row) {
    std::string content = row_content_json(row);
    /* Insert identity/chain fields ahead of the closing brace. */
    std::string extra;
    auto add = [&extra](const char* key, const std::string& raw) {
        extra.push_back(',');
        extra.push_back('"');
        extra += key;
        extra += "\":";
        extra += raw;
    };
    add("candidate_id", json_escape(row.candidate_id));
    add("sequence", std::to_string(row.sequence));
    add("prev_ledger_sha256", json_escape(row.prev_ledger_sha256));
    add("receipt_sha256", json_escape(row.receipt_sha256));
    std::string out = content;
    out.pop_back(); /* closing '}' */
    out += extra;
    out.push_back('}');
    return out;
}

std::string assumption_row_candidate_id(const AssumptionLedgerRow& row) {
    const std::string content = row_content_json(row);
    return cyber::core::sha256_hex(
        std::string("cyber.assumption_ledger.row.v1\n") + content);
}

std::string assumption_row_receipt_sha256(const AssumptionLedgerRow& row) {
    const std::string content = row_content_json(row);
    const std::string payload =
        std::string("cyber.assumption_ledger.receipt.v1\n") +
        row.candidate_id + "\n" + std::to_string(row.sequence) + "\n" +
        row.prev_ledger_sha256 + "\n" + content;
    return cyber::core::sha256_hex(payload);
}

AssumptionChainVerification verify_assumption_chain(
    const std::vector<AssumptionLedgerRow>& rows) {
    AssumptionChainVerification out;
    out.rows = rows.size();
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const AssumptionLedgerRow& row = rows[i];
        const auto fail = [&out, i](std::string reason) {
            out.ok = false;
            out.broken_at = i;
            out.reason = std::move(reason);
            return out;
        };
        if (row.sequence != static_cast<std::uint64_t>(i + 1)) {
            return fail("RED:assumption-ledger:sequence-mismatch");
        }
        const std::string expected_prev =
            i == 0 ? std::string{} : rows[i - 1].receipt_sha256;
        if (row.prev_ledger_sha256 != expected_prev) {
            return fail("RED:assumption-ledger:chain-broken");
        }
        const AssumptionValidation validation =
            validate_assumption_row(row);
        if (!validation.ok) return fail(validation.reason);
        const std::string cid = assumption_row_candidate_id(row);
        if (row.candidate_id != cid) {
            return fail("RED:assumption-ledger:candidate-id-mismatch");
        }
        const std::string receipt = assumption_row_receipt_sha256(row);
        if (row.receipt_sha256 != receipt) {
            return fail("RED:assumption-ledger:receipt-mismatch");
        }
        for (std::size_t j = 0; j < i; ++j) {
            if (rows[j].candidate_id == row.candidate_id) {
                return fail("RED:assumption-ledger:duplicate-candidate");
            }
        }
        if (!row.prev_row.empty()) {
            const AssumptionLedgerRow* previous = nullptr;
            for (std::size_t j = 0; j < i; ++j) {
                if (rows[j].receipt_sha256 == row.prev_row ||
                    rows[j].candidate_id == row.prev_row) {
                    previous = &rows[j];
                    break;
                }
            }
            if (previous == nullptr) {
                return fail("RED:assumption-ledger:prev-row-unknown");
            }
            if (!row.reopened &&
                !assumption_status_transition_allowed(previous->status,
                                                      row.status)) {
                return fail(
                    "RED:assumption-ledger:status-transition-terminal");
            }
        }
    }
    out.ok = true;
    out.broken_at = 0;
    out.reason.clear();
    return out;
}

LedgerAppendResult AssumptionLedger::append_internal(
    AssumptionLedgerRow row, bool allow_reopen_from_terminal) {
    LedgerAppendResult out;
    const auto fail = [&out](std::string reason) {
        out.ok = false;
        out.reason = std::move(reason);
        return out;
    };
    if (!row.receipt_sha256.empty()) {
        return fail("RED:assumption-ledger:receipt-input-forbidden");
    }
    if (row.producer_sha256.empty() && !row.producer_plane.empty()) {
        row.producer_sha256 = plane_sha256(row.producer_plane);
    }
    if (row.judge_sha256.empty() && !row.judge_plane.empty()) {
        row.judge_sha256 = plane_sha256(row.judge_plane);
    }
    if (row.fit.recorded) {
        const InformationCriteria criteria =
            compute_aic_bic(row.fit.rmse, row.fit.n, row.fit.k);
        if (!criteria.ok) return fail(criteria.reason);
        if (!std::isnan(row.fit.aic)) {
            if (!std::isfinite(row.fit.aic)) {
                return fail("NODATA:aic-nonfinite:stored-aic");
            }
            if (!close_double(row.fit.aic, criteria.aic)) {
                return fail("RED:assumption-ledger:aic-mismatch");
            }
        }
        if (!std::isnan(row.fit.bic)) {
            if (!std::isfinite(row.fit.bic)) {
                return fail("NODATA:aic-nonfinite:stored-bic");
            }
            if (!close_double(row.fit.bic, criteria.bic)) {
                return fail("RED:assumption-ledger:bic-mismatch");
            }
        }
        row.fit.aic = criteria.aic;
        row.fit.bic = criteria.bic;
    }
    const AssumptionValidation validation =
        validate_assumption_row(row);
    if (!validation.ok) return fail(validation.reason);

    if (!row.prev_row.empty()) {
        const AssumptionLedgerRow* previous = nullptr;
        for (const AssumptionLedgerRow& existing : rows_) {
            if (existing.receipt_sha256 == row.prev_row ||
                existing.candidate_id == row.prev_row) {
                previous = &existing;
                break;
            }
        }
        if (previous == nullptr) {
            return fail("RED:assumption-ledger:prev-row-unknown");
        }
        if (!allow_reopen_from_terminal &&
            !assumption_status_transition_allowed(previous->status,
                                                  row.status)) {
            return fail(
                "RED:assumption-ledger:status-transition-terminal");
        }
    }

    row.sequence = static_cast<std::uint64_t>(rows_.size() + 1);
    row.prev_ledger_sha256 =
        rows_.empty() ? std::string{} : rows_.back().receipt_sha256;
    const std::string candidate_id = assumption_row_candidate_id(row);
    if (!row.candidate_id.empty() && row.candidate_id != candidate_id) {
        return fail("RED:assumption-ledger:candidate-id-mismatch");
    }
    for (const AssumptionLedgerRow& existing : rows_) {
        if (existing.candidate_id == candidate_id) {
            return fail("RED:assumption-ledger:duplicate-candidate");
        }
    }
    row.candidate_id = candidate_id;
    row.receipt_sha256 = assumption_row_receipt_sha256(row);
    const std::size_t sequence = static_cast<std::size_t>(row.sequence);
    const std::string receipt = row.receipt_sha256;
    rows_.push_back(std::move(row));
    out.ok = true;
    out.sequence = sequence;
    out.candidate_id = candidate_id;
    out.receipt_sha256 = receipt;
    out.reason.clear();
    return out;
}

LedgerAppendResult AssumptionLedger::append(AssumptionLedgerRow row) {
    return append_internal(std::move(row), false);
}

LedgerAppendResult AssumptionLedger::retire(std::string_view receipt_sha256,
                                            std::string reason) {
    LedgerAppendResult out;
    if (reason.empty()) {
        out.reason = "RED:assumption-ledger:retire-reason-missing";
        return out;
    }
    const std::optional<AssumptionLedgerRow> prior =
        find_by_receipt(receipt_sha256);
    if (!prior.has_value()) {
        out.reason = "RED:assumption-ledger:prev-row-unknown";
        return out;
    }
    if (prior->retired) {
        out.reason = "RED:assumption-ledger:already-retired";
        return out;
    }
    if (prior->status == AssumptionStatus::Refuted) {
        out.reason = "RED:assumption-ledger:status-transition-terminal";
        return out;
    }
    AssumptionLedgerRow row = *prior;
    row.candidate_id.clear();
    row.receipt_sha256.clear();
    row.sequence = 0;
    row.prev_ledger_sha256.clear();
    row.prev_row = prior->receipt_sha256;
    row.retired = true;
    row.retire_reason = std::move(reason);
    row.status = AssumptionStatus::Quarantined;
    row.reopened = false;
    row.witness.clear();
    return append_internal(std::move(row), false);
}

LedgerAppendResult AssumptionLedger::reopen(std::string_view receipt_sha256,
                                            std::string condition) {
    LedgerAppendResult out;
    if (condition.empty()) {
        out.reason =
            "RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:reopen-condition-missing";
        return out;
    }
    const std::optional<AssumptionLedgerRow> prior =
        find_by_receipt(receipt_sha256);
    if (!prior.has_value()) {
        out.reason = "RED:assumption-ledger:prev-row-unknown";
        return out;
    }
    AssumptionLedgerRow row = *prior;
    row.candidate_id.clear();
    row.receipt_sha256.clear();
    row.sequence = 0;
    row.prev_ledger_sha256.clear();
    row.prev_row = prior->receipt_sha256;
    row.reopened = true;
    row.retired = false;
    row.retire_reason.clear();
    row.reopen_condition = std::move(condition);
    row.status = AssumptionStatus::Quarantined;
    row.witness.clear();
    return append_internal(std::move(row), true);
}

std::string AssumptionLedger::head_receipt_sha256() const {
    return rows_.empty() ? std::string{} : rows_.back().receipt_sha256;
}

std::optional<AssumptionLedgerRow> AssumptionLedger::find_by_receipt(
    std::string_view receipt_sha256) const {
    for (const AssumptionLedgerRow& row : rows_) {
        if (row.receipt_sha256 == receipt_sha256) return row;
    }
    return std::nullopt;
}

AssumptionChainVerification AssumptionLedger::verify() const {
    return verify_assumption_chain(rows_);
}

} // namespace cyber::physics
