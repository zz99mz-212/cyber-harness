#pragma once

/*
 * cyber::physics - a theory-agnostic numerical substrate.
 *
 * This is a *substrate*, not a grand unified theory and not a claim of new
 * physics. It supplies the pieces every physical theory needs, whatever the
 * theory:
 *
 *   - dimensional analysis over rational (integer) exponents of length L,
 *     mass M, time T and charge Q;
 *   - quantities with checked dimensional algebra (a mismatch is a typed
 *     NODATA, never an exception or a silent number);
 *   - an OPEN model representation: a theory is data (fields, parameters,
 *     a derivative and observables) registered by key, so a newly written or
 *     "discovered" theory can be added without recompiling the engine;
 *   - invariant tracking across an RK4 integration, which is how a candidate
 *     theory is checked against conservation laws it claims to obey.
 *
 * The engine helps *discover* and *prove* physics only in the weak, honest
 * sense that it makes a theory representable, simulable and its invariants
 * measurable. It does not discover or prove anything by itself, and nothing
 * here asserts that a theory is correct.
 */

#include "cyber/proof_engine.hpp"
#include "cyber/science.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::physics {

/* ------------------------------------------------------------------ */
/* Dimensions                                                         */
/* ------------------------------------------------------------------ */

/*
 * Exponents of the base dimensions: length, mass, time, charge. Integer
 * exponents are rational exponents with denominator one; half-integer field
 * dimensions are not representable (a documented limitation).
 *
 * The operators are the *quantity* algebra, not vector arithmetic:
 *   a + b   multiplies two quantities  (exponents add)
 *   a - b   divides two quantities    (exponents subtract)
 *   a * p   raises to an integer power p
 */
struct Dimension {
    int L = 0;
    int M = 0;
    int T = 0;
    int Q = 0;

    bool operator==(const Dimension&) const = default;

    constexpr Dimension operator+(const Dimension& o) const {
        return Dimension{L + o.L, M + o.M, T + o.T, Q + o.Q};
    }
    constexpr Dimension operator-(const Dimension& o) const {
        return Dimension{L - o.L, M - o.M, T - o.T, Q - o.Q};
    }
    constexpr Dimension operator*(int p) const {
        return Dimension{L * p, M * p, T * p, Q * p};
    }

    /* Canonical order M, L, T, Q: e.g. "M L^2 T^-2"; dimensionless is "1". */
    std::string to_string() const;
};

inline constexpr Dimension kLength{1, 0, 0, 0};
inline constexpr Dimension kMass{0, 1, 0, 0};
inline constexpr Dimension kTime{0, 0, 1, 0};
inline constexpr Dimension kCharge{0, 0, 0, 1};

inline constexpr Dimension kVelocity = kLength - kTime;          /* L T^-1 */
inline constexpr Dimension kAcceleration = kLength - kTime * 2;  /* L T^-2 */
inline constexpr Dimension kForce = kMass + kAcceleration;       /* M L T^-2 */
inline constexpr Dimension kEnergy = kForce + kLength;           /* M L^2 T^-2 */
inline constexpr Dimension kMomentum = kMass + kVelocity;        /* M L T^-1 */
inline constexpr Dimension kAngularMomentum =
    kMass + kLength * 2 - kTime;                                 /* M L^2 T^-1 */
inline constexpr Dimension kMagneticField =
    kMass - kTime * 2 - kCharge;                                 /* M T^-2 Q^-1 */

/* ------------------------------------------------------------------ */
/* N18 symbolic SI dimensional gate                                   */
/* ------------------------------------------------------------------ */

/*
 * Exact rational exponent: num/den with den > 0, reduced by gcd. Exponents
 * are (int16_t num, int16_t den) so a dimension is an exact integer vector
 * with zero floating-point rounding. Operators are constexpr: a dimension
 * identity can be checked at compile time (static_assert) as well as at run
 * time in CI.
 */
struct Rational {
    std::int16_t num = 0;
    std::int16_t den = 1;

    constexpr bool operator==(const Rational& o) const {
        return num == o.num && den == o.den;
    }
    /* Multiplication / division of quantities. */
    constexpr Rational operator+(const Rational& o) const {
        return normalise(static_cast<int>(num) * o.den +
                             static_cast<int>(o.num) * den,
                         static_cast<int>(den) * o.den);
    }
    constexpr Rational operator-(const Rational& o) const {
        return normalise(static_cast<int>(num) * o.den -
                             static_cast<int>(o.num) * den,
                         static_cast<int>(den) * o.den);
    }
    /* Integer power of a quantity. */
    constexpr Rational operator*(int p) const {
        return normalise(static_cast<int>(num) * p, den);
    }
    constexpr bool is_zero() const { return num == 0; }

    /* n/d reduced by gcd with d > 0. */
    static constexpr Rational normalise(int n, int d) {
        if (d == 0) d = 1;
        if (d < 0) {
            n = -n;
            d = -d;
        }
        int a = n < 0 ? -n : n;
        int b = d;
        while (b != 0) {
            const int t = a % b;
            a = b;
            b = t;
        }
        if (a == 0) a = 1;
        Rational r;
        r.num = static_cast<std::int16_t>(n / a);
        r.den = static_cast<std::int16_t>(d / a);
        return r;
    }

    std::string to_string() const;
};


/* Exact rational SI exponent vector over L, M, T, Q and Theta (temperature).
 * The operators are the quantity algebra, exactly as for Dimension:
 *   a + b  multiplies quantities (exponents add)
 *   a - b  divides quantities   (exponents subtract)
 *   a * p  raises to power p     (exponents scale)
 */
struct DimensionSI {
    Rational L;
    Rational M;
    Rational T;
    Rational Q;
    Rational Theta;

    constexpr bool operator==(const DimensionSI& o) const {
        return L == o.L && M == o.M && T == o.T && Q == o.Q && Theta == o.Theta;
    }
    constexpr DimensionSI operator+(const DimensionSI& o) const {
        return {L + o.L, M + o.M, T + o.T, Q + o.Q, Theta + o.Theta};
    }
    constexpr DimensionSI operator-(const DimensionSI& o) const {
        return {L - o.L, M - o.M, T - o.T, Q - o.Q, Theta - o.Theta};
    }
    constexpr DimensionSI operator*(int p) const {
        return {L * p, M * p, T * p, Q * p, Theta * p};
    }
    constexpr bool is_dimensionless() const {
        return L.is_zero() && M.is_zero() && T.is_zero() && Q.is_zero() &&
               Theta.is_zero();
    }
    /* Canonical "M L T Q Theta" text, "1" when dimensionless. */
    std::string to_string() const;
};

/* Bridge from the integer L, M, T, Q lattice (Theta = 0). */
DimensionSI to_si(const Dimension& d);

inline constexpr DimensionSI kLengthSI{{1, 1}, {0, 1}, {0, 1}, {0, 1}, {0, 1}};
inline constexpr DimensionSI kMassSI{{0, 1}, {1, 1}, {0, 1}, {0, 1}, {0, 1}};
inline constexpr DimensionSI kTimeSI{{0, 1}, {0, 1}, {1, 1}, {0, 1}, {0, 1}};
inline constexpr DimensionSI kChargeSI{{0, 1}, {0, 1}, {0, 1}, {1, 1}, {0, 1}};
inline constexpr DimensionSI kTemperatureSI{{0, 1}, {0, 1}, {0, 1}, {0, 1}, {1, 1}};
inline constexpr DimensionSI kVelocitySI = kLengthSI - kTimeSI;
inline constexpr DimensionSI kAccelerationSI = kLengthSI - kTimeSI * 2;
inline constexpr DimensionSI kForceSI = kMassSI + kAccelerationSI;
inline constexpr DimensionSI kEnergySI = kForceSI + kLengthSI;

/* Compile-time N18 gate: these identities are checked while compiling every
 * translation unit that includes this header. */
static_assert(kVelocitySI == kLengthSI - kTimeSI);
static_assert(kAccelerationSI == kLengthSI - kTimeSI * 2);
static_assert(kForceSI == kMassSI + kLengthSI - kTimeSI * 2);
static_assert(kEnergySI == kMassSI + kLengthSI * 2 - kTimeSI * 2);
static_assert((kLengthSI + kTimeSI).is_dimensionless() == false);

/*
 * A small symbolic expression for the dimensional gate. It is deliberately
 * separate from cyber::theory::Expr (that algebra lives in another plane):
 * this one only needs the dimensional structure.
 */
struct SiExpr {
    enum class Kind { Number, Symbol, Add, Mul, Pow, Sin, Cos, Exp, Log, Count };
    Kind kind = Kind::Number;
    double value = 0.0;
    std::string symbol;
    std::vector<SiExpr> args;
};

inline SiExpr si_number(double v) {
    SiExpr e;
    e.kind = SiExpr::Kind::Number;
    e.value = v;
    return e;
}
inline SiExpr si_symbol(std::string name) {
    SiExpr e;
    e.kind = SiExpr::Kind::Symbol;
    e.symbol = std::move(name);
    return e;
}
inline SiExpr si_op(SiExpr::Kind kind, std::vector<SiExpr> args) {
    SiExpr e;
    e.kind = kind;
    e.args = std::move(args);
    return e;
}

/*
 * N18 receipt. `identity_independently_recomputed` is the required audit
 * column: it is true only when the identity passed AND a second, independent
 * evaluator (un-normalised exact rationals reduced by cross-multiplication)
 * recomputed the same verdict. A passing receipt therefore never rests on a
 * single implementation. `refusal_code` is the typed "NODATA:<reason>" on a
 * discrepancy ("NODATA:dim-mismatch" for a dimensional mismatch,
 * "NODATA:dim-cross-check-disagreement" when the cached and primitive paths
 * disagree). `dimensionally_consistent` is true only when both evaluators
 * agree, so a receipt can never be "consistent" without independent support.
 */
struct DimCheckReceipt {
    bool dimensionally_consistent = false;
    bool identity_independently_recomputed = false;
    std::string lhs_si_dim;
    std::string rhs_si_dim;
    std::string refusal_code;
};

/*
 * Symbolic SI dimensional analysis of the identity lhs == rhs under `env`
 * (symbol -> exact SI dimension).
 *
 * Rules: addition requires exact vector identity; multiplication/division
 * add/subtract exponent vectors; powers require a constant integer exponent;
 * transcendental arguments (sin, cos, exp, log) must be strictly
 * dimensionless. A mismatch is a typed refusal, never an exception or a
 * silent number.
 *
 * This self-contained form uses `env` for both the cached fast path and the
 * independent recomputation: the independence is algorithmic (normalised
 * DimensionSI algebra versus un-normalised cross-multiplied exact rationals),
 * not a second data source. Use the overload below when the cache and the
 * primitive symbol table are distinct.
 */
DimCheckReceipt check_dimensions(
    const SiExpr& lhs, const SiExpr& rhs,
    const std::map<std::string, DimensionSI>& env);

/*
 * The full N18 gate. `cached_env` is the caller's cached exponent table (the
 * fast path) and `primitive_env` is the authoritative primitive symbol table
 * the cache is supposed to summarise. Evaluator A reduces the expression over
 * `cached_env`; evaluator B independently re-derives it from `primitive_env`
 * as un-normalised exact rationals compared by cross-multiplication. It never
 * reuses A's intermediate values.
 *
 * A stale or corrupted cache therefore cannot turn a dimensionally impossible
 * identity into a passing receipt: if A accepts an identity that B refuses
 * (or vice versa) the receipt is refused with
 * "NODATA:dim-cross-check-disagreement", and
 * `identity_independently_recomputed` is false.
 */
DimCheckReceipt check_dimensions(
    const SiExpr& lhs, const SiExpr& rhs,
    const std::map<std::string, DimensionSI>& cached_env,
    const std::map<std::string, DimensionSI>& primitive_env);

/* ------------------------------------------------------------------ */
/* Quantities                                                         */
/* ------------------------------------------------------------------ */

struct Quantity {
    double value = 0.0;
    Dimension dim{};
};

/* Checked operations: a dimension mismatch yields a typed NODATA result. */
cyber::science::Result<Quantity> add(const Quantity& a, const Quantity& b);
cyber::science::Result<Quantity> sub(const Quantity& a, const Quantity& b);
/* -1, 0, +1. A dimension mismatch is NODATA. */
cyber::science::Result<int> compare(const Quantity& a, const Quantity& b);

/* Unchecked in dimension (the dimensions always combine), checked in value. */
Quantity mul(const Quantity& a, const Quantity& b);
Quantity div(const Quantity& a, const Quantity& b);
Quantity scale(const Quantity& a, double s);

/* ------------------------------------------------------------------ */
/* Open theory representation                                         */
/* ------------------------------------------------------------------ */

struct FieldSpec {
    std::string name;
    Dimension dim{};
    int components = 1;
};

struct ParameterSpec {
    std::string name;
    double value = 0.0;
    Dimension dim{};
};

/*
 * A fit knob exposed to the discovery loop: a name, a nominal value and a
 * closed search interval [lower, upper]. Tunables are deliberately separate
 * from `parameters()`: `parameters()` describes the *current* instance, while
 * `tunables()` says which knobs a fitter may move and over what range.
 */
struct TunableParameter {
    std::string name;
    double nominal = 0.0;
    double lower = 0.0;
    double upper = 0.0;
};

/*
 * The single authority for validating a proposed tunable vector against a
 * theory's declared `tunables()`. Every name in `params` must be a declared
 * tunable, every value must be finite and inside the closed interval
 * [lower, upper] (boundaries included). Omitted tunables are legal: they keep
 * their current value.
 *
 * Returns an empty string when the vector is legal, otherwise the first
 * violation in stable (name-sorted) order with one of these stable prefixes:
 *   "unknown-parameter:<name>"
 *   "non-finite-parameter:<name>=<nan|inf|-inf>"
 *   "parameter-out-of-range:<name>=<value> not in [<lower>,<upper>]"
 */
std::string tunable_parameter_violation(
    const std::vector<TunableParameter>& tunables,
    const std::map<std::string, double>& params);

/*
 * A theory is any object implementing this interface. State layout is the
 * concatenation of the fields in declaration order, each field contributing
 * `components` consecutive doubles. `derivative` returns dy/dt with the same
 * size as the state (an empty vector signals an invalid state).
 *
 * `invariants` is the conservation-law hook: it returns named quantities
 * that the theory claims are constant along a trajectory. The default claims
 * nothing. It is virtual so a custom theory can declare its own invariants
 * without the engine knowing the theory.
 *
 * `tunables` / `with_parameters` are the optional fitting hook used by
 * `discover_theories`. The defaults expose nothing and cannot be reparameterized,
 * so a model is skipped by discovery unless it opts in.
 */
class TheoryModel {
public:
    virtual ~TheoryModel() = default;

    virtual std::string name() const = 0;
    virtual std::vector<FieldSpec> fields() const = 0;
    virtual std::vector<ParameterSpec> parameters() const = 0;
    virtual std::vector<double> derivative(double t,
                                           const std::vector<double>& state) const = 0;
    virtual std::vector<Quantity> observables(
        const std::vector<double>& state) const = 0;
    virtual std::map<std::string, double> invariants(
        const std::vector<double>& /*state*/) const {
        return {};
    }
    virtual std::vector<TunableParameter> tunables() const { return {}; }
    /* A copy of this theory with the named tunables replaced. nullptr if the
     * model cannot honour the request.
     *
     * Contract for every built-in model: the request is validated at this
     * boundary against `tunables()` (known name, finite value, value in
     * [lower, upper]) before any instantiation. A violation returns nullptr -
     * never a silently clamped or out-of-range model - and the stable reason
     * is available from `tunable_parameter_violation()`. */
    virtual std::shared_ptr<TheoryModel> with_parameters(
        const std::map<std::string, double>& /*params*/) const {
        return nullptr;
    }
    /* Free-form ontology tags, carried as data. The default declares none;
     * the engine never interprets them (and never assumes two paradigms). */
    virtual std::vector<std::string> ontology() const { return {}; }
};

/* Key-addressed model store: adding a theory never changes the engine. */
class TheoryRegistry {
public:
    void register_model(std::string key, std::shared_ptr<TheoryModel> model);

    /* nullptr when the key is unknown; callers must report NODATA. */
    std::shared_ptr<TheoryModel> create(const std::string& key) const;

    /* Sorted keys (std::map order). */
    std::vector<std::string> list() const;

private:
    std::map<std::string, std::shared_ptr<TheoryModel>> models_;
};

/* Registry with the built-in models below pre-registered. */
TheoryRegistry standard_registry();

/* ------------------------------------------------------------------ */
/* Built-in models                                                    */
/* ------------------------------------------------------------------ */

/* State (x, v); parameters k, m; energy E = 1/2 k x^2 + 1/2 m v^2. */
class HarmonicOscillator final : public TheoryModel {
public:
    explicit HarmonicOscillator(double k = 1.0, double m = 1.0);

    std::string name() const override;
    std::vector<FieldSpec> fields() const override;
    std::vector<ParameterSpec> parameters() const override;
    std::vector<double> derivative(double t,
                                   const std::vector<double>& state) const override;
    std::vector<Quantity> observables(
        const std::vector<double>& state) const override;
    std::map<std::string, double> invariants(
        const std::vector<double>& state) const override;
    std::vector<TunableParameter> tunables() const override;
    std::shared_ptr<TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override;

private:
    double k_;
    double m_;
};

/* Planar two-body relative motion: state (x, y, vx, vy); parameter mu = GM. */
class KeplerTwoBody final : public TheoryModel {
public:
    explicit KeplerTwoBody(double mu = 1.0);

    std::string name() const override;
    std::vector<FieldSpec> fields() const override;
    std::vector<ParameterSpec> parameters() const override;
    std::vector<double> derivative(double t,
                                   const std::vector<double>& state) const override;
    std::vector<Quantity> observables(
        const std::vector<double>& state) const override;
    std::map<std::string, double> invariants(
        const std::vector<double>& state) const override;
    std::vector<TunableParameter> tunables() const override;
    std::shared_ptr<TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override;

private:
    double mu_;
};

/* Planar charge in a uniform B along z: state (x, y, vx, vy); q, m, B. */
class ChargedParticleMagnetic final : public TheoryModel {
public:
    explicit ChargedParticleMagnetic(double q = 1.0, double m = 1.0,
                                     double b = 1.0);

    std::string name() const override;
    std::vector<FieldSpec> fields() const override;
    std::vector<ParameterSpec> parameters() const override;
    std::vector<double> derivative(double t,
                                   const std::vector<double>& state) const override;
    std::vector<Quantity> observables(
        const std::vector<double>& state) const override;
    std::map<std::string, double> invariants(
        const std::vector<double>& state) const override;
    std::vector<TunableParameter> tunables() const override;
    std::shared_ptr<TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override;

private:
    double q_;
    double m_;
    double b_;
};

/*
 * 1+1D scalar wave equation on a periodic grid, read as a string:
 * state (u_0..u_{n-1}, v_0..v_{n-1}); parameters mu (linear density),
 * tension and dx. d2u/dt2 = (tension/mu) d2u/dx2.
 */
class ScalarWave1D final : public TheoryModel {
public:
    explicit ScalarWave1D(std::size_t n = 8, double dx = 0.1, double mu = 1.0,
                          double tension = 1.0);

    std::string name() const override;
    std::vector<FieldSpec> fields() const override;
    std::vector<ParameterSpec> parameters() const override;
    std::vector<double> derivative(double t,
                                   const std::vector<double>& state) const override;
    std::vector<Quantity> observables(
        const std::vector<double>& state) const override;
    std::map<std::string, double> invariants(
        const std::vector<double>& state) const override;

private:
    std::size_t n_;
    double dx_;
    double mu_;
    double tension_;
};

/* ------------------------------------------------------------------ */
/* Theory discovery                                                   */
/* ------------------------------------------------------------------ */

/*
 * A time series of full model states: state[i] is the state at t[i]. The
 * times must be strictly increasing and every state must have the same,
 * non-zero dimension; otherwise discovery reports NODATA.
 */
struct Observation {
    std::vector<double> t;
    std::vector<std::vector<double>> state;
};

/*
 * A ranked hypothesis - never a proof. `verdict` is either "CANDIDATE" or a
 * typed "NODATA:<reason>"; there is deliberately no "PROVED"/"THEOREM" value.
 * `complexity` is the number of fitted parameters (a crude MDL proxy) and
 * `score = rmse + kComplexityPenalty * complexity`. For a NODATA verdict
 * `rmse` is NaN and `score` is +infinity, so it sorts after every candidate.
 */
struct CandidateTheory {
    std::string key;
    std::map<std::string, double> params;
    double rmse = 0.0;
    double complexity = 0.0;
    double score = 0.0;
    std::string verdict;
};

/*
 * Fit every parameterizable registered model to `obs` with a coarse grid over
 * the model's tunables followed by coordinate refinement, then rank by
 * ascending score (ties by key). At most `max_candidates` entries are
 * returned. Models with no tunables are skipped; a model whose state
 * dimension does not match the observation is reported NODATA:fit-failed.
 * An empty, one-point or malformed observation yields NODATA:insufficient-data.
 */
std::vector<CandidateTheory> discover_theories(
    const TheoryRegistry& registry, const Observation& obs,
    std::size_t max_candidates = 8, std::uint32_t refine_steps = 64);

/* ------------------------------------------------------------------ */
/* Gnostic search: assumption-breaking hypotheses                     */
/* ------------------------------------------------------------------ */

/*
 * A field assumption is a statement the caller believes a theory should
 * satisfy, e.g. id "linearity", statement "force is linear in displacement".
 * `is_broken` is filled in on the copies returned inside a GnosticCandidate;
 * the caller's vector is never mutated.
 *
 * Adjudication is behavioural and only for recognised ids:
 *   - "linearity" / "linear-superposition" / "superposition":
 *       the derivative must obey superposition and homogeneity, i.e. it is
 *       compared against the *baseline* linear prediction f(a+b) = f(a)+f(b)
 *       and f(2a) = 2 f(a) at two observed states;
 *   - "conservation" / "energy-conservation" / "invariant-conservation":
 *       every invariant the theory declares must stay within a relative
 *       tolerance along the observed trajectory;
 *   - "time-invariance" / "time-translation":
 *       the derivative at a fixed state must not depend on t;
 *   - "determinism": always satisfied (the models are pure functions).
 * An unrecognised id cannot be adjudicated: the candidate is not rejected,
 * but its verdict becomes "NODATA:assumption-unadjudicated:<id>" rather than
 * "CANDIDATE", so no unverified claim is admitted.
 */

struct Assumption {
    std::string id;
    std::string statement;
    bool is_broken = false;
};

/*
 * One ranked gnostic hypothesis. This is never a discovery claim.
 *
 *   - `aic` = n * ln(rmse^2) + 2 * k with n the number of scalar residuals and
 *     k the number of fitted parameters; +infinity when the fit failed.
 *   - `assumptions` is the caller's field assumptions with `is_broken` set for
 *     this candidate; `violated` lists the broken ids.
 *   - `conserved` lists the invariant names that survived the restricted
 *     proof audit over the observed finite domain.
 *   - `proof_status` is one of "NODATA", "PROVED_RESTRICTED:<domain>" or
 *     "REFUTED". "PROVED_RESTRICTED" only ever means "certified on the finite
 *     observed domain", never a proof of the theory.
 *   - `verdict` is "CANDIDATE" or a typed "NODATA:<reason>". A candidate that
 *     breaks an assumption is still only a CANDIDATE.
 *
 * A candidate whose declared invariants drift beyond tolerance on the
 * observed trajectory is rejected with "NODATA:invariant-violated:<name>".
 * Insufficient or malformed data yields "NODATA:insufficient-data" for every
 * registered theory. The result is ranked by ascending AIC, ties by key, and
 * truncated to `max_candidates`.
 */
struct GnosticCandidate {
    std::string theory_key;
    double rmse = 0.0;
    double complexity = 0.0;
    double aic = 0.0;
    double bic = 0.0;
    std::vector<Assumption> assumptions;
    std::vector<std::string> violated;
    std::vector<std::string> conserved;
    std::string proof_status; /* "NODATA" | "PROVED_RESTRICTED:<domain>" | "REFUTED" */
    std::string verdict;      /* "CANDIDATE" | "NODATA:<reason>" */
};

std::vector<GnosticCandidate> gnostic_search(
    const TheoryRegistry& registry, const Observation& obs,
    const std::vector<Assumption>& field_assumptions,
    std::size_t max_candidates = 8);

/* ------------------------------------------------------------------ */
/* Generated theory space                                             */
/* ------------------------------------------------------------------ */

/*
 * Ontology is DATA, not an enum. A theory may declare any tags it likes -
 * "classical", "quantum", "nonlocal", "dissipative", or something with no
 * name yet. Nothing in the engine branches on the number of paradigms; the
 * `ontology()` hook on TheoryModel simply carries the tags through.
 */

/*
 * A small generative grammar. The generator enumerates polynomial vector
 * fields over the declared field components:
 *   - `field_components` / `field_dimensions` describe the position fields;
 *   - `derivative_order` is 1 (first order) or 2 (q'' = F(q));
 *   - `coefficient_dimensions` is the set of dimensions a coefficient may
 *     have: a monomial is admitted only when target_dim - monomial_dim is in
 *     that set, so dimensional consistency is a real filter, not a label;
 *   - `symmetry_class` is "linear", "quadratic", "cubic" or "mixed" and
 *     selects the allowed total degrees;
 *   - `seed` makes generation fully deterministic.
 */
struct TheoryGrammar {
    std::vector<int> field_components{1};
    std::vector<Dimension> field_dimensions{kLength};
    std::vector<Dimension> coefficient_dimensions{Dimension{0, 0, -2, 0}};
    int derivative_order = 2;
    std::string symmetry_class = "mixed";
    double parameter_lower = 0.1;
    double parameter_upper = 2.0;
    std::size_t max_terms_per_output = 3;
    std::uint64_t seed = 1;
    std::vector<std::string> ontology_tags{"generated"};
};

/*
 * One synthesized theory. `dimensionally_consistent == false` means the
 * grammar could not produce a dimensionally valid term for some output; the
 * model is still returned (for inspection) but must be quarantined, and
 * `nodata_reason` is a typed "NODATA:..." reason.
 */
struct GeneratedTheory {
    std::string key;
    std::uint64_t seed = 0;
    std::size_t index = 0;
    bool dimensionally_consistent = true;
    std::string nodata_reason;
    std::shared_ptr<TheoryModel> model;
};

std::vector<GeneratedTheory> generate_theories(const TheoryGrammar& grammar,
                                              std::size_t count);

/*
 * The verdict lattice. No value ever means "discovered physics":
 *   CANDIDATE / CONSISTENT_UNPROVEN / PROVED_RESTRICTED:<domain> /
 *   REFUTED / QUARANTINED:<reason>
 * plus typed "NODATA:<reason>" when nothing can be checked.
 */
inline constexpr const char* kVerdictConsistentUnproven =
    "CONSISTENT_UNPROVEN";
inline constexpr const char* kVerdictRefuted = "REFUTED";
inline constexpr const char* kVerdictProvedRestricted =
    "PROVED_RESTRICTED";
inline constexpr const char* kVerdictQuarantined = "QUARANTINED";
inline constexpr const char* kVerdictNodata = "NODATA";

/*
 * An archive entry: the assumption ledger, ranking scores and (when the
 * verdict is PROVED_RESTRICTED) a certificate that explicitly names its
 * finite domain and premises. `control_aic` is the best baseline AIC on the
 * same observation, so a generated theory is only novel relative to a
 * matched control, never in a vacuum.
 */
struct GeneratedTheoryRecord {
    std::string candidate_id; /* "cand-...", empty when not admitted */
    std::string theory_key;
    std::uint64_t seed = 0;
    std::size_t index = 0;
    std::vector<std::string> ontology;
    std::string verdict;
    std::string proof_status;
    std::string certificate;
    double rmse = std::numeric_limits<double>::quiet_NaN();
    double aic = std::numeric_limits<double>::infinity();
    double bic = std::numeric_limits<double>::infinity();
    double control_aic = std::numeric_limits<double>::infinity();
    std::vector<Assumption> assumptions;
    std::vector<std::string> violated;
    std::vector<std::string> conserved;
    std::vector<std::string> assumption_delta;
};

struct GenerationReport {
    std::size_t generated = 0;
    std::size_t checked = 0;
    std::size_t refuted = 0;
    std::size_t consistent = 0;
    std::size_t proved_restricted = 0;
    std::size_t quarantined = 0;
    std::size_t nodata = 0;
    std::vector<GeneratedTheoryRecord> records;
};

/*
 * Generate `count` theories, then for each: check dimensional consistency,
 * check well-posedness (it simulates from the observed initial state),
 * measure its invariants, fit it to `obs` and archive the verdict.
 *
 * Novelty is the assumption delta against the baseline: which field
 * assumptions the generated theory breaks that no baseline candidate breaks.
 * Ranking uses AIC (and BIC is reported). A generated theory that passes
 * gets a candidate id and an archive entry carrying its ledger.
 */
GenerationReport gnostic_generate(
    const TheoryRegistry& baseline, const Observation& obs,
    const TheoryGrammar& grammar, std::size_t count,
    const std::vector<Assumption>& field_assumptions = {});

/* ------------------------------------------------------------------ */
/* Simulation                                                         */
/* ------------------------------------------------------------------ */

struct SimulationRequest {
    std::string model;
    std::vector<double> initial_state;
    double t0 = 0.0;
    double t1 = 1.0;
    double h = 1e-3;
};

struct SimulationResult {
    bool ok = false;
    std::string nodata_reason;
    double final_t = 0.0;
    std::vector<Quantity> observables;
    /*
     * Per invariant: |end - start| / max(|start|, 1). A start of exactly zero
     * uses an absolute denominator of one, so a non-zero end is visible.
     */
    std::map<std::string, double> invariant_drift;
};

/*
 * Integrate a registered theory with cyber::science::rk4. On failure `ok` is
 * false, `nodata_reason` is typed ("NODATA:..."), no observables are invented
 * and `final_t` stays at the requested t0.
 */
SimulationResult simulate(const TheoryRegistry& registry,
                          const SimulationRequest& request);

/* ------------------------------------------------------------------ */
/* Invariant verification                                             */
/* ------------------------------------------------------------------ */

/*
 * A candidate-checking result for a theory's claimed conservation laws.
 *
 * `ok` is true only when the integration succeeded AND the theory actually
 * declared at least one invariant with finite drift.  `within_tolerance`
 * means every relative invariant drift is <= `tolerance`.  This is a
 * NUMERICAL check on one trajectory: it is EVIDENCE that the invariants hold
 * on that trajectory, never a proof that the theory is correct.
 *
 * NODATA cases (ok == false, typed reason): invalid tolerance, a failed
 * integration, a theory that claims no invariants, or a non-finite drift.
 */
struct InvariantCheck {
    bool ok = false;
    std::string nodata_reason;
    std::map<std::string, double> drift;
    double max_relative_drift = std::numeric_limits<double>::quiet_NaN();
    bool within_tolerance = false;
};

InvariantCheck check_invariants(const TheoryRegistry& registry,
                                const SimulationRequest& request,
                                double tolerance);

/* ------------------------------------------------------------------ */
/* Plan 25 §11 - assumption ledger for the Gnostic Physics Program    */
/* ------------------------------------------------------------------ */

/*
 * One append-only ledger per project. A row is one candidate whose delta
 * from the baseline assumption set moves *exactly one* assumption (one-bit
 * delta); status changes are new rows referencing the previous row hash.
 *
 * The default status is always Quarantined. No row is promoted without the
 * evidence its status requires:
 *   - ProvedRestricted requires a restricted proof class (never NoData),
 *     a finite domain, premises and a SHA-256 bound certificate, plus an
 *     independent judge (producer != judge) and evidence references;
 *   - ConsistentButUnproven requires either a consistency certificate
 *     (SHA-256) or a controlled fit with a matched control and a recorded
 *     finite delta-AIC/delta-BIC penalty;
 *   - Refuted requires a non-empty witness; a refutation without a witness
 *     is NODATA:witness-missing, never Refuted;
 *   - Quarantined is admissible with no evidence (it is the safe default).
 *
 * Missing fields or evidence return typed RED/NODATA reasons, never a bare
 * pass. Row JSON, candidate id and receipt SHA are deterministic (no wall
 * clock, no locale-dependent number formatting).
 */

enum class AssumptionClass {
    Axiom,
    Dimension,
    Symmetry,
    Conservation,
    Prior,
    Modelling
};

const char* assumption_class_name(AssumptionClass c) noexcept;
bool assumption_class_from_name(std::string_view name,
                                AssumptionClass* out) noexcept;

enum class AssumptionStatus {
    Quarantined,
    ConsistentButUnproven,
    ProvedRestricted,
    Refuted
};

const char* assumption_status_name(AssumptionStatus s) noexcept;
bool assumption_status_from_name(std::string_view name,
                                 AssumptionStatus* out) noexcept;
int assumption_status_rank(AssumptionStatus s) noexcept;
AssumptionStatus assumption_status_meet(AssumptionStatus a,
                                        AssumptionStatus b) noexcept;
bool assumption_status_transition_allowed(AssumptionStatus from,
                                          AssumptionStatus to) noexcept;

/* Exactly one bit set over the baseline assumption set. `bit_index` names
 * the moved assumption and `bit_value` is its new bit (must be true for a
 * generated single-assumption change). */
struct OneBitDelta {
    std::string vector;       /* bitset string: '0'/'1' over A */
    std::size_t bit_index = 0;
    bool bit_value = true;
};

struct DeltaValidation {
    bool ok = false;
    std::size_t ones = 0;
    std::size_t bit_index = 0;
    bool bit_value = false;
    std::string reason;
};

/* Deterministic one-bit delta validation. Every bit must be '0'/'1' and
 * exactly one bit must be set; violation is typed
 * RED:CW_A25_MULTI_ASSUMPTION_LEAP:<detail>. */
DeltaValidation validate_delta_vector(std::string_view delta_vector);
DeltaValidation validate_one_bit_delta(const OneBitDelta& delta);
OneBitDelta make_one_bit_delta(std::size_t width, std::size_t changed_index);

/* AIC/BIC from RMSE: AIC = n*ln(rmse^2) + 2k, BIC = n*ln(rmse^2) +
 * k*ln(n). Non-finite inputs (NaN/inf) or invalid counts return ok=false
 * with a typed NODATA:aic-* reason; never NaN/inf as a silent number. */
struct InformationCriteria {
    bool ok = false;
    double aic = std::numeric_limits<double>::quiet_NaN();
    double bic = std::numeric_limits<double>::quiet_NaN();
    std::string reason;
};

InformationCriteria compute_aic_bic(double rmse, double n, double k) noexcept;

struct AssumptionLedgerRow {
    /* Content-hash row address, assigned deterministically on append. */
    std::string candidate_id;
    /* Schema fields (§11.1). */
    std::string field;
    std::string assumption_id;
    std::string statement;
    std::string source_anchor;
    AssumptionClass assumption_class = AssumptionClass::Axiom;
    OneBitDelta delta;
    std::string claim;
    std::string refutes_if;

    /* Consistency evidence. */
    bool consistency_checked = false;
    std::string consistency_certificate_sha256;

    /* Controlled fit evidence. `aic`/`bic` are filled from rmse/n/k by
     * compute_aic_bic on append (and validated on replay). */
    struct FitEvidence {
        bool recorded = false;
        bool control_recorded = false;
        std::string control;
        double rmse = std::numeric_limits<double>::quiet_NaN();
        double n = 0.0;
        double k = 0.0;
        double aic = std::numeric_limits<double>::quiet_NaN();
        double bic = std::numeric_limits<double>::quiet_NaN();
        bool has_delta_aic = false;
        bool has_delta_bic = false;
        double delta_aic = 0.0;
        double delta_bic = 0.0;
    };
    FitEvidence fit;

    /* Restricted proof evidence (§11.2 rule 3). */
    cyber::proof::ProofClass proof_class = cyber::proof::ProofClass::NoData;
    std::string proof_domain;
    std::string proof_premises;
    std::string certificate_sha256;
    std::vector<std::string> evidence;

    /* Quarantine is the default for every newly admitted row. */
    AssumptionStatus status = AssumptionStatus::Quarantined;

    /* Refuted rows keep their witness; missing witness is NODATA. */
    std::string witness;

    /* Lifecycle: retirement keeps the row in the ledger quarantined;
     * reopening requires an explicit non-empty condition. */
    bool retired = false;
    std::string retire_reason;
    std::string reopen_condition;
    bool reopened = false;

    /* Producer/judge separation. */
    std::string producer_plane;
    std::string judge_plane;
    std::string producer_sha256;
    std::string judge_sha256;

    /* Append-only chain fields assigned by the ledger. */
    std::string prev_row;
    std::uint64_t sequence = 0;
    std::string prev_ledger_sha256;
    std::string receipt_sha256;
};

struct AssumptionValidation {
    bool ok = false;
    std::string reason;
};

/* Structural + epistemic validation. Typed RED/NODATA reason on failure. */
AssumptionValidation validate_assumption_row(const AssumptionLedgerRow& row);

/* Strongest status the row's evidence supports; unsupported claims are
 * quarantined by enforce_quarantine_default (never promoted). */
AssumptionStatus strongest_supported_status(
    const AssumptionLedgerRow& row) noexcept;
AssumptionStatus enforce_quarantine_default(
    AssumptionLedgerRow& row) noexcept;

/* Deterministic canonical JSON (including all row fields) and derived
 * content address / chained receipt SHA-256 (cyber::core::sha256_hex). */
std::string assumption_row_json(const AssumptionLedgerRow& row);
std::string assumption_row_candidate_id(const AssumptionLedgerRow& row);
std::string assumption_row_receipt_sha256(const AssumptionLedgerRow& row);

struct LedgerAppendResult {
    bool ok = false;
    std::size_t sequence = 0;
    std::string candidate_id;
    std::string receipt_sha256;
    std::string reason;
};

struct AssumptionChainVerification {
    bool ok = false;
    std::size_t rows = 0;
    std::size_t broken_at = 0; /* 0-based index of first break */
    std::string reason;
};

AssumptionChainVerification verify_assumption_chain(
    const std::vector<AssumptionLedgerRow>& rows);

class AssumptionLedger {
public:
    AssumptionLedger() = default;

    /* Validates, assigns sequence/chain fields, and appends. A rejected row
     * never mutates the ledger. */
    LedgerAppendResult append(AssumptionLedgerRow row);

    /* Retire a previous row: appends a quarantined retired row linked to
     * `receipt_sha256` with a non-empty reason. */
    LedgerAppendResult retire(std::string_view receipt_sha256,
                              std::string reason);

    /* Reopen a prior row with an explicit non-empty condition. Appends a
     * fresh row in the quarantine default linked to the prior receipt. */
    LedgerAppendResult reopen(std::string_view receipt_sha256,
                              std::string condition);

    const std::vector<AssumptionLedgerRow>& rows() const noexcept {
        return rows_;
    }
    std::size_t size() const noexcept { return rows_.size(); }
    std::string head_receipt_sha256() const;
    std::optional<AssumptionLedgerRow> find_by_receipt(
        std::string_view receipt_sha256) const;
    AssumptionChainVerification verify() const;

private:
    LedgerAppendResult append_internal(AssumptionLedgerRow row,
                                       bool allow_reopen_from_terminal);
    std::vector<AssumptionLedgerRow> rows_;
};

} // namespace cyber::physics
