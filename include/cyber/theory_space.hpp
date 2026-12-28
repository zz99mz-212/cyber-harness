#pragma once

/*
 * cyber::theory - a representation and deterministic search engine for
 * physical/mathematical theories.
 *
 * This is *not* a truth machine. A theory here is an axiom set plus
 * observables and constants; it is always a MODEL. Nothing in this module
 * proves a physical theory, and no identity is called proven: identities are
 * checked numerically on a finite deterministic sample and, where the form is
 * polynomial, also by canonical structural equality.
 *
 * Contents:
 *   - a small expression algebra (eval / to_string / canonical / derivative);
 *   - axioms of several kinds, including `Unknown` (the space is deliberately
 *     open: unknown physics is allowed, but must declare parameters and a
 *     domain in its statement);
 *   - consistency checking over a deterministic parameter grid;
 *   - prediction derivation from axiom relations and chi-square falsification;
 *   - deterministic combinatorial enumeration and Pareto ranking.
 *
 * Honesty rules:
 *   - every relation is `relation == 0`; a value outside tolerance is a
 *     violation, never silently rounded away;
 *   - a non-finite evaluation (unresolved symbol, formal operator) is a
 *     violation, not a pass;
 *   - `NODATA:insufficient-data` is encoded in `Fit` as `dof == 0`,
 *     `chi2 == +infinity`, `p_value == NaN`;
 *   - every theory is labelled MODEL (see `theory_label`).
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace cyber::theory {

/* ------------------------------------------------------------------ */
/* Expression algebra                                                 */
/* ------------------------------------------------------------------ */

/*
 * Nodes:
 *   Number         leaf value
 *   Symbol         leaf name, resolved through the environment
 *   Add, Mul       n-ary commutative
 *   Pow            args = {base, exponent}
 *   Sin, Cos, Exp  unary
 *   Differential   formal d/d<symbol>(args[0]); symbol holds the variable
 *   Integral       formal integral of args[0] over <symbol>
 *   Commutator     args = {A, B} = A B - B A (formal)
 *   Count          sentinel, never constructed by this module
 *
 * `eval` has numeric semantics for Number/Symbol/Add/Mul/Pow/Sin/Cos/Exp and
 * for the formal operators when they reduce: Differential differentiates
 * symbolically then evaluates, Integral integrates symbolically then
 * evaluates (a non-elementary integrand has no value here), Commutator is
 * A*B - B*A in the scalar environment.  A well-formed expression therefore
 * never yields NaN on the supported forms.  When a reduction is impossible
 * (malformed arity, unresolved symbol, no closed form) `eval` returns NaN and
 * `eval_typed` returns a typed NODATA reason instead.
 */
struct Expr {
    enum class Kind {
        Number,
        Symbol,
        Add,
        Mul,
        Pow,
        Sin,
        Cos,
        Exp,
        Differential,
        Integral,
        Commutator,
        Count
    };

    Kind             kind = Kind::Number;
    double           number = 0.0;
    std::string      symbol;
    std::vector<Expr> args;
};

double      eval(const Expr& e, const std::map<std::string, double>& env);
std::string to_string(const Expr& e);

/*
 * Typed evaluation.  `has_value` is true exactly when `value` is a finite
 * number; otherwise `nodata` is a closed-vocabulary reason starting with
 * "NODATA:":
 *   - "NODATA:unresolved-symbol:<name>"  a symbol is absent from `env`;
 *   - "NODATA:malformed-arity"           a node has the wrong number of args
 *                                        or lacks its operator symbol;
 *   - "NODATA:no-closed-form-integral"   the integrand has no antiderivative
 *                                        in this algebra;
 *   - "NODATA:formal-operator"           a formal operator with no numeric
 *                                        reduction (Count);
 *   - "NODATA:non-finite"                the result overflowed / is not finite.
 * A malformed expression is NODATA, never a silent NaN.  This is the typed
 * companion to eval(), whose raw double contract is unchanged.
 */
struct EvalResult {
    bool        has_value = false;
    double      value = 0.0;
    std::string nodata;
};
EvalResult eval_typed(const Expr& e, const std::map<std::string, double>& env);

/*
 * Structural normal form:
 *   - constant folding at every node;
 *   - Add/Mul flattened, numeric terms folded, zeros/ones removed, remaining
 *     arguments sorted by their normal-form string;
 *   - Pow(x, 1) -> x, Pow(x, 0) -> 1;
 *   - sin(0) -> 0, cos(0) -> 1, exp(0) -> 1;
 *   - Commutator(A, B) is antisymmetrised: if A > B lexicographically it is
 *     rewritten as -Commutator(B, A).
 * canonical(e) is idempotent. Two expressions are structurally equal iff
 * their canonical strings are equal.
 */
Expr canonical(const Expr& e);

/*
 * Symbolic derivative with respect to `var`, returned in canonical form.
 * Supported: Number, Symbol, Add, Mul (product rule), Pow (power rule for a
 * constant exponent, or for an exponent independent of `var`; a general
 * variable exponent would need ln and is returned as a formal Differential),
 * Sin, Cos, Exp, Differential (mixed/second derivative), Integral (the
 * fundamental theorem when the variable matches, Leibniz otherwise) and
 * Commutator (the derivation rule).
 */
Expr derivative(const Expr& e, const std::string& var);

/* True iff `var` occurs anywhere in `e`. */
bool contains_symbol(const Expr& e, const std::string& var);

/* ------------------------------------------------------------------ */
/* Axioms and theories                                                */
/* ------------------------------------------------------------------ */

enum class AxiomKind {
    Symmetry,
    Conservation,
    Dynamics,
    Geometry,
    Information,
    Unknown,
    Count
};

const char* axiom_kind_name(AxiomKind kind) noexcept;

/*
 * An axiom is `relation == 0`.
 *
 * `parameters` names the free symbols the axiom is allowed to range over.
 * An `Unknown` axiom is permitted (the theory space is open) but must declare
 * at least one parameter and a non-empty statement; the statement is the
 * domain declaration and the parameters are the domain coordinates. The
 * consistency checker samples the deterministic grid described at `check`.
 */
struct Axiom {
    std::string              id;
    std::string              statement;
    AxiomKind                kind = AxiomKind::Count;
    Expr                     relation;
    std::vector<std::string> parameters;
};

struct Theory {
    std::string                     name;
    std::vector<Axiom>              axioms;
    std::vector<std::string>        observables;
    std::map<std::string, double>    constants;
};

/*
 * Every theory is a MODEL, never "true". An axiom of kind Unknown makes the
 * label "MODEL:unknown-axioms"; otherwise it is "MODEL".
 */
std::string theory_label(const Theory& t);

/*
 * SHA-256 hex receipt of the canonical axiom set (sorted per-axiom
 * signatures). Independent of axiom order and of the theory name; used for
 * deduplication.
 */
std::string theory_sha(const Theory& t);

/* ------------------------------------------------------------------ */
/* Consistency                                                        */
/* ------------------------------------------------------------------ */

struct Consistency {
    bool                     ok = false;
    std::vector<std::string> violations;
    std::string              sha; /* theory_sha of the checked axiom set */
};

/*
 * Evaluate every axiom relation on a deterministic environment grid.
 *
 * Environment construction:
 *   - start from `t.constants`, overlaid by `env`;
 *   - the free coordinates are the union of axiom `parameters` that are not
 *     already fixed by `env` or `t.constants`;
 *   - each free coordinate takes the values {-1, -0.5, 0, 0.5, 1} in
 *     lexicographic product order (5^k points), truncated to 256 points; the
 *     caller-supplied environment is also always included as point 0.
 *
 * A relation is a violation when it is non-finite or |value| > tol. An
 * Unknown axiom with no parameters or an empty statement is a violation.
 * `ok` is true iff there are no violations. This is a finite sample, not a
 * proof of consistency.
 */
Consistency check(const Theory& t,
                  const std::map<std::string, double>& env,
                  double tol = 1e-9);

/* ------------------------------------------------------------------ */
/* Prediction and falsification                                       */
/* ------------------------------------------------------------------ */

struct Prediction {
    std::string observable;
    double      value = 0.0;
    double      uncertainty = 0.0;
};

/*
 * Derive observable values from the axiom relations.
 *
 * For each requested observable O, the first axiom (in theory order) whose
 * relation mentions O is used as the implicit equation r(O) = 0, with all
 * other symbols taken from t.constants overlaid by `env`. r is assumed affine
 * in O: with r0 = r(0), r1 = r(1), r2 = r(2), the solution is O = -r0/(r1-r0)
 * and it is accepted only if r2 agrees with 2 r1 - r0 within 1e-7 relative.
 * The uncertainty is tol/|slope| with tol = 1e-9.
 *
 * NODATA is encoded per prediction as value = NaN, uncertainty = +infinity
 * (no axiom mentions O, r is not affine in O, or the slope vanishes).
 */
std::vector<Prediction> derive(const Theory& t,
                               const std::vector<std::string>& observables,
                               const std::map<std::string, double>& env);

struct Fit {
    double chi2 = 0.0;
    int    dof = 0;
    double p_value = 0.0;
};

/*
 * Chi-square fit of `model` predictions against `data` pairs
 * {measured_value, measurement_sigma}, matched by index.
 *
 *   residual_i = (model_i.value - data_i[0]) / sigma_i
 *   sigma_i^2  = model_i.uncertainty^2 + data_i[1]^2
 *                + (constant "sigma:<observable>")^2, when declared
 *   chi2       = sum residual_i^2
 *   dof        = number of matched residuals (no parameter is fitted here)
 *   p_value    = upper regularised incomplete gamma Q(dof/2, chi2/2)
 *
 * The p-value uses the standard series/continued-fraction evaluation of the
 * incomplete gamma function (relative accuracy near machine precision for
 * moderate dof).
 *
 * NODATA:insufficient-data is encoded as chi2 = +infinity, dof = 0,
 * p_value = NaN (no matched points, a non-finite prediction, or a zero total
 * uncertainty). The p-value is a tail probability, not a proof or a
 * discovery; a large p simply means the data are not surprising under the
 * model.
 */
Fit falsify(const Theory& t,
            const std::vector<Prediction>& model,
            const std::vector<std::array<double, 2>>& data);

/*
 * Exact (i128, i128) checksum of the residuals of `t`'s predictions against
 * `data`, computed with `workers` threads.
 *
 * Work is partitioned into a FIXED 64-chunk layout of the matched residuals.
 * Each chunk accumulates a signed residual sum and a residual sum of squares
 * as exact 128-bit integers (residuals quantized to 2^-20 units); the total is
 * the fixed-order sum over chunks.  Integer addition is exact and associative,
 * so the returned "i128:<hex>:i128:<hex>" string is bit-identical for every
 * worker count W = 1, 2, 4, 8, ...  Returns "" (typed absence) when there is
 * nothing matched to checksum.  This is a reproducibility digest, not a
 * statistical test.
 */
std::string exact_fit_checksum(
    const Theory& t, const std::vector<std::array<double, 2>>& data,
    std::uint32_t workers = 1);

/* ------------------------------------------------------------------ */
/* Search                                                             */
/* ------------------------------------------------------------------ */

struct SearchConfig {
    std::size_t max_theories = 64;
    std::uint64_t seed = 0;
    std::size_t max_axioms = 6;
};

/*
 * Deterministic enumeration of axiom subsets of size 1 .. max_axioms.
 * `seed == 0` keeps pool order; otherwise the pool is permuted by a
 * splitmix64 sort key, so the same seed always gives the same order.
 * Subsets are visited in lexicographic combination order over that order.
 * Each candidate is checked with `check` over an empty caller environment and
 * skipped if inconsistent. Candidates are deduplicated by `theory_sha` and
 * enumeration stops at `max_theories` accepted theories.
 */
std::vector<Theory> enumerate_theories(const std::vector<Axiom>& pool,
                                       SearchConfig config);

/* A theory together with its fit and ranking metadata. */
struct RankedTheory {
    Theory      theory;
    Fit         fit;
    double      chi2_per_dof = 0.0; /* +infinity when NODATA */
    std::size_t complexity = 0;     /* axiom count */
    std::string sha;
    std::string label;             /* MODEL / MODEL:unknown-axioms */
    bool        no_data = true;
};

/*
 * Fit every theory (derive its observables with its constants, then falsify
 * against `data`) and rank them:
 *   1. Pareto layers on (chi2/dof, complexity): layer 0 is the non-dominated
 *      front, layer 1 the front of the remainder, and so on;
 *   2. within a layer, ascending chi2/dof, then complexity, then sha.
 * NODATA theories sort after every fitted theory. The order is total and
 * deterministic. A ranking is a preference, not evidence of truth.
 */
std::vector<RankedTheory> rank_theories_detailed(
    const std::vector<Theory>& theories,
    const std::vector<std::array<double, 2>>& data);

/* The same ranking, projected to the theories only. */
std::vector<Theory> rank_theories(
    const std::vector<Theory>& theories,
    const std::vector<std::array<double, 2>>& data);

} // namespace cyber::theory
