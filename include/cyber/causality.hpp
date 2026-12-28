#pragma once

/*
 * cyber::causal - structural causality as a first-class layer.
 *
 * Causality is a dimensional structure (a light cone is the set of events an
 * event can influence - see plans/recon/DIMENSIONALITY.md §2.4), and the
 * physics/math engines need it as more than a metaphor. This module supplies
 * the inference core:
 *
 *   - structural causal models (SCM) over a DAG: nodes are deterministic
 *     functions of their parents plus exogenous inputs;
 *   - graph theory: topological order, parents/ancestors/descendants,
 *     d-separation for sets X _||_ Y | Z, and backdoor adjustment sets;
 *   - counterfactuals: abduction (infer the exogenous noise from an
 *     observation), action (do) and prediction;
 *   - dynamical causality from a derivative function: the influence graph is
 *     the finite-difference Jacobian thresholded at a tolerance, and a
 *     light-cone check flags a dependency faster than a declared maximum
 *     signal speed as a typed RED;
 *   - time-series causality: Granger causality from a vector autoregression
 *     (reusing cyber::science::lu_solve) with an F-test p-value, and transfer
 *     entropy with a histogram estimator and a documented bias correction.
 *
 * Design rules:
 *   - deterministic: identical inputs give identical outputs (lexicographic
 *     tie-breaking everywhere, no iteration over unordered containers);
 *   - identifiability is not assumed: a backdoor set that cannot be found is
 *     NODATA:unidentifiable, never an empty set standing in for "no
 *     confounders";
 *   - correlation is not causation: Granger causality and transfer entropy
 *     are *predictive* tests. They report a direction on the series that was
 *     supplied, never a causal discovery claim.
 *
 * The mathematical core draws on sum-product belief propagation (recon R33,
 * D-13) for the graphical-model view and on Sinkhorn-style iterative
 * normalisation (R33, D-09) only in spirit: the graph primitives here are the
 * exact d-separation and adjustment machinery, not a loopy approximation.
 */

#include "cyber/macro_graph.hpp"
#include "cyber/science.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::causal {

/* ------------------------------------------------------------------ */
/* NODATA                                                             */
/* ------------------------------------------------------------------ */

enum class NoData : std::uint8_t {
    None = 0,
    InvalidInput,
    NotADag,
    UnknownNode,
    DuplicateNode,
    Cycle,
    Unidentifiable,
    Singular,
    InsufficientData,
    NonFinite,
    DimensionMismatch,
};

const char* to_string(NoData code) noexcept;

/* "NODATA:<code>" with an optional ":<detail>" suffix. */
std::string nodata_reason(NoData code, const std::string& detail = {});

/* ------------------------------------------------------------------ */
/* Structural causal model                                            */
/* ------------------------------------------------------------------ */

/*
 * One node of an SCM. `fn` receives the current environment (the values of
 * the node's parents plus every exogenous variable supplied by the caller)
 * and returns the node's value. A node with no parents is an exogenous
 * source: it normally reads its own id out of the environment.
 */
struct ScmNode {
    std::string id;
    std::function<double(const std::map<std::string, double>&)> fn;
};

/*
 * A structural causal model over a DAG. Nodes keep insertion order; edges
 * are stored as integer indices into that order. `add_edge` refuses an edge
 * that would close a cycle, so a constructed Scm is always a DAG (the
 * `is_valid_dag` check is kept as defence in depth and for callers that
 * rebuild a model by other means).
 *
 * Evaluation is the observational distribution for one exogenous setting:
 * environment = exo, then every node is evaluated in topological order and
 * written back. `do_intervene` is the truncated-factorisation intervention:
 * the intervened node is clamped to `value` and its incoming edges are
 * ignored, while every other mechanism is unchanged. do(x) is NOT
 * conditioning on x; the difference is exactly what confounders exploit.
 */
class Scm {
public:
    bool add_node(std::string id,
                  std::function<double(const std::map<std::string, double>&)> fn);

    /*
     * Adds parent -> child. Returns false with a reason in `err` (when
     * non-null) for an unknown node, a self-loop or an edge that would create
     * a cycle. A duplicate edge is a no-op that returns true.
     */
    bool add_edge(const std::string& parent, const std::string& child,
                  std::string* err = nullptr);

    bool has_node(const std::string& id) const;
    std::size_t node_count() const;
    std::vector<std::string> node_ids() const;

    /* Empty when the graph is not a DAG (it always is for add_edge-built ones). */
    bool is_valid_dag(std::string* err = nullptr) const;

    /* Deterministic (lexicographic among ready nodes); empty on a cycle. */
    std::vector<std::string> topological_order(std::string* err = nullptr) const;

    std::vector<std::string> parents(const std::string& id) const;
    std::vector<std::string> ancestors(const std::string& id) const;
    std::vector<std::string> descendants(const std::string& id) const;

    /* Empty map when the graph is cyclic or an exogenous value is missing. */
    std::map<std::string, double> evaluate(
        const std::map<std::string, double>& exo) const;

    /* Truncated factorisation: clamp `var` to `value`, cut its incoming edges. */
    std::map<std::string, double> do_intervene(
        const std::map<std::string, double>& exo, const std::string& var,
        double value) const;

    /*
     * True iff every path between X and Y is blocked by Z, by the
     * moralisation criterion on the ancestral subgraph of X u Y u Z:
     * keep the ancestors, marry co-parents, delete Z, test connectivity.
     * Unknown node ids set `err` and return false.
     */
    bool d_separated(const std::vector<std::string>& x,
                     const std::vector<std::string>& y,
                     const std::vector<std::string>& z,
                     std::string* err = nullptr) const;

    /*
     * A minimal-cardinality valid backdoor adjustment set for the total
     * effect of `treatment` on `outcome`, or NODATA:unidentifiable.
     *
     * Z is valid iff no member is a descendant of the treatment and Z
     * d-separates treatment from outcome after the treatment's outgoing
     * edges are removed. The empty set is returned (identifiable == true)
     * when there is nothing to adjust for. Subsets are enumerated by
     * increasing cardinality while the candidate pool is at most
     * `max_enumeration` (capped at 20); above that a documented greedy
     * fallback is used and may report NODATA.
     */
    struct Backdoor {
        bool identifiable = false;
        std::vector<std::string> adjustment_set;
        NoData code = NoData::None;
        std::string nodata_reason;
    };

    Backdoor backdoor_adjustment_set(const std::string& treatment,
                                     const std::string& outcome,
                                     std::size_t max_enumeration = 16) const;

    /*
     * Counterfactual query: given a fully observed world, what would `var`
     * be if it had been set to `value`?
     *
     *   abduction  u_v = obs[v] - f_v(parents_obs)   for every node v
     *   action     var := value (incoming edges cut)
     *   prediction recompute descendants as f_v(parents_new) + u_v
     *
     * EXACT for additive-noise SCMs, which includes every linear-Gaussian
     * SCM (then u_v is the Gaussian error term). For a general nonlinear SCM
     * this is the additive-noise projection: the residual is the standard
     * numerical abduction and is only an approximation when the noise does
     * not enter additively (a documented limitation, not a hidden one).
     */
    struct Counterfactual {
        bool ok = false;
        NoData code = NoData::None;
        std::string nodata_reason;
        std::map<std::string, double> noise; /* abducted u_v */
        std::map<std::string, double> world; /* counterfactual values */
    };

    Counterfactual counterfactual(
        const std::map<std::string, double>& observation, const std::string& var,
        double value) const;

private:
    std::vector<ScmNode> nodes_;
    std::map<std::string, std::size_t> index_;
    std::vector<std::vector<std::size_t>> parents_;
    std::vector<std::vector<std::size_t>> children_;

    std::vector<std::string> names(const std::vector<std::size_t>& idx) const;
    bool d_separated_impl(const std::vector<std::size_t>& x,
                          const std::vector<std::size_t>& y,
                          const std::vector<std::size_t>& z,
                          bool cut_outgoing_of_x) const;
    bool reaches_cycle(std::size_t from, std::size_t to) const;
};

/* ------------------------------------------------------------------ */
/* Dynamical causality                                                */
/* ------------------------------------------------------------------ */

/*
 * The influence graph of a vector field at a state: J_ij = df_i/dx_j by
 * central differences with step h (h = step * (1 + |x_j|) so the estimate is
 * scale-aware), and an edge j -> i iff |J_ij| > tol. `parents_of[i]` lists the
 * sources that influence component i, sorted ascending.
 */
using Derivative = std::function<science::Vec(const science::Vec&)>;

struct InfluenceGraph {
    bool ok = false;
    NoData code = NoData::None;
    std::string nodata_reason;
    std::size_t n = 0;
    double step = 0.0;
    double tol = 0.0;
    science::Vec jacobian; /* row-major n x n: jacobian[i*n + j] = J_ij */
    std::vector<std::pair<std::size_t, std::size_t>> edges; /* (source j, target i) */
    std::vector<std::vector<std::size_t>> parents_of;       /* parents_of[i] */
};

InfluenceGraph influence_graph(const Derivative& derivative,
                               const science::Vec& state, double step = 1e-6,
                               double tol = 1e-8);

/*
 * Light-cone check. `positions[c]` is the spatial coordinate of state
 * component c (components at the same site share a coordinate). A dependency
 * j -> i is causal only if |pos_i - pos_j| <= max_signal_speed * dt; anything
 * larger is a superluminal dependency and is reported as a typed RED
 * ("RED:causality-violation"), never a crash and never a silent pass. A
 * dependency that stays inside the cone yields "CONSISTENT-WITHIN-CONE"
 * (evidence, not a proof that the model is causal).
 */
struct LightConeReport {
    bool ok = false;
    bool violation = false;
    NoData code = NoData::None;
    std::string nodata_reason;
    std::string verdict; /* "RED:causality-violation" | "CONSISTENT-WITHIN-CONE" */
    double max_speed = 0.0;
    double dt = 0.0;
    double max_range = 0.0;
    double worst_excess = 0.0;
    std::size_t checked_edges = 0;
    std::vector<std::pair<std::size_t, std::size_t>> violating_edges; /* (j, i) */
};

LightConeReport check_light_cone(const InfluenceGraph& influence,
                                 const science::Vec& positions,
                                 double max_signal_speed, double dt);

/* ------------------------------------------------------------------ */
/* Time-series causality                                              */
/* ------------------------------------------------------------------ */

struct GrangerResult {
    bool ok = false;
    NoData code = NoData::None;
    std::string nodata_reason;
    std::size_t cause = 0;
    std::size_t effect = 0;
    std::size_t lag = 0;
    std::size_t nobs = 0;
    double rss_restricted = 0.0;
    double rss_unrestricted = 0.0;
    double f_stat = 0.0;
    double p_value = 1.0;
    bool detected = false; /* p_value < alpha */
};

/*
 * Granger causality of `cause` on `effect` in a VAR(`lag`) with an intercept,
 * estimated by OLS through cyber::science::lu_solve. The unrestricted model
 * regresses effect_t on all variables' lags; the restricted model drops the
 * `lag` lags of `cause`. Then
 *   F = ((RSS_r - RSS_u) / lag) / (RSS_u / (nobs - k_u))
 * with an F(lag, nobs - k_u) p-value from the regularized incomplete beta.
 *
 * PREDICTIVE, not causal: a significant F says the past of `cause` improves
 * the forecast of `effect`. It is reported as such.
 *
 * NODATA: fewer than lag + k_u + 1 observations, a singular normal matrix, a
 * non-finite series, or a malformed input.
 */
GrangerResult granger_cause(const std::vector<science::Vec>& series,
                            std::size_t cause, std::size_t effect,
                            std::size_t lag = 1, double alpha = 0.05);

/*
 * Transfer entropy TE(X -> Y) with a histogram estimator:
 *   TE = sum p(y_t, y_{t-l}, x_{t-l}) log2 [ p(y_t|y_{t-l},x_{t-l})
 *                                            / p(y_t|y_{t-l}) ]
 * (Schreiber). Each series is discretised into `bins` equal-width bins over
 * its own [min, max]. The plug-in estimator is biased upward at finite N; we
 * report the Miller-Madow correction applied to the two conditional
 * entropies,
 *   TE_MM = TE_plugin + [ (m_AB - m_B) - (m_ABC - m_BC) ] / (2 N),
 * where m_S is the number of occupied cells of the joint histogram S. The
 * correction can be negative; `te_bits` is the corrected value.
 *
 * PREDICTIVE, not causal. NODATA on a length mismatch, fewer than lag + 2
 * samples, bins < 2 or lag == 0.
 */
struct TransferEntropy {
    bool ok = false;
    NoData code = NoData::None;
    std::string nodata_reason;
    double te_bits = 0.0;            /* Miller-Madow corrected */
    double te_plugin = 0.0;          /* raw plug-in */
    double bias_correction = 0.0;    /* te_bits - te_plugin */
    std::size_t samples = 0;
    std::size_t bins = 0;
    std::size_t lag = 0;
};

TransferEntropy transfer_entropy(const science::Vec& source,
                                 const science::Vec& target,
                                 std::size_t bins = 3, std::size_t lag = 1);

/* ------------------------------------------------------------------ */
/* U04 - exact-rational Pearl do-calculus (Plan 30 §6.4)              */
/* ------------------------------------------------------------------ */

/*
 * Folded from Paneah's `do_calculus.h` semantics: a deterministic,
 * evidence-typed causal layer over a declared graph, with
 *
 *   - exact rational arithmetic (zero float, so no double rounding),
 *   - a closed set of 15 machine refusal codes,
 *   - backdoor / front-door / instrumental-variable identification with
 *     enumerated adjustment sets,
 *   - graph mutilation for do(X = x), refusing NON_MANIPULABLE variables,
 *   - structural counterfactuals in exact arithmetic, only when every
 *     mechanism and observation is declared,
 *   - a MAG-based failure attribution that separates a root changed symbol
 *     from downstream failing probes and emits steering directives.
 *
 * Hard rules: identification answers "is it identified?", never "how large
 * is it?" (no numeric effect is emitted from identification); a latent
 * confounder must be declared, never invented; do() is a graph operator, not
 * a claim that a variable was physically manipulable; no RNG, no clock, no
 * floating-point confidence.
 */

enum class CausalRefusal : std::uint8_t {
    Ok = 0,
    VariableIllDefined,
    GraphCycle,
    EdgeUndefined,
    LatentConfounderUndeclared,
    CausalModelUnidentified,
    AssumptionMissing,
    CausalClaimUnsupported,
    CounterfactualUngrounded,
    NonManipulable,
    IllPosedEstimand,
    InstrumentInvalid,
    MediationCrossWorldUnsupported,
    PrecisionUnsupported,
    RecordUnavailable,
    ModelUndefined,
};

const char* to_string(CausalRefusal code) noexcept;

/* The closed refusal vocabulary (Ok excluded): exactly 15 machine codes. */
inline constexpr std::size_t kCausalRefusalCodeCount = 15;
const std::array<CausalRefusal, kCausalRefusalCodeCount>& causal_refusal_codes();

/* Exact rational: int64 numerator / positive int64 denominator, always
 * reduced. Arithmetic is done in 128-bit and returns nullopt rather than
 * rounding when the exact result leaves the int64 range. */
struct ExactRational {
    std::int64_t num{0};
    std::int64_t den{1};

    static ExactRational make(std::int64_t num, std::int64_t den);
    bool valid() const noexcept { return den > 0; }
};

bool operator==(const ExactRational& a, const ExactRational& b) noexcept;
bool operator!=(const ExactRational& a, const ExactRational& b) noexcept;
bool operator<(const ExactRational& a, const ExactRational& b) noexcept;
std::string to_string(const ExactRational& value);

std::optional<ExactRational> rat_add(const ExactRational& a, const ExactRational& b);
std::optional<ExactRational> rat_sub(const ExactRational& a, const ExactRational& b);
std::optional<ExactRational> rat_mul(const ExactRational& a, const ExactRational& b);
std::optional<ExactRational> rat_div(const ExactRational& a, const ExactRational& b);

enum class CausalNodeKind : std::uint8_t { Observed = 0, Latent = 1, Selection = 2 };
enum class CausalEdgeKind : std::uint8_t { Directed = 0, Bidirected = 1, Selection = 2 };

const char* to_string(CausalNodeKind kind) noexcept;
const char* to_string(CausalEdgeKind kind) noexcept;

struct CausalVariable {
    std::string id;
    CausalNodeKind kind{CausalNodeKind::Observed};
    bool manipulable{true};
    std::string manipulation_note; /* required reason when manipulable is false */
};

struct CausalEdge {
    std::string from;
    std::string to;
    CausalEdgeKind kind{CausalEdgeKind::Directed};
    ExactRational coefficient{1, 1};
};

/*
 * A declared causal graph. Directed edges are `from -> to`; Bidirected edges
 * are a latent common cause between two observed variables; Selection edges
 * mark a selection mechanism.
 *
 * Latent structure must be DECLARED: every latent node, and every bidirected
 * edge key "A<->B", has to be named through declare_latent(). Validation
 * refuses undeclared latent confounding with LATENT_CONFOUNDER_UNDECLARED -
 * it is never invented to make a claim fail or succeed.
 */
class CausalGraph {
public:
    bool add_variable(CausalVariable variable, std::string* err = nullptr);
    bool add_edge(CausalEdge edge, std::string* err = nullptr);
    bool declare_latent(std::string id);
    bool is_latent_declared(std::string_view id) const;

    const CausalVariable* variable(std::string_view id) const;
    std::vector<std::string> variable_ids() const;   /* declaration order */
    std::vector<std::string> observed_ids() const;   /* sorted */
    std::vector<CausalEdge> edges() const { return edges_; }
    std::size_t edge_count() const noexcept { return edges_.size(); }

    bool has_directed_edge(std::string_view from, std::string_view to) const;
    std::vector<std::string> parents(std::string_view id) const;
    std::vector<std::string> children(std::string_view id) const;
    std::vector<std::string> ancestors(std::string_view id) const;
    std::vector<std::string> descendants(std::string_view id) const;
    bool has_directed_path(std::string_view from, std::string_view to) const;

    bool acyclic(std::string* err = nullptr) const;

    /* Sets X _||_ Y | Z by the moralisation criterion on the ancestral
     * subgraph. Selection nodes are always conditioned on; adjustment sets
     * must contain observed variables only. Returns false when an id is
     * unknown (the conservative "not separated" answer, never a silent pass). */
    bool d_separated(const std::vector<std::string>& x,
                     const std::vector<std::string>& y,
                     const std::vector<std::string>& z) const;

    /* D-separation in the proper back-door graph: the out-edges of `source`
     * are removed before the test. */
    bool d_separated_backdoor(std::string_view source,
                              const std::vector<std::string>& y,
                              const std::vector<std::string>& z) const;

private:
    std::size_t index_of(std::string_view id) const;
    bool d_separated_impl(const std::vector<std::size_t>& x,
                          const std::vector<std::size_t>& y,
                          const std::vector<std::size_t>& z,
                          bool cut_outgoing_of_x) const;

    std::vector<CausalVariable> variables_;
    std::vector<CausalEdge> edges_;
    std::vector<std::string> declared_latents_;
};

enum class CausalCriterion : std::uint8_t {
    None = 0,
    Rct,
    Backdoor,
    Frontdoor,
    InstrumentalVariable,
    DoCalculus,
};

const char* to_string(CausalCriterion criterion) noexcept;

struct IdentificationOutcome {
    CausalRefusal status{CausalRefusal::Ok};
    CausalCriterion criterion{CausalCriterion::None};
    std::string treatment;
    std::string outcome;
    std::vector<std::string> adjustment_set;
    std::vector<std::string> instruments;
    std::string estimand;                  /* symbolic expression, NEVER a number */
    std::string effect_size{"NOT_ESTIMABLE"};
    std::string nodata_reason;
    std::vector<std::string> failing_conditions;
};

IdentificationOutcome identify_effect(const CausalGraph& graph,
                                      std::string_view treatment,
                                      std::string_view outcome,
                                      std::size_t max_set_size = 4);

struct AttributionResult {
    CausalRefusal status{CausalRefusal::Ok};
    std::string root_cause_symbol;
    std::vector<std::string> adjustment_set;       /* other changed symbols to hold */
    std::vector<std::string> steering_directives;  /* injected into the next brief */
    ExactRational effect_delta{0, 1};              /* only when structurally grounded */
    std::string nodata_reason;
};

struct StructuralEquation {
    std::map<std::string, ExactRational> coefficients; /* parent -> coefficient */
    ExactRational intercept{0, 1};
};

struct ExactCounterfactual {
    CausalRefusal status{CausalRefusal::Ok};
    std::string nodata_reason;
    bool grounded{false};
    std::map<std::string, ExactRational> exogenous;
    std::map<std::string, ExactRational> factual_world;
    std::map<std::string, ExactRational> counterfactual_world;
    ExactRational effect_delta{0, 1};
};

/* Abduction-action-prediction in exact rational arithmetic. Requires an
 * equation for every observed node and every descendant of `treatment`; a
 * missing mechanism is MECHANISM_MISSING, a missing observation is
 * COUNTERFACTUAL_UNGROUNDED - never a fabricated number. */
ExactCounterfactual counterfactual_exact(
    const CausalGraph& graph,
    const std::map<std::string, StructuralEquation>& equations,
    const std::map<std::string, ExactRational>& observation,
    std::string_view treatment, const ExactRational& value,
    std::string_view outcome = {});

class ExactDoCalculusEngine {
public:
    explicit ExactDoCalculusEngine(CausalGraph graph) : graph_(std::move(graph)) {}

    const CausalGraph& graph() const noexcept { return graph_; }

    /* Full model validation; `detail` names the first offending object. */
    CausalRefusal validate(std::string* detail = nullptr) const;

    IdentificationOutcome identify(std::string_view treatment,
                                   std::string_view outcome,
                                   std::size_t max_set_size = 4) const;

    struct InterventionOutcome {
        CausalRefusal status{CausalRefusal::Ok};
        std::string code; /* machine code, e.g. "NON_MANIPULABLE" */
        std::string detail;
        std::vector<std::string> cut_edges;
        std::vector<std::string> surviving_edges;
        std::vector<std::string> reachable;
    };

    /* do(var = value): cuts incoming edges, refuses a non-manipulable or
     * latent variable with NON_MANIPULABLE, a non-exact value with
     * PRECISION_UNSUPPORTED and a cyclic graph with GRAPH_CYCLE. */
    InterventionOutcome mutilate_do(std::string_view var, const ExactRational& value) const;

    /* Attributes failed probes to the changed symbol that causally reaches
     * the most of them over the MAG, emitting exact steering directives. */
    AttributionResult attribute_failure(
        const cyber::arch::MacroArchGraph& mag,
        std::span<const std::string> changed_symbols,
        std::span<const std::string> failed_probes) const;

private:
    CausalGraph graph_;
};

} // namespace cyber::causal
