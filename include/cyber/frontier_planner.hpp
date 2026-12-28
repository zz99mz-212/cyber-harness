#pragma once

// B292 - Plan 37 frontier planner (spec: research lane B284):
//   A2: non-backtracking (Hashimoto / Bethe-Hessian) expansion ordering
//   A3: tropical (min-plus) exact potentials on the explored graph
//   A4: Lyndon-basis level-2 log-signature readout
//   A1: unbalanced log-domain Sinkhorn quotas (via nbts_sinkhorn_quotas)
//   NBTS: the four-mechanism composite (nbts_plan) + per-component ablation
//         (nbts_ablation_report) and a PUCT matched control (puct_plan).
//
// The A2+A3 planner below is exact where it claims optimality and is the
// small-case proof base for the composite. NBTS deliberately distorts the
// search priority with A4/A1, so its returned path is selected by true
// realized cost and is NOT claimed cost-optimal.
//
// Conventions followed (see include/cyber/frontier_tropical_tda.hpp):
//   - typed absence: failures are PlannerStatus::Nodata with a
//     "NODATA:<reason>" string, never a silent zero or an invented order;
//   - optimality is claimed only where it is proven: the tropical
//     potentials are exact shortest-path distances (Dijkstra for
//     non-negative costs, Bellman-Ford min-plus value iteration otherwise),
//     judged against brute-force enumeration of simple paths in the tests;
//   - a negative cycle reachable from the source makes distances -inf on
//     everything downstream of it; the exact cycle is returned as a
//     certificate whose total cost is verifiable (and < 0);
//   - determinism: fixed iteration orders, lexicographic tie-breaks, no
//     clocks, no randomness outside fixed-seed splitmix64 inits.
//
// Backtracking: the planner state is a directed edge (prev -> curr).
// A transition to the reverse edge (curr -> prev) is excluded when the
// transition list is built (structurally, not scored down), so the number
// of emitted backtrack steps is exactly 0. `backtracks_skipped` counts the
// candidate transitions the structural exclusion removed, as a receipt
// that the mechanism engaged.
//
// Dense guard: the Bethe-Hessian ordering is only defined here in the
// sparse regime. Dense inputs return NODATA:dense-graph instead of an
// ordering (in the dense regime adjacency-spectral is cheaper and the
// non-backtracking advantage does not apply).

#include "cyber/frontier_tropical_tda.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::frontier {

// One directed arc with its (min-plus) traversal cost. Costs may be
// negative; a negative *cycle* is handled by certificate, not hidden.
struct PlannerEdge {
    uint32_t from{0};
    uint32_t to{0};
    double   cost{0.0};
};

enum class PlannerStatus {
    Ok,
    Nodata,
    InvalidInput,
    NegativeCycle,
    Unreachable,
    BudgetExhausted,
};

std::string_view planner_status_label(PlannerStatus s) noexcept;

// ===========================================================================
// A3 - Tropical (min-plus) exact potentials from one source
// ===========================================================================

struct TropicalPotentials {
    PlannerStatus status{PlannerStatus::Nodata};
    std::string   nodata_reason;  // "NODATA:<reason>" unless Ok/NegativeCycle
    // Exact min-plus distances from the source. +inf = unreachable,
    // -inf = downstream of a reachable negative cycle (unbounded below).
    std::vector<double>   dist;
    // prev_edge[v] = index (into the caller's edge span) of the last edge
    // on one exact argmin path to v; kNoIndex for source/unreachable/-inf.
    std::vector<uint32_t> prev_edge;
    // Exact negative cycle (forward node order) when status==NegativeCycle;
    // its total cost is negative_cycle_cost (< 0). Empty otherwise.
    std::vector<uint32_t> negative_cycle;
    double                negative_cycle_cost{0.0};
    uint32_t              iterations{0};
    bool                  used_dijkstra{false};
};

// Exact potentials: Dijkstra when every cost is finite and >= 0,
// Bellman-Ford value iteration otherwise. Non-finite costs or out-of-range
// endpoints are InvalidInput (typed, no partial result).
TropicalPotentials tropical_potentials(uint32_t n,
                                       std::span<const PlannerEdge> edges,
                                       uint32_t source);

// Node path source -> target along the exact argmin edges of `pot`.
// Empty when target is unreachable or its potential is -inf.
std::vector<uint32_t> tropical_path(const TropicalPotentials& pot,
                                    std::span<const PlannerEdge> edges,
                                    uint32_t source, uint32_t target);

// ===========================================================================
// A2 - Bethe-Hessian spectral ordering (sparse regime only)
// ===========================================================================

// Dense-regime guard bounds for bethe_hessian_order.
inline constexpr double kPlannerDenseAvgDegree = 64.0;
inline constexpr double kPlannerDenseDensity   = 0.25;

struct BetheOrder {
    PlannerStatus status{PlannerStatus::Nodata};
    std::string   nodata_reason;  // "NODATA:<reason>" unless Ok
    // Node embedding: eigenvector of H(r) = (r^2-1) I - r A + D belonging
    // to its smallest algebraic eigenvalue. Empty on typed absence.
    std::vector<double>   embedding;
    // Node ids sorted by embedding ascending (id tie-break). This is the
    // community/expansion ordering; empty on typed absence.
    std::vector<uint32_t> order;
    double   r{0.0};  // sqrt(<d^2>/<d> - 1), floored at 1
    double   smallest_eigenvalue{std::numeric_limits<double>::infinity()};
    double   avg_degree{0.0};
    uint32_t iterations{0};
    bool     converged{false};
};

// Smallest-eigenpair of the Bethe Hessian by shifted power iteration
// (deterministic splitmix64 init, Gershgorin shift). Typed absence when:
//   empty graph, no edges, isolated-everything, dense graph
//   (avg degree > kPlannerDenseAvgDegree or density > kPlannerDenseDensity),
//   no negative eigenvalue (no signal beyond the non-backtracking bulk),
//   or non-convergence within the iteration cap.
BetheOrder bethe_hessian_order(
    uint32_t n,
    std::span<const std::pair<uint32_t, uint32_t>> undirected_edges,
    uint32_t max_iterations = 10000);

// Power-iteration estimate of the Hashimoto (non-backtracking) spectral
// radius on the bidirected graph. Returns quiet NaN (typed NODATA) for an
// edgeless/invalid graph. Diagnostic only; not used for ordering.
double nb_spectral_radius_estimate(
    uint32_t n,
    std::span<const std::pair<uint32_t, uint32_t>> undirected_edges,
    uint32_t iterations = 300);

// Number of immediate backtracks in a directed-edge walk: steps k where
// walk[k] == (walk[k-1].second, walk[k-1].first).
uint32_t count_backtracks(
    std::span<const std::pair<uint32_t, uint32_t>> directed_walk);

// ===========================================================================
// A2+A3 planner: A* over directed-edge states, exact tropical heuristic
// ===========================================================================

struct NbPlan {
    PlannerStatus status{PlannerStatus::Nodata};
    std::string   nodata_reason;  // "NODATA:<reason>" unless Ok
    // Exact argmin node path start -> goal (budget permitting), and the
    // same walk as directed edges. Empty unless Ok.
    std::vector<uint32_t>                      path;
    std::vector<std::pair<uint32_t, uint32_t>> directed_walk;
    // Head nodes in pop (expansion) order; repeats are distinct edge-states.
    std::vector<uint32_t> expanded_nodes;
    uint32_t expansions{0};
    uint32_t backtracks{0};          // emitted backtracks: exactly 0 by construction
    uint32_t backtracks_skipped{0};  // reverse-edge candidates structurally excluded
    double   path_cost{std::numeric_limits<double>::infinity()};
    // Negative-cycle certificate (forward order in the *reversed* graph,
    // i.e. the undirected cycle traversed backwards) when the exact
    // potentials prove no finite optimum exists.
    std::vector<uint32_t> negative_cycle;
    double                negative_cycle_cost{0.0};
};

// State = directed edge (prev -> curr); the reverse transition is never
// generated. Heuristic h(v) = exact tropical potential v -> goal (computed
// on the reversed graph), which is consistent on every generated
// transition, so the first goal pop is cost-optimal among non-backtracking
// walks. `node_score` (optional, size n) only breaks f-ties (higher first),
// then directed-edge index ascending: fully deterministic.
// Budget = max edge-state expansions; exceeded -> BudgetExhausted.
NbPlan nb_plan(uint32_t n, std::span<const PlannerEdge> edges,
               uint32_t start, uint32_t goal, uint32_t budget,
               std::span<const double> node_score = {});

// ===========================================================================
// Registration hook (same convention as e07_descriptor / e07_canary)
// ===========================================================================

FrontierEngineDescriptor frontier_planner_descriptor() noexcept;

// Deterministic bounded canary: exact potentials on a hand-checked graph,
// a negative-cycle certificate that verifies, zero backtracks in a planned
// walk, and a Bethe partition of two triangles joined by a bridge.
bool frontier_planner_canary();

// ===========================================================================
// A4 - Lyndon-basis Level-2 Log-Signature (d=9 -> 45 dims, padded to 48 fp32)
// ===========================================================================

inline constexpr std::size_t kLogSigDim = 9;
inline constexpr std::size_t kLogSigLyndonDims = 45;     // 9 (lvl-1) + 36 (lvl-2, i<j)
inline constexpr std::size_t kLogSigPaddedFloats = 48;   // 192 B/branch (3 cache lines)

struct alignas(64) LogSig9 {
    std::array<float, kLogSigPaddedFloats> v{};
};

static_assert(sizeof(LogSig9) == 192, "LogSig9 must be 48 fp32 = 192 bytes");

struct LogSigDispatchCounters {
    uint64_t avx2_calls{0};
    uint64_t scalar_calls{0};
};

// Maps pair (i, j) with 0 <= i < j < 9 to slot in [9, 44]. Returns kLogSigPaddedFloats if invalid.
std::size_t logsig_pair_index(std::size_t i, std::size_t j) noexcept;

LogSigDispatchCounters logsig_dispatch_counters() noexcept;
void logsig_reset_dispatch_counters() noexcept;

// BCH incremental update:
//   l2[i<j] += 0.5f * (l1[i] * delta[j] - l1[j] * delta[i]);
//   l1[i]   += delta[i];
// Uses runtime AVX2+FMA dispatch when available unless force_scalar is true.
void logsig_bch_update(LogSig9& state, const float delta[kLogSigDim],
                       bool force_scalar = false) noexcept;

LogSig9 logsig_compute_path(
    std::span<const std::array<float, kLogSigDim>> increments,
    bool force_scalar = false) noexcept;

// ===========================================================================
// A5 - Spiked-BBP / Marchenko-Pastur spectral covariance denoiser
// ===========================================================================

struct MarchenkoPasturConfig {
    double bulk_rel_tol{0.15};     // >15% bulk deviation => NODATA:assumption-violated
    double shrinkage_floor{1e-6};
    uint32_t jacobi_max_sweeps{60};
};

struct SpikedBbpResult {
    PlannerStatus status{PlannerStatus::Nodata};
    std::string nodata_reason;     // "NODATA:assumption-violated:..." when MP bulk fails
    double aspect_ratio{0.0};      // gamma = p / n_samples
    double sigma2_hat{0.0};        // median-matched bulk variance estimate
    double mp_lambda_minus{0.0};   // c_- = sigma2 * (1 - sqrt(gamma))^2
    double mp_lambda_plus{0.0};    // c_+ = sigma2 * (1 + sqrt(gamma))^2
    double bbp_threshold{0.0};     // sigma2 * (1 + sqrt(gamma))
    double bulk_deviation{0.0};    // max relative deviation of empirical bulk vs MP quantiles
    uint32_t num_spikes{0};
    std::vector<double> raw_eigenvalues;      // sorted descending
    std::vector<double> denoised_eigenvalues; // sorted descending
    std::vector<double> denoised_cov;         // row-major p x p
};

// Symmetrizes and eigendecomposes `sample_cov_row_major` (p x p, p <= 128),
// validates the empirical bulk against Marchenko-Pastur [c_-, c_+], and
// applies BBP spike shrinkage when assumptions hold.
SpikedBbpResult spiked_bbp_denoise(
    std::span<const double> sample_cov_row_major,
    uint32_t p,
    uint32_t n_samples,
    const MarchenkoPasturConfig& cfg = {});

// ===========================================================================
// A7 - Sequential-EDFL empirical-Bernstein e-process early stopping
//      (arXiv:2510.06478)
// ===========================================================================

struct SequentialEdflConfig {
    double mu0{0.5};          // null boundary H0: E[X] <= mu0 (or >= mu0 if !test_greater)
    double alpha{0.05};       // target Type-I error bound (Ville stop at E >= 1/alpha)
    double max_bet{0.5};      // safety cap on betting fraction
    double n_scale{100.0};    // horizon scaling for predictable lambda_t
    bool test_greater{true};  // true: reject H0: mu <= mu0; false: reject H0: mu >= mu0
};

struct SequentialEdflState {
    uint64_t n{0};
    double sum_x{0.0};
    double mean_hat{0.5};
    double var_hat{0.25};
    double log_e_value{0.0};
    double e_value{1.0};
    double edfl_bound{1.0};   // one-sided empirical-Bernstein / EDFL confidence bound
    bool stopped{false};
    uint64_t stop_time{0};
};

class SequentialEdfl {
public:
    explicit SequentialEdfl(const SequentialEdflConfig& cfg = {}) noexcept;

    // Observes bounded sample x in [0, 1]; returns true once stopped (rejected H0).
    // Out-of-range or non-finite samples are rejected without advancing state.
    bool observe(double x) noexcept;
    void reset() noexcept;

    const SequentialEdflState& state() const noexcept { return state_; }
    const SequentialEdflConfig& config() const noexcept { return cfg_; }
    double threshold() const noexcept;
    bool stopped() const noexcept { return state_.stopped; }

private:
    SequentialEdflConfig cfg_;
    SequentialEdflState state_;
    double sum_sq_dev_{0.0};
};

// ===========================================================================
// T1 - Block-wise Fast Walsh-Hadamard Transform (FWHT, B = 128, zero-multiply)
// ===========================================================================

inline constexpr std::size_t kFwhtBlockSize = 128;

// In-place unnormalized FWHT on 128 floats using pure +/- butterflies (0 multiplies).
// Involutive property: fwht_block_128(fwht_block_128(x)) == 128.0f * x.
void fwht_block_128(float data[kFwhtBlockSize]) noexcept;
void fwht_block_128_double(double data[kFwhtBlockSize]) noexcept;

// Applies fwht_block_128 independently to each 128-element block.
// Returns false (leaving data untouched) if data.size() is not a multiple of 128.
bool fwht_blocks(std::span<float> data) noexcept;

// ===========================================================================
// M2 - Fisher-Rao geodesic distance & Tsallis-1/2 / Entropic OMD simplex bandit
// ===========================================================================

// Exact Fisher-Rao geodesic distance on the probability simplex:
//   d_FR(p, q) = 2 * arccos(sum_i sqrt(p_i * q_i))
// Returns quiet NaN for empty, mismatched, negative, non-finite, or unnormalized inputs.
double fisher_rao_distance(std::span<const double> p,
                           std::span<const double> q) noexcept;

enum class OmdRegularizer {
    Entropic,     // Hedge / KL mirror map (p_i *= exp(-eta * g_i))
    TsallisHalf,  // Tsallis-1/2 mirror map (psi(p) = -2 sum sqrt(p_i))
};

class SimplexOmdBandit {
public:
    SimplexOmdBandit(uint32_t num_arms,
                     OmdRegularizer regularizer = OmdRegularizer::TsallisHalf,
                     double base_eta = 0.5);

    uint32_t num_arms() const noexcept { return static_cast<uint32_t>(probs_.size()); }
    OmdRegularizer regularizer() const noexcept { return regularizer_; }
    uint64_t step() const noexcept { return step_; }
    const std::vector<double>& probs() const noexcept { return probs_; }

    // Full-information loss vector update (losses[i] >= 0 or finite real).
    bool update_full_info(std::span<const double> losses);

    // Bandit feedback update using unbiased importance-weighted estimate g[arm] = loss / p[arm].
    bool update_bandit(uint32_t arm, double loss);

    void reset();

private:
    OmdRegularizer regularizer_;
    double base_eta_;
    uint64_t step_{0};
    std::vector<double> probs_;
};

// ===========================================================================
// NBTS - Non-Backtracking + Tropical + Signature + Sinkhorn composite
// ===========================================================================
//
// Composes the four Plan 37 mechanisms through typed receipts only:
//   1. A4 incremental Lyndon log-signature readout r_e on each expanded edge;
//   2. A2 hard non-backtracking mask (reverse edge v->u of u->v never generated);
//   3. A3 exact tropical min-plus potentials to the goal;
//   4. A1 unbalanced log-domain Sinkhorn quotas over facet x edge costs.
//
// The search is best-first over directed-edge states. Its priority is
//   g + h(dst) + (proxy_cost - cost) - quota_weight * log(quota)
// where proxy_cost = max(0, cost - beta * r_e). Because A4/A1 deliberately
// distort the priority, the returned path is NOT claimed cost-optimal: the
// winning goal state is selected by true realized cost (never by the proxy).
// With all four components ablated the priority is exactly A* with h == 0.
//
// The Sinkhorn quota is allocated once, before the search, from the
// edge-local signature readout and the exact potentials (the path readout is
// state-dependent and only drives the search priority). A primal-dual gap
// above `sinkhorn_residual_max` falls back to uniform quotas and types
// "NODATA:sinkhorn-nonconverged", never a silent non-converged accept.

enum class NbtsComponent : uint8_t {
    Signature = 1u << 0,
    NonBacktracking = 1u << 1,
    Tropical = 1u << 2,
    Sinkhorn = 1u << 3,
};
inline constexpr uint8_t kNbtsAllComponents = 0x0Fu;

const char* nbts_component_name(NbtsComponent c) noexcept;

// Optional facet x edge cost matrix (num_facets rows, num_edges columns).
struct NbtsFacetCosts {
    uint32_t num_facets{0};
    std::vector<double> cost;
};

struct NbtsConfig {
    uint32_t budget{256};        // max edge-state expansions
    uint32_t top_p{2};           // children kept per expansion (0 => all)
    double   beta{0.5};          // A4 signature weight in the proxy cost
    double   gamma{0.25};        // facet cost weight in the Sinkhorn matrix
    double   quota_weight{0.5};  // priority bonus per unit log-quota
    float    sinkhorn_eps{0.05f};
    float    sinkhorn_tau{2.0f};
    uint32_t sinkhorn_iters{60};
    double   sinkhorn_tol{1e-6};
    double   sinkhorn_residual_max{1e-3};  // plan §3 hard fallback line
    uint8_t  enabled{kNbtsAllComponents};
    // Linear readout w over the 48 log-sig slots. Default: w[i] = 1/(1+i)
    // for the 45 Lyndon slots, 0 on padding.
    std::array<float, kLogSigPaddedFloats> signature_weights = [] {
        std::array<float, kLogSigPaddedFloats> w{};
        for (std::size_t i = 0; i < kLogSigLyndonDims; ++i) {
            w[i] = 1.0f / (1.0f + static_cast<float>(i));
        }
        return w;
    }();
};

// Deterministic 9-dim log-signature increment for one directed edge: time
// component 1, then the spatial chord -1 at (1 + from % 8) and +1 at
// (1 + to % 8). Chen/BCH accumulation over a walk is order sensitive.
std::array<float, kLogSigDim> nbts_edge_increment(const PlannerEdge& e) noexcept;

struct NbtsComponentTelemetry {
    NbtsComponent component{NbtsComponent::Signature};
    bool     enabled{true};
    bool     ablated_ok{false};
    bool     ablated_reached_goal{false};
    double   ablated_path_cost{std::numeric_limits<double>::infinity()};
    uint32_t ablated_expansions{0};
    uint32_t ablated_backtracks_skipped{0};
    // Deltas relative to the full composite; positive => the component helps.
    double   delta_reached_goal{0.0};
    double   delta_path_cost{0.0};
    double   delta_expansions{0.0};
    int64_t  delta_backtracks_skipped{0};
    bool     measurable{false};  // at least one delta is non-zero
    bool     degrades{false};    // removal measurably degraded the outcome
};

struct NbtsPlan {
    PlannerStatus status{PlannerStatus::Nodata};
    std::string   nodata_reason;
    std::vector<uint32_t> path;
    std::vector<std::pair<uint32_t, uint32_t>> directed_walk;
    double   path_cost{std::numeric_limits<double>::infinity()};
    double   proxy_score{std::numeric_limits<double>::infinity()};
    uint32_t expansions{0};
    uint32_t backtracks{0};          // hard invariant: 0 while the NB mask is on
    uint32_t backtracks_skipped{0};
    bool     reached_goal{false};
    bool     budget_exhausted{false};
    // Expansion index (1-based pop count) of the first goal pop and of the
    // winning goal pop. Comparable to PUCT's expansions-to-goal.
    uint32_t first_goal_expansion{0};
    uint32_t best_goal_expansion{0};
    // Certificate when the exact potentials prove a negative cycle reaches
    // the goal from the start side.
    std::vector<uint32_t> negative_cycle;
    double                negative_cycle_cost{0.0};
    // A4 state on the winning path.
    LogSig9  path_signature{};
    double   signature_readout{0.0};
    // A1 telemetry.
    bool     sinkhorn_used{false};
    bool     sinkhorn_fallback{false};
    std::string sinkhorn_nodata;
    double   sinkhorn_residual{0.0};
    uint32_t sinkhorn_iters{0};
    std::vector<double> edge_quota;  // mean-normalised, size E; empty if ablated
    // Per-component cut-wire telemetry (filled by nbts_ablation_report).
    std::array<NbtsComponentTelemetry, 4> components{};
    uint32_t num_components_flagged{0};  // not measurable or did not help
};

NbtsPlan nbts_plan(uint32_t n, std::span<const PlannerEdge> edges,
                   uint32_t start, uint32_t goal,
                   const NbtsConfig& cfg = {},
                   const NbtsFacetCosts& facets = {});

// Runs nbts_plan once with every component, then once per single-component
// ablation, and fills NbtsPlan::components deltas plus
// num_components_flagged (a component is flagged when its removal is not
// measurable or does not degrade the outcome).
NbtsPlan nbts_ablation_report(uint32_t n, std::span<const PlannerEdge> edges,
                              uint32_t start, uint32_t goal,
                              const NbtsConfig& cfg = {},
                              const NbtsFacetCosts& facets = {});

// PUCT-style matched control over the same directed-edge state space:
// static prior 1/(1+cost), Q = -g, priority
//   -g + c_puct * prior * sqrt(total_expansions) / (1 + visits_edge).
// No NB mask (backtracking permitted and counted), no signature, no Sinkhorn,
// no tropical value estimate. Deterministic.
NbPlan puct_plan(uint32_t n, std::span<const PlannerEdge> edges,
                 uint32_t start, uint32_t goal, uint32_t budget,
                 double c_puct = 1.4);

// ===========================================================================
// Math-lab receipts, retire ledger & A7 provider-logprob seam (Plan 37 §4)
// ===========================================================================

// Peak-RSS sub-budget from Plan 37 REQ-37-05 (192 MiB of the 250 MiB daemon).
inline constexpr double kMathLabPeakRssBudgetBytes = 192.0 * 1024.0 * 1024.0;

inline constexpr char kMathLabTrialSchema[] = "cyber.math_lab_trial.v1";

// Receipt for one math-lab trial (Plan 37 §4). `receipt_sha256` is the WAL chain
// digest assigned by FrontierWalStore::append_receipt, so it is deliberately
// NOT part of the canonical payload: a receipt cannot contain its own chain
// digest. Absent numeric measurements are quiet NaN (serialized as null) and
// absent registries carry a typed "*_nodata" reason instead.
struct MathLabTrialReceipt {
    std::string algo_id;               // "A4".."A8" | "M2" | "M3" | "T1" | "NBTS" | ...
    std::string algo_cli;              // CLI selector that produced it (LOGSIG, BBP, ...)
    std::string ablation_removed;      // "" when no ablation was requested
    std::string control_id;            // matched control id or "NODATA:<reason>"
    bool     small_case_exact_ok = false;
    uint64_t avx2_calls = 0;
    uint64_t scalar_calls = 0;
    double   effect = 0.0;
    double   ci_lo = std::numeric_limits<double>::quiet_NaN();
    double   ci_hi = std::numeric_limits<double>::quiet_NaN();
    double   wall_ratio_vs_control = std::numeric_limits<double>::quiet_NaN();
    double   wall_ms = std::numeric_limits<double>::quiet_NaN();
    double   peak_rss_bytes = std::numeric_limits<double>::quiet_NaN();
    std::string metric_name;
    double   metric_value = std::numeric_limits<double>::quiet_NaN();
    std::string verdict;               // "KEPT" | "RETIRED" | "NODATA:<reason>"
    std::string detail;
    std::vector<uint64_t> seed_set;
    std::string seed_set_nodata;       // "NODATA:no-seed-registry" when empty
    double   sinkhorn_residual = std::numeric_limits<double>::quiet_NaN();
    std::string receipt_sha256;        // WAL chain digest (excluded from the payload)
};

// Canonical, deterministic JSON payload persisted in math_lab_trials.
std::string mathlab_trial_payload_json(const MathLabTrialReceipt& receipt);

// Deterministic WAL id: "<algo_id>[:<ablation>]:<payload digest prefix 12>".
std::string mathlab_trial_receipt_id(const MathLabTrialReceipt& receipt);

// SHA-256 of the canonical payload (the pre-image the WAL chain digest binds).
std::string mathlab_trial_payload_digest(const MathLabTrialReceipt& receipt);

// One NBTS component ablation classified against the Plan 37 kill line
// (REQ-37-11: every component must drop success@budget; below 3% is pruned):
//   "OK:ablation-degrades:<comp>:<effect>"          ok,     retire = false
//   "RED:nbts-zero-drop-ablation:<comp>"            !drop,  retire = true
//   "NODATA:ablation-below-3pct:<comp>:<effect>"    0<x<3%, retire = true
//   "NODATA:ablation-not-applicable:<comp>"         disabled component
struct MathLabAblationOutcome {
    bool        ok{false};
    bool        retire{false};
    double      effect{0.0};
    std::string token;
};

MathLabAblationOutcome mathlab_nbts_ablation(const NbtsPlan& report,
                                             NbtsComponent component);

// One retire_ledger entry. The ledger is a JSON array stored under the
// "default" key of the retire_ledger KV table (the key cyber mathlab
// retire-list reads).
struct MathLabRetireEntry {
    std::string algo_id;
    std::string ablation_removed;
    std::string reason;         // typed kill token (RED:/NODATA:/RETIRED:)
    double      effect = 0.0;
    std::string receipt_sha256; // math_lab_trials chain digest of the trial
    std::string policy;         // RetireCondition::describe() at decision time
    int64_t     ts_ns = 0;
};

struct MathLabRetireAppend {
    bool        ok{false};
    std::string ledger_json;
    std::string error;  // typed "NODATA:<reason>" when !ok
};

// Appends `entry` to an existing JSON-array ledger. An empty ledger starts a
// new array; a non-array/!malformed existing value is typed NODATA, never
// silently overwritten.
MathLabRetireAppend mathlab_retire_ledger_append(std::string_view existing_ledger_json,
                                                 const MathLabRetireEntry& entry);

// A7 provider seam: feeds token log-probabilities (natural log, <= 0) into the
// SequentialEdfl e-process as bounded [0,1] observations p = exp(logprob). The
// caller owns the null boundary mu0 (for example the baseline token
// probability). Absent logprobs are typed NODATA:logprobs-absent and no state
// advances; any non-finite or positive value is NODATA:logprob-out-of-domain
// (all-or-nothing: the span is validated before a single observation).
struct SequentialEdflLogprobFeed {
    bool        ok{false};
    std::string reason;   // "OK" | "NODATA:<reason>"
    uint32_t    observed{0};
    bool        stopped{false};
};

SequentialEdflLogprobFeed sequential_edfl_feed_logprobs(
    SequentialEdfl& edfl, std::span<const double> token_logprobs) noexcept;

} // namespace cyber::frontier
