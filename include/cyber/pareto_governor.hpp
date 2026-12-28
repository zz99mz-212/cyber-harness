#pragma once

/* ============================================================================
 * U33 - Multi-Objective Pareto Frontier Governor
 *        (Quality x Speed x Joules x Dollars x Entropy)
 * Plan 31 Wave 13 (L13.1), REQ-31-52, CW_31_11.
 *
 * Optimizing one axis in isolation silently explodes another: maximizing
 * seals/hour can burn dollars, joules or architectural entropy.  This governor
 * keeps a bounded window of the non-dominated operating points and turns it
 * into a *ranked, floor-checked* tuning proposal.
 *
 * Invariants
 * ----------
 *   - Dominance is exact in 5-D and orientation-aware: quality_kill_rate and
 *     seals_per_hour are maximized, joules_per_seal / usd_per_seal /
 *     entropy_delta are minimized.  A weighted score NEVER decides dominance;
 *     scalarization only ranks already-legal proposals.
 *   - Typed absence: a point with any NaN axis is NODATA, never a zero and
 *     never "non-dominated".  classify() returns status NoData with
 *     "NODATA:nan-axis:<axis>", score() returns NaN, and observe_cycle() refuses
 *     to store it (last_nodata() records the reason).
 *   - Equal points are deduplicated; a dominated observation is pruned, and a
 *     new point prunes every window point it dominates.
 *   - The window is bounded (<= kParetoWindowCapacity = 512) and reserved once.
 *     On the valid observe path no allocation happens after construction; the
 *     active-knob map is folded into a 64-bit fingerprint, never copied.
 *   - Honesty floors are enforced before any tunable is touched:
 *       F02: mutation.min_kill_rate must stay >= 0.85
 *       U20: entropy_delta must stay <= 0
 *     A delta that would lower a floor is refused with
 *     RED:honesty-floor-breach and is never applied.
 *   - The governor talks to an injected TunableSink (get/set/propose) and does
 *     not include cyber/tunables.hpp.  Proposals travel through propose(),
 *     never set(); the sink owns the real registry.
 *   - Receipts are SHA-256 over a canonical bit-exact encoding, so equal inputs
 *     always produce equal receipts and any changed delta changes the digest.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {

/* Hard bound from Plan 31 U33: exact dominance over a rolling window W <= 512. */
inline constexpr std::size_t kParetoWindowCapacity = 512;

/* Protected floors (F02 and the U20 entropy ceiling). */
inline constexpr double kMutationMinKillRateFloor = 0.85;
inline constexpr double kEntropyDeltaCeiling = 0.0;

/* Verdict tokens. */
inline constexpr std::string_view kHonestyFloorBreach = "RED:honesty-floor-breach";
inline constexpr std::string_view kNodataPrefix = "NODATA:";

/* One operating point on the five axes.  Axis orientation is documented here
 * once and used everywhere: max, max, min, min, min.  A NaN joules axis (an
 * unmeasured U14 energy sample) is a typed NODATA, not a zero. */
struct FiveAxisPoint {
    double quality_kill_rate{0.0}; /* maximize; F02 hard floor >= 0.85 */
    double seals_per_hour{0.0};    /* maximize */
    double joules_per_seal{0.0};   /* minimize; NaN => NODATA */
    double usd_per_seal{0.0};      /* minimize (DispatchLedger) */
    double entropy_delta{0.0};     /* minimize; hard ceiling <= 0 */
};

/* Canonical axis order, used for NODATA reasons and receipts. */
enum class FiveAxis : std::uint8_t {
    Quality = 0,
    Speed,
    Joules,
    Dollars,
    Entropy,
    Count
};

inline constexpr std::size_t kFiveAxisCount = 5;

const char* five_axis_name(FiveAxis axis) noexcept;

/* First NaN axis in canonical order, or nullopt when the point is rankable. */
std::optional<FiveAxis> first_nan_axis(const FiveAxisPoint& pt) noexcept;

/* Exact field equality (used for dedup).  NaN never compares equal. */
bool points_equal(const FiveAxisPoint& a, const FiveAxisPoint& b) noexcept;

/* Exact 5-D dominance.  Returns false if either point is NODATA: absence is
 * never evidence of dominance.  Strict on at least one axis. */
bool dominates(const FiveAxisPoint& a, const FiveAxisPoint& b) noexcept;

enum class ParetoStatus : std::uint8_t { Ok = 0, NoData };

struct ParetoVerdict {
    ParetoStatus status{ParetoStatus::Ok};
    bool         dominated{false};
    bool         equivalent{false}; /* equal to a stored point (deduplicated) */
    std::size_t  dominators{0};
    std::string  reason; /* empty when Ok, else "NODATA:nan-axis:<axis>" */
};

/* Minimal view of a tunable registry entry.  Deliberately independent of
 * cyber/tunables.hpp so the governor compiles against any registry adapter. */
struct TunableView {
    std::string name;
    double      value{0.0};
    double      min_value{std::numeric_limits<double>::lowest()};
    double      max_value{std::numeric_limits<double>::max()};
};

/* The injected seam.  The governor only ever calls get()/propose(); set() is
 * exposed for operator tooling that owns the same sink. */
class TunableSink {
public:
    virtual ~TunableSink() = default;

    virtual std::optional<TunableView> get(std::string_view name) const = 0;

    virtual bool set(std::string_view name, double value, std::string* err = nullptr) = 0;

    /* Learning hook: refuses low confidence and clamps into [min, max]. */
    virtual bool propose(std::string_view name, double value, double confidence,
                         std::string* err = nullptr) = 0;
};

/* Axis weights for proposal ranking only (never for dominance). */
struct GovernorWeights {
    double quality{1.0};
    double speed{1.0};
    double joules{0.5};
    double dollars{0.5};
    double entropy{0.5};
};

struct GovernorActionProposal {
    std::map<std::string, double> tunable_deltas; /* applied ONLY through the sink */
    double        predicted_hypervolume_gain{0.0};
    bool          floor_safe{false};
    std::string   receipt_sha256;

    /* Extensions: the evidence behind the verdict. */
    std::string refusal;           /* "" | "RED:honesty-floor-breach" | "NODATA:..." */
    std::string breach_detail;     /* tunable or axis that tripped a floor */
    std::string hypervolume_basis;  /* "exact" | "NODATA:<reason>" */
    double      score{0.0};        /* weighted scalarization, ranking only */
};

class ParetoFrontierGovernor {
public:
    explicit ParetoFrontierGovernor(std::size_t window_capacity = kParetoWindowCapacity);

    /* Observe one cycle.  Refuses NODATA points, dedups equals, prunes
     * dominated points and evicts the oldest point at capacity.  Allocation
     * free on the valid path after construction. */
    void observe_cycle(const FiveAxisPoint& pt,
                       const std::map<std::string, double>& active_knobs);

    /* Dominance verdict against the stored window. */
    ParetoVerdict classify(const FiveAxisPoint& pt) const;

    /* The non-dominated frontier (bounded view; no copy). */
    std::span<const FiveAxisPoint> frontier() const noexcept;
    std::vector<FiveAxisPoint>    frontier_points() const;

    std::size_t window_size() const noexcept;
    std::size_t capacity() const noexcept;

    /* Last valid observed point; the reference for predicted deltas. */
    const FiveAxisPoint& reference_point() const noexcept;
    bool                 has_reference_point() const noexcept;

    /* Weighted scalarization of one point (NaN for NODATA).  Ranking only. */
    double score(const FiveAxisPoint& pt, const GovernorWeights& weights) const noexcept;

    GovernorWeights weights() const noexcept;
    void            set_weights(const GovernorWeights& weights) noexcept;

    /* Multiplies the dollar weight for cost-sensitivity studies (1.0 default). */
    void   set_dollar_weight_multiplier(double multiplier) noexcept;
    double dollar_weight_multiplier() const noexcept;

    /* Evaluate an explicit action against the sink and the floors.  A delta
     * that would lower a protected floor yields floor_safe=false and
     * refusal=RED:honesty-floor-breach. */
    GovernorActionProposal evaluate_action(
        const TunableSink& sink,
        const std::map<std::string, double>& tunable_deltas) const;

    GovernorActionProposal evaluate_action(
        const TunableSink& sink,
        const std::map<std::string, double>& tunable_deltas,
        const GovernorWeights& weights) const;

    /* Generate the candidate set, enforce the floors, and return the highest
     * scoring legal proposal.  When every candidate is refused the best
     * refused proposal is returned (floor_safe=false), never applied. */
    GovernorActionProposal propose_tuning(const TunableSink& sink,
                                          double sla_urgency) const;

    /* Apply an accepted proposal through the sink's propose() (never set()).
     * Re-checks the floors immediately before each write. */
    bool apply_proposal(TunableSink& sink, const GovernorActionProposal& proposal,
                        double confidence, std::string* err = nullptr) const;

    /* 64-bit FNV-1a over the active-knob map (name bytes + value bits). */
    std::uint64_t active_knob_fingerprint() const noexcept;

    /* "NODATA:<reason>" from the last refused observation, else empty. */
    const std::string& last_nodata() const noexcept;

private:
    std::vector<FiveAxisPoint> window_;
    std::size_t                capacity_;
    FiveAxisPoint              reference_{};
    bool                       has_reference_{false};
    GovernorWeights            weights_{};
    double                     dollar_weight_multiplier_{1.0};
    std::uint64_t              knob_fingerprint_;
    std::string                last_nodata_;
};

/* ============================================================================
 * Homeostatic control law (self-tuning layer)
 *
 * The governor above ranks operating points; this controller turns per-cycle
 * measurements into bounded moves of the adaptive knobs.  It is deliberately
 * separate from the Pareto window: the window decides *what* is good, the
 * homeostat decides *how far* to move toward it.
 *
 * One step per cycle:
 *   signals -> normalized errors -> proportional drive (gain) -> dead-band
 *   (hysteresis) -> rate limit (max_step) -> oscillation damping -> Lyapunov
 *   guard -> hard floors/ceilings -> typed receipt.
 *
 * Composite objective (Lyapunov-like, lower is better):
 *   V = w_failure*failure_rate
 *     + w_archive*(1 - archive_occupancy)
 *     + w_obstruction*(obstruction_energy / (1 + obstruction_energy))
 *
 * A step is REFUSED when V has worsened over the window and the step's
 * predicted effect on V is positive.  The sensitivity model is explicit:
 * exploration/width/depth are information-gathering levers expected to reduce
 * V, temperature is an excitation lever expected to raise it.  A step whose
 * sign oscillates more than max_oscillations times is damped by
 * oscillation_damping^(flips - max_oscillations), and refused past a hard
 * excess.  Floors/ceilings are hard clamps on the *target*; a floor can always
 * refuse a move.
 *
 * Baselines reproduce today's static constants:
 *   exploration = kDefaultExploration (model_learning.hpp:131)
 *   width       = oracle.search_width (.cyber/tunables.tsv)
 *   depth       = 8 (declared retrieval-depth baseline)
 *   temperature = 0.2 (lmstudio.hpp:318 local sampling default)
 *
 * Cut-wire: config.enabled == false, or a non-empty CYBER_HOMEOSTASIS_FROZEN
 * (other than "0"/"false"), freezes every knob at its current value.  The
 * receipt is FROZEN:cutwire and new_params is bit-identical to old_params.
 * ========================================================================== */

/* One cycle of measured signals. */
struct HomeostasisSignals {
    double failure_rate{0.0};       /* [0,1] seals/attempts that failed */
    double archive_occupancy{0.0};  /* [0,1] fraction of the archive in use */
    double score_spread{0.0};       /* >=0 spread of candidate scores */
    double obstruction_energy{0.0}; /* >=0 sheaf H1 obstruction proxy */
};

/* The four adaptive knobs. */
struct HomeostasisParams {
    double exploration{1.4142135623730951}; /* UCB exploration coefficient */
    double width{64.0};                    /* search width / branching */
    double depth{8.0};                     /* retrieval depth */
    double temperature{0.2};               /* Langevin-like sampling temp */
};

struct HomeostasisConfig {
    bool enabled{true}; /* false = cut-wire */

    HomeostasisParams base{};
    HomeostasisParams floor{0.0, 1.0, 1.0, 0.0};
    HomeostasisParams ceiling{4.0, 512.0, 64.0, 2.0};
    /* Maximum absolute move of one knob in one cycle (rate limit). */
    HomeostasisParams max_step{0.20, 8.0, 2.0, 0.10};

    double gain{1.0};
    double deadband{0.05};            /* hysteresis band on the drive */
    double target_failure_rate{0.20};
    double w_failure{1.0};
    double w_archive{1.0};
    double w_obstruction{1.0};

    /* Sensitivity signs for the Lyapunov guard's one-step prediction. */
    double sensitivity_exploration{-1.0};
    double sensitivity_width{-1.0};
    double sensitivity_depth{-1.0};
    double sensitivity_temperature{1.0};

    std::size_t window{8};             /* history length for V and sign */
    std::size_t max_oscillations{3};   /* sign flips tolerated before damping */
    double oscillation_damping{0.5};
    double lyapunov_epsilon{1e-9};
};

/* Typed decision receipt. */
struct HomeostasisReceipt {
    HomeostasisSignals signals{};
    HomeostasisParams  old_params{};
    HomeostasisParams  new_params{};
    HomeostasisParams  delta{0.0, 0.0, 0.0, 0.0};
    std::string        reason;        /* typed: ACCEPT:/HOLD:/DAMPED:/REFUSE:/FROZEN: */
    std::string        guard_verdict; /* ACCEPT | HOLD:deadband | DAMPED:oscillation |
                                         REFUSE:lyapunov-rise | REFUSE:oscillation-limit |
                                         REFUSE:non-finite-signal | FROZEN */
    double             lyapunov_v{0.0};
    double             lyapunov_prev{0.0};
    bool               applied{false};
    std::string        receipt_sha256; /* deterministic over every field */
};

class HomeostasisController {
public:
    explicit HomeostasisController(HomeostasisConfig config = HomeostasisConfig{});

    /* Advance one cycle.  Pure function of (config, current params, history,
     * signals and the cut-wire env), so equal inputs give equal receipts. */
    HomeostasisReceipt step(const HomeostasisSignals& signals);

    const HomeostasisParams& current() const noexcept { return params_; }
    const HomeostasisConfig& config() const noexcept { return config_; }

    void reset(HomeostasisParams params) noexcept;

private:
    HomeostasisConfig  config_;
    HomeostasisParams  params_;
    std::vector<double> v_history_;
    std::vector<int>    direction_history_;
};

/* V of one signal sample under a config (exposed for receipts/tests). */
double homeostasis_lyapunov(const HomeostasisSignals& signals,
                            const HomeostasisConfig& config) noexcept;

/* Cut-wire predicate: true when CYBER_HOMEOSTASIS_FROZEN is set to anything
 * other than "" / "0" / "false". */
bool homeostasis_frozen_from_env();

} // namespace cyber::control
