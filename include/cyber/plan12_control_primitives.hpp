#pragma once

/*
 * plan12_control_primitives.hpp - Plan 12 CP1/CP8/CP11/CP12.
 *
 * This header owns the four Plan-12 control primitives that were previously
 * absent from the tree:
 *
 *   CP1  StateEstimator        - diagonal Kalman filter on x=[lambda,L,Q] with
 *                                a covariance floor, NEES/whiteness diagnostics,
 *                                regime reset and typed NODATA on missing input.
 *   CP8  DelayCompensator      - Welford delay estimate d_hat with a CI, Smith
 *                                predictor from the measured horizon and a
 *                                fail-closed overrun path that disables the
 *                                predictor and reduces the actuator gain.
 *   CP11 OffPolicyEvaluator    - IPS and doubly-robust off-policy estimates
 *                                with effective sample size, full-support
 *                                validation, confidence interval and a strict
 *                                promotion gate (low ESS -> NODATA:low-overlap).
 *   CP12 BifurcationSocMonitor - return map, period-k detection, largest
 *                                Lyapunov exponent and avalanche-exponent
 *                                estimate; period-2/k oscillation above the
 *                                amplitude threshold detunes gains, raises the
 *                                deadband and reverse-anneals. The SOC
 *                                statistic never gates a band.
 *
 * All primitives are deterministic classical CPU algorithms. No quantum
 * speedup is claimed. Missing data is represented by typed NODATA reasons and
 * never by a fabricated constant.
 *
 * Evidence status: these are implementation primitives; the Plan-12 receipt
 * `reports/receipts/plan12_control_primitives_closure.json` records exactly
 * what was exercised and which production callers remain NODATA.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cyber::control {

/* ============================================================================
 * CP1 - StateEstimator (Plan 12 §4, §17)
 * ============================================================================ */

/* One published belief. x holds [lambda (seals/h), L (hours), Q (queue depth)]
 * in coordinates kLambda/kLeadTime/kQueue. P is diagonal and every diagonal
 * entry is always >= covariance_floor > 0. Diagnostics are cumulative over
 * the estimator epoch; `fresh` is false when the last update had no measured
 * datum and the previous belief was retained. */
struct Belief {
    static constexpr std::size_t kN = 3;
    enum Coord : std::size_t {
        kLambda = 0,
        kLeadTime = 1,
        kQueue = 2,
    };

    std::array<double, kN> x{};
    std::array<double, kN> p_diag{};
    std::array<bool, kN> measured{};
    uint32_t regime = 0;
    uint64_t observed_ns = 0;
    uint64_t epoch = 0;
    uint64_t update_count = 0;
    bool     valid = false;
    bool     fresh = false;

    double   nees = 0.0;
    double   nees_mean = 0.0;
    double   nees_inside_fraction = 0.0;
    uint64_t nees_samples = 0;
    double   whiteness_lag1 = 0.0;
    uint64_t whiteness_samples = 0;
    bool     iss_bounded = false;

    std::string status;
    std::string nodata_reason;

    /* Populated by CP8 DelayCompensator::align(). */
    bool     predicted = false;
    bool     predictor_enabled = false;
    bool     delay_overrun = false;
    double   gain_scale = 1.0;
    uint64_t horizon_ns = 0;
    std::string delay_status;
};

enum class Regime : uint32_t {
    kNormal = 0,
    kStuck,
    kSlow,
    kRecovery,
    kCount
};

std::string_view regime_name(Regime regime) noexcept;

/* Observation of any subset of the three state coordinates. A coordinate is
 * used only when its has_* flag is true and the value is finite and physical
 * (lambda > 0, L > 0, Q >= 0); otherwise it is reported as missing. */
struct StateObservation {
    uint64_t observed_ns = 0;
    double   lambda = 0.0;
    double   lead_time = 0.0;
    double   queue_depth = 0.0;
    bool     has_lambda = false;
    bool     has_lead_time = false;
    bool     has_queue = false;

    static StateObservation from_queueing(double lambda, double sojourn_hours,
                                          double queue_depth, uint64_t observed_ns) noexcept;
};

struct StateEstimatorConfig {
    std::array<double, Belief::kN> process_noise{1e-4, 1e-4, 1e-4};
    std::array<double, Belief::kN> measurement_noise{1e-2, 1e-2, 1e-2};
    std::array<double, Belief::kN> covariance_floor{1e-6, 1e-6, 1e-6};
    std::array<double, Belief::kN> initial_covariance{1.0, 1.0, 1.0};
    std::array<double, Belief::kN> initial_state{0.0, 0.0, 0.0};
    double max_covariance = 1e6;
    /* 99.9 % chi-square interval for one measurement (1 dof). */
    double nees_chi2_lower = 1.5708e-6;
    double nees_chi2_upper = 10.827566;
};

class StateEstimator {
public:
    explicit StateEstimator(StateEstimatorConfig config = {});

    /* update(obs) -> Belief. Missing coordinates are never replaced by a
     * constant: only measured coordinates are updated by the KF; the update
     * reports the missing set in nodata_reason. A completely missing
     * observation retains the prior belief with fresh=false and a typed
     * NODATA status. A timestamp regression is refused fail-closed. */
    Belief update(const StateObservation& observation);
    void   reset(Regime regime);
    void   reset() { reset(Regime::kNormal); }

    const Belief&               belief() const noexcept { return belief_; }
    const Belief&               last_belief() const noexcept { return belief_; }
    const StateEstimatorConfig& config() const noexcept { return config_; }
    uint32_t                    updates() const noexcept { return update_count_; }
    uint32_t                    resets() const noexcept { return resets_; }
    uint32_t                    rejected_updates() const noexcept { return rejected_updates_; }
    double                      nees_mean() const noexcept { return nees_mean_; }
    double                      whiteness_lag1() const noexcept { return whiteness_lag1_; }

private:
    bool  in_physical_range(std::size_t coord, double value) const noexcept;
    void  clamp_covariance();
    void  refresh_diagnostics();

    StateEstimatorConfig config_;
    Belief               belief_;
    uint64_t             update_count_ = 0;
    uint32_t             resets_ = 0;
    uint32_t             rejected_updates_ = 0;
    double               nees_sum_ = 0.0;
    uint64_t             nees_count_ = 0;
    uint64_t             nees_inside_ = 0;
    double               whiteness_num_ = 0.0;
    double               whiteness_den_prev_ = 0.0;
    double               whiteness_den_curr_ = 0.0;
    bool                 have_prev_innovation_ = false;
    double               prev_innovation_ = 0.0;
    double               nees_mean_ = 0.0;
    double               whiteness_lag1_ = 0.0;
};

/* ============================================================================
 * CP8 - DelayCompensator (Plan 12 §4, §19, §21 I-A12-03)
 * ============================================================================ */

struct DelayEstimate {
    bool     measured = false;
    bool     predictor_enabled = false;
    bool     overrun = false;
    uint32_t samples = 0;
    double   d_hat_ns = 0.0;
    double   variance_ns2 = 0.0;
    double   ci_half_width_ns = 0.0;
    double   ci_low_ns = 0.0;
    double   ci_high_ns = 0.0;
    double   confidence = 0.99;
    uint64_t d_max_ns = 0;
    double   gain_scale = 1.0;
    std::string status;
};

struct DelayCompensatorConfig {
    uint64_t d_max_ns = 5'000'000'000ULL; /* 5 s default horizon bound */
    double   confidence_z = 2.576;        /* 99 % normal CI */
    uint32_t min_samples = 4;
    double   fallback_gain_scale = 0.5;
    /* Plant model x_pred_i = eq_i + (x_i - eq_i)*exp(-decay_i*h)
     *                       + drift_i*h, h in nanoseconds. */
    std::array<double, Belief::kN> plant_equilibrium{0.0, 0.0, 0.0};
    std::array<double, Belief::kN> plant_decay_per_ns{0.0, 0.0, 0.0};
    std::array<double, Belief::kN> plant_drift_per_ns{0.0, 0.0, 0.0};
};

class DelayCompensator {
public:
    explicit DelayCompensator(DelayCompensatorConfig config = {});

    /* Observe a receipt/request timestamp pair. Reversed or non-monotonic
     * pairs are refused (false) and leave the estimate untouched. */
    bool observe_delay(uint64_t issued_ns, uint64_t acked_ns);
    bool observe_delay_ns(uint64_t delay_ns);
    void reset();

    /* align(Belief, observed_at, now) -> Belief. When the delay estimate is
     * valid, the observed belief is valid and its CI upper bound is within
     * d_max, predicts the belief forward by the measured horizon d_hat using
     * the plant model. When the delay is unmeasured, stale, inverted, the
     * belief is not valid, or the CI exceeds d_max the predictor is disabled
     * (SMITH_OVERRUN / NODATA) and the actuator gain is reduced to
     * fallback_gain_scale; the observed belief is returned with typed status. */
    Belief align(const Belief& observed, uint64_t observed_at_ns, uint64_t now_ns);

    const DelayEstimate&     estimate() const noexcept { return estimate_; }
    bool                     predictor_enabled() const noexcept { return estimate_.predictor_enabled; }
    bool                     overrun() const noexcept { return estimate_.overrun; }
    double                   gain_scale() const noexcept { return estimate_.gain_scale; }
    uint32_t                 samples() const noexcept { return samples_; }
    const DelayCompensatorConfig& config() const noexcept { return config_; }
    const std::string&       last_status() const noexcept { return last_status_; }

    /* Exposed for deterministic tests of the failure-mode contract. */
    static double detuned_gain(double gain, double gain_scale) noexcept;

private:
    void refresh_estimate();

    DelayCompensatorConfig config_;
    DelayEstimate          estimate_;
    uint64_t               samples_ = 0;
    double                 mean_ns_ = 0.0;
    double                 m2_ns2_ = 0.0;
    uint64_t               last_acked_ns_ = 0;
    bool                   have_acked_ = false;
    std::string            last_status_;
};

/* ============================================================================
 * CP11 - OffPolicyEvaluator (Plan 12 §4, §20, §22)
 * ============================================================================ */

struct LoggedDecision {
    uint32_t action = 0;
    double   behavior_prob = 0.0; /* logging/behaviour policy propensity */
    double   reward = 0.0;
    double   q_hat = 0.0;         /* direct-method estimate of the target-policy value for this decision's context (action-agnostic) */
    bool     has_q_hat = false;   /* missing q_hat is NODATA for DR, never 0 */
};

struct OffPolicyPolicy {
    std::vector<double> action_probs; /* target policy, indexed by action */

    double probability(uint32_t action) const noexcept {
        return action < action_probs.size() ? action_probs[action] : 0.0;
    }
    static OffPolicyPolicy uniform(uint32_t actions);
};

enum class OffPolicyMethod : uint8_t {
    kIps = 0,
    kDr = 1
};

struct OffPolicyConfig {
    OffPolicyMethod method = OffPolicyMethod::kDr;
    double          ess_threshold = 10.0;
    double          ci_z = 1.96; /* 95 % normal CI */
    uint32_t        min_samples = 2;
};

struct OffPolicyEstimate {
    bool             ok = false;          /* estimate computed with valid support+ESS */
    bool             support_ok = false;
    bool             ess_ok = false;
    bool             ci_excludes_zero = false;
    bool             promotion_allowed = false;
    OffPolicyMethod  method = OffPolicyMethod::kDr;
    double           value = 0.0;
    double           ci_low = 0.0;
    double           ci_high = 0.0;
    double           ess = 0.0;
    double           ips_value = 0.0;
    double           ips_ci_low = 0.0;
    double           ips_ci_high = 0.0;
    double           dr_value = 0.0;
    double           dr_ci_low = 0.0;
    double           dr_ci_high = 0.0;
    double           weight_sum = 0.0;
    double           weight_sq_sum = 0.0;
    std::size_t      n = 0;
    std::string      status;
    std::string      nodata;
};

class OffPolicyEvaluator {
public:
    explicit OffPolicyEvaluator(OffPolicyConfig config = {}) : config_(config) {}

    /* evaluate(LoggedDecisions, Policy) -> Estimate{value,ci,ess}.
     * IPS is the unnormalised importance-weighted mean (unbiased under full
     * support); DR adds the direct-method correction. A low ESS returns
     * NODATA:low-overlap and refuses promotion; a support violation returns
     * NODATA:support-violation. A CI containing 0 never promotes. */
    OffPolicyEstimate evaluate(std::span<const LoggedDecision> decisions,
                               const OffPolicyPolicy& policy) const;
    OffPolicyEstimate evaluate(const std::vector<LoggedDecision>& decisions,
                               const OffPolicyPolicy& policy) const {
        return evaluate(std::span<const LoggedDecision>(decisions), policy);
    }

    const OffPolicyConfig& config() const noexcept { return config_; }

private:
    OffPolicyConfig config_;
};

/* ============================================================================
 * CP12 - BifurcationSocMonitor (Plan 12 §4, §20, §28)
 * ============================================================================ */

using SeriesId = uint32_t;

struct DynamicsReport {
    bool     analyzed = false;
    uint32_t samples = 0;
    uint32_t period = 0; /* 0 = not identified, 1 = fixed/no oscillation */
    double   amplitude = 0.0;      /* half peak-to-peak */
    double   peak_to_peak = 0.0;
    double   return_map_slope = 0.0;
    double   multiplier = 0.0;     /* |return_map_slope| */
    double   largest_lyapunov = 0.0;
    bool     lyapunov_valid = false;
    double   avalanche_exponent = 0.0;
    bool     avalanche_valid = false;
    uint32_t avalanche_events = 0;
    bool     period2_detected = false;
    bool     period_k_detected = false;
    bool     oscillation_detected = false;
    bool     detune_active = false;
    double   gain_scale = 1.0;
    double   deadband_multiplier = 1.0;
    bool     reverse_anneal = false;
    bool     soc_gate_used = false; /* always false: SOC never gates a band */
    std::string status;
    std::string nodata;
};

struct BifurcationSocConfig {
    std::size_t window = 64;
    uint32_t    min_samples = 16;
    uint32_t    max_period = 6;
    double      min_amplitude = 0.1;
    double      period_tolerance = 0.05; /* RMS residual <= tol*peak_to_peak */
    double      detune_gain_scale = 0.8;
    double      target_multiplier = 0.8; /* detune to inside unit circle */
    double      deadband_multiplier = 1.5;
    uint32_t    lyapunov_min_samples = 24;
    double      avalanche_sigma = 1.0;
    uint32_t    avalanche_min_events = 4;
};

class BifurcationSocMonitor {
public:
    explicit BifurcationSocMonitor(BifurcationSocConfig config = {})
        : config_(config) {}

    /* observe(SeriesId, value) -> DynamicsReport. Non-finite input is refused
     * with NODATA:nonfinite-value without entering the window. */
    DynamicsReport observe(SeriesId series, double value);
    void           reset(SeriesId series);
    void           reset_all() { series_.clear(); }
    DynamicsReport last_report(SeriesId series) const;
    std::size_t    series_count() const noexcept { return series_.size(); }

    const BifurcationSocConfig& config() const noexcept { return config_; }

    /* Detune arithmetic: a period-2 orbit with multiplier |g'| >= 1 is moved
     * inside the unit circle by applying gain_scale < 1/|g'| (clamped). */
    static double detuned_multiplier(double multiplier, double gain_scale) noexcept {
        return multiplier * gain_scale;
    }
    static double detuned_gain(double gain, double gain_scale) noexcept {
        return gain * gain_scale;
    }

private:
    struct SeriesState {
        std::deque<double> window;
        uint64_t           total_observations = 0;
        DynamicsReport     last;
    };

    DynamicsReport analyze(SeriesState& state) const;
    double         estimate_lyapunov(const std::vector<double>& xs, bool* valid) const;
    double         estimate_avalanche(const std::vector<double>& xs, uint32_t* events,
                                      bool* valid) const;

    BifurcationSocConfig                      config_;
    std::unordered_map<SeriesId, SeriesState> series_;
};

/* ============================================================================
 * Production hook bus (used by src/control/governor.cpp)
 * ============================================================================
 *
 * The Governor's production Band-1/control-loop path calls the bus so the
 * primitives are reachable in the shipped control path. State is deterministic
 * and process-local; tests may reset() the bus. CP11 has no logged-decision
 * producer in the current daemon, so its production status stays typed NODATA
 * until a tuner owner supplies logged decisions.
 */

struct Plan12PrimitiveStatus {
    uint64_t        ticks = 0;
    uint64_t        queueing_observations = 0;
    uint64_t        queueing_nodata = 0;
    bool            belief_valid = false;
    Belief          belief;
    DelayEstimate   delay;
    DynamicsReport  dynamics;
    OffPolicyEstimate ope;
    std::string     state_status;
    std::string     delay_status;
    std::string     dynamics_status;
    std::string     ope_status;
};

class Plan12PrimitiveBus {
public:
    Plan12PrimitiveBus();

    void observe_queueing(bool measured, double lambda, double sojourn_hours,
                          double queue_depth, uint64_t observed_ns = 0);
    Belief align_belief(uint64_t observed_at_ns, uint64_t now_ns);
    DynamicsReport observe_control_signal(SeriesId series, double value);
    bool observe_delay(uint64_t issued_ns, uint64_t acked_ns);
    OffPolicyEstimate evaluate_policy(std::span<const LoggedDecision> decisions,
                                      const OffPolicyPolicy& policy);
    void reset();

    StateEstimator&            state_estimator() noexcept { return state_; }
    DelayCompensator&          delay_compensator() noexcept { return delay_; }
    OffPolicyEvaluator&        offpolicy_evaluator() noexcept { return ope_; }
    BifurcationSocMonitor&     bifurcation_monitor() noexcept { return dynamics_; }
    const Plan12PrimitiveStatus& status() const noexcept { return status_; }

private:
    StateEstimator          state_;
    DelayCompensator        delay_;
    OffPolicyEvaluator      ope_;
    BifurcationSocMonitor   dynamics_;
    Plan12PrimitiveStatus   status_;
};

/* Process-local production bus. */
Plan12PrimitiveBus& plan12_production_bus();

} // namespace cyber::control
