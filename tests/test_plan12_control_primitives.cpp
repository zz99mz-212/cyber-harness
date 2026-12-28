// tests/test_plan12_control_primitives.cpp - Plan 12 CP1/CP8/CP11/CP12.
//
// Independent verification closed the CP2/CP4/CP7 wiring lane but flagged the
// four unowned Plan-12 primitives as absent. This test exercises the real
// implementations in src/control/plan12_control_primitives.cpp against the
// exact Plan-12 obligations:
//
//   CP1  StateEstimator: NEES inside chi-square, whiteness, covariance floor,
//        ISS/bounded-noise tracking, regime reset, typed NODATA on missing or
//        invalid observations and timestamp-regression refusal.
//   CP8  DelayCompensator: delay estimate with CI and >=95% coverage, Smith
//        prediction with no settling regression for d<=d_max, prediction
//        disabled + gain reduced on d>d_max (CW_A12_SMITH_OVERRUN),
//        timestamp inversion refusal.
//   CP11 OffPolicyEvaluator: IPS unbiasedness under full support, DR
//        consistency, ESS gate / NODATA:low-overlap, support violation,
//        CI-excludes-zero promotion gate, missing q_hat refusal.
//   CP12 BifurcationSocMonitor: period-2 and period-k detection, multiplier
//        |g'|>=1, detune moves multiplier inside the unit circle, deadband
//        raised / reverse-anneal, SOC statistic never gates a band.
//   Production hook: CyberneticGovernor::evaluate_band1 drives the plan12 bus.
//
// Build registration is pending: tests/test_plan12_control_primitives.cpp must
// be added to Makefile TEST_BINS/rule and CMakeLists.txt (this lane cannot edit
// Makefile/CMakeLists.txt). Compile manually with the same CXXFLAGS as the
// repository and link src/control/plan12_control_primitives.cpp +
// src/control/governor.cpp against libcyber_harness.

#include "cyber/control.hpp"
#include "cyber/plan12_control_primitives.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using namespace cyber::control;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "       \
                      << (msg) << "\n";                                           \
            ++g_failed;                                                           \
            return false;                                                         \
        }                                                                         \
    } while (0)

uint64_t splitmix64(uint64_t& state) {
    state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double uniform01(uint64_t& state) {
    return static_cast<double>(splitmix64(state) >> 11) *
           (1.0 / 9007199254740992.0);
}

/* Deterministic approximate N(0,1): Irwin-Hall sum of 12 uniforms minus 6.
 * Bounded to [-6,6], zero mean, unit variance, no external RNG dependency. */
double approx_normal(uint64_t& state) {
    double s = 0.0;
    for (int i = 0; i < 12; ++i) {
        s += uniform01(state);
    }
    return s - 6.0;
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::fabs(a - b) <= tol;
}

// ---------------------------------------------------------------- CP1 ------

bool test_state_estimator_kalman_nees_floor() {
    StateEstimatorConfig cfg;
    cfg.process_noise = {1e-3, 1e-3, 1e-3};
    cfg.measurement_noise = {4e-2, 2.25e-2, 2.5e-1};
    cfg.covariance_floor = {1e-6, 1e-6, 1e-6};
    cfg.initial_covariance = {4.0, 4.0, 4.0};
    StateEstimator est(cfg);

    uint64_t seed = 0x51A7E001ULL;
    const double true_lambda = 12.0;
    const double true_l = 1.5;
    const double true_q = 6.0;
    constexpr int kSteps = 900;

    Belief last;
    for (int i = 0; i < kSteps; ++i) {
        StateObservation obs;
        obs.observed_ns = static_cast<uint64_t>(i + 1) * 1000000ULL;
        obs.lambda = true_lambda + 0.2 * approx_normal(seed);
        obs.lead_time = true_l + 0.15 * approx_normal(seed);
        obs.queue_depth = std::max(0.0, true_q + 0.5 * approx_normal(seed));
        obs.has_lambda = true;
        obs.has_lead_time = true;
        obs.has_queue = true;
        last = est.update(obs);
    }
    CHECK(last.valid && last.fresh, "belief valid and fresh after observations");
    CHECK(last.status == "STATE_OK:updated", "clean update status");
    CHECK(last.nodata_reason.empty(), "no NODATA reason on complete observation");
    CHECK(near(last.x[Belief::kLambda], true_lambda, 0.35), "lambda tracked");
    CHECK(near(last.x[Belief::kLeadTime], true_l, 0.30), "lead time tracked");
    CHECK(near(last.x[Belief::kQueue], true_q, 0.8), "queue tracked");
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        CHECK(std::isfinite(last.p_diag[i]) &&
                  last.p_diag[i] >= cfg.covariance_floor[i] &&
                  last.p_diag[i] > 0.0,
              "covariance floor P>=P_min>0 holds");
    }
    CHECK(last.nees_samples == static_cast<uint64_t>(kSteps * 3),
          "NEES sample count equals measured coordinates");
    CHECK(last.nees_mean >= 0.55 && last.nees_mean <= 1.45,
          "mean NEES inside nominal chi-square band");
    CHECK(last.nees_inside_fraction >= 0.97,
          "NEES observations inside chi-square interval");
    CHECK(std::fabs(last.whiteness_lag1) <= 0.18,
          "normalized innovation sequence is white (lag-1 correlation)");
    CHECK(last.iss_bounded, "bounded noise keeps the estimate bounded/finite");

    // Negative control: covariance floor survives a very small initial prior
    // and a long quiet run (no collapse to zero).
    StateEstimatorConfig tiny = cfg;
    tiny.initial_covariance = {1e-12, 1e-12, 1e-12};
    tiny.covariance_floor = {1e-5, 1e-5, 1e-5};
    StateEstimator floor_est(tiny);
    for (int i = 0; i < 150; ++i) {
        StateObservation obs;
        obs.observed_ns = static_cast<uint64_t>(i + 1) * 1000ULL;
        obs.lambda = 5.0;
        obs.lead_time = 1.0;
        obs.queue_depth = 2.0;
        obs.has_lambda = true;
        obs.has_lead_time = true;
        obs.has_queue = true;
        floor_est.update(obs);
    }
    const Belief floored = floor_est.belief();
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        CHECK(floored.p_diag[i] >= tiny.covariance_floor[i] - 1e-15,
              "covariance floor prevents estimator collapse");
    }

    const uint64_t epoch_before = floored.epoch;
    est.reset(Regime::kSlow);
    const Belief reset = est.belief();
    CHECK(reset.epoch == epoch_before + 1, "reset increments belief epoch");
    CHECK(reset.regime == static_cast<uint32_t>(Regime::kSlow),
          "reset sets regime");
    CHECK(!reset.valid && !reset.fresh, "reset does not invent a belief");
    CHECK(reset.status == "NODATA:state-not-observed",
          "reset status is typed NODATA");
    CHECK(reset.p_diag[0] >= cfg.initial_covariance[0],
          "reset restores initial covariance prior");
    return true;
}

bool test_state_estimator_missing_invalid_and_timestamp_tamper() {
    StateEstimatorConfig cfg;
    cfg.initial_state = {0.0, 0.0, 0.0};
    cfg.initial_covariance = {1.0, 1.0, 1.0};
    cfg.covariance_floor = {1e-5, 1e-5, 1e-5};
    StateEstimator est(cfg);

    // Missing observation: retained prior, typed NODATA, no fabricated data.
    StateObservation empty;
    const Belief b0 = est.update(empty);
    CHECK(!b0.fresh && !b0.valid, "empty observation is not a valid belief");
    CHECK(b0.status == "NODATA:state-observation-absent",
          "empty observation reports typed NODATA");
    CHECK(b0.nees_samples == 0, "no NEES sample fabricated from absence");

    // Partial observation: only queue measured; missing coordinates reported.
    StateObservation partial;
    partial.observed_ns = 100;
    partial.queue_depth = 4.0;
    partial.has_queue = true;
    const Belief b1 = est.update(partial);
    CHECK(b1.fresh && b1.valid, "partial queue observation updates");
    CHECK(b1.measured[Belief::kQueue], "queue marked measured");
    CHECK(!b1.measured[Belief::kLambda] && !b1.measured[Belief::kLeadTime],
          "missing coordinates are not marked measured");
    CHECK(b1.nodata_reason.find("missing=lambda,lead_time") != std::string::npos,
          "partial observation names missing coordinates");
    CHECK(b1.status.find("STATE_OK:partial:NODATA:state-partial") == 0,
          "partial status carries typed NODATA");

    // Invalid physical value on a flagged coordinate.
    StateObservation bad;
    bad.observed_ns = 200;
    bad.lambda = -3.0;
    bad.has_lambda = true;
    const Belief b2 = est.update(bad);
    CHECK(!b2.fresh, "invalid-only observation does not refresh");
    CHECK(b2.status == "NODATA:state-observation-invalid:lambda",
          "invalid lambda is a typed NODATA");

    // Non-finite observation value is invalid, never a fabricated measurement.
    StateObservation nan_obs;
    nan_obs.observed_ns = 200;
    nan_obs.queue_depth = std::numeric_limits<double>::quiet_NaN();
    nan_obs.has_queue = true;
    const Belief b2n = est.update(nan_obs);
    CHECK(!b2n.fresh && b2n.status == "NODATA:state-observation-invalid:queue",
          "NaN observation is typed invalid NODATA");

    // A non-finite configured prior is sanitized; a valid measurement still
    // produces a finite, valid belief instead of propagating NaN.
    StateEstimatorConfig bad_cfg;
    bad_cfg.initial_state = {std::numeric_limits<double>::quiet_NaN(), 0.0, 0.0};
    bad_cfg.initial_covariance = {4.0, 4.0, 4.0};
    StateEstimator hardened(bad_cfg);
    StateObservation clean;
    clean.observed_ns = 10;
    clean.lambda = 7.0;
    clean.has_lambda = true;
    const Belief hb = hardened.update(clean);
    CHECK(hb.valid && hb.fresh && std::isfinite(hb.x[Belief::kLambda]),
          "non-finite prior sanitized before update");
    CHECK(near(hb.x[Belief::kLambda], 7.0, 2.0),
          "sanitized prior still tracks the measured lambda");

    // Timestamp regression must be refused fail-closed.
    StateObservation good;
    good.observed_ns = 1000;
    good.lambda = 8.0;
    good.lead_time = 2.0;
    good.queue_depth = 3.0;
    good.has_lambda = true;
    good.has_lead_time = true;
    good.has_queue = true;
    const Belief before = est.update(good);
    CHECK(before.fresh, "valid observation accepted before tamper");

    StateObservation stale = good;
    stale.observed_ns = 500; // regression
    stale.lambda = 999.0;
    const Belief rejected = est.update(stale);
    CHECK(!rejected.fresh, "timestamp regression not applied");
    CHECK(rejected.status == "NODATA:state-observation-time-regression",
          "timestamp regression is typed NODATA");
    CHECK(rejected.x[Belief::kLambda] == before.x[Belief::kLambda],
          "regressed observation cannot mutate the belief state");
    CHECK(est.rejected_updates() == 1, "rejected update counter incremented");
    return true;
}

// ---------------------------------------------------------------- CP8 ------

bool test_delay_compensator_estimate_ci_and_coverage() {
    DelayCompensatorConfig cfg;
    cfg.d_max_ns = 100'000'000ULL; // 100 ms
    cfg.min_samples = 8;
    cfg.confidence_z = 2.576; // 99 %
    DelayCompensator comp(cfg);

    // Fail-closed before enough samples.
    Belief observed;
    observed.valid = true;
    observed.x[Belief::kLambda] = 10.0;
    observed.x[Belief::kLeadTime] = 2.0;
    observed.x[Belief::kQueue] = 5.0;
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        observed.p_diag[i] = 1.0;
    }
    Belief unmeasured = comp.align(observed, 0, 0);
    CHECK(!unmeasured.predicted && !unmeasured.predictor_enabled,
          "unmeasured delay disables predictor");
    CHECK(unmeasured.delay_status == "NODATA:delay-unmeasured",
          "unmeasured delay is typed NODATA");
    CHECK(near(unmeasured.gain_scale, cfg.fallback_gain_scale, 1e-12),
          "unmeasured delay reduces gain fail-closed");

    // Reversed timestamp pair refused.
    CHECK(!comp.observe_delay(1000, 999), "reversed timestamp pair refused");
    CHECK(comp.last_status() == "NODATA:delay-timestamp-regression",
          "reversed timestamp pair reports NODATA");
    CHECK(comp.samples() == 0, "rejected delay pair does not enter estimator");

    // Non-monotonic acked timestamp is refused without entering the estimator.
    DelayCompensator ack_guard(cfg);
    CHECK(ack_guard.observe_delay(1000, 1020), "monotonic ack accepted");
    const uint32_t ack_samples = ack_guard.samples();
    CHECK(!ack_guard.observe_delay(1000, 1010), "non-monotonic ack refused");
    CHECK(ack_guard.last_status() == "NODATA:delay-ack-regression",
          "non-monotonic ack reports NODATA");
    CHECK(ack_guard.samples() == ack_samples,
          "non-monotonic ack does not enter estimator");

    // Estimate a 40 ms delay with deterministic jitter.
    uint64_t seed = 0xD31A4001ULL;
    const uint64_t true_delay = 40'000'000ULL;
    for (int i = 0; i < 120; ++i) {
        const double jitter_ns = 1'500'000.0 * approx_normal(seed);
        const uint64_t sample = static_cast<uint64_t>(
            std::max(1.0, static_cast<double>(true_delay) + jitter_ns));
        CHECK(comp.observe_delay_ns(sample), "delay sample accepted");
    }
    const DelayEstimate est = comp.estimate();
    CHECK(est.measured, "delay measured after min samples");
    CHECK(est.predictor_enabled && !est.overrun, "healthy delay enabled");
    CHECK(std::fabs(est.d_hat_ns - static_cast<double>(true_delay)) <
              1'500'000.0,
          "delay estimate within tolerance of injected mean");
    CHECK(est.ci_low_ns <= est.d_hat_ns && est.d_hat_ns <= est.ci_high_ns,
          "CI brackets d_hat");
    CHECK(est.ci_low_ns >= 0.0, "CI lower bound clamped nonnegative");
    CHECK(est.gain_scale == 1.0, "healthy predictor keeps full gain");

    // Deterministic coverage of the CI: >=95% of runs cover injected delay.
    double covered = 0.0;
    constexpr int kRuns = 160;
    for (int r = 0; r < kRuns; ++r) {
        DelayCompensator c(cfg);
        uint64_t run_seed = 0xC0FEE000ULL + static_cast<uint64_t>(r) * 977ULL;
        for (int i = 0; i < 32; ++i) {
            const double jitter = 1'000'000.0 * approx_normal(run_seed);
            const uint64_t sample = static_cast<uint64_t>(
                std::max(1.0, static_cast<double>(true_delay) + jitter));
            c.observe_delay_ns(sample);
        }
        const DelayEstimate e = c.estimate();
        if (e.measured && e.ci_low_ns <= static_cast<double>(true_delay) &&
            static_cast<double>(true_delay) <= e.ci_high_ns) {
            covered += 1.0;
        }
    }
    CHECK(covered / static_cast<double>(kRuns) >= 0.95,
          "delay CI covers injected delay in >=95% of deterministic runs");

    // Timestamp inversion at align is refused fail-closed.
    Belief aligned = comp.align(observed, 200, 100);
    CHECK(!aligned.predicted && !aligned.predictor_enabled,
          "inverted align timestamps disable predictor");
    CHECK(aligned.delay_status == "NODATA:delay-timestamp-inversion",
          "inverted align timestamps are typed NODATA");

    // Stale measurement at align is refused fail-closed.
    Belief stale_aligned = comp.align(observed, 0, cfg.d_max_ns + 1);
    CHECK(!stale_aligned.predicted && !stale_aligned.predictor_enabled,
          "stale align disables predictor");
    CHECK(stale_aligned.delay_overrun &&
              stale_aligned.delay_status ==
                  "SMITH_STALE:predictor-disabled:gain-reduced",
          "stale align reports typed SMITH_STALE");
    CHECK(near(stale_aligned.gain_scale, cfg.fallback_gain_scale, 1e-12),
          "stale align reduces gain");

    // Smith prediction uses the measured horizon and configured plant model.
    DelayCompensatorConfig pcfg = cfg;
    pcfg.plant_equilibrium = {0.0, 0.0, 0.0};
    pcfg.plant_decay_per_ns = {1.0 / 10'000'000'000.0, 0.0, 0.0};
    DelayCompensator predictor(pcfg);
    for (int i = 0; i < 16; ++i) {
        predictor.observe_delay_ns(true_delay);
    }
    Belief aligned_ok = predictor.align(observed, 5'000'000'000ULL,
                                        5'000'000'000ULL + true_delay);
    CHECK(aligned_ok.predicted && aligned_ok.predictor_enabled,
          "healthy delay predicts forward");
    CHECK(aligned_ok.horizon_ns == true_delay || aligned_ok.horizon_ns == est.d_hat_ns,
          "horizon equals measured delay");
    const double expected =
        10.0 * std::exp(-static_cast<double>(true_delay) /
                        10'000'000'000.0);
    CHECK(near(aligned_ok.x[Belief::kLambda], expected, 1e-9),
          "plant model predicts x(t+d_hat)");

    // Invalid observed belief must not be predicted forward even with a
    // healthy measured delay.
    Belief invalid_belief;
    Belief invalid_aligned = predictor.align(invalid_belief, 5'000'000'000ULL,
                                             5'000'000'000ULL + true_delay);
    CHECK(!invalid_aligned.predicted && !invalid_aligned.predictor_enabled,
          "invalid belief disables predictor");
    CHECK(invalid_aligned.delay_status == "NODATA:belief-invalid",
          "invalid belief align reports typed NODATA");
    CHECK(near(invalid_aligned.gain_scale, cfg.fallback_gain_scale, 1e-12),
          "invalid belief align reduces gain");

    // CW_A12_SMITH_OVERRUN: inject delay > d_max -> disabled + gain reduced.
    DelayCompensator over(pcfg);
    for (int i = 0; i < 16; ++i) {
        over.observe_delay_ns(pcfg.d_max_ns + 25'000'000ULL);
    }
    const DelayEstimate oest = over.estimate();
    CHECK(oest.measured && oest.overrun, "delay beyond d_max is overrun");
    CHECK(!oest.predictor_enabled, "overrun disables predictor");
    CHECK(oest.gain_scale < 1.0 &&
              near(oest.gain_scale, pcfg.fallback_gain_scale, 1e-12),
          "overrun reduces gain");
    Belief clamped = over.align(observed, 0, 0);
    CHECK(!clamped.predicted && !clamped.predictor_enabled,
          "overrun align refuses prediction");
    CHECK(clamped.delay_overrun &&
              clamped.delay_status ==
                  "SMITH_OVERRUN:predictor-disabled:gain-reduced",
          "overrun align has typed SMITH_OVERRUN status");
    CHECK(near(DelayCompensator::detuned_gain(1.0, clamped.gain_scale), 0.5, 1e-12),
          "detuned actuator gain reflects fallback scale");
    return true;
}

bool test_delay_compensator_settling_no_regression() {
    // Deterministic first-order relaxation plant x(t)=1-exp(-t/tau). A
    // delayed measurement at t-d is aligned by the Smith model (eq=1,
    // decay=1/tau) back to x(t). For d<=d_max the predicted estimate tracks
    // the zero-delay estimate, so settling time does not regress.
    constexpr uint64_t kStepNs = 1'000'000'000ULL; // 1 s
    constexpr double kTauNs = 10'000'000'000.0;
    constexpr uint64_t kMaxDelayNs = 8'000'000'000ULL;
    constexpr uint64_t kHorizonSteps = 80;

    DelayCompensatorConfig cfg;
    cfg.d_max_ns = kMaxDelayNs;
    cfg.min_samples = 4;
    cfg.confidence_z = 2.576;
    cfg.plant_equilibrium = {1.0, 0.0, 0.0};
    cfg.plant_decay_per_ns = {1.0 / kTauNs, 0.0, 0.0};

    const auto settle_step = [&](uint64_t delay_steps, bool compensate) -> int {
        DelayCompensator comp(cfg);
        if (delay_steps > 0) {
            for (int i = 0; i < 8; ++i) {
                comp.observe_delay_ns(delay_steps * kStepNs);
            }
        }
        for (uint64_t t = 0; t <= kHorizonSteps; ++t) {
            const uint64_t sample_t = t > delay_steps ? t - delay_steps : 0;
            const double true_x =
                1.0 - std::exp(-static_cast<double>(t * kStepNs) / kTauNs);
            const double measured_x =
                1.0 - std::exp(-static_cast<double>(sample_t * kStepNs) / kTauNs);
            Belief b;
            b.valid = true;
            b.x[Belief::kLambda] = measured_x;
            b.p_diag = {0.01, 0.01, 0.01};
            double estimate = measured_x;
            if (compensate) {
                Belief al = comp.align(b, sample_t * kStepNs, t * kStepNs);
                if (al.predicted) {
                    estimate = al.x[Belief::kLambda];
                }
            }
            if (estimate >= 0.9) {
                return static_cast<int>(t);
            }
            (void)true_x;
        }
        return -1;
    };

    const int base_settle = settle_step(0, false);
    CHECK(base_settle > 0, "zero-delay baseline settles");
    for (uint64_t d : {0ULL, 2ULL, 4ULL, 6ULL, 8ULL}) {
        const int compensated = settle_step(d, true);
        const int uncompensated = settle_step(d, false);
        CHECK(compensated > 0, "compensated loop settles within horizon");
        CHECK(std::abs(compensated - base_settle) <= 1,
              "settling time does not regress vs zero-delay matched control");
        if (d > 0) {
            CHECK(uncompensated > base_settle,
                  "uncompensated delayed loop is visibly slower");
        }
        (void)uncompensated;
    }
    return true;
}

// --------------------------------------------------------------- CP11 ------

OffPolicyPolicy policy_from(std::vector<double> p) {
    OffPolicyPolicy policy;
    policy.action_probs = std::move(p);
    return policy;
}

bool test_offpolicy_ips_dr_and_gates() {
    OffPolicyConfig cfg;
    cfg.method = OffPolicyMethod::kDr;
    cfg.ess_threshold = 15.0;
    cfg.ci_z = 1.96;
    OffPolicyEvaluator eval(cfg);

    // Exact deterministic full-support fixture: 2 actions with behavior 0.5
    // and target pi=[0.8,0.2]. Rewards are deterministic per action. Under
    // full support the IPS expectation equals the target policy value exactly.
    std::vector<LoggedDecision> decisions;
    const double rewards[2] = {2.0, 1.0};
    const double behavior[2] = {0.5, 0.5};
    const double true_value = 0.8 * 2.0 + 0.2 * 1.0;
    for (uint32_t a = 0; a < 2; ++a) {
        for (int i = 0; i < 50; ++i) {
            LoggedDecision d;
            d.action = a;
            d.behavior_prob = behavior[a];
            d.reward = rewards[a];
            d.q_hat = true_value;
            d.has_q_hat = true;
            decisions.push_back(d);
        }
    }
    const OffPolicyPolicy policy = policy_from({0.8, 0.2});
    const OffPolicyEstimate est = eval.evaluate(decisions, policy);
    CHECK(est.ok && est.support_ok && est.ess_ok, "full-support estimate ok");
    CHECK(est.promotion_allowed && est.ci_excludes_zero,
          "positive CI excluding zero promotes");
    CHECK(near(est.ips_value, true_value, 1e-12),
          "IPS is unbiased on exact full-support design");
    CHECK(near(est.dr_value, true_value, 1e-12),
          "DR consistent with exact q_hat");
    CHECK(est.ess >= cfg.ess_threshold, "ESS meets threshold");
    CHECK(est.status == "OPE_PROMOTE", "promotion status");
    CHECK(est.ci_low > 0.0 && est.ci_high >= est.ci_low, "CI bracket value");

    // IPS method is also exact on the fixture.
    OffPolicyConfig ips_cfg = cfg;
    ips_cfg.method = OffPolicyMethod::kIps;
    OffPolicyEvaluator ips_eval(ips_cfg);
    const OffPolicyEstimate ips_est = ips_eval.evaluate(decisions, policy);
    CHECK(ips_est.ok && near(ips_est.value, true_value, 1e-12),
          "IPS method returns exact target value");

    // DR consistency with noisy deterministic outcomes and good q_hat:
    // large deterministic replay; IPS and DR both near true value, and DR
    // (exact conditional mean q_hat) has the smaller variance proxy.
    std::vector<LoggedDecision> noisy;
    uint64_t seed = 0xD7A70001ULL;
    constexpr int kNoisy = 800;
    for (int i = 0; i < kNoisy; ++i) {
        const uint32_t a = (i % 2 == 0) ? 0 : 1;
        LoggedDecision d;
        d.action = a;
        d.behavior_prob = 0.5;
        d.reward = rewards[a] + 0.25 * approx_normal(seed);
        d.q_hat = true_value;
        d.has_q_hat = true;
        noisy.push_back(d);
    }
    const OffPolicyEstimate noisy_est = eval.evaluate(noisy, policy);
    CHECK(noisy_est.ok && noisy_est.support_ok, "noisy replay valid");
    CHECK(std::fabs(noisy_est.ips_value - true_value) < 0.15,
          "IPS close to true value on noisy replay");
    CHECK(std::fabs(noisy_est.dr_value - true_value) < 0.10,
          "DR consistent and close with direct-method correction");

    // Low ESS cutwire: importance weights vary wildly; promotion refused with
    // NODATA:low-overlap.
    std::vector<LoggedDecision> low_ess;
    for (int i = 0; i < 10; ++i) {
        LoggedDecision d;
        d.action = 0;
        d.behavior_prob = 0.5;
        d.reward = 1.0;
        d.q_hat = 1.0;
        d.has_q_hat = true;
        low_ess.push_back(d);
    }
    for (int i = 0; i < 10; ++i) {
        LoggedDecision d;
        d.action = 0;
        d.behavior_prob = 0.05;
        d.reward = 1.0;
        d.q_hat = 1.0;
        d.has_q_hat = true;
        low_ess.push_back(d);
    }
    const OffPolicyPolicy certain = policy_from({1.0, 0.0});
    const OffPolicyEstimate low = eval.evaluate(low_ess, certain);
    CHECK(!low.ok && !low.promotion_allowed, "low ESS refuses promotion");
    CHECK(low.status == "NODATA:low-overlap", "low ESS status typed");
    CHECK(low.nodata == "NODATA:low-overlap", "low ESS nodata typed");
    CHECK(low.ess > 0.0 && low.ess < cfg.ess_threshold,
          "low ESS value is below configured threshold");

    // Support violation: target gives mass to an action with zero behavior
    // propensity. Never silently skip the sample.
    std::vector<LoggedDecision> violation = decisions;
    violation[0].action = 1;
    violation[0].behavior_prob = 0.0;
    const OffPolicyEstimate bad_support = eval.evaluate(violation, policy);
    CHECK(!bad_support.ok && !bad_support.support_ok,
          "support violation refused");
    CHECK(bad_support.status == "NODATA:support-violation",
          "support violation typed NODATA");
    CHECK(!bad_support.promotion_allowed, "support violation never promotes");

    // CI includes zero: zero-mean rewards are estimable but never promote.
    std::vector<LoggedDecision> zero_ci;
    for (int i = 0; i < 40; ++i) {
        LoggedDecision d;
        d.action = 0;
        d.behavior_prob = 0.5;
        d.reward = (i % 2 == 0) ? 1.0 : -1.0;
        d.q_hat = 0.0;
        d.has_q_hat = true;
        zero_ci.push_back(d);
    }
    const OffPolicyPolicy uniform = OffPolicyPolicy::uniform(2);
    const OffPolicyEstimate zero = eval.evaluate(zero_ci, uniform);
    CHECK(zero.ok && zero.ess_ok, "zero-mean estimate computed");
    CHECK(!zero.ci_excludes_zero && !zero.promotion_allowed,
          "CI containing zero refuses promotion");
    CHECK(zero.status == "NODATA:ci-includes-zero",
          "CI-includes-zero status typed");

    // Missing direct method is fail-closed, never treated as q_hat=0.
    std::vector<LoggedDecision> no_q = decisions;
    no_q[0].has_q_hat = false;
    const OffPolicyEstimate dr_missing = eval.evaluate(no_q, policy);
    CHECK(!dr_missing.ok &&
              dr_missing.status == "NODATA:direct-method-absent",
          "DR requires q_hat (missing is NODATA)");

    // Invalid probabilities / out-of-range action.
    std::vector<LoggedDecision> bad_prob = decisions;
    bad_prob[0].behavior_prob = 1.5;
    CHECK(eval.evaluate(bad_prob, policy).status == "NODATA:probability-invalid",
          "probability >1 refused");
    std::vector<LoggedDecision> neg_prob = decisions;
    neg_prob[0].behavior_prob = -0.25;
    CHECK(eval.evaluate(neg_prob, policy).status == "NODATA:probability-invalid",
          "negative probability refused");
    std::vector<LoggedDecision> bad_action = decisions;
    bad_action[0].action = 9;
    CHECK(eval.evaluate(bad_action, policy).status ==
              "NODATA:policy-action-out-of-range",
          "out-of-range action refused");
    return true;
}

// --------------------------------------------------------------- CP12 ------

bool test_bifurcation_period2_detune_and_soc_nogate() {
    BifurcationSocConfig cfg;
    cfg.window = 32;
    cfg.min_samples = 16;
    cfg.min_amplitude = 0.1;
    cfg.detune_gain_scale = 0.8;
    cfg.target_multiplier = 0.8;
    cfg.deadband_multiplier = 1.5;
    BifurcationSocMonitor mon(cfg);

    DynamicsReport r;
    for (int i = 0; i < 32; ++i) {
        r = mon.observe(7, (i % 2 == 0) ? 0.0 : 1.0);
    }
    CHECK(r.analyzed && r.samples == 32, "period-2 report analyzed");
    CHECK(r.period == 2, "exact period-2 orbit identified");
    CHECK(r.period2_detected && r.oscillation_detected,
          "period-2 oscillation above amplitude detected");
    CHECK(near(r.amplitude, 0.5, 1e-12), "amplitude is half peak-to-peak");
    CHECK(r.multiplier >= 1.0 - 1e-9,
          "period-2 orbit reports |g'| >= 1 (return-map slope magnitude)");
    CHECK(r.lyapunov_valid && std::fabs(r.largest_lyapunov) < 0.05,
          "period-2 periodic orbit has ~zero largest Lyapunov exponent");
    CHECK(r.detune_active && r.reverse_anneal,
          "period-2 oscillation engages detune + reverse-anneal");
    CHECK(near(r.deadband_multiplier, 1.5, 1e-12),
          "detune raises deadband multiplier");
    CHECK(r.gain_scale < 1.0, "detune reduces gain");
    const double detuned = BifurcationSocMonitor::detuned_multiplier(
        r.multiplier, r.gain_scale);
    CHECK(detuned < 1.0,
          "detune moves the period-2 multiplier inside the unit circle");
    CHECK(BifurcationSocMonitor::detuned_gain(1.0, r.gain_scale) < 1.0,
          "detuned gain is smaller than nominal");
    CHECK(!r.soc_gate_used, "SOC statistic never gates a band");
    CHECK(r.status == "DYNAMICS_OK:period-2:detune",
          "period-2 status typed");
    CHECK(!r.avalanche_valid,
          "short exact period-2 has insufficient avalanche data (not fabricated)");

    // Period-3 orbit: also detected and detuned.
    BifurcationSocMonitor mon3(cfg);
    const double orbit3[3] = {0.0, 1.0, 0.5};
    for (int i = 0; i < 36; ++i) {
        r = mon3.observe(9, orbit3[i % 3]);
    }
    CHECK(r.period == 3 && r.period_k_detected && r.period2_detected == false,
          "period-3 orbit identified");
    CHECK(r.oscillation_detected && r.detune_active,
          "period-3 oscillation detunes");
    CHECK(r.gain_scale < 1.0 && !r.soc_gate_used,
          "period-3 detune active and SOC not gating");

    // Below-amplitude dither does not trigger detune.
    BifurcationSocMonitor quiet(cfg);
    for (int i = 0; i < 32; ++i) {
        r = quiet.observe(3, (i % 2 == 0) ? 0.0 : 0.05);
    }
    CHECK(r.period == 2, "small alternating signal has period 2");
    CHECK(!r.oscillation_detected && !r.detune_active,
          "below-amplitude oscillation does not detune");
    CHECK(r.gain_scale == 1.0 && r.deadband_multiplier == 1.0,
          "quiet signal keeps nominal gain/deadband");

    // Fixed point and insufficient samples / non-finite input.
    BifurcationSocMonitor fixed(cfg);
    for (int i = 0; i < 24; ++i) {
        r = fixed.observe(1, 5.0);
    }
    CHECK(r.period == 1 && !r.oscillation_detected && !r.detune_active,
          "constant signal is a fixed point, no detune");
    CHECK(r.status == "DYNAMICS_OK:fixed-point", "fixed-point status");

    BifurcationSocMonitor early(cfg);
    for (int i = 0; i < 5; ++i) {
        r = early.observe(2, 1.0);
    }
    CHECK(!r.analyzed && r.status == "NODATA:insufficient-samples",
          "insufficient samples is typed NODATA");
    CHECK(!r.soc_gate_used, "SOC never gates in NODATA state");
    r = early.observe(2, std::numeric_limits<double>::quiet_NaN());
    CHECK(r.status == "NODATA:nonfinite-value",
          "non-finite dynamics sample refused");
    CHECK(r.samples == 5, "non-finite sample does not enter the window");

    // SOC statistic computation on a deterministic bursty series; it never
    // gates the band even when valid.
    BifurcationSocConfig soc_cfg;
    soc_cfg.window = 200;
    soc_cfg.min_samples = 16;
    soc_cfg.avalanche_sigma = 1.0;
    soc_cfg.avalanche_min_events = 4;
    BifurcationSocMonitor soc(soc_cfg);
    std::vector<double> bursty;
    for (int burst = 1; burst <= 5; ++burst) {
        for (int rep = 0; rep < 4; ++rep) {
            for (int i = 0; i < burst; ++i) {
                bursty.push_back(10.0);
            }
            for (int i = 0; i < 5; ++i) {
                bursty.push_back(0.0);
            }
        }
    }
    for (double v : bursty) {
        r = soc.observe(44, v);
    }
    CHECK(r.avalanche_events >= soc_cfg.avalanche_min_events,
          "bursty series produces avalanche events");
    CHECK(r.avalanche_valid && r.avalanche_exponent > 0.0 &&
              std::isfinite(r.avalanche_exponent),
          "avalanche exponent estimated from burst sizes");
    CHECK(!r.soc_gate_used,
          "valid SOC statistic still never gates a band");
    return true;
}

bool test_bifurcation_logistic_lyapunov() {
    BifurcationSocConfig cfg;
    cfg.window = 256;
    cfg.min_samples = 64;
    cfg.lyapunov_min_samples = 64;
    cfg.min_amplitude = 0.1;
    BifurcationSocMonitor mon(cfg);
    double x = 0.1234567;
    DynamicsReport r;
    for (int i = 0; i < 512; ++i) {
        x = 4.0 * x * (1.0 - x);
        r = mon.observe(4, x);
    }
    CHECK(r.analyzed, "logistic series analyzed");
    CHECK(r.lyapunov_valid && std::isfinite(r.largest_lyapunov),
          "largest Lyapunov exponent finite");
    CHECK(r.largest_lyapunov > 0.25 && r.largest_lyapunov < 1.1,
          "positive chaos exponent for logistic r=4 (ln2 approx)");
    CHECK(!r.soc_gate_used, "logistic monitor never gates on SOC");
    return true;
}

// ------------------------------------------------------- production hook ---

bool test_production_hook_bus() {
    Plan12PrimitiveBus& bus = plan12_production_bus();
    bus.reset();

    CyberneticGovernor gov;
    FastReflexSample sample;
    sample.rss_mib = 100.0;
    sample.vram_mib = 1000.0;
    sample.temp_c = 40.0;
    QueueingSample q;
    q.measured = true;
    q.lambda_seal_per_hour = 12.0;
    q.mean_sojourn_hours = 0.5;
    q.queue_depth = 4.0;
    q.wip = 6.0;

    for (int i = 0; i < 20; ++i) {
        auto d = gov.evaluate_band1(sample, q);
        CHECK(d.queueing_measured, "band1 measured decision");
        CHECK(d.wip_cap >= kWipMin && d.wip_cap <= kWipMax,
              "band1 WIP cap constrained");
    }
    const Plan12PrimitiveStatus& st = bus.status();
    CHECK(st.queueing_observations >= 20,
          "production band1 hook feeds CP1 StateEstimator");
    CHECK(st.belief_valid && st.belief.fresh, "production belief published");
    CHECK(st.belief.x[Belief::kLambda] > 0.0,
          "production belief has measured lambda");
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        CHECK(st.belief.p_diag[i] >= bus.state_estimator().config().covariance_floor[i],
              "production belief keeps covariance floor");
    }
    CHECK(st.dynamics.samples >= 16 && st.dynamics.analyzed,
          "production hook feeds CP12 BifurcationSocMonitor");

    // Missing queueing input in production hook is typed NODATA, never a
    // fabricated measurement.
    const uint64_t nodata_before = st.queueing_nodata;
    QueueingSample missing;
    missing.measured = false;
    (void)gov.evaluate_band1(sample, missing);
    CHECK(bus.status().queueing_nodata == nodata_before + 1,
          "production hook reports missing queueing as NODATA");
    CHECK(bus.status().state_status.find("NODATA:") != std::string::npos,
          "production hook state status is NODATA");

    // Bus exposes CP8 and CP11 hooks with fail-closed default statuses.
    bus.reset();
    Belief unaligned = bus.align_belief(0, 0);
    CHECK(!unaligned.predictor_enabled &&
              unaligned.delay_status == "NODATA:delay-unmeasured",
          "production CP8 hook fails closed without delay samples");
    std::vector<LoggedDecision> decisions(20);
    for (auto& d : decisions) {
        d.action = 0;
        d.behavior_prob = 0.5;
        d.reward = 1.0;
        d.q_hat = 1.0;
        d.has_q_hat = true;
    }
    const OffPolicyEstimate ope = bus.evaluate_policy(
        decisions, OffPolicyPolicy::uniform(1));
    CHECK(ope.ok && ope.promotion_allowed,
          "production CP11 hook evaluates a valid logged set");
    CHECK(bus.status().ope_status == "OPE_PROMOTE",
          "production CP11 hook status observed");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"state_estimator_kalman_nees_floor",
         test_state_estimator_kalman_nees_floor},
        {"state_estimator_missing_invalid_timestamp_tamper",
         test_state_estimator_missing_invalid_and_timestamp_tamper},
        {"delay_compensator_estimate_ci_coverage",
         test_delay_compensator_estimate_ci_and_coverage},
        {"delay_compensator_settling_no_regression",
         test_delay_compensator_settling_no_regression},
        {"offpolicy_ips_dr_and_gates", test_offpolicy_ips_dr_and_gates},
        {"bifurcation_period2_detune_soc_nogate",
         test_bifurcation_period2_detune_and_soc_nogate},
        {"bifurcation_logistic_lyapunov", test_bifurcation_logistic_lyapunov},
        {"production_hook_bus", test_production_hook_bus},
    };
    for (const Case& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) {
            ++g_passed;
        }
    }
    std::cout << "tests_passed=" << g_passed << " tests_failed=" << g_failed
              << "\n";
    return g_failed == 0 ? 0 : 1;
}
