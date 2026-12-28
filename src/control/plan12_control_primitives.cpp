#include "cyber/plan12_control_primitives.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <string>
#include <utility>

namespace cyber::control {

namespace {

constexpr double kEps = 1e-12;

bool finite_positive(double v) {
    return std::isfinite(v) && v > 0.0;
}

bool finite_nonnegative(double v) {
    return std::isfinite(v) && v >= 0.0;
}

double clamp_floor(double v, double floor_value) {
    if (!std::isfinite(v) || v < floor_value) {
        return floor_value;
    }
    return v;
}

} // namespace

/* ============================================================================
 * CP1 - StateEstimator
 * ============================================================================ */

std::string_view regime_name(Regime regime) noexcept {
    switch (regime) {
        case Regime::kNormal:   return "normal";
        case Regime::kSlow:     return "slow";
        case Regime::kStuck:    return "stuck";
        case Regime::kRecovery: return "recovery";
        case Regime::kCount:    break;
    }
    return "unknown";
}

StateObservation StateObservation::from_queueing(double lambda, double sojourn_hours,
                                                 double queue_depth,
                                                 uint64_t observed_ns) noexcept {
    StateObservation obs;
    obs.observed_ns = observed_ns;
    obs.lambda = lambda;
    obs.lead_time = sojourn_hours;
    obs.queue_depth = queue_depth;
    obs.has_lambda = finite_positive(lambda);
    obs.has_lead_time = finite_positive(sojourn_hours);
    obs.has_queue = finite_nonnegative(queue_depth);
    return obs;
}

StateEstimator::StateEstimator(StateEstimatorConfig config) : config_(config) {
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        if (!finite_positive(config_.covariance_floor[i])) {
            config_.covariance_floor[i] = 1e-12;
        }
        if (!finite_nonnegative(config_.process_noise[i])) {
            config_.process_noise[i] = 0.0;
        }
        if (!finite_positive(config_.measurement_noise[i])) {
            config_.measurement_noise[i] = 1e-12;
        }
        /* An initial prior is not a measurement; a non-finite prior must not
         * poison the filter, so fall back to the documented zero prior. */
        if (!std::isfinite(config_.initial_state[i])) {
            config_.initial_state[i] = 0.0;
        }
    }
    if (!finite_positive(config_.max_covariance)) {
        config_.max_covariance = 1e6;
    }
    if (!(config_.nees_chi2_lower >= 0.0) ||
        !(config_.nees_chi2_upper > config_.nees_chi2_lower)) {
        config_.nees_chi2_lower = 1.5708e-6;
        config_.nees_chi2_upper = 10.827566;
    }
    reset(Regime::kNormal);
}

void StateEstimator::clamp_covariance() {
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        if (!std::isfinite(belief_.p_diag[i]) ||
            belief_.p_diag[i] < config_.covariance_floor[i]) {
            belief_.p_diag[i] = config_.covariance_floor[i];
        } else if (belief_.p_diag[i] > config_.max_covariance) {
            belief_.p_diag[i] = config_.max_covariance;
        }
    }
}

void StateEstimator::refresh_diagnostics() {
    nees_mean_ = nees_count_ > 0 ? nees_sum_ / static_cast<double>(nees_count_) : 0.0;
    const double inside_fraction =
        nees_count_ > 0 ? static_cast<double>(nees_inside_) /
                              static_cast<double>(nees_count_)
                        : 0.0;
    double lag1 = 0.0;
    const double denom =
        std::sqrt(std::max(0.0, whiteness_den_prev_ * whiteness_den_curr_));
    if (denom > kEps && std::isfinite(denom)) {
        lag1 = whiteness_num_ / denom;
        if (!std::isfinite(lag1)) {
            lag1 = 0.0;
        }
    }
    whiteness_lag1_ = lag1;
    belief_.nees_mean = nees_mean_;
    belief_.nees_inside_fraction = inside_fraction;
    belief_.whiteness_lag1 = lag1;
    belief_.iss_bounded = true;
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        if (!std::isfinite(belief_.x[i]) ||
            !std::isfinite(belief_.p_diag[i]) ||
            belief_.p_diag[i] < config_.covariance_floor[i]) {
            belief_.iss_bounded = false;
        }
    }
}

void StateEstimator::reset(Regime regime) {
    const uint64_t next_epoch = belief_.epoch + 1;
    belief_ = Belief{};
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        belief_.x[i] = config_.initial_state[i];
        belief_.p_diag[i] = std::max(config_.initial_covariance[i],
                                     config_.covariance_floor[i]);
    }
    belief_.regime = static_cast<uint32_t>(regime);
    belief_.epoch = next_epoch;
    belief_.valid = false;
    belief_.fresh = false;
    belief_.status = "NODATA:state-not-observed";
    belief_.nodata_reason = "NODATA:state-not-observed";
    update_count_ = 0;
    nees_sum_ = 0.0;
    nees_count_ = 0;
    nees_inside_ = 0;
    whiteness_num_ = 0.0;
    whiteness_den_prev_ = 0.0;
    whiteness_den_curr_ = 0.0;
    have_prev_innovation_ = false;
    prev_innovation_ = 0.0;
    nees_mean_ = 0.0;
    whiteness_lag1_ = 0.0;
    ++resets_;
    clamp_covariance();
    refresh_diagnostics();
}

bool StateEstimator::in_physical_range(std::size_t coord, double value) const noexcept {
    if (coord == Belief::kQueue) {
        return finite_nonnegative(value);
    }
    return finite_positive(value);
}

Belief StateEstimator::update(const StateObservation& observation) {
    Belief out = belief_;

    if (observation.observed_ns != 0 && belief_.observed_ns != 0 &&
        observation.observed_ns < belief_.observed_ns) {
        ++rejected_updates_;
        out.fresh = false;
        out.status = "NODATA:state-observation-time-regression";
        out.nodata_reason = out.status;
        belief_ = out;
        return out;
    }

    std::array<bool, Belief::kN> use{false, false, false};
    std::array<double, Belief::kN> z{0.0, 0.0, 0.0};
    std::string invalid_names;
    std::string missing_names;
    const auto note = [](std::string& dst, const char* name) {
        if (!dst.empty()) {
            dst.push_back(',');
        }
        dst += name;
    };

    const auto consider = [&](std::size_t i, bool has, double value, const char* name) {
        if (!has) {
            note(missing_names, name);
            return;
        }
        if (!in_physical_range(i, value)) {
            note(invalid_names, name);
            return;
        }
        use[i] = true;
        z[i] = value;
    };
    consider(Belief::kLambda, observation.has_lambda, observation.lambda, "lambda");
    consider(Belief::kLeadTime, observation.has_lead_time, observation.lead_time, "lead_time");
    consider(Belief::kQueue, observation.has_queue, observation.queue_depth, "queue");

    const bool used_any = use[0] || use[1] || use[2];
    if (!used_any) {
        out.fresh = false;
        out.valid = belief_.valid;
        if (!invalid_names.empty()) {
            out.nodata_reason = "NODATA:state-observation-invalid:" + invalid_names;
        } else {
            out.nodata_reason = "NODATA:state-observation-absent";
        }
        out.status = out.nodata_reason;
        belief_ = out;
        return out;
    }

    /* Time update: random-walk state transition x'=x, P'=P+Q(process). */
    const double nees_sum_before = nees_sum_;
    const uint64_t nees_count_before = nees_count_;
    const uint64_t nees_inside_before = nees_inside_;
    const double whiteness_num_before = whiteness_num_;
    const double whiteness_den_prev_before = whiteness_den_prev_;
    const double whiteness_den_curr_before = whiteness_den_curr_;
    const bool have_prev_innovation_before = have_prev_innovation_;
    const double prev_innovation_before = prev_innovation_;
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        out.p_diag[i] += config_.process_noise[i];
    }
    clamp_covariance();

    double last_nees = 0.0;
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        if (!use[i]) {
            continue;
        }
        const double y = z[i] - out.x[i];
        const double s = out.p_diag[i] + config_.measurement_noise[i];
        if (!(s > 0.0) || !std::isfinite(s) || !std::isfinite(y)) {
            out.p_diag[i] = config_.covariance_floor[i];
            continue;
        }
        const double k_gain = out.p_diag[i] / s;
        out.x[i] += k_gain * y;
        /* Joseph-form scalar update keeps P positive. */
        const double p_new = (1.0 - k_gain) * (1.0 - k_gain) * out.p_diag[i] +
                             k_gain * k_gain * config_.measurement_noise[i];
        out.p_diag[i] = clamp_floor(p_new, config_.covariance_floor[i]);
        if (out.p_diag[i] > config_.max_covariance) {
            out.p_diag[i] = config_.max_covariance;
        }
        if (std::isfinite(out.x[i]) && out.x[i] < 0.0) {
            out.x[i] = 0.0;
        }

        const double norm_innov = y / std::sqrt(s);
        last_nees = norm_innov * norm_innov;
        if (std::isfinite(last_nees)) {
            ++nees_count_;
            nees_sum_ += last_nees;
            if (last_nees >= config_.nees_chi2_lower &&
                last_nees <= config_.nees_chi2_upper) {
                ++nees_inside_;
            }
        }
        if (have_prev_innovation_) {
            whiteness_num_ += norm_innov * prev_innovation_;
            whiteness_den_prev_ += prev_innovation_ * prev_innovation_;
            whiteness_den_curr_ += norm_innov * norm_innov;
        }
        prev_innovation_ = norm_innov;
        have_prev_innovation_ = true;
        out.measured[i] = true;
    }

    /* Never publish a non-finite belief: roll back the update and report typed
     * NODATA instead of a fabricated valid state. */
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        if (!std::isfinite(out.x[i]) || !std::isfinite(out.p_diag[i])) {
            nees_sum_ = nees_sum_before;
            nees_count_ = nees_count_before;
            nees_inside_ = nees_inside_before;
            whiteness_num_ = whiteness_num_before;
            whiteness_den_prev_ = whiteness_den_prev_before;
            whiteness_den_curr_ = whiteness_den_curr_before;
            have_prev_innovation_ = have_prev_innovation_before;
            prev_innovation_ = prev_innovation_before;
            out = belief_;
            out.fresh = false;
            out.status = "NODATA:state-nonfinite";
            out.nodata_reason = out.status;
            ++rejected_updates_;
            belief_ = out;
            return out;
        }
    }

    clamp_covariance();
    ++update_count_;
    out.update_count = update_count_;
    out.valid = true;
    out.fresh = true;
    if (observation.observed_ns != 0) {
        out.observed_ns = std::max(out.observed_ns, observation.observed_ns);
    }
    out.nees = last_nees;
    out.nees_samples = nees_count_;
    out.whiteness_samples = nees_count_ > 1 ? nees_count_ - 1 : 0;
    if (!missing_names.empty() || !invalid_names.empty()) {
        std::string detail;
        if (!invalid_names.empty()) {
            detail = "invalid=" + invalid_names;
        }
        if (!missing_names.empty()) {
            if (!detail.empty()) {
                detail.push_back(';');
            }
            detail += "missing=" + missing_names;
        }
        out.nodata_reason = "NODATA:state-partial:" + detail;
        out.status = "STATE_OK:partial:" + out.nodata_reason;
    } else {
        out.nodata_reason.clear();
        out.status = "STATE_OK:updated";
    }
    belief_ = out;
    refresh_diagnostics();
    belief_.nees = last_nees;
    belief_.nees_samples = nees_count_;
    belief_.whiteness_samples = nees_count_ > 1 ? nees_count_ - 1 : 0;
    return belief_;
}

/* ============================================================================
 * CP8 - DelayCompensator
 * ============================================================================ */

DelayCompensator::DelayCompensator(DelayCompensatorConfig config) : config_(config) {
    if (config_.min_samples < 2) {
        config_.min_samples = 2;
    }
    if (!finite_positive(config_.confidence_z)) {
        config_.confidence_z = 2.576;
    }
    if (!finite_positive(config_.fallback_gain_scale) ||
        config_.fallback_gain_scale > 1.0) {
        config_.fallback_gain_scale = 0.5;
    }
    refresh_estimate();
}

void DelayCompensator::reset() {
    samples_ = 0;
    mean_ns_ = 0.0;
    m2_ns2_ = 0.0;
    last_acked_ns_ = 0;
    have_acked_ = false;
    last_status_.clear();
    refresh_estimate();
}

bool DelayCompensator::observe_delay(uint64_t issued_ns, uint64_t acked_ns) {
    if (acked_ns < issued_ns) {
        last_status_ = "NODATA:delay-timestamp-regression";
        return false;
    }
    if (have_acked_ && acked_ns < last_acked_ns_) {
        last_status_ = "NODATA:delay-ack-regression";
        return false;
    }
    const double sample = static_cast<double>(acked_ns - issued_ns);
    if (!std::isfinite(sample)) {
        last_status_ = "NODATA:delay-nonfinite";
        return false;
    }
    const uint64_t n_before = samples_;
    ++samples_;
    const double delta = sample - mean_ns_;
    mean_ns_ += delta / static_cast<double>(samples_);
    m2_ns2_ += delta * (sample - mean_ns_);
    (void)n_before;
    last_acked_ns_ = acked_ns;
    have_acked_ = true;
    refresh_estimate();
    return true;
}

bool DelayCompensator::observe_delay_ns(uint64_t delay_ns) {
    const double sample = static_cast<double>(delay_ns);
    ++samples_;
    const double delta = sample - mean_ns_;
    mean_ns_ += delta / static_cast<double>(samples_);
    m2_ns2_ += delta * (sample - mean_ns_);
    refresh_estimate();
    return true;
}

void DelayCompensator::refresh_estimate() {
    DelayEstimate e;
    e.samples = static_cast<uint32_t>(samples_);
    e.d_max_ns = config_.d_max_ns;
    e.confidence = config_.confidence_z >= 2.576 ? 0.99
                   : (config_.confidence_z >= 1.96 ? 0.95 : 0.0);
    if (samples_ < config_.min_samples || samples_ < 2) {
        e.measured = false;
        e.predictor_enabled = false;
        e.overrun = false;
        e.gain_scale = config_.fallback_gain_scale;
        e.status = "NODATA:delay-insufficient-samples";
        estimate_ = e;
        last_status_ = e.status;
        return;
    }
    const double variance =
        std::max(0.0, m2_ns2_ / static_cast<double>(samples_ - 1));
    const double ci_half =
        config_.confidence_z * std::sqrt(variance / static_cast<double>(samples_));
    e.measured = true;
    e.d_hat_ns = mean_ns_;
    e.variance_ns2 = variance;
    e.ci_half_width_ns = ci_half;
    e.ci_low_ns = std::max(0.0, mean_ns_ - ci_half);
    e.ci_high_ns = mean_ns_ + ci_half;
    e.overrun = e.ci_high_ns > static_cast<double>(config_.d_max_ns) ||
                mean_ns_ > static_cast<double>(config_.d_max_ns);
    if (e.overrun) {
        e.predictor_enabled = false;
        e.gain_scale = config_.fallback_gain_scale;
        e.status = "SMITH_OVERRUN:predictor-disabled:gain-reduced";
    } else {
        e.predictor_enabled = true;
        e.gain_scale = 1.0;
        e.status = "SMITH_OK:delay-measured";
    }
    estimate_ = e;
    last_status_ = e.status;
}

Belief DelayCompensator::align(const Belief& observed, uint64_t observed_at_ns,
                               uint64_t now_ns) {
    Belief out = observed;
    out.predicted = false;
    out.predictor_enabled = estimate_.predictor_enabled;
    out.delay_overrun = estimate_.overrun;
    out.gain_scale = estimate_.gain_scale;
    out.horizon_ns = 0;

    const auto disable = [&](const char* status, bool overrun) {
        out.predicted = false;
        out.predictor_enabled = false;
        out.delay_overrun = overrun;
        out.gain_scale = config_.fallback_gain_scale;
        out.horizon_ns = 0;
        out.delay_status = status;
        out.status = status;
        last_status_ = status;
        return out;
    };

    if (!estimate_.measured) {
        return disable("NODATA:delay-unmeasured", false);
    }
    if (estimate_.overrun ||
        estimate_.ci_high_ns > static_cast<double>(config_.d_max_ns) ||
        estimate_.d_hat_ns > static_cast<double>(config_.d_max_ns)) {
        return disable("SMITH_OVERRUN:predictor-disabled:gain-reduced", true);
    }
    if (!observed.valid) {
        return disable("NODATA:belief-invalid", false);
    }
    if (observed_at_ns > now_ns) {
        return disable("NODATA:delay-timestamp-inversion", false);
    }
    if (now_ns - observed_at_ns > config_.d_max_ns) {
        return disable("SMITH_STALE:predictor-disabled:gain-reduced", true);
    }

    const uint64_t horizon =
        static_cast<uint64_t>(std::llround(std::max(0.0, estimate_.d_hat_ns)));
    if (horizon > config_.d_max_ns) {
        return disable("SMITH_OVERRUN:predictor-disabled:gain-reduced", true);
    }

    const double h_ns = static_cast<double>(horizon);
    for (std::size_t i = 0; i < Belief::kN; ++i) {
        if (!std::isfinite(out.x[i])) {
            return disable("NODATA:plant-model-nonfinite", false);
        }
        const double decay_rate = std::max(0.0, config_.plant_decay_per_ns[i]);
        const double decay = std::exp(-decay_rate * h_ns);
        const double eq = config_.plant_equilibrium[i];
        const double drift = config_.plant_drift_per_ns[i];
        const double predicted = eq + (out.x[i] - eq) * decay + drift * h_ns;
        if (!std::isfinite(predicted)) {
            return disable("NODATA:plant-model-nonfinite", false);
        }
        out.x[i] = predicted;
    }
    out.predicted = true;
    out.predictor_enabled = true;
    out.delay_overrun = false;
    out.gain_scale = 1.0;
    out.horizon_ns = horizon;
    out.observed_ns = observed_at_ns + horizon;
    out.delay_status = "SMITH_OK:delay-compensated";
    out.status = "BELIEF_ALIGNED:delay-compensated";
    last_status_ = out.delay_status;
    return out;
}

double DelayCompensator::detuned_gain(double gain, double gain_scale) noexcept {
    if (!std::isfinite(gain) || !std::isfinite(gain_scale) || gain_scale < 0.0) {
        return 0.0;
    }
    return gain * gain_scale;
}

/* ============================================================================
 * CP11 - OffPolicyEvaluator
 * ============================================================================ */

OffPolicyPolicy OffPolicyPolicy::uniform(uint32_t actions) {
    OffPolicyPolicy p;
    if (actions == 0) {
        return p;
    }
    p.action_probs.assign(actions, 1.0 / static_cast<double>(actions));
    return p;
}

OffPolicyEstimate OffPolicyEvaluator::evaluate(std::span<const LoggedDecision> decisions,
                                               const OffPolicyPolicy& policy) const {
    OffPolicyEstimate out;
    out.method = config_.method;
    out.n = decisions.size();

    const auto fail = [&](std::string reason) {
        out.ok = false;
        out.promotion_allowed = false;
        out.status = reason;
        out.nodata = reason;
        return out;
    };

    if (out.n < config_.min_samples) {
        return fail("NODATA:insufficient-logged-decisions");
    }
    if (!finite_positive(config_.ci_z) || !finite_positive(config_.ess_threshold)) {
        return fail("NODATA:evaluator-config-invalid");
    }

    std::vector<double> weights;
    weights.reserve(out.n);
    double weight_sum = 0.0;
    double weight_sq = 0.0;

    for (const LoggedDecision& d : decisions) {
        if (d.action >= policy.action_probs.size()) {
            return fail("NODATA:policy-action-out-of-range");
        }
        const double target_p = policy.action_probs[d.action];
        const double behavior_p = d.behavior_prob;
        if (!std::isfinite(target_p) || !std::isfinite(behavior_p) ||
            target_p < 0.0 || target_p > 1.0 || behavior_p < 0.0 ||
            behavior_p > 1.0) {
            return fail("NODATA:probability-invalid");
        }
        if (!std::isfinite(d.reward)) {
            return fail("NODATA:reward-nonfinite");
        }
        if (config_.method == OffPolicyMethod::kDr &&
            (!d.has_q_hat || !std::isfinite(d.q_hat))) {
            return fail("NODATA:direct-method-absent");
        }
        if (behavior_p <= 0.0) {
            out.support_ok = false;
            return fail("NODATA:support-violation");
        }
        const double w = target_p / behavior_p;
        if (!std::isfinite(w) || w < 0.0) {
            out.support_ok = false;
            return fail("NODATA:support-violation");
        }
        weights.push_back(w);
        weight_sum += w;
        weight_sq += w * w;
    }

    out.support_ok = true;
    out.weight_sum = weight_sum;
    out.weight_sq_sum = weight_sq;
    out.ess = weight_sq > 0.0 ? (weight_sum * weight_sum) / weight_sq : 0.0;

    const double n = static_cast<double>(out.n);
    const auto sample_ci = [&](const std::vector<double>& y, double* value,
                               double* ci_low, double* ci_high) -> bool {
        double mean = 0.0;
        for (double v : y) {
            if (!std::isfinite(v)) {
                return false;
            }
            mean += v;
        }
        mean /= n;
        double var = 0.0;
        for (double v : y) {
            const double d = v - mean;
            var += d * d;
        }
        var /= static_cast<double>(out.n - 1);
        const double se = std::sqrt(std::max(0.0, var) / n);
        const double half = config_.ci_z * se;
        *value = mean;
        *ci_low = mean - half;
        *ci_high = mean + half;
        return std::isfinite(mean) && std::isfinite(half);
    };

    std::vector<double> ips_terms;
    std::vector<double> dr_terms;
    ips_terms.reserve(out.n);
    dr_terms.reserve(out.n);
    for (std::size_t i = 0; i < out.n; ++i) {
        const LoggedDecision& d = decisions[i];
        const double w = weights[i];
        ips_terms.push_back(w * d.reward);
        const double q = d.has_q_hat && std::isfinite(d.q_hat) ? d.q_hat : 0.0;
        dr_terms.push_back(q + w * (d.reward - q));
    }
    if (!sample_ci(ips_terms, &out.ips_value, &out.ips_ci_low, &out.ips_ci_high)) {
        return fail("NODATA:ips-estimate-nonfinite");
    }
    if (!sample_ci(dr_terms, &out.dr_value, &out.dr_ci_low, &out.dr_ci_high)) {
        return fail("NODATA:dr-estimate-nonfinite");
    }

    if (config_.method == OffPolicyMethod::kIps) {
        out.value = out.ips_value;
        out.ci_low = out.ips_ci_low;
        out.ci_high = out.ips_ci_high;
    } else {
        out.value = out.dr_value;
        out.ci_low = out.dr_ci_low;
        out.ci_high = out.dr_ci_high;
    }

    out.ess_ok = out.ess >= config_.ess_threshold;
    if (!out.ess_ok) {
        out.ok = false;
        out.promotion_allowed = false;
        out.status = "NODATA:low-overlap";
        out.nodata = out.status;
        return out;
    }

    out.ok = true;
    out.ci_excludes_zero =
        (out.ci_low > 0.0 || out.ci_high < 0.0);
    if (!out.ci_excludes_zero) {
        out.promotion_allowed = false;
        out.status = "NODATA:ci-includes-zero";
        out.nodata = out.status;
        return out;
    }
    out.promotion_allowed = true;
    out.status = "OPE_PROMOTE";
    out.nodata.clear();
    return out;
}

/* ============================================================================
 * CP12 - BifurcationSocMonitor
 * ============================================================================ */

double BifurcationSocMonitor::estimate_lyapunov(const std::vector<double>& xs,
                                                bool* valid) const {
    *valid = false;
    const std::size_t n = xs.size();
    if (n < static_cast<std::size_t>(config_.lyapunov_min_samples) || n < 8) {
        return 0.0;
    }

    struct Neighbor {
        double dist;
        std::size_t j;
    };
    double sum_log = 0.0;
    std::size_t used = 0;
    constexpr std::size_t kNeighbors = 6;

    for (std::size_t t = 0; t + 1 < n; ++t) {
        std::vector<Neighbor> nb;
        nb.reserve(n);
        for (std::size_t j = 0; j + 1 < n; ++j) {
            if (j == t || (j > t ? j - t : t - j) <= 1) {
                continue;
            }
            nb.push_back({std::fabs(xs[j] - xs[t]), j});
        }
        if (nb.size() < 3) {
            continue;
        }
        const std::size_t take = std::min(kNeighbors, nb.size());
        std::partial_sort(nb.begin(), nb.begin() + static_cast<std::ptrdiff_t>(take),
                          nb.end(), [](const Neighbor& a, const Neighbor& b) {
                              return a.dist < b.dist;
                          });
        double mean_x = 0.0;
        double mean_y = 0.0;
        for (std::size_t i = 0; i < take; ++i) {
            mean_x += xs[nb[i].j];
            mean_y += xs[nb[i].j + 1];
        }
        mean_x /= static_cast<double>(take);
        mean_y /= static_cast<double>(take);
        double var = 0.0;
        double cov = 0.0;
        for (std::size_t i = 0; i < take; ++i) {
            const double dx = xs[nb[i].j] - mean_x;
            const double dy = xs[nb[i].j + 1] - mean_y;
            var += dx * dx;
            cov += dx * dy;
        }
        if (var <= 1e-12) {
            continue;
        }
        const double slope = cov / var;
        if (std::isfinite(slope) && std::fabs(slope) > 1e-9) {
            sum_log += std::log(std::fabs(slope));
            ++used;
        }
    }

    if (used >= std::max<std::size_t>(3, n / 20)) {
        *valid = true;
        return sum_log / static_cast<double>(used);
    }

    /* Degenerate/periodic fallback: global return-map slope. For an exact
     * period-2 orbit this is -1, i.e. lambda = log(1) = 0. */
    double mean_x = 0.0;
    double mean_y = 0.0;
    for (std::size_t i = 0; i + 1 < n; ++i) {
        mean_x += xs[i];
        mean_y += xs[i + 1];
    }
    const double count = static_cast<double>(n - 1);
    mean_x /= count;
    mean_y /= count;
    double var = 0.0;
    double cov = 0.0;
    for (std::size_t i = 0; i + 1 < n; ++i) {
        const double dx = xs[i] - mean_x;
        const double dy = xs[i + 1] - mean_y;
        var += dx * dx;
        cov += dx * dy;
    }
    if (var <= 1e-12) {
        return 0.0;
    }
    const double slope = cov / var;
    if (!std::isfinite(slope) || std::fabs(slope) <= 1e-9) {
        return 0.0;
    }
    *valid = true;
    return std::log(std::fabs(slope));
}

double BifurcationSocMonitor::estimate_avalanche(const std::vector<double>& xs,
                                                 uint32_t* events,
                                                 bool* valid) const {
    *events = 0;
    *valid = false;
    if (xs.empty()) {
        return 0.0;
    }
    double mean = 0.0;
    for (double x : xs) {
        mean += x;
    }
    mean /= static_cast<double>(xs.size());
    double var = 0.0;
    for (double x : xs) {
        const double d = x - mean;
        var += d * d;
    }
    var /= static_cast<double>(xs.size());
    const double sd = std::sqrt(std::max(0.0, var));
    if (!(sd > 1e-12)) {
        return 0.0;
    }
    const double threshold = config_.avalanche_sigma * sd;
    if (!(threshold > 1e-12)) {
        return 0.0;
    }

    std::vector<double> sizes;
    double current = 0.0;
    bool in_run = false;
    for (double x : xs) {
        const double dev = std::fabs(x - mean);
        if (dev > threshold) {
            current += dev / threshold;
            in_run = true;
        } else if (in_run) {
            sizes.push_back(current);
            current = 0.0;
            in_run = false;
        }
    }
    if (in_run) {
        sizes.push_back(current);
    }
    *events = static_cast<uint32_t>(sizes.size());
    if (sizes.size() < config_.avalanche_min_events) {
        return 0.0;
    }

    std::vector<double> unique = sizes;
    std::sort(unique.begin(), unique.end());
    unique.erase(std::unique(unique.begin(), unique.end(),
                             [](double a, double b) {
                                 return std::fabs(a - b) <= 1e-12;
                             }),
                 unique.end());
    if (unique.size() < 2) {
        return 0.0;
    }

    /* Tail CCDF regression: log P(S>=s) = c - alpha*log(s). */
    double sum_x = 0.0;
    double sum_y = 0.0;
    double sum_xx = 0.0;
    double sum_xy = 0.0;
    for (double s : unique) {
        if (!(s > 0.0)) {
            continue;
        }
        std::size_t count = 0;
        for (double v : sizes) {
            if (v >= s) {
                ++count;
            }
        }
        const double ccdf = static_cast<double>(count) / static_cast<double>(sizes.size());
        if (!(ccdf > 0.0)) {
            continue;
        }
        const double lx = std::log(s);
        const double ly = std::log(ccdf);
        sum_x += lx;
        sum_y += ly;
        sum_xx += lx * lx;
        sum_xy += lx * ly;
    }
    const double m = static_cast<double>(unique.size());
    const double denom = m * sum_xx - sum_x * sum_x;
    if (std::fabs(denom) <= 1e-12) {
        return 0.0;
    }
    const double slope = (m * sum_xy - sum_x * sum_y) / denom;
    if (!std::isfinite(slope)) {
        return 0.0;
    }
    const double alpha = -slope;
    if (!(alpha > 0.0) || !std::isfinite(alpha)) {
        return 0.0;
    }
    *valid = true;
    return alpha;
}

DynamicsReport BifurcationSocMonitor::analyze(SeriesState& state) const {
    DynamicsReport report;
    report.samples = static_cast<uint32_t>(state.window.size());
    report.soc_gate_used = false;
    const std::vector<double> xs(state.window.begin(), state.window.end());
    if (xs.size() < config_.min_samples) {
        report.analyzed = false;
        report.status = "NODATA:insufficient-samples";
        report.nodata = report.status;
        return report;
    }

    double mn = xs.front();
    double mx = xs.front();
    for (double x : xs) {
        mn = std::min(mn, x);
        mx = std::max(mx, x);
    }
    report.peak_to_peak = mx - mn;
    report.amplitude = 0.5 * report.peak_to_peak;
    report.analyzed = true;

    /* Period-k: smallest k whose shift residual is within tolerance of the
     * observed peak-to-peak range and whose phase levels are separated. */
    if (report.peak_to_peak <= 1e-12) {
        report.period = 1;
    } else {
        for (uint32_t k = 1; k <= config_.max_period; ++k) {
            if (xs.size() <= k) {
                break;
            }
            double sq = 0.0;
            std::size_t count = 0;
            for (std::size_t i = k; i < xs.size(); ++i) {
                const double d = xs[i] - xs[i - k];
                sq += d * d;
                ++count;
            }
            const double rms = std::sqrt(sq / static_cast<double>(std::max<std::size_t>(1, count)));
            if (rms <= config_.period_tolerance * report.peak_to_peak) {
                report.period = k;
                break;
            }
        }
    }
    report.oscillation_detected =
        report.period >= 2 && report.amplitude >= config_.min_amplitude;
    report.period2_detected = report.oscillation_detected && report.period == 2;
    report.period_k_detected = report.oscillation_detected && report.period >= 3;

    /* Global return-map slope of consecutive pairs. */
    double mean_x = 0.0;
    double mean_y = 0.0;
    for (std::size_t i = 0; i + 1 < xs.size(); ++i) {
        mean_x += xs[i];
        mean_y += xs[i + 1];
    }
    const double count = static_cast<double>(xs.size() - 1);
    mean_x /= count;
    mean_y /= count;
    double var = 0.0;
    double cov = 0.0;
    for (std::size_t i = 0; i + 1 < xs.size(); ++i) {
        const double dx = xs[i] - mean_x;
        const double dy = xs[i + 1] - mean_y;
        var += dx * dx;
        cov += dx * dy;
    }
    report.return_map_slope = var > 1e-12 ? cov / var : 0.0;
    report.multiplier = std::fabs(report.return_map_slope);

    report.largest_lyapunov = estimate_lyapunov(xs, &report.lyapunov_valid);
    report.avalanche_exponent =
        estimate_avalanche(xs, &report.avalanche_events, &report.avalanche_valid);

    if (report.oscillation_detected) {
        report.detune_active = true;
        report.reverse_anneal = true;
        report.deadband_multiplier = config_.deadband_multiplier;
        double scale = config_.detune_gain_scale;
        if (report.multiplier > 1e-12) {
            scale = std::min(scale, config_.target_multiplier / report.multiplier);
        }
        report.gain_scale = std::clamp(scale, 0.05, 1.0);
        report.status = report.period2_detected
                            ? "DYNAMICS_OK:period-2:detune"
                            : "DYNAMICS_OK:period-k:detune";
    } else {
        report.detune_active = false;
        report.reverse_anneal = false;
        report.deadband_multiplier = 1.0;
        report.gain_scale = 1.0;
        report.status = report.period == 1
                            ? "DYNAMICS_OK:fixed-point"
                            : "DYNAMICS_OK:period-k:no-detune";
    }
    if (!report.lyapunov_valid) {
        report.nodata = "NODATA:lyapunov-degenerate";
    }
    if (!report.avalanche_valid) {
        if (!report.nodata.empty()) {
            report.nodata.push_back(';');
        }
        report.nodata += "NODATA:avalanche-insufficient-data";
    }
    report.soc_gate_used = false;
    return report;
}

DynamicsReport BifurcationSocMonitor::observe(SeriesId series, double value) {
    SeriesState& state = series_[series];
    if (!std::isfinite(value)) {
        DynamicsReport report;
        report.samples = static_cast<uint32_t>(state.window.size());
        report.analyzed = false;
        report.soc_gate_used = false;
        report.status = "NODATA:nonfinite-value";
        report.nodata = report.status;
        state.last = report;
        return report;
    }
    state.window.push_back(value);
    ++state.total_observations;
    const std::size_t limit = std::max<std::size_t>(config_.min_samples, config_.window);
    while (state.window.size() > limit) {
        state.window.pop_front();
    }
    DynamicsReport report = analyze(state);
    state.last = report;
    return report;
}

void BifurcationSocMonitor::reset(SeriesId series) {
    series_.erase(series);
}

DynamicsReport BifurcationSocMonitor::last_report(SeriesId series) const {
    const auto it = series_.find(series);
    if (it == series_.end()) {
        DynamicsReport report;
        report.soc_gate_used = false;
        report.status = "NODATA:dynamics-not-observed";
        report.nodata = report.status;
        return report;
    }
    return it->second.last;
}

/* ============================================================================
 * Production hook bus
 * ============================================================================ */

Plan12PrimitiveBus::Plan12PrimitiveBus() {
    reset();
}

void Plan12PrimitiveBus::reset() {
    state_ = StateEstimator{};
    delay_ = DelayCompensator{};
    ope_ = OffPolicyEvaluator{};
    dynamics_ = BifurcationSocMonitor{};
    status_ = Plan12PrimitiveStatus{};
    status_.belief = state_.belief();
    status_.state_status = "NODATA:state-not-observed";
    status_.delay = delay_.estimate();
    status_.delay_status = delay_.last_status();
    status_.dynamics_status = "NODATA:dynamics-not-observed";
    status_.ope_status = "NODATA:ope-not-evaluated";
}

void Plan12PrimitiveBus::observe_queueing(bool measured, double lambda,
                                          double sojourn_hours, double queue_depth,
                                          uint64_t observed_ns) {
    ++status_.ticks;
    StateObservation obs;
    if (measured) {
        obs = StateObservation::from_queueing(lambda, sojourn_hours, queue_depth,
                                              observed_ns);
    } else {
        obs.observed_ns = observed_ns;
    }
    status_.belief = state_.update(obs);
    status_.belief_valid = status_.belief.valid;
    status_.state_status = status_.belief.status;
    if (status_.belief.fresh) {
        ++status_.queueing_observations;
    } else {
        ++status_.queueing_nodata;
    }
}

Belief Plan12PrimitiveBus::align_belief(uint64_t observed_at_ns, uint64_t now_ns) {
    ++status_.ticks;
    Belief aligned = delay_.align(status_.belief, observed_at_ns, now_ns);
    status_.delay = delay_.estimate();
    status_.delay_status = aligned.delay_status;
    return aligned;
}

DynamicsReport Plan12PrimitiveBus::observe_control_signal(SeriesId series, double value) {
    ++status_.ticks;
    DynamicsReport report = dynamics_.observe(series, value);
    status_.dynamics = report;
    status_.dynamics_status = report.status;
    return report;
}

bool Plan12PrimitiveBus::observe_delay(uint64_t issued_ns, uint64_t acked_ns) {
    ++status_.ticks;
    const bool ok = delay_.observe_delay(issued_ns, acked_ns);
    status_.delay = delay_.estimate();
    status_.delay_status = ok ? delay_.estimate().status : delay_.last_status();
    return ok;
}

OffPolicyEstimate Plan12PrimitiveBus::evaluate_policy(
    std::span<const LoggedDecision> decisions, const OffPolicyPolicy& policy) {
    ++status_.ticks;
    status_.ope = ope_.evaluate(decisions, policy);
    status_.ope_status = status_.ope.status;
    return status_.ope;
}

Plan12PrimitiveBus& plan12_production_bus() {
    static Plan12PrimitiveBus bus;
    return bus;
}

} // namespace cyber::control
