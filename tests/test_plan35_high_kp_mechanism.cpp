/*
 * test_plan35_high_kp_mechanism.cpp - Plan 35 high-Kp mechanism discrimination.
 *
 * Residual from reports/receipts/plan35_ev_drills_bars_remediation.json:
 *   NODATA:mechanism-high-kp-delay-specific:EV6B
 * At Kp=6 the original E-V6B fixture trips at both delay=2 and delay=10 on a
 * startup transient, and the Floquet watchdog also trips on a pure forced
 * sinusoid at every tested gain/delay.  This test does NOT rewrite that
 * sealed fixture or its NODATA.  It measures a cleaner pre-registered
 * model-selected fixture that isolates high loop gain x loop delay:
 *
 *   equilibrium plant y=20, u_base=sp=20, Kp=2.0 (4x nominal 0.5), Ki=0.05,
 *   40-tick stationary warmup so the Floquet window fills at equilibrium,
 *   then a +1 reference step.  Discrete closed-loop characteristic
 *   (z-1+alpha)(z-1)z^d + alpha*((Kp+Ki)z - Kp) with alpha=0.2 predicts
 *   rho(d=2, Kp=2) < 1 and rho(d=10, Kp=2) > 1 (whereas Kp=6 is unstable at
 *   both delays).
 *
 * Matched controls: same high Kp with base delay, same 5x delay with nominal
 * Kp, high Kp with 5x delay and no disturbance, and nominal Kp with base
 * delay.  A watchdog-off true-growth bar separates real closed-loop
 * divergence from a detector-only trip, and negative bars record that the
 * original Kp=6 startup fixture and a forced sinusoid remain non-specific.
 *
 * Pre-registration is fixed in the sealed receipt and was written before the
 * final run.  Every bar prints one JSON line so metrics are transcribed from
 * measured output, never asserted.  Classical CPU arithmetic only.
 */
#include "cyber/homeostatic_governor.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

namespace {

using namespace cyber::control;

struct Lcg {
    std::uint64_t s;
    explicit Lcg(std::uint64_t seed) : s(seed == 0 ? 0x9E3779B97F4A7C15ULL : seed) {}
    std::uint64_t next() {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        return s;
    }
    double unit() { return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0); }
};

std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

struct Bars {
    int total{0};
    int passed{0};
    void add(const char* id, bool pass, const std::string& measured,
             const std::string& threshold) {
        ++total;
        if (pass) ++passed;
        std::printf("BAR {\"id\":\"%s\",\"pass\":%s,\"measured\":\"%s\","
                    "\"threshold\":\"%s\"}\n",
                    json_escape(id).c_str(), pass ? "true" : "false",
                    json_escape(measured).c_str(), json_escape(threshold).c_str());
    }
    int failed() const { return total - passed; }
};

std::string fmt(const char* f, double v) {
    char buf[128];
    std::snprintf(buf, sizeof buf, f, v);
    return buf;
}

MeasurementReceiptSet gate() { return {"sha256:hkp-noise", "sha256:hkp-delay",
                                       "sha256:hkp-sat", "sha256:hkp-baseline"}; }

ViabilitySample sample_from(double y) {
    return ViabilitySample{y, y * 2.0, 0.0005, 0.25, 1.0, 0.0};
}

constexpr double kPlantAlpha = 0.2;
constexpr double kPlantGain = 1.0;
constexpr double kEquilibrium = 20.0;
constexpr double kKi = 0.05;
constexpr double kKpHigh = 2.0;
constexpr double kKpLow = 0.5;
constexpr double kStepAmp = 1.0;
constexpr double kSinAmp = 2.0;
constexpr double kSinPeriod = 16.0;
constexpr int kBaseDelay = 2;
constexpr int kDelay5x = 10;
constexpr int kWarm = 40;
constexpr int kHorizon = 240;
constexpr int kTrueHorizon = 400;
constexpr int kNTrip = 120;
constexpr int kSinTripLimit = 20;
constexpr int kSeeds = 5;

struct Plant {
    double y;
    double alpha;
    double gain;
    std::vector<double> u_hist;
    std::size_t idx{0};

    Plant(double y0, int delay, double a, double g)
        : y(y0), alpha(a), gain(g),
          u_hist(static_cast<std::size_t>(std::max(1, delay)), y0) {}

    void step(double u, double load) {
        const double u_delayed = u_hist[idx];
        u_hist[idx] = u;
        idx = (idx + 1) % u_hist.size();
        y += alpha * (gain * u_delayed - y) + load;
        if (!std::isfinite(y)) y = std::numeric_limits<double>::max();
    }
};

struct CaseSpec {
    double y0{kEquilibrium};
    double setpoint0{kEquilibrium};
    double u_base{kEquilibrium};
    double kp{kKpHigh};
    int delay{kDelay5x};
    int warm{kWarm};
    int horizon{kHorizon};
    bool step{false};
    bool sinusoid{false};
    double amp{kStepAmp};
    bool watchdog{true};
};

struct RunResult {
    int trip_tick{-1};
    std::string reason{"none"};
    double max_err{0.0};
    double final_err{0.0};
    double max_abs_u{0.0};
};

RunResult run_case(const CaseSpec& spec, std::uint64_t seed) {
    PiConfig cfg;
    cfg.kp = spec.kp;
    cfg.ki = kKi;
    cfg.dt = 1.0;
    cfg.u_min = 0.0;
    cfg.u_max = 100.0;
    cfg.u_base = spec.u_base;
    cfg.slew_max = 8.0;
    cfg.integral_min = -64.0;
    cfg.integral_max = 64.0;
    cfg.deadband = 0.05;
    cfg.oscillation_window = 24;
    cfg.oscillation_trip_threshold = 6;
    cfg.enable_floquet_watchdog = spec.watchdog;
    cfg.box = ViabilityLimits{};
    cfg.box.queue_max = 1.0e6;
    cfg.box.p95_latency_max = 2.0e6;
    cfg.box.error_rate_max = 1.0;
    cfg.box.cpu_fraction_max = 1.0;
    cfg.box.wal_lag_max = 1.0e9;
    cfg.box.cost_max = 1.0e12;

    FastPiController ctrl(cfg);
    ctrl.set_measurement_receipts(gate());
    Plant plant(spec.y0, spec.delay, kPlantAlpha, kPlantGain);
    Lcg rng(seed);
    RunResult out;

    for (int k = 0; k < spec.horizon; ++k) {
        const bool active = k >= spec.warm;
        const int t = active ? (k - spec.warm) : 0;
        double setpoint = spec.setpoint0;
        double load = 0.0;
        if (active && spec.step) setpoint += spec.amp;
        if (active && spec.sinusoid) {
            load = spec.amp * std::sin(2.0 * 3.14159265358979323846 *
                                       static_cast<double>(t) / kSinPeriod);
        }
        load += 0.1 * (rng.unit() - 0.5);

        const PiReceipt r = ctrl.step(plant.y, setpoint, sample_from(plant.y));
        out.max_err = std::max(out.max_err, std::abs(r.error));
        out.final_err = std::abs(r.error);
        out.max_abs_u = std::max(out.max_abs_u, std::abs(r.u_applied));
        if (r.cut_wire) {
            out.trip_tick = k;
            out.reason = r.reason;
            break;
        }
        plant.step(r.u_applied, load * kPlantAlpha);
    }
    return out;
}

struct ModelResult {
    double max_err{0.0};
    double final_err{0.0};
};

/* Linearized PI + first-order plant + loop delay recurrence without
 * saturation/deadband/noise: the characteristic analysis used to pick Kp. */
ModelResult linear_model(double kp, int delay) {
    Plant plant(kEquilibrium, delay, kPlantAlpha, kPlantGain);
    double integral = 0.0;
    ModelResult out;
    for (int k = 0; k < kHorizon; ++k) {
        const double setpoint = kEquilibrium + ((k >= kWarm) ? kStepAmp : 0.0);
        const double err = setpoint - plant.y;
        const double i_candidate = integral + kKi * err;
        const double u = kEquilibrium + kp * err + i_candidate;
        out.max_err = std::max(out.max_err, std::abs(err));
        out.final_err = std::abs(err);
        plant.step(u, 0.0);
        integral = i_candidate;
    }
    return out;
}

const char* tripped(const RunResult& r) { return r.trip_tick >= 0 ? "trip" : "no-trip"; }

} // namespace

int main() {
    Bars bars;

    /* 1. Model-derived delay split (pre-registration). */
    {
        const ModelResult m_d2 = linear_model(kKpHigh, kBaseDelay);
        const ModelResult m_d10 = linear_model(kKpHigh, kDelay5x);
        const ModelResult m_low = linear_model(kKpLow, kDelay5x);
        const bool pass = m_d2.final_err < 0.05 && m_d10.max_err > 10.0 &&
                          m_d10.final_err > 10.0 && m_low.final_err < 0.05;
        bars.add("HKP-MODEL-DELAY-SPLIT", pass,
                 "d2_kp2_final=" + fmt("%.6f", m_d2.final_err) +
                     ",d10_kp2_max=" + fmt("%.3f", m_d10.max_err) +
                     ",d10_kp2_final=" + fmt("%.3f", m_d10.final_err) +
                     ",d10_kp05_final=" + fmt("%.6f", m_low.final_err),
                 "d2/2 final<0.05; d10/2 max>10 and final>10; d10/0.5 final<0.05");
    }

    /* 2. Treatment: Kp=2 high gain with 5x delay under a +1 reference step. */
    std::array<RunResult, kSeeds> treat{};
    std::array<RunResult, kSeeds> ctrl_delay{};
    std::array<RunResult, kSeeds> ctrl_gain{};
    std::array<RunResult, kSeeds> ctrl_nodist{};
    std::array<RunResult, kSeeds> ctrl_both{};

    for (int i = 0; i < kSeeds; ++i) {
        const std::uint64_t seed = static_cast<std::uint64_t>(i + 1);
        const std::string tag = "S" + std::to_string(i + 1);

        CaseSpec treat_spec;
        treat_spec.kp = kKpHigh;
        treat_spec.delay = kDelay5x;
        treat_spec.step = true;
        treat_spec.amp = kStepAmp;
        treat[i] = run_case(treat_spec, seed);
        const RunResult& tr = treat[i];

        bars.add(("HKP-TREAT-" + tag + "-TRIP").c_str(),
                 tr.trip_tick >= kWarm && (tr.trip_tick - kWarm) <= kNTrip &&
                     tr.reason.rfind("CUTWIRE:", 0) == 0,
                 "trip=" + std::to_string(tr.trip_tick) +
                     ",after_step=" + std::to_string(tr.trip_tick - kWarm) +
                     ",reason=" + tr.reason,
                 "trip <= " + std::to_string(kNTrip) + " after step, CUTWIRE:*");

        CaseSpec cdelay = treat_spec;
        cdelay.delay = kBaseDelay;
        ctrl_delay[i] = run_case(cdelay, seed);
        bars.add(("HKP-CTRL-DELAY-" + tag).c_str(), ctrl_delay[i].trip_tick < 0,
                 std::string(tripped(ctrl_delay[i])) + "=" + std::to_string(ctrl_delay[i].trip_tick) +
                     ",final_err=" + fmt("%.3f", ctrl_delay[i].final_err),
                 "Kp=2,d=2 same step: no trip within " + std::to_string(kHorizon));

        CaseSpec cgain = treat_spec;
        cgain.kp = kKpLow;
        ctrl_gain[i] = run_case(cgain, seed);
        bars.add(("HKP-CTRL-GAIN-" + tag).c_str(), ctrl_gain[i].trip_tick < 0,
                 std::string(tripped(ctrl_gain[i])) + "=" + std::to_string(ctrl_gain[i].trip_tick) +
                     ",final_err=" + fmt("%.3f", ctrl_gain[i].final_err),
                 "Kp=0.5,d=10 same step: no trip within " + std::to_string(kHorizon));

        CaseSpec cnodist;
        cnodist.kp = kKpHigh;
        cnodist.delay = kDelay5x;
        ctrl_nodist[i] = run_case(cnodist, seed);
        bars.add(("HKP-CTRL-NODIST-" + tag).c_str(), ctrl_nodist[i].trip_tick < 0,
                 std::string(tripped(ctrl_nodist[i])) + "=" + std::to_string(ctrl_nodist[i].trip_tick) +
                     ",max_err=" + fmt("%.3f", ctrl_nodist[i].max_err),
                 "Kp=2,d=10 no step: no trip within " + std::to_string(kHorizon));

        CaseSpec cboth = treat_spec;
        cboth.kp = kKpLow;
        cboth.delay = kBaseDelay;
        ctrl_both[i] = run_case(cboth, seed);
        bars.add(("HKP-CTRL-BOTH-" + tag).c_str(), ctrl_both[i].trip_tick < 0,
                 std::string(tripped(ctrl_both[i])) + "=" + std::to_string(ctrl_both[i].trip_tick) +
                     ",final_err=" + fmt("%.3f", ctrl_both[i].final_err),
                 "Kp=0.5,d=2 same step: no trip within " + std::to_string(kHorizon));
    }

    /* 3. True closed-loop growth with the watchdog disabled: the treatment
     *    diverges (saturating oscillation) while controls stay near the step. */
    {
        double min_treat = std::numeric_limits<double>::max();
        double max_treat = 0.0;
        bool treat_ok = true;
        double max_ctrl = 0.0;
        bool ctrl_ok = true;
        for (int i = 0; i < kSeeds; ++i) {
            const std::uint64_t seed = static_cast<std::uint64_t>(i + 1);
            CaseSpec t;
            t.kp = kKpHigh;
            t.delay = kDelay5x;
            t.step = true;
            t.amp = kStepAmp;
            t.horizon = kTrueHorizon;
            t.watchdog = false;
            const RunResult tr = run_case(t, seed);
            min_treat = std::min(min_treat, tr.max_err);
            max_treat = std::max(max_treat, tr.max_err);
            if (!(tr.max_err >= 5.0)) treat_ok = false;

            CaseSpec cd = t;
            cd.delay = kBaseDelay;
            const RunResult c1 = run_case(cd, seed);
            CaseSpec cg = t;
            cg.kp = kKpLow;
            const RunResult c2 = run_case(cg, seed);
            max_ctrl = std::max({max_ctrl, c1.max_err, c2.max_err});
            if (!(c1.max_err <= 2.0 && c2.max_err <= 2.0)) ctrl_ok = false;
        }
        bars.add("HKP-TRUE-GROWTH-TREAT", treat_ok && min_treat >= 5.0,
                 "min_max_err=" + fmt("%.3f", min_treat) +
                     ",max_max_err=" + fmt("%.3f", max_treat),
                 "watchdog-off horizon 400: every seed max|e| >= 5.0");
        bars.add("HKP-TRUE-CTRL-BOUNDED", ctrl_ok && max_ctrl <= 2.0,
                 "max_ctrl_max_err=" + fmt("%.3f", max_ctrl),
                 "watchdog-off horizon 400: every control seed max|e| <= 2.0");
    }

    /* 4. Negative / mechanism-confound bars: retained NODATA for the original
     *    Kp=6+sinusoid fixture and the sinusoid-alone confound. */
    {
        int sin_rel_max = 0;
        bool sin_ok = true;
        for (int i = 0; i < kSeeds; ++i) {
            CaseSpec s;
            s.kp = kKpLow;
            s.delay = kBaseDelay;
            s.sinusoid = true;
            s.amp = kSinAmp;
            const RunResult r = run_case(s, static_cast<std::uint64_t>(i + 1));
            const int rel = (r.trip_tick >= 0) ? (r.trip_tick - kWarm) : -1;
            sin_rel_max = std::max(sin_rel_max, rel);
            if (r.trip_tick < 0 || rel > kSinTripLimit ||
                r.reason.rfind("CUTWIRE:", 0) != 0) {
                sin_ok = false;
            }
        }
        bars.add("HKP-SINUSOID-CONFOUND", sin_ok && sin_rel_max <= kSinTripLimit,
                 "kp=0.5,d=2,sin_amp=2,period=16: max_after_onset=" +
                     std::to_string(sin_rel_max) + ",seeds=" + std::to_string(kSeeds),
                 "5/5 trip CUTWIRE:* <= " + std::to_string(kSinTripLimit) +
                     " after onset => forced sinusoid alone is non-specific");

        CaseSpec orig;
        orig.y0 = 8.0;
        orig.setpoint0 = 20.0;
        orig.u_base = 8.0;
        orig.warm = 0;
        orig.horizon = 120;
        orig.kp = 6.0;
        orig.delay = kBaseDelay;
        const RunResult kp6_d2 = run_case(orig, 1);
        orig.delay = kDelay5x;
        const RunResult kp6_d10 = run_case(orig, 1);
        bars.add("HKP-KP6-STARTUP-NONSPECIFIC",
                 kp6_d2.trip_tick >= 0 && kp6_d10.trip_tick >= 0,
                 "kp=6_no_sin d2=" + std::to_string(kp6_d2.trip_tick) +
                     ":d10=" + std::to_string(kp6_d10.trip_tick),
                 "both delays trip on startup => original EV6B NODATA retained");
    }

    /* 5. Determinism: same seed reproduces the same measured treatment and
     *    control outcomes bit-for-bit. */
    {
        CaseSpec t;
        t.kp = kKpHigh;
        t.delay = kDelay5x;
        t.step = true;
        t.amp = kStepAmp;
        const RunResult a = run_case(t, 1);
        const RunResult b = run_case(t, 1);
        t.delay = kBaseDelay;
        const RunResult c = run_case(t, 1);
        const RunResult d = run_case(t, 1);
        auto same = [](const RunResult& x, const RunResult& y) {
            return x.trip_tick == y.trip_tick && x.reason == y.reason &&
                   x.max_err == y.max_err && x.final_err == y.final_err &&
                   x.max_abs_u == y.max_abs_u;
        };
        bars.add("HKP-DETERMINISM", same(a, b) && same(c, d),
                 "treatment_same=" + std::to_string(same(a, b)) +
                     ",control_same=" + std::to_string(same(c, d)),
                 "identical seed/inputs => identical measured outcomes");
    }

    std::printf("SUMMARY {\"total\":%d,\"passed\":%d,\"failed\":%d}\n", bars.total,
                bars.passed, bars.failed());
    return bars.failed() == 0 ? 0 : 1;
}
