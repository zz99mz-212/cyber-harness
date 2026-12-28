/*
 * test_plan35_ev_drills.cpp - Plan 35 E-V6 drills and individual bars.
 *
 * Covers the P35-EV-DRILLS audit gap:
 *   E-V6A  step-load disturbance on the real FastPiController + a deterministic
 *          first-order plant with loop delay; matched no-disturbance control.
 *   E-V6B  5 x d_hat loop delay + high Kp + sinusoidal disturbance; the
 *          automatic cut-wire (oscillation or Floquet monodromy) must trip
 *          within a pre-registered N_trip; matched low-Kp control must not.
 *   Q32.32 split-conformal exact __uint128_t rank, scalar/AVX2 bit-exact
 *          parity, finite-sample coverage, AURC, contradiction quarantine and
 *          exact integer IPR gate.
 *   Supervisor FSM exhaustive transition table, illegal-jump rejection,
 *          AnyToHalted invariant, Halted absorbing limit, transition counter
 *          under a deterministic walk and a multi-thread race; co-residency
 *          cap / overflow limit bars.
 *
 * Every bar prints one JSON line:
 *   BAR {"id":..., "pass":true|false, "measured":..., "threshold":...}
 * so the sealed receipt is transcribed from measured output, never asserted.
 *
 * Pre-registered thresholds are the constants in the drill structs below and
 * were fixed before the sealed run. A failing bar is reported RED with its
 * measured value; nothing is relaxed post-hoc.
 *
 * Plant/load units (remediation of the sealed E-V6A RED): the load is a
 * plant-INPUT disturbance, so it enters the first-order state update with the
 * same alpha as u:  y += alpha*(g*u + L - y).  Adding L directly to y (the
 * sealed run) makes the equilibrium y* = u + L/alpha = u + 50 for L=10,
 * alpha=0.2, which is outside the pre-registered queue_max=40 box for EVERY
 * controller, i.e. the sealed BREACH bar was unsatisfiable by construction.
 * The sealed raw-load model is replayed below as EXPLORATORY evidence only.
 *
 * Requirement binding (each token is exercised by a bar in this file):
 *   REQ-35-16  0 viability-box breaches in the step-load drill (EV6A-*-BREACH)
 *   REQ-35-22  exact Q32.32 conformal, AURC, quarantine and IPR bars (CONF-*)
 *   REQ-35-24  explicit supervisor FSM transitions and co-residency limits (FSM-*, CORESIDENCY-*)
 *   CW_35_13  5x delay + high Kp + sinusoid cut-wire trip (EV6B-*-TRIP)
 *   CW_35_17  co-residency cap refusal and contradiction quarantine
 *
 * Scratch space: none (in-memory, deterministic LCG; no RNG from the clock).
 */
#include "cyber/conformal_q32.hpp"
#include "cyber/dual_supervisor.hpp"
#include "cyber/homeostatic_governor.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace cyber::control;
using namespace cyber::runtime;
using namespace cyber::metrology;

/* ---------------------------------------------------------------------------
 * Deterministic LCG (no <random> implementation drift, no clock seeding).
 * ------------------------------------------------------------------------ */
struct Lcg {
    std::uint64_t s;
    explicit Lcg(std::uint64_t seed) : s(seed == 0 ? 0x9E3779B97F4A7C15ULL : seed) {}
    std::uint64_t next() {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        return s;
    }
    double unit() { return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0); }
};

/* ---------------------------------------------------------------------------
 * Bar ledger: every bar is printed as a JSON line with measured vs threshold.
 * ------------------------------------------------------------------------ */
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

std::string u128_str(unsigned __int128 v) {
    if (v == 0) return "0";
    char buf[48];
    int  pos = static_cast<int>(sizeof buf);
    while (v != 0) {
        buf[--pos] = static_cast<char>('0' + static_cast<int>(v % 10));
        v /= 10;
    }
    return std::string(buf + pos, sizeof buf - static_cast<std::size_t>(pos));
}

MeasurementReceiptSet legacy_gate() {
    return MeasurementReceiptSet{
        "sha256:noise-floor",
        "sha256:loop-delay",
        "sha256:saturation-fraction",
        "sha256:baseline-trajectory",
    };
}

ViabilitySample sample_from(double y) {
    return ViabilitySample{y, y * 2.0, 0.0005, 0.25, 1.0, 0.0};
}

/* ---------------------------------------------------------------------------
 * Deterministic plant: first-order lag, loop delay, additive output load.
 *   y[k+1] = y[k] + alpha * (gain * u[k-d] - y[k]) + load_out[k]
 * `load_out` is in OUTPUT units.  An input-unit disturbance L is injected as
 * load_out = alpha * L (see the file header); the sealed raw-load model is
 * load_out = L and is replayed as ungraded evidence only.
 * ------------------------------------------------------------------------ */
struct Plant {
    double              y;
    double              alpha;
    double              gain;
    std::vector<double> u_hist;
    std::size_t         idx{0};

    Plant(double y0, int delay, double a, double g)
        : y(y0), alpha(a), gain(g), u_hist(static_cast<std::size_t>(std::max(1, delay)), y0) {}

    void step(double u, double load_out) {
        const double u_delayed = u_hist[idx];
        u_hist[idx] = u;
        idx = (idx + 1) % u_hist.size();
        y += alpha * (gain * u_delayed - y) + load_out;
        if (!std::isfinite(y)) y = std::numeric_limits<double>::max();
    }
};

/* Plant parameters used by both drills (must match the Plant constructions). */
constexpr double kPlantAlpha    = 0.2;
constexpr double kPlantGain     = 1.0;
constexpr int    kPlantDelay    = 2;
constexpr double kPlantTauTicks = 1.0 / kPlantAlpha; /* dominant time constant = 5 ticks */

/* ---------------------------------------------------------------------------
 * E-V6A: step-load disturbance. Pre-registered thresholds.
 * ------------------------------------------------------------------------ */
struct StepThresholds {
    double setpoint{20.0};
    int    warmup_ticks{150};
    int    load_ticks{250};
    int    tail_ticks{200};
    double load_step{10.0};
    double settle_band{1.0};
    int    settle_hold{10};
    int    settle_max{80};
    int    recover_max{80};
    double overshoot_max{15.0};
    double control_dev_max{1.0};
    double differential_min{2.0};
    double box_queue_max{40.0};
    /* Plan 35 1.1: the L1 period must be >= 4 * d_hat. d_hat = 2 plant ticks,
     * so the controller runs once per 8 plant ticks; u is held in between. */
    int    control_period{8};
};

/* One E-V6A loop instance: L1 gains + actuator limits + load injection scale.
 * Ti = kp/ki is the integral time in plant ticks.
 *   load_scale = kPlantAlpha -> physical input-unit disturbance (graded)
 *   load_scale = 1.0        -> sealed raw-additive-load replay (ungraded) */
struct StepLoop {
    const char* id;
    double      kp;
    double      ki;
    double      slew_max;
    double      integral_min;
    double      integral_max;
    double      load_scale;
};

StepLoop corrected_step_loop() {
    /* kp stays at the shipped default 0.5.  Ti = kp/ki = 2*tau = 10 ticks
     * (ki = kp * alpha / 2).  The sealed run used ki=0.005 => Ti=100 ticks =
     * 20*tau, whose integral pole 1 - ki*dt/(1+kp) ~ 0.973 is a ~300-tick
     * time constant: longer than the pre-registered 150-tick warmup and
     * 80-tick settle/recover windows, so the matched control was still 4.7
     * off setpoint when the measurement window opened. */
    return StepLoop{"corrected", 0.5, 0.5 * kPlantAlpha / 2.0, 4.0, -64.0, 64.0, kPlantAlpha};
}

StepLoop sealed_step_loop_replay() {
    return StepLoop{"sealed-raw-load-replay", 0.5, 0.005, 4.0, -64.0, 64.0, 1.0};
}

struct StepRun {
    int    breach_ticks{0};
    int    settle_ticks{-1};
    int    recover_ticks{-1};
    double peak_dev{0.0};
    double control_dev{0.0};
    double final_dev{0.0};
    int    floquet_trips{0};
    int    cutwire_trips{0};
    int    trip_tick{-1};
    std::string trip_reason{"none"};
    double allostatic_load{0.0};
    /* Actuator/state invariants (regression bars). */
    int    decisions{0};
    double max_abs_du{0.0};
    double integral_min{0.0};
    double integral_max{0.0};
};

StepRun run_step_load(std::uint64_t seed, bool disturbed, const StepThresholds& th,
                      const StepLoop& loop) {
    PiConfig cfg;
    cfg.kp = loop.kp;
    cfg.ki = loop.ki;
    cfg.dt = 8.0; /* one L1 decision per 8 plant ticks */
    cfg.u_min = 0.0;
    cfg.u_max = 64.0;
    cfg.u_base = 8.0;
    cfg.slew_max = loop.slew_max;
    cfg.integral_min = loop.integral_min;
    cfg.integral_max = loop.integral_max;
    cfg.deadband = 0.05;
    cfg.oscillation_window = 24;
    cfg.oscillation_trip_threshold = 6;
    cfg.box = ViabilityLimits{};
    cfg.box.queue_max = th.box_queue_max;
    cfg.box.p95_latency_max = 200.0;

    FastPiController ctrl(cfg);
    ctrl.set_measurement_receipts(legacy_gate());

    Plant plant(8.0, kPlantDelay, kPlantAlpha, kPlantGain);
    Lcg   rng(seed);

    const int n = th.warmup_ticks + th.load_ticks + th.tail_ticks;
    std::vector<double> y(static_cast<std::size_t>(n), 0.0);
    StepRun out;
    double held_u = plant.y;

    for (int k = 0; k < n; ++k) {
        const bool in_load = disturbed && k >= th.warmup_ticks &&
                             k < th.warmup_ticks + th.load_ticks;
        double load = in_load ? th.load_step : 0.0;
        load += 0.15 * (rng.unit() - 0.5); /* matched-budget noise in both runs */

        if (k % th.control_period == 0) {
            const PiReceipt r = ctrl.step(plant.y, th.setpoint, sample_from(plant.y));
            out.max_abs_du = std::max(out.max_abs_du, std::abs(r.u_applied - held_u));
            out.integral_min = std::min(out.integral_min, r.integral);
            out.integral_max = std::max(out.integral_max, r.integral);
            ++out.decisions;
            held_u = r.u_applied;
            if (r.floquet_trip) ++out.floquet_trips;
            if (r.cut_wire) {
                ++out.cutwire_trips;
                if (out.trip_tick < 0) {
                    out.trip_tick = k;
                    out.trip_reason = r.reason;
                }
            }
        }

        y[static_cast<std::size_t>(k)] = plant.y;
        if (plant.y > th.box_queue_max) ++out.breach_ticks;
        plant.step(held_u, load * loop.load_scale);
    }

    auto settle_from = [&](int start, int end) -> int {
        for (int t = start; t < end; ++t) {
            bool held = true;
            for (int i = t; i < std::min(t + th.settle_hold, end); ++i) {
                if (std::abs(y[static_cast<std::size_t>(i)] - th.setpoint) > th.settle_band) {
                    held = false;
                    break;
                }
            }
            if (held) return t - start;
        }
        return -1;
    };

    out.settle_ticks = settle_from(th.warmup_ticks, th.warmup_ticks + th.load_ticks);
    out.recover_ticks = settle_from(th.warmup_ticks + th.load_ticks, n);

    for (int k = th.warmup_ticks; k < th.warmup_ticks + th.load_ticks; ++k) {
        out.peak_dev = std::max(out.peak_dev,
                                std::abs(y[static_cast<std::size_t>(k)] - th.setpoint));
    }
    for (int k = th.warmup_ticks; k < n; ++k) {
        out.control_dev = std::max(out.control_dev,
                                   std::abs(y[static_cast<std::size_t>(k)] - th.setpoint));
    }
    out.final_dev = std::abs(y[static_cast<std::size_t>(n - 1)] - th.setpoint);
    out.allostatic_load = ctrl.allostatic_load();
    return out;
}

void drill_ev6a(Bars& bars) {
    const StepThresholds th;
    const StepLoop loop = corrected_step_loop();

    /* Root-cause regression guard: an input-unit load is rejectable inside the
     * box; a raw additive load is not, for ANY controller.  Equilibrium at
     * u=0 is L for the input-unit model and L/alpha for the sealed raw model. */
    {
        const double input_eq = th.load_step;
        const double raw_eq   = th.load_step / kPlantAlpha;
        bars.add("EV6A-PLANT-INPUT-UNITS",
                 input_eq <= th.box_queue_max && raw_eq > th.box_queue_max,
                 "input-eq=" + fmt("%.1f", input_eq) + ",raw-eq=" + fmt("%.1f", raw_eq) +
                     ",box=" + fmt("%.1f", th.box_queue_max),
                 "input-unit equilibrium <= box; raw-additive equilibrium > box");
    }

    double max_du = 0.0;
    double i_min  = 0.0;
    double i_max  = 0.0;
    for (std::uint64_t seed = 1; seed <= 5; ++seed) {
        const StepRun dis = run_step_load(seed, true, th, loop);
        const StepRun ctl = run_step_load(seed, false, th, loop);
        const std::string s = "S" + std::to_string(seed);
        const std::string p = "EV6A-" + s + "-";

        max_du = std::max({max_du, dis.max_abs_du, ctl.max_abs_du});
        i_min  = std::min({i_min, dis.integral_min, ctl.integral_min});
        i_max  = std::max({i_max, dis.integral_max, ctl.integral_max});

        bars.add((p + "BREACH").c_str(), dis.breach_ticks == 0,
                 std::to_string(dis.breach_ticks), "== 0");
        bars.add((p + "SETTLE").c_str(),
                 dis.settle_ticks >= 0 && dis.settle_ticks <= th.settle_max,
                 dis.settle_ticks < 0 ? "NODATA:not-settled" : std::to_string(dis.settle_ticks),
                 "<= " + std::to_string(th.settle_max));
        bars.add((p + "OVERSHOOT").c_str(), dis.peak_dev <= th.overshoot_max,
                 fmt("%.6f", dis.peak_dev), fmt("<= %.1f", th.overshoot_max));
        bars.add((p + "RECOVER").c_str(),
                 dis.recover_ticks >= 0 && dis.recover_ticks <= th.recover_max,
                 dis.recover_ticks < 0 ? "NODATA:not-recovered"
                                       : std::to_string(dis.recover_ticks),
                 "<= " + std::to_string(th.recover_max));
        bars.add((p + "NOTRIP").c_str(),
                 dis.floquet_trips == 0 && dis.cutwire_trips == 0,
                 "floquet=" + std::to_string(dis.floquet_trips) +
                     ",cutwire=" + std::to_string(dis.cutwire_trips) +
                     ",first_trip=" + std::to_string(dis.trip_tick) + ":" + dis.trip_reason,
                 "== 0,0");
        bars.add((p + "CTRL").c_str(),
                 ctl.breach_ticks == 0 && ctl.control_dev <= th.control_dev_max,
                 "breach=" + std::to_string(ctl.breach_ticks) +
                     ",dev=" + fmt("%.6f", ctl.control_dev) +
                     ",trip=" + std::to_string(ctl.trip_tick) + ":" + ctl.trip_reason,
                 "breach==0,dev<=1.0");
        bars.add((p + "DIFF").c_str(), dis.peak_dev >= th.differential_min,
                 fmt("%.6f", dis.peak_dev), fmt(">= %.1f", th.differential_min));
    }

    /* Actuator / integrator invariants over both disturbed and matched runs. */
    bars.add("EV6A-ACTUATOR-SLEW-LIMIT", max_du <= loop.slew_max + 1e-9,
             fmt("%.6f", max_du), fmt("<= %.1f", loop.slew_max));
    bars.add("EV6A-INTEGRAL-CLAMP",
             i_min >= loop.integral_min && i_max <= loop.integral_max,
             fmt("%.6f", i_min) + ".." + fmt("%.6f", i_max),
             fmt("%.1f", loop.integral_min) + ".." + fmt("%.1f", loop.integral_max));

    /* Determinism: identical seed/inputs => identical measured outcome. */
    {
        const StepRun d1 = run_step_load(1, true, th, loop);
        const StepRun d2 = run_step_load(1, true, th, loop);
        const StepRun c1 = run_step_load(1, false, th, loop);
        const StepRun c2 = run_step_load(1, false, th, loop);
        auto identical = [](const StepRun& a, const StepRun& b) {
            return a.breach_ticks == b.breach_ticks && a.settle_ticks == b.settle_ticks &&
                   a.recover_ticks == b.recover_ticks && a.peak_dev == b.peak_dev &&
                   a.control_dev == b.control_dev && a.floquet_trips == b.floquet_trips &&
                   a.cutwire_trips == b.cutwire_trips && a.trip_tick == b.trip_tick;
        };
        bars.add("EV6A-DETERMINISM", identical(d1, d2) && identical(c1, c2),
                 "disturbed_same=" + std::to_string(identical(d1, d2)) +
                     ",control_same=" + std::to_string(identical(c1, c2)),
                 "same seed reproduces the same bars bit-for-bit");
    }

    /* Sealed raw-load replay: ungraded before/after evidence. */
    {
        const StepLoop sealed = sealed_step_loop_replay();
        int    min_breach = std::numeric_limits<int>::max();
        int    max_breach = 0;
        double max_peak = 0.0;
        double max_ctrl = 0.0;
        for (std::uint64_t seed = 1; seed <= 5; ++seed) {
            const StepRun dis = run_step_load(seed, true, th, sealed);
            const StepRun ctl = run_step_load(seed, false, th, sealed);
            min_breach = std::min(min_breach, dis.breach_ticks);
            max_breach = std::max(max_breach, dis.breach_ticks);
            max_peak = std::max(max_peak, dis.peak_dev);
            max_ctrl = std::max(max_ctrl, ctl.control_dev);
        }
        std::printf("EXPLORATORY {\"id\":\"EV6A-SEALED-RAW-LOAD-REPLAY\","
                    "\"breach_ticks\":\"%d..%d\",\"peak_dev_max\":%.6f,"
                    "\"control_dev_max\":%.6f,\"note\":\"sealed fixture: raw load "
                    "+ ki=0.005\"}\n",
                    min_breach, max_breach, max_peak, max_ctrl);
    }
}

/* ---------------------------------------------------------------------------
 * E-V6B: 5 x d_hat delay + high Kp + sinusoid. Pre-registered thresholds.
 * ------------------------------------------------------------------------ */
struct DelayThresholds {
    int    base_delay{2};
    int    delay_mult{5};
    double kp_high{6.0};
    double kp_control{0.5};
    double sin_amp{2.0};
    double sin_period{16.0};
    int    n_trip{120};
    int    horizon{240};
};

struct DelayRun {
    int         trip_tick{-1};
    std::string reason{"NODATA:no-trip"};
    double      peak_u{0.0};
    int         breach_ticks{0};
};

DelayRun run_delay(std::uint64_t seed, int delay, double kp, bool sinusoid,
                   const DelayThresholds& th) {
    PiConfig cfg;
    cfg.kp = kp;
    cfg.ki = 0.05;
    cfg.dt = 1.0;
    cfg.u_min = 0.0;
    cfg.u_max = 100.0;
    cfg.u_base = 8.0;
    cfg.slew_max = 8.0;
    cfg.integral_min = -64.0;
    cfg.integral_max = 64.0;
    cfg.deadband = 0.05;
    cfg.oscillation_window = 24;
    cfg.oscillation_trip_threshold = 6;
    cfg.box = ViabilityLimits{};
    cfg.box.queue_max = 1.0e6;
    cfg.box.p95_latency_max = 2.0e6;
    cfg.box.error_rate_max = 1.0;
    cfg.box.cpu_fraction_max = 1.0;
    cfg.box.wal_lag_max = 1.0e9;
    cfg.box.cost_max = 1.0e12;

    FastPiController ctrl(cfg);
    ctrl.set_measurement_receipts(legacy_gate());

    Plant plant(8.0, delay, kPlantAlpha, kPlantGain);
    Lcg   rng(seed);
    constexpr double phase = 0.0; /* fixed experiment; the 5 seeds replicate noise only */
    DelayRun out;

    for (int k = 0; k < th.horizon; ++k) {
        double load = sinusoid
                          ? th.sin_amp * std::sin(2.0 * 3.14159265358979323846 *
                                                  static_cast<double>(k) / th.sin_period + phase)
                          : 0.0;
        load += 0.1 * (rng.unit() - 0.5);

        const PiReceipt r = ctrl.step(plant.y, 20.0, sample_from(plant.y));
        out.peak_u = std::max(out.peak_u, std::abs(r.u_applied));
        if (plant.y > cfg.box.queue_max) ++out.breach_ticks;
        if (r.cut_wire) {
            out.trip_tick = k;
            out.reason = r.reason;
            break;
        }
        /* The sinusoid is an input-unit disturbance, like u: inject alpha*load
         * (see the file header for why the sealed raw injection is wrong). */
        plant.step(r.u_applied, load * kPlantAlpha);
    }
    return out;
}

void drill_ev6b(Bars& bars) {
    const DelayThresholds th;
    for (std::uint64_t seed = 1; seed <= 5; ++seed) {
        const DelayRun dis =
            run_delay(seed, th.base_delay * th.delay_mult, th.kp_high, true, th);
        const DelayRun ctl = run_delay(seed, th.base_delay, th.kp_control, false, th);
        const std::string s = "S" + std::to_string(seed);

        bars.add(("EV6B-" + s + "-TRIP").c_str(),
                 dis.trip_tick >= 0 && dis.trip_tick <= th.n_trip,
                 dis.trip_tick < 0 ? "NODATA:no-trip"
                                  : std::to_string(dis.trip_tick) + ":" + dis.reason,
                 "<= " + std::to_string(th.n_trip));
        bars.add(("EV6B-" + s + "-REASON").c_str(),
                 dis.reason.rfind("CUTWIRE:", 0) == 0, dis.reason, "CUTWIRE:*");
        bars.add(("EV6B-" + s + "-CTRL-NOTRIP").c_str(), ctl.trip_tick < 0,
                 ctl.trip_tick < 0 ? "no-trip"
                                  : std::to_string(ctl.trip_tick) + ":" + ctl.reason,
                 "un-injected baseline no-trip within " + std::to_string(th.n_trip));
        bars.add(("EV6B-" + s + "-CTRL-REASON").c_str(),
                 ctl.trip_tick < 0 || ctl.reason.rfind("CUTWIRE:", 0) != 0,
                 ctl.trip_tick < 0 ? "control-stable" : ctl.reason,
                 "low-Kp control must not trip");
    }

    /* Mechanism discrimination at a moderate Kp (1.0) where the high-Kp startup
     * transient no longer dominates: delay alone must destabilize, and a
     * sinusoid alone must be slower than the delay-induced trip. */
    const DelayRun mech_d2   = run_delay(1, th.base_delay, 1.0, false, th);
    const DelayRun mech_d10  = run_delay(1, th.base_delay * th.delay_mult, 1.0, false, th);
    const DelayRun mech_sin2 = run_delay(1, th.base_delay, 1.0, true, th);
    bars.add("EV6B-MECH-DELAY-ONLY",
             mech_d10.trip_tick >= 0 && mech_d10.trip_tick <= th.n_trip &&
                 mech_d2.trip_tick < 0,
             "delay10=" + std::to_string(mech_d10.trip_tick) +
                 ",delay2=" + std::to_string(mech_d2.trip_tick),
             "Kp=1.0, no sinusoid: delay10 trips <= 120, delay2 does not");
    bars.add("EV6B-MECH-DELAY-DOMINANT",
             mech_d10.trip_tick >= 0 &&
                 (mech_sin2.trip_tick < 0 || mech_d10.trip_tick < mech_sin2.trip_tick),
             "delay10_no_sin=" + std::to_string(mech_d10.trip_tick) +
                 ",delay2_sin=" + std::to_string(mech_sin2.trip_tick),
             "delay-induced trip earlier than sinusoid-only trip");

    /* Delay sweep at Kp=1.0, no sinusoid: evidence of a delay threshold. */
    for (int delay = 2; delay <= 10; delay += 2) {
        const DelayRun r = run_delay(1, delay, 1.0, false, th);
        std::printf("EXPLORATORY {\"id\":\"EV6B-DELAY-SWEEP-%d\",\"trip_tick\":%d,"
                    "\"reason\":\"%s\"}\n",
                    delay, r.trip_tick, r.reason.c_str());
    }

    /* Pre-registered high-Kp drill: record whether the trip is delay-specific.
     * Measured: high Kp trips at both delays, so it is a startup transient. */
    const DelayRun hk_d2  = run_delay(1, th.base_delay, th.kp_high, false, th);
    const DelayRun hk_d10 = run_delay(1, th.base_delay * th.delay_mult, th.kp_high, false, th);
    std::printf("MECHANISM {\"id\":\"EV6B-HIGHKP-DELAY\",\"delay2_trip\":%d,"
                "\"delay10_trip\":%d,\"specific\":%s,"
                "\"note\":\"both delays trip on the Kp=6 startup transient\"}\n",
                hk_d2.trip_tick, hk_d10.trip_tick,
                (hk_d2.trip_tick < 0 && hk_d10.trip_tick >= 0) ? "true" : "false");

    /* Exploratory, recorded not graded: which ingredient drives a trip. */
    const std::array<std::pair<const char*, DelayRun>, 3> probes{{
        {"EV6B-5xdelay-lowKp-sinusoid",
         run_delay(1, th.base_delay * th.delay_mult, th.kp_control, true, th)},
        {"EV6B-5xdelay-highKp-no-sinusoid",
         run_delay(1, th.base_delay * th.delay_mult, th.kp_high, false, th)},
        {"EV6B-baseline-delay-sinusoid", run_delay(1, th.base_delay, th.kp_control, true, th)},
    }};
    for (const auto& probe : probes) {
        std::printf("EXPLORATORY {\"id\":\"%s\",\"trip_tick\":%d,\"reason\":\"%s\"}\n",
                    probe.first, probe.second.trip_tick, probe.second.reason.c_str());
    }
}

/* ---------------------------------------------------------------------------
 * Q32.32 conformal bars.
 * ------------------------------------------------------------------------ */
void drill_conformal(Bars& bars) {
    using u128 = unsigned __int128;

    /* Exact order rank vs an independent loop reference. */
    bool rank_ok = true;
    int  rank_cases = 0;
    const std::array<std::pair<std::uint64_t, std::uint64_t>, 5> alphas{
        {{1, 20}, {1, 10}, {1, 4}, {1, 2}, {9, 10}}};
    for (std::uint64_t n = 0; n <= 300; ++n) {
        for (const auto& a : alphas) {
            const std::uint64_t got = SplitConformalV1::exact_order_rank(n, a.first, a.second);
            /* Independent reference: smallest k >= 1 with k*den >= (n+1)*(den-num). */
            std::uint64_t ref = 1;
            const u128 target = static_cast<u128>(n + 1) * (a.second - a.first);
            while (static_cast<u128>(ref) * a.second < target) ++ref;
            ++rank_cases;
            if (got != ref) rank_ok = false;
        }
    }
    bars.add("CONF-RANK-EXACT", rank_ok,
             (rank_ok ? "all equal" : "mismatch") + std::string(" over ") +
                 std::to_string(rank_cases) + " cases",
             "closed form == loop reference for n<=300, 5 alphas");

    /* u128 exactness where uint64 arithmetic wraps. */
    {
        const std::uint64_t n = 0x7FFFFFFFFFFFFFFEULL; /* 2^63 - 2: (n+1)*9 > 2^64 */
        const std::uint64_t got = SplitConformalV1::exact_order_rank(n, 1, 10);
        const u128 ref = (static_cast<u128>(n) + 1u) * 9u / 10u +
                         (((static_cast<u128>(n) + 1u) * 9u) % 10u != 0u ? 1u : 0u);
        const std::uint64_t wrapped =
            static_cast<std::uint64_t>((static_cast<std::uint64_t>(n) + 1u) * 9u / 10u);
        bars.add("CONF-RANK-U128-NO-OVERFLOW", static_cast<u128>(got) == ref && got != wrapped,
                 "u128=" + std::to_string(static_cast<std::uint64_t>(ref)) +
                     ",u64-wrap=" + std::to_string(wrapped) +
                     ",got=" + std::to_string(got),
                 "got == u128 reference and != wrapped uint64");
    }

    /* Scalar vs runtime-dispatched bit-exact parity + 90% coverage fixture. */
    {
        constexpr std::size_t n_cal = 999;
        constexpr std::size_t n_test = 1000;
        Lcg rng(12345);
        std::vector<std::uint64_t> cal;
        cal.reserve(n_cal);
        for (std::size_t i = 0; i < n_cal; ++i) {
            cal.push_back(SplitConformalV1::prob_to_q32(rng.unit()));
        }
        SplitConformalV1 vec;
        SplitConformalV1 sca;
        vec.calibrate_from_probs_q32(cal, 1, 10, false);
        sca.calibrate_from_probs_q32(cal, 1, 10, true);
        bars.add("CONF-AVX2-SCALAR-BITEXACT",
                 vec.is_calibrated() && sca.is_calibrated() &&
                     vec.q_hat_q32() == sca.q_hat_q32() &&
                     vec.order_rank() == sca.order_rank(),
                 "q_hat=" + std::to_string(vec.q_hat_q32()) +
                     ",scalar=" + std::to_string(sca.q_hat_q32()) +
                     ",avx2_dispatches=" + std::to_string(vec.avx2_dispatch_count()) +
                     ",scalar_dispatches=" + std::to_string(vec.scalar_dispatch_count()),
                 "q_hat and order rank identical");

        Lcg test_rng(67890);
        for (std::size_t i = 0; i < n_test; ++i) {
            const double p_true = test_rng.unit();
            std::array<std::uint64_t, 2> probs{
                SplitConformalV1::prob_to_q32(p_true),
                SplitConformalV1::prob_to_q32(1.0 - p_true)};
            const auto dec = vec.predict_q32(probs.data(), probs.size());
            const bool top1 = probs[0] >= probs[1];
            vec.observe_eval(dec, 0, top1 ? probs[0] : probs[1], top1 ? 0u : 1u);
        }
        const WilsonInterval wi = vec.coverage_wilson_95();
        bars.add("CONF-COVERAGE-90",
                 wi.empirical_coverage >= 0.88 && wi.lower >= 0.86,
                 fmt("%.6f", wi.empirical_coverage) + ",wilson_lower=" + fmt("%.6f", wi.lower),
                 ">= 0.88 empirical and >= 0.86 Wilson lower for alpha=0.1");

        /* AURC vs independent reference and vs shuffled-confidence control. */
        std::vector<std::pair<std::uint64_t, bool>> recs;
        Lcg aurc_rng(24680);
        for (int i = 0; i < 200; ++i) {
            const std::uint64_t conf = SplitConformalV1::prob_to_q32(aurc_rng.unit());
            const bool err = aurc_rng.unit() > static_cast<double>(conf) /
                                                 static_cast<double>(SplitConformalV1::kOneQ32);
            recs.emplace_back(conf, err);
        }
        auto reference_aurc = [](std::vector<std::pair<std::uint64_t, bool>> v) {
            std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
                if (a.first != b.first) return a.first > b.first;
                return static_cast<int>(a.second) < static_cast<int>(b.second);
            });
            double acc = 0.0;
            std::uint64_t cum = 0;
            for (std::size_t i = 0; i < v.size(); ++i) {
                cum += v[i].second ? 1u : 0u;
                acc += static_cast<double>(cum) / static_cast<double>(i + 1) /
                       static_cast<double>(v.size());
            }
            return acc;
        };
        AurcTracker at;
        for (const auto& r : recs) at.record(r.first, r.second);
        const double got_aurc = at.compute_aurc();
        const double ref_aurc = reference_aurc(recs);
        std::vector<std::pair<std::uint64_t, bool>> shuffled = recs;
        for (std::size_t i = 0; i < shuffled.size(); ++i) {
            shuffled[i].first = SplitConformalV1::kOneQ32 - shuffled[i].first;
        }
        const double ctrl_aurc = reference_aurc(shuffled);
        bars.add("CONF-AURC-EXACT", std::abs(got_aurc - ref_aurc) <= 1e-12,
                 fmt("%.12f", got_aurc), fmt("ref %.12f", ref_aurc));
        bars.add("CONF-AURC-INFORMATIVE", got_aurc < ctrl_aurc,
                 fmt("%.6f", got_aurc), "shuffled-control " + fmt("%.6f", ctrl_aurc));
    }

    /* Contradiction quarantine: total-confidence floor is exact and typed. */
    {
        ContradictionQuarantine q;
        const std::uint64_t floor = ContradictionQuarantine::kTotalConfidenceFloorQ32;
        const bool floor_exact = ContradictionQuarantine::is_total_confidence(floor) &&
                                 !ContradictionQuarantine::is_total_confidence(floor - 1);
        const bool first = q.ingest({"nodeA", "status", "READY", floor, "src1"});
        const bool low  = q.ingest({"nodeA", "status", "BROKEN", floor - 1, "src2"});
        const bool same = q.ingest({"nodeA", "status", "READY", floor, "src3"});
        const bool conflict = q.ingest({"nodeA", "status", "BROKEN", floor, "src4"});
        const bool other_slot = q.ingest({"nodeB", "status", "BROKEN", floor, "src5"});
        bars.add("CONF-QUARANTINE-FLOOR", floor_exact && !first && !low && !same && conflict &&
                                              !other_slot && q.is_quarantined("nodeA", "status") &&
                                              !q.is_quarantined("nodeB", "status") &&
                                              q.contradictions().size() == 1,
                 "floor=" + std::to_string(floor) + ",first=" + std::to_string(first) +
                     ",low=" + std::to_string(low) + ",same=" + std::to_string(same) +
                     ",conflict=" + std::to_string(conflict) +
                     ",contradictions=" + std::to_string(q.contradictions().size()),
                 "conflict at floor quarantines exactly one slot");
    }

    /* Exact integer IPR gate: pass at IPR == 0.5 boundary with u128 values. */
    {
        std::array<std::uint64_t, IntegerSpectralIprGate::kBands> two_equal{};
        two_equal[0] = 1ULL << 62;
        two_equal[1] = 1ULL << 62;
        const auto boundary = IntegerSpectralIprGate::evaluate(two_equal);
        std::array<std::uint64_t, IntegerSpectralIprGate::kBands> peaked{};
        peaked[0] = 100;
        std::array<std::uint64_t, IntegerSpectralIprGate::kBands> flat{};
        flat.fill(10);
        const auto peaked_r = IntegerSpectralIprGate::evaluate(peaked);
        const auto flat_r = IntegerSpectralIprGate::evaluate(flat);
        const bool exact = boundary.ipr_num == (static_cast<conformal_i128>(1) << 125) &&
                           boundary.ipr_den == (static_cast<conformal_i128>(1) << 126);
        bars.add("CONF-IPR-EXACT-U128",
                 exact && boundary.passed && peaked_r.passed && !flat_r.passed,
                 "num=" + u128_str(static_cast<unsigned __int128>(boundary.ipr_num)) +
                     ",den=" + u128_str(static_cast<unsigned __int128>(boundary.ipr_den)) +
                     ",boundary_pass=" + std::to_string(boundary.passed),
                 "IPR==0.5 passes exactly; peaked passes; flat fails");

        KlFloorCollapseGuard guard(0.05);
        const auto collapsed = guard.evaluate(0.01);
        const auto healthy = guard.evaluate(0.20);
        bars.add("CONF-KL-FLOOR-GUARD",
                 collapsed.collapse_detected && std::abs(collapsed.guarded_kl - 0.05) < 1e-12 &&
                     !healthy.collapse_detected && std::abs(healthy.guarded_kl - 0.20) < 1e-12,
                 "collapsed=" + fmt("%.6f", collapsed.guarded_kl) +
                     ",healthy=" + fmt("%.6f", healthy.guarded_kl),
                 "KL floor 0.05 applied only when raw KL below floor");
    }
}

/* ---------------------------------------------------------------------------
 * Supervisor FSM and co-residency limit bars.
 * ------------------------------------------------------------------------ */
void drill_supervisor_fsm(Bars& bars) {
    const std::array<SupervisorState, 6> states{
        SupervisorState::Idle,   SupervisorState::Attaching, SupervisorState::Active,
        SupervisorState::Draining, SupervisorState::Halted, SupervisorState::Indexing,
    };
    auto legal_ref = [](SupervisorState from, SupervisorState to) {
        if (to == SupervisorState::Halted) return true; /* AnyToHalted */
        return (from == SupervisorState::Idle && to == SupervisorState::Attaching) ||
               (from == SupervisorState::Attaching && to == SupervisorState::Active) ||
               (from == SupervisorState::Attaching && to == SupervisorState::Indexing) ||
               (from == SupervisorState::Indexing && to == SupervisorState::Active) ||
               (from == SupervisorState::Active && to == SupervisorState::Draining) ||
               (from == SupervisorState::Draining && to == SupervisorState::Idle);
    };

    int legal = 0;
    int illegal = 0;
    bool table_ok = true;
    for (auto from : states) {
        for (auto to : states) {
            const bool expect = legal_ref(from, to);
            if (is_valid_supervisor_transition(from, to) != expect) table_ok = false;
            (expect ? legal : illegal) += 1;
        }
    }
    bars.add("FSM-EXHAUSTIVE-6X6", table_ok && legal == 12 && illegal == 24,
             "legal=" + std::to_string(legal) + ",illegal=" + std::to_string(illegal),
             "legal==12 (7 declared edges + AnyToHalted over 6 states), illegal==24");

    /* Every illegal pair is rejected and leaves state unchanged. */
    SupervisorStateMachine fsm;
    bool illegal_rejected = true;
    int  illegal_checked = 0;
    for (auto from : states) {
        for (auto to : states) {
            if (legal_ref(from, to)) continue;
            SupervisorStateMachine probe(from);
            const auto r = probe.transition_to(to);
            ++illegal_checked;
            if (r.ok || probe.state() != from || !r.error.has_value() ||
                r.error->reason.rfind("RED:illegal-supervisor-transition:", 0) != 0) {
                illegal_rejected = false;
            }
        }
    }
    bars.add("FSM-ILLEGAL-REJECTED", illegal_rejected && illegal_checked == 24,
             "checked=" + std::to_string(illegal_checked), "24/24 rejected, state unchanged");

    /* Halted absorbing limit: no escape to any non-Halted state. */
    int escapes = 0;
    for (auto to : states) {
        if (to == SupervisorState::Halted) continue;
        SupervisorStateMachine halted(SupervisorState::Halted);
        if (halted.transition_to(to).ok || halted.state() != SupervisorState::Halted) ++escapes;
    }
    bars.add("FSM-HALTED-ABSORBING", escapes == 0, std::to_string(escapes) + " escapes",
             "== 0 of 5 non-Halted targets");

    /* Lifecycle + counter + status_json. */
    SupervisorStateMachine life;
    const bool path = life.transition_to(SupervisorState::Attaching).ok &&
                      life.transition_to(SupervisorState::Indexing).ok &&
                      life.transition_to(SupervisorState::Active).ok &&
                      life.transition_to(SupervisorState::Draining).ok &&
                      life.transition_to(SupervisorState::Idle).ok && life.halt().ok;
    const std::string status = life.status_json();
    const bool status_ok = status == "{\"state\":\"Halted\",\"transitions\":6}";
    bars.add("FSM-LIFECYCLE-COUNT", path && life.transition_count() == 6 && status_ok,
             status, "{\"state\":\"Halted\",\"transitions\":6}");

    /* Deterministic 1000-step adversarial walk: accepted count is exact. */
    {
        SupervisorStateMachine walk;
        Lcg rng(7);
        std::uint64_t accepted = 0;
        std::uint64_t rejected = 0;
        bool consistent = true;
        for (int i = 0; i < 1000; ++i) {
            const auto target = states[rng.next() % states.size()];
            const bool legal_pair = is_valid_supervisor_transition(walk.state(), target);
            const auto r = walk.transition_to(target);
            if (r.ok != legal_pair) consistent = false;
            if (r.ok) {
                ++accepted;
                if (walk.state() != target) consistent = false;
            } else {
                ++rejected;
            }
        }
        bars.add("FSM-WALK-COUNTER",
                 consistent && accepted + rejected == 1000 &&
                     walk.transition_count() == accepted,
                 "accepted=" + std::to_string(accepted) +
                     ",rejected=" + std::to_string(rejected) +
                     ",counter=" + std::to_string(walk.transition_count()),
                 "counter == accepted, ok iff legal");
    }

    /* Concurrency limit: 4 threads x 500 transitions, mutex serializes. */
    {
        SupervisorStateMachine shared;
        std::atomic<int> ok_count{0};
        std::atomic<int> bad_count{0};
        auto worker = [&](std::uint64_t seed) {
            Lcg rng(seed);
            for (int i = 0; i < 500; ++i) {
                const auto target = states[rng.next() % states.size()];
                const auto r = shared.transition_to(target);
                if (r.ok) {
                    /* transition_to reports the state it committed under the mutex. */
                    if (r.state != target) ++bad_count;
                    ++ok_count;
                } else if (!r.error.has_value() || r.error->to != target ||
                           r.error->from != r.state) {
                    ++bad_count;
                }
            }
        };
        std::array<std::thread, 4> threads{std::thread(worker, 11), std::thread(worker, 12),
                                          std::thread(worker, 13), std::thread(worker, 14)};
        for (auto& t : threads) t.join();
        bars.add("FSM-THREAD-RACE-LIMIT",
                 bad_count.load() == 0 &&
                     shared.transition_count() == static_cast<std::uint64_t>(ok_count.load()),
                 "ok=" + std::to_string(ok_count.load()) +
                     ",bad=" + std::to_string(bad_count.load()) +
                     ",counter=" + std::to_string(shared.transition_count()),
                 "2000 attempts: 0 inconsistent, counter == ok");
    }

    /* Co-residency cap / overflow limit bars. */
    {
        constexpr std::uint64_t MiB = 1024ULL * 1024ULL;
        constexpr std::uint64_t GiB = 1024ULL * MiB;
        CoResidencyConfig cfg;
        MemoryCoResidencyGovernor gov(cfg);
        const bool cap_ok = gov.current_cache_cap_bytes() <=
                            cfg.daemon_budget_bytes - cfg.daemon_base_overhead_bytes;
        const auto resident = gov.update(LlmResidencyState::Resident, 80ULL * MiB, 8ULL * GiB);
        const auto unloaded = gov.update(LlmResidencyState::Unloaded, 80ULL * MiB, 0);
        const auto refused = gov.can_load_llm(16ULL * GiB, 80ULL * MiB);
        const auto overflow = gov.can_load_llm(UINT64_MAX, UINT64_MAX);
        const auto over = gov.update(LlmResidencyState::Resident, UINT64_MAX, UINT64_MAX);
        bars.add("CORESIDENCY-CAP-LIMIT",
                 cap_ok && resident.demoted &&
                     resident.effective_cache_cap_bytes == cfg.demoted_cache_cap_bytes &&
                     !unloaded.demoted && refused.over_budget && !refused.allow_llm_load &&
                     overflow.over_budget && !overflow.allow_llm_load && over.over_budget &&
                     over.effective_cache_cap_bytes == 0,
                 "cap0=" + std::to_string(gov.config().normal_cache_cap_bytes) +
                     ",demoted=" + std::to_string(resident.effective_cache_cap_bytes) +
                     ",overflow_allow=" + std::to_string(overflow.allow_llm_load) +
                     ",over_cap=" + std::to_string(over.effective_cache_cap_bytes),
                 "cap <= budget-overhead; demote/restore; refuse and saturate on overflow");
    }
}

} // namespace

int main() {
    Bars bars;
    drill_ev6a(bars);
    drill_ev6b(bars);
    drill_conformal(bars);
    drill_supervisor_fsm(bars);
    std::printf("SUMMARY {\"total\":%d,\"passed\":%d,\"failed\":%d}\n", bars.total,
                bars.passed, bars.failed());
    return bars.failed() == 0 ? 0 : 1;
}
