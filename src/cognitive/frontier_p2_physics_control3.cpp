/* P2-PHY3 owned private Phase-2 R&D module: physics/data hybrid control
 * benchmark + mechanisms. Classical CPU double math only; no production
 * wiring; no existing file edited. */

#include "cyber/frontier_p2_physics_control3.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace cyber::frontier::p2physics3 {

namespace {

constexpr double kPi = 3.14159265358979323846;

inline double sq(double v) noexcept { return v * v; }

double wrap_angle(double a) noexcept {
    while (a > kPi) a -= 2.0 * kPi;
    while (a < -kPi) a += 2.0 * kPi;
    return a;
}

double hash_normal(std::uint64_t seed, std::uint64_t stream,
                   std::uint64_t idx) noexcept {
    const std::uint64_t h1 =
        mix64(seed ^ (stream * 0x9E3779B97F4A7C15ULL) ^
              (idx * 0xBF58476D1CE4E5B9ULL));
    const std::uint64_t h3 =
        mix64((seed + 0x94D049BB133111EBULL) ^
              (stream * 0xD6E8FEB86659FD93ULL) ^
              (idx * 0xA0761D6478BD642FULL));
    const double u1 = (static_cast<double>(h1 >> 11) + 0.5) / 9007199254740992.0;
    const double u3 = static_cast<double>(h3 >> 11) / 9007199254740992.0;
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * kPi * u3);
}

} // namespace

std::uint64_t mix64(std::uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

double clampd(double v, double lo, double hi) noexcept {
    if (!std::isfinite(v)) return lo;
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

Rng::Rng(std::uint64_t seed) noexcept
    : state(seed ? seed : 0x9E3779B97F4A7C15ULL) {}

std::uint64_t Rng::next() noexcept { return (state = mix64(state)); }

double Rng::unit() noexcept {
    return static_cast<double>(next() >> 11) / 9007199254740992.0;
}

double Rng::normal() noexcept {
    double u1 = unit();
    if (u1 < 1e-15) u1 = 1e-15;
    const double u3 = unit();
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * kPi * u3);
}

double Rng::symmetric() noexcept { return unit() * 2.0 - 1.0; }

double state_scale3(int family, int dim, int idx) {
    (void)dim;
    if (family == 3 || family == 6) {
        if (family == 6 && idx == 0) return 2.0;
        return 1.0;
    }
    if (family == 1) return (idx == 0) ? 2.0 : 3.0;
    if (family == 4) {
        if (idx == 0) return 2.0;
        if (idx == 1) return 3.0;
        if (idx == 2) return 1.2;
        return 4.0;
    }
    return (idx % 2 == 0) ? 2.0 : 3.0;
}

TaskSpec3 make_task3(int family, std::uint64_t seed, int split, int regime) {
    TaskSpec3 spec{};
    spec.family = family;
    spec.regime = regime;
    spec.split = split;
    spec.noise_seed = mix64(seed ^ (0x51A70000ULL << (split * 4)) ^
                            (static_cast<std::uint64_t>(family + 1) * 0x9E37ULL) ^
                            (static_cast<std::uint64_t>(regime + 1) * 0x1234567ULL));
    const std::uint64_t split_salt = split == 0 ? 0xD00D0001ULL : 0xC0FFEE02ULL;
    Rng rng(mix64(seed ^ split_salt ^
                  (static_cast<std::uint64_t>(family + 1) * 0x9E3779B9ULL)));
    const double u0 = rng.unit();
    const double u1 = rng.unit();
    const double u2 = rng.unit();
    const double u3 = rng.unit();
    const double u4 = rng.unit();
    if (family == 0) {
        spec.state_dim = 2;
        spec.dt = 0.05;
        spec.horizon = 48;
        spec.state_bound = 3.0;
        spec.u_max = 2.5;
        spec.goal[0] = 1.0;
        spec.params[0] = 0.8 + 0.4 * u0;   /* m */
        spec.params[1] = 1.5 + 1.0 * u1;   /* k */
        spec.params[2] = 0.1 + 0.3 * u2;   /* c */
    } else if (family == 1) {
        spec.state_dim = 2;
        spec.dt = 0.05;
        spec.horizon = 56;
        spec.state_bound = 14.0;
        spec.u_max = 2.5;
        spec.goal[0] = 0.0;
        spec.params[0] = 3.2 + 1.6 * u0;   /* gl */
        spec.params[1] = 0.08 + 0.17 * u1; /* damp */
        spec.params[2] = 1.0;              /* gain */
    } else if (family == 2) {
        spec.state_dim = 4;
        spec.dt = 0.05;
        spec.horizon = 72;
        spec.state_bound = 3.0;
        spec.u_max = 3.0;
        spec.goal[0] = 1.0;
        spec.goal[2] = 0.0;
        spec.params[0] = 0.9 + 0.2 * u0;   /* m */
        spec.params[1] = 1.2 + 0.8 * u1;   /* k1 */
        spec.params[2] = 1.2 + 0.8 * u2;   /* k2 */
        spec.params[3] = 0.5 + 0.7 * u3;   /* k12 */
        spec.params[4] = 0.15 + 0.25 * u4; /* c */
    } else if (family == 3) {
        spec.state_dim = 2;
        spec.dt = 0.1;
        spec.horizon = 48;
        spec.state_bound = 5.0;
        spec.u_max = 2.5;
        spec.goal[0] = 1.0;
        spec.goal[1] = 0.4;
        spec.params[0] = 0.15 + 0.20 * u0; /* a */
        spec.params[1] = 0.20 + 0.30 * u1; /* b */
        spec.params[2] = 0.10 + 0.20 * u2; /* d */
    } else if (family == 4) {
        spec.state_dim = 4;
        spec.dt = 0.04;
        spec.horizon = 56;
        spec.state_bound = 8.0;
        spec.u_max = 8.0;
        spec.goal[0] = 0.0;
        spec.goal[2] = 0.0;
        spec.params[0] = 0.9 + 0.3 * u0;   /* mc */
        spec.params[1] = 0.15 + 0.15 * u1; /* mp */
        spec.params[2] = 0.4 + 0.2 * u2;   /* l */
        spec.params[3] = 9.81;             /* g */
        spec.params[4] = 0.02;             /* xdamp */
        spec.params[5] = 0.01;             /* thdamp */
    } else if (family == 5) {
        spec.state_dim = 2;
        spec.dt = 0.05;
        spec.horizon = 72;
        spec.state_bound = 3.0;
        spec.u_max = 2.5;
        spec.goal[0] = 1.0;
        spec.params[0] = 0.20 + 0.15 * u0; /* delta */
        spec.params[1] = 1.0 + 0.3 * u1;   /* alpha */
        spec.params[2] = spec.params[1];   /* beta = alpha -> wells +/-1 */
        spec.params[3] = 1.0;              /* gain */
    } else if (family == 6) {
        /* three-node thermal ring, heater on node 0 only */
        spec.state_dim = 3;
        spec.dt = 0.1;
        spec.horizon = 56;
        spec.state_bound = 5.0;
        spec.u_max = 2.5;
        spec.goal[0] = 1.0;
        spec.goal[1] = 0.5;
        spec.goal[2] = 0.3;
        spec.params[0] = 0.12 + 0.10 * u0; /* a ambient loss */
        spec.params[1] = 0.18 + 0.16 * u1; /* b neighbor coupling */
    } else {
        /* three-mass spring chain, actuator on mass 1; goal is static equilibrium */
        spec.state_dim = 6;
        spec.dt = 0.05;
        spec.horizon = 72;
        spec.state_bound = 3.0;
        spec.u_max = 3.5;
        spec.goal[0] = 0.8;
        spec.goal[2] = 0.8;
        spec.goal[4] = 0.8;
        spec.params[0] = 0.9 + 0.3 * u0;   /* m */
        spec.params[1] = 1.0 + 0.6 * u1;   /* k1 (wall-q1) */
        spec.params[2] = 1.2 + 0.6 * u2;   /* k12 */
        spec.params[3] = 1.2 + 0.6 * u3;   /* k23 */
        spec.params[4] = 0.08 + 0.12 * u4; /* c */
    }
    spec.obs_noise_std = 0.0;
    spec.proc_noise_std = 0.0;
    spec.partial = 0;
    spec.delay_steps = 0;
    spec.fault_step = -1;
    spec.fault_act_loss = 1.0;
    spec.fault_drift = 0.0;
    spec.fault_omega = 0.7;
    spec.slew_max = 0.0;
    spec.adv_amp = 0.0;
    spec.adv_omega = 0.9;
    if (regime == 1) {
        spec.horizon += 8;
        spec.proc_noise_std = 0.01;
        if (family == 3 || family == 6) {
            spec.partial = 2;
            spec.obs_noise_std = 0.03;
        } else {
            spec.partial = 1;
            spec.obs_noise_std = 0.03;
        }
    } else if (regime == 2) {
        spec.horizon += 20;
        spec.obs_noise_std = 0.02;
        spec.proc_noise_std = 0.01;
        if (family == 0) {
            spec.params[0] *= 0.85;
            spec.params[1] *= 1.6;
            spec.params[2] *= 0.6;
        } else if (family == 1) {
            spec.params[0] *= 1.4;
            spec.params[1] *= 0.55;
        } else if (family == 2) {
            spec.params[1] *= 1.4;
            spec.params[2] *= 1.4;
            spec.params[3] *= 1.7;
            spec.params[4] *= 1.4;
        } else if (family == 3) {
            spec.params[0] *= 0.6;
            spec.params[1] *= 1.7;
            spec.params[2] *= 1.6;
        } else if (family == 4) {
            spec.params[0] *= 1.1;
            spec.params[1] *= 1.45;
            spec.params[2] *= 1.2;
        } else if (family == 5) {
            spec.params[0] *= 0.6;
            spec.params[1] *= 1.3;
            spec.params[2] = spec.params[1];
        } else if (family == 6) {
            spec.params[0] *= 0.6;
            spec.params[1] *= 1.7;
        } else {
            spec.params[1] *= 1.5;
            spec.params[2] *= 1.6;
            spec.params[3] *= 1.6;
            spec.params[4] *= 1.4;
        }
    } else if (regime == 3) {
        spec.horizon += 12;
        spec.obs_noise_std = 0.02;
        spec.proc_noise_std = 0.01;
        spec.delay_steps = 1;
        spec.fault_step = spec.horizon / 2;
        spec.fault_act_loss = 0.7;
        spec.fault_drift = 0.25;
        spec.fault_omega = 0.7;
        if (family == 0) spec.fault_dist[0] = 0.4;
        else if (family == 1) spec.fault_dist[0] = 0.35;
        else if (family == 2) spec.fault_dist[0] = 0.3;
        else if (family == 3) spec.fault_dist[0] = 0.12;
        else if (family == 4) spec.fault_dist[0] = 0.5;
        else if (family == 5) spec.fault_dist[0] = 0.25;
        else if (family == 6) spec.fault_dist[0] = 0.10;
        else spec.fault_dist[0] = 0.30;
    } else if (regime == 4) {
        /* actuator saturation + command slew limit */
        spec.horizon += 16;
        spec.obs_noise_std = 0.01;
        spec.proc_noise_std = 0.005;
        spec.u_max *= 0.45;
        spec.slew_max = 0.5 * spec.u_max;
    } else if (regime == 5) {
        /* long horizon with mild mismatch/drift stress */
        spec.horizon *= 2;
        spec.obs_noise_std = 0.015;
        spec.proc_noise_std = 0.005;
        if (family == 0) spec.params[1] *= 1.10;
        else if (family == 1) spec.params[0] *= 1.10;
        else if (family == 2) { spec.params[1] *= 1.10; spec.params[2] *= 1.10; spec.params[3] *= 1.10; }
        else if (family == 3) spec.params[1] *= 1.10;
        else if (family == 4) { spec.params[1] *= 1.10; spec.params[2] *= 1.10; }
        else if (family == 5) { spec.params[1] *= 1.10; spec.params[2] = spec.params[1]; }
        else if (family == 6) spec.params[1] *= 1.10;
        else { spec.params[2] *= 1.10; spec.params[3] *= 1.10; }
    } else if (regime == 6) {
        spec.horizon += 8;
        spec.proc_noise_std = 0.02;
        spec.obs_noise_std = 0.08;
        if (family == 3 || family == 6) spec.partial = 2;
        else spec.partial = 1;
    } else if (regime == 7) {
        /* mismatch adversary: strong parameter shift + sensor bias + delay +
         * unmodeled sinusoidal disturbance + mid-episode fault + mild saturation */
        spec.horizon += 16;
        spec.obs_noise_std = 0.03;
        spec.proc_noise_std = 0.015;
        spec.delay_steps = 1;
        spec.slew_max = 0.6 * spec.u_max;
        if (family == 0) {
            spec.params[0] *= 0.70;
            spec.params[1] *= 1.85;
            spec.params[2] *= 1.70;
            spec.adv_amp = 0.35;
        } else if (family == 1) {
            spec.params[0] *= 1.90;
            spec.params[1] *= 0.60;
            spec.adv_amp = 0.30;
        } else if (family == 2) {
            spec.params[1] *= 1.80;
            spec.params[2] *= 1.80;
            spec.params[3] *= 2.10;
            spec.params[4] *= 1.60;
            spec.adv_amp = 0.25;
        } else if (family == 3) {
            spec.params[0] *= 0.55;
            spec.params[1] *= 2.00;
            spec.params[2] *= 1.60;
            spec.adv_amp = 0.10;
        } else if (family == 4) {
            spec.params[0] *= 1.25;
            spec.params[1] *= 1.70;
            spec.params[2] *= 1.35;
            spec.adv_amp = 0.35;
        } else if (family == 5) {
            spec.params[0] *= 0.65;
            spec.params[1] *= 1.70;
            spec.params[2] = spec.params[1];
            spec.adv_amp = 0.25;
        } else if (family == 6) {
            spec.params[0] *= 0.55;
            spec.params[1] *= 2.00;
            spec.adv_amp = 0.08;
        } else {
            spec.params[1] *= 1.80;
            spec.params[2] *= 2.00;
            spec.params[3] *= 2.00;
            spec.params[4] *= 1.70;
            spec.adv_amp = 0.20;
        }
        spec.adv_omega = 1.1;
        for (int i = 0; i < spec.state_dim; ++i) {
            spec.obs_bias[i] = (i % 2 == 0 ? 0.04 : -0.03);
        }
        spec.fault_step = (3 * spec.horizon) / 5;
        spec.fault_act_loss = 0.65;
        spec.fault_drift = 0.30;
        spec.fault_omega = 0.8;
        if (family == 0) spec.fault_dist[0] = 0.35;
        else if (family == 1) spec.fault_dist[0] = 0.30;
        else if (family == 2) spec.fault_dist[0] = 0.25;
        else if (family == 3) spec.fault_dist[0] = 0.10;
        else if (family == 4) spec.fault_dist[0] = 0.45;
        else if (family == 5) spec.fault_dist[0] = 0.22;
        else if (family == 6) spec.fault_dist[0] = 0.08;
        else spec.fault_dist[0] = 0.25;
    }
    if (family == 2) {
        const double k2 = spec.params[2];
        const double k12 = spec.params[3];
        spec.goal[2] = (k12 / (k2 + k12)) * spec.goal[0];
    } else if (family == 6) {
        const double a = spec.params[0];
        const double b = spec.params[1];
        const double g0 = spec.goal[0];
        const double gt = (b / (a + b)) * g0;
        spec.goal[1] = gt;
        spec.goal[2] = gt;
    }
    return spec;
}

void sample_initial_state3(const TaskSpec3& spec, std::uint64_t seed, double* x) {
    for (int i = 0; i < kMaxDim; ++i) x[i] = 0.0;
    Rng rng(mix64(spec.noise_seed ^ seed ^ 0x1A2B3C4D5E6F7788ULL));
    if (spec.family == 0) {
        x[0] = -0.7 + 1.4 * rng.unit();
        x[1] = -0.4 + 0.8 * rng.unit();
    } else if (spec.family == 1) {
        x[0] = wrap_angle(kPi + (-2.2 + 4.4 * rng.unit()));
        x[1] = -0.5 + 1.0 * rng.unit();
    } else if (spec.family == 2) {
        x[0] = -0.6 + 1.2 * rng.unit();
        x[1] = -0.3 + 0.6 * rng.unit();
        x[2] = -0.5 + 1.0 * rng.unit();
        x[3] = -0.3 + 0.6 * rng.unit();
    } else if (spec.family == 3) {
        x[0] = -0.3 + 0.6 * rng.unit();
        x[1] = -0.2 + 0.4 * rng.unit();
    } else if (spec.family == 4) {
        x[0] = -0.3 + 0.6 * rng.unit();
        x[1] = -0.05 + 0.1 * rng.unit();
        x[2] = -0.22 + 0.44 * rng.unit();
        x[3] = -0.08 + 0.16 * rng.unit();
    } else if (spec.family == 5) {
        x[0] = -1.0 + 2.0 * rng.unit();
        x[1] = -0.3 + 0.6 * rng.unit();
    } else if (spec.family == 6) {
        x[0] = -0.3 + 0.6 * rng.unit();
        x[1] = -0.15 + 0.30 * rng.unit();
        x[2] = -0.10 + 0.20 * rng.unit();
    } else {
        x[0] = -0.2 + 0.5 * rng.unit();
        x[1] = -0.10 + 0.20 * rng.unit();
        x[2] = -0.1 + 0.4 * rng.unit();
        x[3] = -0.10 + 0.20 * rng.unit();
        x[4] = -0.1 + 0.4 * rng.unit();
        x[5] = -0.10 + 0.20 * rng.unit();
    }
}

void system_step3(const TaskSpec3& spec, const double* x, double u, int step,
                  double* x_next) {
    for (int i = 0; i < kMaxDim; ++i) x_next[i] = 0.0;
    const double dt = spec.dt;
    const bool fault = (spec.fault_step >= 0 && step >= spec.fault_step);
    double drift = 1.0;
    double dist = 0.0;
    if (fault) {
        const double span = std::max(1, spec.horizon - spec.fault_step);
        const double frac = static_cast<double>(step - spec.fault_step) / span;
        drift = 1.0 + spec.fault_drift * frac;
        const double mod = 0.7 + 0.3 * std::sin(spec.fault_omega *
                                                static_cast<double>(step - spec.fault_step));
        dist = spec.fault_dist[0] * drift * mod;
    }
    if (spec.adv_amp > 0.0) {
        dist += spec.adv_amp * std::sin(spec.adv_omega * static_cast<double>(step) + 0.37);
    }
    const double act = fault ? spec.fault_act_loss : 1.0;
    if (spec.family == 0) {
        const double m = spec.params[0] * (fault ? 0.9 : 1.0);
        const double k = spec.params[1] * (fault ? 1.35 * drift : 1.0);
        const double c = spec.params[2] * (fault ? 1.3 : 1.0);
        const double ue = u * act;
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (-(k / m) * x[0] - (c / m) * x[1] +
                                 (1.0 / m) * ue + dist);
    } else if (spec.family == 1) {
        const double gl = spec.params[0] * (fault ? 1.25 * drift : 1.0);
        const double damp = spec.params[1] * (fault ? 1.4 : 1.0);
        const double gain = spec.params[2] * act;
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (gl * std::sin(x[0]) - damp * x[1] +
                                 gain * u + dist);
    } else if (spec.family == 2) {
        const double m = spec.params[0];
        const double k1 = spec.params[1] * (fault ? 1.2 : 1.0);
        const double k2 = spec.params[2] * (fault ? 1.2 : 1.0);
        const double k12 = spec.params[3] * (fault ? 1.5 * drift : 1.0);
        const double c = spec.params[4] * (fault ? 1.4 : 1.0);
        const double ue = u * act;
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (-((k1 + k12) / m) * x[0] +
                                 (k12 / m) * x[2] - (c / m) * x[1] +
                                 (1.0 / m) * ue + dist);
        x_next[2] = x[2] + dt * x[3];
        x_next[3] = x[3] + dt * ((k12 / m) * x[0] -
                                 ((k2 + k12) / m) * x[2] - (c / m) * x[3]);
    } else if (spec.family == 3) {
        const double a = spec.params[0] * (fault ? 0.7 : 1.0);
        const double b = spec.params[1] * (fault ? 1.5 * drift : 1.0);
        const double d = spec.params[2] * (fault ? 0.7 : 1.0);
        const double ue = u * act;
        x_next[0] = x[0] + dt * (-a * x[0] - b * (x[0] - x[1]) + ue + dist);
        x_next[1] = x[1] + dt * (b * (x[0] - x[1]) - d * x[1]);
    } else if (spec.family == 4) {
        const double mc = spec.params[0] * (fault ? 1.1 : 1.0);
        const double mp = spec.params[1] * (fault ? 1.3 : 1.0);
        const double l = spec.params[2] * (fault ? 1.2 * drift : 1.0);
        const double g = spec.params[3];
        const double dx = spec.params[4];
        const double dth = spec.params[5];
        const double ue = u * act + dist;
        const double th = x[2];
        const double w = x[3];
        const double s = std::sin(th);
        const double cth = std::cos(th);
        const double temp = (ue + mp * l * w * w * s) / (mc + mp);
        const double denom = l * (4.0 / 3.0 - mp * cth * cth / (mc + mp));
        const double thacc = (g * s - cth * temp - dth * w) / denom;
        const double xacc = temp - mp * l * thacc * cth / (mc + mp) - dx * x[1];
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * xacc;
        x_next[2] = x[2] + dt * x[3];
        x_next[3] = x[3] + dt * thacc;
    } else if (spec.family == 5) {
        const double delta = spec.params[0] * (fault ? 1.5 : 1.0);
        const double scale = fault ? 1.15 * drift : 1.0;
        const double alpha = spec.params[1] * scale;
        const double beta = spec.params[2] * scale;
        const double gain = spec.params[3] * act;
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (-delta * x[1] + alpha * x[0] -
                                 beta * x[0] * x[0] * x[0] + gain * u + dist);
    } else if (spec.family == 6) {
        const double a = spec.params[0] * (fault ? 0.7 : 1.0);
        const double b = spec.params[1] * (fault ? 1.5 * drift : 1.0);
        const double ue = u * act;
        x_next[0] = x[0] + dt * (-a * x[0] + b * (x[1] - x[0]) + b * (x[2] - x[0]) + ue + dist);
        x_next[1] = x[1] + dt * (-a * x[1] + b * (x[0] - x[1]) + b * (x[2] - x[1]));
        x_next[2] = x[2] + dt * (-a * x[2] + b * (x[0] - x[2]) + b * (x[1] - x[2]));
    } else {
        const double m = spec.params[0];
        const double k1 = spec.params[1] * (fault ? 1.2 : 1.0);
        const double k12 = spec.params[2] * (fault ? 1.3 * drift : 1.0);
        const double k23 = spec.params[3] * (fault ? 1.3 * drift : 1.0);
        const double c = spec.params[4] * (fault ? 1.4 : 1.0);
        const double ue = u * act;
        const double a1 = (-k1 * x[0] + k12 * (x[2] - x[0]) - c * x[1] + ue) / m + dist;
        const double a2 = (k12 * (x[0] - x[2]) + k23 * (x[4] - x[2]) - c * x[3]) / m + 0.5 * dist;
        const double a3 = (k23 * (x[2] - x[4]) - c * x[5]) / m - 0.5 * dist;
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * a1;
        x_next[2] = x[2] + dt * x[3];
        x_next[3] = x[3] + dt * a2;
        x_next[4] = x[4] + dt * x[5];
        x_next[5] = x[5] + dt * a3;
    }
    if (spec.proc_noise_std > 0.0 && spec.noise_seed != 0) {
        const int dim = spec.state_dim;
        for (int i = 0; i < dim; ++i) {
            x_next[i] += spec.proc_noise_std *
                         hash_normal(spec.noise_seed, 0x50524F43ULL,
                                     static_cast<std::uint64_t>(step) * 8ULL +
                                         static_cast<std::uint64_t>(i));
        }
    }
}

void encode_feature3(const TaskSpec3& spec, const double* x, int step,
                     ObsState3& obs, double* feat) {
    for (int i = 0; i < kMaxDim; ++i) feat[i] = 0.0;
    const int dim = spec.state_dim;
    const double on = spec.obs_noise_std;
    auto noisy = [&](int idx, std::uint64_t stream) {
        double v = x[idx] + spec.obs_bias[idx];
        if (on > 0.0) {
            v += on * hash_normal(spec.noise_seed, stream,
                                  static_cast<std::uint64_t>(step) * 8ULL +
                                      static_cast<std::uint64_t>(idx));
        }
        return v;
    };
    if (spec.partial == 0) {
        for (int i = 0; i < dim; ++i) feat[i] = noisy(i, 0x4F425356ULL);
        return;
    }
    if (spec.partial == 2) {
        feat[0] = noisy(0, 0x54484552ULL);
        for (int i = 1; i < dim; ++i) feat[i] = 0.0;
        return;
    }
    const int npos = dim / 2;
    for (int p = 0; p < npos && p < 3; ++p) {
        const int idx = 2 * p;
        const double y = noisy(idx, 0x504F534FULL + static_cast<std::uint64_t>(p));
        feat[idx] = y;
        double vest = 0.0;
        if (obs.has_prev) {
            vest = (y - obs.prev_pos[p]) / spec.dt;
            vest = clampd(vest, -10.0, 10.0);
        }
        feat[idx + 1] = vest;
        obs.prev_pos[p] = y;
    }
    obs.has_prev = true;
}

double stage_cost3(const TaskSpec3& spec, const double* x, double u) {
    const double uc = u * u;
    if (spec.family == 0) {
        return sq(x[0] - spec.goal[0]) + 0.1 * sq(x[1]) + 0.02 * uc;
    }
    if (spec.family == 1) {
        const double th = wrap_angle(x[0] - spec.goal[0]);
        return sq(th) + 0.05 * sq(x[1]) + 0.02 * uc;
    }
    if (spec.family == 2) {
        return sq(x[0] - spec.goal[0]) + sq(x[2] - spec.goal[2]) +
               0.1 * (sq(x[1]) + sq(x[3])) + 0.02 * uc;
    }
    if (spec.family == 3) {
        return sq(x[0] - spec.goal[0]) + 0.25 * sq(x[1] - spec.goal[1]) +
               0.02 * uc;
    }
    if (spec.family == 4) {
        return sq(x[0] - spec.goal[0]) + sq(x[2] - spec.goal[2]) +
               0.05 * (sq(x[1]) + sq(x[3])) + 0.01 * uc;
    }
    if (spec.family == 5) {
        return sq(x[0] - spec.goal[0]) + 0.1 * sq(x[1]) + 0.02 * uc;
    }
    if (spec.family == 6) {
        return sq(x[0] - spec.goal[0]) + 0.35 * sq(x[1] - spec.goal[1]) +
               0.25 * sq(x[2] - spec.goal[2]) + 0.02 * uc;
    }
    double s = 0.0;
    for (int p = 0; p < 3; ++p) {
        s += sq(x[2 * p] - spec.goal[2 * p]) +
             0.08 * sq(x[2 * p + 1]);
    }
    return 0.5 * s + 0.02 * uc;
}

double primary_error3(const TaskSpec3& spec, const double* x) {
    if (spec.family == 0) return std::abs(x[0] - spec.goal[0]);
    if (spec.family == 1) return std::abs(wrap_angle(x[0] - spec.goal[0]));
    if (spec.family == 2) {
        return std::abs(x[0] - spec.goal[0]) +
               std::abs(x[2] - spec.goal[2]);
    }
    if (spec.family == 3) {
        return std::abs(x[0] - spec.goal[0]) +
               0.5 * std::abs(x[1] - spec.goal[1]);
    }
    if (spec.family == 4) {
        return std::abs(x[0] - spec.goal[0]) +
               std::abs(x[2] - spec.goal[2]);
    }
    if (spec.family == 5) return std::abs(x[0] - spec.goal[0]);
    if (spec.family == 6) {
        return std::abs(x[0] - spec.goal[0]) +
               0.5 * std::abs(x[1] - spec.goal[1]) +
               0.25 * std::abs(x[2] - spec.goal[2]);
    }
    return 0.4 * (std::abs(x[0] - spec.goal[0]) +
                  std::abs(x[2] - spec.goal[2]) +
                  std::abs(x[4] - spec.goal[4]));
}

bool constraint_violated3(const TaskSpec3& spec, const double* x) {
    for (int i = 0; i < spec.state_dim; ++i) {
        if (!std::isfinite(x[i])) return true;
    }
    if (spec.family == 4) {
        if (std::abs(x[0]) > spec.state_bound) return true;
        if (std::abs(x[1]) > 8.0) return true;
        if (std::abs(x[2]) > 1.5) return true;
        if (std::abs(x[3]) > 10.0) return true;
        return false;
    }
    if (spec.family == 1) {
        if (std::abs(x[1]) > spec.state_bound) return true;
        if (std::abs(x[0]) > 20.0) return true;
        return false;
    }
    for (int i = 0; i < spec.state_dim; ++i) {
        if (std::abs(x[i]) > spec.state_bound) return true;
    }
    return false;
}

double system_energy3(const TaskSpec3& spec, const double* x) {
    if (spec.family == 0) {
        return 0.5 * sq(x[1]) +
               0.5 * (spec.params[1] / spec.params[0]) * sq(x[0]);
    }
    if (spec.family == 1) {
        return 0.5 * sq(x[1]) + spec.params[0] * (std::cos(x[0]) - 1.0);
    }
    if (spec.family == 2) {
        const double m = spec.params[0];
        const double k1 = spec.params[1];
        const double k2 = spec.params[2];
        const double k12 = spec.params[3];
        return 0.5 * (sq(x[1]) + sq(x[3])) +
               0.5 * (k1 / m) * sq(x[0]) + 0.5 * (k2 / m) * sq(x[2]) +
               0.5 * (k12 / m) * sq(x[0] - x[2]);
    }
    if (spec.family == 3) {
        return 0.5 * (sq(x[0]) + sq(x[1]));
    }
    if (spec.family == 4) {
        const double mc = spec.params[0];
        const double mp = spec.params[1];
        const double l = spec.params[2];
        const double g = spec.params[3];
        const double vx = x[1];
        const double th = x[2];
        const double w = x[3];
        const double rx = vx + l * w * std::cos(th);
        const double ry = l * w * std::sin(th);
        return 0.5 * mc * sq(vx) + 0.5 * mp * (sq(rx) + sq(ry)) +
               mp * g * l * std::cos(th);
    }
    if (spec.family == 5) {
        const double alpha = spec.params[1];
        const double beta = spec.params[2];
        return 0.5 * sq(x[1]) - 0.5 * alpha * sq(x[0]) + 0.25 * beta * sq(sq(x[0]));
    }
    if (spec.family == 6) {
        return 0.5 * (sq(x[0]) + sq(x[1]) + sq(x[2]));
    }
    const double m = spec.params[0];
    const double k1 = spec.params[1];
    const double k12 = spec.params[2];
    const double k23 = spec.params[3];
    return 0.5 * m * (sq(x[1]) + sq(x[3]) + sq(x[5])) +
           0.5 * k1 * sq(x[0]) + 0.5 * k12 * sq(x[0] - x[2]) +
           0.5 * k23 * sq(x[2] - x[4]);
}

double energy_work3(const TaskSpec3& spec, const double* x, double u) {
    if (spec.family == 0) {
        return x[1] * (u / spec.params[0]) * spec.dt;
    }
    if (spec.family == 1) {
        return x[1] * spec.params[2] * u * spec.dt;
    }
    if (spec.family == 2) {
        return x[1] * (u / spec.params[0]) * spec.dt;
    }
    if (spec.family == 3) {
        return x[0] * u * spec.dt;
    }
    if (spec.family == 4) {
        return x[1] * u * spec.dt;
    }
    if (spec.family == 5) {
        return x[1] * spec.params[3] * u * spec.dt;
    }
    if (spec.family == 6) {
        return x[0] * u * spec.dt;
    }
    return x[1] * u * spec.dt;
}

/* ------------------------------------------------------------------------- */
/* Linear algebra                                                             */
/* ------------------------------------------------------------------------- */

bool solve_linear(double* A, double* b, int n) noexcept {
    for (int col = 0; col < n; ++col) {
        int piv = col;
        double best = std::abs(A[col * n + col]);
        for (int r = col + 1; r < n; ++r) {
            const double v = std::abs(A[r * n + col]);
            if (v > best) {
                best = v;
                piv = r;
            }
        }
        if (best < 1e-14 || !std::isfinite(best)) return false;
        if (piv != col) {
            for (int c = 0; c < n; ++c)
                std::swap(A[col * n + c], A[piv * n + c]);
            std::swap(b[col], b[piv]);
        }
        const double diag = A[col * n + col];
        for (int r = col + 1; r < n; ++r) {
            const double f = A[r * n + col] / diag;
            if (f == 0.0) continue;
            for (int c = col; c < n; ++c)
                A[r * n + c] -= f * A[col * n + c];
            b[r] -= f * b[col];
        }
    }
    for (int r = n - 1; r >= 0; --r) {
        double s = b[r];
        for (int c = r + 1; c < n; ++c) s -= A[r * n + c] * b[c];
        const double diag = A[r * n + r];
        if (std::abs(diag) < 1e-14) return false;
        b[r] = s / diag;
    }
    return true;
}

bool invert_matrix(const double* A, double* inv, int n) noexcept {
    std::vector<double> aug(static_cast<std::size_t>(n) * static_cast<std::size_t>(2 * n), 0.0);
    for (int i = 0; i < n; ++i) {
        for (int j = 0; j < n; ++j) aug[static_cast<std::size_t>(i * 2 * n + j)] = A[i * n + j];
        aug[static_cast<std::size_t>(i * 2 * n + n + i)] = 1.0;
    }
    for (int col = 0; col < n; ++col) {
        int piv = col;
        double best = std::abs(aug[static_cast<std::size_t>(col * 2 * n + col)]);
        for (int r = col + 1; r < n; ++r) {
            const double v = std::abs(aug[static_cast<std::size_t>(r * 2 * n + col)]);
            if (v > best) {
                best = v;
                piv = r;
            }
        }
        if (best < 1e-13 || !std::isfinite(best)) return false;
        if (piv != col) {
            for (int c = 0; c < 2 * n; ++c)
                std::swap(aug[static_cast<std::size_t>(col * 2 * n + c)],
                          aug[static_cast<std::size_t>(piv * 2 * n + c)]);
        }
        const double diag = aug[static_cast<std::size_t>(col * 2 * n + col)];
        for (int c = 0; c < 2 * n; ++c)
            aug[static_cast<std::size_t>(col * 2 * n + c)] /= diag;
        for (int r = 0; r < n; ++r) {
            if (r == col) continue;
            const double f = aug[static_cast<std::size_t>(r * 2 * n + col)];
            if (f == 0.0) continue;
            for (int c = 0; c < 2 * n; ++c)
                aug[static_cast<std::size_t>(r * 2 * n + c)] -=
                    f * aug[static_cast<std::size_t>(col * 2 * n + c)];
        }
    }
    for (int i = 0; i < n; ++i)
        for (int j = 0; j < n; ++j)
            inv[i * n + j] = aug[static_cast<std::size_t>(i * 2 * n + n + j)];
    return true;
}

bool solve_lqr3(const double A[kMaxDim][kMaxDim], const double B[kMaxDim],
                const double Q[kMaxDim], double R, int dim,
                double K[kMaxDim], double Pout[kMaxDim][kMaxDim]) {
    double P[kMaxDim][kMaxDim]{};
    for (int i = 0; i < dim; ++i) P[i][i] = Q[i];
    double Klast[kMaxDim]{};
    double Plast[kMaxDim][kMaxDim]{};
    bool have = false;
    for (int iter = 0; iter < 140; ++iter) {
        double PB[kMaxDim]{};
        for (int i = 0; i < dim; ++i) {
            double s = 0.0;
            for (int j = 0; j < dim; ++j) s += P[i][j] * B[j];
            PB[i] = s;
        }
        double denom = R;
        for (int i = 0; i < dim; ++i) denom += B[i] * PB[i];
        if (denom < 1e-14 || !std::isfinite(denom)) break;
        double BtPA[kMaxDim]{};
        for (int j = 0; j < dim; ++j) {
            double s = 0.0;
            for (int i = 0; i < dim; ++i) s += PB[i] * A[i][j];
            BtPA[j] = s;
        }
        double AtPB[kMaxDim]{};
        for (int i = 0; i < dim; ++i) {
            double s = 0.0;
            for (int r = 0; r < dim; ++r) s += A[r][i] * PB[r];
            AtPB[i] = s;
        }
        for (int j = 0; j < dim; ++j) {
            const double kj = BtPA[j] / denom;
            if (!std::isfinite(kj)) return false;
            Klast[j] = kj;
        }
        for (int i = 0; i < dim; ++i)
            for (int j = 0; j < dim; ++j) Plast[i][j] = P[i][j];
        have = true;
        double Pn[kMaxDim][kMaxDim]{};
        double maxdiff = 0.0;
        double maxabs = 0.0;
        bool bad = false;
        for (int i = 0; i < dim; ++i) {
            for (int j = 0; j < dim; ++j) {
                double APa = 0.0;
                for (int r = 0; r < dim; ++r)
                    for (int s = 0; s < dim; ++s)
                        APa += A[r][i] * P[r][s] * A[s][j];
                Pn[i][j] = Q[i] * (i == j ? 1.0 : 0.0) + APa -
                           AtPB[i] * BtPA[j] / denom;
                if (!std::isfinite(Pn[i][j]) || std::abs(Pn[i][j]) > 1e8) {
                    bad = true;
                }
                const double diff = std::abs(Pn[i][j] - P[i][j]);
                if (diff > maxdiff) maxdiff = diff;
                if (std::abs(Pn[i][j]) > maxabs) maxabs = std::abs(Pn[i][j]);
            }
        }
        if (bad) break;
        for (int i = 0; i < dim; ++i)
            for (int j = 0; j < dim; ++j) P[i][j] = Pn[i][j];
        if (maxdiff < 1e-8 * (1.0 + maxabs)) break;
    }
    if (!have) return false;
    for (int j = 0; j < dim; ++j) K[j] = Klast[j];
    for (int i = 0; i < dim; ++i)
        for (int j = 0; j < dim; ++j) Pout[i][j] = Plast[i][j];
    return true;
}

/* ------------------------------------------------------------------------- */
/* Physics structured model identification / prediction                       */
/* ------------------------------------------------------------------------- */

bool ridge_regression(const std::vector<double>& X,
                      const std::vector<double>& y, int n, int nf,
                      double ridge, double* coef) {
    std::vector<double> M(static_cast<std::size_t>(nf * nf), 0.0);
    std::vector<double> rhs(static_cast<std::size_t>(nf), 0.0);
    for (int i = 0; i < n; ++i) {
        const double* Xi = &X[static_cast<std::size_t>(i) * static_cast<std::size_t>(nf)];
        const double yi = y[static_cast<std::size_t>(i)];
        for (int a = 0; a < nf; ++a) {
            rhs[static_cast<std::size_t>(a)] += Xi[a] * yi;
            for (int b = 0; b < nf; ++b)
                M[static_cast<std::size_t>(a * nf + b)] += Xi[a] * Xi[b];
        }
    }
    for (int a = 0; a < nf; ++a) M[static_cast<std::size_t>(a * nf + a)] += ridge;
    if (!solve_linear(M.data(), rhs.data(), nf)) return false;
    for (int a = 0; a < nf; ++a) {
        if (!std::isfinite(rhs[static_cast<std::size_t>(a)])) return false;
        coef[a] = rhs[static_cast<std::size_t>(a)];
    }
    return true;
}

PhysicsModel3 fit_physics_model3(const Dataset3& data, const TaskSpec3& spec) {
    PhysicsModel3 p{};
    p.family = spec.family;
    p.dim = data.dim;
    p.dt = spec.dt;
    p.valid = false;
    const int n = data.n;
    const int dim = data.dim;
    if (n <= 1 || dim <= 0 || dim > kMaxDim) return p;
    if (spec.family == 4) {
        const int nf = dim + 2;
        std::vector<double> X(static_cast<std::size_t>(n) * static_cast<std::size_t>(nf));
        std::vector<double> wt(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            const double x0 = data.feat[o];
            const double x1 = data.feat[o + 1];
            const double x2 = data.feat[o + 2];
            const double x3 = data.feat[o + 3];
            const double d3 = sq(x0 / 1.0) + sq(x1 / 2.5) + sq(x2 / 0.7) + sq(x3 / 2.5);
            const double w = std::exp(-0.5 * d3) + 1e-4;
            wt[static_cast<std::size_t>(i)] = std::sqrt(w);
            for (int j = 0; j < dim; ++j)
                X[static_cast<std::size_t>(i * nf + j)] =
                    data.feat[o + static_cast<std::size_t>(j)] * wt[static_cast<std::size_t>(i)];
            X[static_cast<std::size_t>(i * nf + dim)] = data.action[static_cast<std::size_t>(i)] * wt[static_cast<std::size_t>(i)];
            X[static_cast<std::size_t>(i * nf + dim + 1)] = 1.0 * wt[static_cast<std::size_t>(i)];
        }
        for (int out = 0; out < dim; ++out) {
            std::vector<double> y(static_cast<std::size_t>(n));
            for (int i = 0; i < n; ++i)
                y[static_cast<std::size_t>(i)] =
                    data.next_feat[static_cast<std::size_t>(i * dim + out)] * wt[static_cast<std::size_t>(i)];
            double coef[8]{};
            if (!ridge_regression(X, y, n, nf, 1e-2, coef)) return p;
            for (int j = 0; j < dim; ++j)
                p.c[out * dim + j] = coef[j];
            p.c[16 + out] = coef[dim];
            p.c[20 + out] = coef[dim + 1];
        }
        for (int i = 0; i < 24; ++i) {
            if (!std::isfinite(p.c[i])) return p;
        }
        p.valid = true;
        return p;
    }
    if (spec.family == 0) {
        std::vector<double> y(static_cast<std::size_t>(n));
        std::vector<double> X(static_cast<std::size_t>(n) * 3);
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            const double q = data.feat[o];
            const double v = data.feat[o + 1];
            const double vn = data.next_feat[o + 1];
            y[static_cast<std::size_t>(i)] = (vn - v) / p.dt;
            X[static_cast<std::size_t>(i * 3 + 0)] = q;
            X[static_cast<std::size_t>(i * 3 + 1)] = v;
            X[static_cast<std::size_t>(i * 3 + 2)] = data.action[static_cast<std::size_t>(i)];
        }
        double coef[3]{};
        if (!ridge_regression(X, y, n, 3, 1e-3, coef)) return p;
        if (std::abs(coef[2]) < 1e-6) return p;
        for (int i = 0; i < 3; ++i) p.c[i] = coef[i];
    } else if (spec.family == 1) {
        std::vector<double> y(static_cast<std::size_t>(n));
        std::vector<double> X(static_cast<std::size_t>(n) * 3);
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            const double th = data.feat[o];
            const double w = data.feat[o + 1];
            const double wn = data.next_feat[o + 1];
            y[static_cast<std::size_t>(i)] = (wn - w) / p.dt;
            X[static_cast<std::size_t>(i * 3 + 0)] = std::sin(th);
            X[static_cast<std::size_t>(i * 3 + 1)] = w;
            X[static_cast<std::size_t>(i * 3 + 2)] = data.action[static_cast<std::size_t>(i)];
        }
        double coef[3]{};
        if (!ridge_regression(X, y, n, 3, 1e-3, coef)) return p;
        if (std::abs(coef[2]) < 1e-6) return p;
        for (int i = 0; i < 3; ++i) p.c[i] = coef[i];
    } else if (spec.family == 2) {
        std::vector<double> y1(static_cast<std::size_t>(n));
        std::vector<double> y3(static_cast<std::size_t>(n));
        std::vector<double> X1(static_cast<std::size_t>(n) * 4);
        std::vector<double> X3(static_cast<std::size_t>(n) * 3);
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            const double q1 = data.feat[o];
            const double v1 = data.feat[o + 1];
            const double q3 = data.feat[o + 2];
            const double v3 = data.feat[o + 3];
            y1[static_cast<std::size_t>(i)] = (data.next_feat[o + 1] - v1) / p.dt;
            y3[static_cast<std::size_t>(i)] = (data.next_feat[o + 3] - v3) / p.dt;
            X1[static_cast<std::size_t>(i * 4 + 0)] = q1;
            X1[static_cast<std::size_t>(i * 4 + 1)] = q3;
            X1[static_cast<std::size_t>(i * 4 + 2)] = v1;
            X1[static_cast<std::size_t>(i * 4 + 3)] = data.action[static_cast<std::size_t>(i)];
            X3[static_cast<std::size_t>(i * 3 + 0)] = q1;
            X3[static_cast<std::size_t>(i * 3 + 1)] = q3;
            X3[static_cast<std::size_t>(i * 3 + 2)] = v3;
        }
        double c1[4]{};
        double c3[3]{};
        if (!ridge_regression(X1, y1, n, 4, 1e-3, c1)) return p;
        if (!ridge_regression(X3, y3, n, 3, 1e-3, c3)) return p;
        if (std::abs(c1[3]) < 1e-6) return p;
        for (int i = 0; i < 4; ++i) p.c[i] = c1[i];
        for (int i = 0; i < 3; ++i) p.c[4 + i] = c3[i];
    } else if (spec.family == 3) {
        std::vector<double> y0(static_cast<std::size_t>(n));
        std::vector<double> y1(static_cast<std::size_t>(n));
        std::vector<double> X0(static_cast<std::size_t>(n) * 4);
        std::vector<double> X1(static_cast<std::size_t>(n) * 3);
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            const double t0 = data.feat[o];
            const double t1 = data.feat[o + 1];
            y0[static_cast<std::size_t>(i)] = (data.next_feat[o] - t0) / p.dt;
            y1[static_cast<std::size_t>(i)] = (data.next_feat[o + 1] - t1) / p.dt;
            X0[static_cast<std::size_t>(i * 4 + 0)] = t0;
            X0[static_cast<std::size_t>(i * 4 + 1)] = t1;
            X0[static_cast<std::size_t>(i * 4 + 2)] = data.action[static_cast<std::size_t>(i)];
            X0[static_cast<std::size_t>(i * 4 + 3)] = 1.0;
            X1[static_cast<std::size_t>(i * 3 + 0)] = t0;
            X1[static_cast<std::size_t>(i * 3 + 1)] = t1;
            X1[static_cast<std::size_t>(i * 3 + 2)] = 1.0;
        }
        double c0[4]{};
        double c1[3]{};
        if (!ridge_regression(X0, y0, n, 4, 1e-3, c0)) return p;
        if (!ridge_regression(X1, y1, n, 3, 1e-3, c1)) return p;
        for (int i = 0; i < 4; ++i) p.c[i] = c0[i];
        for (int i = 0; i < 3; ++i) p.c[4 + i] = c1[i];
    } else if (spec.family == 5) {
        std::vector<double> y(static_cast<std::size_t>(n));
        std::vector<double> X(static_cast<std::size_t>(n) * 4);
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            const double q = data.feat[o];
            const double v = data.feat[o + 1];
            const double vn = data.next_feat[o + 1];
            y[static_cast<std::size_t>(i)] = (vn - v) / p.dt;
            X[static_cast<std::size_t>(i * 4 + 0)] = q;
            X[static_cast<std::size_t>(i * 4 + 1)] = v;
            X[static_cast<std::size_t>(i * 4 + 2)] = q * q * q;
            X[static_cast<std::size_t>(i * 4 + 3)] = data.action[static_cast<std::size_t>(i)];
        }
        double coef[4]{};
        if (!ridge_regression(X, y, n, 4, 1e-3, coef)) return p;
        if (std::abs(coef[3]) < 1e-6) return p;
        for (int i = 0; i < 4; ++i) p.c[i] = coef[i];
    } else if (spec.family == 6 || spec.family == 7) {
        const int nf = dim + 2;
        std::vector<double> X(static_cast<std::size_t>(n) * static_cast<std::size_t>(nf));
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            for (int j = 0; j < dim; ++j)
                X[static_cast<std::size_t>(i * nf + j)] =
                    data.feat[o + static_cast<std::size_t>(j)];
            X[static_cast<std::size_t>(i * nf + dim)] = data.action[static_cast<std::size_t>(i)];
            X[static_cast<std::size_t>(i * nf + dim + 1)] = 1.0;
        }
        for (int out = 0; out < dim; ++out) {
            std::vector<double> y(static_cast<std::size_t>(n));
            for (int i = 0; i < n; ++i)
                y[static_cast<std::size_t>(i)] =
                    data.next_feat[static_cast<std::size_t>(i * dim + out)];
            double coef[8]{};
            if (!ridge_regression(X, y, n, nf, 1e-3, coef)) return p;
            for (int j = 0; j < dim; ++j)
                p.c[out * dim + j] = coef[j];
            p.c[36 + out] = coef[dim];
            p.c[42 + out] = coef[dim + 1];
        }
        for (int i = 0; i < 48; ++i) {
            if (!std::isfinite(p.c[i])) return p;
        }
        p.valid = true;
        return p;
    } else {
        return p;
    }
    for (int i = 0; i < 8; ++i) {
        if (!std::isfinite(p.c[i])) return p;
    }
    p.valid = true;
    return p;
}

void physics_predict3(const PhysicsModel3& p, const double* x, double u,
                      double* x_next) {
    for (int i = 0; i < kMaxDim; ++i) x_next[i] = 0.0;
    const int dim = p.dim > 0 ? p.dim : 2;
    if (!p.valid) {
        for (int i = 0; i < dim; ++i) x_next[i] = x[i];
        return;
    }
    const double dt = p.dt;
    if (p.family == 0) {
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (p.c[0] * x[0] + p.c[1] * x[1] + p.c[2] * u);
    } else if (p.family == 1) {
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (p.c[0] * std::sin(x[0]) + p.c[1] * x[1] +
                                 p.c[2] * u);
    } else if (p.family == 2) {
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (p.c[0] * x[0] + p.c[1] * x[2] +
                                 p.c[2] * x[1] + p.c[3] * u);
        x_next[2] = x[2] + dt * x[3];
        x_next[3] = x[3] + dt * (p.c[4] * x[0] + p.c[5] * x[2] +
                                 p.c[6] * x[3]);
    } else if (p.family == 3) {
        x_next[0] = x[0] + dt * (p.c[0] * x[0] + p.c[1] * x[1] +
                                 p.c[2] * u + p.c[3]);
        x_next[1] = x[1] + dt * (p.c[4] * x[0] + p.c[5] * x[1] + p.c[6]);
    } else if (p.family == 4) {
        const int d = p.dim;
        for (int i = 0; i < d; ++i) {
            double s = p.c[20 + i] + p.c[16 + i] * u;
            for (int j = 0; j < d; ++j)
                s += p.c[i * d + j] * x[j];
            x_next[i] = s;
        }
    } else if (p.family == 6 || p.family == 7) {
        const int d = p.dim;
        for (int i = 0; i < d; ++i) {
            double s = p.c[42 + i] + p.c[36 + i] * u;
            for (int j = 0; j < d; ++j)
                s += p.c[i * d + j] * x[j];
            x_next[i] = s;
        }
    } else {
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (p.c[0] * x[0] + p.c[1] * x[1] +
                                 p.c[2] * x[0] * x[0] * x[0] + p.c[3] * u);
    }
}

void builtin_oracle_physics3(const TaskSpec3& spec, PhysicsModel3& out) {
    out = PhysicsModel3{};
    out.family = spec.family;
    out.dim = spec.state_dim;
    out.dt = spec.dt;
    if (spec.family == 0) {
        const double m = spec.params[0];
        const double k = spec.params[1];
        const double c = spec.params[2];
        out.c[0] = -k / m;
        out.c[1] = -c / m;
        out.c[2] = 1.0 / m;
        out.valid = true;
    } else if (spec.family == 1) {
        out.c[0] = spec.params[0];
        out.c[1] = -spec.params[1];
        out.c[2] = spec.params[2];
        out.valid = true;
    } else if (spec.family == 2) {
        const double m = spec.params[0];
        const double k1 = spec.params[1];
        const double k3 = spec.params[2];
        const double k13 = spec.params[3];
        const double c = spec.params[4];
        out.c[0] = -(k1 + k13) / m;
        out.c[1] = k13 / m;
        out.c[2] = -c / m;
        out.c[3] = 1.0 / m;
        out.c[4] = k13 / m;
        out.c[5] = -(k3 + k13) / m;
        out.c[6] = -c / m;
        out.valid = true;
    } else if (spec.family == 3) {
        const double a = spec.params[0];
        const double b = spec.params[1];
        const double d = spec.params[2];
        out.c[0] = -(a + b);
        out.c[1] = b;
        out.c[2] = 1.0;
        out.c[3] = 0.0;
        out.c[4] = b;
        out.c[5] = -(b + d);
        out.c[6] = 0.0;
        out.valid = true;
    } else if (spec.family == 4) {
        TaskSpec3 clean = spec;
        clean.fault_step = -1;
        clean.delay_steps = 0;
        clean.proc_noise_std = 0.0;
        clean.obs_noise_std = 0.0;
        clean.partial = 0;
        const int d = spec.state_dim;
        double xstar[kMaxDim]{};
        for (int i = 0; i < d; ++i) xstar[i] = spec.goal[i];
        double zp[kMaxDim]{};
        system_step3(clean, xstar, 0.0, 0, zp);
        const double eps = 1e-3;
        const double epsu = 1e-3 * spec.u_max + 1e-4;
        for (int i = 0; i < d; ++i) out.c[20 + i] = zp[i] - xstar[i];
        for (int j = 0; j < d; ++j) {
            double xp[kMaxDim]{};
            double xm[kMaxDim]{};
            for (int i = 0; i < d; ++i) { xp[i] = xstar[i]; xm[i] = xstar[i]; }
            xp[j] += eps;
            xm[j] -= eps;
            double fp[kMaxDim]{};
            double fm[kMaxDim]{};
            system_step3(clean, xp, 0.0, 0, fp);
            system_step3(clean, xm, 0.0, 0, fm);
            for (int i = 0; i < d; ++i)
                out.c[i * d + j] = (fp[i] - fm[i]) / (2.0 * eps);
        }
        double up[kMaxDim]{};
        double um[kMaxDim]{};
        system_step3(clean, xstar, epsu, 0, up);
        system_step3(clean, xstar, -epsu, 0, um);
        for (int i = 0; i < d; ++i)
            out.c[16 + i] = (up[i] - um[i]) / (2.0 * epsu);
        out.valid = true;
    } else if (spec.family == 6) {
        const double dt = spec.dt;
        const double a = spec.params[0];
        const double b = spec.params[1];
        out.c[0 * 3 + 0] = 1.0 - dt * (a + 2.0 * b);
        out.c[0 * 3 + 1] = dt * b;
        out.c[0 * 3 + 2] = dt * b;
        out.c[1 * 3 + 0] = dt * b;
        out.c[1 * 3 + 1] = 1.0 - dt * (a + 2.0 * b);
        out.c[1 * 3 + 2] = dt * b;
        out.c[2 * 3 + 0] = dt * b;
        out.c[2 * 3 + 1] = dt * b;
        out.c[2 * 3 + 2] = 1.0 - dt * (a + 2.0 * b);
        out.c[36 + 0] = dt;
        out.c[36 + 1] = 0.0;
        out.c[36 + 2] = 0.0;
        out.c[42 + 0] = out.c[42 + 1] = out.c[42 + 2] = 0.0;
        out.valid = true;
    } else if (spec.family == 7) {
        const double dt = spec.dt;
        const double m = spec.params[0];
        const double k1 = spec.params[1];
        const double k12 = spec.params[2];
        const double k23 = spec.params[3];
        const double c = spec.params[4];
        for (int i = 0; i < 36; ++i) out.c[i] = 0.0;
        out.c[0 * 6 + 0] = 1.0;  out.c[0 * 6 + 1] = dt;
        out.c[1 * 6 + 0] = -dt * (k1 + k12) / m;
        out.c[1 * 6 + 1] = 1.0 - dt * c / m;
        out.c[1 * 6 + 2] = dt * k12 / m;
        out.c[2 * 6 + 2] = 1.0;  out.c[2 * 6 + 3] = dt;
        out.c[3 * 6 + 0] = dt * k12 / m;
        out.c[3 * 6 + 2] = -dt * (k12 + k23) / m;
        out.c[3 * 6 + 3] = 1.0 - dt * c / m;
        out.c[3 * 6 + 4] = dt * k23 / m;
        out.c[4 * 6 + 4] = 1.0;  out.c[4 * 6 + 5] = dt;
        out.c[5 * 6 + 2] = dt * k23 / m;
        out.c[5 * 6 + 4] = -dt * k23 / m;
        out.c[5 * 6 + 5] = 1.0 - dt * c / m;
        for (int i = 0; i < 6; ++i) out.c[36 + i] = 0.0;
        out.c[36 + 1] = dt / m;
        for (int i = 0; i < 6; ++i) out.c[42 + i] = 0.0;
        out.valid = true;
    } else {
        out.c[0] = spec.params[1];
        out.c[1] = -spec.params[0];
        out.c[2] = -spec.params[2];
        out.c[3] = spec.params[3];
        out.valid = true;
    }
}

AffineModel3 fit_affine_model3(const Dataset3& data, const TaskSpec3& spec) {
    AffineModel3 m{};
    m.dim = data.dim;
    m.family = spec.family;
    m.dt = spec.dt;
    m.valid = false;
    const int n = data.n;
    const int d = data.dim;
    if (n <= 1 || d <= 0 || d > kMaxDim) return m;
    const int nf = d + 2;
    std::vector<double> X(static_cast<std::size_t>(n) * static_cast<std::size_t>(nf));
    for (int i = 0; i < n; ++i) {
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(d);
        for (int j = 0; j < d; ++j)
            X[static_cast<std::size_t>(i * nf + j)] = data.feat[o + static_cast<std::size_t>(j)];
        X[static_cast<std::size_t>(i * nf + d)] = data.action[static_cast<std::size_t>(i)];
        X[static_cast<std::size_t>(i * nf + d + 1)] = 1.0;
    }
    for (int out = 0; out < d; ++out) {
        std::vector<double> y(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i)
            y[static_cast<std::size_t>(i)] = data.next_feat[static_cast<std::size_t>(i * d + out)];
        double coef[8]{};
        if (!ridge_regression(X, y, n, nf, 1e-3, coef)) return m;
        for (int j = 0; j < d; ++j) m.A[out][j] = coef[j];
        m.B[out] = coef[d];
        m.c[out] = coef[d + 1];
    }
    m.valid = true;
    return m;
}

AffineModel3 fit_affine_model_local3(const Dataset3& data, const TaskSpec3& spec) {
    AffineModel3 m{};
    m.dim = data.dim;
    m.family = spec.family;
    m.dt = spec.dt;
    m.valid = false;
    const int n = data.n;
    const int d = data.dim;
    if (n <= 1 || d <= 0 || d > kMaxDim) return m;
    const int nf = d + 2;
    std::vector<double> X(static_cast<std::size_t>(n) * static_cast<std::size_t>(nf));
    std::vector<double> sw(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) {
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(d);
        double d2 = 0.0;
        for (int j = 0; j < d; ++j) {
            double sc = state_scale3(spec.family, d, j);
            if (spec.family == 4) {
                if (j == 0) sc = 1.0;
                else if (j == 1) sc = 2.5;
                else if (j == 2) sc = 0.7;
                else sc = 2.5;
            }
            const double er = (data.feat[o + static_cast<std::size_t>(j)] - spec.goal[j]) / sc;
            d2 += er * er;
        }
        const double w = std::exp(-0.5 * d2) + 1e-4;
        sw[static_cast<std::size_t>(i)] = std::sqrt(w);
        for (int j = 0; j < d; ++j)
            X[static_cast<std::size_t>(i * nf + j)] =
                data.feat[o + static_cast<std::size_t>(j)] * sw[static_cast<std::size_t>(i)];
        X[static_cast<std::size_t>(i * nf + d)] =
            data.action[static_cast<std::size_t>(i)] * sw[static_cast<std::size_t>(i)];
        X[static_cast<std::size_t>(i * nf + d + 1)] = sw[static_cast<std::size_t>(i)];
    }
    for (int out = 0; out < d; ++out) {
        std::vector<double> y(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i)
            y[static_cast<std::size_t>(i)] =
                data.next_feat[static_cast<std::size_t>(i * d + out)] * sw[static_cast<std::size_t>(i)];
        double coef[8]{};
        if (!ridge_regression(X, y, n, nf, 1e-2, coef)) return m;
        for (int j = 0; j < d; ++j) m.A[out][j] = coef[j];
        m.B[out] = coef[d];
        m.c[out] = coef[d + 1];
    }
    m.valid = true;
    return m;
}

void affine_predict3(const AffineModel3& m, const double* x, double u,
                     double* x_next) {
    for (int i = 0; i < kMaxDim; ++i) x_next[i] = 0.0;
    const int d = m.dim > 0 ? m.dim : 2;
    if (!m.valid) {
        for (int i = 0; i < d; ++i) x_next[i] = x[i];
        return;
    }
    for (int i = 0; i < d; ++i) {
        double s = m.c[i] + m.B[i] * u;
        for (int j = 0; j < d; ++j) s += m.A[i][j] * x[j];
        x_next[i] = s;
    }
}

/* ------------------------------------------------------------------------- */
/* RFF Bayesian GP residual                                                   */
/* ------------------------------------------------------------------------- */

double residual_sample_weight3(const TaskSpec3& spec, const double* x) {
    if (spec.family != 4) return 1.0;
    const double d3 = sq(x[0] / 0.8) + sq(x[1] / 2.0) + sq(x[2] / 0.5) +
                      sq(x[3] / 2.0);
    if (d3 > 4.0) return 0.0;
    return std::exp(-0.5 * d3);
}

RffGpModel3 fit_rff_gp_residual3(const Dataset3& data, const TaskSpec3& spec,
                                 const PhysicsModel3& phys, int M,
                                 std::uint64_t seed) {
    RffGpModel3 m{};
    m.dim = data.dim;
    m.M = std::min(32, std::max(4, M));
    m.valid = false;
    m.dt = spec.dt;
    m.u_max = spec.u_max;
    if (data.n <= 0 || m.dim <= 0 || m.dim > kMaxDim) return m;
    for (int j = 0; j < m.dim; ++j) m.state_scale[j] = state_scale3(spec.family, m.dim, j);
    Rng rng(mix64(seed ^ 0x52464647ULL));
    for (int k = 0; k < m.M; ++k) {
        for (int j = 0; j <= m.dim; ++j) m.W[k][j] = rng.normal() * 1.1;
        m.b[k] = rng.unit() * 2.0 * kPi;
    }
    const int n = data.n;
    const int D = m.dim + 1;
    const int Mx = m.M;
    std::vector<double> Phi(static_cast<std::size_t>(n) * static_cast<std::size_t>(Mx), 0.0);
    std::vector<double> res(static_cast<std::size_t>(n) * static_cast<std::size_t>(m.dim), 0.0);
    std::vector<double> sw(static_cast<std::size_t>(n), 1.0);
    double wsum = 0.0;
    for (int i = 0; i < n; ++i) {
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(m.dim);
        const double* x = &data.feat[o];
        sw[static_cast<std::size_t>(i)] = residual_sample_weight3(spec, x);
        wsum += sw[static_cast<std::size_t>(i)];
        const double u = data.action[static_cast<std::size_t>(i)];
        double xp[kMaxDim]{};
        physics_predict3(phys, x, u, xp);
        for (int j = 0; j < m.dim; ++j)
            res[o + static_cast<std::size_t>(j)] =
                (data.next_feat[o + static_cast<std::size_t>(j)] - xp[j]) /
                m.state_scale[j];
        const double amp = std::sqrt(2.0 / static_cast<double>(Mx));
        double phi[32]{};
        double z[kMaxDim + 1]{};
        for (int j = 0; j < m.dim; ++j) z[j] = x[j] / m.state_scale[j];
        z[m.dim] = u / m.u_max;
        for (int k = 0; k < Mx; ++k) {
            double s = m.b[k];
            for (int j = 0; j < D; ++j) s += m.W[k][j] * z[j];
            phi[k] = std::cos(s) * amp;
        }
        for (int k = 0; k < Mx; ++k)
            Phi[static_cast<std::size_t>(i * Mx + k)] = phi[k];
    }
    double res_rms = 0.0;
    double res_wsum = 0.0;
    for (int i = 0; i < n; ++i) {
        const double wi = sw[static_cast<std::size_t>(i)];
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(m.dim);
        for (int j = 0; j < m.dim; ++j)
            res_rms += wi * sq(res[o + static_cast<std::size_t>(j)]);
        res_wsum += wi;
    }
    res_rms = res_wsum > 0.0 ? std::sqrt(res_rms / (res_wsum * static_cast<double>(m.dim))) : 0.0;
    if (res_rms < 1e-4) {
        for (int k = 0; k < m.M; ++k)
            for (int j = 0; j < m.dim; ++j) m.w[k][j] = 0.0;
        for (int j = 0; j < m.dim; ++j) m.sigma3[j] = 1e-8;
        m.valid = true;
        return m;
    }
    std::vector<double> A(static_cast<std::size_t>(Mx * Mx), 0.0);
    for (int i = 0; i < n; ++i) {
        const double* phi = &Phi[static_cast<std::size_t>(i * Mx)];
        const double wi = sw[static_cast<std::size_t>(i)];
        for (int a = 0; a < Mx; ++a) {
            for (int b = 0; b < Mx; ++b)
                A[static_cast<std::size_t>(a * Mx + b)] += wi * phi[a] * phi[b];
        }
    }
    const double lambda = 0.5;
    for (int a = 0; a < Mx; ++a) A[static_cast<std::size_t>(a * Mx + a)] += lambda;
    (void)wsum;
    std::vector<double> Ainv(static_cast<std::size_t>(Mx * Mx), 0.0);
    if (!invert_matrix(A.data(), Ainv.data(), Mx)) return m;
    for (int a = 0; a < Mx; ++a)
        for (int b = 0; b < Mx; ++b)
            m.Ainv[a][b] = Ainv[static_cast<std::size_t>(a * Mx + b)];
    for (int j = 0; j < m.dim; ++j) {
        std::vector<double> rhs(static_cast<std::size_t>(Mx), 0.0);
        for (int i = 0; i < n; ++i) {
            const double* phi = &Phi[static_cast<std::size_t>(i * Mx)];
            const double wi = sw[static_cast<std::size_t>(i)];
            const double t = res[static_cast<std::size_t>(i) * static_cast<std::size_t>(m.dim) +
                                 static_cast<std::size_t>(j)];
            for (int k = 0; k < Mx; ++k) rhs[static_cast<std::size_t>(k)] += wi * phi[k] * t;
        }
        for (int k = 0; k < Mx; ++k) {
            double s = 0.0;
            for (int a = 0; a < Mx; ++a)
                s += Ainv[static_cast<std::size_t>(k * Mx + a)] * rhs[static_cast<std::size_t>(a)];
            m.w[k][j] = s;
        }
        double mse = 0.0;
        double wsum_j = 0.0;
        for (int i = 0; i < n; ++i) {
            const double* phi = &Phi[static_cast<std::size_t>(i * Mx)];
            double pred = 0.0;
            for (int k = 0; k < Mx; ++k) pred += phi[k] * m.w[k][j];
            const double t = res[static_cast<std::size_t>(i) * static_cast<std::size_t>(m.dim) +
                                 static_cast<std::size_t>(j)];
            const double wi = sw[static_cast<std::size_t>(i)];
            mse += wi * sq(pred - t);
            wsum_j += wi;
        }
        m.sigma3[j] = mse / std::max(1e-9, wsum_j) + 1e-4;
    }
    m.valid = true;
    return m;
}

void rff_gp_predict_residual3(const RffGpModel3& m, const double* x, double u,
                              double* out_mean, double* out_q) {
    const int d = m.dim;
    if (out_mean) {
        for (int j = 0; j < d; ++j) out_mean[j] = 0.0;
    }
    if (out_q) *out_q = 0.0;
    if (!m.valid || d <= 0) return;
    const int Mx = m.M;
    double phi[32]{};
    const double amp = std::sqrt(2.0 / static_cast<double>(Mx));
    double z[kMaxDim + 1]{};
    for (int j = 0; j < d; ++j) z[j] = x[j] / m.state_scale[j];
    z[d] = u / m.u_max;
    const int D = d + 1;
    for (int k = 0; k < Mx; ++k) {
        double s = m.b[k];
        for (int j = 0; j < D; ++j) s += m.W[k][j] * z[j];
        phi[k] = std::cos(s) * amp;
    }
    for (int j = 0; j < d; ++j) {
        double pred = 0.0;
        for (int k = 0; k < Mx; ++k) pred += phi[k] * m.w[k][j];
        if (out_mean) out_mean[j] = pred * m.state_scale[j];
    }
    if (out_q) {
        double q = 0.0;
        for (int a = 0; a < Mx; ++a) {
            double s = 0.0;
            for (int b = 0; b < Mx; ++b) s += m.Ainv[a][b] * phi[b];
            q += phi[a] * s;
        }
        *out_q = std::max(0.0, q);
    }
}

/* ------------------------------------------------------------------------- */
/* MLP utilities                                                              */
/* ------------------------------------------------------------------------- */

namespace {

struct Adam {
    std::vector<double> m;
    std::vector<double> v;
    int t{0};
    void init(std::size_t n) {
        m.assign(n, 0.0);
        v.assign(n, 0.0);
        t = 0;
    }
    void step(std::vector<double>& w, const std::vector<double>& g, double lr) {
        ++t;
        const double b1 = 0.9;
        const double b3 = 0.999;
        const double eps = 1e-8;
        const double bc1 = 1.0 - std::pow(b1, static_cast<double>(t));
        const double bc3 = 1.0 - std::pow(b3, static_cast<double>(t));
        for (std::size_t i = 0; i < w.size(); ++i) {
            const double gi = std::isfinite(g[i]) ? g[i] : 0.0;
            m[i] = b1 * m[i] + (1.0 - b1) * gi;
            v[i] = b3 * v[i] + (1.0 - b3) * gi * gi;
            const double mh = m[i] / bc1;
            const double vh = v[i] / bc3;
            w[i] -= lr * mh / (std::sqrt(vh) + eps);
        }
    }
};

inline int mlp_size(int D, int H, int O) { return H * D + H + O * H + O; }

void mlp_forward(const double* w, int D, int H, int O, const double* in,
                 double* out, double* pre, double* hid) {
    (void)pre;
    const int o_w1 = 0;
    const int o_b1 = H * D;
    const int o_w3 = o_b1 + H;
    const int o_b3 = o_w3 + O * H;
    double hloc[64]{};
    if (!hid) hid = hloc;
    for (int h = 0; h < H; ++h) {
        double s = w[o_b1 + h];
        for (int d = 0; d < D; ++d) s += w[o_w1 + h * D + d] * in[d];
        hid[h] = std::tanh(s);
    }
    for (int o = 0; o < O; ++o) {
        double s = w[o_b3 + o];
        for (int h = 0; h < H; ++h) s += w[o_w3 + o * H + h] * hid[h];
        out[o] = s;
    }
}

void mlp_backward_add(const double* w, int D, int H, int O, const double* in,
                      const double* hid, const double* dout, double* grad) {
    const int o_w1 = 0;
    const int o_b1 = H * D;
    const int o_w3 = o_b1 + H;
    const int o_b3 = o_w3 + O * H;
    double dh[kMaxDim * 8]{};
    for (int o = 0; o < O; ++o) {
        const double d = dout[o];
        if (d == 0.0) continue;
        grad[o_b3 + o] += d;
        for (int h = 0; h < H; ++h) {
            grad[o_w3 + o * H + h] += d * hid[h];
            dh[h] += d * w[o_w3 + o * H + h] * (1.0 - hid[h] * hid[h]);
        }
    }
    for (int h = 0; h < H; ++h) {
        const double dz = dh[h];
        if (dz == 0.0) continue;
        grad[o_b1 + h] += dz;
        for (int d = 0; d < D; ++d) grad[o_w1 + h * D + d] += dz * in[d];
    }
}

void mlp_forward_safe(const double* w, int D, int H, int O, const double* in,
                      double* out) {
    const int o_b1 = H * D;
    const int o_w3 = o_b1 + H;
    const int o_b3 = o_w3 + O * H;
    double hid[64]{};
    for (int h = 0; h < H && h < 64; ++h) {
        double s = w[o_b1 + h];
        for (int d = 0; d < D; ++d) s += w[h * D + d] * in[d];
        hid[h] = std::tanh(s);
    }
    for (int o = 0; o < O; ++o) {
        double s = w[o_b3 + o];
        for (int h = 0; h < H && h < 64; ++h) s += w[o_w3 + o * H + h] * hid[h];
        out[o] = s;
    }
}

int mlp_policy_hidden3(int dim, int hidden) {
    if (hidden > 0) return hidden;
    return dim >= 4 ? 16 : 12;
}

} // namespace

int mlp_policy_param_count3(int dim, int hidden) {
    return hidden * (dim + 2) + 1;
}

int looped_param_count3(int dim, int hidden) {
    return hidden * dim + hidden * hidden + hidden + hidden + 1;
}

void energy_grad3(const TaskSpec3& spec, const double* x, double* grad) {
    for (int i = 0; i < kMaxDim; ++i) grad[i] = 0.0;
    if (spec.family == 0) {
        grad[0] = (spec.params[1] / spec.params[0]) * x[0];
        grad[1] = x[1];
    } else if (spec.family == 1) {
        grad[0] = -spec.params[0] * std::sin(x[0]);
        grad[1] = x[1];
    } else if (spec.family == 2) {
        const double m = spec.params[0];
        const double k1 = spec.params[1];
        const double k3 = spec.params[2];
        const double k13 = spec.params[3];
        grad[0] = (k1 / m) * x[0] + (k13 / m) * (x[0] - x[2]);
        grad[1] = x[1];
        grad[2] = (k3 / m) * x[2] - (k13 / m) * (x[0] - x[2]);
        grad[3] = x[3];
    } else if (spec.family == 3) {
        grad[0] = x[0];
        grad[1] = x[1];
    } else if (spec.family == 4) {
        const double mc = spec.params[0];
        const double mp = spec.params[1];
        const double l = spec.params[2];
        const double g = spec.params[3];
        const double vx = x[1];
        const double th = x[2];
        const double w = x[3];
        const double rx = vx + l * w * std::cos(th);
        grad[0] = 0.0;
        grad[1] = mc * vx + mp * rx;
        grad[2] = -mp * l * w * vx * std::sin(th) - mp * g * l * std::sin(th);
        grad[3] = mp * (l * vx * std::cos(th) + l * l * w);
    } else if (spec.family == 5) {
        const double alpha = spec.params[1];
        const double beta = spec.params[2];
        grad[0] = -alpha * x[0] + beta * x[0] * x[0] * x[0];
        grad[1] = x[1];
    } else if (spec.family == 6) {
        grad[0] = x[0];
        grad[1] = x[1];
        grad[2] = x[2];
    } else {
        const double m = spec.params[0];
        const double k1 = spec.params[1];
        const double k12 = spec.params[2];
        const double k23 = spec.params[3];
        grad[0] = k1 * x[0] + k12 * (x[0] - x[2]);
        grad[1] = m * x[1];
        grad[2] = -k12 * (x[0] - x[2]) + k23 * (x[2] - x[4]);
        grad[3] = m * x[3];
        grad[4] = -k23 * (x[2] - x[4]);
        grad[5] = m * x[5];
    }
}

namespace {

struct ResTrain {
    std::vector<double> w;
    double out_scale[kMaxDim]{};
    int hidden{0};
    double initial_loss{0.0};
    double final_loss{0.0};
};

std::uint64_t hash_dataset3(const Dataset3& data, const TaskSpec3& spec,
                            const PhysicsModel3& phys) {
    std::uint64_t h = 0xCBF29CE484222325ULL;
    auto mixv = [&](std::uint64_t v) {
        h ^= v;
        h *= 0x100000001B3ULL;
    };
    auto mixd = [&](double v) {
        std::uint64_t u = 0;
        static_assert(sizeof(double) == sizeof(std::uint64_t));
        std::memcpy(&u, &v, sizeof(u));
        mixv(u);
    };
    mixv(static_cast<std::uint64_t>(data.n));
    mixv(static_cast<std::uint64_t>(data.dim));
    mixv(static_cast<std::uint64_t>(data.family));
    for (double v : data.feat) mixd(v);
    for (double v : data.next_feat) mixd(v);
    for (double v : data.action) mixd(v);
    for (int i = 0; i < 8; ++i) mixd(spec.params[i]);
    mixd(spec.dt);
    mixd(spec.u_max);
    for (int i = 0; i < 64; ++i) mixd(phys.c[i]);
    mixv(static_cast<std::uint64_t>(phys.valid ? 1 : 0));
    return h;
}

struct CacheEntry3 {
    std::uint64_t key{0};
    ResTrain model{};
};
std::vector<CacheEntry3> g_res_cache;

double residual_loss(const std::vector<double>& w, int D, int H, int O,
                     const std::vector<double>& X, const std::vector<double>& Y,
                     const std::vector<double>& sw, int n) {
    if (n <= 0) return 0.0;
    double loss = 0.0;
    double wsum = 0.0;
    double out[8]{};
    for (int i = 0; i < n; ++i) {
        mlp_forward_safe(w.data(), D, H, O, &X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D)], out);
        const double wi = sw[static_cast<std::size_t>(i)];
        for (int o = 0; o < O; ++o) {
            const double d = out[o] - Y[static_cast<std::size_t>(i) * static_cast<std::size_t>(O) + o];
            loss += wi * 0.5 * d * d;
        }
        wsum += wi;
    }
    if (wsum < 1e-12) return 0.0;
    return loss / (wsum * static_cast<double>(O));
}

ResTrain train_residual_mlp_impl(const Dataset3& data, const TaskSpec3& spec,
                                 const PhysicsModel3& phys, std::uint64_t seed,
                                 int hidden, int epochs, double lr,
                                 bool pinn, double pinn_weight,
                                 int* out_epochs) {
    ResTrain r{};
    const int d = data.dim;
    const int D = d + 1;
    r.hidden = hidden;
    const int H = hidden;
    const int O = d;
    const int np = mlp_size(D, H, O);
    // Residual target r = (x_next_true - x_phys)/state_scale? use raw state residual
    // standardized by per-dim RMS scale (floor 0.01).
    std::vector<double> target(static_cast<std::size_t>(data.n) * static_cast<std::size_t>(d), 0.0);
    std::vector<double> sw(static_cast<std::size_t>(data.n), 1.0);
    double wsum = 0.0;
    for (int i = 0; i < data.n; ++i) {
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(d);
        const double* x = &data.feat[o];
        const double u = data.action[static_cast<std::size_t>(i)];
        double xp[kMaxDim]{};
        physics_predict3(phys, x, u, xp);
        sw[static_cast<std::size_t>(i)] = residual_sample_weight3(spec, x);
        wsum += sw[static_cast<std::size_t>(i)];
        for (int j = 0; j < d; ++j)
            target[o + static_cast<std::size_t>(j)] =
                data.next_feat[o + static_cast<std::size_t>(j)] - xp[j];
    }
    const double inv_w = wsum > 0.0 ? 1.0 / wsum : 1.0;
    for (int j = 0; j < d; ++j) {
        double ss = 0.0;
        for (int i = 0; i < data.n; ++i) {
            const double t = target[static_cast<std::size_t>(i) * static_cast<std::size_t>(d) +
                                    static_cast<std::size_t>(j)];
            ss += sw[static_cast<std::size_t>(i)] * t * t;
        }
        double rms = data.n > 0 ? std::sqrt(ss * inv_w) : 0.02;
        r.out_scale[j] = std::max(rms, 0.02);
    }
    std::vector<double> X(static_cast<std::size_t>(data.n) * static_cast<std::size_t>(D));
    std::vector<double> Y(static_cast<std::size_t>(data.n) * static_cast<std::size_t>(O));
    for (int i = 0; i < data.n; ++i) {
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(d);
        for (int j = 0; j < d; ++j)
            X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D) + j] =
                data.feat[o + static_cast<std::size_t>(j)] / state_scale3(spec.family, d, j);
        X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D) + d] =
            data.action[static_cast<std::size_t>(i)] / spec.u_max;
        for (int j = 0; j < d; ++j)
            Y[static_cast<std::size_t>(i) * static_cast<std::size_t>(O) + j] =
                target[o + static_cast<std::size_t>(j)] / r.out_scale[j];
    }
    Rng wrng(mix64(seed ^ 0x52455344ULL));
    r.w.resize(static_cast<std::size_t>(np));
    for (double& v : r.w) v = wrng.normal() * 0.25;
    // Ensure initial output weights near zero for small residual.
    const int o_w3 = H * D + H;
    for (int o = 0; o < O; ++o)
        for (int h = 0; h < H; ++h)
            r.w[static_cast<std::size_t>(o_w3 + o * H + h)] = wrng.normal() * 0.05;
    r.initial_loss = residual_loss(r.w, D, H, O, X, Y, sw, data.n);
    Adam adam;
    adam.init(static_cast<std::size_t>(np));
    std::vector<double> grad(static_cast<std::size_t>(np), 0.0);
    std::vector<double> in(static_cast<std::size_t>(D));
    double out[8]{};
    double hid[64]{};
    double dout[8]{};
    int used_epochs = 0;
    for (int ep = 0; ep < epochs; ++ep) {
        std::fill(grad.begin(), grad.end(), 0.0);
        for (int i = 0; i < data.n; ++i) {
            const double wi = sw[static_cast<std::size_t>(i)] * inv_w;
            for (int j = 0; j < D; ++j)
                in[static_cast<std::size_t>(j)] =
                    X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D) + j];
            mlp_forward(r.w.data(), D, H, O, in.data(), out, nullptr, hid);
            for (int o = 0; o < O; ++o) dout[o] = 0.0;
            // forward with hid; compute loss grad
            for (int o = 0; o < O; ++o) {
                const double yv = Y[static_cast<std::size_t>(i) * static_cast<std::size_t>(O) + o];
                dout[o] = (out[o] - yv) * wi / static_cast<double>(O);
            }
            if (pinn && pinn_weight > 0.0) {
                const std::size_t off = static_cast<std::size_t>(i) * static_cast<std::size_t>(d);
                const double* x = &data.feat[off];
                const double u = data.action[static_cast<std::size_t>(i)];
                double xp[kMaxDim]{};
                physics_predict3(phys, x, u, xp);
                double pred_next[kMaxDim]{};
                for (int j = 0; j < d; ++j)
                    pred_next[j] = xp[j] + out[j] * r.out_scale[j];
                const double e_pred = system_energy3(spec, pred_next);
                const double e_cur = system_energy3(spec, x);
                const double work = energy_work3(spec, x, u);
                const double err = clampd(e_pred - e_cur - work, -0.5, 0.5);
                double gradE[kMaxDim]{};
                energy_grad3(spec, pred_next, gradE);
                const double wgt = pinn_weight * err * wi;
                for (int j = 0; j < d; ++j)
                    dout[j] += wgt * gradE[j] * r.out_scale[j];
            }
            mlp_backward_add(r.w.data(), D, H, O, in.data(), hid, dout, grad.data());
        }
        adam.step(r.w, grad, lr);
        used_epochs = ep + 1;
    }
    r.final_loss = residual_loss(r.w, D, H, O, X, Y, sw, data.n);
    if (out_epochs) *out_epochs = used_epochs;
    return r;
}

ResTrain train_residual_model(const Dataset3& data, const TaskSpec3& spec,
                              const PhysicsModel3& phys, std::uint64_t seed,
                              int hidden, int epochs, double lr, bool pinn,
                              double pinn_weight, int* out_epochs) {
    const std::uint64_t base = hash_dataset3(data, spec, phys);
    const std::uint64_t key = mix64(base ^ (static_cast<std::uint64_t>(seed) * 0x9E3779B97F4A7C15ULL) ^
                                    (static_cast<std::uint64_t>(hidden) * 0xABCD1234ULL) ^
                                    (static_cast<std::uint64_t>(epochs) * 0x5151ULL) ^
                                    (pinn ? 0x7777ULL : 0ULL) ^
                                    (pinn ? static_cast<std::uint64_t>(std::llround(pinn_weight * 1000.0)) * 0x113ULL : 0ULL) ^
                                    static_cast<std::uint64_t>(std::llround(lr * 1e6)));
    for (const auto& ce : g_res_cache) {
        if (ce.key == key) {
            if (out_epochs) *out_epochs = epochs;
            return ce.model;
        }
    }
    ResTrain r = train_residual_mlp_impl(data, spec, phys, seed, hidden, epochs,
                                         lr, pinn, pinn_weight, out_epochs);
    if (g_res_cache.size() < 4096) g_res_cache.push_back(CacheEntry3{key, r});
    return r;
}

struct SurTrain {
    std::vector<double> w;
    double out_scale[kMaxDim]{};
    int hidden{0};
    double initial_loss{0.0};
    double final_loss{0.0};
};

double sur_loss(const std::vector<double>& w, int D, int H, int O,
                const std::vector<double>& X, const std::vector<double>& Y,
                int n) {
    if (n <= 0) return 0.0;
    double loss = 0.0;
    double out[8]{};
    for (int i = 0; i < n; ++i) {
        mlp_forward_safe(w.data(), D, H, O, &X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D)], out);
        for (int o = 0; o < O; ++o) {
            const double d = out[o] - Y[static_cast<std::size_t>(i) * static_cast<std::size_t>(O) + o];
            loss += 0.5 * d * d;
        }
    }
    return loss / (static_cast<double>(n) * static_cast<double>(O));
}

SurTrain train_surrogate_mlp_impl(const Dataset3& data, const TaskSpec3& spec,
                                  std::uint64_t seed, int hidden, int epochs,
                                  double lr, bool delta_target = false,
                                  bool local_weight = false) {
    SurTrain r{};
    const int d = data.dim;
    const int D = d + 1;
    const int H = hidden;
    const int O = d;
    r.hidden = hidden;
    const int np = mlp_size(D, H, O);
    for (int j = 0; j < d; ++j) {
        double ss = 0.0;
        for (int i = 0; i < data.n; ++i) {
            double v = data.next_feat[static_cast<std::size_t>(i) * static_cast<std::size_t>(d) +
                                            static_cast<std::size_t>(j)];
            if (delta_target)
                v -= data.feat[static_cast<std::size_t>(i) * static_cast<std::size_t>(d) +
                               static_cast<std::size_t>(j)];
            ss += v * v;
        }
        double rms = data.n > 0 ? std::sqrt(ss / static_cast<double>(data.n)) : 1.0;
        r.out_scale[j] = std::max(rms, delta_target ? 0.02 : 0.1);
    }
    std::vector<double> X(static_cast<std::size_t>(data.n) * static_cast<std::size_t>(D));
    std::vector<double> Y(static_cast<std::size_t>(data.n) * static_cast<std::size_t>(O));
    for (int i = 0; i < data.n; ++i) {
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(d);
        for (int j = 0; j < d; ++j)
            X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D) + j] =
                data.feat[o + static_cast<std::size_t>(j)] / state_scale3(spec.family, d, j);
        X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D) + d] =
            data.action[static_cast<std::size_t>(i)] / spec.u_max;
        for (int j = 0; j < d; ++j) {
            double yv = data.next_feat[o + static_cast<std::size_t>(j)];
            if (delta_target)
                yv -= data.feat[o + static_cast<std::size_t>(j)];
            Y[static_cast<std::size_t>(i) * static_cast<std::size_t>(O) + j] =
                yv / r.out_scale[j];
        }
    }
    std::vector<double> sw(static_cast<std::size_t>(data.n), 1.0);
    double wnorm = 0.0;
    for (int i = 0; i < data.n; ++i) {
        if (local_weight) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(d);
            sw[static_cast<std::size_t>(i)] = residual_sample_weight3(spec, &data.feat[o]);
        }
        wnorm += sw[static_cast<std::size_t>(i)];
    }
    wnorm = wnorm > 1e-12 ? wnorm : 1.0;
    Rng wrng(mix64(seed ^ 0x53555252ULL));
    r.w.resize(static_cast<std::size_t>(np));
    for (double& v : r.w) v = wrng.normal() * 0.3;
    r.initial_loss = sur_loss(r.w, D, H, O, X, Y, data.n);
    Adam adam;
    adam.init(static_cast<std::size_t>(np));
    std::vector<double> grad(static_cast<std::size_t>(np), 0.0);
    std::vector<double> in(static_cast<std::size_t>(D));
    double out[8]{};
    double hid[64]{};
    double dout[8]{};
    const double inv_n = data.n > 0 ? 1.0 / static_cast<double>(data.n) : 0.0;
    (void)inv_n;
    for (int ep = 0; ep < epochs; ++ep) {
        std::fill(grad.begin(), grad.end(), 0.0);
        for (int i = 0; i < data.n; ++i) {
            for (int j = 0; j < D; ++j)
                in[static_cast<std::size_t>(j)] =
                    X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D) + j];
            mlp_forward(r.w.data(), D, H, O, in.data(), out, nullptr, hid);
            const double wi = sw[static_cast<std::size_t>(i)] / wnorm;
            for (int o = 0; o < O; ++o) {
                const double yv = Y[static_cast<std::size_t>(i) * static_cast<std::size_t>(O) + o];
                dout[o] = (out[o] - yv) * wi / static_cast<double>(O);
            }
            mlp_backward_add(r.w.data(), D, H, O, in.data(), hid, dout, grad.data());
        }
        adam.step(r.w, grad, lr);
    }
    r.final_loss = sur_loss(r.w, D, H, O, X, Y, data.n);
    return r;
}

struct PolicyTrain {
    std::vector<double> w;
    int hidden{0};
    double initial_loss{0.0};
    double final_loss{0.0};
};

PolicyTrain train_policy_mlp_impl(const Dataset3& data, const TaskSpec3& spec,
                                  std::uint64_t seed, int hidden, int epochs,
                                  double lr) {
    PolicyTrain r{};
    const int d = data.dim;
    const int D = d;
    const int H = hidden;
    const int O = 1;
    r.hidden = hidden;
    const int np = mlp_size(D, H, O);
    const double scaleU = spec.u_max;
    std::vector<double> X(static_cast<std::size_t>(data.n) * static_cast<std::size_t>(D));
    for (int i = 0; i < data.n; ++i) {
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(d);
        for (int j = 0; j < d; ++j)
            X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D) + j] =
                data.feat[o + static_cast<std::size_t>(j)] / state_scale3(spec.family, d, j);
    }
    Rng wrng(mix64(seed ^ 0x4D4C5050ULL));
    r.w.resize(static_cast<std::size_t>(np));
    for (double& v : r.w) v = wrng.normal() * 0.35;
    auto loss_fn = [&](const std::vector<double>& w) {
        double loss = 0.0;
        double out[1]{};
        for (int i = 0; i < data.n; ++i) {
            mlp_forward_safe(w.data(), D, H, O,
                             &X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D)], out);
            const double p = std::tanh(out[0]);
            const double target = data.oracle_action[static_cast<std::size_t>(i)];
            loss += 0.5 * sq(p - target);
        }
        return data.n > 0 ? loss / static_cast<double>(data.n) : 0.0;
    };
    r.initial_loss = loss_fn(r.w);
    Adam adam;
    adam.init(static_cast<std::size_t>(np));
    std::vector<double> grad(static_cast<std::size_t>(np), 0.0);
    double hid[64]{};
    double out[1]{};
    double dout[1]{};
    const double inv_n = data.n > 0 ? 1.0 / static_cast<double>(data.n) : 0.0;
    for (int ep = 0; ep < epochs; ++ep) {
        std::fill(grad.begin(), grad.end(), 0.0);
        for (int i = 0; i < data.n; ++i) {
            const double* in = &X[static_cast<std::size_t>(i) * static_cast<std::size_t>(D)];
            mlp_forward(r.w.data(), D, H, O, in, out, nullptr, hid);
            const double p = std::tanh(out[0]);
            const double target = data.oracle_action[static_cast<std::size_t>(i)];
            dout[0] = (p - target) * (1.0 - p * p) * inv_n;
            mlp_backward_add(r.w.data(), D, H, O, in, hid, dout, grad.data());
        }
        adam.step(r.w, grad, lr);
    }
    r.final_loss = loss_fn(r.w);
    (void)scaleU;
    return r;
}

/* Looped shared-weight policy (BPTT) with generic MLP LSTM-free core. */
double looped_forward3(const std::vector<double>& w, int dim, int hidden,
                       int K, const double* x_norm, double* grad,
                       double target, double* loss_out) {
    const int o_wh = hidden * dim;
    const int o_bh = o_wh + hidden * hidden;
    const int o_wo = o_bh + hidden;
    const int o_bo = o_wo + hidden;
    double hs[9][32]{};
    for (int k = 0; k < K; ++k) {
        for (int i = 0; i < hidden; ++i) {
            double s = w[o_bh + i];
            for (int j = 0; j < dim; ++j)
                s += w[i * dim + j] * x_norm[j];
            for (int j = 0; j < hidden; ++j)
                s += w[o_wh + i * hidden + j] * hs[k][j];
            hs[k + 1][i] = std::tanh(s);
        }
    }
    double out = w[o_bo];
    for (int i = 0; i < hidden; ++i)
        out += w[o_wo + i] * hs[K][i];
    const double p = std::tanh(out);
    if (loss_out) *loss_out = 0.5 * sq(p - target);
    if (grad) {
        const double dout = (p - target) * (1.0 - p * p);
        grad[o_bo] += dout;
        for (int i = 0; i < hidden; ++i)
            grad[o_wo + i] += dout * hs[K][i];
        double dh_next[32]{};
        for (int i = 0; i < hidden; ++i)
            dh_next[i] = dout * w[o_wo + i];
        for (int k = K - 1; k >= 0; --k) {
            double dz[32]{};
            for (int i = 0; i < hidden; ++i) {
                const double h = hs[k + 1][i];
                dz[i] = dh_next[i] * (1.0 - h * h);
                grad[o_bh + i] += dz[i];
                for (int j = 0; j < dim; ++j)
                    grad[i * dim + j] += dz[i] * x_norm[j];
                for (int j = 0; j < hidden; ++j)
                    grad[o_wh + i * hidden + j] += dz[i] * hs[k][j];
            }
            double dh_prev[32]{};
            for (int j = 0; j < hidden; ++j) {
                double s = 0.0;
                for (int i = 0; i < hidden; ++i)
                    s += dz[i] * w[o_wh + i * hidden + j];
                dh_prev[j] = s;
            }
            for (int j = 0; j < hidden; ++j) dh_next[j] = dh_prev[j];
        }
    }
    return p;
}

double looped_action3(const std::vector<double>& w, int dim, int hidden, int K,
                      const double* x_norm) {
    const int o_wh = hidden * dim;
    const int o_bh = o_wh + hidden * hidden;
    const int o_wo = o_bh + hidden;
    const int o_bo = o_wo + hidden;
    double h[32]{};
    double hn[32]{};
    for (int k = 0; k < K; ++k) {
        for (int i = 0; i < hidden; ++i) {
            double s = w[o_bh + i];
            for (int j = 0; j < dim; ++j)
                s += w[i * dim + j] * x_norm[j];
            for (int j = 0; j < hidden; ++j)
                s += w[o_wh + i * hidden + j] * h[j];
            hn[i] = std::tanh(s);
        }
        for (int i = 0; i < hidden; ++i) h[i] = hn[i];
    }
    double out = w[o_bo];
    for (int i = 0; i < hidden; ++i) out += w[o_wo + i] * h[i];
    return std::isfinite(out) ? std::tanh(out) : 0.0;
}

struct EsTrain {
    std::vector<double> w;
    int hidden{0};
    int env_steps{0};
    double initial_cost{0.0};
    double final_cost{0.0};
};

EsTrain train_es_mlp_impl(const TaskSpec3& spec, std::uint64_t seed) {
    EsTrain r{};
    const int d = spec.state_dim;
    const int hidden = 4;
    const int D = d;
    const int np = mlp_policy_param_count3(d, hidden);
    r.hidden = hidden;
    const int pop = 16;
    const int elite = 4;
    const int iters = 8;
    const int ep_len = 16;
    const int n_ep = 2;
    const int steps_per_eval = ep_len * n_ep;
    r.env_steps = pop * iters * steps_per_eval; /* 4096 */
    auto eval_policy = [&](const std::vector<double>& w, int ev_seed) {
        double cost = 0.0;
        double out[1]{};
        for (int ep = 0; ep < n_ep; ++ep) {
            double x[kMaxDim]{};
            const std::uint64_t is = mix64(static_cast<std::uint64_t>(ev_seed) ^
                                           (0x200ULL + static_cast<std::uint64_t>(ep) * 37ULL));
            sample_initial_state3(spec, is, x);
            for (int t = 0; t < ep_len; ++t) {
                double z[kMaxDim]{};
                for (int j = 0; j < d; ++j) z[j] = x[j] / state_scale3(spec.family, d, j);
                mlp_forward_safe(w.data(), D, hidden, 1, z, out);
                const double u = clampd(std::tanh(out[0]) * spec.u_max, -spec.u_max, spec.u_max);
                cost += stage_cost3(spec, x, u);
                double xn[kMaxDim]{};
                system_step3(spec, x, u, t, xn);
                for (int j = 0; j < d; ++j) x[j] = xn[j];
            }
        }
        return cost / static_cast<double>(n_ep);
    };
    Rng rng(mix64(seed ^ 0x45534D4CULL));
    std::vector<double> mean(static_cast<std::size_t>(np), 0.0);
    std::vector<double> stdv(static_cast<std::size_t>(np), 0.5);
    std::vector<double> best_w(np, 0.0);
    double best_cost = 1e30;
    r.initial_cost = eval_policy(mean, 17);
    for (int it = 0; it < iters; ++it) {
        struct Cand {
            double cost;
            int idx;
            std::vector<double> w;
        };
        std::vector<Cand> cands(static_cast<std::size_t>(pop));
        for (int c = 0; c < pop; ++c) {
            cands[static_cast<std::size_t>(c)].w.resize(static_cast<std::size_t>(np));
            for (int p = 0; p < np; ++p)
                cands[static_cast<std::size_t>(c)].w[static_cast<std::size_t>(p)] =
                    mean[static_cast<std::size_t>(p)] + stdv[static_cast<std::size_t>(p)] * rng.normal();
            cands[static_cast<std::size_t>(c)].cost =
                eval_policy(cands[static_cast<std::size_t>(c)].w, 17 + it);
            cands[static_cast<std::size_t>(c)].idx = c;
            if (cands[static_cast<std::size_t>(c)].cost < best_cost) {
                best_cost = cands[static_cast<std::size_t>(c)].cost;
                best_w = cands[static_cast<std::size_t>(c)].w;
            }
        }
        std::sort(cands.begin(), cands.end(),
                  [](const Cand& a, const Cand& b) { return a.cost < b.cost; });
        std::vector<double> new_mean(static_cast<std::size_t>(np), 0.0);
        for (int e = 0; e < elite; ++e) {
            for (int p = 0; p < np; ++p)
                new_mean[static_cast<std::size_t>(p)] +=
                    cands[static_cast<std::size_t>(e)].w[static_cast<std::size_t>(p)] /
                    static_cast<double>(elite);
        }
        for (int p = 0; p < np; ++p) {
            double v = 0.0;
            for (int e = 0; e < elite; ++e) {
                const double dv = cands[static_cast<std::size_t>(e)].w[static_cast<std::size_t>(p)] -
                                  new_mean[static_cast<std::size_t>(p)];
                v += dv * dv / static_cast<double>(elite);
            }
            stdv[static_cast<std::size_t>(p)] =
                std::max(0.05, 0.9 * std::sqrt(v) + 0.02);
        }
        mean.swap(new_mean);
    }
    r.w = best_w;
    r.final_cost = best_cost;
    return r;
}

/* ------------------------------------------------------------------------- */
/* Generic model / control helpers                                            */
/* ------------------------------------------------------------------------- */

struct ControlSetup {
    int dim{0};
    bool has_lqr{false};
    double K[kMaxDim]{};
    double u_ff{0.0};
    double A[kMaxDim][kMaxDim]{};
    double B[kMaxDim]{};
    double c_vec[kMaxDim]{};
    double goal[kMaxDim]{};
    double R{0.02};
    double P[kMaxDim][kMaxDim]{};
};

void lqr_Q_for_spec(const TaskSpec3& spec, double Q[kMaxDim], double& R) {
    for (int i = 0; i < kMaxDim; ++i) Q[i] = 0.0;
    if (spec.family == 0) {
        Q[0] = 1.0; Q[1] = 0.1; R = 0.02;
    } else if (spec.family == 1) {
        Q[0] = 1.0; Q[1] = 0.05; R = 0.02;
    } else if (spec.family == 2) {
        Q[0] = 1.0; Q[1] = 0.1; Q[2] = 1.0; Q[3] = 0.1; R = 0.02;
    } else if (spec.family == 3) {
        Q[0] = 1.0; Q[1] = 0.25; R = 0.02;
    } else if (spec.family == 4) {
        Q[0] = 1.0; Q[1] = 0.05; Q[2] = 1.0; Q[3] = 0.05; R = 0.01;
    } else {
        Q[0] = 1.0; Q[1] = 0.1; R = 0.02;
    }
}

void setup_from_goal(const TaskSpec3& spec, const double* goal, int dim,
                     double R,
                     const std::function<void(const double*, double, double*)>& step,
                     ControlSetup& out) {
    out = ControlSetup{};
    out.dim = dim;
    out.R = R;
    for (int i = 0; i < dim; ++i) out.goal[i] = goal[i];
    const double eps = 1e-3;
    const double epsu = 1e-3 * spec.u_max + 1e-4;
    double f0[kMaxDim]{};
    step(goal, 0.0, f0);
    for (int i = 0; i < dim; ++i) out.c_vec[i] = f0[i] - goal[i];
    for (int j = 0; j < dim; ++j) {
        double xp[kMaxDim]{};
        double xm[kMaxDim]{};
        for (int i = 0; i < dim; ++i) {
            xp[i] = goal[i];
            xm[i] = goal[i];
        }
        xp[j] += eps;
        xm[j] -= eps;
        double fp[kMaxDim]{};
        double fm[kMaxDim]{};
        step(xp, 0.0, fp);
        step(xm, 0.0, fm);
        for (int i = 0; i < dim; ++i)
            out.A[i][j] = (fp[i] - fm[i]) / (2.0 * eps);
    }
    double up[kMaxDim]{};
    double um[kMaxDim]{};
    step(goal, epsu, up);
    step(goal, -epsu, um);
    for (int i = 0; i < dim; ++i)
        out.B[i] = (up[i] - um[i]) / (2.0 * epsu);
    double bb = 0.0;
    double bc = 0.0;
    for (int i = 0; i < dim; ++i) {
        bb += out.B[i] * out.B[i];
        bc += out.B[i] * out.c_vec[i];
    }
    out.u_ff = bb > 1e-12 ? -(bc / bb) : 0.0;
    double Q[kMaxDim]{};
    double Ruse = R;
    lqr_Q_for_spec(spec, Q, Ruse);
    double K[kMaxDim]{};
    double Pmat[kMaxDim][kMaxDim]{};
    out.has_lqr = solve_lqr3(out.A, out.B, Q, Ruse, dim, K, Pmat);
    for (int i = 0; i < dim; ++i) out.K[i] = K[i];
    for (int i = 0; i < dim; ++i)
        for (int j = 0; j < dim; ++j) out.P[i][j] = Pmat[i][j];
}

} // namespace

/* ========================================================================= */
/* Controller implementation                                                 */
/* ========================================================================= */

struct Controller3::Impl {
    ControllerConfig3 cfg;
    TaskSpec3 train_spec{};
    TaskSpec3 eval_spec{};
    TrainInfo3 info{};
    std::string variant;
    PhysicsModel3 phys{};
    bool phys_ok{false};
    int model_kind{0}; /* 0 phys,1 residual euler,2 residual heun,3 rff gp,4 surrogate,5 affine */
    std::vector<double> res_w;
    double res_scale[kMaxDim]{};
    int res_hidden{0};
    bool res_ok{false};
    std::vector<double> sur_w;
    double sur_scale[kMaxDim]{};
    int sur_hidden{0};
    bool sur_ok{false};
    RffGpModel3 rff{};
    bool rff_ok{false};
    AffineModel3 affine{};
    ControlSetup ctl{};
    ControlSetup phys_ctl{};
    std::vector<double> policy_w;
    int policy_hidden{0};
    std::vector<double> loop_w;
    int loop_hidden{0};
    int loop_k{4};
    std::vector<double> es_w;
    int es_hidden{0};
    bool allow_energy{false};
    bool use_planner{false};
    bool active_epistemic{false};
    bool kf_mode{false};
    bool homeo_mode{false};
    bool adaptive_homeo{false};
    bool bias_mode{false};
    int planner_H{5};
    int planner_S{17};
    /* eval ephemeral */
    int step_idx{0};
    double prev_u{0.0};
    double prev2_u{0.0};
    double integral{0.0};
    double prev_err{0.0};
    bool has_prev_err{false};
    double prev_deriv{0.0};
    double boost{1.0};
    bool has_prev_feat{false};
    double prev_feat[kMaxDim]{};
    bool has_smooth{false};
    double smooth_state[kMaxDim]{};
    double bias[kMaxDim]{};
    double bias_ewma{0.0};
    bool kf_init{false};
    double kf_mean[kMaxDim]{};
    double kf_P[kMaxDim][kMaxDim]{};
    std::uint64_t eval_seed{0};
    Rng act_rng{0};
    mutable ComputeInfo3 comp{};

    void res_eval(const double* x, double u, double* out_raw) const {
        for (int j = 0; j < kMaxDim; ++j) out_raw[j] = 0.0;
        if (!res_ok || cfg.cut_residual_zero) return;
        const int d = train_spec.state_dim;
        const int D = d + 1;
        double z[kMaxDim + 1]{};
        for (int j = 0; j < d; ++j) z[j] = x[j] / state_scale3(train_spec.family, d, j);
        z[d] = u / train_spec.u_max;
        double out[8]{};
        mlp_forward_safe(res_w.data(), D, res_hidden, d, z, out);
        for (int j = 0; j < d; ++j) out_raw[j] = out[j] * res_scale[j];
    }

    void sur_eval(const double* x, double u, double* out_raw) const {
        for (int j = 0; j < kMaxDim; ++j) out_raw[j] = 0.0;
        if (!sur_ok) return;
        const int d = train_spec.state_dim;
        const int D = d + 1;
        double z[kMaxDim + 1]{};
        for (int j = 0; j < d; ++j) z[j] = x[j] / state_scale3(train_spec.family, d, j);
        z[d] = u / train_spec.u_max;
        double out[8]{};
        mlp_forward_safe(sur_w.data(), D, sur_hidden, d, z, out);
        for (int j = 0; j < d; ++j) {
            out_raw[j] = out[j] * sur_scale[j];
            if (cfg.delta_surrogate) out_raw[j] += x[j];
        }
    }

    void step_model(const double* x, double u, double* x_next) const {
        for (int i = 0; i < kMaxDim; ++i) x_next[i] = 0.0;
        const int d = train_spec.state_dim;
        comp.model_evals++;
        if (model_kind == 0) {
            physics_predict3(phys, x, u, x_next);
        } else if (model_kind == 1) {
            physics_predict3(phys, x, u, x_next);
            double rr[kMaxDim]{};
            res_eval(x, u, rr);
            for (int j = 0; j < d; ++j) x_next[j] += rr[j];
        } else if (model_kind == 2) {
            double xp[kMaxDim]{};
            physics_predict3(phys, x, u, xp);
            double rr[kMaxDim]{};
            res_eval(x, u, rr);
            double d1[kMaxDim]{};
            double xmid[kMaxDim]{};
            for (int j = 0; j < d; ++j) {
                const double sc = state_scale3(train_spec.family, d, j);
                d1[j] = (xp[j] - x[j] + rr[j]) / sc;
                xmid[j] = x[j] + 0.5 * sc * d1[j];
            }
            double xp_mid[kMaxDim]{};
            physics_predict3(phys, xmid, u, xp_mid);
            double rr_mid[kMaxDim]{};
            res_eval(xmid, u, rr_mid);
            for (int j = 0; j < d; ++j) {
                const double sc = state_scale3(train_spec.family, d, j);
                const double d3 = (xp_mid[j] - xmid[j] + rr_mid[j]) / sc;
                x_next[j] = x[j] + sc * d3;
            }
        } else if (model_kind == 3) {
            physics_predict3(phys, x, u, x_next);
            if (rff_ok) {
                double rr[kMaxDim]{};
                rff_gp_predict_residual3(rff, x, u, rr, nullptr);
                for (int j = 0; j < d; ++j) x_next[j] += rr[j];
            }
        } else if (model_kind == 4) {
            sur_eval(x, u, x_next);
            if (cfg.robust_clip && !cfg.cut_no_clip) {
                for (int j = 0; j < d; ++j) {
                    const double lim = 0.5 * cfg.trust_scale *
                                       state_scale3(train_spec.family, d, j);
                    x_next[j] = clampd(x_next[j], x[j] - lim, x[j] + lim);
                }
            }
        } else {
            affine_predict3(affine, x, u, x_next);
        }
        for (int j = 0; j < d; ++j) {
            if (!std::isfinite(x_next[j])) x_next[j] = x[j];
        }
    }

    double rff_q(const double* x, double u) const {
        if (!rff_ok) return 0.0;
        double q = 0.0;
        rff_gp_predict_residual3(rff, x, u, nullptr, &q);
        return q;
    }

    void homeostatic_control(const TaskSpec3& spec, const double* f, double& out_u) {
        double kp = 1.2, kd = 0.7, ki = 0.4;
        double e = 0.0;
        double deriv = 0.0;
        bool need_prev_err = false;
        if (spec.family == 0) {
            kp = 1.5; kd = 0.8; ki = 0.4;
            e = spec.goal[0] - f[0];
            deriv = -f[1];
        } else if (spec.family == 1) {
            kp = 0.9; kd = 0.6; ki = 0.08;
            e = wrap_angle(spec.goal[0] - f[0]);
            deriv = -f[1];
        } else if (spec.family == 2) {
            kp = 1.2; kd = 0.6; ki = 0.2;
            e = (spec.goal[0] - f[0]) + 0.5 * (spec.goal[2] - f[2]);
            deriv = -(f[1] + 0.5 * f[3]);
        } else if (spec.family == 3) {
            kp = 1.1; kd = 0.15; ki = 0.75;
            if (spec.partial == 2) e = spec.goal[0] - f[0];
            else e = (spec.goal[0] - f[0]) + 0.25 * (spec.goal[1] - f[1]);
            need_prev_err = true;
            deriv = has_prev_err ? (e - prev_err) / spec.dt : 0.0;
            deriv = clampd(deriv, -5.0, 5.0);
        } else if (spec.family == 4) {
            /* underactuated cart-pole: positive-force balancing law
             * u = kx*(x-gx) + kv*vx + kth*(th-gth) + kw*w + integral */
            const double ex = f[0] - spec.goal[0];
            const double eth = f[2] - spec.goal[2];
            e = ex + 0.12 * eth;
            deriv = (4.0 * ex + 3.5 * f[1] + 38.0 * eth + 9.5 * f[3]) / 4.0;
            if (cfg.mechanism == Mechanism::ReactivePid) {
                out_u = 4.0 * ex + 3.5 * f[1] + 38.0 * eth + 9.5 * f[3];
                return;
            }
            const bool adaptive = adaptive_homeo && !cfg.cut_no_adapt;
            if (adaptive) {
                boost = clampd(boost + spec.dt * (1.8 * std::min(std::abs(ex) + 0.25 * std::abs(eth), 2.0) -
                                                  0.5 * (boost - 1.0)), 0.6, 2.8);
            } else {
                boost = 1.0;
            }
            if (!cfg.cut_no_integral) {
                integral += e * spec.dt;
                if (adaptive) integral *= std::exp(-0.02 * spec.dt);
                integral = clampd(integral, -3.0, 3.0);
            } else {
                integral = 0.0;
            }
            out_u = boost * deriv * 4.0 + 0.45 * integral;
            return;
        } else {
            kp = 0.8; kd = 0.5; ki = 0.2;
            e = spec.goal[0] - f[0];
            deriv = -f[1];
        }
        if (need_prev_err) {
            prev_err = e;
            has_prev_err = true;
        }
        if (cfg.mechanism == Mechanism::ReactivePid) {
            out_u = kp * e + kd * deriv;
            return;
        }
        const bool adaptive = adaptive_homeo && !cfg.cut_no_adapt;
        double d_used = deriv;
        if (adaptive) {
            d_used = 0.65 * prev_deriv + 0.35 * deriv;
            prev_deriv = d_used;
            boost = clampd(boost + spec.dt * (1.6 * std::min(std::abs(e), 2.0) -
                                              0.5 * (boost - 1.0)),
                           0.6, 2.8);
        } else {
            boost = 1.0;
        }
        if (!cfg.cut_no_integral) {
            const double anti = (std::abs(out_u) > 0.90 * spec.u_max &&
                                 e * out_u > 0.0 && adaptive)
                                    ? 0.0
                                    : 1.0;
            integral += e * spec.dt * anti;
            if (adaptive) integral *= std::exp(-0.02 * spec.dt);
            integral = clampd(integral, -3.0, 3.0);
        } else {
            integral = 0.0;
        }
        out_u = boost * (kp * e + kd * d_used) + ki * integral;
    }

    void kf_step(const double* feat) {
        const int d = train_spec.state_dim;
        if (d <= 0 || d > kMaxDim) return;
        if (!kf_init) {
            for (int i = 0; i < d; ++i) {
                kf_mean[i] = feat[i];
                for (int j = 0; j < d; ++j) kf_P[i][j] = 0.0;
            }
            for (int i = 0; i < d; ++i) {
                double var = 0.05;
                if (eval_spec.partial == 1 && (i % 2) == 1) var = 0.2;
                if (eval_spec.partial == 2 && i == 1) {
                    kf_mean[i] = 0.0;
                    var = 0.3;
                }
                kf_P[i][i] = var;
            }
            kf_init = true;
            return;
        }
        /* EKF prediction using current model and actually applied command
         * (delay-aware when an actuator delay is present). */
        const double u_applied =
            (eval_spec.delay_steps >= 1)
                ? (step_idx >= 2 ? prev2_u : 0.0)
                : prev_u;
        double xpred[kMaxDim]{};
        step_model(kf_mean, u_applied, xpred);
        double A[kMaxDim][kMaxDim]{};
        const double eps = 1e-3;
        for (int j = 0; j < d; ++j) {
            double xp[kMaxDim]{};
            double xm[kMaxDim]{};
            for (int i = 0; i < d; ++i) { xp[i] = kf_mean[i]; xm[i] = kf_mean[i]; }
            xp[j] += eps;
            xm[j] -= eps;
            double fp[kMaxDim]{};
            double fm[kMaxDim]{};
            step_model(xp, u_applied, fp);
            step_model(xm, u_applied, fm);
            for (int i = 0; i < d; ++i) A[i][j] = (fp[i] - fm[i]) / (2.0 * eps);
        }
        const double qn = eval_spec.proc_noise_std * eval_spec.proc_noise_std + cfg.kf_q;
        double Ppred[kMaxDim][kMaxDim]{};
        for (int i = 0; i < d; ++i) {
            for (int j = 0; j < d; ++j) {
                double s = 0.0;
                for (int a = 0; a < d; ++a)
                    for (int b = 0; b < d; ++b)
                        s += A[i][a] * kf_P[a][b] * A[j][b];
                Ppred[i][j] = s + (i == j ? qn : 0.0);
            }
        }
        if (cfg.cut_kf_no_update) {
            for (int i = 0; i < d; ++i) {
                kf_mean[i] = xpred[i];
                for (int j = 0; j < d; ++j) kf_P[i][j] = Ppred[i][j];
            }
            return;
        }
        /* measurement model */
        int m = d;
        int rows[kMaxDim]{};
        double y[kMaxDim]{};
        if (eval_spec.partial == 0) {
            m = d;
            for (int i = 0; i < d; ++i) {
                rows[i] = i;
                y[i] = feat[i];
            }
        } else if (eval_spec.partial == 1) {
            m = d / 2;
            for (int i = 0; i < m; ++i) {
                rows[i] = 2 * i;
                y[i] = feat[2 * i];
            }
        } else {
            m = 1;
            rows[0] = 0;
            y[0] = feat[0];
        }
        const double on = eval_spec.obs_noise_std;
        double Rdiag[kMaxDim]{};
        for (int i = 0; i < m; ++i)
            Rdiag[i] = on * on + (on > 0.0 ? cfg.kf_r : 1e-5);
        double S[kMaxDim][kMaxDim]{};
        for (int i = 0; i < m; ++i) {
            for (int j = 0; j < m; ++j) {
                const double s = Ppred[rows[i]][rows[j]];
                S[i][j] = s + (i == j ? Rdiag[i] : 0.0);
            }
        }
        /* invert S via Gauss-Jordan */
        std::vector<double> aug(static_cast<std::size_t>(m) * static_cast<std::size_t>(2 * m), 0.0);
        for (int i = 0; i < m; ++i) {
            for (int j = 0; j < m; ++j) aug[static_cast<std::size_t>(i * 2 * m + j)] = S[i][j];
            aug[static_cast<std::size_t>(i * 2 * m + m + i)] = 1.0;
        }
        bool ok = true;
        for (int col = 0; col < m; ++col) {
            int piv = col;
            double best = std::abs(aug[static_cast<std::size_t>(col * 2 * m + col)]);
            for (int rr = col + 1; rr < m; ++rr) {
                const double v = std::abs(aug[static_cast<std::size_t>(rr * 2 * m + col)]);
                if (v > best) { best = v; piv = rr; }
            }
            if (best < 1e-12) { ok = false; break; }
            if (piv != col) {
                for (int c = 0; c < 2 * m; ++c)
                    std::swap(aug[static_cast<std::size_t>(col * 2 * m + c)],
                              aug[static_cast<std::size_t>(piv * 2 * m + c)]);
            }
            const double diag = aug[static_cast<std::size_t>(col * 2 * m + col)];
            for (int c = 0; c < 2 * m; ++c)
                aug[static_cast<std::size_t>(col * 2 * m + c)] /= diag;
            for (int rr = 0; rr < m; ++rr) {
                if (rr == col) continue;
                const double f = aug[static_cast<std::size_t>(rr * 2 * m + col)];
                if (f == 0.0) continue;
                for (int c = 0; c < 2 * m; ++c)
                    aug[static_cast<std::size_t>(rr * 2 * m + c)] -=
                        f * aug[static_cast<std::size_t>(col * 2 * m + c)];
            }
        }
        if (!ok) {
            for (int i = 0; i < d; ++i) kf_mean[i] = feat[i];
            return;
        }
        double invS[kMaxDim][kMaxDim]{};
        for (int i = 0; i < m; ++i)
            for (int j = 0; j < m; ++j)
                invS[i][j] = aug[static_cast<std::size_t>(i * 2 * m + m + j)];
        /* K = Ppred H^T S^{-1} ; shape d x m */
        double K[kMaxDim][kMaxDim]{};
        for (int i = 0; i < d; ++i) {
            for (int j = 0; j < m; ++j) {
                double s = 0.0;
                for (int a = 0; a < m; ++a) {
                    const double PH = Ppred[i][rows[a]];
                    const double inv = invS[a][j];
                    s += PH * inv;
                }
                K[i][j] = s;
            }
        }
        double innov[kMaxDim]{};
        for (int j = 0; j < m; ++j) {
            double pred_y = xpred[rows[j]];
            innov[j] = y[j] - pred_y;
        }
        for (int i = 0; i < d; ++i) {
            double s = xpred[i];
            for (int j = 0; j < m; ++j) s += K[i][j] * innov[j];
            kf_mean[i] = std::isfinite(s) ? s : feat[i < d ? i : 0];
        }
        double Pnew[kMaxDim][kMaxDim]{};
        for (int i = 0; i < d; ++i) {
            for (int j = 0; j < d; ++j) {
                double s = Ppred[i][j];
                for (int a = 0; a < m; ++a) s -= K[i][a] * Ppred[rows[a]][j];
                Pnew[i][j] = s;
            }
        }
        for (int i = 0; i < d; ++i) {
            for (int j = 0; j < d; ++j) {
                kf_P[i][j] = 0.5 * (Pnew[i][j] + Pnew[j][i]);
            }
            if (!std::isfinite(kf_P[i][i]) || kf_P[i][i] < 1e-6) kf_P[i][i] = 0.02;
        }
    }

    double energy_shaping_action(const double* st, const TaskSpec3& spec) const {
        if (!phys.valid || phys.family != 1) return 0.0;
        const double gl = phys.c[0];
        const double damp = -phys.c[1];
        const double gain = phys.c[2];
        if (std::abs(gain) < 1e-4) return 0.0;
        const double th = wrap_angle(st[0] - spec.goal[0]);
        const double w = st[1];
        const double H = 0.5 * sq(w) + gl * (std::cos(th) - 1.0);
        double u = (-0.8 * H * std::tanh(w / 0.09) + damp * w) / gain;
        if (std::abs(w) < 0.12 && H < -0.4) u += 0.35 * std::cos(th) / gain;
        return u;
    }

    double lqr_action(const ControlSetup& c, const TaskSpec3& spec,
                      const double* st, bool allow_es, double extra_u) const {
        if (!c.has_lqr || c.dim <= 0) return 0.0;
        const bool sat_active =
            spec.slew_max > 0.0 || spec.u_max < 0.85 * train_spec.u_max;
        double u = c.u_ff + extra_u;
        const bool clip_on = cfg.robust_clip && !cfg.cut_no_clip;
        const double trust_use =
            (cfg.sat_aware && !sat_active) ? std::max(cfg.trust_scale, 4.0)
                                           : cfg.trust_scale;
        double u_err = 0.0;
        for (int i = 0; i < c.dim; ++i) {
            double err = st[i] - c.goal[i];
            if (spec.family == 1 && i == 0) err = wrap_angle(err);
            if (spec.family == 4 && i == 2) err = wrap_angle(err);
            if (clip_on) {
                const double lim = trust_use * state_scale3(spec.family, c.dim, i);
                err = clampd(err, -lim, lim);
            }
            const double term = -c.K[i] * err;
            u_err += term;
            u += term;
        }
        if (cfg.sat_aware && sat_active && !cfg.cut_no_clip) {
            u = c.u_ff + cfg.sat_gain_scale * (u_err) + extra_u;
        }
        if (allow_es && spec.family == 1 && phys.valid) {
            const double th = wrap_angle(st[0] - spec.goal[0]);
            const double w = st[1];
            if (std::abs(th) > 0.55 || std::abs(w) > 1.6) {
                const double ues = energy_shaping_action(st, spec);
                const double blend = std::exp(-(th * th + w * w) / 0.35);
                const double u_lqr = clampd(u, -spec.u_max, spec.u_max);
                u = (1.0 - blend) * ues + blend * u_lqr;
            }
        }
        /* Actuator limits are enforced by the environment; clipping here is
         * limited to trust-region state clipping and (optionally) gain scheduling,
         * because over-softening below u_max hurt constrained recovery in DEV. */
        return clampd(u, -spec.u_max, spec.u_max);
    }

    double plan_control(const ControlSetup& c, const TaskSpec3& spec,
                        const double* st, bool gp_unc, bool active_info) const {
        double best_u = lqr_action(c, spec, st, false, 0.0);
        double best_cost = 1e300;
        const int H = std::max(2, planner_H);
        const int S = std::max(9, planner_S);
        double x0[kMaxDim]{};
        for (int j = 0; j < c.dim; ++j) x0[j] = st[j];
        auto eval_a0 = [&](double a0, double& out_cost) {
            comp.planner_evals++;
            double x[kMaxDim]{};
            for (int j = 0; j < c.dim; ++j) x[j] = x0[j];
            double cost = 0.0;
            for (int h = 0; h < H; ++h) {
                double u = (h == 0) ? a0 : lqr_action(c, spec, x, false, 0.0);
                u = clampd(u, -spec.u_max, spec.u_max);
                cost += stage_cost3(spec, x, u);
                if (gp_unc && rff_ok && !cfg.cut_uncertainty_zero) {
                    const double q = rff_q(x, u);
                    cost += cfg.uncertainty_weight * 0.2 * std::log1p(q * 16.0);
                }
                if (active_info && rff_ok) {
                    const double q = rff_q(x, u);
                    cost -= cfg.epistemic_weight * 0.5 * std::log1p(q * 16.0);
                }
                double xn[kMaxDim]{};
                step_model(x, u, xn);
                for (int j = 0; j < c.dim; ++j) x[j] = xn[j];
            }
            double terr[kMaxDim]{};
            for (int i = 0; i < c.dim; ++i) {
                double e = x[i] - c.goal[i];
                if (spec.family == 1 && i == 0) e = wrap_angle(e);
                if (spec.family == 4 && i == 2) e = wrap_angle(e);
                terr[i] = e;
            }
            double tcost = 0.0;
            for (int i = 0; i < c.dim; ++i)
                for (int j = 0; j < c.dim; ++j)
                    tcost += terr[i] * c.P[i][j] * terr[j];
            if (!std::isfinite(tcost) || tcost < 0.0) tcost = 10.0 * stage_cost3(spec, x, 0.0);
            cost += tcost;
            out_cost = cost;
        };
        double cost_lqr = 0.0;
        eval_a0(best_u, cost_lqr);
        best_cost = cost_lqr;
        double best_grid = lqr_action(c, spec, st, false, 0.0);
        for (int s = 0; s < S; ++s) {
            const double a = -spec.u_max + 2.0 * spec.u_max *
                                                 static_cast<double>(s) /
                                                 static_cast<double>(S - 1);
            double cost = 0.0;
            eval_a0(a, cost);
            if (cost < best_cost - 1e-12) {
                best_cost = cost;
                best_grid = a;
            }
        }
        double step = 2.0 * spec.u_max / static_cast<double>(S - 1);
        for (int rr = 0; rr < 4; ++rr) {
            step *= 0.5;
            const double a1 = clampd(best_grid - step, -spec.u_max, spec.u_max);
            const double a3 = clampd(best_grid + step, -spec.u_max, spec.u_max);
            double c1 = 0.0, c3 = 0.0;
            eval_a0(a1, c1);
            eval_a0(a3, c3);
            if (c1 < best_cost - 1e-12) { best_cost = c1; best_grid = a1; }
            if (c3 < best_cost - 1e-12) { best_cost = c3; best_grid = a3; }
        }
        return clampd(best_grid, -spec.u_max, spec.u_max);
    }

    void update_adaptive_bias(const double* feat) {
        if (!bias_mode) return;
        if (has_prev_feat && eval_spec.partial == 0) {
            const int d = train_spec.state_dim;
            const double applied_prev =
                (eval_spec.delay_steps >= 1)
                    ? (step_idx >= 2 ? prev2_u : 0.0)
                    : prev_u;
            double xp0[kMaxDim]{};
            step_model(prev_feat, applied_prev, xp0);
            const double dt = train_spec.dt;
            double r[kMaxDim]{};
            double rnorm = 0.0;
            for (int j = 0; j < d; ++j) {
                const double pred = xp0[j] + dt * bias[j];
                r[j] = feat[j] - pred;
                rnorm += r[j] * r[j];
            }
            rnorm /= static_cast<double>(std::max(1, d));
            bias_ewma = 0.95 * bias_ewma + 0.05 * rnorm;
            const bool v3 = (cfg.variant == "adaptive_hybrid_online_v2");
            const double thr = v3 ? 0.0020 : 0.0013;
            const bool active_det = bias_ewma > thr;
            const double gain = active_det
                                    ? (v3 ? (train_spec.family == 4 ? 0.012 : 0.04)
                                          : cfg.adapt_gain)
                                    : (v3 ? 0.0015 : 0.004);
            const double decay = active_det ? (v3 ? 0.985 : 0.99) : (v3 ? 0.997 : 0.999);
            const double bclamp = v3 ? (train_spec.family == 4 ? 2.5 : 4.0) : 6.0;
            const bool skip = v3 && !active_det && rnorm < 0.5 * thr;
            if (!skip) {
                for (int j = 0; j < d; ++j) {
                    bias[j] = clampd(decay * bias[j] + gain * r[j] / dt, -bclamp, bclamp);
                }
            }
        }
        for (int j = 0; j < train_spec.state_dim; ++j) prev_feat[j] = feat[j];
        has_prev_feat = true;
    }

    double bias_feedforward(const ControlSetup& c) const {
        if (!bias_mode || !c.has_lqr) return 0.0;
        const int d = c.dim;
        double bb = 0.0;
        double bd = 0.0;
        const double dt = train_spec.dt;
        for (int i = 0; i < d; ++i) {
            bb += c.B[i] * c.B[i];
            bd += c.B[i] * (dt * bias[i]);
        }
        if (bb < 1e-12) return 0.0;
        return -(bd / bb);
    }
};

Controller3::Controller3() : impl_(std::make_unique<Impl>()) {}
Controller3::~Controller3() = default;
Controller3::Controller3(Controller3&&) noexcept = default;
Controller3& Controller3::operator=(Controller3&&) noexcept = default;

int Controller3::param_count() const { return impl_ ? impl_->info.param_count : 0; }
TrainInfo3 Controller3::train_info() const { return impl_ ? impl_->info : TrainInfo3{}; }
ComputeInfo3 Controller3::compute_info() const { return impl_ ? impl_->comp : ComputeInfo3{}; }
const std::string& Controller3::variant() const { return impl_->variant; }

bool Controller3::init(const ControllerConfig3& cfg, const TaskSpec3& train_spec,
                       const Dataset3& data, std::uint64_t seed) {
    if (!impl_) impl_ = std::make_unique<Impl>();
    Impl& I = *impl_;
    I.cfg = cfg;
    I.train_spec = train_spec;
    I.variant = cfg.variant;
    I.info = TrainInfo3{};
    I.info.trained = true;
    I.phys = PhysicsModel3{};
    I.phys_ok = false;
    I.model_kind = 0;
    I.res_w.clear();
    I.res_ok = false;
    I.sur_w.clear();
    I.sur_ok = false;
    I.rff = RffGpModel3{};
    I.rff_ok = false;
    I.affine = AffineModel3{};
    I.ctl = ControlSetup{};
    I.phys_ctl = ControlSetup{};
    I.allow_energy = false;
    I.use_planner = false;
    I.active_epistemic = false;
    I.kf_mode = false;
    I.homeo_mode = false;
    I.adaptive_homeo = false;
    I.bias_mode = false;
    I.planner_H = std::max(2, cfg.planner_horizon);
    I.planner_S = std::max(9, cfg.planner_samples);
    I.comp = ComputeInfo3{};
    I.policy_w.clear();
    I.loop_w.clear();
    I.es_w.clear();
    I.act_rng = Rng(mix64(seed ^ (static_cast<std::uint64_t>(cfg.mechanism) + 1) * 0x9E3779B9ULL));
    const int dim = train_spec.state_dim;
    auto step_fn_const = [&](const double* x, double u, double* out) {
        I.step_model(x, u, out);
    };
    auto build_ctl = [&](ControlSetup& dst, double R) {
        setup_from_goal(train_spec, train_spec.goal, dim, R, step_fn_const, dst);
    };
    auto phys_param_count = [&]() -> int {
        if (train_spec.family == 2) return 7;
        if (train_spec.family == 4) return 24;
        if (train_spec.family == 6) return 15;
        if (train_spec.family == 7) return 48;
        return 3;
    };
    auto fit_phys_and_build = [&]() {
        I.phys = fit_physics_model3(data, train_spec);
        if (cfg.cut_physics_zero) {
            I.phys.valid = false;
            for (double& v : I.phys.c) v = 0.0;
        }
        I.phys_ok = I.phys.valid;
        I.model_kind = 0;
        build_ctl(I.phys_ctl, train_spec.family == 4 ? 0.01 : 0.02);
    };
    auto train_residual = [&](bool pinn, double pw, bool heun) {
        int ep_used = 0;
        ResTrain rt = train_residual_model(data, train_spec, I.phys, seed,
                                           cfg.hidden > 0 ? cfg.hidden : (dim >= 4 ? 16 : 12),
                                           std::max(20, cfg.epochs), cfg.lr, pinn, pw,
                                           &ep_used);
        I.res_w = rt.w;
        I.res_hidden = rt.hidden;
        for (int j = 0; j < dim; ++j) I.res_scale[j] = rt.out_scale[j];
        I.res_ok = true;
        I.info.param_count = static_cast<int>(I.res_w.size()) +
                             (I.phys.valid ? phys_param_count() : 0);
        I.info.epochs_run = ep_used;
        I.info.initial_loss = rt.initial_loss;
        I.info.final_loss = rt.final_loss;
        I.model_kind = heun ? 2 : 1;
        build_ctl(I.ctl, train_spec.family == 4 ? 0.01 : 0.02);
    };

    switch (cfg.mechanism) {
    case Mechanism::PhysicsEnergy: {
        fit_phys_and_build();
        I.ctl = I.phys_ctl;
        I.allow_energy = true;
        I.info.param_count = phys_param_count();
        I.info.epochs_run = 1;
        return true;
    }
    case Mechanism::HybridResidual: {
        fit_phys_and_build();
        train_residual(false, 0.0, false);
        I.allow_energy = true;
        return true;
    }
    case Mechanism::HybridRffGpMpc: {
        fit_phys_and_build();
        I.rff = fit_rff_gp_residual3(data, train_spec, I.phys, 32, seed);
        I.rff_ok = I.rff.valid && !cfg.cut_rff_zero;
        I.model_kind = cfg.cut_rff_zero ? 0 : 3;
        build_ctl(I.ctl, train_spec.family == 4 ? 0.01 : 0.02);
        I.allow_energy = true;
        I.use_planner = true;
        I.info.param_count = phys_param_count() + I.rff.M * (dim + 1) + I.rff.M * dim;
        I.info.epochs_run = 1;
        return true;
    }
    case Mechanism::EnergyShapingHybrid: {
        fit_phys_and_build();
        train_residual(false, 0.0, false);
        I.allow_energy = true;
        I.use_planner = true;
        return true;
    }
    case Mechanism::NeuralOdeResidual: {
        fit_phys_and_build();
        train_residual(false, 0.0, !cfg.cut_ode_euler);
        I.allow_energy = true;
        return true;
    }
    case Mechanism::PinnResidual: {
        fit_phys_and_build();
        train_residual(true, cfg.pinn_weight, false);
        I.allow_energy = true;
        return true;
    }
    case Mechanism::ActiveInference: {
        fit_phys_and_build();
        I.rff = fit_rff_gp_residual3(data, train_spec, I.phys, 32, seed);
        I.rff_ok = I.rff.valid && !cfg.cut_rff_zero;
        I.model_kind = cfg.cut_rff_zero ? 0 : 3;
        build_ctl(I.ctl, train_spec.family == 4 ? 0.01 : 0.02);
        I.kf_mode = true;
        I.allow_energy = true;
        I.use_planner = true;
        I.active_epistemic = (cfg.epistemic_weight > 0.0);
        I.info.param_count = 3 + I.rff.M * (dim + 1) + I.rff.M * dim;
        I.info.epochs_run = 1;
        return true;
    }
    case Mechanism::LatentKf: {
        fit_phys_and_build();
        if (cfg.combine_residual) {
            train_residual(false, 0.0, false);
        } else {
            I.ctl = I.phys_ctl;
            I.info.param_count = phys_param_count();
            I.info.epochs_run = 1;
        }
        I.kf_mode = true;
        I.allow_energy = true;
        return true;
    }
    case Mechanism::AdaptiveHybridOnline: {
        fit_phys_and_build();
        train_residual(false, 0.0, false);
        I.allow_energy = true;
        I.bias_mode = true;
        return true;
    }
    case Mechanism::Homeostatic: {
        I.homeo_mode = true;
        I.adaptive_homeo = (cfg.variant.rfind("homeostatic_adaptive_v3", 0) == 0);
        I.info.param_count = 3;
        I.info.epochs_run = 0;
        return true;
    }
    case Mechanism::ReactivePid: {
        I.homeo_mode = true;
        I.adaptive_homeo = false;
        I.info.param_count = 2;
        I.info.epochs_run = 0;
        return true;
    }
    case Mechanism::MpcAffine: {
        I.affine = cfg.local_affine ? fit_affine_model_local3(data, train_spec)
                                    : fit_affine_model3(data, train_spec);
        I.model_kind = 5;
        build_ctl(I.ctl, train_spec.family == 4 ? 0.01 : 0.02);
        I.allow_energy = false;
        I.info.param_count = dim * (dim + 2);
        I.info.epochs_run = 1;
        return true;
    }
    case Mechanism::MlpImitation: {
        const int hidden = mlp_policy_hidden3(dim, cfg.hidden);
        PolicyTrain pt = train_policy_mlp_impl(data, train_spec, seed, hidden,
                                               std::max(20, cfg.epochs), cfg.lr);
        I.policy_w = pt.w;
        I.policy_hidden = pt.hidden;
        I.info.param_count = mlp_policy_param_count3(dim, hidden);
        I.info.epochs_run = cfg.epochs;
        I.info.initial_loss = pt.initial_loss;
        I.info.final_loss = pt.final_loss;
        return true;
    }
    case Mechanism::Looped: {
        const int hidden = cfg.hidden > 0 ? cfg.hidden : 6;
        I.loop_hidden = hidden;
        I.loop_k = std::max(1, cfg.loop_k);
        const int np = looped_param_count3(dim, hidden);
        Rng wrng(mix64(seed ^ 0x4C4F4F50ULL));
        I.loop_w.resize(static_cast<std::size_t>(np));
        for (double& v : I.loop_w) v = wrng.normal() * 0.3;
        const int epochs = std::max(20, cfg.epochs);
        auto loss_fn = [&](const std::vector<double>& ww) {
            double loss = 0.0;
            double zn[kMaxDim]{};
            for (int i = 0; i < data.n; ++i) {
                const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
                for (int j = 0; j < dim; ++j)
                    zn[j] = data.feat[o + static_cast<std::size_t>(j)] /
                            state_scale3(train_spec.family, dim, j);
                double l = 0.0;
                looped_forward3(ww, dim, hidden, I.loop_k, zn, nullptr,
                                data.oracle_action[static_cast<std::size_t>(i)], &l);
                loss += l;
            }
            return data.n > 0 ? loss / static_cast<double>(data.n) : 0.0;
        };
        I.info.initial_loss = loss_fn(I.loop_w);
        Adam adam;
        adam.init(static_cast<std::size_t>(np));
        std::vector<double> grad(static_cast<std::size_t>(np), 0.0);
        double zn[kMaxDim]{};
        const double inv_n = data.n > 0 ? 1.0 / static_cast<double>(data.n) : 0.0;
        for (int ep = 0; ep < epochs; ++ep) {
            std::fill(grad.begin(), grad.end(), 0.0);
            for (int i = 0; i < data.n; ++i) {
                const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
                for (int j = 0; j < dim; ++j)
                    zn[j] = data.feat[o + static_cast<std::size_t>(j)] /
                            state_scale3(train_spec.family, dim, j);
                looped_forward3(I.loop_w, dim, hidden, I.loop_k, zn, grad.data(),
                                data.oracle_action[static_cast<std::size_t>(i)], nullptr);
            }
            for (double& v : grad) v *= inv_n;
            adam.step(I.loop_w, grad, cfg.lr);
        }
        I.info.final_loss = loss_fn(I.loop_w);
        I.info.param_count = np;
        I.info.epochs_run = epochs;
        return true;
    }
    case Mechanism::MlpSurrogate: {
        const int hidden = cfg.hidden > 0 ? cfg.hidden : (dim >= 4 ? 16 : 12);
        SurTrain st = train_surrogate_mlp_impl(data, train_spec, seed, hidden,
                                               std::max(20, cfg.epochs), cfg.lr,
                                               cfg.delta_surrogate, cfg.local_affine);
        I.sur_w = st.w;
        I.sur_hidden = st.hidden;
        for (int j = 0; j < dim; ++j) I.sur_scale[j] = st.out_scale[j];
        I.sur_ok = true;
        I.model_kind = 4;
        build_ctl(I.ctl, train_spec.family == 4 ? 0.01 : 0.02);
        I.allow_energy = false;
        I.info.param_count = static_cast<int>(I.sur_w.size());
        I.info.epochs_run = cfg.epochs;
        I.info.initial_loss = st.initial_loss;
        I.info.final_loss = st.final_loss;
        return true;
    }
    case Mechanism::ModelFreeEs: {
        EsTrain et = train_es_mlp_impl(train_spec, seed);
        I.es_w = et.w;
        I.es_hidden = et.hidden;
        I.info.param_count = static_cast<int>(I.es_w.size());
        I.info.env_steps_used = et.env_steps;
        I.info.epochs_run = 8;
        I.info.initial_loss = et.initial_cost;
        I.info.final_loss = et.final_cost;
        return true;
    }
    case Mechanism::Random: {
        I.info.param_count = 0;
        I.info.epochs_run = 0;
        return true;
    }
    case Mechanism::Oracle: {
        builtin_oracle_physics3(train_spec, I.phys);
        if (cfg.cut_physics_zero) {
            I.phys.valid = false;
            for (double& v : I.phys.c) v = 0.0;
        }
        I.phys_ok = I.phys.valid;
        I.model_kind = 0;
        build_ctl(I.phys_ctl, train_spec.family == 4 ? 0.01 : 0.02);
        I.ctl = I.phys_ctl;
        I.allow_energy = true;
        I.info.param_count = 8;
        I.info.epochs_run = 1;
        return true;
    }
    }
    return false;
}

void Controller3::reset_eval(const TaskSpec3& eval_spec, std::uint64_t eval_seed) {
    Impl& I = *impl_;
    I.eval_spec = eval_spec;
    I.step_idx = 0;
    I.prev_u = 0.0;
    I.prev2_u = 0.0;
    I.integral = 0.0;
    I.prev_err = 0.0;
    I.has_prev_err = false;
    I.prev_deriv = 0.0;
    I.boost = 1.0;
    I.has_prev_feat = false;
    I.has_smooth = false;
    I.bias_ewma = 0.0;
    for (int i = 0; i < kMaxDim; ++i) {
        I.prev_feat[i] = 0.0;
        I.smooth_state[i] = 0.0;
        I.bias[i] = 0.0;
        I.kf_mean[i] = 0.0;
        for (int j = 0; j < kMaxDim; ++j) I.kf_P[i][j] = 0.0;
    }
    I.kf_init = false;
    I.eval_seed = eval_seed;
    I.act_rng = Rng(mix64(eval_seed ^ 0x52414E44ULL));
    I.comp = ComputeInfo3{};
}

double Controller3::act(const double* feature) {
    Impl& I = *impl_;
    const TaskSpec3& spec = I.eval_spec;
    I.comp.act_calls++;
    if (spec.state_dim <= 0) return 0.0;
    const int d = I.train_spec.state_dim;
    double out_u = 0.0;
    if (I.cfg.mechanism == Mechanism::Random) {
        out_u = clampd(I.act_rng.symmetric() * spec.u_max, -spec.u_max, spec.u_max);
        I.prev2_u = I.prev_u;
        I.prev_u = out_u;
        I.step_idx++;
        return out_u;
    }
    if (I.homeo_mode) {
        I.homeostatic_control(spec, feature, out_u);
        out_u = clampd(out_u, -spec.u_max, spec.u_max);
        if (!std::isfinite(out_u)) out_u = 0.0;
        I.prev2_u = I.prev_u;
        I.prev_u = out_u;
        I.step_idx++;
        return out_u;
    }
    if (I.cfg.mechanism == Mechanism::MlpImitation) {
        double z[kMaxDim]{};
        for (int j = 0; j < d; ++j)
            z[j] = feature[j] / state_scale3(I.train_spec.family, d, j);
        double out[1]{};
        mlp_forward_safe(I.policy_w.data(), d, I.policy_hidden, 1, z, out);
        out_u = clampd(std::tanh(out[0]) * spec.u_max, -spec.u_max, spec.u_max);
        if (!std::isfinite(out_u)) out_u = 0.0;
        I.prev2_u = I.prev_u;
        I.prev_u = out_u;
        I.step_idx++;
        return out_u;
    }
    if (I.cfg.mechanism == Mechanism::Looped) {
        double z[kMaxDim]{};
        for (int j = 0; j < d; ++j)
            z[j] = feature[j] / state_scale3(I.train_spec.family, d, j);
        const double p = looped_action3(I.loop_w, d, I.loop_hidden, I.loop_k, z);
        out_u = clampd(p * spec.u_max, -spec.u_max, spec.u_max);
        if (!std::isfinite(out_u)) out_u = 0.0;
        I.prev2_u = I.prev_u;
        I.prev_u = out_u;
        I.step_idx++;
        return out_u;
    }
    if (I.cfg.mechanism == Mechanism::ModelFreeEs) {
        double z[kMaxDim]{};
        for (int j = 0; j < d; ++j)
            z[j] = feature[j] / state_scale3(I.train_spec.family, d, j);
        double out[1]{};
        mlp_forward_safe(I.es_w.data(), d, I.es_hidden, 1, z, out);
        out_u = clampd(std::tanh(out[0]) * spec.u_max, -spec.u_max, spec.u_max);
        if (!std::isfinite(out_u)) out_u = 0.0;
        I.prev2_u = I.prev_u;
        I.prev_u = out_u;
        I.step_idx++;
        return out_u;
    }

    double x_ctrl[kMaxDim]{};
    for (int j = 0; j < d; ++j) x_ctrl[j] = feature[j];
    if (I.kf_mode) {
        bool use_kf = true;
        if (I.cfg.gated_kf && !(spec.partial > 0 || spec.obs_noise_std >= 0.05))
            use_kf = false;
        if (use_kf) {
            I.kf_step(feature);
            for (int j = 0; j < d; ++j) x_ctrl[j] = I.kf_mean[j];
        }
    }
    if (I.bias_mode) I.update_adaptive_bias(feature);

    double x_use[kMaxDim]{};
    for (int j = 0; j < d; ++j) x_use[j] = x_ctrl[j];
    if (spec.delay_steps >= 1 && I.model_kind >= 0) {
        /* delay compensation: predict next state using pending action prev_u */
        double xp[kMaxDim]{};
        I.step_model(x_ctrl, I.prev_u, xp);
        for (int j = 0; j < d; ++j) x_use[j] = xp[j];
    }
    if (I.bias_mode && spec.delay_steps >= 1) {
        for (int j = 0; j < d; ++j) x_use[j] += I.train_spec.dt * I.bias[j] * 0.5;
    }
    const bool sat_active =
        spec.slew_max > 0.0 || spec.u_max < 0.85 * I.train_spec.u_max;
    if (I.cfg.robust_clip && !I.cfg.cut_no_clip) {
        if (!I.kf_mode && !I.bias_mode &&
            (spec.obs_noise_std >= 0.05 || spec.partial > 0)) {
            if (!I.has_smooth) {
                for (int j = 0; j < d; ++j) I.smooth_state[j] = x_use[j];
                I.has_smooth = true;
            } else {
                for (int j = 0; j < d; ++j) {
                    I.smooth_state[j] = 0.65 * I.smooth_state[j] + 0.35 * x_use[j];
                    x_use[j] = I.smooth_state[j];
                }
            }
        }
        const double trust_use =
            (I.cfg.sat_aware && !sat_active) ? std::max(I.cfg.trust_scale, 4.0)
                                             : I.cfg.trust_scale;
        for (int j = 0; j < d; ++j) {
            const double lim = trust_use * state_scale3(spec.family, d, j);
            x_use[j] = clampd(x_use[j], spec.goal[j] - lim, spec.goal[j] + lim);
        }
    }

    if (I.use_planner) {
        if (spec.family == 1 && I.phys.valid &&
            (std::abs(wrap_angle(x_use[0] - spec.goal[0])) > 0.55 ||
             std::abs(x_use[1]) > 1.6)) {
            out_u = I.energy_shaping_action(x_use, spec);
        } else {
            out_u = I.plan_control(I.ctl, spec, x_use,
                                   I.cfg.mechanism == Mechanism::HybridRffGpMpc,
                                   I.active_epistemic);
        }
    } else {
        double extra = I.bias_mode ? I.bias_feedforward(I.ctl) : 0.0;
        if (I.bias_mode && spec.delay_steps >= 1) {
            double ub = 0.0;
            /* bias feedforward computed on nominal setup; same sign */
            ub = I.bias_feedforward(I.ctl);
            extra = ub;
        }
        out_u = I.lqr_action(I.ctl, spec, x_use, I.allow_energy, extra);
    }
    if (!std::isfinite(out_u)) out_u = 0.0;
    out_u = clampd(out_u, -spec.u_max, spec.u_max);
    if (I.cfg.sat_aware && spec.slew_max > 0.0 && spec.delay_steps == 0) {
        out_u = clampd(out_u, I.prev_u - spec.slew_max, I.prev_u + spec.slew_max);
    }
    I.prev2_u = I.prev_u;
    I.prev_u = out_u;
    I.step_idx++;
    return out_u;
}

double oracle_action3(const TaskSpec3& spec, const double* x) {
    PhysicsModel3 phys{};
    builtin_oracle_physics3(spec, phys);
    /* local LQR around goal built with true model */
    ControlSetup ctl{};
    const int d = spec.state_dim;
    auto step = [&](const double* s, double u, double* out) {
        physics_predict3(phys, s, u, out);
    };
    setup_from_goal(spec, spec.goal, d, spec.family == 4 ? 0.01 : 0.02,
                    step, ctl);
    double u = ctl.u_ff;
    for (int i = 0; i < d; ++i) {
        double err = x[i] - ctl.goal[i];
        if (spec.family == 1 && i == 0) err = wrap_angle(err);
        if (spec.family == 4 && i == 2) err = wrap_angle(err);
        u -= ctl.K[i] * err;
    }
    if (spec.family == 1 && phys.valid) {
        const double gl = phys.c[0];
        const double damp = -phys.c[1];
        const double gain = phys.c[2];
        const double th = wrap_angle(x[0] - spec.goal[0]);
        const double w = x[1];
        if (std::abs(th) > 0.55 || std::abs(w) > 1.6) {
            const double H = 0.5 * sq(w) + gl * (std::cos(th) - 1.0);
            double ues = (-0.8 * H * std::tanh(w / 0.09) + damp * w) / gain;
            if (std::abs(w) < 0.12 && H < -0.4) ues += 0.35 * std::cos(th) / gain;
            const double blend = std::exp(-(th * th + w * w) / 0.35);
            const double ulqr = clampd(u, -spec.u_max, spec.u_max);
            u = (1.0 - blend) * ues + blend * ulqr;
        }
    }
    return clampd(u, -spec.u_max, spec.u_max);
}

Dataset3 make_dataset3(const TaskSpec3& in_dist_spec, std::uint64_t seed,
                       int n_transitions) {
    Dataset3 ds{};
    ds.dim = in_dist_spec.state_dim;
    ds.family = in_dist_spec.family;
    ds.dt = in_dist_spec.dt;
    ds.n = 0;
    if (n_transitions <= 0) return ds;
    const int dim = ds.dim;
    ds.feat.reserve(static_cast<std::size_t>(n_transitions) * static_cast<std::size_t>(dim));
    ds.next_feat.reserve(static_cast<std::size_t>(n_transitions) * static_cast<std::size_t>(dim));
    ds.action.reserve(static_cast<std::size_t>(n_transitions));
    ds.oracle_action.reserve(static_cast<std::size_t>(n_transitions));
    ds.cont.reserve(static_cast<std::size_t>(n_transitions));
    Rng rng(mix64(seed ^ 0xE7C15745ULL));
    int ep = 0;
    const int ep_len = 32;
    TaskSpec3 clean = in_dist_spec;
    clean.proc_noise_std = 0.0;
    clean.obs_noise_std = 0.0;
    clean.partial = 0;
    while (ds.n < n_transitions) {
        double x[kMaxDim]{};
        const std::uint64_t is = mix64(seed ^ (0x100ULL + static_cast<std::uint64_t>(ep) * 37ULL));
        sample_initial_state3(clean, is, x);
        const double phase = 0.13 * static_cast<double>(seed % 997ULL) +
                             0.31 * static_cast<double>(ep);
        for (int step = 0; step < ep_len && ds.n < n_transitions; ++step) {
            const double u_or = oracle_action3(clean, x);
            double u_ex = 0.0;
            if ((ep % 2) == 0) {
                u_ex = 0.78 * u_or +
                       0.42 * std::sin(0.37 * static_cast<double>(step) + phase) +
                       0.32 * rng.normal();
            } else {
                u_ex = 1.05 * std::sin(0.31 * static_cast<double>(step) + phase) +
                       0.85 * rng.normal();
            }
            if (((step + ep) % 23) == 0) u_ex = u_or;
            u_ex = clampd(u_ex, -clean.u_max, clean.u_max);
            double xnext[kMaxDim]{};
            system_step3(clean, x, u_ex, step, xnext);
            for (int j = 0; j < dim; ++j) {
                ds.feat.push_back(x[j]);
                ds.next_feat.push_back(xnext[j]);
            }
            ds.action.push_back(u_ex);
            ds.oracle_action.push_back(clampd(u_or / clean.u_max, -1.0, 1.0));
            ds.cont.push_back((step + 1 < ep_len && ds.n + 1 < n_transitions) ? 1 : 0);
            ds.n++;
            for (int j = 0; j < kMaxDim; ++j) x[j] = xnext[j];
        }
        ep++;
    }
    return ds;
}

const std::vector<ArmSpec3>& arm_catalog3() {
    static const std::vector<ArmSpec3> arms = {
        /* treatments */
        {"hybrid_physics_residual_lqr", Mechanism::HybridResidual, "hybrid_physics_residual_lqr", true, false, false},
        {"hybrid_rff_gp_mpc_v2", Mechanism::HybridRffGpMpc, "hybrid_rff_gp_mpc_v2", true, false, false},
        {"neural_ode_residual_lqr_v2", Mechanism::NeuralOdeResidual, "neural_ode_residual_lqr_v2", true, false, false},
        {"latent_kf_lqr_v2", Mechanism::LatentKf, "latent_kf_lqr_v2", true, false, false},
        {"sat_aware_hybrid_lqr", Mechanism::HybridResidual, "sat_aware_hybrid_lqr", true, false, false},
        {"hybrid_kf_robust_lqr", Mechanism::LatentKf, "hybrid_kf_robust_lqr", true, false, false},
        {"homeostatic_adaptive_v3", Mechanism::Homeostatic, "homeostatic_adaptive_v3", true, false, false},
        {"adaptive_hybrid_online_v2", Mechanism::AdaptiveHybridOnline, "adaptive_hybrid_online_v2", true, false, false},
        /* ablations */
        {"ablation_hybrid_residual_zero", Mechanism::HybridResidual, "ablation_hybrid_residual_zero", false, true, false},
        {"ablation_kf_no_update", Mechanism::LatentKf, "ablation_kf_no_update", false, true, false},
        {"ablation_rff_no_uncertainty", Mechanism::HybridRffGpMpc, "ablation_rff_no_uncertainty", false, true, false},
        {"ablation_ode_euler", Mechanism::NeuralOdeResidual, "ablation_ode_euler", false, true, false},
        {"ablation_sat_no_clip", Mechanism::HybridResidual, "ablation_sat_no_clip", false, true, false},
        {"ablation_homeo_no_integral", Mechanism::Homeostatic, "homeostatic_adaptive_v3_no_integral", false, true, false},
        {"ablation_homeo_no_adapt", Mechanism::Homeostatic, "homeostatic_adaptive_v3_no_adapt", false, true, false},
        /* strong controls and baselines */
        {"robust_clipped_physics_lqr", Mechanism::PhysicsEnergy, "robust_clipped_physics_lqr", false, false, false},
        {"robust_clipped_mpc", Mechanism::MpcAffine, "robust_clipped_mpc", false, false, false},
        {"clipped_mlp_surrogate_lqr", Mechanism::MlpSurrogate, "clipped_mlp_surrogate_lqr", false, false, false},
        {"physics_energy_lqr", Mechanism::PhysicsEnergy, "physics_energy_lqr", false, false, false},
        {"mpc_finite_lqr", Mechanism::MpcAffine, "mpc_finite_lqr", false, false, false},
        {"mlp_imitation", Mechanism::MlpImitation, "mlp_imitation", false, false, false},
        {"looped_shared_k4", Mechanism::Looped, "looped_shared_k4", false, false, false},
        {"mlp_surrogate_lqr", Mechanism::MlpSurrogate, "mlp_surrogate_lqr", false, false, false},
        {"homeostatic_fixed_pi", Mechanism::Homeostatic, "homeostatic_fixed_pi", false, false, false},
        {"reactive_pid", Mechanism::ReactivePid, "reactive_pid", false, false, false},
        {"model_free_es_mlp", Mechanism::ModelFreeEs, "model_free_es_mlp", false, false, false},
        {"random", Mechanism::Random, "random", false, false, false},
        {"oracle_true_model", Mechanism::Oracle, "oracle_true_model", false, false, true},
    };
    return arms;
}

ControllerConfig3 config_for_arm3(const ArmSpec3& arm) {
    ControllerConfig3 cfg{};
    cfg.mechanism = arm.mechanism;
    cfg.variant = arm.variant;
    cfg.lr = 0.01;
    cfg.epochs = 120;
    cfg.planner_horizon = 5;
    cfg.planner_samples = 17;
    cfg.planner_iters = 1;
    cfg.epistemic_weight = 0.0;
    cfg.uncertainty_weight = 0.025;
    cfg.pinn_weight = 0.0;
    cfg.loop_k = 4;
    cfg.kf_q = 0.0005;
    cfg.kf_r = 0.0020;
    cfg.trust_scale = 4.0;
    const std::string& v = arm.variant;
    if (arm.mechanism == Mechanism::MlpImitation) {
        cfg.epochs = 200;
        cfg.hidden = 0;
    } else if (arm.mechanism == Mechanism::Looped) {
        cfg.epochs = 120;
        cfg.hidden = 6;
        cfg.loop_k = 4;
    } else if (v == "clipped_mlp_surrogate_lqr") {
        cfg.delta_surrogate = true;
        cfg.robust_clip = true;
        cfg.local_affine = true;
        cfg.trust_scale = 1.3;
        cfg.epochs = 260;
        cfg.lr = 0.006;
        cfg.hidden = 24;
    } else if (arm.mechanism == Mechanism::MlpSurrogate) {
        cfg.epochs = 180;
    } else if (v == "robust_clipped_mpc") {
        cfg.local_affine = true;
        cfg.robust_clip = true;
        cfg.planner_horizon = 6;
        cfg.planner_samples = 21;
    } else if (v == "robust_clipped_physics_lqr") {
        cfg.robust_clip = true;
    } else if (arm.mechanism == Mechanism::HybridResidual) {
        cfg.epochs = 120;
        if (v == "sat_aware_hybrid_lqr") {
            cfg.robust_clip = true;
            cfg.sat_aware = true;
            cfg.trust_scale = 4.0;
            cfg.sat_gain_scale = 1.0;
        } else if (v == "ablation_hybrid_residual_zero") {
            cfg.cut_residual_zero = true;
        } else if (v == "ablation_sat_no_clip") {
            cfg.sat_aware = true;
            cfg.robust_clip = true;
            cfg.cut_no_clip = true;
            cfg.trust_scale = 3.0;
        }
    } else if (arm.mechanism == Mechanism::HybridRffGpMpc) {
        cfg.robust_clip = true;
        cfg.uncertainty_weight = 0.025;
        cfg.planner_horizon = 5;
        cfg.planner_samples = 17;
        if (v == "ablation_rff_no_uncertainty") cfg.cut_uncertainty_zero = true;
    } else if (arm.mechanism == Mechanism::NeuralOdeResidual) {
        cfg.robust_clip = true;
        cfg.epochs = 120;
        if (v == "ablation_ode_euler") cfg.cut_ode_euler = true;
    } else if (arm.mechanism == Mechanism::LatentKf) {
        cfg.robust_clip = true;
        cfg.tuned_kf = true;
        cfg.kf_q = 0.0005;
        cfg.kf_r = 0.0020;
        if (v == "hybrid_kf_robust_lqr") {
            cfg.combine_residual = true;
            cfg.gated_kf = true;
            cfg.epochs = 120;
        }
        if (v == "ablation_kf_no_update") cfg.cut_kf_no_update = true;
    } else if (arm.mechanism == Mechanism::AdaptiveHybridOnline) {
        cfg.robust_clip = true;
        cfg.epochs = 120;
        cfg.adapt_gain = 0.05;
    } else if (arm.mechanism == Mechanism::Homeostatic) {
        if (v == "homeostatic_adaptive_v3_no_integral") cfg.cut_no_integral = true;
        if (v == "homeostatic_adaptive_v3_no_adapt") cfg.cut_no_adapt = true;
    }
    return cfg;
}

} // namespace cyber::frontier::p2physics3
