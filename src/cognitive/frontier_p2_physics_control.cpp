/* P2-PHY1 owned deterministic benchmark + classical physics/energy control
 * mechanisms. Private R&D module; no production wiring; no existing files
 * edited. See include/cyber/frontier_p2_physics_control.hpp and
 * tools/p2-physics-control-rnd/PREREGISTRATION.md. */

#include "cyber/frontier_p2_physics_control.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace cyber::frontier::p2physics {

namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kScale = 2.0;
constexpr double kRidge = 1e-3;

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
    const std::uint64_t h2 =
        mix64((seed + 0x94D049BB133111EBULL) ^ (stream * 0xD6E8FEB86659FD93ULL) ^
              (idx * 0xA0761D6478BD642FULL));
    const double u1 = (static_cast<double>(h1 >> 11) + 0.5) / 9007199254740992.0;
    const double u2 = static_cast<double>(h2 >> 11) / 9007199254740992.0;
    return std::sqrt(-2.0 * std::log(u1)) *
           std::cos(2.0 * kPi * u2);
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
    const double u2 = unit();
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * kPi * u2);
}

double Rng::symmetric() noexcept { return unit() * 2.0 - 1.0; }

TaskSpec make_task(int family, std::uint64_t seed, int split, int regime) {
    TaskSpec spec{};
    spec.family = family;
    spec.noise_seed = mix64(seed ^ (0x51A7ULL << (split * 4)) ^
                            (static_cast<std::uint64_t>(family + 1) * 0x9E37ULL) ^
                            (static_cast<std::uint64_t>(regime + 1) * 0x1234567ULL));
    const std::uint64_t split_salt =
        split == 0 ? 0xD00D0001ULL : 0xC0FFEE02ULL;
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
        spec.goal[0] = 1.0;
        spec.params[0] = 0.8 + 0.4 * u0;   /* m */
        spec.params[1] = 1.5 + 1.0 * u1;   /* k */
        spec.params[2] = 0.1 + 0.3 * u2;   /* c */
    } else if (family == 1) {
        spec.state_dim = 2;
        spec.dt = 0.05;
        spec.horizon = 56;
        spec.state_bound = 12.0;
        spec.goal[0] = 0.0;
        spec.params[0] = 3.2 + 1.6 * u0;   /* g/l */
        spec.params[1] = 0.08 + 0.17 * u1; /* damping */
        spec.params[2] = 1.0;              /* control gain */
    } else if (family == 2) {
        spec.state_dim = 4;
        spec.dt = 0.05;
        spec.horizon = 60;
        spec.state_bound = 3.0;
        spec.goal[0] = 1.0;
        spec.goal[1] = 0.0;
        spec.params[0] = 0.9 + 0.2 * u0;   /* m */
        spec.params[1] = 1.2 + 0.8 * u1;   /* k1 */
        spec.params[2] = 1.2 + 0.8 * u2;   /* k2 */
        spec.params[3] = 0.5 + 0.7 * u3;   /* k12 */
        spec.params[4] = 0.15 + 0.25 * u4; /* c */
    } else {
        spec.state_dim = 2;
        spec.dt = 0.1;
        spec.horizon = 48;
        spec.state_bound = 5.0;
        spec.goal[0] = 1.0;
        spec.goal[1] = 0.4;
        spec.params[0] = 0.15 + 0.20 * u0; /* a */
        spec.params[1] = 0.20 + 0.30 * u1; /* b */
        spec.params[2] = 0.10 + 0.20 * u2; /* d */
    }
    spec.u_max = 2.5;
    spec.obs_noise_std = 0.0;
    spec.proc_noise_std = 0.0;
    spec.partial = 0;
    if (regime == 0) {
        /* clean in-distribution */
    } else if (regime == 1) {
        spec.horizon += 8;
        if (family == 3) {
            spec.obs_noise_std = 0.04;
            spec.proc_noise_std = 0.01;
        } else {
            spec.partial = 1;
            spec.obs_noise_std = 0.03;
            spec.proc_noise_std = 0.01;
        }
    } else {
        spec.horizon += 20;
        spec.obs_noise_std = 0.02;
        spec.proc_noise_std = 0.01;
        if (family == 0) {
            spec.params[1] *= 1.8;
            spec.params[2] *= 0.5;
            spec.params[0] *= 0.8;
        } else if (family == 1) {
            spec.params[0] *= 1.4;
            spec.params[1] *= 0.5;
        } else if (family == 2) {
            spec.params[3] *= 1.8;
            spec.params[1] *= 1.5;
            spec.params[2] *= 1.5;
            spec.params[4] *= 1.5;
        } else {
            spec.params[0] *= 0.6;
            spec.params[1] *= 1.7;
            spec.params[2] *= 1.6;
        }
    }
    return spec;
}

void sample_initial_state(const TaskSpec& spec, std::uint64_t seed, double* x) {
    for (int i = 0; i < kMaxDim; ++i) x[i] = 0.0;
    Rng rng(mix64(spec.noise_seed ^ seed ^ 0x1A2B3C4D5E6F7788ULL));
    if (spec.family == 0) {
        x[0] = -0.7 + 1.4 * rng.unit();
        x[1] = -0.4 + 0.8 * rng.unit();
    } else if (spec.family == 1) {
        const double th = wrap_angle(kPi + (-2.2 + 4.4 * rng.unit()));
        x[0] = th;
        x[1] = -0.5 + 1.0 * rng.unit();
    } else if (spec.family == 2) {
        for (int i = 0; i < 4; ++i) {
            const double span = (i % 2 == 0) ? 1.0 : 0.6;
            x[i] = -0.5 * span + span * rng.unit();
        }
    } else {
        x[0] = -0.3 + 0.6 * rng.unit();
        x[1] = -0.2 + 0.4 * rng.unit();
    }
}

void system_step(const TaskSpec& spec, const double* x, double u, int step,
                 double* x_next) {
    for (int i = 0; i < kMaxDim; ++i) x_next[i] = 0.0;
    const double dt = spec.dt;
    if (spec.family == 0) {
        const double m = spec.params[0];
        const double k = spec.params[1];
        const double c = spec.params[2];
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (-(k / m) * x[0] - (c / m) * x[1] +
                                 (1.0 / m) * u);
    } else if (spec.family == 1) {
        const double gl = spec.params[0];
        const double damp = spec.params[1];
        const double gain = spec.params[2];
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (gl * std::sin(x[0]) - damp * x[1] + gain * u);
    } else if (spec.family == 2) {
        const double m = spec.params[0];
        const double k1 = spec.params[1];
        const double k2 = spec.params[2];
        const double k12 = spec.params[3];
        const double c = spec.params[4];
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (-((k1 + k12) / m) * x[0] +
                                 (k12 / m) * x[2] - (c / m) * x[1] +
                                 (1.0 / m) * u);
        x_next[2] = x[2] + dt * x[3];
        x_next[3] = x[3] + dt * ((k12 / m) * x[0] -
                                 ((k2 + k12) / m) * x[2] - (c / m) * x[3]);
    } else {
        const double a = spec.params[0];
        const double b = spec.params[1];
        const double d = spec.params[2];
        x_next[0] = x[0] + dt * (-a * x[0] - b * (x[0] - x[1]) + u);
        x_next[1] = x[1] + dt * (b * (x[0] - x[1]) - d * x[1]);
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

void encode_feature(const TaskSpec& spec, const double* x, int step,
                    ObsState& obs, double* feat) {
    for (int i = 0; i < kMaxDim; ++i) feat[i] = 0.0;
    const int dim = spec.state_dim;
    if (spec.partial == 0 || spec.family == 3) {
        for (int i = 0; i < dim; ++i) {
            double v = x[i];
            if (spec.obs_noise_std > 0.0) {
                v += spec.obs_noise_std *
                     hash_normal(spec.noise_seed, 0x4F425356ULL,
                                 static_cast<std::uint64_t>(step) * 8ULL +
                                     static_cast<std::uint64_t>(i));
            }
            feat[i] = v;
        }
        return;
    }
    /* Partial mechanical observation: positions observed with noise, velocity
     * from finite difference of observed positions. */
    const int npos = (spec.family == 2) ? 2 : 1;
    const int pos_idx[2] = {0, 2};
    for (int p = 0; p < npos; ++p) {
        const int idx = pos_idx[p];
        double y = x[idx];
        if (spec.obs_noise_std > 0.0) {
            y += spec.obs_noise_std *
                 hash_normal(spec.noise_seed, 0x504F534FULL,
                             static_cast<std::uint64_t>(step) * 8ULL +
                                 static_cast<std::uint64_t>(p));
        }
        feat[idx] = y;
        double vest = 0.0;
        if (obs.has_prev) {
            vest = (y - obs.prev_pos[p]) / spec.dt;
            vest = clampd(vest, -8.0, 8.0);
        }
        feat[idx + 1] = vest;
        obs.prev_pos[p] = y;
    }
    obs.has_prev = true;
}

double stage_cost(const TaskSpec& spec, const double* x, double u) {
    const double uc = u * u;
    if (spec.family == 0) {
        return sq(x[0] - spec.goal[0]) + 0.1 * sq(x[1]) + 0.02 * uc;
    }
    if (spec.family == 1) {
        const double th = wrap_angle(x[0]);
        return sq(th) + 0.05 * sq(x[1]) + 0.02 * uc;
    }
    if (spec.family == 2) {
        return sq(x[0] - spec.goal[0]) + sq(x[2] - spec.goal[1]) +
               0.1 * (sq(x[1]) + sq(x[3])) + 0.02 * uc;
    }
    return sq(x[0] - spec.goal[0]) + 0.25 * sq(x[1] - spec.goal[1]) +
           0.02 * uc;
}

double primary_error(const TaskSpec& spec, const double* x) {
    if (spec.family == 0) return std::abs(x[0] - spec.goal[0]);
    if (spec.family == 1) return std::abs(wrap_angle(x[0]));
    if (spec.family == 2) {
        return std::abs(x[0] - spec.goal[0]) +
               std::abs(x[2] - spec.goal[1]);
    }
    return std::abs(x[0] - spec.goal[0]);
}

bool constraint_violated(const TaskSpec& spec, const double* x) {
    for (int i = 0; i < kMaxDim; ++i) {
        if (!std::isfinite(x[i])) return true;
    }
    if (spec.family == 1) {
        return std::abs(x[1]) > spec.state_bound;
    }
    for (int i = 0; i < spec.state_dim; ++i) {
        if (std::abs(x[i]) > spec.state_bound) return true;
    }
    return false;
}

double system_energy(const TaskSpec& spec, const double* x) {
    if (spec.family == 0) {
        return 0.5 * sq(x[1]) + 0.5 * (spec.params[1] / spec.params[0]) * sq(x[0]);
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
    return 0.5 * (sq(x[0]) + sq(x[1]));
}

/* ------------------------------------------------------------------------- */
/* Linear algebra helpers                                                    */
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
        b[r] = s / A[r * n + r];
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Physics-structured model identification / prediction                      */
/* ------------------------------------------------------------------------- */

PhysicsParams fit_physics_parameters(const Dataset& data, int family,
                                     double dt) {
    PhysicsParams p{};
    p.family = family;
    p.dim = data.dim;
    p.dt = dt;
    p.valid = false;
    const int n = data.n;
    if (n <= 1 || data.dim <= 0) return p;
    const int expected_dim = (family == 2) ? 4 : 2;
    if (data.dim != expected_dim) return p;
    auto fit = [&](const std::vector<double>& target,
                   const std::vector<std::array<double, 4>>& X, int nf,
                   double ridge, double* out) -> bool {
        double M[16]{};
        double rhs[4]{};
        for (int i = 0; i < n; ++i) {
            for (int a = 0; a < nf; ++a) {
                rhs[a] += X[static_cast<std::size_t>(i)][static_cast<std::size_t>(a)] *
                          target[static_cast<std::size_t>(i)];
                for (int b = 0; b < nf; ++b) {
                    M[a * nf + b] +=
                        X[static_cast<std::size_t>(i)][static_cast<std::size_t>(a)] *
                        X[static_cast<std::size_t>(i)][static_cast<std::size_t>(b)];
                }
            }
        }
        for (int a = 0; a < nf; ++a) M[a * nf + a] += ridge;
        double bcopy[4]{};
        for (int a = 0; a < nf; ++a) bcopy[a] = rhs[a];
        if (!solve_linear(M, bcopy, nf)) return false;
        for (int a = 0; a < nf; ++a) out[a] = bcopy[a];
        return true;
    };

    if (family == 0) {
        std::vector<double> y(static_cast<std::size_t>(n));
        std::vector<std::array<double, 4>> X(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * data.dim;
            const double q = data.feat[o];
            const double v = data.feat[o + 1];
            const double vn = data.next_feat[o + 1];
            y[static_cast<std::size_t>(i)] = (vn - v) / dt;
            X[static_cast<std::size_t>(i)] = {q, v, data.action[static_cast<std::size_t>(i)], 0.0};
        }
        double coef[4]{};
        if (!fit(y, X, 3, kRidge, coef)) return p;
        if (!std::isfinite(coef[0]) || !std::isfinite(coef[1]) ||
            !std::isfinite(coef[2]) || std::abs(coef[2]) < 1e-6)
            return p;
        p.c[0] = coef[0];
        p.c[1] = coef[1];
        p.c[2] = coef[2];
    } else if (family == 1) {
        std::vector<double> y(static_cast<std::size_t>(n));
        std::vector<std::array<double, 4>> X(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * data.dim;
            const double th = data.feat[o];
            const double w = data.feat[o + 1];
            const double wn = data.next_feat[o + 1];
            y[static_cast<std::size_t>(i)] = (wn - w) / dt;
            X[static_cast<std::size_t>(i)] = {std::sin(th), w,
                                              data.action[static_cast<std::size_t>(i)], 0.0};
        }
        double coef[4]{};
        if (!fit(y, X, 3, kRidge, coef)) return p;
        if (!std::isfinite(coef[0]) || !std::isfinite(coef[1]) ||
            !std::isfinite(coef[2]) || std::abs(coef[2]) < 1e-6)
            return p;
        p.c[0] = coef[0];
        p.c[1] = -coef[1];
        p.c[2] = coef[2];
    } else if (family == 2) {
        std::vector<double> y1(static_cast<std::size_t>(n));
        std::vector<double> y2(static_cast<std::size_t>(n));
        std::vector<std::array<double, 4>> X1(static_cast<std::size_t>(n));
        std::vector<std::array<double, 4>> X2(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * data.dim;
            const double q1 = data.feat[o];
            const double v1 = data.feat[o + 1];
            const double q2 = data.feat[o + 2];
            const double v2 = data.feat[o + 3];
            y1[static_cast<std::size_t>(i)] = (data.next_feat[o + 1] - v1) / dt;
            y2[static_cast<std::size_t>(i)] = (data.next_feat[o + 3] - v2) / dt;
            X1[static_cast<std::size_t>(i)] = {q1, q2, v1, data.action[static_cast<std::size_t>(i)]};
            X2[static_cast<std::size_t>(i)] = {q1, q2, v2, 0.0};
        }
        double c1[4]{};
        double c2[4]{};
        if (!fit(y1, X1, 4, kRidge, c1)) return p;
        if (!fit(y2, X2, 3, kRidge, c2)) return p;
        for (int i = 0; i < 4; ++i) p.c[i] = c1[i];
        for (int i = 0; i < 3; ++i) p.c[4 + i] = c2[i];
        if (std::abs(p.c[3]) < 1e-6) return p;
    } else {
        std::vector<double> y1(static_cast<std::size_t>(n));
        std::vector<double> y2(static_cast<std::size_t>(n));
        std::vector<std::array<double, 4>> X1(static_cast<std::size_t>(n));
        std::vector<std::array<double, 4>> X2(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * data.dim;
            const double t1 = data.feat[o];
            const double t2 = data.feat[o + 1];
            y1[static_cast<std::size_t>(i)] = (data.next_feat[o] - t1) / dt;
            y2[static_cast<std::size_t>(i)] = (data.next_feat[o + 1] - t2) / dt;
            X1[static_cast<std::size_t>(i)] = {t1, t2, data.action[static_cast<std::size_t>(i)], 1.0};
            X2[static_cast<std::size_t>(i)] = {t1, t2, 1.0, 0.0};
        }
        double c1[4]{};
        double c2[4]{};
        if (!fit(y1, X1, 4, kRidge, c1)) return p;
        if (!fit(y2, X2, 3, kRidge, c2)) return p;
        for (int i = 0; i < 4; ++i) p.c[i] = c1[i];
        for (int i = 0; i < 3; ++i) p.c[4 + i] = c2[i];
    }
    p.valid = true;
    return p;
}

void physics_predict(const PhysicsParams& p, const double* x, double u,
                     double* x_next) {
    for (int i = 0; i < kMaxDim; ++i) x_next[i] = 0.0;
    if (!p.valid) {
        for (int i = 0; i < p.dim; ++i) x_next[i] = x[i];
        return;
    }
    const double dt = p.dt;
    if (p.family == 0) {
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (p.c[0] * x[0] + p.c[1] * x[1] + p.c[2] * u);
    } else if (p.family == 1) {
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (p.c[0] * std::sin(x[0]) - p.c[1] * x[1] +
                                 p.c[2] * u);
    } else if (p.family == 2) {
        x_next[0] = x[0] + dt * x[1];
        x_next[1] = x[1] + dt * (p.c[0] * x[0] + p.c[1] * x[2] +
                                 p.c[2] * x[1] + p.c[3] * u);
        x_next[2] = x[2] + dt * x[3];
        x_next[3] = x[3] + dt * (p.c[4] * x[0] + p.c[5] * x[2] +
                                 p.c[6] * x[3]);
    } else {
        x_next[0] = x[0] + dt * (p.c[0] * x[0] + p.c[1] * x[1] +
                                 p.c[2] * u + p.c[3]);
        x_next[1] = x[1] + dt * (p.c[4] * x[0] + p.c[5] * x[1] + p.c[6]);
    }
}

namespace {

/* ------------------------------------------------------------------------- */
/* Generic affine model (ridge regression)                                   */
/* ------------------------------------------------------------------------- */

struct AffineModel {
    int dim{0};
    double A[kMaxDim][kMaxDim]{};
    double B[kMaxDim]{};
    double c[kMaxDim]{};
    bool valid{false};
};

AffineModel fit_affine_model(const Dataset& data, std::uint64_t subset_salt,
                             double frac, double ridge) {
    AffineModel m{};
    m.dim = data.dim;
    const int d = data.dim;
    const int p = d + 2;
    if (d <= 0 || d > kMaxDim || data.n <= p) return m;
    double M[(kMaxDim + 2) * (kMaxDim + 2)]{};
    double rhs[(kMaxDim + 2) * kMaxDim]{};
    int used = 0;
    for (int i = 0; i < data.n; ++i) {
        if (subset_salt != 0) {
            const std::uint64_t h =
                mix64(static_cast<std::uint64_t>(i) ^ subset_salt);
            if (static_cast<double>(h % 1000ULL) >= frac * 1000.0) continue;
        }
        used++;
        const std::size_t o = static_cast<std::size_t>(i) * d;
        double z[kMaxDim + 2]{};
        for (int j = 0; j < d; ++j) z[j] = data.feat[o + static_cast<std::size_t>(j)];
        z[d] = data.action[static_cast<std::size_t>(i)];
        z[d + 1] = 1.0;
        for (int a = 0; a < p; ++a) {
            for (int r = 0; r < d; ++r) {
                rhs[a * kMaxDim + r] +=
                    z[a] * data.next_feat[o + static_cast<std::size_t>(r)];
            }
            for (int b = 0; b < p; ++b)
                M[a * (kMaxDim + 2) + b] += z[a] * z[b];
        }
    }
    if (used <= p) return m;
    for (int a = 0; a < p; ++a) M[a * (kMaxDim + 2) + a] += ridge;
    for (int r = 0; r < d; ++r) {
        double Mcopy[(kMaxDim + 2) * (kMaxDim + 2)]{};
        for (int a = 0; a < p; ++a)
            for (int b = 0; b < p; ++b)
                Mcopy[a * p + b] = M[a * (kMaxDim + 2) + b];
        double bvec[kMaxDim + 2]{};
        for (int a = 0; a < p; ++a) bvec[a] = rhs[a * kMaxDim + r];
        if (!solve_linear(Mcopy, bvec, p)) return AffineModel{};
        for (int j = 0; j < d; ++j) m.A[r][j] = bvec[j];
        m.B[r] = bvec[d];
        m.c[r] = bvec[d + 1];
    }
    m.valid = true;
    return m;
}

void affine_predict(const AffineModel& m, const double* x, double u,
                    double* x_next) {
    for (int i = 0; i < kMaxDim; ++i) x_next[i] = 0.0;
    if (!m.valid) {
        for (int i = 0; i < m.dim; ++i) x_next[i] = x[i];
        return;
    }
    for (int r = 0; r < m.dim; ++r) {
        double s = m.B[r] * u + m.c[r];
        for (int cidx = 0; cidx < m.dim; ++cidx) s += m.A[r][cidx] * x[cidx];
        x_next[r] = s;
    }
}

/* ------------------------------------------------------------------------- */
/* LQR / physics controller helpers                                          */
/* ------------------------------------------------------------------------- */

bool solve_lqr(const double A[kMaxDim][kMaxDim], const double B[kMaxDim],
               const double Q[kMaxDim], double R, int dim, double K[kMaxDim]) {
    double P[kMaxDim][kMaxDim]{};
    for (int i = 0; i < dim; ++i) P[i][i] = Q[i];
    for (int iter = 0; iter < 600; ++iter) {
        double PB[kMaxDim]{};
        for (int i = 0; i < dim; ++i) {
            double s = 0.0;
            for (int j = 0; j < dim; ++j) s += P[i][j] * B[j];
            PB[i] = s;
        }
        double denom = R;
        for (int i = 0; i < dim; ++i) denom += B[i] * PB[i];
        if (denom < 1e-12 || !std::isfinite(denom)) return false;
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
        double Pn[kMaxDim][kMaxDim]{};
        double maxdiff = 0.0;
        for (int i = 0; i < dim; ++i) {
            for (int j = 0; j < dim; ++j) {
                double APa = 0.0;
                for (int r = 0; r < dim; ++r)
                    for (int s = 0; s < dim; ++s)
                        APa += A[r][i] * P[r][s] * A[s][j];
                Pn[i][j] = Q[i] * (i == j ? 1.0 : 0.0) + APa -
                           AtPB[i] * BtPA[j] / denom;
            }
        }
        for (int i = 0; i < dim; ++i)
            for (int j = 0; j < dim; ++j) {
                if (!std::isfinite(Pn[i][j])) return false;
                const double diff = std::abs(Pn[i][j] - P[i][j]);
                if (diff > maxdiff) maxdiff = diff;
                P[i][j] = Pn[i][j];
            }
        if (maxdiff < 1e-10) break;
    }
    double PB[kMaxDim]{};
    for (int i = 0; i < dim; ++i) {
        double s = 0.0;
        for (int j = 0; j < dim; ++j) s += P[i][j] * B[j];
        PB[i] = s;
    }
    double denom = R;
    for (int i = 0; i < dim; ++i) denom += B[i] * PB[i];
    if (denom < 1e-12 || !std::isfinite(denom)) return false;
    for (int j = 0; j < dim; ++j) {
        double s = 0.0;
        for (int i = 0; i < dim; ++i) s += PB[i] * A[i][j];
        K[j] = s / denom;
        if (!std::isfinite(K[j])) return false;
    }
    return true;
}

void stage_Q(const TaskSpec& spec, double Q[kMaxDim]) {
    for (int i = 0; i < kMaxDim; ++i) Q[i] = 0.0;
    if (spec.family == 0) {
        Q[0] = 1.0;
        Q[1] = 0.1;
    } else if (spec.family == 1) {
        Q[0] = 1.0;
        Q[1] = 0.05;
    } else if (spec.family == 2) {
        Q[0] = 1.0;
        Q[1] = 0.1;
        Q[2] = 1.0;
        Q[3] = 0.1;
    } else {
        Q[0] = 1.0;
        Q[1] = 0.25;
    }
}

void build_physics_discrete(const PhysicsParams& p, const TaskSpec& spec,
                            double A[kMaxDim][kMaxDim], double B[kMaxDim],
                            double cvec[kMaxDim], int& dim) {
    for (int i = 0; i < kMaxDim; ++i) {
        B[i] = 0.0;
        cvec[i] = 0.0;
        for (int j = 0; j < kMaxDim; ++j) A[i][j] = 0.0;
    }
    dim = (spec.family == 2) ? 4 : 2;
    const double dt = p.dt;
    if (!p.valid) {
        for (int i = 0; i < dim; ++i) A[i][i] = 1.0;
        return;
    }
    if (spec.family == 0) {
        A[0][0] = 1.0;
        A[0][1] = dt;
        A[1][0] = dt * p.c[0];
        A[1][1] = 1.0 + dt * p.c[1];
        B[1] = dt * p.c[2];
    } else if (spec.family == 1) {
        /* linearization at upright theta=0 */
        A[0][0] = 1.0;
        A[0][1] = dt;
        A[1][0] = dt * p.c[0];
        A[1][1] = 1.0 - dt * p.c[1];
        B[1] = dt * p.c[2];
    } else if (spec.family == 2) {
        A[0][0] = 1.0;
        A[0][1] = dt;
        A[1][0] = dt * p.c[0];
        A[1][1] = 1.0 + dt * p.c[2];
        A[1][2] = dt * p.c[1];
        B[1] = dt * p.c[3];
        A[2][2] = 1.0;
        A[2][3] = dt;
        A[3][0] = dt * p.c[4];
        A[3][2] = dt * p.c[5];
        A[3][3] = 1.0 + dt * p.c[6];
    } else {
        A[0][0] = 1.0 + dt * p.c[0];
        A[0][1] = dt * p.c[1];
        B[0] = dt * p.c[2];
        cvec[0] = dt * p.c[3];
        A[1][0] = dt * p.c[4];
        A[1][1] = 1.0 + dt * p.c[5];
        cvec[1] = dt * p.c[6];
    }
}

struct PhysicsControlCache {
    PhysicsParams p;
    bool has_lqr{false};
    double K[kMaxDim]{};
    double u_ff{0.0};
    bool pd_variant{false};
    bool cut_zero{false};
};

void build_physics_control_cache(const PhysicsParams& p, const TaskSpec& goal_spec,
                                 bool pd_variant, bool cut_zero,
                                 PhysicsControlCache& out) {
    out = PhysicsControlCache{};
    out.p = p;
    out.pd_variant = pd_variant;
    out.cut_zero = cut_zero;
    if (cut_zero || !p.valid) return;
    if (p.family == 1) {
        /* LQR around upright for local stabilization. */
        double A[kMaxDim][kMaxDim]{};
        double B[kMaxDim]{};
        double cvec[kMaxDim]{};
        int dim = 2;
        build_physics_discrete(p, goal_spec, A, B, cvec, dim);
        double Q[kMaxDim]{};
        stage_Q(goal_spec, Q);
        double K[kMaxDim]{};
        out.has_lqr = solve_lqr(A, B, Q, 0.02, 2, K);
        for (int i = 0; i < 2; ++i) out.K[i] = K[i];
        return;
    }
    double A[kMaxDim][kMaxDim]{};
    double B[kMaxDim]{};
    double cvec[kMaxDim]{};
    int dim = 0;
    build_physics_discrete(p, goal_spec, A, B, cvec, dim);
    const double goal[kMaxDim] = {goal_spec.goal[0], goal_spec.goal[1],
                                  goal_spec.goal[2], goal_spec.goal[3]};
    /* Feedforward u_ff minimizing ||goal - (A goal + B u + c)||^2. */
    double bb = 0.0;
    double br = 0.0;
    for (int i = 0; i < dim; ++i) {
        double ag = cvec[i];
        for (int j = 0; j < dim; ++j) ag += A[i][j] * goal[j];
        const double r = goal[i] - ag;
        bb += B[i] * B[i];
        br += B[i] * r;
    }
    out.u_ff = (bb > 1e-12) ? br / bb : 0.0;
    double Q[kMaxDim]{};
    stage_Q(goal_spec, Q);
    double K[kMaxDim]{};
    out.has_lqr = solve_lqr(A, B, Q, 0.02, dim, K);
    for (int i = 0; i < dim; ++i) out.K[i] = K[i];
}

double physics_control(const PhysicsControlCache& ctl, const TaskSpec& spec,
                       const double* x) {
    if (ctl.cut_zero || !ctl.p.valid) return 0.0;
    const double u_max = spec.u_max;
    const PhysicsParams& p = ctl.p;
    if (p.family == 1) {
        const double th = wrap_angle(x[0]);
        const double w = x[1];
        const double gl = p.c[0];
        const double gain = p.c[2];
        double u = 0.0;
        if (!ctl.pd_variant && ctl.has_lqr && std::abs(th) < 0.55 &&
            std::abs(w) < 1.6) {
            u = -(ctl.K[0] * th + ctl.K[1] * w);
        } else {
            const double H = 0.5 * sq(w) + gl * (std::cos(th) - 1.0);
            const double g = (std::abs(gain) > 1e-3)
                                 ? gain
                                 : (gain >= 0.0 ? 1e-3 : -1e-3);
            u = (0.8 * (0.0 - H) * std::tanh(w / 0.09) - 0.12 * w +
                 0.12 * std::cos(th)) /
                g;
            if (!ctl.pd_variant && ctl.has_lqr && std::abs(th) < 0.9 &&
                std::abs(w) < 2.5) {
                const double ulqr = -(ctl.K[0] * th + ctl.K[1] * w);
                const double bl = std::exp(-(th * th + w * w) / 0.3);
                u = (1.0 - bl) * u + bl * ulqr;
            }
        }
        return clampd(u, -u_max, u_max);
    }
    if (!ctl.has_lqr) return 0.0;
    double u = ctl.u_ff;
    for (int i = 0; i < spec.state_dim; ++i)
        u -= ctl.K[i] * (x[i] - spec.goal[i]);
    if (ctl.pd_variant && spec.family == 0) {
        const double k_est = -p.c[0] / p.c[2];
        const double c_est = -p.c[1] / p.c[2];
        u = k_est * spec.goal[0] + 0.8 * k_est * (spec.goal[0] - x[0]) -
            c_est * x[1];
    }
    return clampd(u, -u_max, u_max);
}

/* ------------------------------------------------------------------------- */
/* Fixed random features + energy-based (EP) policy                          */
/* ------------------------------------------------------------------------- */

constexpr int kEpFeat = 6;
constexpr int kEpHidden = 6;

void ep_features(const std::array<double, kEpFeat * kEpFeat>& Wfeat,
                 const std::array<double, kEpFeat>& bfeat, int dim,
                 const double* x_norm, double* phi) {
    for (int f = 0; f < kEpFeat; ++f) {
        double s = bfeat[static_cast<std::size_t>(f)];
        for (int j = 0; j < dim; ++j) {
            s += Wfeat[static_cast<std::size_t>(f * kEpFeat + j)] * x_norm[j];
        }
        phi[f] = std::tanh(s);
    }
}

/* ------------------------------------------------------------------------- */
/* Generic Adam optimizer over flat parameter vectors                        */
/* ------------------------------------------------------------------------- */

struct Adam {
    std::vector<double> m;
    std::vector<double> v;
    int t{0};
    void init(std::size_t n) {
        m.assign(n, 0.0);
        v.assign(n, 0.0);
        t = 0;
    }
    void step(std::vector<double>& w, const std::vector<double>& g,
              double lr) {
        std::vector<double> h(w.size(), 0.0);
        step_with_h(w, g, lr, h);
    }
    void step_with_h(std::vector<double>& w, const std::vector<double>& g,
                     double lr, std::vector<double>& h) {
        (void)h;
        ++t;
        const double b1 = 0.9;
        const double b2 = 0.999;
        const double eps = 1e-8;
        const double bc1 = 1.0 - std::pow(b1, static_cast<double>(t));
        const double bc2 = 1.0 - std::pow(b2, static_cast<double>(t));
        for (std::size_t i = 0; i < w.size(); ++i) {
            const double gi = std::isfinite(g[i]) ? g[i] : 0.0;
            m[i] = b1 * m[i] + (1.0 - b1) * gi;
            v[i] = b2 * v[i] + (1.0 - b2) * gi * gi;
            const double mh = m[i] / bc1;
            const double vh = v[i] / bc2;
            w[i] -= lr * mh / (std::sqrt(vh) + eps);
        }
    }
};

/* ------------------------------------------------------------------------- */
/* Plain MLP policy (imitation)                                              */
/* ------------------------------------------------------------------------- */

int mlp_policy_hidden(int dim) { return dim == 4 ? 9 : 12; }

int mlp_policy_params(int dim, int hidden) { return hidden * (dim + 2) + 1; }

double mlp_policy_forward(const std::vector<double>& w, int dim, int hidden,
                          const double* x_norm,
                          std::vector<double>* grad_w = nullptr,
                          double target = 0.0, double* loss_out = nullptr) {
    const int off_b1 = hidden * dim;
    const int off_w2 = off_b1 + hidden;
    const int off_b2 = off_w2 + hidden;
    std::vector<double> z(static_cast<std::size_t>(hidden));
    std::vector<double> h(static_cast<std::size_t>(hidden));
    for (int k = 0; k < hidden; ++k) {
        double s = w[static_cast<std::size_t>(off_b1 + k)];
        for (int j = 0; j < dim; ++j)
            s += w[static_cast<std::size_t>(k * dim + j)] * x_norm[j];
        z[static_cast<std::size_t>(k)] = s;
        h[static_cast<std::size_t>(k)] = std::tanh(s);
    }
    double out = w[static_cast<std::size_t>(off_b2)];
    for (int k = 0; k < hidden; ++k)
        out += w[static_cast<std::size_t>(off_w2 + k)] * h[static_cast<std::size_t>(k)];
    const double p = std::tanh(out);
    if (loss_out) *loss_out = 0.5 * sq(p - target);
    if (grad_w) {
        const double dout = (p - target) * (1.0 - p * p);
        grad_w->assign(w.size(), 0.0);
        (*grad_w)[static_cast<std::size_t>(off_b2)] += dout;
        for (int k = 0; k < hidden; ++k) {
            (*grad_w)[static_cast<std::size_t>(off_w2 + k)] +=
                dout * h[static_cast<std::size_t>(k)];
        }
        for (int k = 0; k < hidden; ++k) {
            const double dz = dout * w[static_cast<std::size_t>(off_w2 + k)] *
                              (1.0 - h[static_cast<std::size_t>(k)] * h[static_cast<std::size_t>(k)]);
            (*grad_w)[static_cast<std::size_t>(off_b1 + k)] += dz;
            for (int j = 0; j < dim; ++j)
                (*grad_w)[static_cast<std::size_t>(k * dim + j)] += dz * x_norm[j];
        }
    }
    return p;
}

/* ------------------------------------------------------------------------- */
/* Looped shared-weight policy (BPTT)                                        */
/* ------------------------------------------------------------------------- */

int looped_params(int dim, int hidden) {
    return hidden * dim + hidden * hidden + hidden + hidden + 1;
}

double looped_forward(const std::vector<double>& w, int dim, int hidden, int K,
                      const double* x_norm, std::vector<double>* grad_w_ptr,
                      double target, double* loss_out) {
    const int off_wh = hidden * dim;
    const int off_bh = off_wh + hidden * hidden;
    const int off_wo = off_bh + hidden;
    const int off_bo = off_wo + hidden;
    std::vector<std::vector<double>> hs(static_cast<std::size_t>(K + 1),
                                        std::vector<double>(static_cast<std::size_t>(hidden), 0.0));
    std::vector<std::vector<double>> zs(static_cast<std::size_t>(K),
                                        std::vector<double>(static_cast<std::size_t>(hidden), 0.0));
    for (int k = 0; k < K; ++k) {
        for (int i = 0; i < hidden; ++i) {
            double s = w[static_cast<std::size_t>(off_bh + i)];
            for (int j = 0; j < dim; ++j)
                s += w[static_cast<std::size_t>(i * dim + j)] * x_norm[j];
            for (int j = 0; j < hidden; ++j)
                s += w[static_cast<std::size_t>(off_wh + i * hidden + j)] *
                     hs[static_cast<std::size_t>(k)][static_cast<std::size_t>(j)];
            zs[static_cast<std::size_t>(k)][static_cast<std::size_t>(i)] = s;
            hs[static_cast<std::size_t>(k + 1)][static_cast<std::size_t>(i)] =
                std::tanh(s);
        }
    }
    double out = w[static_cast<std::size_t>(off_bo)];
    for (int i = 0; i < hidden; ++i)
        out += w[static_cast<std::size_t>(off_wo + i)] *
               hs[static_cast<std::size_t>(K)][static_cast<std::size_t>(i)];
    const double p = std::tanh(out);
    if (loss_out) *loss_out = 0.5 * sq(p - target);
    if (grad_w_ptr) {
        std::vector<double>& g = *grad_w_ptr;
        if (static_cast<int>(g.size()) != static_cast<int>(w.size()))
            g.assign(w.size(), 0.0);
        const double dout = (p - target) * (1.0 - p * p);
        g[static_cast<std::size_t>(off_bo)] += dout;
        for (int i = 0; i < hidden; ++i)
            g[static_cast<std::size_t>(off_wo + i)] +=
                dout * hs[static_cast<std::size_t>(K)][static_cast<std::size_t>(i)];
        std::vector<double> dh_next(static_cast<std::size_t>(hidden), 0.0);
        for (int i = 0; i < hidden; ++i)
            dh_next[static_cast<std::size_t>(i)] =
                dout * w[static_cast<std::size_t>(off_wo + i)];
        for (int k = K - 1; k >= 0; --k) {
            std::vector<double> dz(static_cast<std::size_t>(hidden), 0.0);
            for (int i = 0; i < hidden; ++i) {
                const double h = hs[static_cast<std::size_t>(k + 1)][static_cast<std::size_t>(i)];
                const double dhi = dh_next[static_cast<std::size_t>(i)];
                dz[static_cast<std::size_t>(i)] = dhi * (1.0 - h * h);
                g[static_cast<std::size_t>(off_bh + i)] += dz[static_cast<std::size_t>(i)];
                for (int j = 0; j < dim; ++j)
                    g[static_cast<std::size_t>(i * dim + j)] +=
                        dz[static_cast<std::size_t>(i)] * x_norm[j];
                for (int j = 0; j < hidden; ++j)
                    g[static_cast<std::size_t>(off_wh + i * hidden + j)] +=
                        dz[static_cast<std::size_t>(i)] *
                        hs[static_cast<std::size_t>(k)][static_cast<std::size_t>(j)];
            }
            std::vector<double> dh_prev(static_cast<std::size_t>(hidden), 0.0);
            for (int j = 0; j < hidden; ++j) {
                double s = 0.0;
                for (int i = 0; i < hidden; ++i)
                    s += dz[static_cast<std::size_t>(i)] *
                         w[static_cast<std::size_t>(off_wh + i * hidden + j)];
                dh_prev[static_cast<std::size_t>(j)] = s;
            }
            dh_next.swap(dh_prev);
        }
    }
    return p;
}

double looped_action(const std::vector<double>& w, int dim, int hidden, int K,
                     const double* x_norm) {
    const int off_wh = hidden * dim;
    const int off_bh = off_wh + hidden * hidden;
    const int off_wo = off_bh + hidden;
    const int off_bo = off_wo + hidden;
    std::vector<double> h(static_cast<std::size_t>(hidden), 0.0);
    std::vector<double> hn(static_cast<std::size_t>(hidden), 0.0);
    for (int k = 0; k < K; ++k) {
        for (int i = 0; i < hidden; ++i) {
            double s = w[static_cast<std::size_t>(off_bh + i)];
            for (int j = 0; j < dim; ++j)
                s += w[static_cast<std::size_t>(i * dim + j)] * x_norm[j];
            for (int j = 0; j < hidden; ++j)
                s += w[static_cast<std::size_t>(off_wh + i * hidden + j)] *
                     h[static_cast<std::size_t>(j)];
            hn[static_cast<std::size_t>(i)] = std::tanh(s);
        }
        h = hn;
    }
    double out = w[static_cast<std::size_t>(off_bo)];
    for (int i = 0; i < hidden; ++i)
        out += w[static_cast<std::size_t>(off_wo + i)] * h[static_cast<std::size_t>(i)];
    return std::isfinite(out) ? std::tanh(out) : 0.0;
}

/* ------------------------------------------------------------------------- */
/* Equilibrium-propagation energy model                                      */
/* ------------------------------------------------------------------------- */

int ep_params() { return kEpFeat * kEpHidden + kEpHidden + kEpHidden + 1; }

double ep_forward(const std::vector<double>& w,
                  const std::array<double, kEpFeat * kEpFeat>& Wfeat,
                  const std::array<double, kEpFeat>& bfeat, int dim,
                  const double* x_norm, double* a_f_out = nullptr) {
    const int off_bh = kEpFeat * kEpHidden;
    const int off_wa = off_bh + kEpHidden;
    const int off_ba = off_wa + kEpHidden;
    double phi[kEpFeat];
    ep_features(Wfeat, bfeat, dim, x_norm, phi);
    double v[kEpHidden];
    for (int i = 0; i < kEpHidden; ++i) {
        double s = w[static_cast<std::size_t>(off_bh + i)];
        for (int f = 0; f < kEpFeat; ++f)
            s += w[static_cast<std::size_t>(i * kEpFeat + f)] * phi[f];
        v[i] = s;
    }
    double wv = 0.0, wa2 = 0.0;
    for (int i = 0; i < kEpHidden; ++i) {
        const double wi = w[static_cast<std::size_t>(off_wa + i)];
        wv += wi * v[i];
        wa2 += wi * wi;
    }
    double denom = 1.0 - wa2;
    if (denom < 0.05) denom = 0.05;
    const double a_f = (wv + w[static_cast<std::size_t>(off_ba)]) / denom;
    if (a_f_out) *a_f_out = a_f;
    return std::tanh(a_f);
}

double ep_batch_loss(const std::vector<double>& w,
                     const std::array<double, kEpFeat * kEpFeat>& Wfeat,
                     const std::array<double, kEpFeat>& bfeat,
                     const Dataset& data) {
    double loss = 0.0;
    const int dim = data.dim;
    if (data.n <= 0) return 0.0;
    for (int i = 0; i < data.n; ++i) {
        const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
        double xn[kMaxDim]{};
        for (int j = 0; j < dim; ++j)
            xn[j] = data.feat[o + static_cast<std::size_t>(j)] / kScale;
        const double p = ep_forward(w, Wfeat, bfeat, dim, xn);
        const double y = data.oracle_action[static_cast<std::size_t>(i)];
        loss += 0.5 * sq(p - y);
    }
    return loss / static_cast<double>(data.n);
}

void ep_train(const Dataset& data, double beta, double lr, int epochs,
              const std::array<double, kEpFeat * kEpFeat>& Wfeat,
              const std::array<double, kEpFeat>& bfeat,
              std::vector<double>& w, double* init_loss, double* final_loss) {
    const int off_bh = kEpFeat * kEpHidden;
    const int off_wa = off_bh + kEpHidden;
    const int off_ba = off_wa + kEpHidden;
    const int nparam = ep_params();
    *init_loss = ep_batch_loss(w, Wfeat, bfeat, data);
    *final_loss = *init_loss;
    if (beta <= 1e-9 || data.n <= 0) return;
    Adam adam;
    adam.init(static_cast<std::size_t>(nparam));
    const int dim = data.dim;
    std::vector<double> grad(static_cast<std::size_t>(nparam), 0.0);
    for (int ep = 0; ep < epochs; ++ep) {
        std::fill(grad.begin(), grad.end(), 0.0);
        for (int i = 0; i < data.n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            double xn[kMaxDim]{};
            for (int j = 0; j < dim; ++j)
                xn[j] = data.feat[o + static_cast<std::size_t>(j)] / kScale;
            const double y = data.oracle_action[static_cast<std::size_t>(i)];
            double phi[kEpFeat];
            ep_features(Wfeat, bfeat, dim, xn, phi);
            double v[kEpHidden];
            for (int k = 0; k < kEpHidden; ++k) {
                double s = w[static_cast<std::size_t>(off_bh + k)];
                for (int f = 0; f < kEpFeat; ++f)
                    s += w[static_cast<std::size_t>(k * kEpFeat + f)] * phi[f];
                v[k] = s;
            }
            double wv = 0.0;
            double wa_norm2 = 0.0;
            for (int k = 0; k < kEpHidden; ++k) {
                const double wk = w[static_cast<std::size_t>(off_wa + k)];
                wv += wk * v[k];
                wa_norm2 += wk * wk;
            }
            const double ba = w[static_cast<std::size_t>(off_ba)];
            double denom_f = 1.0 - wa_norm2;
            if (denom_f < 0.05) denom_f = 0.05;
            const double a_f = (wv + ba) / denom_f;
            double h_f[kEpHidden];
            for (int k = 0; k < kEpHidden; ++k)
                h_f[k] = v[k] + a_f * w[static_cast<std::size_t>(off_wa + k)];
            double denom = 1.0 + beta - wa_norm2;
            if (denom < 0.05) denom = 0.05;
            const double a_c = (wv + ba + beta * y) / denom;
            double h_c[kEpHidden];
            for (int k = 0; k < kEpHidden; ++k)
                h_c[k] = v[k] + a_c * w[static_cast<std::size_t>(off_wa + k)];
            const double inv_beta = 1.0 / beta;
            for (int k = 0; k < kEpHidden; ++k) {
                for (int f = 0; f < kEpFeat; ++f)
                    grad[static_cast<std::size_t>(k * kEpFeat + f)] +=
                        (h_c[k] - h_f[k]) * phi[f] * inv_beta;
                grad[static_cast<std::size_t>(off_bh + k)] +=
                    (h_c[k] - h_f[k]) * inv_beta;
                grad[static_cast<std::size_t>(off_wa + k)] +=
                    (a_c * h_c[k] - a_f * h_f[k]) * inv_beta;
            }
            grad[static_cast<std::size_t>(off_ba)] +=
                (a_c - a_f) * inv_beta;
        }
        const double inv_n = -1.0 / static_cast<double>(data.n);
        for (double& gi : grad) gi *= inv_n;
        adam.step(w, grad, lr);
        /* Keep the quadratic energy strictly convex: ||w_a||^2 < 1 + beta,
         * and clip parameters to bounded values (classical energy model). */
        double wa_norm = 0.0;
        for (int k = 0; k < kEpHidden; ++k)
            wa_norm += sq(w[static_cast<std::size_t>(off_wa + k)]);
        wa_norm = std::sqrt(wa_norm);
        const double max_wa = 0.25;
        if (wa_norm > max_wa && wa_norm > 1e-12) {
            const double sc = max_wa / wa_norm;
            for (int k = 0; k < kEpHidden; ++k)
                w[static_cast<std::size_t>(off_wa + k)] *= sc;
        }
        for (double& v : w) {
            if (!std::isfinite(v)) v = 0.0;
            v = clampd(v, -4.0, 4.0);
        }
    }
    *final_loss = ep_batch_loss(w, Wfeat, bfeat, data);
}

/* ------------------------------------------------------------------------- */
/* Surrogate MLP (plain / PINN)                                              */
/* ------------------------------------------------------------------------- */

void surrogate_forward(const std::vector<double>& w, int dim, int hidden,
                       const double* in, double* out,
                       std::vector<double>* act_out = nullptr) {
    const int off_b1 = hidden * (dim + 1);
    const int off_w2 = off_b1 + hidden;
    const int off_b2 = off_w2 + dim * hidden;
    std::vector<double> h(static_cast<std::size_t>(hidden));
    for (int k = 0; k < hidden; ++k) {
        double s = w[static_cast<std::size_t>(off_b1 + k)];
        for (int j = 0; j <= dim; ++j)
            s += w[static_cast<std::size_t>(k * (dim + 1) + j)] * in[j];
        h[static_cast<std::size_t>(k)] = std::tanh(s);
    }
    for (int k = 0; k < dim; ++k) {
        double s = w[static_cast<std::size_t>(off_b2 + k)];
        for (int j = 0; j < hidden; ++j)
            s += w[static_cast<std::size_t>(off_w2 + k * hidden + j)] *
                 h[static_cast<std::size_t>(j)];
        out[k] = s;
    }
    if (act_out) *act_out = std::move(h);
}

void surrogate_backprop(const std::vector<double>& w, int dim, int hidden,
                        const double* in, const double* grad_out,
                        std::vector<double>& grad_w) {
    const int off_b1 = hidden * (dim + 1);
    const int off_w2 = off_b1 + hidden;
    const int off_b2 = off_w2 + dim * hidden;
    std::vector<double> h;
    double dummy[kMaxDim]{};
    surrogate_forward(w, dim, hidden, in, dummy, &h);
    for (int k = 0; k < dim; ++k) {
        const double go = grad_out[k];
        grad_w[static_cast<std::size_t>(off_b2 + k)] += go;
        for (int j = 0; j < hidden; ++j)
            grad_w[static_cast<std::size_t>(off_w2 + k * hidden + j)] +=
                go * h[static_cast<std::size_t>(j)];
    }
    std::vector<double> dh(static_cast<std::size_t>(hidden), 0.0);
    for (int j = 0; j < hidden; ++j) {
        double s = 0.0;
        for (int k = 0; k < dim; ++k)
            s += grad_out[k] * w[static_cast<std::size_t>(off_w2 + k * hidden + j)];
        dh[static_cast<std::size_t>(j)] = s * (1.0 - h[static_cast<std::size_t>(j)] * h[static_cast<std::size_t>(j)]);
    }
    for (int j = 0; j < hidden; ++j) {
        const double dz = dh[static_cast<std::size_t>(j)];
        grad_w[static_cast<std::size_t>(off_b1 + j)] += dz;
        for (int cidx = 0; cidx <= dim; ++cidx)
            grad_w[static_cast<std::size_t>(j * (dim + 1) + cidx)] += dz * in[cidx];
    }
}

double surrogate_predict_next(const std::vector<double>& w, int dim, int hidden,
                              const double* x, double u, double u_max,
                              double* out_x_next) {
    double in[kMaxDim + 1]{};
    for (int j = 0; j < dim; ++j) in[j] = x[j] / kScale;
    in[dim] = u / u_max;
    double out[kMaxDim]{};
    surrogate_forward(w, dim, hidden, in, out);
    double s = 0.0;
    for (int j = 0; j < dim; ++j) {
        out_x_next[j] = out[j] * kScale;
        s += sq(out_x_next[j]);
    }
    return s;
}

void nominal_energy_and_grad(int family, const double* x, double* H,
                             double* grad) {
    for (int i = 0; i < kMaxDim; ++i) grad[i] = 0.0;
    if (family == 0) {
        const double k = 2.0;
        *H = 0.5 * x[1] * x[1] + 0.5 * k * x[0] * x[0];
        grad[0] = k * x[0];
        grad[1] = x[1];
    } else if (family == 1) {
        const double gl = 4.0;
        *H = 0.5 * x[1] * x[1] + gl * (std::cos(x[0]) - 1.0);
        grad[0] = -gl * std::sin(x[0]);
        grad[1] = x[1];
    } else if (family == 2) {
        const double k1 = 1.6;
        const double k2 = 1.6;
        const double k12 = 0.8;
        *H = 0.5 * (x[1] * x[1] + x[3] * x[3]) + 0.5 * k1 * x[0] * x[0] +
             0.5 * k2 * x[2] * x[2] + 0.5 * k12 * sq(x[0] - x[2]);
        grad[0] = k1 * x[0] + k12 * (x[0] - x[2]);
        grad[1] = x[1];
        grad[2] = k2 * x[2] - k12 * (x[0] - x[2]);
        grad[3] = x[3];
    } else {
        *H = 0.5 * (x[0] * x[0] + x[1] * x[1]);
        grad[0] = x[0];
        grad[1] = x[1];
    }
}

void surrogate_train(const Dataset& data, int hidden, double lr, int epochs,
                     double phys_weight, int family, double dt, double u_max,
                     std::uint64_t seed, std::vector<double>& w,
                     double* init_loss, double* final_loss) {
    const int dim = data.dim;
    const int nparam = surrogate_param_count(dim, hidden);
    auto batch_loss = [&](const std::vector<double>& ww) {
        double loss = 0.0;
        for (int i = 0; i < data.n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            double in[kMaxDim + 1]{};
            for (int j = 0; j < dim; ++j)
                in[j] = data.feat[o + static_cast<std::size_t>(j)] / kScale;
            in[dim] = data.action[static_cast<std::size_t>(i)] / u_max;
            double out[kMaxDim]{};
            surrogate_forward(ww, dim, hidden, in, out);
            for (int k = 0; k < dim; ++k) {
                const double tgt = data.next_feat[o + static_cast<std::size_t>(k)] / kScale;
                loss += 0.5 * sq(out[k] - tgt);
            }
        }
        return loss / static_cast<double>(std::max(1, data.n));
    };
    *init_loss = batch_loss(w);
    *final_loss = *init_loss;
    struct Colloc {
        double x[kMaxDim]{};
        double u{0.0};
    };
    std::vector<Colloc> colloc;
    if (phys_weight > 0.0 && family != 3) {
        Rng rng(mix64(seed ^ 0x50485953ULL));
        const int M = 64;
        colloc.resize(64);
        for (int i = 0; i < M; ++i) {
            for (int j = 0; j < dim; ++j)
                colloc[static_cast<std::size_t>(i)].x[j] = -1.5 + 3.0 * rng.unit();
            colloc[static_cast<std::size_t>(i)].u = -u_max + 2.0 * u_max * rng.unit();
        }
    }
    Adam adam;
    adam.init(static_cast<std::size_t>(nparam));
    std::vector<double> grad(static_cast<std::size_t>(nparam), 0.0);
    const double inv_n = 1.0 / static_cast<double>(std::max(1, data.n));
    for (int ep = 0; ep < epochs; ++ep) {
        std::fill(grad.begin(), grad.end(), 0.0);
        for (int i = 0; i < data.n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            double in[kMaxDim + 1]{};
            for (int j = 0; j < dim; ++j)
                in[j] = data.feat[o + static_cast<std::size_t>(j)] / kScale;
            in[dim] = data.action[static_cast<std::size_t>(i)] / u_max;
            double out[kMaxDim]{};
            surrogate_forward(w, dim, hidden, in, out);
            double gout[kMaxDim]{};
            for (int k = 0; k < dim; ++k) {
                const double tgt = data.next_feat[o + static_cast<std::size_t>(k)] / kScale;
                gout[k] = (out[k] - tgt) * inv_n;
            }
            surrogate_backprop(w, dim, hidden, in, gout, grad);
        }
        if (phys_weight > 0.0 && family != 3 && !colloc.empty()) {
            const double inv_m = 1.0 / static_cast<double>(colloc.size());
            for (const Colloc& c : colloc) {
                double in[kMaxDim + 1]{};
                for (int j = 0; j < dim; ++j) in[j] = c.x[j] / kScale;
                in[dim] = c.u / u_max;
                double out[kMaxDim]{};
                surrogate_forward(w, dim, hidden, in, out);
                double pred[kMaxDim]{};
                for (int j = 0; j < dim; ++j) pred[j] = out[j] * kScale;
                double Hn = 0.0, gradn[kMaxDim]{};
                nominal_energy_and_grad(family, pred, &Hn, gradn);
                double H0 = 0.0, grad0[kMaxDim]{};
                nominal_energy_and_grad(family, c.x, &H0, grad0);
                const double vel = (family == 1) ? c.x[1] : c.x[1];
                const double work = dt * c.u * vel;
                double val = Hn - H0 - work - 0.002;
                if (val <= 0.0) continue;
                if (val > 5.0) val = 5.0;
                double gout[kMaxDim]{};
                const double coeff = phys_weight * inv_m * 2.0 * val * kScale;
                for (int j = 0; j < dim; ++j) gout[j] = coeff * gradn[j];
                surrogate_backprop(w, dim, hidden, in, gout, grad);
            }
        }
        adam.step(w, grad, lr);
    }
    *final_loss = batch_loss(w);
}

/* ------------------------------------------------------------------------- */
/* CEM planner                                                               */
/* ------------------------------------------------------------------------- */

template <typename EvalFn>
double cem_plan(int H, int S, int iters, double u_max, std::uint64_t seed,
                EvalFn&& eval, std::array<double, 12>* best_seq_out) {
    Rng rng(seed);
    std::array<double, 12> mean{};
    std::array<double, 12> stdv{};
    for (int t = 0; t < H; ++t) stdv[static_cast<std::size_t>(t)] = 0.55 * u_max;
    std::array<double, 12> best_seq{};
    double best_cost = std::numeric_limits<double>::infinity();
    const int max_h = 12;
    std::vector<std::array<double, 12>> seqs(static_cast<std::size_t>(S));
    std::vector<double> costs(static_cast<std::size_t>(S), 0.0);
    std::vector<int> order(static_cast<std::size_t>(S), 0);
    for (int it = 0; it < iters; ++it) {
        for (int s = 0; s < S; ++s) {
            for (int t = 0; t < H; ++t) {
                const double v = mean[static_cast<std::size_t>(t)] +
                                 stdv[static_cast<std::size_t>(t)] * rng.normal();
                seqs[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)] =
                    clampd(v, -u_max, u_max);
            }
            for (int t = H; t < max_h; ++t)
                seqs[static_cast<std::size_t>(s)][static_cast<std::size_t>(t)] = 0.0;
            costs[static_cast<std::size_t>(s)] =
                eval(seqs[static_cast<std::size_t>(s)]);
            order[static_cast<std::size_t>(s)] = s;
        }
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
            return costs[static_cast<std::size_t>(a)] <
                   costs[static_cast<std::size_t>(b)];
        });
        const int b0 = order[0];
        if (costs[static_cast<std::size_t>(b0)] < best_cost) {
            best_cost = costs[static_cast<std::size_t>(b0)];
            best_seq = seqs[static_cast<std::size_t>(b0)];
        }
        const int elite = std::min(8, S);
        std::array<double, 12> new_mean{};
        std::array<double, 12> new_std{};
        for (int e = 0; e < elite; ++e) {
            const int idx = order[static_cast<std::size_t>(e)];
            for (int t = 0; t < H; ++t)
                new_mean[static_cast<std::size_t>(t)] +=
                    seqs[static_cast<std::size_t>(idx)][static_cast<std::size_t>(t)];
        }
        for (int t = 0; t < H; ++t) new_mean[static_cast<std::size_t>(t)] /= elite;
        const double var_floor = sq(0.05 * u_max);
        for (int e = 0; e < elite; ++e) {
            const int idx = order[static_cast<std::size_t>(e)];
            for (int t = 0; t < H; ++t) {
                const double d =
                    seqs[static_cast<std::size_t>(idx)][static_cast<std::size_t>(t)] -
                    new_mean[static_cast<std::size_t>(t)];
                new_std[static_cast<std::size_t>(t)] += d * d;
            }
        }
        for (int t = 0; t < H; ++t) {
            new_std[static_cast<std::size_t>(t)] =
                std::sqrt(new_std[static_cast<std::size_t>(t)] / elite + var_floor);
        }
        mean = new_mean;
        stdv = new_std;
    }
    if (best_seq_out) *best_seq_out = best_seq;
    return best_seq[0];
}

double plan_affine(const AffineModel& m, const TaskSpec& spec, const double* x0,
                   const std::array<double, 12>& prior, double complexity_w,
                   const ControllerConfig& cfg, std::uint64_t seed,
                   std::array<double, 12>* plan_out) {
    auto eval = [&](const std::array<double, 12>& seq) {
        double x[kMaxDim]{};
        for (int i = 0; i < m.dim; ++i) x[i] = x0[i];
        double cost = 0.0;
        for (int t = 0; t < cfg.planner_horizon; ++t) {
            const double u = seq[static_cast<std::size_t>(t)];
            cost += stage_cost(spec, x, u) +
                    complexity_w * sq(u - prior[static_cast<std::size_t>(t)]);
            double xn[kMaxDim]{};
            affine_predict(m, x, u, xn);
            for (int i = 0; i < kMaxDim; ++i) x[i] = xn[i];
            if (!std::isfinite(x[0])) return 1e12;
        }
        cost += stage_cost(spec, x, 0.0);
        return cost;
    };
    return cem_plan(cfg.planner_horizon, cfg.planner_samples, cfg.planner_iters,
                    spec.u_max, seed, eval, plan_out);
}

double plan_active_inference(const AffineModel& mean_model,
                             const AffineModel boot[3], int nboot,
                             const TaskSpec& spec, const double* x0,
                             const std::array<double, 12>& prior,
                             double complexity_w, double epistemic_w,
                             const ControllerConfig& cfg, std::uint64_t seed,
                             std::array<double, 12>* plan_out) {
    auto eval = [&](const std::array<double, 12>& seq) {
        double x[kMaxDim]{};
        for (int i = 0; i < mean_model.dim; ++i) x[i] = x0[i];
        double cost = 0.0;
        for (int t = 0; t < cfg.planner_horizon; ++t) {
            const double u = seq[static_cast<std::size_t>(t)];
            double preds[3][kMaxDim]{};
            double mean_state[kMaxDim]{};
            for (int b = 0; b < nboot; ++b) {
                affine_predict(boot[b], x, u, preds[b]);
                for (int i = 0; i < mean_model.dim; ++i)
                    mean_state[i] += preds[b][i];
            }
            for (int i = 0; i < mean_model.dim; ++i)
                mean_state[i] /= static_cast<double>(std::max(1, nboot));
            double var = 0.0;
            for (int b = 0; b < nboot; ++b)
                for (int i = 0; i < mean_model.dim; ++i)
                    var += sq(preds[b][i] - mean_state[i]);
            var /= static_cast<double>(std::max(1, nboot));
            cost += stage_cost(spec, mean_state, u) +
                    complexity_w * sq(u - prior[static_cast<std::size_t>(t)]) +
                    epistemic_w * var;
            for (int i = 0; i < mean_model.dim; ++i) x[i] = mean_state[i];
            if (!std::isfinite(x[0])) return 1e12;
        }
        cost += stage_cost(spec, x, 0.0);
        return cost;
    };
    return cem_plan(cfg.planner_horizon, cfg.planner_samples, cfg.planner_iters,
                    spec.u_max, seed, eval, plan_out);
}

double plan_surrogate(const std::vector<double>& sw, int dim, int hidden,
                      const TaskSpec& spec, const double* x0,
                      const ControllerConfig& cfg, std::uint64_t seed,
                      std::array<double, 12>* plan_out) {
    auto eval = [&](const std::array<double, 12>& seq) {
        double x[kMaxDim]{};
        for (int i = 0; i < dim; ++i) x[i] = x0[i];
        double cost = 0.0;
        for (int t = 0; t < cfg.planner_horizon; ++t) {
            const double u = seq[static_cast<std::size_t>(t)];
            cost += stage_cost(spec, x, u);
            double xn[kMaxDim]{};
            surrogate_predict_next(sw, dim, hidden, x, u, spec.u_max, xn);
            for (int i = 0; i < kMaxDim; ++i) x[i] = xn[i];
            if (!std::isfinite(x[0])) return 1e12;
        }
        cost += stage_cost(spec, x, 0.0);
        return cost;
    };
    return cem_plan(cfg.planner_horizon, cfg.planner_samples, cfg.planner_iters,
                    spec.u_max, seed, eval, plan_out);
}

/* ------------------------------------------------------------------------- */
/* True model / oracle cache                                                 */
/* ------------------------------------------------------------------------- */

PhysicsParams true_physics_params(const TaskSpec& spec) {
    PhysicsParams p{};
    p.family = spec.family;
    p.dim = spec.state_dim;
    p.dt = spec.dt;
    p.valid = true;
    if (spec.family == 0) {
        p.c[0] = -spec.params[1] / spec.params[0];
        p.c[1] = -spec.params[2] / spec.params[0];
        p.c[2] = 1.0 / spec.params[0];
    } else if (spec.family == 1) {
        p.c[0] = spec.params[0];
        p.c[1] = spec.params[1];
        p.c[2] = spec.params[2];
    } else if (spec.family == 2) {
        const double m = spec.params[0];
        const double k1 = spec.params[1];
        const double k2 = spec.params[2];
        const double k12 = spec.params[3];
        const double c = spec.params[4];
        p.c[0] = -(k1 + k12) / m;
        p.c[1] = k12 / m;
        p.c[2] = -c / m;
        p.c[3] = 1.0 / m;
        p.c[4] = k12 / m;
        p.c[5] = -(k2 + k12) / m;
        p.c[6] = -c / m;
    } else {
        const double a = spec.params[0];
        const double b = spec.params[1];
        const double d = spec.params[2];
        p.c[0] = -(a + b);
        p.c[1] = b;
        p.c[2] = 1.0;
        p.c[3] = 0.0;
        p.c[4] = b;
        p.c[5] = -(b + d);
        p.c[6] = 0.0;
    }
    return p;
}

/* ------------------------------------------------------------------------- */
/* ES policies                                                               */
/* ------------------------------------------------------------------------- */

int es_input_dim(int dim) { return 2 * dim + 1; }

int es_param_count(bool mlp, int dim, int hidden) {
    const int in = es_input_dim(dim);
    if (!mlp) return in;
    return hidden * (in + 2) + 1;
}

double es_eval(const std::vector<double>& w, bool mlp, int dim, int hidden,
               const double* z) {
    const int in = es_input_dim(dim);
    if (!mlp) {
        double s = 0.0;
        for (int i = 0; i < in; ++i)
            s += w[static_cast<std::size_t>(i)] * z[i];
        return std::isfinite(s) ? std::tanh(s) : 0.0;
    }
    const int off_b1 = hidden * in;
    const int off_w2 = off_b1 + hidden;
    const int off_b2 = off_w2 + hidden;
    std::vector<double> h(static_cast<std::size_t>(hidden), 0.0);
    for (int k = 0; k < hidden; ++k) {
        double s = w[static_cast<std::size_t>(off_b1 + k)];
        for (int j = 0; j < in; ++j)
            s += w[static_cast<std::size_t>(k * in + j)] * z[j];
        h[static_cast<std::size_t>(k)] = std::tanh(s);
    }
    double out = w[static_cast<std::size_t>(off_b2)];
    for (int k = 0; k < hidden; ++k)
        out += w[static_cast<std::size_t>(off_w2 + k)] * h[static_cast<std::size_t>(k)];
    return std::isfinite(out) ? std::tanh(out) : 0.0;
}

void es_train(const TaskSpec& spec, const Dataset& data, std::uint64_t seed,
              bool mlp, std::vector<double>& out_w, int* env_steps_used,
              double* first_cost, double* last_cost) {
    const int dim = spec.state_dim;
    const int hidden = 4;
    const int nparam = es_param_count(mlp, dim, hidden);
    Rng init_rng(mix64(seed ^ 0x45534C52ULL));
    out_w.assign(static_cast<std::size_t>(nparam), 0.0);
    for (int i = 0; i < nparam; ++i)
        out_w[static_cast<std::size_t>(i)] = init_rng.normal() * 0.4;
    const int budget = std::max(1, data.n);
    const int pop = 8;
    const int iters = 2;
    const int L = std::max(1, budget / (pop * iters));
    std::vector<double> mean = out_w;
    std::vector<double> stdv(static_cast<std::size_t>(nparam), 0.5);
    double best_first = std::numeric_limits<double>::infinity();
    double best_final = std::numeric_limits<double>::infinity();
    auto rollout_cost = [&](const std::vector<double>& w, int iter) {
        double state[kMaxDim]{};
        int ep_idx = 0;
        int step_in = 0;
        double cost = 0.0;
        Rng rng_reset(mix64(seed ^ 0x52535431ULL));
        for (int t = 0; t < L; ++t) {
            if (step_in == 0) {
                const std::uint64_t eseed =
                    mix64(seed ^ (0x1000ULL + static_cast<std::uint64_t>(iter) * 131ULL +
                                  static_cast<std::uint64_t>(ep_idx) * 17ULL));
                sample_initial_state(spec, eseed, state);
            }
            double z[2 * kMaxDim + 1]{};
            for (int j = 0; j < dim; ++j) z[j] = state[j] / kScale;
            for (int j = 0; j < dim; ++j) z[dim + j] = spec.goal[j] / kScale;
            z[2 * dim] = 1.0;
            const double p = es_eval(w, mlp, dim, hidden, z);
            const double u = clampd(p * spec.u_max, -spec.u_max, spec.u_max);
            cost += stage_cost(spec, state, u);
            double xn[kMaxDim]{};
            system_step(spec, state, u, step_in, xn);
            for (int j = 0; j < kMaxDim; ++j) state[j] = xn[j];
            step_in++;
            if (step_in >= spec.horizon) {
                step_in = 0;
                ep_idx++;
            }
        }
        (void)rng_reset;
        return cost / static_cast<double>(L);
    };
    for (int it = 0; it < iters; ++it) {
        std::vector<std::vector<double>> cand(static_cast<std::size_t>(pop));
        std::vector<double> costs(static_cast<std::size_t>(pop), 0.0);
        std::vector<int> order(static_cast<std::size_t>(pop), 0);
        Rng rng(mix64(seed ^ (0x45534544ULL + static_cast<std::uint64_t>(it) * 0x9E37ULL)));
        for (int c = 0; c < pop; ++c) {
            cand[static_cast<std::size_t>(c)] = mean;
            for (int i = 0; i < nparam; ++i) {
                cand[static_cast<std::size_t>(c)][static_cast<std::size_t>(i)] +=
                    stdv[static_cast<std::size_t>(i)] * rng.normal();
            }
            costs[static_cast<std::size_t>(c)] =
                rollout_cost(cand[static_cast<std::size_t>(c)], it);
            order[static_cast<std::size_t>(c)] = c;
        }
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
            return costs[static_cast<std::size_t>(a)] <
                   costs[static_cast<std::size_t>(b)];
        });
        if (it == 0)
            best_first = costs[static_cast<std::size_t>(order[0])];
        best_final = costs[static_cast<std::size_t>(order[0])];
        const int elite = 3;
        std::vector<double> new_mean(static_cast<std::size_t>(nparam), 0.0);
        for (int e = 0; e < elite; ++e) {
            const int idx = order[static_cast<std::size_t>(e)];
            for (int i = 0; i < nparam; ++i)
                new_mean[static_cast<std::size_t>(i)] +=
                    cand[static_cast<std::size_t>(idx)][static_cast<std::size_t>(i)];
        }
        for (int i = 0; i < nparam; ++i) new_mean[static_cast<std::size_t>(i)] /= elite;
        std::vector<double> new_std(static_cast<std::size_t>(nparam), 0.0);
        for (int e = 0; e < elite; ++e) {
            const int idx = order[static_cast<std::size_t>(e)];
            for (int i = 0; i < nparam; ++i) {
                const double d =
                    cand[static_cast<std::size_t>(idx)][static_cast<std::size_t>(i)] -
                    new_mean[static_cast<std::size_t>(i)];
                new_std[static_cast<std::size_t>(i)] += d * d;
            }
        }
        for (int i = 0; i < nparam; ++i)
            new_std[static_cast<std::size_t>(i)] =
                std::sqrt(new_std[static_cast<std::size_t>(i)] / elite) + 0.05;
        mean = std::move(new_mean);
        stdv = std::move(new_std);
    }
    out_w = mean;
    if (env_steps_used)
        *env_steps_used = pop * iters * L;
    if (first_cost) *first_cost = best_first;
    if (last_cost) *last_cost = best_final;
}

/* ------------------------------------------------------------------------- */
/* Affine controller cache (finite-horizon LQR variant)                      */
/* ------------------------------------------------------------------------- */

struct AffineControlCache {
    bool has_lqr{false};
    double K[kMaxDim]{};
    double u_ff{0.0};
};

void build_affine_control_cache(const AffineModel& m, const TaskSpec& spec,
                                AffineControlCache& out) {
    out = AffineControlCache{};
    if (!m.valid) return;
    const int dim = m.dim;
    double A[kMaxDim][kMaxDim]{};
    double B[kMaxDim]{};
    double cvec[kMaxDim]{};
    for (int i = 0; i < dim; ++i) {
        B[i] = m.B[i];
        cvec[i] = m.c[i];
        for (int j = 0; j < dim; ++j) A[i][j] = m.A[i][j];
    }
    double bb = 0.0;
    double br = 0.0;
    for (int i = 0; i < dim; ++i) {
        double ag = cvec[i];
        for (int j = 0; j < dim; ++j) ag += A[i][j] * spec.goal[j];
        const double r = spec.goal[i] - ag;
        bb += B[i] * B[i];
        br += B[i] * r;
    }
    out.u_ff = (bb > 1e-12) ? br / bb : 0.0;
    double Q[kMaxDim]{};
    stage_Q(spec, Q);
    out.has_lqr = solve_lqr(A, B, Q, 0.02, dim, out.K);
}

} // namespace

/* ========================================================================= */
/* Controller implementation                                                 */
/* ========================================================================= */

struct Controller::Impl {
    ControllerConfig cfg;
    TaskSpec train_spec{};
    TaskSpec eval_spec{};
    TrainInfo info{};
    std::string variant;
    PhysicsParams phys{};
    PhysicsControlCache phys_ctl{};
    AffineModel affine{};
    AffineModel boot[3]{};
    int nboot{0};
    AffineControlCache aff_ctl{};
    std::vector<double> ep_w;
    std::vector<double> mlp_w;
    std::vector<double> loop_w;
    std::vector<double> sur_w;
    std::vector<double> es_w;
    std::array<double, kEpFeat * kEpFeat> featW{};
    std::array<double, kEpFeat> featB{};
    int mlp_hidden{0};
    int sur_hidden{12};
    bool es_mlp{false};
    /* evaluation ephemeral state */
    int step_idx{0};
    double prev_u{0.0};
    double integral{0.0};
    double prev_err{0.0};
    bool has_prev_err{false};
    double kf_mean[kMaxDim]{};
    double kf_P[kMaxDim][kMaxDim]{};
    bool kf_init{false};
    std::array<double, 12> prev_plan{};
    std::uint64_t eval_seed{0};
    Rng act_rng{0};

    double no_model_gains(int family, double& kp, double& kd, double& ki) const {
        kp = 1.5;
        kd = 0.8;
        ki = 0.4;
        if (family == 0) {
            kp = 1.5;
            kd = 0.8;
            ki = 0.4;
        } else if (family == 1) {
            kp = 0.9;
            kd = 0.6;
            ki = 0.08;
        } else if (family == 2) {
            kp = 1.2;
            kd = 0.6;
            ki = 0.2;
        } else {
            kp = 1.2;
            kd = 0.15;
            ki = 0.8;
        }
        return 0.0;
    }

    void eval_no_model(const TaskSpec& spec, const double* f, bool homeostatic,
                       bool adaptive) {
        double kp, kd, ki;
        no_model_gains(spec.family, kp, kd, ki);
        double e = 0.0;
        double deriv = 0.0;
        if (spec.family == 0) {
            e = spec.goal[0] - f[0];
            deriv = -f[1];
        } else if (spec.family == 1) {
            e = wrap_angle(spec.goal[0] - f[0]);
            deriv = -f[1];
        } else if (spec.family == 2) {
            e = (spec.goal[0] - f[0]) + 0.5 * (spec.goal[1] - f[2]);
            deriv = -(f[1] + 0.5 * f[3]);
        } else {
            e = (spec.goal[0] - f[0]) + 0.25 * (spec.goal[1] - f[1]);
            deriv = has_prev_err ? (e - prev_err) / spec.dt : 0.0;
            deriv = clampd(deriv, -5.0, 5.0);
        }
        prev_err = e;
        has_prev_err = true;
        double u = 0.0;
        if (!homeostatic) {
            /* reactive fixed PD, no integral */
            u = kp * e + kd * deriv;
        } else {
            const bool use_integral = !cfg.cut_no_integral;
            const bool fixed_pi = (cfg.variant == "homeostatic_fixed_pi");
            if (use_integral) {
                integral += e * spec.dt;
                if (!fixed_pi && adaptive) {
                    integral *= std::exp(-0.02 * spec.dt);
                }
                integral = clampd(integral, -3.0, 3.0);
            } else {
                integral = 0.0;
            }
            double scale = 1.0;
            if (adaptive && !fixed_pi) {
                scale = clampd(1.0 + 0.35 * std::min(std::abs(e), 2.0), 0.8, 1.75);
            }
            u = scale * (kp * e + kd * deriv) + ki * integral;
        }
        if (!std::isfinite(u)) u = 0.0;
        last_u = clampd(u, -spec.u_max, spec.u_max);
    }
    double last_u{0.0};

    void kf_update(const double* y) {
        const int d = affine.dim;
        if (d <= 0 || d > kMaxDim) return;
        if (!kf_init) {
            for (int i = 0; i < d; ++i) {
                kf_mean[i] = y[i];
                for (int j = 0; j < d; ++j) kf_P[i][j] = (i == j) ? 0.05 : 0.0;
            }
            kf_init = true;
            return;
        }
        double xpred[kMaxDim]{};
        affine_predict(affine, kf_mean, prev_u, xpred);
        double Ppred[kMaxDim][kMaxDim]{};
        const double qnoise = eval_spec.proc_noise_std * eval_spec.proc_noise_std + 0.002;
        for (int i = 0; i < d; ++i) {
            for (int j = 0; j < d; ++j) {
                double s = 0.0;
                for (int a = 0; a < d; ++a)
                    for (int b = 0; b < d; ++b)
                        s += affine.A[i][a] * kf_P[a][b] * affine.A[j][b];
                Ppred[i][j] = s + (i == j ? qnoise : 0.0);
            }
        }
        double S[kMaxDim][kMaxDim]{};
        double Rdiag[kMaxDim]{};
        const double on = eval_spec.obs_noise_std;
        for (int i = 0; i < d; ++i) {
            if (eval_spec.partial == 1 && eval_spec.family != 3) {
                const bool is_pos = (i % 2 == 0);
                if (is_pos) {
                    Rdiag[i] = on * on + 0.004;
                } else {
                    const double vn = on * std::sqrt(2.0) / eval_spec.dt;
                    Rdiag[i] = vn * vn + 0.05;
                }
            } else {
                Rdiag[i] = on * on + 0.004;
            }
            for (int j = 0; j < d; ++j)
                S[i][j] = Ppred[i][j] + (i == j ? Rdiag[i] : 0.0);
        }
        /* invert S by Gauss-Jordan */
        double invS[kMaxDim][kMaxDim * 2]{};
        for (int i = 0; i < d; ++i) {
            for (int j = 0; j < d; ++j) invS[i][j] = S[i][j];
            for (int j = 0; j < d; ++j) invS[i][d + j] = (i == j) ? 1.0 : 0.0;
        }
        for (int col = 0; col < d; ++col) {
            int piv = col;
            double best = std::abs(invS[col][col]);
            for (int r = col + 1; r < d; ++r) {
                const double v = std::abs(invS[r][col]);
                if (v > best) {
                    best = v;
                    piv = r;
                }
            }
            if (best < 1e-12) {
                for (int i = 0; i < d; ++i) kf_mean[i] = y[i];
                return;
            }
            if (piv != col) {
                for (int c = 0; c < 2 * d; ++c)
                    std::swap(invS[col][c], invS[piv][c]);
            }
            const double diag = invS[col][col];
            for (int c = 0; c < 2 * d; ++c) invS[col][c] /= diag;
            for (int r = 0; r < d; ++r) {
                if (r == col) continue;
                const double f = invS[r][col];
                for (int c = 0; c < 2 * d; ++c)
                    invS[r][c] -= f * invS[col][c];
            }
        }
        double K[kMaxDim][kMaxDim]{};
        for (int i = 0; i < d; ++i)
            for (int j = 0; j < d; ++j)
                for (int a = 0; a < d; ++a)
                    K[i][j] += Ppred[i][a] * invS[a][d + j];
        double innovation[kMaxDim]{};
        for (int i = 0; i < d; ++i) innovation[i] = y[i] - xpred[i];
        for (int i = 0; i < d; ++i) {
            double s = xpred[i];
            for (int j = 0; j < d; ++j) s += K[i][j] * innovation[j];
            kf_mean[i] = s;
        }
        double Pnew[kMaxDim][kMaxDim]{};
        for (int i = 0; i < d; ++i) {
            for (int j = 0; j < d; ++j) {
                double s = 0.0;
                for (int a = 0; a < d; ++a)
                    s += ((i == a ? 1.0 : 0.0) - K[i][a]) * Ppred[a][j];
                Pnew[i][j] = s;
            }
        }
        for (int i = 0; i < d; ++i)
            for (int j = 0; j < d; ++j) kf_P[i][j] = Pnew[i][j];
        for (int i = 0; i < d; ++i)
            if (!std::isfinite(kf_mean[i])) kf_mean[i] = y[i];
    }
};

Controller::Controller() : impl_(std::make_unique<Impl>()) {}
Controller::~Controller() = default;
Controller::Controller(Controller&&) noexcept = default;
Controller& Controller::operator=(Controller&&) noexcept = default;

int Controller::param_count() const { return impl_ ? impl_->info.param_count : 0; }
TrainInfo Controller::train_info() const { return impl_ ? impl_->info : TrainInfo{}; }
const std::string& Controller::variant() const { return impl_->variant; }

bool Controller::init(const ControllerConfig& cfg, const TaskSpec& train_spec,
                      const Dataset& data, std::uint64_t seed) {
    if (!impl_) impl_ = std::make_unique<Impl>();
    Impl& I = *impl_;
    I.cfg = cfg;
    I.train_spec = train_spec;
    I.variant = cfg.variant;
    I.info = TrainInfo{};
    I.step_idx = 0;
    I.kf_init = false;
    I.affine = AffineModel{};
    I.phys = PhysicsParams{};
    I.phys_ctl = PhysicsControlCache{};
    I.nboot = 0;
    I.ep_w.clear();
    I.mlp_w.clear();
    I.loop_w.clear();
    I.sur_w.clear();
    I.es_w.clear();
    I.act_rng = Rng(mix64(seed ^ static_cast<std::uint64_t>(cfg.mechanism) * 0x9E37ULL));
    const int dim = train_spec.state_dim;

    switch (cfg.mechanism) {
    case Mechanism::PhysicsEnergy: {
        I.phys = fit_physics_parameters(data, train_spec.family, train_spec.dt);
        if (cfg.cut_physics_zero) {
            for (double& v : I.phys.c) v = 0.0;
            I.phys.valid = false;
        }
        const bool pd = (cfg.variant == "physics_energy_pd");
        build_physics_control_cache(I.phys, train_spec, pd, cfg.cut_physics_zero,
                                    I.phys_ctl);
        I.info.param_count = (train_spec.family == 2) ? 7 : 3;
        I.info.trained = I.phys.valid;
        double mse = 0.0;
        for (int i = 0; i < data.n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            double xn[kMaxDim]{};
            physics_predict(I.phys, &data.feat[o], data.action[static_cast<std::size_t>(i)], xn);
            for (int j = 0; j < dim; ++j)
                mse += sq(xn[j] - data.next_feat[o + static_cast<std::size_t>(j)]);
        }
        I.info.initial_loss = data.n > 0 ? mse / static_cast<double>(data.n) : 0.0;
        I.info.final_loss = I.info.initial_loss;
        I.info.epochs_run = 1;
        return true;
    }
    case Mechanism::Mpc: {
        I.affine = fit_affine_model(data, 0, 1.0, kRidge);
        build_affine_control_cache(I.affine, train_spec, I.aff_ctl);
        I.info.param_count = dim * (dim + 2);
        I.info.trained = I.affine.valid;
        double mse = 0.0;
        for (int i = 0; i < data.n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
            double xn[kMaxDim]{};
            affine_predict(I.affine, &data.feat[o], data.action[static_cast<std::size_t>(i)], xn);
            for (int j = 0; j < dim; ++j)
                mse += sq(xn[j] - data.next_feat[o + static_cast<std::size_t>(j)]);
        }
        I.info.initial_loss = data.n > 0 ? mse / static_cast<double>(data.n) : 0.0;
        I.info.final_loss = I.info.initial_loss;
        I.info.epochs_run = 1;
        return true;
    }
    case Mechanism::ActiveInference: {
        I.affine = fit_affine_model(data, 0, 1.0, kRidge);
        I.nboot = 3;
        for (int b = 0; b < I.nboot; ++b)
            I.boot[b] = fit_affine_model(data, 0xABCD0001ULL + static_cast<std::uint64_t>(b), 0.7, 5e-3);
        I.info.param_count = dim * (dim + 2);
        I.info.trained = I.affine.valid;
        I.info.initial_loss = data.n > 0 ? 0.0 : 0.0;
        I.info.final_loss = I.info.initial_loss;
        I.info.epochs_run = 1;
        return true;
    }
    case Mechanism::EquilibriumProp: {
        Rng frng(0xE9FEA7ULL);
        for (double& v : I.featW) v = frng.normal() * 0.8;
        for (double& v : I.featB) v = frng.symmetric() * 0.5;
        Rng wrng(mix64(seed ^ 0x45505057ULL));
        I.ep_w.resize(static_cast<std::size_t>(ep_params()));
        for (double& v : I.ep_w) v = wrng.normal() * 0.2;
        ep_train(data, cfg.ep_beta, cfg.lr, cfg.epochs, I.featW, I.featB, I.ep_w,
                 &I.info.initial_loss, &I.info.final_loss);
        I.info.param_count = ep_params();
        I.info.trained = cfg.ep_beta > 1e-9;
        I.info.epochs_run = cfg.epochs;
        return true;
    }
    case Mechanism::MlpImitation: {
        I.mlp_hidden = cfg.hidden > 0 ? cfg.hidden : mlp_policy_hidden(dim);
        const int np = mlp_policy_params(dim, I.mlp_hidden);
        Rng wrng(mix64(seed ^ 0x4D4C5050ULL));
        I.mlp_w.resize(static_cast<std::size_t>(np));
        for (double& v : I.mlp_w) v = wrng.normal() * 0.4;
        auto train_loss = [&](const std::vector<double>& ww) {
            double loss = 0.0;
            for (int i = 0; i < data.n; ++i) {
                const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
                double xn[kMaxDim]{};
                for (int j = 0; j < dim; ++j) xn[j] = data.feat[o + static_cast<std::size_t>(j)] / kScale;
                double l = 0.0;
                mlp_policy_forward(ww, dim, I.mlp_hidden, xn, nullptr,
                                   data.oracle_action[static_cast<std::size_t>(i)], &l);
                loss += l;
            }
            return data.n > 0 ? loss / static_cast<double>(data.n) : 0.0;
        };
        I.info.initial_loss = train_loss(I.mlp_w);
        Adam adam;
        adam.init(static_cast<std::size_t>(np));
        std::vector<double> grad(static_cast<std::size_t>(np), 0.0);
        double dummy_grad_sink = 0.0;
        (void)dummy_grad_sink;
        for (int ep = 0; ep < cfg.epochs; ++ep) {
            std::fill(grad.begin(), grad.end(), 0.0);
            for (int i = 0; i < data.n; ++i) {
                const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
                double xn[kMaxDim]{};
                for (int j = 0; j < dim; ++j) xn[j] = data.feat[o + static_cast<std::size_t>(j)] / kScale;
                std::vector<double> gtmp;
                mlp_policy_forward(I.mlp_w, dim, I.mlp_hidden, xn, &gtmp,
                                   data.oracle_action[static_cast<std::size_t>(i)], nullptr);
                for (int p = 0; p < np; ++p) grad[static_cast<std::size_t>(p)] += gtmp[static_cast<std::size_t>(p)];
            }
            const double inv_n = 1.0 / static_cast<double>(std::max(1, data.n));
            for (double& v : grad) v *= inv_n;
            adam.step(I.mlp_w, grad, cfg.lr);
        }
        I.info.final_loss = train_loss(I.mlp_w);
        I.info.param_count = np;
        I.info.trained = true;
        I.info.epochs_run = cfg.epochs;
        return true;
    }
    case Mechanism::Looped: {
        const int hidden = cfg.hidden > 0 ? cfg.hidden : 5;
        I.mlp_hidden = hidden;
        const int K = std::max(1, cfg.loop_k);
        const int np = looped_params(dim, hidden);
        Rng wrng(mix64(seed ^ 0x4C4F4F50ULL));
        I.loop_w.resize(static_cast<std::size_t>(np));
        for (double& v : I.loop_w) v = wrng.normal() * 0.3;
        auto train_loss = [&](const std::vector<double>& ww) {
            double loss = 0.0;
            for (int i = 0; i < data.n; ++i) {
                const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
                double xn[kMaxDim]{};
                for (int j = 0; j < dim; ++j) xn[j] = data.feat[o + static_cast<std::size_t>(j)] / kScale;
                double l = 0.0;
                looped_forward(ww, dim, hidden, K, xn, nullptr,
                               data.oracle_action[static_cast<std::size_t>(i)], &l);
                loss += l;
            }
            return data.n > 0 ? loss / static_cast<double>(data.n) : 0.0;
        };
        I.info.initial_loss = train_loss(I.loop_w);
        Adam adam;
        adam.init(static_cast<std::size_t>(np));
        std::vector<double> grad(static_cast<std::size_t>(np), 0.0);
        for (int ep = 0; ep < cfg.epochs; ++ep) {
            std::fill(grad.begin(), grad.end(), 0.0);
            for (int i = 0; i < data.n; ++i) {
                const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(dim);
                double xn[kMaxDim]{};
                for (int j = 0; j < dim; ++j) xn[j] = data.feat[o + static_cast<std::size_t>(j)] / kScale;
                std::vector<double> gtmp(static_cast<std::size_t>(np), 0.0);
                looped_forward(I.loop_w, dim, hidden, K, xn, &gtmp,
                               data.oracle_action[static_cast<std::size_t>(i)], nullptr);
                for (int p = 0; p < np; ++p)
                    grad[static_cast<std::size_t>(p)] += gtmp[static_cast<std::size_t>(p)];
            }
            const double inv_n = 1.0 / static_cast<double>(std::max(1, data.n));
            for (double& v : grad) v *= inv_n;
            adam.step(I.loop_w, grad, cfg.lr);
        }
        I.info.final_loss = train_loss(I.loop_w);
        I.info.param_count = np;
        I.info.trained = true;
        I.info.epochs_run = cfg.epochs;
        return true;
    }
    case Mechanism::PinnMpc:
    case Mechanism::MlpSurrogateMpc: {
        const int hidden = cfg.hidden > 0 ? cfg.hidden : 12;
        I.sur_hidden = hidden;
        const int np = surrogate_param_count(dim, hidden);
        Rng wrng(mix64(seed ^ 0x53555252ULL));
        I.sur_w.resize(static_cast<std::size_t>(np));
        for (double& v : I.sur_w) v = wrng.normal() * 0.4;
        const double pw = (cfg.mechanism == Mechanism::PinnMpc) ? cfg.phys_weight : 0.0;
        surrogate_train(data, hidden, cfg.lr, cfg.epochs, pw, train_spec.family,
                        train_spec.dt, train_spec.u_max, seed, I.sur_w,
                        &I.info.initial_loss, &I.info.final_loss);
        I.info.param_count = np;
        I.info.trained = true;
        I.info.epochs_run = cfg.epochs;
        return true;
    }
    case Mechanism::Homeostatic:
    case Mechanism::ReactivePid:
        I.info.param_count = 3;
        I.info.trained = true;
        I.info.epochs_run = 0;
        return true;
    case Mechanism::ModelFreeEs: {
        I.es_mlp = (cfg.variant == "model_free_es_mlp");
        int used = 0;
        double c0 = 0.0, c1 = 0.0;
        es_train(train_spec, data, seed, I.es_mlp, I.es_w, &used, &c0, &c1);
        I.info.param_count = es_param_count(I.es_mlp, dim, 4);
        I.info.trained = true;
        I.info.epochs_run = 2;
        I.info.env_steps_used = used;
        I.info.initial_loss = c0;
        I.info.final_loss = c1;
        return true;
    }
    case Mechanism::Random:
        I.info.param_count = 0;
        I.info.trained = true;
        I.info.epochs_run = 0;
        return true;
    case Mechanism::Oracle:
        I.phys = true_physics_params(train_spec);
        build_physics_control_cache(I.phys, train_spec, false, false, I.phys_ctl);
        I.info.param_count = 8;
        I.info.trained = I.phys_ctl.has_lqr || train_spec.family == 1;
        I.info.epochs_run = 1;
        return true;
    }
    return false;
}

void Controller::reset_eval(const TaskSpec& eval_spec, std::uint64_t eval_seed) {
    Impl& I = *impl_;
    I.eval_spec = eval_spec;
    I.step_idx = 0;
    I.prev_u = 0.0;
    I.integral = 0.0;
    I.prev_err = 0.0;
    I.has_prev_err = false;
    I.kf_init = false;
    I.prev_plan.fill(0.0);
    I.eval_seed = eval_seed;
    I.act_rng = Rng(mix64(eval_seed ^ static_cast<std::uint64_t>(I.cfg.mechanism) * 0xD1B54A32D192ED03ULL));
}

double Controller::act(const double* feature) {
    Impl& I = *impl_;
    const TaskSpec& spec = I.eval_spec;
    const int t = I.step_idx;
    double u = 0.0;
    const int dim = spec.state_dim;
    switch (I.cfg.mechanism) {
    case Mechanism::Random:
        u = spec.u_max * I.act_rng.symmetric();
        break;
    case Mechanism::ReactivePid:
        I.eval_no_model(spec, feature, false, false);
        u = I.last_u;
        I.prev_u = u;
        I.step_idx++;
        return u;
    case Mechanism::Homeostatic:
        I.eval_no_model(spec, feature, true, I.cfg.variant == "homeostatic_adaptive");
        u = I.last_u;
        I.prev_u = u;
        I.step_idx++;
        return u;
    case Mechanism::PhysicsEnergy:
    case Mechanism::Oracle:
        u = physics_control(I.phys_ctl, spec, feature);
        break;
    case Mechanism::Mpc: {
        if (I.cfg.variant == "mpc_finite_lqr" && I.aff_ctl.has_lqr) {
            u = I.aff_ctl.u_ff;
            for (int i = 0; i < dim; ++i) u -= I.aff_ctl.K[i] * (feature[i] - spec.goal[i]);
        } else {
            const std::uint64_t pseed = mix64(I.eval_seed ^ 0x4D504350ULL ^ static_cast<std::uint64_t>(t) * 0x9E3779B97F4A7C15ULL);
            std::array<double, 12> plan{};
            u = plan_affine(I.affine, spec, feature, I.prev_plan, 0.0, I.cfg, pseed, &plan);
            I.prev_plan.fill(0.0);
            for (int k = 0; k + 1 < I.cfg.planner_horizon && k + 1 < 12; ++k)
                I.prev_plan[static_cast<std::size_t>(k)] = plan[static_cast<std::size_t>(k + 1)];
        }
        break;
    }
    case Mechanism::ActiveInference: {
        I.kf_update(feature);
        const double* xhat = I.kf_init ? I.kf_mean : feature;
        const double eweight = (I.cfg.variant == "active_inference_no_epistemic") ? 0.0 : I.cfg.epistemic_weight;
        const std::uint64_t pseed = mix64(I.eval_seed ^ 0x41435449ULL ^ static_cast<std::uint64_t>(t) * 0x9E3779B97F4A7C15ULL);
        std::array<double, 12> plan{};
        u = plan_active_inference(I.affine, I.boot, I.nboot, spec, xhat, I.prev_plan,
                                  I.cfg.complexity_weight, eweight, I.cfg, pseed, &plan);
        I.prev_plan.fill(0.0);
        for (int k = 0; k + 1 < I.cfg.planner_horizon && k + 1 < 12; ++k)
            I.prev_plan[static_cast<std::size_t>(k)] = plan[static_cast<std::size_t>(k + 1)];
        break;
    }
    case Mechanism::EquilibriumProp: {
        double xn[kMaxDim]{};
        for (int j = 0; j < dim; ++j) xn[j] = feature[j] / kScale;
        const double p = ep_forward(I.ep_w, I.featW, I.featB, dim, xn);
        u = spec.u_max * p;
        break;
    }
    case Mechanism::MlpImitation: {
        double xn[kMaxDim]{};
        for (int j = 0; j < dim; ++j) xn[j] = feature[j] / kScale;
        const double p = mlp_policy_forward(I.mlp_w, dim, I.mlp_hidden, xn);
        u = spec.u_max * p;
        break;
    }
    case Mechanism::Looped: {
        double xn[kMaxDim]{};
        for (int j = 0; j < dim; ++j) xn[j] = feature[j] / kScale;
        const double p = looped_action(I.loop_w, dim, I.mlp_hidden, std::max(1, I.cfg.loop_k), xn);
        u = spec.u_max * p;
        break;
    }
    case Mechanism::PinnMpc:
    case Mechanism::MlpSurrogateMpc: {
        const std::uint64_t pseed = mix64(I.eval_seed ^ 0x53555250ULL ^ static_cast<std::uint64_t>(t) * 0x9E3779B97F4A7C15ULL);
        std::array<double, 12> plan{};
        u = plan_surrogate(I.sur_w, dim, I.sur_hidden, spec, feature, I.cfg, pseed, &plan);
        I.prev_plan.fill(0.0);
        for (int k = 0; k + 1 < I.cfg.planner_horizon && k + 1 < 12; ++k)
            I.prev_plan[static_cast<std::size_t>(k)] = plan[static_cast<std::size_t>(k + 1)];
        break;
    }
    case Mechanism::ModelFreeEs: {
        double z[2 * kMaxDim + 1]{};
        for (int j = 0; j < dim; ++j) z[j] = feature[j] / kScale;
        for (int j = 0; j < dim; ++j) z[dim + j] = spec.goal[j] / kScale;
        z[2 * dim] = 1.0;
        const double p = es_eval(I.es_w, I.es_mlp, dim, 4, z);
        u = spec.u_max * p;
        break;
    }
    }
    if (!std::isfinite(u)) u = 0.0;
    u = clampd(u, -spec.u_max, spec.u_max);
    I.prev_u = u;
    I.step_idx++;
    return u;
}

/* ========================================================================= */
/* Dataset generation and public helpers                                     */
/* ========================================================================= */

Dataset make_dataset(const TaskSpec& in_dist_spec, std::uint64_t seed,
                     int n_transitions) {
    Dataset ds{};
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
    PhysicsControlCache oracle_ctl{};
    build_physics_control_cache(true_physics_params(in_dist_spec), in_dist_spec,
                                false, false, oracle_ctl);
    Rng rng(mix64(seed ^ 0xE7C15745ULL));
    int ep = 0;
    const int ep_len = 32;
    while (ds.n < n_transitions) {
        double x[kMaxDim]{};
        const std::uint64_t is = mix64(seed ^ (0x100ULL + static_cast<std::uint64_t>(ep) * 37ULL));
        sample_initial_state(in_dist_spec, is, x);
        ObsState obs{};
        double feat[kMaxDim]{};
        encode_feature(in_dist_spec, x, 0, obs, feat);
        const double phase = 0.13 * static_cast<double>(seed % 997ULL) +
                             0.31 * static_cast<double>(ep);
        for (int step = 0; step < ep_len && ds.n < n_transitions; ++step) {
            const double u_or = physics_control(oracle_ctl, in_dist_spec, x);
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
            u_ex = clampd(u_ex, -in_dist_spec.u_max, in_dist_spec.u_max);
            double xnext[kMaxDim]{};
            system_step(in_dist_spec, x, u_ex, step, xnext);
            double nextfeat[kMaxDim]{};
            encode_feature(in_dist_spec, xnext, step + 1, obs, nextfeat);
            for (int j = 0; j < dim; ++j) {
                ds.feat.push_back(feat[j]);
                ds.next_feat.push_back(nextfeat[j]);
            }
            ds.action.push_back(u_ex);
            ds.oracle_action.push_back(clampd(u_or / in_dist_spec.u_max, -1.0, 1.0));
            ds.n++;
            for (int j = 0; j < kMaxDim; ++j) {
                x[j] = xnext[j];
                feat[j] = nextfeat[j];
            }
        }
        ep++;
    }
    return ds;
}

double oracle_action(const TaskSpec& spec, const double* x) {
    PhysicsControlCache ctl{};
    build_physics_control_cache(true_physics_params(spec), spec, false, false, ctl);
    return physics_control(ctl, spec, x);
}

bool eval_surrogate_mlp(const std::vector<double>& weights, int dim,
                        int hidden, const double* x, double u, double u_max,
                        double* out) {
    if (!out || dim <= 0 || dim > kMaxDim || hidden <= 0) return false;
    const int need = (dim + 1) * hidden + hidden + dim * hidden + dim;
    if (static_cast<int>(weights.size()) != need) return false;
    double in[kMaxDim + 1]{};
    for (int j = 0; j < dim; ++j) in[j] = x[j] / kScale;
    in[dim] = u / u_max;
    double o[kMaxDim]{};
    surrogate_forward(weights, dim, hidden, in, o);
    for (int j = 0; j < dim; ++j) {
        out[j] = o[j] * kScale;
        if (!std::isfinite(out[j])) return false;
    }
    return true;
}

int surrogate_param_count(int dim, int hidden) {
    return (dim + 1) * hidden + hidden + dim * hidden + dim;
}

const std::vector<ArmSpec>& arm_catalog() {
    static const std::vector<ArmSpec> arms = {
        {"physics_energy_lqr", Mechanism::PhysicsEnergy, "physics_energy_lqr", true, false},
        {"physics_energy_pd", Mechanism::PhysicsEnergy, "physics_energy_pd", true, false},
        {"mpc_shooting", Mechanism::Mpc, "mpc_shooting", true, false},
        {"mpc_finite_lqr", Mechanism::Mpc, "mpc_finite_lqr", true, false},
        {"active_inference_full", Mechanism::ActiveInference, "active_inference_full", true, false},
        {"active_inference_no_epistemic", Mechanism::ActiveInference, "active_inference_no_epistemic", true, false},
        {"equilibrium_prop", Mechanism::EquilibriumProp, "equilibrium_prop", true, false},
        {"equilibrium_prop_beta2", Mechanism::EquilibriumProp, "equilibrium_prop_beta2", true, false},
        {"homeostatic_adaptive", Mechanism::Homeostatic, "homeostatic_adaptive", true, false},
        {"homeostatic_fixed_pi", Mechanism::Homeostatic, "homeostatic_fixed_pi", true, false},
        {"pinn_mpc", Mechanism::PinnMpc, "pinn_mpc", true, false},
        {"pinn_mpc_w15", Mechanism::PinnMpc, "pinn_mpc_w15", true, false},
        {"mlp_surrogate_mpc", Mechanism::MlpSurrogateMpc, "mlp_surrogate_mpc", false, false},
        {"mlp_imitation", Mechanism::MlpImitation, "mlp_imitation", false, false},
        {"looped_shared_k2", Mechanism::Looped, "looped_shared_k2", false, false},
        {"looped_shared_k4", Mechanism::Looped, "looped_shared_k4", false, false},
        {"model_free_es_linear", Mechanism::ModelFreeEs, "model_free_es_linear", false, false},
        {"model_free_es_mlp", Mechanism::ModelFreeEs, "model_free_es_mlp", false, false},
        {"reactive_pid", Mechanism::ReactivePid, "reactive_pid", false, false},
        {"random", Mechanism::Random, "random", false, false},
        {"oracle_true_model", Mechanism::Oracle, "oracle_true_model", false, true},
    };
    return arms;
}

ControllerConfig config_for_arm(const ArmSpec& arm) {
    ControllerConfig cfg{};
    cfg.mechanism = arm.mechanism;
    cfg.variant = arm.variant;
    cfg.lr = 0.01;
    cfg.epochs = 100;
    cfg.planner_horizon = 6;
    cfg.planner_samples = 32;
    cfg.planner_iters = 2;
    cfg.epistemic_weight = 0.15;
    cfg.complexity_weight = 0.02;
    if (arm.mechanism == Mechanism::EquilibriumProp) {
        cfg.epochs = 120;
        cfg.lr = 0.01;
        cfg.ep_beta = (arm.variant == "equilibrium_prop_beta2") ? 2.0 : 1.0;
    } else if (arm.mechanism == Mechanism::MlpImitation) {
        cfg.epochs = 120;
    } else if (arm.mechanism == Mechanism::Looped) {
        cfg.epochs = 120;
        cfg.loop_k = (arm.variant == "looped_shared_k2") ? 2 : 4;
    } else if (arm.mechanism == Mechanism::PinnMpc) {
        cfg.epochs = 400;
        cfg.phys_weight = (arm.variant == "pinn_mpc_w15") ? 1.5 : 0.5;
    } else if (arm.mechanism == Mechanism::MlpSurrogateMpc) {
        cfg.epochs = 400;
        cfg.phys_weight = 0.0;
    } else if (arm.mechanism == Mechanism::ActiveInference) {
        cfg.epistemic_weight = (arm.variant == "active_inference_no_epistemic") ? 0.0 : 0.15;
    }
    return cfg;
}

} // namespace cyber::frontier::p2physics
