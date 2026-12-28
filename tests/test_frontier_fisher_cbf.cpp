/* Standalone tests for E08 Fisher-Rao natural gradient + active-inference
 * CBF-QP self-tuner (Plan 31 Wave 12, lane P31-L12.2, CW_31_28).
 *
 * Build:
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude tests/test_frontier_fisher_cbf.cpp \
 *       src/cognitive/frontier_fisher_cbf.cpp -o /tmp/opencode/p31l122_test && \
 *   /tmp/opencode/p31l122_test
 *
 * Covers: 10,000 adversarial random gradients with zero floor breaches,
 * Euclidean (F = I) ablation vs natural gradient on a rescaled coupled
 * quadratic, AVX2 vs scalar Cholesky parity, exact fail-closed u = 0 on
 * infeasible constraints, and long-double KKT residual < 1e-10.
 */

#include "cyber/frontier_fisher_cbf.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>

using namespace cyber::frontier;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

using u32 = std::uint32_t;

std::uniform_real_distribution<double> uniform01() {
    return std::uniform_real_distribution<double>(0.0, 1.0);
}

/* Affine floor h_k(theta) = offset_k + a_k^T theta, exactly the CBF model. */
struct AffineFloors {
    u32 p = 0;
    u32 m = 0;
    double a[kMaxCbfConstraints * kMaxTunables]{};
    double offset[kMaxCbfConstraints]{};
};

double affine_barrier(void* ctx, const double* theta, u32 p, u32 k) {
    const auto* f = static_cast<const AffineFloors*>(ctx);
    double s = f->offset[k];
    for (u32 i = 0; i < p; ++i) s += f->a[k * p + i] * theta[i];
    return s;
}

void random_spd(std::mt19937_64& rng, u32 p, double lambda, double* f) {
    double a[kMaxTunables * kMaxTunables];
    std::uniform_real_distribution<double> uni(-1.0, 1.0);
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = 0; j < p; ++j) a[i * p + j] = uni(rng);
    }
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = 0; j < p; ++j) {
            double s = 0.0;
            for (u32 k = 0; k < p; ++k) s += a[i * p + k] * a[j * p + k];
            f[i * p + j] = s;
        }
    }
    for (u32 i = 0; i < p; ++i) f[i * p + i] += lambda;
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = i + 1; j < p; ++j) f[j * p + i] = f[i * p + j];
    }
}

/* ========================================================================== */
/* 1. 10,000 adversarial gradients, zero floor breaches                        */
/* ========================================================================== */
void test_adversarial_gradients() {
    std::mt19937_64 rng(0x5eedf15cULL);
    std::uniform_real_distribution<double> uni(-1.0, 1.0);
    constexpr u32 kTrials = 10000;

    u32 breaches = 0;
    u32 invariance_failures = 0;
    u32 backtracked = 0;
    u32 fail_closed = 0;
    u32 trust_active = 0;
    u32 nonzero_steps = 0;

    AffineFloors floors;
    for (u32 trial = 0; trial < kTrials; ++trial) {
        const u32 p = 2 + static_cast<u32>(rng() % 7);
        const u32 m = 3 + static_cast<u32>(rng() % 4);
        FisherCbfState st;
        st.p = p;
        st.m_constraints = m;
        floors.p = p;
        floors.m = m;

        for (u32 i = 0; i < p; ++i) st.theta[i] = 2.0 * uni(rng);
        random_spd(rng, p, 0.05 + uniform01()(rng), st.fisher);

        for (u32 k = 0; k < m; ++k) {
            for (u32 i = 0; i < p; ++i) floors.a[k * p + i] = uni(rng);
            const double h = 0.1 + 2.0 * uniform01()(rng);
            double off = h;
            for (u32 i = 0; i < p; ++i) off -= floors.a[k * p + i] * st.theta[i];
            floors.offset[k] = off;
            st.cbf_h[k] = h;
            st.cbf_gamma[k] = 0.05 + 0.95 * uniform01()(rng);
            for (u32 i = 0; i < p; ++i) st.cbf_grad[k * p + i] = floors.a[k * p + i];
        }

        /* Adversarial expected-free-energy gradients. */
        const double scale = std::pow(10.0, -2.0 + 6.0 * uniform01()(rng));
        const u32 mode = static_cast<u32>(rng() % 5);
        if (mode == 0) {
            for (u32 i = 0; i < p; ++i) st.grad_efe[i] = scale * uni(rng);
        } else if (mode == 1) {
            const u32 k = static_cast<u32>(rng() % m);
            for (u32 i = 0; i < p; ++i) st.grad_efe[i] = -scale * floors.a[k * p + i];
        } else if (mode == 2) {
            double r[kMaxTunables];
            for (u32 i = 0; i < p; ++i) r[i] = uni(rng);
            for (u32 i = 0; i < p; ++i) {
                double s = 0.0;
                for (u32 j = 0; j < p; ++j) s += st.fisher[i * p + j] * r[j];
                st.grad_efe[i] = scale * s;
            }
        } else if (mode == 3) {
            for (u32 i = 0; i < p; ++i) {
                st.grad_efe[i] = scale * (uni(rng) + uni(rng) + uni(rng));
            }
        } else {
            /* Push down every floor at once with alternating signs. */
            for (u32 i = 0; i < p; ++i) {
                double s = 0.0;
                for (u32 k = 0; k < m; ++k) s += ((k & 1u) ? 1.0 : -1.0) * floors.a[k * p + i];
                st.grad_efe[i] = scale * s;
            }
        }

        const double eta = std::pow(10.0, -2.0 + 3.0 * uniform01()(rng));
        st.kl_trust_radius = (uniform01()(rng) < 0.7)
                                 ? 1e6
                                 : std::pow(10.0, -3.0 + 3.0 * uniform01()(rng));

        const CbfQpResult r = safe_fisher_step(st, eta, affine_barrier, &floors);
        if (r.backtracked) ++backtracked;
        if (r.fail_closed) ++fail_closed;
        if (r.trust_active) ++trust_active;
        double unorm2 = 0.0;
        for (u32 i = 0; i < p; ++i) unorm2 += r.u[i] * r.u[i];
        if (unorm2 > 0.0) ++nonzero_steps;

        double next[kMaxTunables];
        for (u32 i = 0; i < p; ++i) next[i] = st.theta[i] + r.u[i];

        for (u32 k = 0; k < m; ++k) {
            const double h1 = affine_barrier(&floors, next, p, k);
            if (h1 < 0.0) {
                ++breaches;
                if (breaches <= 3) {
                    std::printf("  breach trial=%u floor=%u h_next=%.17g\n", trial, k, h1);
                }
            }
        }
        const ForwardInvarianceReport rep =
            check_forward_invariance(st.theta, r.u, p, st, affine_barrier, &floors);
        if (!rep.holds) ++invariance_failures;
    }

    std::printf("[1] adversarial: trials=%u breaches=%u invariance_failures=%u "
                "backtracked=%u fail_closed=%u trust_active=%u nonzero_steps=%u\n",
                kTrials, breaches, invariance_failures, backtracked, fail_closed, trust_active,
                nonzero_steps);
    CHECK(breaches == 0);
    CHECK(invariance_failures == 0);
    CHECK(nonzero_steps > kTrials / 2);
}

/* ========================================================================== */
/* 2. Euclidean ablation vs natural gradient on a rescaled coupled quadratic   */
/* ========================================================================== */
u32 converge_iterations(const double* metric, const double* hessian, const double* theta_star,
                        double eta, u32 p, u32 cap) {
    FisherCbfState st;
    st.p = p;
    st.m_constraints = 0;
    st.kl_trust_radius = 1e9;
    std::memcpy(st.fisher, metric, sizeof(double) * p * p);
    double theta[kMaxTunables];
    for (u32 i = 0; i < p; ++i) theta[i] = (i == 0) ? 1.0 : -1.0;

    for (u32 it = 0; it < cap; ++it) {
        double err2 = 0.0;
        for (u32 i = 0; i < p; ++i) {
            const double d = theta[i] - theta_star[i];
            err2 += d * d;
        }
        if (std::sqrt(err2) <= 1e-10) return it;
        for (u32 i = 0; i < p; ++i) {
            double g = 0.0;
            for (u32 j = 0; j < p; ++j) g += hessian[i * p + j] * (theta[j] - theta_star[j]);
            st.grad_efe[i] = g;
        }
        const CbfQpResult r = solve_fisher_cbf_qp(st, eta);
        for (u32 i = 0; i < p; ++i) theta[i] += r.u[i];
    }
    return cap;
}

void test_euclidean_ablation() {
    constexpr u32 p = 2;
    constexpr u32 cap = 400000;
    /* A = R diag(1, 1000) R^T: condition number 1e3, coupled by a rotation. */
    const double lam[p] = {1.0, 1000.0};
    const double th = 0.5;
    const double cs = std::cos(th);
    const double sn = std::sin(th);
    double rot[p * p] = {cs, -sn, sn, cs};
    double a[p * p];
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = 0; j < p; ++j) {
            double s = 0.0;
            for (u32 k = 0; k < p; ++k) s += rot[i * p + k] * lam[k] * rot[j * p + k];
            a[i * p + j] = s;
        }
    }
    const double theta_star[p] = {0.3, 0.2};
    const double identity[p * p] = {1.0, 0.0, 0.0, 1.0};

    const u32 nat_iters = converge_iterations(a, a, theta_star, 1.0, p, cap);
    const double eta_euclid = 2.0 / (lam[0] + lam[1]); /* optimal Euclidean step */
    const u32 euc_iters = converge_iterations(identity, a, theta_star, eta_euclid, p, cap);
    const double factor = static_cast<double>(euc_iters) / static_cast<double>(nat_iters);

    std::printf("[2] ablation: natural_iters=%u euclidean_iters=%u factor=%.1fx\n",
                nat_iters, euc_iters, factor);
    CHECK(nat_iters <= 3);
    CHECK(euc_iters < cap);
    CHECK(factor >= 10.0);
}

/* ========================================================================== */
/* 3. AVX2 Cholesky == scalar oracle                                           */
/* ========================================================================== */
void test_cholesky_parity() {
    std::mt19937_64 rng(0xc401ec5ULL);
    std::uniform_real_distribution<double> uni(-1.0, 1.0);
    const u32 sizes[] = {1, 2, 3, 4, 5, 7, 8, 13, 16, 31, 32, 33, 48, 64};
    double worst_rel = 0.0;
    double worst_recon = 0.0;
    u32 checked = 0;

    for (u32 si = 0; si < sizeof(sizes) / sizeof(sizes[0]); ++si) {
        const u32 n = sizes[si];
        double a[kMaxTunables * kMaxTunables];
        double b[kMaxTunables * kMaxTunables];
        double ls[kMaxTunables * kMaxTunables];
        double la[kMaxTunables * kMaxTunables];
        for (u32 i = 0; i < n; ++i) {
            for (u32 j = 0; j < n; ++j) b[i * n + j] = uni(rng);
        }
        for (u32 i = 0; i < n; ++i) {
            for (u32 j = 0; j < n; ++j) {
                double s = 0.0;
                for (u32 k = 0; k < n; ++k) s += b[i * n + k] * b[j * n + k];
                a[i * n + j] = s;
            }
        }
        for (u32 i = 0; i < n; ++i) a[i * n + i] += static_cast<double>(n);

        CHECK(cholesky_scalar(a, n, ls));
        CHECK(cholesky_avx2(a, n, la));
        for (u32 i = 0; i < n; ++i) {
            for (u32 j = 0; j <= i; ++j) {
                const double denom = std::max(1.0, std::fabs(ls[i * n + j]));
                worst_rel = std::max(worst_rel, std::fabs(la[i * n + j] - ls[i * n + j]) / denom);
            }
        }
        /* Reconstruction error ||L L^T - A||_inf / ||A||_inf of the AVX2 factor. */
        double anorm = 0.0;
        for (u32 i = 0; i < n; ++i) {
            for (u32 j = 0; j < n; ++j) anorm = std::max(anorm, std::fabs(a[i * n + j]));
        }
        for (u32 i = 0; i < n; ++i) {
            for (u32 j = 0; j < n; ++j) {
                double s = 0.0;
                for (u32 k = 0; k < n; ++k) s += la[i * n + k] * la[j * n + k];
                worst_recon = std::max(worst_recon, std::fabs(s - a[i * n + j]) / anorm);
            }
        }
        ++checked;
    }
    std::printf("[3] cholesky: matrices=%u max_rel_diff=%.3e max_recon_rel=%.3e\n",
                checked, worst_rel, worst_recon);
    CHECK(worst_rel <= 1e-12);
    CHECK(worst_recon <= 1e-12);
}

/* ========================================================================== */
/* 4. Infeasible constraints fail closed to exactly u = 0                      */
/* ========================================================================== */
void test_infeasible_fail_closed() {
    {
        FisherCbfState st;
        st.p = 2;
        st.m_constraints = 1;
        st.kl_trust_radius = 0.01;
        st.fisher[0] = 1.0;
        st.fisher[3] = 1.0;
        st.grad_efe[0] = 0.0;
        st.grad_efe[1] = 0.0;
        st.cbf_h[0] = -10.0;
        st.cbf_grad[0] = 1.0; /* grad h = (1, 0) */
        st.cbf_gamma[0] = 0.25;

        const CbfQpResult r = solve_fisher_cbf_qp(st, 1.0);
        std::printf("[4] trust-infeasible: fail_closed=%d u=(%.17g, %.17g)\n",
                    static_cast<int>(r.fail_closed), r.u[0], r.u[1]);
        CHECK(r.fail_closed);
        CHECK(r.u[0] == 0.0 && r.u[1] == 0.0);
    }
    {
        /* Empty halfspace intersection: v0 >= 1 and v0 <= -1. */
        FisherCbfState st;
        st.p = 2;
        st.m_constraints = 2;
        st.kl_trust_radius = 1.0;
        st.fisher[0] = 1.0;
        st.fisher[3] = 1.0;
        st.grad_efe[0] = 0.0;
        st.grad_efe[1] = 0.0;
        st.cbf_h[0] = -1.0;
        st.cbf_grad[0] = 1.0;
        st.cbf_gamma[0] = 1.0;
        st.cbf_h[1] = -1.0;
        st.cbf_grad[2] = -1.0;
        st.cbf_gamma[1] = 1.0;

        const CbfQpResult r = solve_fisher_cbf_qp(st, 1.0);
        std::printf("[4] empty-halfspaces: fail_closed=%d u=(%.17g, %.17g)\n",
                    static_cast<int>(r.fail_closed), r.u[0], r.u[1]);
        CHECK(r.fail_closed);
        CHECK(r.u[0] == 0.0 && r.u[1] == 0.0);
    }
}

/* ========================================================================== */
/* 5. KKT residual < 1e-10 on feasible cases                                   */
/* ========================================================================== */
void test_kkt_residual() {
    std::mt19937_64 rng(0x4b4b1234ULL);
    std::uniform_real_distribution<double> uni(-1.0, 1.0);
    constexpr u32 kCases = 24;
    double worst = 0.0;
    u32 feasible_cases = 0;

    for (u32 trial = 0; trial < kCases; ++trial) {
        const u32 p = 2 + static_cast<u32>(rng() % 5);
        const u32 m = 2 + static_cast<u32>(rng() % 4);
        FisherCbfState st;
        st.p = p;
        st.m_constraints = m;
        random_spd(rng, p, 0.1 + uniform01()(rng), st.fisher);
        for (u32 i = 0; i < p; ++i) st.grad_efe[i] = 2.0 * uni(rng);
        for (u32 k = 0; k < m; ++k) {
            for (u32 i = 0; i < p; ++i) st.cbf_grad[k * p + i] = uni(rng);
            st.cbf_h[k] = 0.2 + uniform01()(rng);
            st.cbf_gamma[k] = 0.1 + 0.9 * uniform01()(rng);
        }
        const double deltas[] = {0.05, 0.2, 1.0, 1e6};
        st.kl_trust_radius = deltas[trial % 4];
        const double eta = 0.5 + 1.5 * uniform01()(rng);

        const CbfQpResult r = solve_fisher_cbf_qp(st, eta);
        CHECK(r.feasible);
        if (r.feasible) {
            ++feasible_cases;
            worst = std::max(worst, r.kkt_residual);
            if (r.kkt_residual >= 1e-10) {
                std::printf("  kkt case=%u p=%u m=%u delta=%.1e residual=%.3e\n", trial, p, m,
                            st.kl_trust_radius, r.kkt_residual);
            }
        } else {
            double max_viol = 0.0;
            for (u32 k = 0; k < m; ++k) {
                double sl = st.cbf_gamma[k] * st.cbf_h[k];
                for (u32 i = 0; i < p; ++i) sl += st.cbf_grad[k * p + i] * r.u[i];
                max_viol = std::max(max_viol, -sl);
            }
            std::printf("  infeasible case=%u p=%u m=%u delta=%.1e fail_closed=%d "
                        "trust_active=%d nu=%.3g metric=%.3e viol=%.3e kkt=%.3e\n",
                        trial, p, m, st.kl_trust_radius, static_cast<int>(r.fail_closed),
                        static_cast<int>(r.trust_active), r.nu, r.trust_metric, max_viol,
                        r.kkt_residual);
        }
    }
    std::printf("[5] kkt: feasible=%u/%u worst_residual=%.3e\n", feasible_cases, kCases, worst);
    CHECK(feasible_cases == kCases);
    CHECK(worst < 1e-10);
}

/* ========================================================================== */
/* Non-vacuity: EFE gradient vs finite differences, Fisher SPD                 */
/* ========================================================================== */
void test_non_vacuity() {
    std::mt19937_64 rng(0xefe0efe0ULL);
    std::uniform_real_distribution<double> uni(-1.0, 1.0);
    constexpr u32 p = 5;
    double theta[p];
    double mu[p];
    double precision[p * p];
    for (u32 i = 0; i < p; ++i) {
        theta[i] = 2.0 * uni(rng);
        mu[i] = uni(rng);
    }
    random_spd(rng, p, 0.5, precision);

    const double kappa = 0.7;
    const double s0 = 1.3;
    const EfeValue e = expected_free_energy_gradient(theta, mu, precision, kappa, s0, p);

    double worst = 0.0;
    for (u32 i = 0; i < p; ++i) {
        const double eps = 1e-6;
        double tp[p];
        double tm[p];
        std::memcpy(tp, theta, sizeof(tp));
        std::memcpy(tm, theta, sizeof(tm));
        tp[i] += eps;
        tm[i] -= eps;
        const double gp = expected_free_energy_gradient(tp, mu, precision, kappa, s0, p).value;
        const double gm = expected_free_energy_gradient(tm, mu, precision, kappa, s0, p).value;
        const double fd = (gp - gm) / (2.0 * eps);
        worst = std::max(worst, std::fabs(fd - e.grad[i]) / std::max(1.0, std::fabs(fd)));
    }

    /* Fisher from random Jacobian samples must be symmetric and SPD. */
    constexpr u32 n_samples = 40;
    double jac[n_samples * kMaxTunables];
    for (u32 t = 0; t < n_samples; ++t) {
        for (u32 i = 0; i < p; ++i) jac[t * p + i] = uni(rng);
    }
    double fisher[kMaxTunables * kMaxTunables];
    CHECK(build_damped_fisher(jac, n_samples, p, 0.25, fisher));
    double l[kMaxTunables * kMaxTunables];
    CHECK(cholesky_avx2(fisher, p, l));
    double sym = 0.0;
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = 0; j < p; ++j) {
            sym = std::max(sym, std::fabs(fisher[i * p + j] - fisher[j * p + i]));
        }
    }
    /* Direct long-double reference for the metric. */
    double ref_err = 0.0;
    for (u32 i = 0; i < p; ++i) {
        for (u32 j = 0; j < p; ++j) {
            long double s = (i == j) ? 0.25L : 0.0L;
            for (u32 t = 0; t < n_samples; ++t) {
                s += static_cast<long double>(jac[t * p + i]) *
                     static_cast<long double>(jac[t * p + j]) / n_samples;
            }
            ref_err = std::max(ref_err, std::fabs(static_cast<double>(s) - fisher[i * p + j]));
        }
    }
    std::printf("[nv] efe_grad_rel_err=%.3e fisher_sym=%.3e fisher_ref_err=%.3e\n", worst, sym,
                ref_err);
    CHECK(worst < 1e-6);
    CHECK(sym == 0.0);
    CHECK(ref_err < 1e-13);
}

} // namespace

int main() {
    test_adversarial_gradients();
    test_euclidean_ablation();
    test_cholesky_parity();
    test_infeasible_fail_closed();
    test_kkt_residual();
    test_non_vacuity();
    if (g_failures != 0) {
        std::printf("FAILED: %d check(s)\n", g_failures);
        return 1;
    }
    std::printf("PASS\n");
    return 0;
}
