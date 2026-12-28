/*
 * Standalone tests for cyber::science.
 *
 * Build:
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_science.cpp \
 *       src/cognitive/science.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/b29 && /tmp/b29
 */

#include "cyber/science.hpp"

#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", name);
    }
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

std::uint64_t bits(double x) { return std::bit_cast<std::uint64_t>(x); }

bool bit_equal(const cyber::science::Vec& a, const cyber::science::Vec& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (bits(a[i]) != bits(b[i])) return false;
    }
    return true;
}

/* Dense row-major symmetric matrix -> CSR (only non-zeros stored). */
cyber::science::CsrMatrix dense_to_csr(const cyber::science::Vec& A,
                                      std::size_t n) {
    cyber::science::CsrMatrix C;
    C.rows = n;
    C.cols = n;
    C.row_ptr.push_back(0);
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < n; ++j) {
            const double v = A[i * n + j];
            if (v != 0.0) {
                C.col_idx.push_back(static_cast<std::uint32_t>(j));
                C.values.push_back(v);
            }
        }
        C.row_ptr.push_back(C.col_idx.size());
    }
    return C;
}

/* Combinatorial Laplacian of the path graph on n vertices: eigenvalues
 * 2 - 2 cos(k pi / n), k = 0 .. n-1. */
cyber::science::CsrMatrix path_laplacian(std::size_t n) {
    cyber::science::CsrMatrix L;
    L.rows = n;
    L.cols = n;
    L.row_ptr.push_back(0);
    for (std::size_t i = 0; i < n; ++i) {
        if (i > 0) {
            L.col_idx.push_back(static_cast<std::uint32_t>(i - 1));
            L.values.push_back(-1.0);
        }
        L.col_idx.push_back(static_cast<std::uint32_t>(i));
        L.values.push_back((i == 0 || i + 1 == n) ? 1.0 : 2.0);
        if (i + 1 < n) {
            L.col_idx.push_back(static_cast<std::uint32_t>(i + 1));
            L.values.push_back(-1.0);
        }
        L.row_ptr.push_back(L.col_idx.size());
    }
    return L;
}

} // namespace

int main() {
    using namespace cyber::science;

    constexpr double kPi = 3.141592653589793238462643383279502884;

    /* ---------------- matmul / SpMV AVX2 bit parity ---------------- */
    {
        const std::size_t M = 7, N = 5, K = 9;
        Vec A(M * K), B(K * N);
        for (std::size_t i = 0; i < A.size(); ++i) A[i] = std::sin(0.3 * double(i + 1)) * 3.0;
        for (std::size_t i = 0; i < B.size(); ++i) B[i] = std::cos(0.17 * double(i + 2)) * 2.0;
        auto r = matmul(A, B, M, N, K);
        check(r.ok, "matmul ok");
        const Vec ref = matmul_scalar(A, B, M, N, K);
        check(bit_equal(r.value, ref), "matmul AVX2 bit-parity with scalar oracle");
        check(!matmul(A, B, M, N, K + 1).ok, "matmul dimension mismatch NODATA");

        CsrMatrix S;
        S.rows = 5;
        S.cols = 7;
        S.row_ptr = {0, 3, 3, 8, 11, 13};
        S.col_idx = {0, 2, 6, 1, 3, 4, 5, 6, 0, 2, 3, 1, 5};
        S.values = {1.5, -2.0, 0.25, 3.0, 1.25, -0.5, 2.0, -1.0,
                    0.75, 4.0, -3.0, 2.5, 1.0};
        Vec x(7);
        for (std::size_t i = 0; i < x.size(); ++i) x[i] = std::sin(0.41 * double(i + 1));
        auto sr = spmv_csr(S, x);
        check(sr.ok, "spmv ok");
        check(bit_equal(sr.value, spmv_csr_scalar(S, x)),
              "spmv AVX2 bit-parity with scalar oracle");

        CsrMatrix bad = S;
        bad.cols = 6;
        check(!spmv_csr(bad, x).ok, "spmv column out of range NODATA");
    }

    /* ---------------- Cholesky ---------------- */
    {
        const Vec A = {4, 12, -16,
                       12, 37, -43,
                       -16, -43, 98};
        auto r = cholesky(A, 3);
        check(r.ok, "cholesky PD ok");
        const Vec want = {2, 0, 0,
                          6, 1, 0,
                          -8, 5, 3};
        bool good = r.ok;
        for (std::size_t i = 0; i < want.size() && good; ++i) {
            good = near(r.value[i], want[i], 1e-12);
        }
        check(good, "cholesky known factor L");

        const Vec nonpd = {1, 2, 2, 1};
        auto nr = cholesky(nonpd, 2);
        check(!nr.ok && nr.code == NoData::NotPositiveDefinite,
              "cholesky rejects non-PD");

        const Vec nonsym = {1, 2, 0, 1};
        auto sr = cholesky(nonsym, 2);
        check(!sr.ok && sr.code == NoData::InvalidInput, "cholesky rejects non-symmetric");
    }

    /* ---------------- LU ---------------- */
    {
        const Vec A = {3, 2, -1,
                       2, -2, 4,
                       -1, 0.5, -1};
        const Vec b = {1, -2, 0};
        auto r = lu_solve(A, b, 3);
        check(r.ok, "lu_solve ok");
        check(r.ok && near(r.value[0], 1.0, 1e-12) &&
                  near(r.value[1], -2.0, 1e-12) && near(r.value[2], -2.0, 1e-12),
              "lu_solve known system to 1e-12");

        const Vec sing = {1, 2, 2, 4};
        auto sr = lu_solve(sing, {1, 2}, 2);
        check(!sr.ok && sr.code == NoData::Singular, "lu_solve singular NODATA");
    }

    /* ---------------- Jacobi eigen ---------------- */
    {
        const Vec A = {2, 1, 1, 2};
        auto r = jacobi_eigen(A, 2);
        check(r.ok, "jacobi_eigen ok");
        bool vals = r.ok && ((near(r.values[0], 1.0, 1e-10) &&
                              near(r.values[1], 3.0, 1e-10)) ||
                             (near(r.values[0], 3.0, 1e-10) &&
                              near(r.values[1], 1.0, 1e-10)));
        check(vals, "jacobi_eigen eigenvalues {1,3}");
        /* residual ||A v - lambda v|| */
        bool resid = r.ok;
        if (resid) {
            for (std::size_t j = 0; j < 2; ++j) {
                const double l = r.values[j];
                const double v0 = r.vectors[0 * 2 + j];
                const double v1 = r.vectors[1 * 2 + j];
                const double e0 = (2 * v0 + 1 * v1) - l * v0;
                const double e1 = (1 * v0 + 2 * v1) - l * v1;
                resid = resid && near(e0, 0.0, 1e-9) && near(e1, 0.0, 1e-9);
            }
        }
        check(resid, "jacobi_eigen residuals small");
    }

    /* ---------------- Conjugate gradient ---------------- */
    {
        const Vec A = {4, 1, 0,
                       1, 3, 1,
                       0, 1, 2};
        const Vec b = {1, 2, 3};
        auto r = conjugate_gradient(A, b, 3, 1e-14, 100);
        check(r.ok, "conjugate_gradient ok");
        bool good = r.ok;
        if (good) {
            for (std::size_t i = 0; i < 3; ++i) {
                double s = 0;
                for (std::size_t j = 0; j < 3; ++j) s += A[i * 3 + j] * r.value[j];
                good = good && near(s, b[i], 1e-10);
            }
        }
        check(good, "conjugate_gradient solves SPD system");
        const Vec indef = {1, 0, 0, -1};
        auto ir = conjugate_gradient(indef, {1, 1}, 2, 1e-12, 10);
        check(!ir.ok, "conjugate_gradient indefinite NODATA");
    }

    /* ---------------- RK4 convergence ---------------- */
    {
        const OdeFunc f = [](double, const Vec& y) { return Vec{-y[0]}; };
        const Vec y0 = {1.0};
        auto r1 = rk4(f, y0, 0.0, 1.0, 0.1);
        auto r2 = rk4(f, y0, 0.0, 1.0, 0.05);
        check(r1.ok && r2.ok, "rk4 ok");
        const double exact = std::exp(-1.0);
        const double e1 = std::abs(r1.y[0] - exact);
        const double e2 = std::abs(r2.y[0] - exact);
        const double slope = std::log2(e1 / e2);
        std::printf("       rk4 h=0.1 err=%.3e  h=0.05 err=%.3e  slope=%.3f\n",
                    e1, e2, slope);
        check(slope > 3.5 && slope < 4.5, "rk4 global error is O(h^4)");
        check(!rk4(f, y0, 0.0, 1.0, -0.1).ok, "rk4 bad step NODATA");
    }

    /* ---------------- RKF45 adaptivity + implicit Euler stiffness ------- */
    {
        const OdeFunc f = [](double t, const Vec& y) {
            return Vec{-20.0 * (y[0] - std::sin(t))};
        };
        auto r = rkf45(f, {1.0}, 0.0, 2.0, 0.5, 1e-8);
        check(r.ok, "rkf45 ok on stiff-ish problem");
        auto ref = rk4(f, {1.0}, 0.0, 2.0, 1e-3);
        check(ref.ok, "rk4 reference ok");
        if (r.ok && ref.ok) {
            std::printf("       rkf45 steps=%zu h_last=%.4e err_vs_ref=%.3e\n",
                        r.steps, r.h_last, std::abs(r.y[0] - ref.y[0]));
            check(r.steps > 4, "rkf45 adapts (more than fixed-h step count)");
            check(std::abs(r.h_last - 0.5) > 1e-12, "rkf45 changed the step size");
            check(std::abs(r.y[0] - ref.y[0]) < 1e-5, "rkf45 accurate vs reference");
        }

        const OdeFunc stiff = [](double, const Vec& y) { return Vec{-100.0 * y[0]}; };
        auto er = rk4(stiff, {1.0}, 0.0, 1.0, 0.1);
        auto ir = implicit_euler(stiff, {1.0}, 0.0, 1.0, 0.1);
        check(er.ok && ir.ok, "stiff integrators ran");
        std::printf("       stiff: rk4=%.3e implicit_euler=%.3e\n", er.y[0], ir.y[0]);
        check(er.ok && std::abs(er.y[0]) > 1e6, "rk4 diverges on stiff system");
        check(ir.ok && std::isfinite(ir.y[0]) && ir.y[0] > 0.0 && ir.y[0] < 1e-6,
              "implicit Euler stable on stiff system");
    }

    /* ---------------- FFT ---------------- */
    {
        const std::size_t N = 16;
        std::vector<Complex> x(N);
        for (std::size_t i = 0; i < N; ++i) {
            x[i] = Complex(std::sin(0.3 * double(i)) + 0.1 * double(i),
                           std::cos(0.11 * double(i)) - 0.2);
        }
        auto fw = fft(x);
        check(fw.ok, "fft ok");
        auto back = ifft(fw.value);
        check(back.ok, "ifft ok");
        double maxerr = 0.0;
        if (back.ok) {
            for (std::size_t i = 0; i < N; ++i) maxerr = std::max(maxerr, std::abs(back.value[i] - x[i]));
        }
        std::printf("       fft round-trip max err = %.3e\n", maxerr);
        check(maxerr < 1e-9, "fft round-trip error < 1e-9");

        double time_energy = 0.0, freq_energy = 0.0;
        if (fw.ok) {
            for (const Complex& c : x) time_energy += std::norm(c);
            for (const Complex& c : fw.value) freq_energy += std::norm(c);
            freq_energy /= double(N);
        }
        check(near(time_energy, freq_energy, 1e-12 * std::max(1.0, time_energy)),
              "fft Parseval holds");

        Vec rx(N);
        for (std::size_t i = 0; i < N; ++i) rx[i] = std::sin(0.21 * double(i));
        auto rr = rfft(rx);
        check(rr.ok, "rfft ok");
        auto ri = irfft(rr.value, N);
        double rerr = 0.0;
        if (ri.ok) {
            for (std::size_t i = 0; i < N; ++i) rerr = std::max(rerr, std::abs(ri.value[i] - rx[i]));
        }
        check(rerr < 1e-9, "real FFT round-trip error < 1e-9");
        check(!fft(std::vector<Complex>(6)).ok, "fft non-power-of-two NODATA");
    }

    /* ---------------- Monte Carlo ---------------- */
    {
        const auto sinf = [](double x) { return std::sin(x); };
        Xoshiro256 rng(12345);
        McResult r = mc_integrate(sinf, 0.0, kPi, 200000, rng);
        check(r.ok, "mc_integrate ok");
        std::printf("       MC sin mean=%.6f stderr=%.3e (exact 2)\n", r.mean, r.stderr);
        check(r.ok && std::abs(r.mean - 2.0) <= 3.0 * r.stderr,
              "MC integral of sin within 3 standard errors of 2");

        Xoshiro256 rng2(12345);
        McResult a = mc_integrate_antithetic(sinf, 0.0, kPi, 200000, rng2);
        check(a.ok, "mc_integrate_antithetic ok");
        std::printf("       MC antithetic mean=%.6f stderr=%.3e\n", a.mean, a.stderr);
        check(a.ok && std::abs(a.mean - 2.0) <= 3.0 * a.stderr,
              "antithetic MC within 3 standard errors of 2");

        /* Antithetic pairs genuinely reduce variance for a monotone integrand. */
        const auto expf = [](double x) { return std::exp(x); };
        Xoshiro256 pr(777);
        Xoshiro256 ar(777);
        McResult plain_e = mc_integrate(expf, 0.0, 1.0, 40000, pr);
        McResult anti_e = mc_integrate_antithetic(expf, 0.0, 1.0, 40000, ar);
        std::printf("       exp: plain stderr=%.3e antithetic stderr=%.3e\n",
                    plain_e.stderr, anti_e.stderr);
        check(plain_e.ok && anti_e.ok && anti_e.stderr < plain_e.stderr,
              "antithetic reduces standard error (monotone integrand)");
        check(anti_e.ok && std::abs(anti_e.mean - (std::exp(1.0) - 1.0)) <= 3.0 * anti_e.stderr,
              "antithetic MC of exp within 3 standard errors");

        Xoshiro256 d1(999), d2(999);
        McResult m1 = mc_integrate(sinf, 0.0, kPi, 5000, d1);
        McResult m2 = mc_integrate(sinf, 0.0, kPi, 5000, d2);
        check(m1.ok && m2.ok && bits(m1.mean) == bits(m2.mean) &&
                  bits(m1.stderr) == bits(m2.stderr),
              "Monte Carlo deterministic for a fixed seed");
        Xoshiro256 bad(1);
        check(!mc_integrate(sinf, 0.0, kPi, 1, bad).ok, "MC n<2 NODATA");
    }

    /* ---------------- Nelder-Mead ---------------- */
    {
        const ScalarFunc rosen = [](const Vec& v) {
            const double x = v[0], y = v[1];
            const double a = 1.0 - x;
            const double b = y - x * x;
            return a * a + 100.0 * b * b;
        };
        auto r = nelder_mead(rosen, {-1.2, 1.0}, 100000, 1e-10);
        check(r.ok, "nelder_mead ok");
        if (r.ok) {
            std::printf("       nelder_mead rosenbrock -> (%.9f, %.9f)\n", r.value[0], r.value[1]);
            check(near(r.value[0], 1.0, 1e-4) && near(r.value[1], 1.0, 1e-4),
                  "nelder_mead minimises Rosenbrock");
        }
    }

    /* ---------------- Gradient descent / Adam ---------------- */
    {
        const ScalarFunc quad = [](const Vec& v) {
            return (v[0] - 3.0) * (v[0] - 3.0) + 2.0 * (v[1] + 1.0) * (v[1] + 1.0);
        };
        const GradFunc grad = [](const Vec& v) {
            return Vec{2.0 * (v[0] - 3.0), 4.0 * (v[1] + 1.0)};
        };
        auto gd = gradient_descent(quad, grad, {0.0, 0.0}, 0.1, 10000, 1e-9);
        check(gd.ok && near(gd.value[0], 3.0, 1e-5) && near(gd.value[1], -1.0, 1e-5),
              "gradient_descent finds quadratic minimum");
        auto ad = adam(quad, grad, {0.0, 0.0}, 0.1, 20000, 1e-8);
        check(ad.ok && near(ad.value[0], 3.0, 1e-4) && near(ad.value[1], -1.0, 1e-4),
              "adam finds quadratic minimum");
    }

    /* ---------------- Simulated annealing on a QUBO ---------------- */
    {
        const std::size_t n = 12;
        Qubo p;
        p.n = n;
        p.q.assign(n * n, 0.0);
        for (std::size_t i = 0; i < n; ++i) {
            for (std::size_t j = i; j < n; ++j) {
                const double v = (double(int((i * 7 + j * 13 + 3) % 11)) - 5.0) / 3.0;
                p.q[i * n + j] = v;
                p.q[j * n + i] = v;
            }
        }
        std::vector<int> bx;
        const double best = qubo_brute_force_best(p, &bx);
        auto sa = simulated_annealing_qubo(p, 2024, 4000, 3.0, 0.01, best);
        check(sa.ok, "simulated_annealing_qubo ok");
        if (sa.ok) {
            std::printf("       SA best=%.9f brute=%.9f matched=%d\n",
                        sa.best_energy, best, int(sa.matched_best_known));
            check(sa.best_energy <= qubo_energy(p, bx) + 1e-9,
                  "SA reaches the best-known QUBO energy");
            check(sa.matched_best_known, "SA best-known comparison matches");
        }
        auto sa2 = simulated_annealing_qubo(p, 2024, 4000, 3.0, 0.01, best);
        check(sa2.ok && sa2.best == sa.best && bits(sa2.best_energy) == bits(sa.best_energy),
              "simulated annealing deterministic for a fixed seed");
    }

    /* ---------------- Rational arithmetic ---------------- */
    {
        auto half = rational(1, 2);
        auto third = rational(1, 3);
        check(half.ok && third.ok, "rational construction ok");
        auto norm = rational(6, -4);
        check(norm.ok && norm.value.num == -3 && norm.value.den == 2,
              "rational normalises sign and gcd");
        auto sum = rational_add(half.value, third.value);
        check(sum.ok && rational_equal(sum.value, Rational{5, 6}), "1/2 + 1/3 = 5/6");
        auto prod = rational_mul(half.value, third.value);
        check(prod.ok && rational_equal(prod.value, Rational{1, 6}), "1/2 * 1/3 = 1/6");
        auto quot = rational_div(half.value, third.value);
        check(quot.ok && rational_equal(quot.value, Rational{3, 2}), "1/2 / 1/3 = 3/2");
        auto diff = rational_sub(Rational{1, 2}, Rational{1, 2});
        check(diff.ok && diff.value.num == 0 && diff.value.den == 1, "1/2 - 1/2 = 0/1");

        const std::int64_t imax = std::numeric_limits<std::int64_t>::max();
        auto ov1 = rational_add(Rational{imax, 1}, Rational{1, 1});
        check(!ov1.ok && ov1.code == NoData::Overflow, "rational add overflow NODATA");
        auto ov2 = rational_mul(Rational{imax, 1}, Rational{2, 1});
        check(!ov2.ok && ov2.code == NoData::Overflow, "rational mul overflow NODATA");
        auto z = rational(1, 0);
        check(!z.ok && z.code == NoData::InvalidInput, "rational zero denominator NODATA");
        auto dz = rational_div(Rational{1, 2}, Rational{0, 1});
        check(!dz.ok, "rational division by zero NODATA");

        /* p = (x-1)(x-2), q = (x-1)(x-3); gcd = x-1 */
        const std::vector<Rational> p = {{2, 1}, {-3, 1}, {1, 1}};
        const std::vector<Rational> q = {{3, 1}, {-4, 1}, {1, 1}};
        auto g = poly_gcd(p, q);
        check(g.ok && g.value.size() == 2 &&
                  rational_equal(g.value[0], Rational{-1, 1}) &&
                  rational_equal(g.value[1], Rational{1, 1}),
              "poly_gcd((x-1)(x-2),(x-1)(x-3)) = x-1");
    }

    /* ---------------- LP ---------------- */
    {
        const Vec c = {3, 5};
        const std::vector<Vec> A = {{1, 0}, {0, 2}, {3, 2}};
        const Vec b = {4, 12, 18};
        LpResult r = lp_simplex(c, A, b);
        check(r.ok, "lp_simplex ok");
        if (r.ok) {
            std::printf("       LP objective=%.9f x=(%.6f, %.6f)\n", r.objective,
                        r.x[0], r.x[1]);
            check(near(r.objective, 36.0, 1e-9), "LP textbook optimum = 36");
            check(near(r.x[0], 2.0, 1e-7) && near(r.x[1], 6.0, 1e-7),
                  "LP textbook vertex (2,6)");
        }
        const LpResult inf = lp_simplex({1}, {{1}}, {-1});
        check(!inf.ok && inf.code == NoData::Infeasible, "LP infeasible NODATA");
        const LpResult unb = lp_simplex({1}, {}, {});
        check(!unb.ok && unb.code == NoData::Unbounded, "LP unbounded NODATA");
    }

    /* ---------------- Branch and bound knapsack ---------------- */
    {
        const Vec weight = {2, 3, 4, 5};
        const Vec value = {3, 4, 5, 6};
        const double cap = 7;
        IlpProblem p;
        p.c = value;
        p.A.push_back(weight);
        p.b.push_back(cap);
        for (std::size_t i = 0; i < weight.size(); ++i) {
            Vec row(weight.size(), 0.0);
            row[i] = 1.0;
            p.A.push_back(row);
            p.b.push_back(1.0);
        }
        p.integer.assign(weight.size(), 1);
        IlpResult r = branch_and_bound_integer(p);
        check(r.ok, "branch_and_bound ok");

        double brute = 0.0;
        for (int mask = 0; mask < 16; ++mask) {
            double w = 0, v = 0;
            for (int i = 0; i < 4; ++i) {
                if (mask & (1 << i)) {
                    w += weight[std::size_t(i)];
                    v += value[std::size_t(i)];
                }
            }
            if (w <= cap) brute = std::max(brute, v);
        }
        std::printf("       ILP objective=%.9f brute=%.9f nodes=%zu\n", r.objective,
                    brute, r.nodes);
        check(r.ok && near(r.objective, brute, 1e-9) &&
                  near(r.objective, 9.0, 1e-9),
              "branch-and-bound knapsack optimum matches brute force");
    }

    /* ---------------- Lanczos / Arnoldi ---------------- */
    {
        const std::size_t n = 20;
        CsrMatrix L = path_laplacian(n);
        Vec v0(n);
        for (std::size_t i = 0; i < n; ++i) {
            v0[i] = std::sin(0.37 * double(i + 1)) + 0.1 * double(i + 1);
        }
        LanczosResult lr = lanczos(L, v0, n);
        const double lmax = 2.0 - 2.0 * std::cos(double(n - 1) * kPi / double(n));
        check(lr.iterations == n && lr.ritz.size() == n,
              "lanczos m>=n spans the full Krylov space");
        if (!lr.ritz.empty()) {
            std::printf("       lanczos n=%zu iters=%zu breakdown=%d "
                        "ritz_min=%.12f ritz_max=%.12f (exact 0, %.12f)\n",
                        n, lr.iterations, int(lr.breakdown), lr.ritz.front(),
                        lr.ritz.back(), lmax);
            check(near(lr.ritz.front(), 0.0, 1e-9) &&
                      near(lr.ritz.back(), lmax, 1e-9),
                  "lanczos recovers exact extremal path-Laplacian eigenvalues");
        }
        std::printf("       m   |ritz_min - 0|   |ritz_max - lmax|\n");
        const std::size_t ms[] = {2, 4, 6, 8, 10, 15, 20};
        for (std::size_t mm : ms) {
            const LanczosResult t = lanczos(L, v0, mm);
            if (t.ritz.empty()) continue;
            std::printf("       %2zu  %.3e  %.3e\n", mm,
                        std::abs(t.ritz.front()),
                        std::abs(t.ritz.back() - lmax));
        }

        /* Known tridiagonal: eigenvalues 2 - sqrt2, 2, 2 + sqrt2. */
        Vec T3(9, 0.0);
        T3[0] = 2; T3[1] = 1;
        T3[3] = 1; T3[4] = 2; T3[5] = 1;
        T3[7] = 1; T3[8] = 2;
        CsrMatrix C3 = dense_to_csr(T3, 3);
        LanczosResult tr = lanczos(C3, {1.0, 0.0, 0.0}, 3);
        check(tr.ritz.size() == 3 && near(tr.ritz[0], 2.0 - std::sqrt(2.0), 1e-10) &&
                  near(tr.ritz[1], 2.0, 1e-10) &&
                  near(tr.ritz[2], 2.0 + std::sqrt(2.0), 1e-10),
              "lanczos Ritz values of a known tridiagonal are exact");

        /* 1-D invariant subspace: must be detected, not divided by zero. */
        Vec D(9, 0.0);
        D[0] = 1; D[4] = 2; D[8] = 3;
        CsrMatrix Cd = dense_to_csr(D, 3);
        LanczosResult br = lanczos(Cd, {1.0, 0.0, 0.0}, 5);
        check(br.breakdown && br.iterations == 1 && near(br.alpha[0], 1.0, 1e-14),
              "lanczos detects breakdown on a 1-D invariant subspace");

        /* AVX2 path vs scalar oracle, and run-to-run determinism. */
        LanczosResult avx = lanczos(L, v0, 12);
        LanczosResult ora = lanczos_scalar(L, v0, 12);
        check(avx.iterations == ora.iterations && avx.alpha == ora.alpha &&
                  avx.beta == ora.beta && avx.ritz == ora.ritz,
              "lanczos AVX2 path == scalar oracle (bit-identical)");
        LanczosResult again = lanczos(L, v0, 12);
        check(again.alpha == avx.alpha && again.beta == avx.beta &&
                  again.ritz == avx.ritz,
              "lanczos deterministic across runs");
    }

    /* ---------------- Chebyshev spectral filter ---------------- */
    {
        const std::size_t n = 5;
        Vec A(n * n, 0.0);
        for (std::size_t i = 0; i < n; ++i) A[i * n + i] = 0.5 * double(i) + 1.0;
        A[0 * n + 1] = A[1 * n + 0] = 0.7;
        A[1 * n + 2] = A[2 * n + 1] = -0.4;
        A[2 * n + 3] = A[3 * n + 2] = 0.3;
        A[3 * n + 4] = A[4 * n + 3] = 0.2;
        A[0 * n + 4] = A[4 * n + 0] = 0.15;
        CsrMatrix C = dense_to_csr(A, n);
        Vec x(n);
        for (std::size_t i = 0; i < n; ++i) x[i] = std::cos(0.4 * double(i + 1));

        const std::size_t deg = 6;
        const double lo = -2.0, hi = 4.0;
        const auto ck = [](std::size_t k) {
            if (k == 0) return 1.0;
            const double kk = double(k);
            return (4.0 / kPi) * (-std::sin(kk * kPi / 2.0) / kk);
        };
        /* Explicit dense polynomial: y_ref = sum_k c_k T_k(t(A)) x. */
        Vec tA(n * n, 0.0);
        for (std::size_t i = 0; i < n; ++i) {
            for (std::size_t j = 0; j < n; ++j) {
                tA[i * n + j] =
                    (2.0 * A[i * n + j] - ((i == j) ? (lo + hi) : 0.0)) / (hi - lo);
            }
        }
        const auto mm = [&](const Vec& X, const Vec& Y) {
            Vec Z(n * n, 0.0);
            for (std::size_t i = 0; i < n; ++i) {
                for (std::size_t j = 0; j < n; ++j) {
                    double s = 0.0;
                    for (std::size_t k = 0; k < n; ++k) s += X[i * n + k] * Y[k * n + j];
                    Z[i * n + j] = s;
                }
            }
            return Z;
        };
        const auto add_mv = [&](const Vec& M, double c, Vec& out) {
            for (std::size_t i = 0; i < n; ++i) {
                double s = 0.0;
                for (std::size_t j = 0; j < n; ++j) s += M[i * n + j] * x[j];
                out[i] += c * s;
            }
        };
        Vec Tm2(n * n, 0.0);
        for (std::size_t i = 0; i < n; ++i) Tm2[i * n + i] = 1.0;
        Vec Tm1 = tA;
        Vec yref(n, 0.0);
        add_mv(Tm2, ck(0), yref);
        add_mv(Tm1, ck(1), yref);
        for (std::size_t k = 2; k <= deg; ++k) {
            const Vec tTm1 = mm(tA, Tm1);
            Vec Tk(n * n, 0.0);
            for (std::size_t i = 0; i < n * n; ++i) Tk[i] = 2.0 * tTm1[i] - Tm2[i];
            add_mv(Tk, ck(k), yref);
            Tm2 = Tm1;
            Tm1 = Tk;
        }

        Vec y = chebyshev_filter(C, x, deg, lo, hi);
        double maxerr = 0.0, scale = 1.0;
        for (std::size_t i = 0; i < n; ++i) {
            maxerr = std::max(maxerr, std::abs(y[i] - yref[i]));
            scale = std::max(scale, std::abs(yref[i]));
        }
        std::printf("       chebyshev degree=%zu max|y-y_ref|=%.3e (rel %.3e)\n",
                    deg, maxerr, maxerr / scale);
        check(maxerr <= 1e-12 * scale,
              "chebyshev filter matches the explicit polynomial");

        Vec y0 = chebyshev_filter(C, x, 0, lo, hi);
        check(bit_equal(y0, x), "chebyshev degree 0 is the identity");

        /* Low-pass on a path graph: high-frequency input is attenuated. */
        const std::size_t m = 50;
        CsrMatrix LP = path_laplacian(m);
        const double lmaxp = 2.0 - 2.0 * std::cos(double(m - 1) * kPi / double(m));
        Vec xh(m);
        for (std::size_t i = 0; i < m; ++i) xh[i] = (i % 2 == 0) ? 1.0 : -1.0;
        Vec yh = chebyshev_filter(LP, xh, 40, 0.0, lmaxp);
        double nx = 0.0, ny = 0.0;
        for (std::size_t i = 0; i < m; ++i) {
            nx += xh[i] * xh[i];
            ny += yh[i] * yh[i];
        }
        std::printf("       chebyshev low-pass path: ||x||^2=%.6f ||y||^2=%.6f ratio=%.6f\n",
                    nx, ny, ny / nx);
        check(ny < 0.5 * nx, "chebyshev low-pass attenuates high-frequency path signal");

        Vec ys = chebyshev_filter_scalar(C, x, deg, lo, hi);
        check(bit_equal(y, ys), "chebyshev AVX2 path == scalar oracle (bit-identical)");
        Vec y2 = chebyshev_filter(C, x, deg, lo, hi);
        check(bit_equal(y, y2), "chebyshev deterministic across runs");
    }

    /* ---------------- Marchenko-Pastur spectral edge ---------------- */
    {
        const double edge = 1.0 * (1.0 + std::sqrt(100.0 / 400.0));
        const double mp = edge * edge; /* 2.25 */
        RmtEdge e = marchenko_pastur_edge(400, 100, 1.0, 0.98 * mp);
        std::printf("       MP n=400 p=100 sigma=1 edge=%.12f ratio=%.6f above=%d\n",
                    e.mp_upper, e.ratio, int(e.above_noise));
        check(near(e.mp_upper, mp, 1e-12),
              "MP upper edge = sigma^2 (1 + sqrt(p/n))^2");
        check(!e.above_noise, "MP pure-noise max near the edge is not above noise");

        RmtEdge s = marchenko_pastur_edge(400, 100, 1.0, 4.0);
        std::printf("       MP planted spike observed=4 ratio=%.6f above=%d\n",
                    s.ratio, int(s.above_noise));
        check(s.above_noise && near(s.ratio, 4.0 / mp, 1e-12),
              "MP planted spike is above noise");

        RmtEdge e2 = marchenko_pastur_edge(400, 100, 2.0, 0.0);
        check(near(e2.mp_upper, 4.0 * mp, 1e-12),
              "MP edge scales as sigma^2");
    }

    /* ---------------- Sheaf Laplacian ---------------- */
    {
        SheafGraph g;
        g.vertices = 3;
        g.stalk_dim = 1;
        g.edge_dim = 1;
        const auto add = [&](std::size_t u, std::size_t v, double ru, double rv) {
            SheafEdge e;
            e.u = u;
            e.v = v;
            e.restriction_u = {ru};
            e.restriction_v = {rv};
            g.edges.push_back(e);
        };
        add(0, 1, 1.0, 1.0);
        add(1, 2, 1.0, 1.0);
        add(2, 0, 1.0, 1.0);
        SheafResult r = sheaf_laplacian(g);
        check(r.ok, "sheaf flat connection ok");
        std::printf("       sheaf flat: nullity=%zu expected=%zu obstruction=%zu "
                    "smallest_nonzero=%.9f\n",
                    r.nullity, r.expected_nullity, r.obstruction_dim,
                    r.smallest_nonzero);
        check(r.ok && r.nullity == 1 && r.obstruction_dim == 0,
              "sheaf flat connection -> obstruction 0");
        check(r.ok && near(r.smallest_nonzero, 3.0, 1e-9),
              "sheaf flat triangle smallest nonzero eigenvalue = 3");

        SheafGraph h = g;
        h.edges[2].restriction_v = {2.0}; /* non-trivial holonomy */
        SheafResult hr = sheaf_laplacian(h);
        std::printf("       sheaf planted: nullity=%zu expected=%zu obstruction=%zu\n",
                    hr.nullity, hr.expected_nullity, hr.obstruction_dim);
        check(hr.ok && hr.obstruction_dim > 0,
              "sheaf planted inconsistent connection -> obstruction > 0");
        check(hr.ok && hr.nullity == 0,
              "sheaf inconsistent connection has no global section");
    }

    /* ---------------- Persistent homology ---------------- */
    {
        const std::vector<SimplexEdge> edges = {{0, 1, 1}, {1, 2, 1}, {0, 2, 1}};
        PersistenceResult r = persistent_homology(3, edges, {});
        check(r.ok, "PH 3-cycle ok");
        std::printf("       PH 3-cycle: H1 gen=%zu killed=%zu pairs=%zu\n",
                    r.h1_generators, r.h1_killed, r.pairs.size());
        check(r.h1_generators == 1 && r.h1_killed == 0,
              "PH 3-cycle -> one H1 generator, none killed");
        std::size_t ess1 = 0, h0 = 0, h0e = 0;
        for (const auto& p : r.pairs) {
            if (p.dim == 1 && p.essential) ++ess1;
            if (p.dim == 0) {
                ++h0;
                if (p.essential) ++h0e;
            }
        }
        check(ess1 == 1, "PH 3-cycle -> one essential H1 class");
        check(h0 == 3 && h0e == 1, "PH 3-cycle -> 3 H0 classes, 1 essential");

        PersistenceResult f = persistent_homology(3, edges, {{0, 1, 2}});
        std::printf("       PH filled triangle: H1 gen=%zu killed=%zu\n",
                    f.h1_generators, f.h1_killed);
        check(f.ok && f.h1_generators == 1 && f.h1_killed == 1,
              "PH filled triangle -> H1 generator killed by the 2-simplex");
        std::size_t ess1f = 0;
        for (const auto& p : f.pairs) {
            if (p.dim == 1 && p.essential) ++ess1f;
        }
        check(ess1f == 0, "PH filled triangle -> no essential H1");

        /* Exact integer H0 bar lengths on a weighted path. */
        const std::vector<SimplexEdge> path = {{0, 1, 1}, {1, 2, 2}, {2, 3, 3}};
        PersistenceResult pr = persistent_homology(4, path, {});
        std::vector<std::int64_t> deaths;
        for (const auto& p : pr.pairs) {
            if (p.dim == 0 && !p.essential) deaths.push_back(p.death);
        }
        std::sort(deaths.begin(), deaths.end());
        check(pr.ok && deaths == std::vector<std::int64_t>({1, 2, 3}),
              "PH weighted path H0 bar deaths are exactly {1,2,3}");
    }

    /* ---------------- Sinkhorn optimal transport ---------------- */
    {
        const double eps = 0.5, a = 1.0;
        const Vec p = {0.5, 0.5}, q = {0.5, 0.5};
        const Vec C = {0.0, 1.0, 1.0, 0.0};
        SinkhornResult r = sinkhorn(p, q, C, 2, 2, eps);
        const double s = std::exp(-a / eps);
        const double p00 = 0.5 / (1.0 + s);
        const double p01 = 0.5 * s / (1.0 + s);
        const double cost = s / (1.0 + s);
        check(r.ok && r.converged, "sinkhorn 2x2 converges");
        std::printf("       sinkhorn 2x2 cost=%.12f closed=%.12f marg=%.3e iters=%zu\n",
                    r.cost, cost, r.marginal_error, r.iterations);
        check(r.ok && near(r.transport[0], p00, 1e-8) &&
                  near(r.transport[1], p01, 1e-8),
              "sinkhorn 2x2 plan matches closed form");
        check(r.ok && near(r.cost, cost, 1e-8),
              "sinkhorn 2x2 cost matches closed form");
        check(r.ok && r.marginal_error <= 1e-10,
              "sinkhorn marginal error <= 1e-10");

        const Vec czero(4, 0.0);
        SinkhornResult z = sinkhorn({0.3, 0.7}, {0.4, 0.6}, czero, 2, 2, 1.0);
        check(z.ok && near(z.cost, 0.0, 1e-12),
              "sinkhorn zero cost -> zero transport cost");
        check(z.ok && near(z.transport[0], 0.3 * 0.4, 1e-8) &&
                  near(z.transport[3], 0.7 * 0.6, 1e-8),
              "sinkhorn zero cost -> product coupling");

        SinkhornResult bad = sinkhorn({0.5, 0.5}, {0.5, 0.6}, C, 2, 2, 0.5);
        check(!bad.ok, "sinkhorn unequal mass NODATA");
    }

    /* ---------------- CountSketch / JL distortion ---------------- */
    {
        const CountSketch s1 = make_count_sketch(64, 256, 12345);
        const CountSketch s2 = make_count_sketch(64, 256, 12345);
        check(s1.bucket == s2.bucket && s1.sign == s2.sign,
              "countsketch deterministic for a fixed seed");
        Vec spike(64, 0.0);
        spike[7] = 2.5;
        const Vec sk = count_sketch_apply(s1, spike);
        double nrm = 0.0;
        for (double v : sk) nrm += v * v;
        check(near(nrm, 2.5 * 2.5, 1e-12),
              "countsketch preserves a single spike exactly");

        const SketchDistortion d = measure_sketch_distortion(64, 512, 24, 999, 0.05);
        check(d.ok, "sketch distortion measurement ok");
        std::printf("       sketch: pairs=%zu ratio[min=%.4f max=%.4f mean=%.4f] "
                    "jl_eps=%.4f target=[%.4f,%.4f] within=%d\n",
                    d.pairs, d.min_ratio, d.max_ratio, d.mean_ratio, d.jl_eps,
                    d.target_lower, d.target_upper, int(d.within_bound));
        check(d.ok && d.mean_ratio > 0.9 && d.mean_ratio < 1.1,
              "sketch mean distortion near 1 (unbiased)");
        check(d.ok && d.min_ratio > 0.5 && d.max_ratio < 1.5,
              "sketch measured distortion bounded");
        check(d.ok && d.within_bound,
              "sketch measured distortion within theoretical (1+/-eps)");
    }

    /* ---------------- Belief propagation ---------------- */
    {
        BinaryMrf tree;
        tree.nodes = 3;
        tree.unary = {0.9, 0.1, 0.5, 0.5, 0.2, 0.8};
        tree.pairs = {{0, 1, {0.8, 0.2, 0.2, 0.8}},
                      {1, 2, {0.3, 0.7, 0.7, 0.3}}};
        BpResult bp = belief_propagation(tree, 1e-12, 1000);
        auto ex = mrf_exact_marginals(tree);
        double err = 0.0;
        if (bp.ok && ex.ok) {
            for (std::size_t k = 0; k < bp.marginals.size(); ++k) {
                err = std::max(err, std::abs(bp.marginals[k] - ex.value[k]));
            }
        }
        std::printf("       BP tree: converged=%d iters=%zu max err=%.3e\n",
                    int(bp.converged), bp.iterations, err);
        check(bp.ok && bp.converged && ex.ok && err < 1e-10,
              "BP on a tree is exact (<=1e-10)");

        BinaryMrf loop;
        loop.nodes = 3;
        loop.unary = {0.6, 0.4, 0.6, 0.4, 0.6, 0.4};
        loop.pairs = {{0, 1, {0.1, 0.9, 0.9, 0.1}},
                      {1, 2, {0.1, 0.9, 0.9, 0.1}},
                      {2, 0, {0.1, 0.9, 0.9, 0.1}}};
        BpResult lb = belief_propagation(loop, 1e-12, 1000);
        auto lex = mrf_exact_marginals(loop);
        double lerr = 0.0;
        if (lex.ok) {
            for (std::size_t k = 0; k < lb.marginals.size(); ++k) {
                lerr = std::max(lerr, std::abs(lb.marginals[k] - lex.value[k]));
            }
        }
        std::printf("       BP loopy triangle: converged=%d iters=%zu "
                    "residual=%.3e max err vs exact=%.4f\n",
                    int(lb.converged), lb.iterations, lb.max_residual, lerr);
        check(lex.ok, "exact loopy marginals ok");
        check(lerr > 1e-3, "BP on a frustrated loop is approximate (err > 1e-3)");
        check(lerr < 0.5, "BP loopy error bounded (<0.5)");

        BpResult nc = belief_propagation(loop, 1e-12, 1);
        std::printf("       BP max_iter=1: ok=%d code=%s reason=%s\n",
                    int(nc.ok), to_string(nc.code),
                    nc.nodata_reason.c_str());
        check(!nc.ok && nc.code == NoData::NotConverged,
              "BP max_iter=1 -> NotConverged NODATA");
        check(nc.iterations == 1 && std::isfinite(nc.max_residual),
              "BP NODATA states iterations and residual");
    }

    /* ---------------- Determinism ---------------- */
    {
        const std::size_t M = 4, N = 3, K = 5;
        Vec A(M * K), B(K * N);
        for (std::size_t i = 0; i < A.size(); ++i) A[i] = std::sin(0.7 * double(i));
        for (std::size_t i = 0; i < B.size(); ++i) B[i] = std::cos(0.2 * double(i));
        auto x1 = matmul(A, B, M, N, K);
        auto x2 = matmul(A, B, M, N, K);
        check(x1.ok && x2.ok && bit_equal(x1.value, x2.value),
              "matmul deterministic across runs");

        LpResult l1 = lp_simplex({3, 5}, {{1, 0}, {0, 2}, {3, 2}}, {4, 12, 18});
        LpResult l2 = lp_simplex({3, 5}, {{1, 0}, {0, 2}, {3, 2}}, {4, 12, 18});
        check(l1.ok && l2.ok && bits(l1.objective) == bits(l2.objective),
              "LP deterministic across runs");
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
