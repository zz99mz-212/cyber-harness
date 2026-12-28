/*
 * Standalone tests for cyber/statistics.hpp.  Includes only the header, so
 * no library is linked.  Build:
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude tests/test_statistics.cpp -o /tmp/b2_stats
 *
 * Every primitive is checked against an independently computed reference:
 *   - Student-t CDF/quantile: exact closed forms for df = 1 and df = 2;
 *   - Clopper-Pearson lower bound: exact binomial survival by long-double
 *     bisection (no incomplete beta);
 *   - paired TOST: mean/sd/t written out by hand, p-values from F_2;
 *   - MDE: the closed-form power formula with exact t quantiles;
 *   - Holm: the step-down sequence by hand;
 *   - bootstrap CI: fixed-seed reproducibility plus simulated coverage.
 */

#include "cyber/statistics.hpp"

#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const char* detail = "") {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s%s%s\n", name, *detail ? " (" : "", detail);
        if (*detail) std::printf(")\n");
    } else {
        ++g_fail;
        std::printf("[FAIL] %s%s%s\n", name, *detail ? " (" : "", detail);
        if (*detail) std::printf(")\n");
    }
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

uint64_t bits(double x) { return std::bit_cast<uint64_t>(x); }

/* ---------------------------------------------------------------- */
/* Independent references (none of this calls the header's numerics) */
/* ---------------------------------------------------------------- */

constexpr double kPi = 3.141592653589793238462643383279502884;

/* Student-t CDF closed forms:
 *   F_1(t) = 1/2 + atan(t)/pi
 *   F_2(t) = 1/2 + t / (2 sqrt(2 + t^2))
 */
double t_cdf_df1(double t) { return 0.5 + std::atan(t) / kPi; }
double t_cdf_df2(double t) { return 0.5 + t / (2.0 * std::sqrt(2.0 + t * t)); }

/* Exact quantiles by inverting those closed forms:
 *   t_1(p) = tan(pi (p - 1/2))
 *   t_2(p) = sqrt(8 u^2 / (1 - 4 u^2)),  u = p - 1/2  (p > 1/2)
 */
double t_quantile_df1(double p) { return std::tan(kPi * (p - 0.5)); }
double t_quantile_df2(double p) {
    if (p < 0.5) return -t_quantile_df2(1.0 - p);
    if (p == 0.5) return 0.0;
    const double u = p - 0.5;
    return std::sqrt(8.0 * u * u / (1.0 - 4.0 * u * u));
}

/* Exact binomial survival P(X >= k | n, p) in long double: a lgamma seed
 * term, then the upward pmf recurrence.  Independent of the header's
 * incomplete-beta machinery. */
long double binom_survival(uint64_t k, uint64_t n, long double p) {
    if (k == 0) return 1.0L;
    if (k > n) return 0.0L;
    if (p <= 0.0L) return 0.0L;
    if (p >= 1.0L) return 1.0L;
    const long double nd = static_cast<long double>(n);
    const long double kd = static_cast<long double>(k);
    const long double q = 1.0L - p;
    const long double log_term =
        std::lgamma(nd + 1.0L) - std::lgamma(kd + 1.0L) - std::lgamma(nd - kd + 1.0L) +
        kd * std::log(p) + (nd - kd) * std::log(q);
    long double term = std::exp(log_term);
    long double sum = term;
    for (uint64_t j = k; j < n; ++j) {
        term *= (static_cast<long double>(n - j) / static_cast<long double>(j + 1)) * (p / q);
        sum += term;
    }
    return sum;
}

/* Exact Clopper-Pearson lower bound: the p with P(X >= k | n, p) = alpha/2
 * (0 when k == 0), by 200 long-double bisection steps. */
double cp_lower_reference(uint64_t k, uint64_t n, double confidence) {
    if (k == 0) return 0.0;
    const long double target = static_cast<long double>(0.5 * (1.0 - confidence));
    long double lo = 0.0L;
    long double hi = 1.0L;
    for (int i = 0; i < 200; ++i) {
        const long double mid = 0.5L * (lo + hi);
        if (binom_survival(k, n, mid) < target) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return static_cast<double>(0.5L * (lo + hi));
}

} // namespace

int main() {
    using namespace cyber::stats;

    /* ---------------- Normal distribution ---------------- */
    {
        const double z = normal_quantile(0.975);
        check(near(z, 1.959963984540054, 1e-9), "normal_quantile(0.975)~1.96");
        check(near(normal_cdf(1.959963984540054), 0.975, 1e-12),
              "normal_cdf(1.96)~0.975");
        check(near(normal_cdf(0.0), 0.5, 0.0), "normal_cdf(0)=0.5");
        check(std::isnan(normal_quantile(kNaN)), "normal_quantile(NaN)=NaN");

        /* Round trip: the quantile inverts the CDF over the central range. */
        const double ps[5] = {0.001, 0.025, 0.5, 0.975, 0.999};
        bool round_trip = true;
        for (const double p : ps) round_trip = round_trip && near(normal_cdf(normal_quantile(p)), p, 1e-10);
        check(round_trip, "normal_cdf(normal_quantile(p)) = p for 5 p in (0,1)");
    }

    /* ---------------- Clopper-Pearson reference cases ---------------- */
    {
        const double ub = cp_upper_bound(0, 60);
        const double want = 1.0 - std::pow(0.05, 1.0 / 60.0);
        std::printf("       cp_upper_bound(0,60) = %.17g (closed form %.17g)\n", ub, want);
        check(near(ub, 0.0487, 1e-3), "0/60 CP upper ~= 0.0487");
        check(near(ub, want, 1e-10), "0/60 CP upper matches 1-0.05^(1/60)");

        const uint64_t nreq = n_required_upper_bound(0.01);
        std::printf("       n_required_upper_bound(0.01) = %llu\n",
                    static_cast<unsigned long long>(nreq));
        check(nreq >= 299, "n_required_upper_bound(0.01) >= 299");
        check(cp_upper_bound(0, nreq) <= 0.01, "n_required bound actually <= 1%");
        check(nreq == 1 || cp_upper_bound(0, nreq - 1) > 0.01,
              "n_required is minimal");
    }

    /* ---------------- Wilson vs Clopper-Pearson ---------------- */
    {
        const Interval w = wilson_interval(30, 60);
        const Interval cp = clopper_pearson(30, 60);
        const double p = 0.5;
        std::printf("       Wilson(30/60) = [%.17g, %.17g]\n", w.lo, w.hi);
        std::printf("       CP    (30/60) = [%.17g, %.17g]\n", cp.lo, cp.hi);
        check(w.valid && cp.valid, "30/60 intervals valid");
        check(w.lo <= p && p <= w.hi, "Wilson brackets point estimate");
        check(cp.lo <= p && p <= cp.hi, "CP brackets point estimate");
        check((cp.hi - cp.lo) > (w.hi - w.lo), "CP wider than Wilson at 30/60");

        const Interval w0 = wilson_interval(0, 60);
        const Interval cp0 = clopper_pearson(0, 60);
        std::printf("       Wilson(0/60) = [%.17g, %.17g]\n", w0.lo, w0.hi);
        std::printf("       CP    (0/60) = [%.17g, %.17g]\n", cp0.lo, cp0.hi);
        check(w0.valid && cp0.valid && w0.lo <= 0.0 && cp0.lo <= 0.0,
              "0/60 intervals bracket 0");
        check(!wilson_interval(0, 0).valid && !clopper_pearson(0, 0).valid,
              "n=0 intervals are NODATA");
    }

    /* ---------------- (a) paired TOST vs a hand-computed reference --- */
    {
        /* Student-t with df = 2 is exact for n = 3 pairs.  For the
         * differences d = {0.1, 0.2, 0.3} and margin = 1.0:
         *   mean = 0.2
         *   sd   = sqrt(((-0.1)^2 + 0^2 + 0.1^2) / 2) = 0.1
         *   se   = sd / sqrt(3) = 0.1 / sqrt(3)
         *   t_lower = (mean + margin) / se =  1.2 * sqrt(3) / 0.1 = 12 sqrt(3)
         *   t_upper = (mean - margin) / se = -0.8 * sqrt(3) / 0.1 = -8 sqrt(3)
         *   p_lower = P(T >= t_lower) = 1 - F_2(t_lower)
         *   p_upper = P(T <= t_upper) =     F_2(t_upper)
         *   ci      = mean +/- t_2(0.95) * se
         */
        const double improved_a[3] = {1.1, 1.2, 1.3};
        const double improved_b[3] = {1.0, 1.0, 1.0};
        const double margin = 1.0;
        const TostResult inc = tost_paired(improved_a, improved_b, 3, margin, 0.05);

        const double mean = 0.2;
        const double se = 0.1 / std::sqrt(3.0);
        const double t_lower = 12.0 * std::sqrt(3.0);
        const double t_upper = -8.0 * std::sqrt(3.0);
        const double tcrit = t_quantile_df2(0.95);
        std::printf("       TOST improved: t=[%.12g, %.12g] p=[%.12g, %.12g] ci=[%.12g, %.12g]\n",
                    t_lower, t_upper, inc.p_lower, inc.p_upper, inc.ci_lo, inc.ci_hi);
        check(inc.valid, "TOST improved: valid");
        check(near(inc.diff, mean, 1e-15), "TOST improved: diff = hand mean 0.2");
        check(near(inc.p_lower, 1.0 - t_cdf_df2(t_lower), 1e-12),
              "TOST improved: p_lower = 1 - F2(12 sqrt 3)");
        check(near(inc.p_upper, t_cdf_df2(t_upper), 1e-12),
              "TOST improved: p_upper = F2(-8 sqrt 3)");
        check(near(inc.ci_lo, mean - tcrit * se, 1e-12), "TOST improved: exact CI lower");
        check(near(inc.ci_hi, mean + tcrit * se, 1e-12), "TOST improved: exact CI upper");
        check(inc.non_inferior, "TOST improved (inside margin): non-inferior");

        /* Tied: all differences zero -> the exact degenerate limit
         * sd = 0, se = 0, p_lower = p_upper = 0 (margin > 0), ci = [0, 0]. */
        const double tied_a[3] = {2.0, 2.0, 2.0};
        const double tied_b[3] = {2.0, 2.0, 2.0};
        const TostResult tied = tost_paired(tied_a, tied_b, 3, margin, 0.05);
        check(tied.valid && tied.diff == 0.0, "TOST tied: valid, diff = 0");
        check(tied.p_lower == 0.0 && tied.p_upper == 0.0,
              "TOST tied: degenerate p = 0, not a manufactured pass");
        check(tied.ci_lo == 0.0 && tied.ci_hi == 0.0, "TOST tied: exact CI [0, 0]");
        check(tied.non_inferior, "TOST tied: non-inferior");

        /* Regressed beyond the margin: d = {-0.5, -1.0, -1.5}, margin 0.5:
         *   mean = -1.0, sd = 0.5, se = 0.5 / sqrt(3)
         *   t_lower = (-0.5) / se = -sqrt(3)
         *   t_upper = (-1.5) / se = -3 sqrt(3)
         */
        const double reg_a[3] = {0.0, 0.0, 0.0};
        const double reg_b[3] = {0.5, 1.0, 1.5};
        const TostResult reg = tost_paired(reg_a, reg_b, 3, 0.5, 0.05);
        const double reg_se = 0.5 / std::sqrt(3.0);
        std::printf("       TOST regressed: p=[%.12g, %.12g] ci=[%.12g, %.12g]\n",
                    reg.p_lower, reg.p_upper, reg.ci_lo, reg.ci_hi);
        check(reg.valid && near(reg.diff, -1.0, 1e-15), "TOST regressed: diff = -1");
        check(near(reg.p_lower, 1.0 - t_cdf_df2(-std::sqrt(3.0)), 1e-12),
              "TOST regressed: p_lower = 1 - F2(-sqrt 3)");
        check(near(reg.p_upper, t_cdf_df2(-3.0 * std::sqrt(3.0)), 1e-12),
              "TOST regressed: p_upper = F2(-3 sqrt 3)");
        check(near(reg.ci_lo, -1.0 - tcrit * reg_se, 1e-12),
              "TOST regressed: exact CI lower");
        check(near(reg.ci_hi, -1.0 + tcrit * reg_se, 1e-12),
              "TOST regressed: exact CI upper");
        check(!reg.non_inferior, "TOST regressed (outside margin): not non-inferior");

        /* The engine itself against the closed forms. */
        check(near(detail::student_t_cdf(1.0, 2.0), t_cdf_df2(1.0), 1e-14),
              "student_t_cdf(1, df=2) matches the closed form");
        check(near(detail::student_t_cdf(-0.7, 1.0), t_cdf_df1(-0.7), 1e-14),
              "student_t_cdf(-0.7, df=1) matches the Cauchy closed form");
    }

    /* ---------------- (b) MDE: monotone + closed-form power ---------- */
    {
        /* MDE(n, sd) = (t_{1-alpha/2, n-1} + t_{power, n-1}) * sd / sqrt(n).
         * For n = 2 (df = 1) and n = 3 (df = 2) the quantiles are exact. */
        const double mde2 = mde_paired(2, 1.0, 0.05, 0.80);
        const double ref2 =
            (t_quantile_df1(0.975) + t_quantile_df1(0.80)) / std::sqrt(2.0);
        const double mde3 = mde_paired(3, 1.0, 0.05, 0.80);
        const double ref3 =
            (t_quantile_df2(0.975) + t_quantile_df2(0.80)) / std::sqrt(3.0);
        std::printf("       MDE(n=2) = %.17g (ref %.17g)\n", mde2, ref2);
        std::printf("       MDE(n=3) = %.17g (ref %.17g)\n", mde3, ref3);
        check(near(mde2, ref2, 1e-12), "MDE(n=2) matches the closed-form power formula");
        check(near(mde3, ref3, 1e-12), "MDE(n=3) matches the closed-form power formula");

        /* Monotone in the variance: exactly linear in sd, so it grows. */
        check(mde_paired(10, 0.5) < mde_paired(10, 1.0), "MDE grows with sd");
        check(mde_paired(10, 1.0) < mde_paired(10, 2.0), "MDE grows with sd (larger)");
        check(near(mde_paired(10, 2.0), 2.0 * mde_paired(10, 1.0), 1e-12),
              "MDE is exactly linear in sd");

        /* Monotone in n: strictly decreasing. */
        check(mde_paired(100, 1.0) < mde_paired(10, 1.0), "MDE shrinks with n (100 < 10)");
        check(mde_paired(10, 1.0) < mde_paired(3, 1.0), "MDE shrinks with n (10 < 3)");
        bool decreasing = true;
        for (size_t n = 2; n < 60; ++n) {
            decreasing = decreasing && mde_paired(n + 1, 1.0) < mde_paired(n, 1.0);
        }
        check(decreasing, "MDE strictly decreases for n = 2..59");
    }

    /* ---------------- (c) Clopper-Pearson lower bound ---------------- */
    {
        const uint64_t ks[7] = {0, 1, 5, 9, 10, 19, 135};
        const uint64_t ns[7] = {10, 10, 10, 10, 10, 19, 150};
        for (int i = 0; i < 7; ++i) {
            const Interval ci = clopper_pearson(ks[i], ns[i], 0.95);
            const double ref = cp_lower_reference(ks[i], ns[i], 0.95);
            std::printf("       CP lower (%llu/%llu) = %.17g  exact-binomial ref = %.17g\n",
                        static_cast<unsigned long long>(ks[i]),
                        static_cast<unsigned long long>(ns[i]), ci.lo, ref);
            char name[128];
            std::snprintf(name, sizeof name,
                          "CP lower %llu/%llu matches exact binomial bisection to 1e-9",
                          static_cast<unsigned long long>(ks[i]),
                          static_cast<unsigned long long>(ns[i]));
            check(ci.valid && std::abs(ci.lo - ref) <= 1e-9, name);
        }
    }

    /* ---------------- (d) Holm step-down ---------------- */
    {
        const double raw[5] = {0.02, 0.2, 0.3, 0.4, 0.5};
        double adjusted[5] = {0, 0, 0, 0, 0};
        size_t order[5] = {0, 0, 0, 0, 0};
        holm_adjust(raw, 5, adjusted, order);

        /* By hand, sorted {0.02, 0.2, 0.3, 0.4, 0.5}:
         *   scaled     {5*0.02=0.10, 4*0.2=0.80, 3*0.3=0.90, 2*0.4=0.80, 1*0.5=0.50}
         *   running max{0.10,        0.80,        0.90,        0.90,        0.90}
         * The input is already sorted, so adjusted keeps that order. */
        const double want[5] = {0.10, 0.80, 0.90, 0.90, 0.90};
        for (int i = 0; i < 5; ++i) {
            char name[96];
            std::snprintf(name, sizeof name, "Holm adjusted[%d] = %.2f by hand", i, want[i]);
            check(near(adjusted[i], want[i], 1e-15), name);
        }
        bool monotone = true;
        for (int r = 1; r < 5; ++r) monotone = monotone && adjusted[r] >= adjusted[r - 1];
        check(monotone, "Holm step-down sequence is a monotone running max");

        /* Rejection sets at alpha = 0.05 for this family. */
        const double alpha = 0.05;
        int holm_rej = 0;
        int bonf_rej = 0;
        for (int i = 0; i < 5; ++i) {
            if (adjusted[i] <= alpha) ++holm_rej;
            if (raw[i] <= alpha / 5.0) ++bonf_rej;
        }
        std::printf("       Holm rejects %d, Bonferroni rejects %d of 5\n",
                    holm_rej, bonf_rej);
        check(holm_rej == 0 && bonf_rej == 0,
              "Holm and Bonferroni both reject nothing here (0.02 > 0.01)");
        check(holm_rej == bonf_rej, "Holm and Bonferroni reject the same set here");

        /* Control that the comparison is not vacuous: Holm is strictly more
         * powerful on {0.01, 0.03} (Bonferroni threshold 0.025 rejects one,
         * Holm rejects both). */
        const double raw2[2] = {0.01, 0.03};
        double adj2[2] = {0, 0};
        size_t order2[2] = {0, 0};
        holm_adjust(raw2, 2, adj2, order2);
        int holm2 = 0;
        int bonf2 = 0;
        for (int i = 0; i < 2; ++i) {
            if (adj2[i] <= alpha) ++holm2;
            if (raw2[i] <= alpha / 2.0) ++bonf2;
        }
        check(holm2 == 2 && bonf2 == 1, "Holm rejects more than Bonferroni on {0.01, 0.03}");

        /* Typed absence: a NaN p-value is treated as 1, never a rejection. */
        const double raw3[2] = {kNaN, 0.01};
        double adj3[2] = {0, 0};
        size_t order3[2] = {0, 0};
        holm_adjust(raw3, 2, adj3, order3);
        check(adj3[0] == 1.0 && near(adj3[1], 0.02, 1e-15),
              "Holm: NaN p treated as 1; 0.01 becomes 2*0.01");
    }

    /* ---------------- (e) bootstrap CI ---------------- */
    {
        constexpr size_t kN = 30;
        constexpr size_t kB = 2000;
        double x[kN];
        uint64_t st = 42;
        for (size_t i = 0; i < kN; ++i) {
            const double u = static_cast<double>(splitmix64(st) >> 11) * 0x1.0p-53;
            x[i] = -std::log(1.0 - u); /* Exp(1): true mean 1 */
        }
        double scratch[kB];

        const BootstrapCi a = bootstrap_mean_ci(x, kN, kB, 0.95, 12345, scratch);
        const BootstrapCi b = bootstrap_mean_ci(x, kN, kB, 0.95, 12345, scratch);
        const BootstrapCi c = bootstrap_mean_ci(x, kN, kB, 0.95, 999, scratch);
        std::printf("       bootstrap  seed 12345: [%.12g, %.12g]\n", a.lo, a.hi);
        std::printf("       bootstrap  seed   999: [%.12g, %.12g]\n", c.lo, c.hi);
        check(a.valid && b.valid && c.valid, "bootstrap CIs are valid");
        check(bits(a.lo) == bits(b.lo) && bits(a.hi) == bits(b.hi),
              "same seed -> bit-identical bootstrap CI");
        check(bits(a.lo) != bits(c.lo) || bits(a.hi) != bits(c.hi),
              "different seed -> not identical");
        check(std::abs(a.lo - c.lo) < 0.05 && std::abs(a.hi - c.hi) < 0.05,
              "different seed -> only slightly different");

        /* Empirical coverage of the 95% interval over 500 datasets. */
        int covered = 0;
        for (int s = 0; s < 500; ++s) {
            uint64_t dstate = 0xC0FFEEULL + 7919ULL * static_cast<uint64_t>(s);
            double sample[kN];
            for (size_t i = 0; i < kN; ++i) {
                const double u =
                    static_cast<double>(splitmix64(dstate) >> 11) * 0x1.0p-53;
                sample[i] = -std::log(1.0 - u);
            }
            const BootstrapCi ci = bootstrap_mean_ci(
                sample, kN, kB, 0.95, 0xB007ULL + 104729ULL * static_cast<uint64_t>(s),
                scratch);
            if (ci.valid && ci.lo <= 1.0 && 1.0 <= ci.hi) ++covered;
        }
        const double coverage = static_cast<double>(covered) / 500.0;
        std::printf("       bootstrap coverage over 500 datasets = %d/500 = %.3f\n",
                    covered, coverage);
        check(coverage >= 0.90 && coverage <= 0.99,
              "bootstrap 95% CI empirical coverage is within [0.90, 0.99]");

        /* NODATA paths. */
        check(!bootstrap_mean_ci(x, 0, kB, 0.95, 1, scratch).valid,
              "n=0 bootstrap is NODATA");
        check(!bootstrap_mean_ci(x, kN, kB, 1.5, 1, scratch).valid,
              "confidence=1.5 bootstrap is NODATA");
        check(!bootstrap_mean_ci(x, kN, kB, 0.95, 1, nullptr).valid,
              "null scratch bootstrap is NODATA");
    }

    /* ---------------- E-value ---------------- */
    {
        const double nullish[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        const double shifted[8] = {0.9, 1.1, 1.0, 1.2, 0.8, 1.0, 1.1, 0.9};
        const EValue e0 = e_value_mean(nullish, 8, 0.0, 1.0);
        const EValue e1 = e_value_mean(shifted, 8, 0.0, 1.0);
        std::printf("       e_value null=%.17g  shifted=%.17g\n", e0.value, e1.value);
        check(near(e0.value, 1.0 / std::sqrt(2.0), 1e-15),
              "e-value at zero shift = 1/sqrt(2)");
        check(e1.value > e0.value, "e-value grows with a shift");
        check(std::isnan(e_value_mean(nullish, 8, 0.0, 0.0).value),
              "sigma=0 e-value is NODATA");
        check(std::isnan(e_value_mean(nullish, 0, 0.0, 1.0).value),
              "n=0 e-value is NODATA");
    }

    /* ---------------- Calibration ---------------- */
    {
        double probs[10];
        uint8_t correct[10];
        for (int i = 0; i < 10; ++i) {
            probs[i] = 0.2;
            correct[i] = (i < 2) ? 1 : 0; /* 20 % observed at 20 % forecast */
        }
        const double e_good = ece(probs, correct, 10, 10);
        const double b_good = brier(probs, correct, 10);
        std::printf("       calibrated ECE=%.17g Brier=%.17g\n", e_good, b_good);
        check(near(e_good, 0.0, 1e-12), "ECE ~ 0 for calibrated data");
        check(near(b_good, 0.2 * 0.8 * 0.8 + 0.8 * 0.2 * 0.2, 1e-12),
              "Brier matches closed form");

        for (int i = 0; i < 10; ++i) {
            probs[i] = 0.9;
            correct[i] = 0;
        }
        const double e_bad = ece(probs, correct, 10, 10);
        std::printf("       miscalibrated ECE=%.17g\n", e_bad);
        check(near(e_bad, 0.9, 1e-12), "ECE = 0.9 for overconfident data");
        check(e_bad > e_good, "miscalibrated ECE > calibrated ECE");

        check(std::isnan(ece(probs, correct, 0, 10)), "ECE n=0 is NODATA");
        check(std::isnan(ece(probs, correct, 10, 0)), "ECE bins=0 is NODATA");
        check(std::isnan(brier(probs, correct, 0)), "Brier n=0 is NODATA");
    }

    /* ---------------- SPRT ---------------- */
    {
        uint8_t ones[20];
        for (int i = 0; i < 20; ++i) ones[i] = 1;
        const SprtResult sep = sprt_bernoulli(ones, 20, 0.2, 0.6);
        std::printf("       SPRT separated: decided=%d accept=%d n=%zu llr=%.6g\n",
                    static_cast<int>(sep.decided), static_cast<int>(sep.accept),
                    sep.n_used, sep.llr);
        check(sep.valid && sep.decided && sep.accept, "SPRT decides H1 on separated stream");

        uint8_t mix[20];
        for (int i = 0; i < 20; ++i) mix[i] = static_cast<uint8_t>(i % 2);
        const SprtResult nul = sprt_bernoulli(mix, 20, 0.4, 0.6);
        std::printf("       SPRT null: decided=%d n=%zu llr=%.6g\n",
                    static_cast<int>(nul.decided), nul.n_used, nul.llr);
        check(nul.valid && !nul.decided && nul.n_used == 20,
              "SPRT does not decide on a null stream");

        check(!sprt_bernoulli(ones, 20, 0.6, 0.2).valid,
              "SPRT p1<=p0 is NODATA");
        check(!sprt_bernoulli(nullptr, 20, 0.2, 0.6).valid,
              "SPRT null pointer is NODATA");
    }

    /* ---------------- Determinism ---------------- */
    {
        const Interval c1 = clopper_pearson(7, 20);
        const Interval c2 = clopper_pearson(7, 20);
        const double a[5] = {1.0, 2.0, 3.0, 4.5, 5.0};
        const double b[5] = {1.1, 1.9, 3.2, 4.4, 5.1};
        const TostResult t1 = tost_paired(a, b, 5, 0.2);
        const TostResult t2 = tost_paired(a, b, 5, 0.2);
        const bool same = bits(c1.lo) == bits(c2.lo) && bits(c1.hi) == bits(c2.hi) &&
                          bits(t1.p_lower) == bits(t2.p_lower) &&
                          bits(t1.p_upper) == bits(t2.p_upper) &&
                          bits(t1.ci_lo) == bits(t2.ci_lo) &&
                          bits(t1.ci_hi) == bits(t2.ci_hi);
        check(same, "same input -> bit-identical output");
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
