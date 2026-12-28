#pragma once

/*
 * cyber::stats - deterministic measurement / statistics foundation.
 *
 * Implements the primitives required by Plan 15 (measurement, proof,
 * calibration, external validation) and Plan 22 (hardware envelope
 * measurement):
 *
 *   - standard normal CDF and quantile
 *   - Wilson and exact Clopper-Pearson proportion intervals
 *   - one-sided exact upper bound and the required n for a target bound
 *   - paired TOST (two one-sided tests) and paired MDE
 *   - a mixture e-value for a mean
 *   - ECE and Brier calibration scores
 *   - Wald SPRT for a Bernoulli stream
 *
 * Design rules:
 *   - header only, no heap allocation anywhere (all loops are in place);
 *   - deterministic: the same input produces bit-identical output;
 *   - NODATA is never a silent pass.  Invalid input returns an explicit
 *     invalid value: a NaN interval with `valid = false`, a TOST/SPRT result
 *     with `valid = false`, or NaN for a scalar.
 *
 * This header extends, and does not duplicate, the TOST/MDE dial types in
 * `cyber/metrology.hpp`: metrology owns the process-wide tuner dial, this
 * header owns the numeric primitives.
 */

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace cyber::stats {

inline constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();
inline constexpr double kInf = std::numeric_limits<double>::infinity();

/* ------------------------------------------------------------------ */
/* Normal distribution                                                */
/* ------------------------------------------------------------------ */

/*
 * Standard normal CDF, Phi(x) = 0.5 * erfc(-x / sqrt(2)).
 * Uses the libm `erfc`, which is correctly rounded to within a few ulp, so
 * the result is accurate to essentially full double precision.
 */
inline double normal_cdf(double x) noexcept {
    if (std::isnan(x)) return kNaN;
    return 0.5 * std::erfc(-x * 0.707106781186547524400844362104849039);
}

/*
 * Standard normal quantile Phi^-1(p).
 *
 * Uses Acklam's rational approximation (P. J. Acklam, 2003) with a maximum
 * absolute error of ~1.15e-9 in the result, followed by one Halley
 * refinement step against normal_cdf().  The refined result is accurate to
 * ~1e-15 (limited by the erfc-based CDF) for |x| < 8; the refinement is
 * skipped in the extreme tails to avoid overflow of exp(x^2/2).
 *
 * p <= 0 -> -inf, p >= 1 -> +inf, NaN -> NaN.
 */
inline double normal_quantile(double p) noexcept {
    if (std::isnan(p)) return kNaN;
    if (p <= 0.0) return -kInf;
    if (p >= 1.0) return kInf;

    /* Acklam coefficients. */
    constexpr double a[6] = {
        -3.969683028665376e+01, 2.209460984245205e+02, -2.759285104469687e+02,
         1.383577518672690e+02, -3.066479806614716e+01, 2.506628277459239e+00};
    constexpr double b[5] = {
        -5.447609879822406e+01, 1.615858368580409e+02, -1.556989798598866e+02,
         6.680131188771972e+01, -1.328068155288572e+01};
    constexpr double c[6] = {
        -7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e+00,
        -2.549732539343734e+00,  4.374664141464968e+00,  2.938163982698783e+00};
    constexpr double d[4] = {
         7.784695709041462e-03,  3.224671290700398e-01,  2.445134137142996e+00,
         3.754408661907416e+00};

    constexpr double p_low = 0.02425;
    constexpr double p_high = 1.0 - p_low;
    double x;

    if (p < p_low) {
        const double q = std::sqrt(-2.0 * std::log(p));
        x = (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
            ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0);
    } else if (p <= p_high) {
        const double q = p - 0.5;
        const double r = q * q;
        x = (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q /
            (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0);
    } else {
        const double q = std::sqrt(-2.0 * std::log(1.0 - p));
        x = -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
             ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0);
    }

    /* One Halley step. */
    if (std::abs(x) < 8.0) {
        constexpr double kInvSqrt2Pi = 0.398942280401432677939946059934381868;
        const double e = normal_cdf(x) - p;
        const double u = e * (1.0 / kInvSqrt2Pi) * std::exp(0.5 * x * x);
        x -= u / (1.0 + 0.5 * x * u);
    }
    return x;
}

/* ------------------------------------------------------------------ */
/* Proportion intervals                                               */
/* ------------------------------------------------------------------ */

/*
 * A confidence interval.  `valid == false` is the NODATA representation:
 * lo == hi == NaN.  A valid interval always has lo <= hi and both inside
 * [0, 1] for the proportion intervals below.
 */
struct Interval {
    double lo = kNaN;
    double hi = kNaN;
    bool   valid = false;
};

namespace detail {

/* Continued fraction for the incomplete beta function (Lentz's method,
 * Numerical Recipes `betacf`).  Converges to ~1e-15 relative accuracy. */
inline double betacf(double a, double b, double x) noexcept {
    constexpr int    kMaxIt = 300;
    constexpr double kEps = 3.0e-16;
    constexpr double kFpMin = 1.0e-300;

    const double qab = a + b;
    const double qap = a + 1.0;
    const double qam = a - 1.0;
    double c = 1.0;
    double d = 1.0 - qab * x / qap;
    if (std::abs(d) < kFpMin) d = kFpMin;
    d = 1.0 / d;
    double h = d;

    for (int m = 1; m <= kMaxIt; ++m) {
        const int m2 = 2 * m;
        double aa = static_cast<double>(m) * (b - static_cast<double>(m)) * x /
                    ((qam + static_cast<double>(m2)) * (a + static_cast<double>(m2)));
        d = 1.0 + aa * d;
        if (std::abs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::abs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        h *= d * c;

        aa = -(a + static_cast<double>(m)) * (qab + static_cast<double>(m)) * x /
             ((a + static_cast<double>(m2)) * (qap + static_cast<double>(m2)));
        d = 1.0 + aa * d;
        if (std::abs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::abs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        const double del = d * c;
        h *= del;
        if (std::abs(del - 1.0) < kEps) break;
    }
    return h;
}

/* Regularized incomplete beta I_x(a, b).  Accuracy ~1e-14 (continued
 * fraction plus the lgamma prefactor). */
inline double reg_incomplete_beta(double a, double b, double x) noexcept {
    if (std::isnan(a) || std::isnan(b) || std::isnan(x)) return kNaN;
    if (!(a > 0.0) || !(b > 0.0) || x < 0.0 || x > 1.0) return kNaN;
    if (x == 0.0) return 0.0;
    if (x == 1.0) return 1.0;

    const double bt = std::exp(std::lgamma(a + b) - std::lgamma(a) - std::lgamma(b) +
                               a * std::log(x) + b * std::log1p(-x));
    if (x < (a + 1.0) / (a + b + 2.0)) {
        return bt * betacf(a, b, x) / a;
    }
    return 1.0 - bt * betacf(b, a, 1.0 - x) / b;
}

/* Inverse of the regularized incomplete beta: smallest x with
 * I_x(a, b) >= p.  Deterministic bisection; 200 halvings reduce the bracket
 * to ~2^-200, far below the ~1e-14 accuracy of reg_incomplete_beta. */
inline double beta_quantile(double p, double a, double b) noexcept {
    if (std::isnan(p) || !(a > 0.0) || !(b > 0.0)) return kNaN;
    if (p <= 0.0) return 0.0;
    if (p >= 1.0) return 1.0;
    double lo = 0.0;
    double hi = 1.0;
    for (int i = 0; i < 200; ++i) {
        const double mid = 0.5 * (lo + hi);
        if (reg_incomplete_beta(a, b, mid) < p) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return 0.5 * (lo + hi);
}

/* Student-t CDF with df degrees of freedom, via the incomplete beta:
 *   t >= 0:  P(T <= t) = 1 - 0.5 * I_{df/(df+t^2)}(df/2, 1/2)
 *   t <  0:  P(T <= t) = 0.5 * I_{df/(df+t^2)}(df/2, 1/2)
 */
inline double student_t_cdf(double t, double df) noexcept {
    if (std::isnan(t) || !(df > 0.0)) return kNaN;
    if (t == 0.0) return 0.5;
    if (!std::isfinite(t)) return t > 0.0 ? 1.0 : 0.0;
    const double x = df / (df + t * t);
    const double ib = reg_incomplete_beta(0.5 * df, 0.5, x);
    return (t > 0.0) ? (1.0 - 0.5 * ib) : (0.5 * ib);
}

/* Inverse Student-t CDF for p in (0, 1), by deterministic bisection on a
 * bracket grown until it contains the quantile. */
inline double student_t_quantile(double p, double df) noexcept {
    if (std::isnan(p) || !(df > 0.0)) return kNaN;
    if (p <= 0.0) return -kInf;
    if (p >= 1.0) return kInf;
    if (p == 0.5) return 0.0;
    if (p < 0.5) return -student_t_quantile(1.0 - p, df);

    double hi = 1.0;
    while (student_t_cdf(hi, df) < p && hi < 1.0e12) hi *= 2.0;
    double lo = 0.0;
    for (int i = 0; i < 200; ++i) {
        const double mid = 0.5 * (lo + hi);
        if (student_t_cdf(mid, df) < p) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return 0.5 * (lo + hi);
}

inline bool valid_confidence(double confidence) noexcept {
    return std::isfinite(confidence) && confidence > 0.0 && confidence < 1.0;
}

} // namespace detail

/*
 * Wilson score interval for a binomial proportion.
 *   z    = Phi^-1(1 - (1-confidence)/2)
 *   c    = (p + z^2/(2n)) / (1 + z^2/n)
 *   half = z * sqrt(p(1-p)/n + z^2/(4n^2)) / (1 + z^2/n)
 *   [c - half, c + half] clipped to [0, 1].
 * n == 0 or an invalid confidence -> NODATA (valid == false).
 */
inline Interval wilson_interval(uint64_t successes, uint64_t n,
                               double confidence = 0.95) noexcept {
    if (n == 0 || successes > n || !detail::valid_confidence(confidence)) {
        return Interval{};
    }
    const double nd = static_cast<double>(n);
    const double p = static_cast<double>(successes) / nd;
    const double z = normal_quantile(1.0 - 0.5 * (1.0 - confidence));
    const double z2 = z * z;
    const double denom = 1.0 + z2 / nd;
    const double center = (p + z2 / (2.0 * nd)) / denom;
    const double half = z * std::sqrt((p * (1.0 - p) + z2 / (4.0 * nd)) / nd) / denom;
    /* At k=0 (k=n) the Wilson bound is exactly 0 (1); clamp the round-off. */
    double lo = std::max(0.0, center - half);
    double hi = std::min(1.0, center + half);
    if (successes == 0) lo = 0.0;
    if (successes == n) hi = 1.0;
    return Interval{lo, hi, true};
}

/*
 * Exact Clopper-Pearson interval for a binomial proportion (two-sided):
 *   alpha = 1 - confidence
 *   lo = 0                      if k == 0, else Beta^-1(alpha/2;     k,   n-k+1)
 *   hi = 1                      if k == n, else Beta^-1(1-alpha/2;   k+1, n-k)
 * The inverse incomplete beta is computed by detail::beta_quantile.
 */
inline Interval clopper_pearson(uint64_t successes, uint64_t n,
                               double confidence = 0.95) noexcept {
    if (n == 0 || successes > n || !detail::valid_confidence(confidence)) {
        return Interval{};
    }
    const double alpha = 1.0 - confidence;
    const double kd = static_cast<double>(successes);
    const double nd = static_cast<double>(n);
    const double lo = (successes == 0)
        ? 0.0
        : detail::beta_quantile(0.5 * alpha, kd, nd - kd + 1.0);
    const double hi = (successes == n)
        ? 1.0
        : detail::beta_quantile(1.0 - 0.5 * alpha, kd + 1.0, nd - kd);
    return Interval{std::max(0.0, lo), std::min(1.0, hi), true};
}

/*
 * One-sided exact (Clopper-Pearson) upper confidence bound on a proportion:
 * the `confidence` quantile of Beta(k+1, n-k), i.e.
 *   P(p <= upper | k, n) = confidence.
 * For k = 0, n = 60, confidence = 0.95 this is 1 - 0.05^(1/60) = 0.04870,
 * the ~4.9 % false-positive bound referenced by Plan 15 §3.1.
 * n == 0, k > n or an invalid confidence -> NaN (NODATA).
 */
inline double cp_upper_bound(uint64_t successes, uint64_t n,
                             double confidence = 0.95) noexcept {
    if (n == 0 || successes > n || !detail::valid_confidence(confidence)) {
        return kNaN;
    }
    if (successes == n) return 1.0;
    const double kd = static_cast<double>(successes);
    const double nd = static_cast<double>(n);
    return detail::beta_quantile(confidence, kd + 1.0, nd - kd);
}

/*
 * Smallest n such that cp_upper_bound(0, n, confidence) <= target_upper,
 * i.e. the clean-sample count needed before a "no events" observation can
 * support the target false-positive bound.  With zero events the bound is
 *   1 - (1-confidence)^(1/n) <= target_upper
 * which solves to n >= ln(1-confidence) / ln(1-target_upper); the closed
 * form is rounded up and then verified against cp_upper_bound to absorb
 * floating-point rounding.
 *
 * For target_upper = 0.01, confidence = 0.95 -> n = 299 (Plan 15 rounds
 * this up to 300).  Invalid target_upper (<=0, >=1, NaN) or confidence
 * returns 0 (NODATA for an unsigned count).
 */
inline uint64_t n_required_upper_bound(double target_upper,
                                       double confidence = 0.95) noexcept {
    if (!std::isfinite(target_upper) || target_upper <= 0.0 || target_upper >= 1.0 ||
        !detail::valid_confidence(confidence)) {
        return 0;
    }
    const double ratio = std::log(1.0 - confidence) / std::log(1.0 - target_upper);
    uint64_t n = static_cast<uint64_t>(std::ceil(ratio));
    if (n == 0) n = 1;
    while (cp_upper_bound(0, n, confidence) > target_upper) ++n;
    while (n > 1 && cp_upper_bound(0, n - 1, confidence) <= target_upper) --n;
    return n;
}

/* ------------------------------------------------------------------ */
/* Paired TOST and MDE                                                */
/* ------------------------------------------------------------------ */

/*
 * Paired two one-sided tests against an equivalence margin.
 *
 * d_i = a_i - b_i, mean = mean(d), sd = sample sd(d), se = sd / sqrt(n),
 * df = n - 1.  With T ~ Student-t(df):
 *   p_lower = P(T >= (mean + margin)/se) = 1 - F_t((mean + margin)/se)
 *   p_upper = P(T <= (mean - margin)/se) =     F_t((mean - margin)/se)
 *   non_inferior = (p_lower < alpha) && (p_upper < alpha)
 *   ci = mean +/- t_{1-alpha, df} * se   (the (1-2*alpha) interval that
 *                                        inverts the two one-sided tests)
 *
 * Degenerate sd == 0: se -> 0.  The one-sided p-value is 0 when the
 * corresponding null is strictly violated and 1 when it is not, so identical
 * samples (all differences zero) are non-inferior and a constant shift
 * beyond the margin is inferior.  This is the exact degenerate limit, not a
 * pass manufactured from missing data.
 *
 * n < 2, non-finite input, margin < 0 or alpha outside (0, 0.5) -> invalid
 * result (valid == false, non_inferior == false, NaN p/CI/diff).
 */
struct TostResult {
    bool   non_inferior = false;
    double p_lower = kNaN;
    double p_upper = kNaN;
    double diff = kNaN;
    double ci_lo = kNaN;
    double ci_hi = kNaN;
    bool   valid = false;
};

inline TostResult tost_paired(const double* a, const double* b, size_t n,
                             double margin, double alpha = 0.05) noexcept {
    TostResult r;
    if (a == nullptr || b == nullptr || n < 2 || !std::isfinite(margin) ||
        margin < 0.0 || !(alpha > 0.0 && alpha < 0.5)) {
        return r;
    }

    double mean = 0.0;
    double m2 = 0.0;
    for (size_t i = 0; i < n; ++i) {
        const double d = a[i] - b[i];
        if (!std::isfinite(d)) return r;
        const double delta = d - mean;
        mean += delta / static_cast<double>(i + 1);
        m2 += delta * (d - mean);
    }
    const double df = static_cast<double>(n - 1);
    const double sd = std::sqrt(m2 / df);
    const double se = sd / std::sqrt(static_cast<double>(n));

    r.diff = mean;
    r.valid = true;

    if (se == 0.0) {
        r.p_lower = (mean + margin > 0.0) ? 0.0 : ((mean + margin == 0.0) ? 0.5 : 1.0);
        r.p_upper = (margin - mean > 0.0) ? 0.0 : ((margin - mean == 0.0) ? 0.5 : 1.0);
        r.ci_lo = mean;
        r.ci_hi = mean;
        r.non_inferior = (r.p_lower < alpha) && (r.p_upper < alpha);
        return r;
    }

    r.p_lower = 1.0 - detail::student_t_cdf((mean + margin) / se, df);
    r.p_upper = detail::student_t_cdf((mean - margin) / se, df);
    r.non_inferior = (r.p_lower < alpha) && (r.p_upper < alpha);

    const double tcrit = detail::student_t_quantile(1.0 - alpha, df);
    r.ci_lo = mean - tcrit * se;
    r.ci_hi = mean + tcrit * se;
    return r;
}

/*
 * Minimum detectable paired effect for n pairs with difference sd `sd_diff`,
 * two-sided alpha and the given power:
 *   MDE = (t_{1-alpha/2, n-1} + t_{power, n-1}) * sd_diff / sqrt(n).
 * This uses the shifted-central-t approximation to the noncentral t (exact
 * in the large-df limit; conservative for small n because the noncentrality
 * is ignored inside the df term).
 *
 * n < 2, non-finite sd_diff, sd_diff <= 0, or alpha/power outside (0, 1)
 * -> NaN (NODATA).
 */
inline double mde_paired(size_t n, double sd_diff, double alpha = 0.05,
                         double power = 0.80) noexcept {
    if (n < 2 || !std::isfinite(sd_diff) || sd_diff <= 0.0 ||
        !(alpha > 0.0 && alpha < 1.0) || !(power > 0.0 && power < 1.0)) {
        return kNaN;
    }
    const double df = static_cast<double>(n - 1);
    const double t_alpha = detail::student_t_quantile(1.0 - 0.5 * alpha, df);
    const double t_power = detail::student_t_quantile(power, df);
    return (t_alpha + t_power) * sd_diff / std::sqrt(static_cast<double>(n));
}

/* ------------------------------------------------------------------ */
/* Multiple testing: Holm step-down                                   */
/* ------------------------------------------------------------------ */

/*
 * Holm step-down adjustment.
 *
 * With the p-values sorted ascending as p_(0) <= ... <= p_(m-1), the
 * adjusted values are the monotone running maximum
 *   adj_(r) = min(1, max_{s <= r} (m - s) * p_(s))
 * and hypothesis i is rejected at level alpha iff adj[i] <= alpha.  Holm
 * controls the family-wise error rate under arbitrary dependence and is
 * uniformly at least as powerful as Bonferroni (which rejects iff
 * p_i <= alpha / m).
 *
 * No heap: `order` is caller-provided scratch of m size_t entries and
 * `adjusted` must not alias `p`.  Ties are broken by index, so the output is
 * deterministic.  A p-value that is NaN or outside [0, 1] is treated as 1
 * (an unusable input never becomes a silent rejection).  m == 0 or a null
 * pointer is a no-op.
 */
inline void holm_adjust(const double* p, size_t m, double* adjusted,
                        size_t* order) noexcept {
    if (p == nullptr || adjusted == nullptr || order == nullptr || m == 0) return;
    for (size_t i = 0; i < m; ++i) order[i] = i;
    auto key = [p](size_t i) {
        const double v = p[i];
        return (std::isfinite(v) && v >= 0.0 && v <= 1.0) ? v : 1.0;
    };
    /* Deterministic insertion sort of the indices by (key, index). */
    for (size_t i = 1; i < m; ++i) {
        const size_t cur = order[i];
        const double kc = key(cur);
        size_t j = i;
        while (j > 0) {
            const size_t prev = order[j - 1];
            const double kp = key(prev);
            if (kp < kc || (kp == kc && prev < cur)) break;
            order[j] = prev;
            --j;
        }
        order[j] = cur;
    }
    double running = 0.0;
    for (size_t r = 0; r < m; ++r) {
        const double scaled = static_cast<double>(m - r) * key(order[r]);
        running = std::max(running, scaled);
        adjusted[order[r]] = std::min(1.0, running);
    }
}

/* ------------------------------------------------------------------ */
/* Deterministic resampling                                           */
/* ------------------------------------------------------------------ */

/* SplitMix64: a small, fast, fully deterministic 64-bit generator.  The
 * caller owns the state; the same seed gives the same stream on every
 * platform (integer arithmetic only). */
inline uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Uniform integer in [0, bound) by rejection sampling (no modulo bias). */
inline uint64_t uniform_below(uint64_t& state, uint64_t bound) noexcept {
    if (bound <= 1) return 0;
    const uint64_t threshold = (0ULL - bound) % bound; /* 2^64 mod bound */
    for (;;) {
        const uint64_t r = splitmix64(state);
        if (r >= threshold) return r % bound;
    }
}

/*
 * A percentile bootstrap confidence interval for a mean.  `valid == false`
 * is the NODATA representation (estimate/lo/hi are NaN).
 */
struct BootstrapCi {
    double estimate = kNaN; /* the observed sample mean */
    double lo = kNaN;
    double hi = kNaN;
    size_t resamples = 0;
    bool valid = false;
};

/*
 * Percentile bootstrap confidence interval for the mean of x[0..n).
 *
 * B resamples of size n are drawn with replacement from the deterministic
 * SplitMix64 stream seeded by `seed`; each resample mean is written to
 * `scratch` (caller-provided, at least B doubles - this header never
 * allocates), sorted, and the interval is the nearest-rank percentile pair
 *   lo = sorted[floor((alpha/2) B)],  hi = sorted[ceil((1-alpha/2) B) - 1],
 * alpha = 1 - confidence.  Same input and seed -> bit-identical output.
 *
 * n == 0, B == 0, null x/scratch, a non-finite x[i], or an invalid
 * confidence -> NODATA (valid == false, NaN estimate/lo/hi).
 */
inline BootstrapCi bootstrap_mean_ci(const double* x, size_t n, size_t resamples,
                                     double confidence, uint64_t seed,
                                     double* scratch) noexcept {
    BootstrapCi r;
    if (x == nullptr || scratch == nullptr || n == 0 || resamples == 0 ||
        !detail::valid_confidence(confidence)) {
        return r;
    }
    double mean = 0.0;
    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(x[i])) return r;
        mean += x[i];
    }
    mean /= static_cast<double>(n);
    r.estimate = mean;

    uint64_t state = seed;
    const uint64_t bound = static_cast<uint64_t>(n);
    for (size_t b = 0; b < resamples; ++b) {
        double sum = 0.0;
        for (size_t i = 0; i < n; ++i) sum += x[uniform_below(state, bound)];
        scratch[b] = sum / static_cast<double>(n);
    }
    std::sort(scratch, scratch + resamples);

    const double alpha = 1.0 - confidence;
    const double bd = static_cast<double>(resamples);
    size_t lo_i = static_cast<size_t>(std::floor(0.5 * alpha * bd));
    size_t hi_i = static_cast<size_t>(std::ceil((1.0 - 0.5 * alpha) * bd));
    hi_i = (hi_i == 0) ? 0 : hi_i - 1;
    if (hi_i >= resamples) hi_i = resamples - 1;
    if (lo_i >= resamples) lo_i = resamples - 1;
    if (lo_i > hi_i) lo_i = hi_i;
    r.lo = scratch[lo_i];
    r.hi = scratch[hi_i];
    r.resamples = resamples;
    r.valid = true;
    return r;
}

/* ------------------------------------------------------------------ */
/* E-values                                                           */
/* ------------------------------------------------------------------ */

/*
 * An e-value: under the null E[e] <= 1, so by Markov/Ville a value >= 1/alpha
 * is evidence at level alpha.  An e-value may hold or alarm; it never
 * "adopts" a claim.
 */
struct EValue {
    double value = kNaN;
};

/*
 * Mixture e-value for the mean of i.i.d. observations with known sigma:
 *   H0: mean(x) = null_mean.
 * For each lambda, exp(lambda * S - lambda^2 * n * sigma^2 / 2) with
 * S = sum(x_i - null_mean) is a test martingale under H0.  Mixing over
 * lambda ~ N(0, 1/(n sigma^2)) gives the closed form
 *   e = exp(S^2 / (4 n sigma^2)) / sqrt(2),
 * which satisfies E[e] <= 1 under H0 (mixtures of test martingales are test
 * martingales).  e is invariant to the sign of the shift.
 *
 * n == 0, sigma <= 0, null pointer or non-finite input -> NaN (NODATA).
 */
inline EValue e_value_mean(const double* x, size_t n, double null_mean,
                           double sigma) noexcept {
    if (x == nullptr || n == 0 || !std::isfinite(null_mean) ||
        !std::isfinite(sigma) || sigma <= 0.0) {
        return EValue{};
    }
    double s = 0.0;
    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(x[i])) return EValue{};
        s += x[i] - null_mean;
    }
    const double nd = static_cast<double>(n);
    return EValue{std::exp((s * s) / (4.0 * nd * sigma * sigma)) /
                  std::sqrt(2.0)};
}

/* ------------------------------------------------------------------ */
/* Calibration                                                        */
/* ------------------------------------------------------------------ */

/*
 * Expected Calibration Error with equal-width bins over [0, 1]:
 *   ECE = sum_b (|B_b| / n) * | mean_{i in B_b}(p_i) - mean_{i in B_b}(y_i) |
 * Bin index for p is min(floor(p * bins), bins - 1).  Empty bins are
 * skipped.  O(bins * n) time, O(1) memory.
 *
 * n == 0, bins == 0, a probability outside [0, 1], a non-finite value, or a
 * `correct` entry other than 0/1 -> NaN (NODATA).
 */
inline double ece(const double* probs, const uint8_t* correct, size_t n,
                  size_t bins) noexcept {
    if (probs == nullptr || correct == nullptr || n == 0 || bins == 0) return kNaN;

    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(probs[i]) || probs[i] < 0.0 || probs[i] > 1.0 ||
            correct[i] > 1) {
            return kNaN;
        }
    }

    const double nd = static_cast<double>(n);
    double total = 0.0;
    for (size_t b = 0; b < bins; ++b) {
        size_t count = 0;
        double sum_p = 0.0;
        double sum_y = 0.0;
        for (size_t i = 0; i < n; ++i) {
            size_t idx = static_cast<size_t>(probs[i] * static_cast<double>(bins));
            if (idx >= bins) idx = bins - 1;
            if (idx != b) continue;
            ++count;
            sum_p += probs[i];
            sum_y += static_cast<double>(correct[i]);
        }
        if (count == 0) continue;
        const double cd = static_cast<double>(count);
        total += (cd / nd) * std::abs(sum_p / cd - sum_y / cd);
    }
    return total;
}

/*
 * Brier score: (1/n) * sum (p_i - y_i)^2.  Lower is better.
 * n == 0, null pointer, non-finite p, p outside [0, 1] or y not 0/1
 * -> NaN (NODATA).
 */
inline double brier(const double* probs, const uint8_t* correct, size_t n) noexcept {
    if (probs == nullptr || correct == nullptr || n == 0) return kNaN;
    double acc = 0.0;
    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(probs[i]) || probs[i] < 0.0 || probs[i] > 1.0 ||
            correct[i] > 1) {
            return kNaN;
        }
        const double d = probs[i] - static_cast<double>(correct[i]);
        acc += d * d;
    }
    return acc / static_cast<double>(n);
}

/* ------------------------------------------------------------------ */
/* Sequential probability ratio test                                  */
/* ------------------------------------------------------------------ */

/*
 * Wald SPRT for a Bernoulli stream.
 *   H0: p = p0   vs   H1: p = p1   (p1 > p0)
 * Per observation the log-likelihood ratio increases by
 *   y == 1: log(p1/p0)          y == 0: log((1-p1)/(1-p0)).
 * Boundaries
 *   A = log((1-beta)/alpha)   -> decide H1 (accept = true)
 *   B = log(beta/(1-alpha))   -> decide H0 (accept = false)
 * The test stops at the first crossing; if none occurs, decided = false and
 * n_used = n.
 *
 * Invalid p0/p1 (not in (0,1), p1 <= p0), alpha/beta outside (0, 1) or a
 * non-0/1 outcome -> NODATA: valid = false, decided = false, n_used = 0,
 * llr = NaN.  A non-decision is not an acceptance.
 */
struct SprtResult {
    bool   decided = false;
    bool   accept = false;
    size_t n_used = 0;
    double llr = kNaN;
    bool   valid = false;
};

inline SprtResult sprt_bernoulli(const uint8_t* outcomes, size_t n,
                                double p0, double p1,
                                double alpha = 0.05,
                                double beta = 0.20) noexcept {
    SprtResult r;
    if (outcomes == nullptr || n == 0 || !std::isfinite(p0) || !std::isfinite(p1) ||
        !(p0 > 0.0 && p0 < 1.0) || !(p1 > 0.0 && p1 < 1.0) || p1 <= p0 ||
        !(alpha > 0.0 && alpha < 1.0) || !(beta > 0.0 && beta < 1.0)) {
        return r;
    }

    const double llr1 = std::log(p1 / p0);
    const double llr0 = std::log((1.0 - p1) / (1.0 - p0));
    const double upper = std::log((1.0 - beta) / alpha);
    const double lower = std::log(beta / (1.0 - alpha));

    r.valid = true;
    double llr = 0.0;
    for (size_t i = 0; i < n; ++i) {
        if (outcomes[i] > 1) {
            return SprtResult{}; /* NODATA */
        }
        llr += (outcomes[i] == 1) ? llr1 : llr0;
        if (llr >= upper) {
            r.decided = true;
            r.accept = true;
            r.n_used = i + 1;
            r.llr = llr;
            return r;
        }
        if (llr <= lower) {
            r.decided = true;
            r.accept = false;
            r.n_used = i + 1;
            r.llr = llr;
            return r;
        }
    }
    r.decided = false;
    r.n_used = n;
    r.llr = llr;
    return r;
}

} // namespace cyber::stats
