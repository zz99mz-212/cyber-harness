#pragma once

// Coverage-based stop estimator for failure/verification search.
// Adapted cleanly from syntergic_gateway/include/eval/coverage_stop_estimator.hpp
// into namespace cyber::metrology (zero external dependencies, C++23 header-only).
//
// Four estimators, each failing closed on insufficient evidence:
//   1. Chapman capture-recapture across independent strategies (+ 3-way check)
//   2. Good-Turing unseen mass on observed classes (uncalibrated when f1>0, f2==0)
//   3. Beta-binomial per-class posterior (Jeffreys prior (0.5, 0.5) default)
//   4. Always-valid Beta-mixture e-process confidence sequence (Ville's inequality)
//
// Five-state stop rule:
//   SEARCHED | UNSEARCHED | PARTIAL | OPEN-BY-SAFETY | UNRESOLVED

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

inline constexpr double kCoverageZ95 = 1.959963984540054; // two-sided 95% normal quantile

// Deterministic RNG (SplitMix64). No clock, no address, no platform entropy.
class CoverageSplitMix64 {
public:
    explicit CoverageSplitMix64(std::uint64_t seed) noexcept : state_(seed) {}

    [[nodiscard]] std::uint64_t next() noexcept {
        std::uint64_t z = (state_ += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }

    [[nodiscard]] double uniform01() noexcept {
        return static_cast<double>(next() >> 11) * 0x1.0p-53;
    }

    [[nodiscard]] std::size_t below(std::size_t n) noexcept {
        if (n == 0) return 0;
        return static_cast<std::size_t>(uniform01() * static_cast<double>(n));
    }

private:
    std::uint64_t state_;
};

namespace coverage_detail {

inline double beta_continued_fraction(double a, double b, double x) noexcept {
    constexpr int kMaxIter = 400;
    constexpr double kEps = 3.0e-14;
    constexpr double kFpMin = 1.0e-300;

    const double qab = a + b;
    const double qap = a + 1.0;
    const double qam = a - 1.0;
    double c = 1.0;
    double d = 1.0 - qab * x / qap;
    if (std::fabs(d) < kFpMin) d = kFpMin;
    d = 1.0 / d;
    double h = d;
    for (int m = 1; m <= kMaxIter; ++m) {
        const int m2 = 2 * m;
        double aa = static_cast<double>(m) * (b - static_cast<double>(m)) * x /
                    ((qam + static_cast<double>(m2)) * (a + static_cast<double>(m2)));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + static_cast<double>(m)) * (qab + static_cast<double>(m)) * x /
             ((a + static_cast<double>(m2)) * (qap + static_cast<double>(m2)));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        const double del = d * c;
        h *= del;
        if (std::fabs(del - 1.0) < kEps) break;
    }
    return h;
}

} // namespace coverage_detail

[[nodiscard]] inline double log_beta(double a, double b) noexcept {
    return std::lgamma(a) + std::lgamma(b) - std::lgamma(a + b);
}

// Regularized incomplete beta I_x(a,b) = B_x(a,b)/B(a,b).
[[nodiscard]] inline double regularized_incomplete_beta(double a, double b,
                                                        double x) noexcept {
    if (!(a > 0.0) || !(b > 0.0) || std::isnan(x)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    if (x <= 0.0) return 0.0;
    if (x >= 1.0) return 1.0;
    const double log_front = std::lgamma(a + b) - std::lgamma(a) -
                             std::lgamma(b) + a * std::log(x) +
                             b * std::log1p(-x);
    const double front = std::exp(log_front);
    if (x < (a + 1.0) / (a + b + 2.0)) {
        return front * coverage_detail::beta_continued_fraction(a, b, x) / a;
    }
    return 1.0 - front * coverage_detail::beta_continued_fraction(b, a, 1.0 - x) / b;
}

// 1. Capture-recapture (Chapman) with log-normal 95% interval.
struct CaptureRecapture {
    std::size_t n1 = 0;      // distinct items found by strategy 1
    std::size_t n2 = 0;      // distinct items found by strategy 2
    std::size_t overlap = 0; // found by both (recaptures)

    [[nodiscard]] std::size_t union_size() const noexcept {
        const std::size_t both = std::min(overlap, std::min(n1, n2));
        return n1 + n2 - both;
    }
};

struct CaptureRecaptureEstimate {
    bool defined = false;   // false => estimate is unbounded (fail closed)
    bool coherent = false;  // N_hat >= |union|, i.e. unseen >= 0
    double n_hat = std::numeric_limits<double>::infinity();
    double variance = std::numeric_limits<double>::infinity();
    double log_sigma = std::numeric_limits<double>::infinity();
    double lower95 = std::numeric_limits<double>::infinity();
    double upper95 = std::numeric_limits<double>::infinity();
    double unseen = std::numeric_limits<double>::infinity();
    double unseen_upper95 = std::numeric_limits<double>::infinity();
    std::string refusal;
};

[[nodiscard]] inline CaptureRecaptureEstimate
chapman_estimate(const CaptureRecapture& c) {
    CaptureRecaptureEstimate r;
    if (c.overlap > c.n1 || c.overlap > c.n2) {
        r.refusal =
            "chapman_invalid_counts: overlap exceeds a sample size; refusing";
        return r;
    }
    const double union_n = static_cast<double>(c.union_size());
    if (c.overlap == 0) {
        r.defined = false;
        r.coherent = false;
        r.lower95 = union_n;
        r.upper95 = std::numeric_limits<double>::infinity();
        r.unseen = std::numeric_limits<double>::infinity();
        r.unseen_upper95 = std::numeric_limits<double>::infinity();
        r.refusal =
            "chapman_zero_recaptures: no item was found by both strategies; the "
            "population size and the unseen count are unbounded, so coverage "
            "cannot be certified";
        return r;
    }

    const double n1 = static_cast<double>(c.n1);
    const double n2 = static_cast<double>(c.n2);
    const double m = static_cast<double>(c.overlap);
    const double n_hat = ((n1 + 1.0) * (n2 + 1.0) / (m + 1.0)) - 1.0;
    const double var = ((n1 + 1.0) * (n2 + 1.0) * (n1 - m) * (n2 - m)) /
                       ((m + 1.0) * (m + 1.0) * (m + 2.0));

    r.defined = true;
    r.n_hat = n_hat;
    r.variance = var;
    if (n_hat > 0.0 && std::isfinite(var)) {
        r.log_sigma = std::sqrt(std::log1p(var / (n_hat * n_hat)));
        r.lower95 = n_hat * std::exp(-kCoverageZ95 * r.log_sigma);
        r.upper95 = n_hat * std::exp(kCoverageZ95 * r.log_sigma);
    } else {
        r.lower95 = union_n;
        r.upper95 = std::numeric_limits<double>::infinity();
    }
    r.coherent = n_hat >= union_n;
    r.unseen = std::max(0.0, n_hat - union_n);
    r.unseen_upper95 = std::max(0.0, r.upper95 - union_n);
    return r;
}

// Three-way pairwise Chapman consistency check.
struct ThreeWayConsistency {
    bool defined = false;
    bool consistent = false;
    std::array<CaptureRecaptureEstimate, 3> pairwise{}; // AB, AC, BC
    std::string note;
};

[[nodiscard]] inline ThreeWayConsistency
three_way_consistency(const std::array<std::size_t, 8>& observed) {
    ThreeWayConsistency r;
    // observed[mask]: bit0 = A, bit1 = B, bit2 = C; observed[0] is unobservable.
    const std::size_t a = observed[1] + observed[3] + observed[5] + observed[7];
    const std::size_t b = observed[2] + observed[3] + observed[6] + observed[7];
    const std::size_t c = observed[4] + observed[5] + observed[6] + observed[7];
    const std::size_t ab = observed[3] + observed[7];
    const std::size_t ac = observed[5] + observed[7];
    const std::size_t bc = observed[6] + observed[7];
    r.pairwise[0] = chapman_estimate({a, b, ab});
    r.pairwise[1] = chapman_estimate({a, c, ac});
    r.pairwise[2] = chapman_estimate({b, c, bc});

    r.defined = r.pairwise[0].defined && r.pairwise[1].defined &&
                r.pairwise[2].defined;
    if (!r.defined) {
        r.note = "three_way_undefined: a strategy pair has no recaptures";
        return r;
    }
    const auto overlaps = [](const CaptureRecaptureEstimate& x,
                             const CaptureRecaptureEstimate& y) {
        return x.lower95 <= y.upper95 && y.lower95 <= x.upper95;
    };
    r.consistent = overlaps(r.pairwise[0], r.pairwise[1]) &&
                   overlaps(r.pairwise[0], r.pairwise[2]) &&
                   overlaps(r.pairwise[1], r.pairwise[2]);
    if (!r.consistent) {
        r.note = "three_way_inconsistent: pairwise estimates disagree beyond "
                 "their 95% intervals; the strategies are not independent";
    } else {
        r.note = "three_way_consistent";
    }
    return r;
}

// 2. Good-Turing on classes.
struct GoodTuringEstimate {
    std::size_t total_events = 0;
    std::size_t observed_classes = 0;
    std::size_t singletons = 0;        // f1
    std::size_t doubletons = 0;        // f2
    double p_unseen = 1.0;             // f1/N; 1.0 when no evidence
    double unseen_classes_chao = 0.0;  // Chao-style f0 estimate, reported only
    bool calibrated = false;           // false => coverage may NOT be declared
    std::string reason;

    [[nodiscard]] bool covered(double delta_class) const noexcept {
        return calibrated && p_unseen <= delta_class;
    }
};

[[nodiscard]] inline GoodTuringEstimate
good_turing(std::span<const std::size_t> class_counts) {
    GoodTuringEstimate r;
    for (const std::size_t c : class_counts) {
        if (c == 0) continue;
        ++r.observed_classes;
        r.total_events += c;
        if (c == 1) ++r.singletons;
        if (c == 2) ++r.doubletons;
    }
    if (r.total_events == 0) {
        r.p_unseen = 1.0;
        r.calibrated = false;
        r.reason = "good_turing_no_events: nothing was seen, so the unseen mass "
                   "is 1 and coverage cannot be declared";
        return r;
    }
    r.p_unseen = static_cast<double>(r.singletons) /
                 static_cast<double>(r.total_events);
    if (r.doubletons > 0) {
        r.unseen_classes_chao =
            static_cast<double>(r.singletons) *
            static_cast<double>(r.singletons) /
            (2.0 * static_cast<double>(r.doubletons));
    } else if (r.singletons > 1) {
        r.unseen_classes_chao =
            static_cast<double>(r.singletons) *
            static_cast<double>(r.singletons - 1) / 2.0;
    } else {
        r.unseen_classes_chao = 0.0;
    }
    if (r.singletons > 0 && r.doubletons == 0) {
        r.calibrated = false;
        r.reason = "good_turing_uncalibrated_no_doubletons: f2 == 0 with f1 > 0; "
                   "f1/N is not trustworthy and coverage is refused";
    } else if (r.singletons == 0) {
        r.calibrated = true;
        r.reason = "good_turing_no_singletons";
    } else {
        r.calibrated = true;
        r.reason = "good_turing_ok";
    }
    return r;
}

// 3. Beta-binomial per class.
struct BetaBinomialPosterior {
    bool valid = false;
    std::size_t hits = 0;
    std::size_t probes = 0;
    double alpha = 0.5;
    double beta = 0.5;

    [[nodiscard]] double mean() const noexcept {
        return alpha / (alpha + beta);
    }
    [[nodiscard]] double prob_rate_above(double delta) const noexcept {
        if (!valid || !(delta > 0.0) || delta >= 1.0) return 1.0;
        return 1.0 - regularized_incomplete_beta(alpha, beta, delta);
    }
    [[nodiscard]] bool covered(double delta, double alpha_level) const noexcept {
        return valid && prob_rate_above(delta) < alpha_level;
    }
};

[[nodiscard]] inline BetaBinomialPosterior
beta_binomial(std::size_t hits, std::size_t probes, double prior_a = 0.5,
              double prior_b = 0.5) noexcept {
    BetaBinomialPosterior r;
    r.hits = hits;
    r.probes = probes;
    if (hits > probes || !(prior_a > 0.0) || !(prior_b > 0.0)) {
        return r;
    }
    r.alpha = prior_a + static_cast<double>(hits);
    r.beta = prior_b + static_cast<double>(probes - hits);
    r.valid = true;
    return r;
}

// 4. Always-valid Beta-mixture e-process for composite null H0: rate >= p0.
[[nodiscard]] inline double e_value_rate_at_least(std::size_t hits,
                                                  std::size_t probes,
                                                  double p0,
                                                  double prior_a = 0.5,
                                                  double prior_b = 0.5) noexcept {
    if (!(p0 > 0.0) || p0 >= 1.0 || hits > probes || !(prior_a > 0.0) || !(prior_b > 0.0)) {
        return 0.0;
    }
    const double k = static_cast<double>(hits);
    const double n = static_cast<double>(probes);
    const double tail = regularized_incomplete_beta(prior_a + k, prior_b + n - k, p0);
    const double prior_mass = regularized_incomplete_beta(prior_a, prior_b, p0);
    if (!(tail > 0.0) || !(prior_mass > 0.0)) return 0.0;
    const double log_num = log_beta(prior_a + k, prior_b + n - k) + std::log(tail);
    const double log_den = log_beta(prior_a, prior_b) + std::log(prior_mass) +
                           k * std::log(p0) + (n - k) * std::log1p(-p0);
    const double log_e = log_num - log_den;
    if (log_e > 700.0) return std::numeric_limits<double>::infinity();
    return std::exp(log_e);
}

[[nodiscard]] inline double e_process_upper_bound(std::size_t hits,
                                                   std::size_t probes,
                                                   double alpha,
                                                   double prior_a = 0.5,
                                                   double prior_b = 0.5) noexcept {
    if (probes == 0 || hits >= probes || !(alpha > 0.0) || alpha >= 1.0) {
        return 1.0;
    }
    const double threshold = 1.0 / alpha;
    const double floor_rate = static_cast<double>(hits) / static_cast<double>(probes);
    constexpr int kScan = 512;
    double lo = floor_rate;
    double hi = 1.0;
    bool bracketed = false;
    for (int i = 1; i <= kScan; ++i) {
        const double p = floor_rate + (1.0 - floor_rate) * static_cast<double>(i) / kScan;
        if (e_value_rate_at_least(hits, probes, p, prior_a, prior_b) >= threshold) {
            hi = p;
            lo = floor_rate + (1.0 - floor_rate) * static_cast<double>(i - 1) / kScan;
            bracketed = true;
            break;
        }
    }
    if (!bracketed) return 1.0;
    for (int i = 0; i < 100; ++i) {
        const double mid = 0.5 * (lo + hi);
        if (e_value_rate_at_least(hits, probes, mid, prior_a, prior_b) >= threshold) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    return hi;
}

// Pre-registration ledger.
struct Preregistration {
    std::string category;
    double epsilon_cat = std::numeric_limits<double>::quiet_NaN();
    std::size_t data_seen_at_declaration = 0;
    std::uint64_t declaration_hash = 0;
    bool declared = false;

    [[nodiscard]] bool valid() const noexcept {
        return declared && std::isfinite(epsilon_cat) && epsilon_cat >= 0.0 &&
               data_seen_at_declaration == 0;
    }

    [[nodiscard]] std::string_view invalid_reason() const noexcept {
        if (!declared) return "prereg_missing: epsilon_cat was never declared";
        if (!std::isfinite(epsilon_cat))
            return "prereg_nan: epsilon_cat is not finite";
        if (epsilon_cat < 0.0) return "prereg_negative: epsilon_cat < 0";
        if (data_seen_at_declaration != 0)
            return "prereg_post_hoc: epsilon_cat was declared after data was seen";
        return {};
    }
};

// Five-state stop decision table.
enum class CoverageVerdict {
    Unsearched,
    Searched,
    Partial,
    OpenBySafety,
    Unresolved
};

[[nodiscard]] inline std::string_view verdict_name(CoverageVerdict v) noexcept {
    switch (v) {
        case CoverageVerdict::Unsearched: return "UNSEARCHED";
        case CoverageVerdict::Searched: return "SEARCHED";
        case CoverageVerdict::Partial: return "PARTIAL";
        case CoverageVerdict::OpenBySafety: return "OPEN-BY-SAFETY";
        case CoverageVerdict::Unresolved: return "UNRESOLVED";
    }
    return "UNKNOWN";
}

struct ClassProbeStats {
    std::string id;
    std::size_t probes = 0;
    std::size_t hits = 0;
    std::size_t seeds = 0;
    bool has_probe_design = false;
    bool has_matched_null = false;
    bool has_must_fail_control = false;
    bool has_predicate_hash = false;
};

struct CoverageInputs {
    Preregistration prereg{};
    CaptureRecapture capture{};
    std::optional<std::array<std::size_t, 8>> third_strategy{};
    std::vector<ClassProbeStats> classes{};
    std::size_t expected_classes = 39;
    double delta_class = 0.01;
    double alpha = 0.05;
    bool u_class_failures_open = false;
    bool strategies_disagree = false;
    std::size_t min_seeds_per_class = 3;
};

struct CoverageDecision {
    CoverageVerdict verdict = CoverageVerdict::Unsearched;
    std::string reason;
    CaptureRecaptureEstimate capture{};
    GoodTuringEstimate good_turing{};
    std::size_t classes_probed = 0;
    std::size_t classes_covered = 0;
    std::size_t classes_complete = 0;
    std::size_t min_seeds_seen = 0;
    std::size_t aggregate_probes = 0;
    std::size_t aggregate_hits = 0;
    double aggregate_rate_upper = 1.0;
    bool three_way_checked = false;
    bool three_way_consistent = false;
};

[[nodiscard]] inline CoverageDecision decide(const CoverageInputs& in) {
    CoverageDecision d;
    d.capture = chapman_estimate(in.capture);

    std::vector<std::size_t> class_counts;
    class_counts.reserve(in.classes.size());
    for (const ClassProbeStats& c : in.classes) {
        if (c.hits > 0) class_counts.push_back(c.hits);
    }
    d.good_turing = good_turing(class_counts);

    d.min_seeds_seen = in.classes.empty()
                           ? 0
                           : std::numeric_limits<std::size_t>::max();
    for (const ClassProbeStats& c : in.classes) {
        d.min_seeds_seen = std::min(d.min_seeds_seen, c.seeds);
        d.aggregate_probes += c.probes;
        d.aggregate_hits += c.hits;
        if (c.probes > 0) ++d.classes_probed;
        const auto post = beta_binomial(c.hits, c.probes);
        if (post.covered(in.delta_class, in.alpha)) ++d.classes_covered;
        if (c.has_probe_design && c.has_matched_null &&
            c.has_must_fail_control && c.has_predicate_hash &&
            c.seeds >= in.min_seeds_per_class) {
            ++d.classes_complete;
        }
    }
    d.aggregate_rate_upper =
        e_process_upper_bound(d.aggregate_hits, d.aggregate_probes, in.alpha);

    if (in.third_strategy) {
        const ThreeWayConsistency tw = three_way_consistency(*in.third_strategy);
        d.three_way_checked = true;
        d.three_way_consistent = tw.consistent;
    }

    if (!in.prereg.valid()) {
        d.verdict = CoverageVerdict::Unsearched;
        d.reason = std::string(in.prereg.invalid_reason());
        return d;
    }
    if (in.u_class_failures_open) {
        d.verdict = CoverageVerdict::OpenBySafety;
        d.reason = "open_by_safety: a U-class failure is open; the unsafe set "
                   "must be bounded on all sides first";
        return d;
    }
    if (in.strategies_disagree ||
        (d.three_way_checked && !d.three_way_consistent)) {
        d.verdict = CoverageVerdict::Unresolved;
        d.reason = "unresolved: the strategies disagree beyond their intervals";
        return d;
    }
    if (in.classes.size() < in.expected_classes ||
        d.classes_complete < in.expected_classes) {
        d.verdict = CoverageVerdict::Unsearched;
        d.reason = "class_surface_incomplete: " +
                   std::to_string(d.classes_complete) + " of " +
                   std::to_string(in.expected_classes) +
                   " classes have design+null+control+hash+seeds";
        return d;
    }
    if (!d.capture.defined) {
        d.verdict = CoverageVerdict::Partial;
        d.reason = d.capture.refusal;
        return d;
    }
    if (!(d.capture.unseen_upper95 <= in.prereg.epsilon_cat)) {
        d.verdict = CoverageVerdict::Partial;
        d.reason = "unseen_upper_exceeds_epsilon: unseen upper 95% = " +
                   std::to_string(d.capture.unseen_upper95) +
                   " > epsilon_cat = " + std::to_string(in.prereg.epsilon_cat);
        return d;
    }
    if (!d.good_turing.covered(in.delta_class)) {
        d.verdict = CoverageVerdict::Partial;
        d.reason = "good_turing_not_covered: p_unseen = " +
                   std::to_string(d.good_turing.p_unseen) +
                   " (calibrated=" +
                   (d.good_turing.calibrated ? "true" : "false") + ")";
        return d;
    }
    d.verdict = CoverageVerdict::Searched;
    d.reason = "searched: unseen upper 95% below epsilon_cat with a calibrated "
               "Good-Turing estimate";
    return d;
}

} // namespace cyber::metrology
