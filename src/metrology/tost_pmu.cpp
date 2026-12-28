#include "cyber/metrology.hpp"
#include "cyber/core.hpp"
#include "cyber/platform.hpp"
#include "cyber/pmu_feedback.hpp"
#include "cyber/statistics.hpp"
#include "cyber/tost_pmu.hpp"
#include "cyber/tunables.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <numeric>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

namespace cyber::metrology {

namespace {

/* splitmix64 PRNG for deterministic bootstrap resampling */
struct SplitMix64 {
    uint64_t state;
    explicit SplitMix64(uint64_t seed) noexcept : state(seed) {}
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
};

double sample_mean(const std::vector<double>& v) noexcept {
    if (v.empty()) return 0.0;
    double s = 0.0;
    for (double x : v) s += x;
    return s / static_cast<double>(v.size());
}

double sample_var(const std::vector<double>& v, double mean) noexcept {
    if (v.size() < 2) return 0.0;
    double ss = 0.0;
    for (double x : v) {
        double d = x - mean;
        ss += d * d;
    }
    return ss / static_cast<double>(v.size() - 1);
}

uint64_t parse_sysfs_cache_size(const std::string& raw) {
    if (raw.empty()) return 0;
    size_t idx = 0;
    uint64_t val = 0;
    while (idx < raw.size() && std::isdigit(static_cast<unsigned char>(raw[idx]))) {
        val = val * 10 + static_cast<uint64_t>(raw[idx] - '0');
        ++idx;
    }
    if (idx < raw.size()) {
        char suf = raw[idx];
        if (suf == 'K' || suf == 'k') val *= 1024ULL;
        else if (suf == 'M' || suf == 'm') val *= 1024ULL * 1024ULL;
        else if (suf == 'G' || suf == 'g') val *= 1024ULL * 1024ULL * 1024ULL;
    }
    return val;
}

std::string lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool has_token(const std::string& hay, const char* needle) {
    return hay.find(needle) != std::string::npos;
}

/* The caller's MDE when set; otherwise the AxisSamples default scaled by the
 * tost.mde_factor knob (default 1.0, so the effective margin is unchanged). */
double effective_mde(const AxisSamples& ax) {
    constexpr double kAxisDefaultMde = 0.05; /* AxisSamples::mde */
    if (ax.mde != kAxisDefaultMde) return ax.mde;
    const auto   tunable = cyber::tune::harness_tunables().get("tost.mde_factor");
    const double factor  = tunable ? tunable->value : 1.0;
    return kAxisDefaultMde * factor;
}

/* Canonical preimage of one PMU validation row. The receipt binds the counts
 * actually compared, the tolerance and the verdict, so a changed count can
 * never keep an old receipt. */
std::string pmu_validation_preimage(const PmuValidationResult& r, double tolerance) {
    std::string s = "cyber.pmu_validation.v1|";
    s += "expected=" + std::to_string(r.expected) + "|";
    s += "observed=" + std::to_string(r.observed) + "|";
    s += "tolerance=" + std::to_string(std::bit_cast<std::uint64_t>(tolerance)) + "|";
    s += "measured=" + std::to_string(r.measured ? 1 : 0) + "|";
    s += "status=" + r.status;
    return s;
}

void finalize_pmu_validation(PmuValidationResult& r, double tolerance) {
    r.receipt_sha256 = cyber::core::sha256_hex(pmu_validation_preimage(r, tolerance));
}

/* Canonical preimage of a multi-point PMU calibration.  It binds the tolerance,
 * every point's own receipt, the worst relative error and the aggregate status,
 * so a changed counter or verdict can never keep an old calibration receipt. */
std::string pmu_calibration_preimage(const PmuCalibrationReport& r, double tolerance) {
    std::string s = "cyber.pmu_calibration.v1|";
    s += "tolerance_bits=" + std::to_string(std::bit_cast<std::uint64_t>(tolerance)) + "|";
    s += "measured=" + std::to_string(r.measured ? 1 : 0) + "|";
    s += "points=" + std::to_string(r.points) + "|";
    s += "validated=" + std::to_string(r.validated_points) + "|";
    s += "quarantined=" + std::to_string(r.quarantined_points) + "|";
    s += "nodata=" + std::to_string(r.nodata_points) + "|";
    s += "max_rel_bits=" +
         std::to_string(std::bit_cast<std::uint64_t>(r.max_relative_error)) + "|";
    s += "status=" + r.status;
    for (const auto& row : r.rows) s += "|row:" + row.receipt_sha256;
    return s;
}

void finalize_pmu_calibration(PmuCalibrationReport& r, double tolerance) {
    r.receipt_sha256 = cyber::core::sha256_hex(pmu_calibration_preimage(r, tolerance));
}

/* Canonical preimage of a TOST design-power receipt. */
std::string tost_power_preimage(const TostPowerReceipt& r) {
    std::string s = "cyber.tost_power.v1|";
    s += "n=" + std::to_string(r.n) + "|";
    s += "sigma_bits=" + std::to_string(std::bit_cast<std::uint64_t>(r.sigma)) + "|";
    s += "mde_bits=" + std::to_string(std::bit_cast<std::uint64_t>(r.mde)) + "|";
    s += "alpha_bits=" + std::to_string(std::bit_cast<std::uint64_t>(r.alpha)) + "|";
    s += "target_bits=" + std::to_string(std::bit_cast<std::uint64_t>(r.target_power)) + "|";
    s += "detectable_bits=" +
         std::to_string(std::bit_cast<std::uint64_t>(r.detectable_mde)) + "|";
    s += "power_bits=" + std::to_string(std::bit_cast<std::uint64_t>(r.power_at_mde)) + "|";
    s += "admissible=" + std::to_string(r.admissible ? 1 : 0) + "|";
    s += "status=" + r.status;
    return s;
}

} // namespace

const char* to_string(GoalKind kind) noexcept {
    switch (kind) {
        case GoalKind::Performance: return "performance";
        case GoalKind::Correctness: return "correctness";
        case GoalKind::Feature:     return "feature";
        case GoalKind::Refactor:    return "refactor";
        case GoalKind::Safety:      return "safety";
        case GoalKind::Count:       break;
    }
    return "correctness";
}

GoalKind classify_goal_kind(std::string_view goal_text, std::string_view plan_id) {
    const std::string goal = lower_ascii(goal_text);
    const std::string plan = lower_ascii(plan_id);
    const std::string text = goal + " " + plan;

    /* Explicit keyword precedence, documented and conservative:
     *   safety > performance > refactor > feature > correctness.
     * A plan id alone is enough evidence ("PLAN-PERF-07", "PLAN-TOST"); an
     * empty goal and an unrecognised plan id fall through to Correctness. */
    static const char* kSafety[] = {"security", "safety", "safe ", "sanitiz", "overflow",
                                    "bounds", "vulnerab", "cve", "harden", "quarantin",
                                    "fuzz", "undefined behavior", "memory error"};
    for (const char* k : kSafety) {
        if (has_token(text, k)) return GoalKind::Safety;
    }
    static const char* kPerformance[] = {"performance", "perf", "latency", "throughput",
                                         "benchmark", "bench", "faster", "speed", "optimiz",
                                         "tost", "ns/op", "profil"};
    for (const char* k : kPerformance) {
        if (has_token(text, k)) return GoalKind::Performance;
    }
    static const char* kRefactor[] = {"refactor", "cleanup", "clean up", "rename",
                                      "restructur", "no behavior change", "no functional change",
                                      "deduplicat", "simplif"};
    for (const char* k : kRefactor) {
        if (has_token(text, k)) return GoalKind::Refactor;
    }
    static const char* kFeature[] = {"feature", "add support", "support ", "implement",
                                     "new api", "introduce", "extend ", "enable "};
    for (const char* k : kFeature) {
        if (has_token(text, k)) return GoalKind::Feature;
    }
    return GoalKind::Correctness;
}

double obrien_fleming_alpha(double info_fraction, double total_alpha) {
    if (info_fraction <= 0.0) return 0.0;
    if (info_fraction >= 1.0) return total_alpha;
    // Upper-tail normal quantile and CDF from the shared statistics library.
    const double z_alpha = cyber::stats::normal_quantile(1.0 - total_alpha * 0.5);
    const double z_eff = z_alpha / std::sqrt(info_fraction);
    return 2.0 * cyber::stats::normal_cdf(-z_eff);
}

double proportion_upper_bound(uint64_t successes, uint64_t trials,
                              double confidence) {
    // Exact Clopper-Pearson bound; the implementation lives in
    // cyber/statistics.hpp so metrology does not carry a second copy.
    return cyber::stats::cp_upper_bound(successes, trials, confidence);
}

std::vector<double> holm_adjust(std::vector<double> pvalues) {
    const std::size_t k = pvalues.size();
    for (double& p : pvalues) {
        if (!std::isfinite(p) || p < 0.0 || p > 1.0) p = 1.0;
    }
    std::vector<std::size_t> order(k);
    for (std::size_t i = 0; i < k; ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
        if (pvalues[a] != pvalues[b]) return pvalues[a] < pvalues[b];
        return a < b; /* deterministic tie-break */
    });
    std::vector<double> adjusted(k, 1.0);
    double running_max = 0.0;
    for (std::size_t rank = 0; rank < k; ++rank) {
        const std::size_t idx = order[rank];
        const double adj =
            std::min(1.0, pvalues[idx] * static_cast<double>(k - rank));
        running_max = std::max(running_max, adj);
        adjusted[idx] = running_max;
    }
    return adjusted;
}

TostDecision evaluate_tost_dial(const std::vector<AxisSamples>& axes,
                                double info_fraction,
                                double alpha,
                                uint64_t seed,
                                uint32_t bootstrap_iters,
                                bool rollback_verified,
                                GoalKind goal_kind) {
    TostDecision decision;
    decision.goal_kind = goal_kind;
    decision.alpha_spent = obrien_fleming_alpha(info_fraction, alpha);
    decision.axes.reserve(axes.size());

    if (axes.empty()) {
        /* No samples is an absence of evidence, never a neutral pass. */
        decision.verdict = "NODATA:no-measurement";
        decision.rule_applied = "no-synthetic-tost-fallback:no-axes";
        return decision;
    }

    SplitMix64 rng(seed);
    std::vector<double> raw_pvals(axes.size(), 1.0);
    std::vector<double> mdes(axes.size(), 0.0);
    for (size_t i = 0; i < axes.size(); ++i) mdes[i] = effective_mde(axes[i]);

    for (size_t i = 0; i < axes.size(); ++i) {
        const auto& ax = axes[i];
        const double mde = mdes[i];
        AxisTostDetail det;
        det.axis_name = ax.axis_name;

        /* No sample at all on either arm: report the typed absence instead
         * of letting the mean of an empty vector (0.0) become a fabricated
         * "no change" that non-inferiority would adopt. */
        if (ax.baseline.empty() || ax.candidate.empty()) {
            decision.verdict = "NODATA:no-measurement";
            decision.rule_applied =
                "no-synthetic-tost-fallback:" + ax.axis_name + ":empty-samples";
            return decision;
        }

        const double m_base = sample_mean(ax.baseline);
        const double m_cand = sample_mean(ax.candidate);
        det.mean_delta = m_cand - m_base;

        const double v_base = sample_var(ax.baseline, m_base);
        const double v_cand = sample_var(ax.candidate, m_cand);
        const double n_base = std::max<double>(1.0, static_cast<double>(ax.baseline.size()));
        const double n_cand = std::max<double>(1.0, static_cast<double>(ax.candidate.size()));
        const double se = std::sqrt(v_base / n_base + v_cand / n_cand);

        // TOST two one-sided p-values against [-MDE, +MDE].  Equal-length
        // samples are matched observations, so the exact paired t test from
        // cyber::stats is the production path.  Unequal lengths cannot be
        // paired; they keep the two-sample normal approximation, expressed
        // through the same shared normal CDF instead of a local copy.
        const bool paired = ax.baseline.size() == ax.candidate.size() &&
                            ax.baseline.size() >= 2;
        if (paired) {
            const double tost_alpha = (alpha > 0.0 && alpha < 0.5) ? alpha : 0.05;
            const cyber::stats::TostResult tr =
                cyber::stats::tost_paired(ax.baseline.data(), ax.candidate.data(),
                                          ax.baseline.size(), mde, tost_alpha);
            det.p_tost = tr.valid ? std::max(tr.p_lower, tr.p_upper) : 1.0;
        } else if (se > 1e-15) {
            const double t_lower = (det.mean_delta + mde) / se;
            const double t_upper = (mde - det.mean_delta) / se;
            const double p_lower = cyber::stats::normal_cdf(-t_lower);
            const double p_upper = cyber::stats::normal_cdf(-t_upper);
            det.p_tost = std::max(p_lower, p_upper);
        } else {
            // Unpaired degenerate (zero variance): the exact degenerate limit
            // of the one-sided tests, not a heuristic pass.  A null that is
            // strictly violated has p=0, an exact tie p=0.5, otherwise p=1.
            const double lower_t = det.mean_delta + mde;
            const double upper_t = mde - det.mean_delta;
            const double p_lower = lower_t > 0.0 ? 0.0 : (lower_t == 0.0 ? 0.5 : 1.0);
            const double p_upper = upper_t > 0.0 ? 0.0 : (upper_t == 0.0 ? 0.5 : 1.0);
            det.p_tost = std::max(p_lower, p_upper);
        }
        raw_pvals[i] = det.p_tost;

        // splitmix64-seeded bootstrap 95% CI
        const uint32_t B = std::max<uint32_t>(100, bootstrap_iters);
        std::vector<double> boot_deltas;
        boot_deltas.reserve(B);
        const size_t nb = ax.baseline.size();
        const size_t nc = ax.candidate.size();
        if (nb > 0 && nc > 0) {
            for (uint32_t b = 0; b < B; ++b) {
                double sb = 0.0;
                for (size_t j = 0; j < nb; ++j) {
                    sb += ax.baseline[rng.next() % nb];
                }
                double sc = 0.0;
                for (size_t j = 0; j < nc; ++j) {
                    sc += ax.candidate[rng.next() % nc];
                }
                boot_deltas.push_back(sc / static_cast<double>(nc) - sb / static_cast<double>(nb));
            }
            std::sort(boot_deltas.begin(), boot_deltas.end());
            size_t lo_idx = static_cast<size_t>(0.025 * static_cast<double>(B));
            size_t hi_idx = static_cast<size_t>(0.975 * static_cast<double>(B));
            if (hi_idx >= B) hi_idx = B - 1;
            det.ci_lo = boot_deltas[lo_idx];
            det.ci_hi = boot_deltas[hi_idx];
        }

        const double signed_delta = ax.higher_is_better ? det.mean_delta : -det.mean_delta;
        det.moved_beyond_mde = (std::abs(det.mean_delta) >= mde);
        det.regressed = (signed_delta <= -mde);

        decision.axes.push_back(std::move(det));
    }

    // Holm-Bonferroni correction (one shared implementation with the gate).
    const std::vector<double> holm = holm_adjust(raw_pvals);
    for (size_t i = 0; i < axes.size(); ++i) decision.axes[i].p_holm = holm[i];

    /* Non-performance goals (correctness, feature, refactor, safety) are
     * adopted on NON-INFERIORITY, never on an invented performance gain. The
     * rule for every axis: the CI of the improvement (candidate - baseline,
     * oriented by higher_is_better) must lie entirely above -MDE. A point
     * regression beyond the MDE, or a CI whose upper bound is at/below -MDE,
     * is a real regression and refuses. An inconclusive CI is UNRESOLVED. */
    if (goal_kind != GoalKind::Performance) {
        const char* kind_name = to_string(goal_kind);
        for (size_t i = 0; i < axes.size(); ++i) {
            const auto& ax = axes[i];
            const auto& det = decision.axes[i];
            const double improvement = ax.higher_is_better ? det.mean_delta : -det.mean_delta;
            const double imp_ci_lo = ax.higher_is_better ? det.ci_lo : -det.ci_hi;
            const double imp_ci_hi = ax.higher_is_better ? det.ci_hi : -det.ci_lo;
            if (improvement <= -mdes[i] || imp_ci_hi <= -mdes[i]) {
                decision.verdict = "HELD:" + ax.axis_name;
                decision.rule_applied = std::string(kind_name) +
                                        ":regression-beyond-MDE:" + ax.axis_name;
                return decision;
            }
            if (imp_ci_lo <= -mdes[i]) {
                decision.verdict = "UNRESOLVED";
                decision.rule_applied = std::string(kind_name) +
                                        ":non-inferiority-CI-not-clear:" + ax.axis_name;
                return decision;
            }
        }
        decision.non_inferior = true;
        if (rollback_verified) {
            decision.verdict = "ADOPTED";
            decision.rule_applied = std::string(kind_name) +
                                    ":non-inferiority:all-axis-CI>=-MDE+rollback";
        } else {
            decision.verdict = "UNRESOLVED";
            decision.rule_applied = std::string(kind_name) +
                                    ":non-inferiority:rollback-unverified";
        }
        return decision;
    }

    // Performance rule (unchanged): the target must IMPROVE by >= MDE with a
    // CI clear of zero, every other axis must not regress beyond its MDE, and
    // the rollback must be verified.

    // Check for any regressed axis first
    for (size_t i = 0; i < axes.size(); ++i) {
        if (!axes[i].is_target_axis && decision.axes[i].regressed) {
            decision.verdict = "HELD:" + axes[i].axis_name;
            decision.rule_applied = "performance:non-target-regressed-beyond-MDE:" + axes[i].axis_name;
            return decision;
        }
    }

    // Check target axis
    bool found_target = false;
    bool target_improved_beyond_mde = false;
    for (size_t i = 0; i < axes.size(); ++i) {
        if (axes[i].is_target_axis) {
            found_target = true;
            const auto& det = decision.axes[i];
            if (std::abs(det.mean_delta) < mdes[i]) {
                decision.verdict = "UNRESOLVED";
                decision.rule_applied = "performance:target-delta<MDE:" + axes[i].axis_name;
                return decision;
            }
            const double signed_delta = axes[i].higher_is_better ? det.mean_delta : -det.mean_delta;
            const bool ci_clear = axes[i].higher_is_better ? (det.ci_lo > 0.0) : (det.ci_hi < 0.0);
            if (signed_delta >= mdes[i] && ci_clear) {
                target_improved_beyond_mde = true;
            } else if (signed_delta <= -mdes[i]) {
                decision.verdict = "HELD:" + axes[i].axis_name;
                decision.rule_applied = "performance:target-regressed-beyond-MDE:" + axes[i].axis_name;
                return decision;
            } else {
                decision.verdict = "UNRESOLVED";
                decision.rule_applied = "performance:target-CI-not-clear:" + axes[i].axis_name;
                return decision;
            }
        }
    }

    if (!found_target) {
        // Fallback: evaluate first axis as target
        const auto& det = decision.axes[0];
        if (std::abs(det.mean_delta) < mdes[0]) {
            decision.verdict = "UNRESOLVED";
            decision.rule_applied = "performance:target-delta<MDE:" + axes[0].axis_name;
            return decision;
        }
        const double signed_delta = axes[0].higher_is_better ? det.mean_delta : -det.mean_delta;
        const bool ci_clear = axes[0].higher_is_better ? (det.ci_lo > 0.0) : (det.ci_hi < 0.0);
        target_improved_beyond_mde = (signed_delta >= mdes[0] && ci_clear);
    }

    if (target_improved_beyond_mde && rollback_verified) {
        decision.verdict = "ADOPTED";
        decision.rule_applied = "performance:target-improved>=MDE+CI-clear+rollback";
    } else if (!rollback_verified) {
        decision.verdict = "UNRESOLVED";
        decision.rule_applied = "performance:rollback-unverified";
    } else {
        decision.verdict = "UNRESOLVED";
        decision.rule_applied = "performance:target-not-improved";
    }
    return decision;
}

TostMeasurementContext probe_tost_measurement_context() {
    TostMeasurementContext ctx;
    cyber::hw::PmuScope scope;
    const cyber::hw::PmuCounterSnapshot snapshot = scope.read();

    ctx.pmu_cycles = snapshot.cycles;
    if (!snapshot.nodata_reason.empty()) {
        ctx.pmu_status = std::string(snapshot.nodata_reason);
    } else if (snapshot.cycles.has_value()) {
        ctx.pmu_status = "MEASURED:pmu-cycles";
    } else {
        ctx.pmu_status = "NODATA:no-measurement";
    }

    if (!snapshot.cycles.has_value()) {
        ctx.source = snapshot.nodata_reason == cyber::hw::kPmuNoDataParanoid
                         ? TostMeasurementContext::Source::PmuBlocked
                         : TostMeasurementContext::Source::Unavailable;
    }
    return ctx;
}

TostGateReport evaluate_tost_gate(const std::vector<AxisSamples>& axes,
                                  const TostMeasurementContext& context,
                                  double alpha,
                                  std::size_t min_pairs) {
    TostGateReport report;
    report.cutwire_proofs.push_back("CW_NO_SYNTHETIC_TOST_FALLBACK");
    if (!(alpha > 0.0 && alpha < 0.5)) alpha = kTostDefaultAlpha;
    if (min_pairs < 2) min_pairs = 2;

    report.pmu_status = context.pmu_status;
    if (context.source == TostMeasurementContext::Source::PmuBlocked) {
        /* A blocked PMU is a typed absence.  Discard any value the caller may
         * have supplied: a blocked counter is never a 0-cycle measurement. */
        report.pmu_cycles = std::nullopt;
        report.pmu_status = "NODATA:pmu-paranoid";
        report.verdict    = "NODATA:pmu-paranoid";
        return report;
    }
    if (context.source == TostMeasurementContext::Source::Unavailable) {
        report.pmu_cycles = std::nullopt;
        if (report.pmu_status.empty()) report.pmu_status = "NODATA:no-measurement";
        report.verdict = "NODATA:no-measurement";
        return report;
    }
    report.pmu_cycles = context.pmu_cycles;
    if (axes.empty()) {
        report.verdict = "NODATA:no-measurement";
        return report;
    }

    std::vector<double> raw_p;
    raw_p.reserve(axes.size());
    for (const AxisSamples& ax : axes) {
        AxisGateResult r;
        r.axis_name = ax.axis_name.empty() ? std::string("<unnamed>") : ax.axis_name;

        if (ax.baseline.empty() || ax.candidate.empty()) {
            r.verdict = "NODATA:no-measurement";
            raw_p.push_back(1.0);
            report.axes.push_back(std::move(r));
            continue;
        }
        if (ax.baseline.size() != ax.candidate.size()) {
            r.verdict = "NODATA:unpaired-samples";
            raw_p.push_back(1.0);
            report.axes.push_back(std::move(r));
            continue;
        }

        const std::size_t n = ax.baseline.size();
        r.pairs = n;

        const cyber::stats::TostResult tr =
            cyber::stats::tost_paired(ax.baseline.data(), ax.candidate.data(), n,
                                      ax.mde, alpha);
        if (!tr.valid) {
            r.verdict = "NODATA:invalid-samples";
            raw_p.push_back(1.0);
            report.axes.push_back(std::move(r));
            continue;
        }

        /* Paired differences d = baseline - candidate, the same convention as
         * cyber::stats::tost_paired (mean and sd are of d). */
        double mean_d = 0.0;
        double m2     = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            const double d     = ax.baseline[i] - ax.candidate[i];
            const double delta = d - mean_d;
            mean_d += delta / static_cast<double>(i + 1);
            m2 += delta * (d - mean_d);
        }
        const double df = static_cast<double>(n - 1);
        const double sd = std::sqrt(m2 / df);
        const double se = sd / std::sqrt(static_cast<double>(n));

        r.se         = se;
        r.mean_delta = ax.higher_is_better ? -tr.diff : tr.diff;
        r.ci_lo      = ax.higher_is_better ? -tr.ci_hi : tr.ci_lo;
        r.ci_hi      = ax.higher_is_better ? -tr.ci_lo : tr.ci_hi;
        r.p_tost     = std::max(tr.p_lower, tr.p_upper);
        if (se > 0.0) {
            r.p_value = 1.0 - cyber::stats::detail::student_t_cdf(r.mean_delta / se, df);
        } else {
            r.p_value = r.mean_delta > 0.0 ? 0.0 : (r.mean_delta == 0.0 ? 0.5 : 1.0);
        }
        raw_p.push_back(r.p_value);

        const double detectable =
            sd > 0.0 ? cyber::stats::mde_paired(n, sd, alpha, 0.80) : 0.0;
        const bool powered =
            n >= min_pairs &&
            (sd <= 0.0 || (std::isfinite(detectable) && detectable <= ax.mde));
        /* Attach the design-power receipt to the row.  It is informational:
         * the PASS/FAIL rule above is unchanged, but a reader can now see the
         * power at the declared MDE and the smallest detectable MDE, and an
         * invalid design is typed in power_status instead of looking powered.
         */
        const TostPowerReceipt power = tost_power_receipt(n, sd, ax.mde, alpha, 0.80);
        r.power_at_mde = power.power_at_mde;
        r.detectable_mde = power.detectable_mde;
        r.power_status = power.status;

        if (!powered) {
            r.verdict = "NODATA:insufficient-power";
        } else if (r.mean_delta <= -ax.mde) {
            r.verdict = "FAIL:regressed";
        } else if (r.mean_delta < ax.mde) {
            r.verdict = "FAIL:tied";
        } else if (!(r.ci_lo > 0.0)) {
            r.verdict = "FAIL:ci-not-clear";
        } else {
            r.verdict = "PASS"; /* Holm decides after the family is adjusted */
        }
        report.axes.push_back(std::move(r));
    }

    const std::vector<double> adjusted = holm_adjust(raw_p);
    bool               all_pass    = true;
    std::string        first_nodata;
    for (std::size_t i = 0; i < report.axes.size(); ++i) {
        AxisGateResult& r = report.axes[i];
        r.p_holm          = adjusted[i];
        if (r.verdict.rfind("NODATA:", 0) == 0) {
            if (first_nodata.empty()) first_nodata = r.verdict;
            all_pass = false;
        } else if (r.verdict == "PASS" && !(r.p_holm < alpha)) {
            r.verdict = "FAIL:holm-rejected";
            all_pass  = false;
        } else if (r.verdict != "PASS") {
            all_pass = false;
        }
    }

    if (!first_nodata.empty()) {
        report.verdict = first_nodata;
    } else if (all_pass) {
        report.verdict = "PASS";
    } else {
        report.verdict = "FAIL";
    }
    return report;
}

/* Hardware PMU & Cache Geometry Discovery */
CacheGeometry HardwarePmu::discover_cache_geometry() {
    CacheGeometry geom;
    namespace fs = std::filesystem;
    const fs::path base =
        fs::path(cyber::platform::sysfs_root()) / "devices/system/cpu/cpu0/cache";
    const auto read_attr = [](const fs::path& path, std::string& out) {
        std::string err;
        try {
            return cyber::platform::sysfs_text(path.string(), &out, &err);
        } catch (...) {
            return false;
        }
    };
    std::error_code ec;
    if (fs::exists(base, ec) && fs::is_directory(base, ec)) {
        for (int idx = 0; idx < 8; ++idx) {
            fs::path dir = base / ("index" + std::to_string(idx));
            if (!fs::exists(dir, ec)) continue;
            std::string level_text, type_text, size_text;
            if (!read_attr(dir / "level", level_text) ||
                !read_attr(dir / "type", type_text) ||
                !read_attr(dir / "size", size_text)) {
                continue;
            }
            int level = 0;
            std::string type_str, size_str;
            std::istringstream f_level(level_text);
            std::istringstream f_type(type_text);
            std::istringstream f_size(size_text);
            if ((f_level >> level) && (f_type >> type_str) && (f_size >> size_str)) {
                uint64_t bytes = parse_sysfs_cache_size(size_str);
                if (level == 1 && type_str == "Data") {
                    geom.l1d_bytes = bytes;
                    geom.discovered_from_sysfs = true;
                } else if (level == 2) {
                    geom.l2_bytes = bytes;
                    geom.discovered_from_sysfs = true;
                } else if (level == 3) {
                    geom.l3_bytes = bytes;
                    geom.discovered_from_sysfs = true;
                }
            }
        }
    }
    return geom;
}

std::string HardwarePmu::classify_working_set(uint64_t working_set_bytes,
                                              const CacheGeometry& geom) {
    if (geom.l1d_bytes > 0 && working_set_bytes <= geom.l1d_bytes) return "L1D";
    if (geom.l2_bytes > 0 && working_set_bytes <= geom.l2_bytes) return "L2";
    if (geom.l3_bytes > 0 && working_set_bytes <= geom.l3_bytes) return "L3";
    if (working_set_bytes <= 64ULL * 1024ULL * 1024ULL * 1024ULL) return "DRAM";
    return "STORAGE";
}

PmuSnapshot HardwarePmu::sample() {
    PmuSnapshot snap;
    snap.cache = discover_cache_geometry();

    // RAPL energy check — never crash or fabricate 0 J if unreadable.
    // The sysfs root and read go through the platform seam.
    std::string rapl_text;
    std::string rapl_err;
    double uj = -1.0;
    bool rapl_ok = false;
    try {
        rapl_ok = cyber::platform::sysfs_text(
            cyber::platform::sysfs_root() +
                "/class/powercap/intel-rapl/intel-rapl:0/energy_uj",
            &rapl_text, &rapl_err);
    } catch (...) {
        rapl_ok = false;
    }
    if (rapl_ok) {
        std::istringstream rapl(rapl_text);
        rapl_ok = static_cast<bool>(rapl >> uj);
    }
    if (rapl_ok) {
        snap.rapl_status = "OK";
        snap.rapl_energy_uj = uj;
    } else {
        snap.rapl_status = "NODATA:rapl-unprivileged";
        snap.rapl_energy_uj = -1.0;
    }

    // Load average from /proc/loadavg through the platform seam.
    std::string load_text;
    std::string load_err;
    if (cyber::platform::proc_text("/proc/loadavg", &load_text, &load_err)) {
        const char* begin = load_text.c_str();
        char*       end   = nullptr;
        const double l1   = std::strtod(begin, &end);
        if (end != begin) {
            snap.load1 = l1;
        }
    }
    snap.load_status = (snap.load1 <= 8.0) ? "QUIET:load1<=8" : "CONTENDED";
    snap.rss_mib = cyber::core::get_process_rss_mib();
    return snap;
}

/* ------------------------------------------------------------------ */
/* PMU known-count validation (CW_PMU_UNVALIDATED)                     */
/* ------------------------------------------------------------------ */

PmuValidationResult validate_pmu_known_count(std::uint64_t expected,
                                             std::uint64_t observed,
                                             double tolerance) {
    PmuValidationResult r;
    r.cutwire  = "CW_PMU_UNVALIDATED";
    r.expected = expected;
    r.observed = observed;
    if (!(tolerance > 0.0 && tolerance <= 1.0)) tolerance = kPmuKnownCountTolerance;

    if (expected == 0) {
        /* Nothing to validate against: absence, never a vacuous pass. */
        r.status = "NODATA:pmu-no-known-count";
        finalize_pmu_validation(r, tolerance);
        return r;
    }
    const std::uint64_t diff =
        observed > expected ? observed - expected : expected - observed;
    r.relative_error =
        static_cast<double>(diff) / static_cast<double>(expected);
    if (r.relative_error <= tolerance) {
        r.validated = true;
        r.status    = "OK:pmu-validated";
    } else {
        /* A counter that disagrees by more than the tolerance is quarantined:
         * it can never feed a roofline claim. */
        r.quarantined = true;
        r.status      = "QUARANTINED:pmu-known-count-mismatch";
    }
    finalize_pmu_validation(r, tolerance);
    return r;
}

RaplEnergyProbe probe_rapl_energy() {
    RaplEnergyProbe r;
    std::string     text;
    std::string     err;
    bool            ok = false;
    try {
        ok = cyber::platform::sysfs_text(
            cyber::platform::sysfs_root() +
                "/class/powercap/intel-rapl/intel-rapl:0/energy_uj",
            &text, &err);
    } catch (...) {
        ok = false;
    }
    double uj = -1.0;
    if (ok) {
        std::istringstream in(text);
        if (!(in >> uj) || uj < 0.0) ok = false;
    }
    if (ok) {
        r.readable  = true;
        r.energy_uj = uj;
        r.status    = "OK";
    } else {
        r.readable  = false;
        r.energy_uj = -1.0; /* typed absence: never a fabricated 0 J */
        r.status    = "NODATA:rapl-unprivileged";
    }
    r.receipt_sha256 = cyber::core::sha256_hex(
        "cyber.rapl_probe.v1|readable=" + std::to_string(r.readable ? 1 : 0) +
        "|energy_uj_bits=" + std::to_string(std::bit_cast<std::uint64_t>(r.energy_uj)) +
        "|status=" + r.status);
    return r;
}

PmuValidationResult probe_pmu_known_count() {
    PmuValidationResult absent;
    absent.cutwire = "CW_PMU_UNVALIDATED";

    cyber::hw::PmuScope scope;
    const cyber::hw::PmuCounterSnapshot before = scope.read();
    if (!before.instructions.has_value()) {
        /* A refused counter is a typed absence, never a 0 measurement. */
        absent.status = "NODATA:pmu-unavailable";
        absent.detail = before.nodata_reason.empty()
                            ? std::string("instructions-counter-absent")
                            : std::string(before.nodata_reason);
        finalize_pmu_validation(absent, kPmuKnownCountTolerance);
        return absent;
    }

    /* Exactly kPmuKnownCountNops nop instructions: the assembler expands the
     * repeat, so the retired-instruction delta has an exact expected value
     * (plus a tiny fixed measurement overhead). */
    static_assert(kPmuKnownCountNops == 100000,
                  "the .rept count in probe_pmu_known_count must match kPmuKnownCountNops");
    asm volatile(".rept 100000\n\tnop\n\t.endr" ::: "memory");

    const cyber::hw::PmuCounterSnapshot after = scope.read();
    if (!after.instructions.has_value() || *after.instructions < *before.instructions) {
        absent.status = "NODATA:pmu-unavailable";
        absent.detail = "instructions-counter-unreadable-after-known-count";
        finalize_pmu_validation(absent, kPmuKnownCountTolerance);
        return absent;
    }

    PmuValidationResult measured = validate_pmu_known_count(
        kPmuKnownCountNops, *after.instructions - *before.instructions);
    measured.measured = true; /* observed is a real counter delta */
    finalize_pmu_validation(measured, kPmuKnownCountTolerance);
    return measured;
}

PmuCalibrationReport calibrate_pmu_known_counts(
    const std::vector<PmuKnownCountPoint>& points, double tolerance) {
    PmuCalibrationReport r;
    r.cutwire = "CW_PMU_UNVALIDATED";
    if (!(tolerance > 0.0 && tolerance <= 1.0)) tolerance = kPmuKnownCountTolerance;

    r.points = points.size();
    for (const PmuKnownCountPoint& p : points) {
        PmuValidationResult row = validate_pmu_known_count(p.expected, p.observed, tolerance);
        r.max_relative_error = std::max(r.max_relative_error, row.relative_error);
        if (row.validated) {
            ++r.validated_points;
        } else if (row.quarantined) {
            ++r.quarantined_points;
        } else {
            ++r.nodata_points;
        }
        r.rows.push_back(std::move(row));
    }

    if (r.points == 0 || r.nodata_points == r.points) {
        /* Nothing was compared: absence, never a vacuous calibration. */
        r.status = "NODATA:pmu-no-known-count";
    } else if (r.quarantined_points > 0) {
        r.quarantined = true;
        r.status = "QUARANTINED:pmu-known-count-mismatch";
    } else if (r.nodata_points > 0) {
        r.status = "NODATA:pmu-incomplete-known-count";
    } else {
        r.calibrated = true;
        r.status = "OK:pmu-calibrated";
    }
    finalize_pmu_calibration(r, tolerance);
    return r;
}

PmuCalibrationReport probe_pmu_known_count_calibration() {
    /* Three .rept blocks give three independent scales of the same counter.
     * The constants below are the C++ mirror of the assembler literals; a
     * drift is caught by these static_asserts, exactly like the single-point
     * probe above. */
    constexpr std::uint64_t kCalNops1 = 50000;
    constexpr std::uint64_t kCalNops2 = 100000;
    constexpr std::uint64_t kCalNops3 = 200000;
    static_assert(kCalNops1 == 50000 && kCalNops2 == 100000 && kCalNops3 == 200000,
                  "the .rept counts in probe_pmu_known_count_calibration must match the "
                  "expected values of the calibration points");

    PmuCalibrationReport absent;
    absent.cutwire = "CW_PMU_UNVALIDATED";

    cyber::hw::PmuScope scope;
    const cyber::hw::PmuCounterSnapshot before = scope.read();
    if (!before.instructions.has_value()) {
        absent.status = "NODATA:pmu-unavailable";
        absent.detail = before.nodata_reason.empty()
                            ? std::string("instructions-counter-absent")
                            : std::string(before.nodata_reason);
        finalize_pmu_calibration(absent, kPmuKnownCountTolerance);
        return absent;
    }

    std::uint64_t previous = *before.instructions;
    std::uint64_t deltas[3] = {0, 0, 0};
    const char*   fail_detail = nullptr;
    auto measure = [&](int index) -> bool {
        const cyber::hw::PmuCounterSnapshot now = scope.read();
        if (!now.instructions.has_value() || *now.instructions < previous) return false;
        deltas[index] = *now.instructions - previous;
        previous = *now.instructions;
        return true;
    };

    asm volatile(".rept 50000\n\tnop\n\t.endr" ::: "memory");
    if (!measure(0)) fail_detail = "instructions-counter-unreadable-after-50000";
    if (fail_detail == nullptr) {
        asm volatile(".rept 100000\n\tnop\n\t.endr" ::: "memory");
        if (!measure(1)) fail_detail = "instructions-counter-unreadable-after-100000";
    }
    if (fail_detail == nullptr) {
        asm volatile(".rept 200000\n\tnop\n\t.endr" ::: "memory");
        if (!measure(2)) fail_detail = "instructions-counter-unreadable-after-200000";
    }
    if (fail_detail != nullptr) {
        absent.status = "NODATA:pmu-unavailable";
        absent.detail = fail_detail;
        finalize_pmu_calibration(absent, kPmuKnownCountTolerance);
        return absent;
    }

    PmuCalibrationReport r = calibrate_pmu_known_counts(
        {{kCalNops1, deltas[0]}, {kCalNops2, deltas[1]}, {kCalNops3, deltas[2]}});
    r.measured = true; /* every observed delta is a real counter reading */
    r.detail = "hardware-retired-instruction-deltas";
    finalize_pmu_calibration(r, kPmuKnownCountTolerance);
    return r;
}

TostPowerReceipt tost_power_receipt(std::size_t n, double sigma, double mde,
                                   double alpha, double target_power) {
    TostPowerReceipt r;
    r.n = n;
    r.sigma = sigma;
    r.mde = mde;
    r.alpha = alpha;
    r.target_power = target_power;
    r.cutwire = "CW_TOST_UNPOWERED";

    auto finish = [&r]() {
        r.receipt_sha256 = cyber::core::sha256_hex(tost_power_preimage(r));
        return r;
    };

    if (n < 2 || !std::isfinite(sigma) || sigma < 0.0 || !std::isfinite(mde) || mde <= 0.0 ||
        !(alpha > 0.0 && alpha < 0.5) || !(target_power > 0.0 && target_power < 1.0)) {
        r.status = "NODATA:invalid-design";
        return finish();
    }
    if (sigma == 0.0) {
        /* Exact degenerate limit: zero observed variance means the paired t
         * statistic is unbounded, so every positive MDE is detectable. This
         * mirrors the gate's documented degenerate case; it is not a claim
         * that a finite sample measured infinite precision. */
        r.detectable_mde = 0.0;
        r.power_at_mde = 1.0;
        r.admissible = true;
        r.status = "OK:powered";
        return finish();
    }

    r.detectable_mde = cyber::stats::mde_paired(n, sigma, alpha, target_power);
    if (!std::isfinite(r.detectable_mde)) {
        r.status = "NODATA:no-mde";
        return finish();
    }
    /* Invert the same shifted-central-t approximation mde_paired documents:
     *   MDE = (t_{1-alpha/2} + t_{power}) * sigma / sqrt(n)
     * so power(mde) = T_df(mde * sqrt(n) / sigma - t_{1-alpha/2}).
     */
    const double df = static_cast<double>(n - 1);
    const double t_alpha = cyber::stats::detail::student_t_quantile(1.0 - alpha * 0.5, df);
    const double ncp = mde * std::sqrt(static_cast<double>(n)) / sigma - t_alpha;
    r.power_at_mde = cyber::stats::detail::student_t_cdf(ncp, df);
    if (!std::isfinite(r.power_at_mde)) {
        r.power_at_mde = 0.0;
        r.status = "NODATA:no-power";
        return finish();
    }
    r.power_at_mde = std::clamp(r.power_at_mde, 0.0, 1.0);
    r.admissible = mde + 1e-12 >= r.detectable_mde;
    r.status = r.admissible ? "OK:powered" : "NODATA:underpowered";
    return finish();
}

} // namespace cyber::metrology
