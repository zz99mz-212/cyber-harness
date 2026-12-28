#include "cyber/model_iso.hpp"

#include "cyber/core.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fleet {
namespace {

constexpr double kNegInf = -std::numeric_limits<double>::infinity();

double clamp01(double v) noexcept {
    if (!(v > 0.0)) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

/* log C(n, k) + k log p + (n-k) log(1-p), with the exact boundary limits. */
double log_binomial_pmf(uint64_t k, uint64_t n, double p) noexcept {
    if (k > n) return kNegInf;
    const double nd = static_cast<double>(n);
    const double kd = static_cast<double>(k);
    if (p <= 0.0) return (k == 0) ? 0.0 : kNegInf;
    if (p >= 1.0) return (k == n) ? 0.0 : kNegInf;
    return std::lgamma(nd + 1.0) - std::lgamma(kd + 1.0) -
           std::lgamma(nd - kd + 1.0) + kd * std::log(p) +
           (nd - kd) * std::log1p(-p);
}

/* P(X <= k) when lower, P(X >= k) when !lower, for X ~ Binomial(n, p).
 * Summed in log space so small tails never underflow to a false zero. */
double binomial_tail(uint64_t k, uint64_t n, double p, bool lower) noexcept {
    if (n == 0) return 1.0;
    if (k > n) k = n;
    const uint64_t lo = lower ? 0 : k;
    const uint64_t hi = lower ? k : n;
    if (lo > hi) return 0.0;

    double max_log = kNegInf;
    for (uint64_t i = lo; i <= hi; ++i) {
        max_log = std::max(max_log, log_binomial_pmf(i, n, p));
    }
    if (max_log == kNegInf) return 0.0;

    double sum = 0.0;
    for (uint64_t i = lo; i <= hi; ++i) {
        sum += std::exp(log_binomial_pmf(i, n, p) - max_log);
    }
    const double result = std::exp(max_log) * sum;
    return std::min(1.0, std::max(0.0, result));
}

/* Fixed-order field rendering.  Shortest round-trip double text via %.17g is
 * locale-independent because the process never installs a locale. */
void append_field(std::string& out, std::string_view name, std::string_view value) {
    out.append(name);
    out.push_back('=');
    out.append(value);
    out.push_back('\n');
}

void append_u64(std::string& out, std::string_view name, uint64_t value) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(value));
    append_field(out, name, buf);
}

void append_bool(std::string& out, std::string_view name, bool value) {
    append_field(out, name, value ? "1" : "0");
}

void append_double(std::string& out, std::string_view name, double value) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", value);
    append_field(out, name, buf);
}

ModelIsoCertificate finalize(ModelIsoCertificate cert) {
    cert.receipt_sha256 = compute_model_iso_receipt_sha256(cert);
    return cert;
}

} // namespace

/* ------------------------------------------------------------------ */
/* ECE                                                                 */
/* ------------------------------------------------------------------ */

EceResult compute_ece(const CalibrationSample* samples, std::size_t n,
                      std::size_t bins) noexcept {
    EceResult result{};
    result.bins = bins;
    if (samples == nullptr || n == 0 || bins == 0) return result;

    for (std::size_t i = 0; i < n; ++i) {
        const double p = samples[i].predicted_prob;
        if (!std::isfinite(p) || p < 0.0 || p > 1.0) return result;
    }

    const double total = static_cast<double>(n);
    const bool want_detail = bins <= kModelIsoEceMaxDetailBins;
    if (want_detail) result.detail_bins = bins;

    double ece = 0.0;
    for (std::size_t b = 0; b < bins; ++b) {
        std::size_t count = 0;
        double sum_p = 0.0;
        double sum_y = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            std::size_t idx =
                static_cast<std::size_t>(samples[i].predicted_prob *
                                         static_cast<double>(bins));
            if (idx >= bins) idx = bins - 1;
            if (idx != b) continue;
            ++count;
            sum_p += samples[i].predicted_prob;
            sum_y += samples[i].outcome ? 1.0 : 0.0;
        }
        if (count == 0) continue;
        const double cd = static_cast<double>(count);
        const double avg_confidence = sum_p / cd;
        const double accuracy = sum_y / cd;
        const double gap = std::abs(accuracy - avg_confidence);
        ece += (cd / total) * gap;
        if (want_detail) {
            result.detail[b] = EceBin{count, avg_confidence, accuracy, gap};
        }
    }

    result.valid = true;
    result.ece = ece;
    result.n = n;
    return result;
}

EceResult compute_ece(const std::vector<CalibrationSample>& samples,
                      std::size_t bins) noexcept {
    return compute_ece(samples.data(), samples.size(), bins);
}

/* ------------------------------------------------------------------ */
/* Split-conformal coverage                                            */
/* ------------------------------------------------------------------ */

ConformalCoverage split_conformal_coverage(const double* residuals, std::size_t n,
                                           double alpha) noexcept {
    ConformalCoverage result{};
    if (residuals == nullptr || n < 2 || !std::isfinite(alpha) || alpha <= 0.0 ||
        alpha >= 1.0) {
        return result;
    }
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(residuals[i]) || residuals[i] < 0.0) return result;
    }

    const std::size_t n_cal = n / 2;
    const std::size_t n_test = n - n_cal;
    if (n_cal == 0 || n_test == 0) return result;

    std::vector<double> calibration(residuals, residuals + n_cal);
    std::sort(calibration.begin(), calibration.end());

    /* ceil((n_cal + 1) * (1 - alpha)), clamped into the calibration set. */
    double rank = std::ceil((static_cast<double>(n_cal) + 1.0) * (1.0 - alpha));
    if (rank < 1.0) rank = 1.0;
    if (rank > static_cast<double>(n_cal)) rank = static_cast<double>(n_cal);
    const std::size_t index = static_cast<std::size_t>(rank) - 1;

    const double q_hat = calibration[index];
    std::size_t covered = 0;
    for (std::size_t i = n_cal; i < n; ++i) {
        if (residuals[i] <= q_hat) ++covered;
    }
    std::size_t calibration_covered = 0;
    for (std::size_t i = 0; i < n_cal; ++i) {
        if (calibration[i] <= q_hat) ++calibration_covered;
    }

    result.valid = true;
    result.q_hat = q_hat;
    result.alpha = alpha;
    result.nominal_coverage = 1.0 - alpha;
    result.calibration_coverage =
        static_cast<double>(calibration_covered) / static_cast<double>(n_cal);
    result.coverage = static_cast<double>(covered) / static_cast<double>(n_test);
    result.n_calibration = n_cal;
    result.n_test = n_test;
    return result;
}

ConformalCoverage split_conformal_coverage(const std::vector<double>& residuals,
                                           double alpha) noexcept {
    return split_conformal_coverage(residuals.data(), residuals.size(), alpha);
}

/* ------------------------------------------------------------------ */
/* Paired-proportion TOST                                              */
/* ------------------------------------------------------------------ */

PairedTostResult paired_proportion_tost(const PairedCounts& counts,
                                       double margin, double alpha) noexcept {
    PairedTostResult result{};
    result.margin = margin;

    const uint64_t n = counts.n();
    if (n == 0 || !std::isfinite(margin) || margin < 0.0 ||
        !(alpha > 0.0 && alpha < 0.5)) {
        return result;
    }

    const uint64_t b = counts.candidate_only_pass;
    const uint64_t c = counts.reference_only_pass;
    const uint64_t m = b + c;

    result.valid = true;
    result.n = n;
    result.discordant = m;
    result.diff = (static_cast<double>(b) - static_cast<double>(c)) /
                  static_cast<double>(n);

    if (m == 0) {
        /* No discordant pair: the difference is unmeasured, never "0 with
         * certainty".  Both one-sided p-values stay at the worst case and the
         * Wald interval is typed absence (NaN). */
        return result;
    }

    const double nd = static_cast<double>(n);
    const double md = static_cast<double>(m);
    const double shift = margin * nd;
    const double p_lower_null = clamp01((md - shift) / (2.0 * md));
    const double p_upper_null = clamp01((md + shift) / (2.0 * md));

    /* H0: d <= -margin  ->  reject for a large b. */
    result.p_lower = binomial_tail(b, m, p_lower_null, false);
    /* H0: d >= +margin  ->  reject for a small b. */
    result.p_upper = binomial_tail(b, m, p_upper_null, true);
    result.p_tost = std::max(result.p_lower, result.p_upper);
    result.non_inferior = result.p_tost <= alpha;

    /* McNemar Wald (1 - alpha) interval for the paired difference. */
    const double bd = static_cast<double>(b);
    const double cd = static_cast<double>(c);
    double variance = (bd + cd - nd * result.diff * result.diff) / (nd * nd);
    if (variance < 0.0) variance = 0.0; /* guard a rounding-sized negative */
    const double se = std::sqrt(variance);
    const double z = cyber::stats::normal_quantile(1.0 - 0.5 * alpha);
    result.ci_low = result.diff - z * se;
    result.ci_high = result.diff + z * se;
    return result;
}

PairedTostResult paired_proportion_tost(const std::vector<bool>& candidate_pass,
                                       const std::vector<bool>& reference_pass,
                                       double margin, double alpha) noexcept {
    PairedCounts counts{};
    const std::size_t n = std::min(candidate_pass.size(), reference_pass.size());
    for (std::size_t i = 0; i < n; ++i) {
        const bool a = candidate_pass[i];
        const bool r = reference_pass[i];
        if (a && r) {
            ++counts.both_pass;
        } else if (a && !r) {
            ++counts.candidate_only_pass;
        } else if (!a && r) {
            ++counts.reference_only_pass;
        } else {
            ++counts.both_fail;
        }
    }
    return paired_proportion_tost(counts, margin, alpha);
}

/* ------------------------------------------------------------------ */
/* Certification                                                       */
/* ------------------------------------------------------------------ */

ModelIsoCertificate certify_model_isomorphism(const ModelIsoRequest& request) {
    ModelIsoCertificate cert{};
    cert.candidate_provider = request.candidate_provider;
    cert.candidate_model = request.candidate_model;
    cert.reference_provider = request.reference_provider;
    cert.reference_model = request.reference_model;
    cert.task_class = request.task_class;
    cert.producer_plane = request.producer_plane;
    cert.judge_plane = request.judge_plane;
    cert.tost_margin = request.tost_margin;

    /* No plane grades its own output. */
    if (cert.producer_plane.empty() || cert.judge_plane.empty() ||
        cert.producer_plane == cert.judge_plane) {
        cert.verdict = std::string(kModelIsoProducerIsJudge);
        cert.reason = "producer-plane-equals-judge-plane";
        return finalize(cert);
    }

    PairedCounts counts{};
    std::vector<CalibrationSample> calibration;
    std::vector<double> residuals;
    const std::size_t n = request.samples.size();
    calibration.reserve(n);
    residuals.reserve(n);

    uint64_t candidate_pass = 0;
    uint64_t reference_pass = 0;
    for (const ModelIsoSample& sample : request.samples) {
        if (sample.candidate_pass && sample.reference_pass) {
            ++counts.both_pass;
        } else if (sample.candidate_pass) {
            ++counts.candidate_only_pass;
        } else if (sample.reference_pass) {
            ++counts.reference_only_pass;
        } else {
            ++counts.both_fail;
        }
        if (sample.candidate_pass) ++candidate_pass;
        if (sample.reference_pass) ++reference_pass;
        calibration.push_back(
            CalibrationSample{sample.candidate_predicted_prob, sample.candidate_pass});
        residuals.push_back(std::abs(sample.candidate_predicted_prob -
                                     (sample.candidate_pass ? 1.0 : 0.0)));
    }

    cert.samples = n;
    cert.discordant = counts.discordant();
    cert.candidate_pass_rate =
        n == 0 ? 0.0 : static_cast<double>(candidate_pass) / static_cast<double>(n);
    cert.reference_pass_rate =
        n == 0 ? 0.0 : static_cast<double>(reference_pass) / static_cast<double>(n);

    const EceResult ece = compute_ece(calibration);
    const ConformalCoverage conformal = split_conformal_coverage(residuals);
    const PairedTostResult tost =
        paired_proportion_tost(counts, request.tost_margin, request.alpha);

    cert.ece = ece.ece;
    cert.ece_samples = ece.n;
    cert.conformal_coverage = conformal.coverage;
    cert.conformal_q_hat = conformal.q_hat;
    cert.conformal_calibration = conformal.n_calibration;
    cert.conformal_test = conformal.n_test;
    cert.non_inferior_tost_ok = tost.non_inferior;
    cert.tost_p_value = tost.p_tost;
    cert.tost_ci_low = tost.ci_low;
    cert.tost_ci_high = tost.ci_high;

    cert.ece_ok = ece.valid && ece.ece <= request.ece_max;
    cert.coverage_ok = conformal.valid && conformal.coverage >= request.coverage_min;
    cert.calibrated = n >= request.min_samples && ece.valid && conformal.valid &&
                      tost.valid;

    if (!cert.calibrated) {
        cert.verdict = std::string(kModelIsoUncalibrated);
        if (n < request.min_samples) {
            cert.reason = "insufficient-samples";
        } else if (!ece.valid) {
            cert.reason = "invalid-ece-input";
        } else if (!conformal.valid) {
            cert.reason = "invalid-conformal-input";
        } else {
            cert.reason = "invalid-tost-input";
        }
        return finalize(cert);
    }

    if (cert.ece_ok && cert.coverage_ok && cert.non_inferior_tost_ok) {
        cert.verdict = std::string(kModelIsoCertified);
        cert.reason = "certified:ece<=max,coverage>=min,tost<=alpha";
    } else {
        cert.verdict = std::string(kModelIsoInferior);
        std::string failed;
        if (!cert.ece_ok) failed.append("ece");
        if (!cert.coverage_ok) failed.append(failed.empty() ? "" : ",").append("coverage");
        if (!cert.non_inferior_tost_ok) {
            failed.append(failed.empty() ? "" : ",").append("tost");
        }
        cert.reason = "gate-failed:" + failed;
    }
    return finalize(cert);
}

/* ------------------------------------------------------------------ */
/* Receipt                                                             */
/* ------------------------------------------------------------------ */

std::string canonical_model_iso_payload(const ModelIsoCertificate& certificate) {
    std::string out;
    out.reserve(768);
    append_field(out, "schema", "cyber.model_iso.certificate.v1");
    append_field(out, "candidate_provider", certificate.candidate_provider);
    append_field(out, "candidate_model", certificate.candidate_model);
    append_field(out, "reference_provider", certificate.reference_provider);
    append_field(out, "reference_model", certificate.reference_model);
    append_field(out, "task_class", certificate.task_class);
    append_double(out, "candidate_pass_rate", certificate.candidate_pass_rate);
    append_double(out, "reference_pass_rate", certificate.reference_pass_rate);
    append_double(out, "ece", certificate.ece);
    append_double(out, "conformal_coverage", certificate.conformal_coverage);
    append_bool(out, "non_inferior_tost_ok", certificate.non_inferior_tost_ok);
    append_field(out, "verdict", certificate.verdict);
    append_field(out, "producer_plane", certificate.producer_plane);
    append_field(out, "judge_plane", certificate.judge_plane);
    append_field(out, "reason", certificate.reason);
    append_u64(out, "samples", certificate.samples);
    append_u64(out, "discordant", certificate.discordant);
    append_u64(out, "ece_samples", certificate.ece_samples);
    append_u64(out, "conformal_calibration", certificate.conformal_calibration);
    append_u64(out, "conformal_test", certificate.conformal_test);
    append_double(out, "conformal_q_hat", certificate.conformal_q_hat);
    append_double(out, "tost_p_value", certificate.tost_p_value);
    append_double(out, "tost_margin", certificate.tost_margin);
    append_double(out, "tost_ci_low", certificate.tost_ci_low);
    append_double(out, "tost_ci_high", certificate.tost_ci_high);
    append_bool(out, "calibrated", certificate.calibrated);
    append_bool(out, "ece_ok", certificate.ece_ok);
    append_bool(out, "coverage_ok", certificate.coverage_ok);
    return out;
}

std::string compute_model_iso_receipt_sha256(const ModelIsoCertificate& certificate) {
    return cyber::core::sha256_hex(canonical_model_iso_payload(certificate));
}

} // namespace cyber::fleet
