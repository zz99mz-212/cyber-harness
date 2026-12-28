#pragma once

/*
 * W19 - Cross-model behavioral isomorphism certification (Plan 31 §7.6,
 * Appendix R W19, lane P31-MODELISO).
 * =====================================================================
 *
 * Cloud models silently change weights, quantization or safety filters and
 * new local GGUF models arrive regularly.  W19 decides whether a candidate
 * (provider, model) may be delegated the same work as a reference model on a
 * task class, and it never certifies from a green assertion:
 *
 *   - ECE over ten equal-width bins must be <= 0.05;
 *   - split-conformal coverage must be >= 0.90;
 *   - a paired-proportion TOST must not reject non-inferiority (p <= 0.05).
 *
 * Any missing measurement is typed absence (`NODATA:uncalibrated`), never a
 * zero dressed up as a pass.  A calibrated candidate that fails a gate is
 * `INFERIOR`.  Only all-three-gates-clear is `ISOMORPHIC_CERTIFIED`.
 *
 * No plane grades its own output: a request whose producer plane equals its
 * judge plane is refused with `RED:PRODUCER_IS_JUDGE` before any statistic is
 * computed.
 *
 * Statistics
 * ----------
 *   ECE            sum_b (n_b / n) * |mean_b(p) - mean_b(y)| over 10 bins.
 *   Conformal      split conformal: the first half of the residuals is the
 *                  calibration set, q_hat is the ceil((n_cal+1)(1-alpha))
 *                  empirical quantile, and coverage is the fraction of the
 *                  held-out half with residual <= q_hat.
 *   Paired TOST    conditional on the discordant count m = b + c, the
 *                  candidate-only count b is Binomial(m, p).  Under
 *                  H0: d = -margin, p = (m - margin*n) / (2m); under
 *                  H0: d = +margin, p = (m + margin*n) / (2m).  The exact
 *                  binomial tails are summed in log space with std::lgamma,
 *                  so the test is exact-conditional ("exact-ish" because the
 *                  conditioning on m is an approximation to the unconditional
 *                  exact test).  TOST p = max(p_lower, p_upper).
 *
 * Determinism: no clocks, no randomness, no I/O.  The receipt SHA-256 covers a
 * canonical field-ordered rendering of the certificate (excluding itself).
 */

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fleet {

/* ------------------------------------------------------------------ */
/* Gate constants                                                      */
/* ------------------------------------------------------------------ */

inline constexpr std::size_t kModelIsoEceBins = 10;
inline constexpr double kModelIsoEceMax = 0.05;
inline constexpr double kModelIsoCoverageMin = 0.90;
inline constexpr double kModelIsoConformalAlpha = 0.10; /* target 0.90 coverage */
inline constexpr double kModelIsoTostMargin = 0.05;
inline constexpr double kModelIsoAlpha = 0.05;
inline constexpr std::size_t kModelIsoMinSamples = 30;

inline constexpr std::string_view kModelIsoProducerPlane = "L4_INFERENCE";
inline constexpr std::string_view kModelIsoJudgePlane = "L5_METROLOGY";

inline constexpr std::string_view kModelIsoCertified = "ISOMORPHIC_CERTIFIED";
inline constexpr std::string_view kModelIsoInferior = "INFERIOR";
inline constexpr std::string_view kModelIsoUncalibrated = "NODATA:uncalibrated";
inline constexpr std::string_view kModelIsoProducerIsJudge = "RED:PRODUCER_IS_JUDGE";

/* ------------------------------------------------------------------ */
/* ECE                                                                 */
/* ------------------------------------------------------------------ */

/* One (predicted probability, observed outcome) pair. */
struct CalibrationSample {
    double predicted_prob = 0.5;
    bool   outcome = false;
};

/* `valid == false` is typed absence; ece is then the worst case 1.0, never a
 * fabricated 0.0.  A valid result has n > 0 and ece in [0, 1]. */
/* Per-bin calibration detail.  Equal-width bins: a probability p falls in
 * bin floor(p * bins), with p == 1.0 folded into the last bin (the last bin is
 * closed on the right).  `gap` is |accuracy - avg_confidence| for the bin. */
struct EceBin {
    std::size_t count = 0;
    double      avg_confidence = 0.0;
    double      accuracy = 0.0;
    double      gap = 0.0;
};

inline constexpr std::size_t kModelIsoEceMaxDetailBins = 64;

struct EceResult {
    bool   valid = false;
    double ece = 1.0;
    std::size_t n = 0;
    std::size_t bins = kModelIsoEceBins;
    /* One entry per bin when bins <= kModelIsoEceMaxDetailBins.  When the
     * requested bin count exceeds the fixed cap, detail_bins is 0: the detail
     * is typed absence, never a truncated table dressed up as complete. */
    EceBin       detail[kModelIsoEceMaxDetailBins]{};
    std::size_t  detail_bins = 0;
};

/* Ten-bin ECE.  Invalid when n == 0, bins == 0, or any probability is
 * non-finite / outside [0, 1]. */
EceResult compute_ece(const CalibrationSample* samples, std::size_t n,
                      std::size_t bins = kModelIsoEceBins) noexcept;
EceResult compute_ece(const std::vector<CalibrationSample>& samples,
                      std::size_t bins = kModelIsoEceBins) noexcept;

/* ------------------------------------------------------------------ */
/* Split-conformal coverage                                            */
/* ------------------------------------------------------------------ */

/* `valid == false` is typed absence (n < 2, non-finite residual, negative
 * residual, or alpha outside (0, 1)).  q_hat and coverage are then 0.0.
 * `calibration_coverage` is the fraction of the calibration residuals that the
 * quantile itself covers; by construction it is >= 1 - alpha (up to the rank
 * clamp at the calibration-set size). */
struct ConformalCoverage {
    bool   valid = false;
    double coverage = 0.0;
    double q_hat = 0.0;
    double alpha = kModelIsoConformalAlpha;
    double nominal_coverage = 1.0 - kModelIsoConformalAlpha;
    double calibration_coverage = 0.0;
    std::size_t n_calibration = 0;
    std::size_t n_test = 0;
};

/* Deterministic split: residuals[0, n/2) calibrate, the rest is held out. */
ConformalCoverage split_conformal_coverage(const double* residuals, std::size_t n,
                                           double alpha = kModelIsoConformalAlpha) noexcept;
ConformalCoverage split_conformal_coverage(const std::vector<double>& residuals,
                                           double alpha = kModelIsoConformalAlpha) noexcept;

/* ------------------------------------------------------------------ */
/* Paired-proportion TOST                                              */
/* ------------------------------------------------------------------ */

/* The 2x2 paired table for candidate vs reference on the same tasks. */
struct PairedCounts {
    uint64_t both_pass = 0;
    uint64_t candidate_only_pass = 0; /* b */
    uint64_t reference_only_pass = 0; /* c */
    uint64_t both_fail = 0;

    uint64_t n() const noexcept {
        return both_pass + candidate_only_pass + reference_only_pass + both_fail;
    }
    uint64_t discordant() const noexcept {
        return candidate_only_pass + reference_only_pass;
    }
};

/* `valid == false` is typed absence (n == 0, non-finite/negative margin, or
 * alpha outside (0, 0.5)).  p_lower/p_upper/p_tost default to 1.0, never 0.0.
 * `non_inferior` is the TOST decision: p_tost <= alpha.
 *
 * `ci_low`/`ci_high` are the two-sided (1 - alpha) McNemar Wald interval for
 * `diff` (asymptotic, reported alongside the exact-conditional p):
 *   diff +/- z_{1-alpha/2} * sqrt((b + c - n*diff^2) / n^2).
 * They are NaN when there is no discordant pair: with zero variance the Wald
 * interval would collapse to the point 0 and claim certainty the data does not
 * support.  A non-inferior TOST is consistent with the CI lying inside
 * (-margin, +margin) up to the exact/Wald approximation gap. */
struct PairedTostResult {
    bool   valid = false;
    bool   non_inferior = false;
    double diff = 0.0;      /* (b - c) / n */
    double margin = 0.0;
    double p_lower = 1.0;   /* H0: d <= -margin */
    double p_upper = 1.0;   /* H0: d >= +margin */
    double p_tost = 1.0;    /* max(p_lower, p_upper) */
    double ci_low = std::numeric_limits<double>::quiet_NaN();
    double ci_high = std::numeric_limits<double>::quiet_NaN();
    uint64_t n = 0;
    uint64_t discordant = 0;
};

PairedTostResult paired_proportion_tost(const PairedCounts& counts,
                                       double margin = kModelIsoTostMargin,
                                       double alpha = kModelIsoAlpha) noexcept;

/* Convenience overload over per-task paired booleans. */
PairedTostResult paired_proportion_tost(const std::vector<bool>& candidate_pass,
                                       const std::vector<bool>& reference_pass,
                                       double margin = kModelIsoTostMargin,
                                       double alpha = kModelIsoAlpha) noexcept;

/* ------------------------------------------------------------------ */
/* Certification                                                       */
/* ------------------------------------------------------------------ */

/* One matched holdout task: both models' pass/fail outcome plus the
 * candidate's own predicted probability of passing (for ECE/conformal). */
struct ModelIsoSample {
    bool   candidate_pass = false;
    bool   reference_pass = false;
    double candidate_predicted_prob = 0.5;
};

struct ModelIsoRequest {
    std::string candidate_provider;
    std::string candidate_model;
    std::string reference_provider;
    std::string reference_model;
    std::string task_class;

    std::string producer_plane = std::string(kModelIsoProducerPlane);
    std::string judge_plane = std::string(kModelIsoJudgePlane);

    std::vector<ModelIsoSample> samples;

    double tost_margin = kModelIsoTostMargin;
    double alpha = kModelIsoAlpha;
    double ece_max = kModelIsoEceMax;
    double coverage_min = kModelIsoCoverageMin;
    std::size_t min_samples = kModelIsoMinSamples;
};

/* The certificate the W19 state machine routes on.  The first block of
 * fields is the Plan 31 Appendix R interface; the measured detail below it
 * exists so a verdict can always be audited from its receipt. */
struct ModelIsoCertificate {
    std::string candidate_provider, candidate_model;
    std::string reference_provider, reference_model;
    std::string task_class;
    double      candidate_pass_rate = 0.0;
    double      reference_pass_rate = 0.0;
    double      ece = 1.0;
    double      conformal_coverage = 0.0;
    bool        non_inferior_tost_ok = false;
    std::string verdict = std::string(kModelIsoUncalibrated);
    std::string receipt_sha256;

    /* Measured detail (never asserted, always derived). */
    std::string producer_plane = std::string(kModelIsoProducerPlane);
    std::string judge_plane = std::string(kModelIsoJudgePlane);
    std::string reason;              /* typed gate that decided the verdict */
    uint64_t    samples = 0;
    uint64_t    discordant = 0;
    uint64_t    ece_samples = 0;
    uint64_t    conformal_calibration = 0;
    uint64_t    conformal_test = 0;
    double      conformal_q_hat = 0.0;
    double      tost_p_value = 1.0;
    double      tost_margin = 0.0;
    double      tost_ci_low = std::numeric_limits<double>::quiet_NaN();
    double      tost_ci_high = std::numeric_limits<double>::quiet_NaN();
    bool        calibrated = false;
    bool        ece_ok = false;
    bool        coverage_ok = false;
};

/* Runs ECE -> conformal -> TOST and returns a typed verdict:
 *
 *   producer == judge                     -> RED:PRODUCER_IS_JUDGE
 *   n < min_samples or invalid statistics -> NODATA:uncalibrated
 *   ece, coverage and TOST all clear       -> ISOMORPHIC_CERTIFIED
 *   otherwise                             -> INFERIOR
 */
ModelIsoCertificate certify_model_isomorphism(const ModelIsoRequest& request);

/* Canonical, locale-independent field rendering (excludes receipt_sha256). */
std::string canonical_model_iso_payload(const ModelIsoCertificate& certificate);

/* SHA-256 of canonical_model_iso_payload(). */
std::string compute_model_iso_receipt_sha256(const ModelIsoCertificate& certificate);

} // namespace cyber::fleet
