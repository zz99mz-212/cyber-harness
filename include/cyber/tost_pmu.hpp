#pragma once

/*
 * Paired TOST gate and PMU measurement context (Plan 30 F04 / REQ-30-16)
 * =====================================================================
 *
 * This header is the F04 gate that sits beside the production
 * `evaluate_tost_dial()` (metrology.hpp): it turns paired benchmark samples
 * into a per-axis PASS / FAIL / NODATA verdict with an exact paired-t
 * confidence interval, a real p-value and a Holm-corrected family decision.
 *
 * Rules, all derived from the samples themselves:
 *   - paired samples only: equal-length, at least `min_pairs` pairs;
 *   - PASS requires the ORIENTED improvement (candidate - baseline, sign
 *     flipped for higher_is_better) to be >= the declared MDE, its paired-t
 *     CI to be strictly clear of 0 (ci_lo > 0), the design to have enough
 *     power to detect the declared MDE, and the Holm-adjusted p-value to be
 *     below alpha;
 *   - a tied arm (improvement < MDE) or a regressed arm is FAIL, never PASS;
 *   - a high-variance arm with too few pairs is NODATA:insufficient-power -
 *     an underpowered test is an absence of evidence, not a pass;
 *   - no measurement at all is NODATA:no-measurement.  There is NO synthetic
 *     fallback (`CW_NO_SYNTHETIC_TOST_FALLBACK`): a gate that cannot measure
 *     reports the typed absence, never a fabricated improvement.
 *
 * Measurement context
 * -------------------
 * `TostMeasurementContext` carries what the host could actually measure.
 * When the PMU is blocked (perf_event_paranoid, PmuScope) the context has
 * source PmuBlocked and NO cycle value: the gate then answers
 * NODATA:pmu-paranoid and leaves `pmu_cycles` disengaged - never a 0 that a
 * caller could mistake for "0 cycles measured".  `probe_tost_measurement_context()`
 * fills the context from the real `cyber::hw::PmuScope` on this host.
 */

#include "cyber/metrology.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace cyber::metrology {

/* Paired TOST needs a real sample size.  12 is the documented K floor used by
 * the pipeline's paired sampler; below it the t interval is too wide to be
 * evidence for any useful MDE. */
inline constexpr std::size_t kTostMinPairs = 12;

inline constexpr double kTostDefaultAlpha = 0.05;

/* What the host could measure for this TOST evaluation. */
struct TostMeasurementContext {
    enum class Source : uint8_t {
        Live = 0,   /* counters / samples are available */
        PmuBlocked, /* perf_event_open refused: typed NODATA, never 0 cycles */
        Unavailable /* no measurement at all */
    };
    Source                  source = Source::Live;
    std::optional<uint64_t> pmu_cycles; /* engaged only with a real reading */
    std::string             pmu_status = "MEASURED:not-sampled";
};

/* One hypothesis (axis) in the paired TOST family. */
struct AxisGateResult {
    std::string axis_name;
    std::size_t pairs = 0;
    /* Oriented improvement: candidate - baseline for higher_is_better,
     * baseline - candidate otherwise.  Positive means the arm improved. */
    double mean_delta = 0.0;
    double se = 0.0;
    double ci_lo = 0.0; /* paired-t CI of the oriented improvement */
    double ci_hi = 0.0;
    double p_tost = 1.0; /* equivalence p: max of the two one-sided tests */
    double p_value = 1.0; /* superiority p for H0: improvement <= 0 */
    double p_holm = 1.0; /* Holm-adjusted p over the whole family */
    /* Design-power receipt of this arm (see tost_power_receipt): the power at
     * the declared MDE and the smallest MDE this n/sigma can detect at the
     * target power. Informational on the axis row; the verdict rule above is
     * unchanged, and an invalid design is typed in power_status. */
    double power_at_mde = 0.0;
    double detectable_mde = 0.0;
    std::string power_status;
    /* "PASS", "FAIL:<reason>" or "NODATA:<reason>". */
    std::string verdict;
};

struct TostGateReport {
    /* "PASS", "FAIL" or the first typed NODATA across the family. */
    std::string                 verdict;
    std::vector<AxisGateResult> axes;
    /* Named cut-wires this evaluation exercised, e.g.
     * CW_NO_SYNTHETIC_TOST_FALLBACK. */
    std::vector<std::string>    cutwire_proofs;
    std::optional<uint64_t>     pmu_cycles; /* typed absence, never a fake 0 */
    std::string                 pmu_status;
};

/* Holm-Bonferroni step-down adjustment.  The input is not modified; the
 * output is aligned with it.  Non-finite or out-of-range inputs become 1.0
 * (they cannot prove anything).  The adjusted value is the running maximum of
 * p_(rank) * (K - rank), capped at 1.0, so a raw p that is significant alone
 * can be rejected once the family is accounted for. */
std::vector<double> holm_adjust(std::vector<double> pvalues);

/* Probe this host with a real PmuScope.  A blocked PMU yields source
 * PmuBlocked with `pmu_status == "NODATA:pmu-paranoid"` and no cycle value. */
TostMeasurementContext probe_tost_measurement_context();

/* Paired TOST gate.  Every arm is one hypothesis in one Holm family.  The
 * verdict is PASS only when every arm passes; a NODATA arm makes the whole
 * family NODATA (fail closed); otherwise it is FAIL. */
TostGateReport evaluate_tost_gate(const std::vector<AxisSamples>& axes,
                                  const TostMeasurementContext& context = {},
                                  double alpha = kTostDefaultAlpha,
                                  std::size_t min_pairs = kTostMinPairs);

/* ------------------------------------------------------------------ */
/* PMU known-count validation (Plan 07 §2.2/§9, CW_PMU_UNVALIDATED)    */
/* ------------------------------------------------------------------ */

/* A counter feeds a roofline claim only when it agrees with a known-count
 * microbenchmark within this relative tolerance. */
inline constexpr double kPmuKnownCountTolerance = 0.02;
/* Known count of the microbenchmark: exactly this many `nop` instructions,
 * expanded by the assembler (.rept), so the retired-instruction delta has an
 * exact expected value plus a tiny fixed measurement overhead. */
inline constexpr std::uint64_t kPmuKnownCountNops = 100000;

/* One validation row.  `measured` is true only when `observed` is a real
 * hardware counter reading; a synthetic expected/observed pair is a check, not
 * a measurement.  `validated` is true only inside the tolerance.
 * `quarantined` is true when a reading disagreed by more than the tolerance:
 * that counter must not feed a roofline claim.  Absence is typed in `status`
 * (NODATA:...), never a fabricated zero that could pass. */
struct PmuValidationResult {
    bool          measured = false;
    bool          validated = false;
    bool          quarantined = false;
    std::uint64_t expected = 0;
    std::uint64_t observed = 0;
    double        relative_error = 0.0;
    /* "OK:pmu-validated", "QUARANTINED:pmu-known-count-mismatch" or
     * "NODATA:pmu-unavailable" / "NODATA:pmu-no-known-count". */
    std::string   status;
    /* CW_PMU_UNVALIDATED: the cut-wire this row answers. */
    std::string   cutwire;
    /* SHA-256 over the row's canonical preimage (counts, tolerance, status). */
    std::string   receipt_sha256;
    /* Typed detail (raw kernel reason, counter name...). Not part of status. */
    std::string   detail;
};

/* Deterministic known-count check: |observed - expected| / expected against
 * `tolerance`.  expected == 0 is NODATA (there is nothing to validate
 * against); a mismatching pair is quarantined, never validated. */
PmuValidationResult validate_pmu_known_count(std::uint64_t expected,
                                             std::uint64_t observed,
                                             double tolerance = kPmuKnownCountTolerance);

/* RAPL package energy probe.  Unreadable (restricted kernel, no
 * /sys/class/powercap, no permission) is NODATA:rapl-unprivileged with
 * `energy_uj < 0` - never a fabricated 0 J. */
struct RaplEnergyProbe {
    bool        readable = false;
    double      energy_uj = -1.0;
    std::string status;
    std::string receipt_sha256;
};
RaplEnergyProbe probe_rapl_energy();

/* Real host probe: reads the PMU instruction counter around the known-count
 * microbenchmark.  A blocked or missing counter returns NODATA:pmu-unavailable
 * (never a 0 measurement); a disagreeing counter returns a quarantined row. */
PmuValidationResult probe_pmu_known_count();

/* One point of a multi-point known-count calibration: `expected` retired
 * instructions (an exact .rept nop count) vs what the counter `observed`. */
struct PmuKnownCountPoint {
    std::uint64_t expected = 0;
    std::uint64_t observed = 0;
};

/* Multi-point calibration of one counter.  Every point goes through
 * validate_pmu_known_count at the same tolerance; the counter is calibrated
 * only when every point validates.  One quarantined point quarantines the
 * whole counter (a counter that is wrong at one scale may not feed a roofline
 * claim at another).  No point at all is NODATA, never a vacuous pass. */
struct PmuCalibrationReport {
    bool        calibrated = false;
    bool        quarantined = false;
    /* True only for probe_pmu_known_count_calibration(): the points came from
     * the hardware instruction counter, not from a synthetic pair. */
    bool        measured = false;
    std::size_t points = 0;
    std::size_t validated_points = 0;
    std::size_t quarantined_points = 0;
    std::size_t nodata_points = 0;
    double      max_relative_error = 0.0;
    /* "OK:pmu-calibrated", "QUARANTINED:pmu-known-count-mismatch",
     * "NODATA:pmu-no-known-count" or "NODATA:pmu-incomplete-known-count". */
    std::string status;
    std::string cutwire; // CW_PMU_UNVALIDATED
    std::string detail;
    std::vector<PmuValidationResult> rows;
    std::string receipt_sha256;
};

PmuCalibrationReport calibrate_pmu_known_counts(
    const std::vector<PmuKnownCountPoint>& points,
    double tolerance = kPmuKnownCountTolerance);

/* Real host 3-point calibration: reads the retired-instruction counter around
 * 50k, 100k and 200k nop blocks.  A blocked/absent counter is typed NODATA
 * with the kernel reason; a counter far off the known counts is quarantined.
 * Never fabricates a measurement when the PMU is unavailable. */
PmuCalibrationReport probe_pmu_known_count_calibration();

/* ------------------------------------------------------------------ */
/* TOST design power receipt (Plan 07 §2.1, CW_TOST_UNPOWERED)        */
/* ------------------------------------------------------------------ */

/* Power/MDE pre-registration for one paired arm: with n pairs and difference
 * sd `sigma`, the smallest MDE detectable at `target_power` (default 0.80) is
 * the shared mde_paired() value, and the power at the declared `mde` is the
 * shifted-central-t approximation inverted from it.  `admissible` is exactly
 * "the declared MDE is at or above the detectable one": a family that cannot
 * reach 0.80 power at its own MDE is NODATA:underpowered and can never adopt.
 * sigma == 0 is the exact degenerate limit (zero observed variance, any
 * positive MDE is detectable), matching the gate's documented degenerate
 * case.  Invalid designs are typed NODATA, never a 0-power pass. */
struct TostPowerReceipt {
    bool        admissible = false;
    std::size_t n = 0;
    double      sigma = 0.0;
    double      mde = 0.0;
    double      alpha = 0.05;
    double      target_power = 0.80;
    double      detectable_mde = 0.0;
    double      power_at_mde = 0.0;
    /* "OK:powered" or "NODATA:underpowered" / "NODATA:invalid-design" /
     * "NODATA:no-mde". */
    std::string status;
    std::string cutwire; // CW_TOST_UNPOWERED
    std::string receipt_sha256;
};

TostPowerReceipt tost_power_receipt(std::size_t n, double sigma, double mde,
                                   double alpha = kTostDefaultAlpha,
                                   double target_power = 0.80);

} // namespace cyber::metrology
