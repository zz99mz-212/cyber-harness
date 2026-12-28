#pragma once

#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#ifndef CYBER_GIT_REV_STR
#define CYBER_GIT_REV_STR "dev-local-rev"
#endif

namespace cyber::metrology {

/* 13-Field Canonical Element-Wise Metric Row (Plan 07 §1) */
struct MetricRow {
    std::string metric;
    std::string unit;
    std::string slice;
    double      stat = 0.0;
    uint64_t    n = 0;
    double      ci_lo = 0.0;
    double      ci_hi = 0.0;
    std::string estimator;
    double      null_val = 0.0;
    double      null_est = 0.0;
    double      mde = 0.0;
    std::string verdict;               // e.g. "OK", "NODATA:stale-binary", "NO_PRODUCER", "NODATA:rapl-unprivileged"
    std::string producer_sha256_loc;   // "producer_sha256:path:line"
};

struct EyeCell {
    std::string layer;
    std::string family;
    std::string state; // "LIVE", "NODATA", "NO_PRODUCER"
    MetricRow   row;
};

struct NodataRepairTask {
    std::string task_id;      // "NODATA_REPAIR::<KIND>::<HASH>"
    std::string kind;
    std::string layer;
    std::string family;
    std::string closing_cmd;
};

/* ------------------------------------------------------------------ */
/* Eye calibration, conformal prediction and selective prediction     */
/* ------------------------------------------------------------------ */
/*
 * The Eye produces learned scores.  A score is only a probability of a true
 * finding once it has been calibrated and gated on held-out data; otherwise
 * it stays a ranking score and every probability use is typed NODATA.
 *
 *   - reliability bins / ECE / MCE / Brier (probability of finding | score)
 *   - split conformal prediction sets with a measured coverage vs 1-alpha
 *   - a measured risk-coverage curve and an abstain (NODATA) policy
 *   - a calibration gate: ECE <= threshold on held-out data, else NODATA
 *
 * Every number here is measured from the samples passed in.  Nothing is
 * assumed calibrated because it was fitted.
 */

inline constexpr double kEyeNaN = std::numeric_limits<double>::quiet_NaN();

/* Equal-width reliability bins over [0, 1]. */
inline constexpr uint32_t kEyeCalibrationBins = 15;

/* A score may be used as a probability only when its held-out ECE is at or
 * below this threshold.  0.10 is a documented, deliberately conservative
 * gate: a 10 percentage-point average gap between forecast and observed
 * frequency is already too large to call a probability. */
inline constexpr double kEyeEceGate = 0.10;

/* Selective policy: abstain (typed NODATA) when the confidence in the
 * predicted label, max(p, 1-p), is below this value. */
inline constexpr double kEyeAbstainConfidence = 0.60;

/* Monotone (isotonic) map from a raw Eye score to P(true finding | score),
 * fitted by pool-adjacent-violators on a calibration set.  `upper[i]` is the
 * largest score in block i and `value[i]` is that block's empirical rate;
 * both are ascending.  predict() returns NaN when the map is not fitted. */
struct IsotonicMap {
    bool                valid = false;
    std::vector<double> upper;
    std::vector<double> value;
    double predict(double score) const noexcept;
};

IsotonicMap fit_isotonic(const std::vector<double>& scores,
                         const std::vector<uint8_t>& labels);

struct ReliabilityBin {
    double   lo = 0.0;
    double   hi = 0.0;
    uint64_t n = 0;
    double   mean_prob = 0.0;     // mean predicted probability in the bin
    double   frac_positive = 0.0; // measured frequency of a true finding
    double   gap = 0.0;           // |mean_prob - frac_positive|
};

struct CalibrationReport {
    bool     valid = false;
    uint64_t n = 0;
    uint32_t bins = 0;
    double   ece = kEyeNaN;   // expected calibration error (bin-weighted gap)
    double   mce = kEyeNaN;   // maximum calibration error (largest bin gap)
    double   brier = kEyeNaN; // mean (p - y)^2, lower is better
    double   ece_threshold = kEyeEceGate;
    bool     usable_as_probability = false;
    /* "CALIBRATED", "NODATA:uncalibrated-ranking-score", "NODATA:no-data" or
     * "NODATA:invalid-input". */
    std::string verdict;
    std::vector<ReliabilityBin> table;
};

CalibrationReport evaluate_calibration(const std::vector<double>& probabilities,
                                       const std::vector<uint8_t>& labels,
                                       uint32_t bins = kEyeCalibrationBins,
                                       double ece_threshold = kEyeEceGate);

/* Split-conformal prediction for the binary finding task.  Nonconformity of
 * a labelled point is 1 - p(label), with p(finding) = score.  The calibration
 * quantile uses the finite-sample level ceil((n+1)(1-alpha))/n. */
struct ConformalReport {
    bool     valid = false;
    double   alpha = 0.1;
    double   nominal_coverage = 0.9;
    uint64_t calib_n = 0;
    uint64_t test_n = 0;
    double   empirical_coverage = 0.0;
    double   coverage_gap = 0.0; // empirical - nominal
    double   tolerance = 0.0;    // measured 2-sigma binomial tolerance at test_n
    double   mean_set_size = 0.0;
    uint64_t empty_sets = 0;
    uint64_t singleton_sets = 0;
    uint64_t doubleton_sets = 0;
    /* "COVERED" or a typed NODATA. */
    std::string verdict;
};

ConformalReport evaluate_conformal(const std::vector<double>& cal_scores,
                                   const std::vector<uint8_t>& cal_labels,
                                   const std::vector<double>& test_scores,
                                   const std::vector<uint8_t>& test_labels,
                                   double alpha = 0.1);

struct RiskCoveragePoint {
    double   coverage = 0.0; // fraction of the data kept, highest confidence first
    uint64_t kept = 0;
    double   risk = 0.0;     // measured error rate among the kept
};

struct SelectiveReport {
    bool     valid = false;
    double   abstain_confidence = kEyeAbstainConfidence;
    std::vector<RiskCoveragePoint> curve; // coverage 1.0 down to 1/n
    std::string policy;
};

SelectiveReport risk_coverage_curve(const std::vector<double>& probabilities,
                                    const std::vector<uint8_t>& labels,
                                    uint32_t points = 10,
                                    double abstain_confidence = kEyeAbstainConfidence);

struct SelectiveDecision {
    bool   abstain = true;
    int    label = -1;   // +1 finding, 0 no finding, -1 when abstaining
    double confidence = 0.0;
    std::string verdict; // "FINDING:positive", "FINDING:negative", "NODATA:abstain"
};

SelectiveDecision selective_decision(double probability,
                                     double abstain_confidence = kEyeAbstainConfidence);

class EyeEngine {
public:
    EyeEngine(std::vector<std::string> layers,
              std::vector<std::string> families,
              std::string expected_git_rev = CYBER_GIT_REV_STR);

    bool record_metric(const std::string& layer,
                       const std::string& family,
                       const MetricRow& row,
                       std::string_view collector_git_rev = CYBER_GIT_REV_STR);

    std::vector<NodataRepairTask> mint_nodata_repair_tasks();
    size_t unscheduled_nodata_count() const;
    bool   can_converge() const;

    size_t total_cells() const noexcept { return cells_.size(); }
    const std::vector<EyeCell>& cells() const noexcept { return cells_; }

    /* Fit the score -> P(true finding) map on a calibration set and gate it
     * on a disjoint held-out set.  Returns true only when the held-out ECE is
     * within threshold, i.e. when the score is usable as a probability. */
    bool fit_calibration(const std::vector<double>& cal_scores,
                         const std::vector<uint8_t>& cal_labels,
                         const std::vector<double>& holdout_scores,
                         const std::vector<uint8_t>& holdout_labels,
                         uint32_t bins = kEyeCalibrationBins,
                         double ece_threshold = kEyeEceGate);

    /* Calibrated probability, or NaN when the gate refused the score. */
    double calibrated_probability(double score) const noexcept;

    /* Calibrate then apply the abstain policy. */
    SelectiveDecision decide(double score) const;

    const CalibrationReport& calibration_report() const noexcept { return calibration_; }
    void set_abstain_confidence(double confidence) noexcept { abstain_confidence_ = confidence; }

private:
    std::vector<std::string>      layers_;
    std::vector<std::string>      families_;
    std::string                   expected_git_rev_;
    std::vector<EyeCell>          cells_;
    std::vector<NodataRepairTask> minted_tasks_;
    IsotonicMap                   score_map_;
    CalibrationReport             calibration_;
    double                        abstain_confidence_ = kEyeAbstainConfidence;
};

/* TOST Tuner Dial (Plan 07 §2.1) */

/* What kind of goal the cycle is pursuing. The adoption rule is selected from
 * this kind: a performance goal must IMPROVE the target axis beyond the MDE,
 * while a correctness/feature/refactor/safety goal is adopted on
 * NON-INFERIORITY (no axis regresses beyond its MDE). */
enum class GoalKind : uint8_t {
    Performance = 0,
    Correctness,
    Feature,
    Refactor,
    Safety,
    Count
};

const char* to_string(GoalKind kind) noexcept;

/* Derive the goal kind from the goal/requirement text and, when available,
 * the plan id. Conservative: anything unrecognised is Correctness, because a
 * correctness goal demands non-inferiority without inventing a performance
 * claim, and never relaxes the performance rule for a performance goal. */
GoalKind classify_goal_kind(std::string_view goal_text, std::string_view plan_id);

struct AxisSamples {
    std::string         axis_name;
    std::vector<double> baseline;
    std::vector<double> candidate;
    double              mde = 0.05;
    bool                higher_is_better = true;
    bool                is_target_axis = false;
};

struct AxisTostDetail {
    std::string axis_name;
    double      mean_delta = 0.0;
    double      ci_lo = 0.0;
    double      ci_hi = 0.0;
    double      p_tost = 1.0;
    double      p_holm = 1.0;
    bool        regressed = false;
    bool        moved_beyond_mde = false;
};

struct TostDecision {
    std::string                 verdict; // "ADOPTED", "UNRESOLVED", or "HELD:<axis>"
    double                      alpha_spent = 0.05;
    std::vector<AxisTostDetail> axes;
    /* Appended last. The goal kind this decision was evaluated under and the
     * exact rule that produced the verdict, so a receipt never has to infer
     * which policy ran. */
    GoalKind                    goal_kind = GoalKind::Performance;
    std::string                 rule_applied;
    bool                        non_inferior = false;
};

TostDecision evaluate_tost_dial(const std::vector<AxisSamples>& axes,
                                double info_fraction = 1.0,
                                double alpha = 0.05,
                                uint64_t seed = 0x9E3779B97F4A7C15ULL,
                                uint32_t bootstrap_iters = 10000,
                                bool rollback_verified = true,
                                GoalKind goal_kind = GoalKind::Performance);

double obrien_fleming_alpha(double info_fraction, double total_alpha = 0.05);

/* Exact Clopper-Pearson one-sided upper confidence bound for a pass rate
 * observed as `successes` out of `trials` (e.g. honeypot catches).  This is
 * the shared cyber::stats::cp_upper_bound wired into metrology: for 0/60 at
 * 95 % confidence it is 4.87 %, the false-positive bound used by the fortress
 * suite.  Returns NaN when trials == 0, successes > trials or confidence is
 * outside (0, 1). */
double proportion_upper_bound(uint64_t successes, uint64_t trials,
                              double confidence = 0.95);

/* Plan 06 REQ-16 / CW_HONEYPOT_CONFUSION_BOUND / REQ-MN-11.
 *
 * Exact Clopper-Pearson one-sided upper confidence bound for a binomial
 * proportion and the honeypot false-positive gate derived from it.  For
 * 0 false positives in n clean fixtures the 95 % upper bound is
 *   1 - (1 - confidence)^(1/n)
 * so n=60 gives 4.87 % and a "<1 %" false-positive claim needs n >= 299
 * (the gate requires n >= 300 for margin; a 0/60 result is refused as
 * NODATA:underpowered, never reported as a <1 % pass). */
inline constexpr uint64_t kHoneypotMinCleanFixtures = 300;
inline constexpr double   kHoneypotFpClaimUpper = 0.01;

struct BinomialUpperBound {
    bool     valid = false;
    uint64_t events = 0;
    uint64_t trials = 0;
    double   confidence = 0.95;
    double   point_rate = kEyeNaN;
    double   upper_bound = kEyeNaN;
    std::string verdict; /* "OK" or a typed NODATA:... */
};

BinomialUpperBound evaluate_binomial_upper_bound(uint64_t events, uint64_t trials,
                                                 double confidence = 0.95);

struct HoneypotFpBound {
    bool     valid = false;
    uint64_t false_positives = 0;
    uint64_t clean_n = 0;
    double   confidence = 0.95;
    double   point_rate = kEyeNaN;
    double   upper_bound = kEyeNaN;
    uint64_t required_n = 0;      /* minimum clean n for the claim at this confidence */
    uint64_t min_clean_n = kHoneypotMinCleanFixtures;
    bool     supports_below_1pct = false;
    std::string verdict;          /* "PASS:..." | "NODATA:..." | "RED:..." */
};

HoneypotFpBound evaluate_honeypot_fp_bound(uint64_t false_positives,
                                           uint64_t clean_n,
                                           double confidence = 0.95,
                                           double claim_upper = kHoneypotFpClaimUpper,
                                           uint64_t min_clean_n = kHoneypotMinCleanFixtures);

/* Hardware PMU & Cache Geometry (Plan 07 §2.2) */
struct CacheGeometry {
    uint64_t l1d_bytes = 0;
    uint64_t l2_bytes = 0;
    uint64_t l3_bytes = 0;
    bool     discovered_from_sysfs = false;
};

struct PmuSnapshot {
    CacheGeometry cache;
    std::string   rapl_status;     // "OK" or "NODATA:rapl-unprivileged"
    double        rapl_energy_uj = -1.0;
    double        load1 = 0.0;
    std::string   load_status;     // "QUIET:load1<=8" or "CONTENDED"
    double        rss_mib = 0.0;
};

class HardwarePmu {
public:
    static CacheGeometry discover_cache_geometry();
    static std::string   classify_working_set(uint64_t working_set_bytes,
                                              const CacheGeometry& geom);
    static PmuSnapshot   sample();
};

/* Diff-Scoped Mutator (Plan 07 §3.1) */
struct MutantResult {
    int         mutant_id = 0;
    int         line_number = 0;
    std::string mutation_kind;
    std::string before_line;
    std::string after_line;
    bool        compiled = false;
    bool        killed = false;
    bool        line_covered = false;      // changed line was exercised by the baseline oracle
    bool        suspected_equivalent = false;
    /* Proven by argument, not by "the corpus did not distinguish it": see
     * prove_equivalent() in src/metrology/diff_mutator.cpp. */
    bool        proven_equivalent = false;
    /* "KILLED", "SURVIVED_COVERED", "SUSPECTED_EQUIVALENT", "PROVEN_EQUIVALENT",
     * "UNREACHABLE", "NOT_COMPILED". UNREACHABLE and PROVEN_EQUIVALENT are
     * excluded from the adjusted denominator; SUSPECTED_EQUIVALENT is not. */
    std::string classification;
    /* Typed evidence, e.g. "NODATA:line-not-covered" or
     * "SUSPECTED_EQUIVALENT:no-distinguishing-input:3 tries". */
    std::string evidence;
};

struct MutationGateConfig {
    std::string      source_file;
    std::vector<int> changed_lines; // 1-based line numbers; if empty, mutate all eligible lines
    std::string      work_dir;      // Must be executable (NOT /tmp!)
    std::string      compile_cmd_template; // Uses "{SRC}" and "{BIN}" placeholders
    std::string      test_cmd_template;    // Uses "{BIN}" placeholder
    std::string      producer_plane;
    std::string      judge_plane;
    double           min_kill_rate = 0.85;
    /* Coverage probe: build the baseline with gcov instrumentation, run the
     * test command and read per-line execution counts for the changed lines.
     * All scratch artifacts live under <work_dir>/coverage. When
     * coverage_compile_cmd_template is empty the coverage build is derived from
     * compile_cmd_template by inserting "--coverage" after the compiler token
     * (documented mechanism: gcc -fprofile-arcs -ftest-coverage == --coverage).
     * If coverage cannot be measured nothing is excluded and the report carries
     * "NODATA:coverage-unmeasurable:<reason>". */
    std::string      coverage_compile_cmd_template; // "{SRC}" and "{BIN}"
    std::string      coverage_test_cmd_template;    // "{BIN}"; defaults to test_cmd_template
    bool             measure_coverage = true;
    /* Deterministic corpus for equivalent-mutant suspicion. Each entry is fed
     * to both the baseline and the mutant binary (through "{INPUT}" when the
     * test template has it, otherwise on stdin) and the observable output is
     * compared. A survivor that no corpus entry distinguishes is marked
     * SUSPECTED_EQUIVALENT but is still counted in the adjusted denominator. */
    std::vector<std::string> corpus_inputs;
};

struct MutationGateReport {
    bool                      passed = false;
    std::string               verdict; // "GREEN", "RED:MUTATION_BELOW_85PCT", "RED:SELF_GRADING", "RED:NO_MUTANTS[:no-mutable-lines|:no-compiled-mutants]", "NODATA:no-covered-mutants"
    /* Diff scope accounting: changed lines that exist in the source, and how
     * many of them yielded at least one mutant. A scope with 0 mutable lines is
     * a non-substantive diff, not a verifier failure; the verdict suffix keeps
     * the two indistinguishable-at-a-glance NO_MUTANTS cases apart. */
    int                       scope_lines = 0;
    int                       mutable_lines = 0;
    int                       total_mutants = 0;
    int                       compiled_mutants = 0;
    int                       killed_mutants = 0;
    int                       survived_mutants = 0;
    int                       survived_covered_mutants = 0; // covered survivors (incl. suspected equivalent)
    int                       unreachable_mutants = 0;
    int                       excluded_mutants = 0;
    int                       suspected_equivalent_mutants = 0;
    /* Survivors excluded from the adjusted denominator by a recorded proof of
     * semantic equivalence (e.g. `return false;` -> `return 0;` in a bool
     * function). A suspicion is never enough to exclude one. */
    int                       proven_equivalent_mutants = 0;
    double                    kill_rate = 0.0;          // raw: killed / compiled
    double                    adjusted_kill_rate = 0.0; // killed / (killed + survived_covered)
    std::string               coverage_status;           // "OK" or "NODATA:coverage-unmeasurable:<reason>"
    std::vector<MutantResult> mutants;
};

MutationGateReport run_diff_scoped_mutation_gate(const MutationGateConfig& cfg);

/* Exact one-sided Clopper-Pearson lower bound for an adjusted mutation rate,
 * i.e. `killed` successes among `reachable` viable mutants at `confidence`.
 * It is the p solving P(Bin(reachable, p) >= killed) == 1 - confidence:
 *   killed == 0          -> 0
 *   killed == reachable  -> (1-confidence)^(1/reachable)
 *   otherwise            -> Beta^-1(1-confidence; killed, reachable-killed+1)
 * Degenerate input (reachable <= 0, killed > reachable, bad confidence) is 0.
 * This is the bound a TOST waiver consumes, exposed next to the counts that
 * produced it (defined in src/metrology/diff_mutator.cpp). */
double adjusted_kill_rate_cp_lower_bound(int killed, int reachable, double confidence);

/* The F02 0.85 bar on the adjusted rate. The epsilon only absorbs the binary
 * representation of an exact ratio such as 17/20 == 0.85; 0.849 is refused. */
bool mutation_rate_meets_bar(double adjusted_rate, double min_kill_rate);

} // namespace cyber::metrology
