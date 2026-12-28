#pragma once

/* ============================================================================
 * Plan 38 - Empirical validation & independent replication (L5)
 *
 * Typed, fail-closed validation utilities:
 *   - prereg.toml parser / canonical JSON / SHA-256 digest
 *   - 8-property believable validation receipt (producer != judge, matched
 *     baseline, full seed distribution, provenance/REFORMS, separate
 *     surface A/B/C, correction tag, fresh-process persistence)
 *   - deterministic E-V1..E-V16 MODEL-labelled kernel probes with matched
 *     baseline, >=2 seeds, paired statistics and Holm metadata
 *   - 14-canary anti-self-deception battery (CW_38_01..14)
 *   - 5-level proof ladder (RERUN_SAME_BINARY .. MECHANISM_AND_PUBLIC_NEGATIVES)
 *     where promotion requires explicit evidence and defaults to
 *     N0_SCHEMA_ONLY / NODATA:replication-not-collected
 *   - Frontier WAL persistence helpers for validation_runs, canary_results,
 *     and replication_receipts (generic receipt-chain tables)
 *
 * Honesty rules:
 *   - Synthetic/local probes are labelled MODEL and stay at N0_SCHEMA_ONLY;
 *     they are never promoted to external proof.
 *   - Missing properties return NODATA:<specific-reason>; never a soft pass.
 *   - No fabricated fixture hashes: an absent corpus is recorded as
 *     NODATA:fixture-absent.
 * ========================================================================== */

#include "cyber/experiment_receipt.hpp"
#include "cyber/frontier_wal.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::validation {

inline constexpr char kPreregSchema[] = "cyber.prereg.v1";
inline constexpr char kValidationReceiptSchema[] = "cyber.experiment_validation.v1";
inline constexpr char kReplicationReceiptSchema[] = "cyber.replication_receipt.v1";
inline constexpr char kCanarySchema[] = "cyber.canary_result.v1";

/* ----------------------------------------------------------------------------
 * 1. Pre-registration spec (prereg.toml schema in Plan 38 section 5)
 * ------------------------------------------------------------------------- */
struct PreregSpec {
    std::string schema{kPreregSchema};
    std::string experiment_id;
    std::string plan16_id;
    std::string hypothesis;
    std::string primary_metric;
    std::string direction = "higher_is_better"; /* higher_is_better | lower_is_better */
    double      mde = 0.0;
    double      alpha = 0.05;
    double      power = 0.80;
    std::string holm_family;
    uint32_t    n_tasks = 0;
    std::vector<uint64_t> seeds;
    std::string control_id;
    std::string fixture_sha256;
    std::string grader_sha256;
    std::string kill_line;
    std::string retire_cond;
};

struct PreregParse {
    bool        ok = false;
    std::string reason; /* typed RED:/NODATA: reason when !ok */
    PreregSpec  spec;
};

/* Strict line-based TOML subset for the canonical Plan 38 prereg schema.
 * Rejects unknown keys, missing required keys, invalid ranges, and <2 seeds. */
PreregParse parse_prereg_toml(std::string_view text);
PreregParse load_prereg_file(const std::string& path);
std::string prereg_canonical_json(const PreregSpec& spec);
std::string prereg_digest(const PreregSpec& spec);
bool validate_prereg_spec(const PreregSpec& spec, std::string* reason);

/* Built-in Plan 38 template for an experiment id. Fixture digest is
 * "NODATA:fixture-absent" (never fabricated) and grader digest hashes the
 * probe definition; such a template stays MODEL/N0 only. */
PreregSpec default_prereg_spec(std::string_view experiment_id);

/* Deterministic probe-harness identity recorded in ValidationReceipt
 * harness_sha256. Exposed so a fresh CLI process can compare the current
 * producer harness identity against a persisted parent receipt instead of
 * assuming binary equality. */
std::string validation_harness_sha256(std::string_view experiment_id);

/* ----------------------------------------------------------------------------
 * 1b. Pre-registered EV design records (Plan 38 section 2)
 *
 * One sealed record per E-V1..E-V16 carrying the design's sample size,
 * seeds, matched control, Holm family, minimum detectable effect, decision
 * rule and kill line.  Validation is fail-closed:
 *   - absent / unknown design      -> NODATA:ev-design-absent:<id>
 *   - undersized sample            -> RED:ev-design-undersized:<id>
 *   - power below 0.80             -> RED:ev-design-underpowered:<id>
 *   - missing kill line / rule     -> RED:ev-design-kill-line-absent:<id>
 *                                     RED:ev-design-decision-rule-absent:<id>
 *   - fewer than two seeds         -> NODATA:insufficient-seeds
 *   - no sealed eval corpus        -> NODATA:fixture-absent (kept typed,
 *                                     never replaced by a fabricated hash)
 * A design that validates can still only be MODEL/N0 evidence: a design is
 * not a run, and a run is not an external replication.
 * ------------------------------------------------------------------------- */
inline constexpr char kEvDesignSchema[] = "cyber.ev_design.v1";
inline constexpr char kEvDesignAuditSchema[] = "cyber.ev_design_registry_audit.v1";

enum class EvRuleKind : std::uint8_t {
    Absent = 0,
    PairedDeltaCi,          /* ci_lo > 0 and delta >= mde */
    VarianceDecomposition,  /* harness variance > model variance */
    GateCount,              /* all pre-registered gates pass */
    PerClass,               /* every class clears mde; no pooled masking */
    ContaminationAuc,       /* 0 leaks and split-classifier AUC <= 0.65 */
    Portfolio,              /* primary >= mde, time <= 1.3x, ablation >= 0.03 */
    RhoMeasured,            /* verifier correlation measured, never assumed */
    Miscoverage,            /* empirical miscoverage <= delta and savings > 0 */
};

const char* ev_rule_kind_name(EvRuleKind kind) noexcept;
std::optional<EvRuleKind> parse_ev_rule_kind(std::string_view text) noexcept;

struct EvDesign {
    std::string schema{kEvDesignSchema};
    std::string experiment_id;
    std::string plan16_id;
    std::string hypothesis;
    std::string primary_metric;
    std::string direction = "higher_is_better";
    double      mde = 0.05;
    double      alpha = 0.05;
    double      power = 0.80;
    std::string holm_family;
    uint32_t    min_n = 0;      /* Plan 38 section 2 minimum n for this design */
    uint32_t    n_tasks = 0;    /* declared sample size */
    uint32_t    min_seeds = 2;
    std::vector<uint64_t> seeds;
    std::string matched_control;
    EvRuleKind  rule_kind = EvRuleKind::Absent;
    uint32_t    gates_total = 0; /* for GateCount designs */
    std::string decision_rule;
    std::string kill_line;
    std::string retire_cond;
    /* "NODATA:fixture-absent" or a sealed corpus SHA-256. */
    std::string fixture_state;
    std::string design_sha256;
};

struct EvDesignCheck {
    bool        ok = false;
    std::string reason;        /* typed RED:/NODATA: reason when !ok */
    std::string fixture_state; /* always populated (typed or sealed SHA) */
    explicit operator bool() const noexcept { return ok; }
};

/* Deterministic power / sample-size calculation for an EV design.
 *
 * This is the real normal-approximation paired design calculation (MODEL
 * arithmetic, not a live measurement):
 *   required_n = ceil(((z_{1-alpha/2} + z_power) * sigma_delta / mde)^2)
 *   achieved_power = Phi(mde * sqrt(n) / sigma_delta - z_{1-alpha/2})
 * For mde == 0 (zero-tolerance gate-count designs such as E-V10/E-V15) the
 * mean-effect power calculation is not applicable and is typed NODATA:...
 * A deterministic synthetic sigma_delta fixture exercises the arithmetic;
 * it is never presented as corpus variance. */
struct EvPowerCalculation {
    double      alpha = 0.05;
    double      target_power = 0.80;
    double      mde = 0.0;
    double      sigma_delta = 0.0;
    uint32_t    n = 0;
    uint64_t    required_n = 0;
    double      z_critical = 0.0;
    double      z_power = 0.0;
    double      achieved_power = 0.0;
    bool        power_met = false;
    std::string status; /* POWER_OK | RED:... | NODATA:... */
    std::string detail;
};
EvPowerCalculation compute_ev_power(uint32_t n, double mde, double alpha,
                                    double target_power, double sigma_delta);
EvPowerCalculation validate_ev_design_power(const EvDesign& design,
                                            double sigma_delta);

/* Deterministic synthetic fixture used by the EV design audit to exercise
 * the power arithmetic.  It is labelled MODEL and is NOT a corpus variance. */
inline constexpr double kEvPowerFixtureSigmaDelta = 0.03;
inline constexpr char kEvPowerFixtureLabel[] =
    "synthetic-fixture:paired-sd=0.03:MODEL:not-corpus-variance";

/* Canonical Plan 38 design for an experiment id.  Unknown ids return a design
 * whose experiment_id is set but whose fields are absent, so validation fails
 * with NODATA:ev-design-absent:<id> rather than inventing a design. */
EvDesign default_ev_design(std::string_view experiment_id);
/* Adopt a parsed prereg.toml (the persisted fixture form) into a design and
 * check it against the canonical Plan 38 minimums. */
EvDesign ev_design_from_prereg(const PreregSpec& spec);

std::string ev_design_canonical_json(const EvDesign& design);
void seal_ev_design(EvDesign& design);
EvDesignCheck validate_ev_design(const EvDesign& design);
std::string serialize_ev_design_json(const EvDesign& design);
bool verify_ev_design_json(std::string_view json, EvDesign* parsed, std::string* reason);

struct EvDesignAuditEntry {
    std::string experiment_id;
    bool        design_present = false;
    bool        design_valid = false;
    std::string status;        /* VALID | NODATA:... | RED:... */
    std::string prereg_source; /* fixture path@sha256 or typed NODATA */
    std::string fixture_state; /* NODATA:fixture-absent | sealed SHA */
    uint32_t    min_n = 0;
    uint32_t    n_tasks = 0;
    uint32_t    min_seeds = 0;
    std::string rule_kind;
    std::string decision_rule;
    std::string kill_line;
    std::string design_sha256;
    /* Deterministic design-power audit under the labelled synthetic fixture. */
    double      power_fixture_sigma_delta = 0.0;
    uint64_t    required_n = 0;
    double      achieved_power = 0.0;
    bool        power_met = false;
    std::string power_status; /* POWER_OK | RED:... | NODATA:... */
};

struct EvDesignRegistryAudit {
    std::string schema{kEvDesignAuditSchema};
    uint32_t    designs_expected = 16;
    uint32_t    designs_present = 0;
    uint32_t    designs_valid = 0;
    uint32_t    fixtures_absent = 0;
    uint32_t    red = 0;
    /* EV design power/sample-size audit under the deterministic MODEL fixture. */
    std::string power_fixture_label = kEvPowerFixtureLabel;
    double      power_fixture_sigma_delta = kEvPowerFixtureSigmaDelta;
    uint32_t    power_checked = 0;
    uint32_t    power_met_count = 0;
    uint32_t    power_not_applicable = 0;
    uint32_t    power_red = 0;
    /* E-V13 sequential e-value validation serialized as a nested JSON object
     * (deterministic exact-enumeration supermartingale check + seeded
     * null/alternative streams + negative controls). */
    std::string ev13_sequential_validation;
    std::vector<EvDesignAuditEntry> entries;
    std::string audit_sha256;
};

/* Audits every E-V1..E-V16 design.  When prereg_dir names a readable
 * directory each design is adopted from <id>.toml; otherwise the canonical
 * design is audited and prereg_source is NODATA:prereg-fixture-absent.
 * sigma_delta is the labelled synthetic power fixture; tests mutate it to a
 * too-large value as a negative control and expect power_red > 0. */
EvDesignRegistryAudit audit_ev_design_registry(
    const std::string& prereg_dir = {},
    double sigma_delta = kEvPowerFixtureSigmaDelta);
void seal_ev_design_audit(EvDesignRegistryAudit& audit);
std::string serialize_ev_design_audit_json(const EvDesignRegistryAudit& audit);

/* Deterministic E-V13 anytime-valid sequential e-value validation.
 *
 * The fixture is a deterministic Bernoulli stream (MODEL, not a live model):
 *   - exact enumeration of every binary path up to exact_horizon checks E[e_t]
 *     <= 1 under H0 (test-martingale/supermartingale property) and that the
 *     exact Ville false-stop probability <= alpha;
 *   - seeded null streams (5 seeds x n tasks, configurable) give an empirical
 *     miscoverage = false-stop rate with a 95% Clopper-Pearson interval;
 *   - shifted streams measure power and token savings versus a fixed cap;
 *   - a negative control tests a shifted stream against an inflated null
 *     boundary (must not reject), and missing/invalid observations are typed
 *     NODATA (never a pass).
 * The E-V13 decision rule kills when the Clopper-Pearson lower bound exceeds
 * delta or token savings <= 0; it holds only when the upper bound <= delta. */
inline constexpr char kEvSequentialSchema[] = "cyber.plan38.ev_sequential_validation.v1";
struct EvSequentialConfig {
    double   mu0 = 0.5;
    double   alpha = 0.05;
    double   alternative = 0.94;
    double   delta = 0.05;
    uint32_t exact_horizon = 10;
    uint32_t horizon = 100;
    uint32_t null_trials = 500; /* 5 pre-declared seeds x 100 tasks */
    uint32_t alternative_trials = 500;
    uint64_t base_seed = 0x38E1E5ULL;
    bool     test_greater = true;
};
struct EvSequentialValidation {
    std::string schema{kEvSequentialSchema};
    EvSequentialConfig config;
    uint32_t exact_paths = 0;
    double   exact_max_expected_e = 0.0;
    double   exact_expected_e_at_horizon = 0.0;
    double   exact_false_stop_prob = 0.0;
    bool     supermartingale_bound_holds = false;
    bool     ville_bound_holds = false;
    uint32_t null_rejects = 0;
    uint32_t null_trials = 0;
    double   null_stop_rate = 0.0;
    double   null_ci_lo = 0.0;
    double   null_ci_hi = 0.0;
    uint32_t alt_rejects = 0;
    uint32_t alt_trials = 0;
    double   alt_power = 0.0;
    double   alt_mean_stop_time = 0.0;
    uint32_t baseline_tokens = 0;
    uint32_t treatment_tokens = 0;
    double   token_savings = 0.0;
    double   token_savings_alt = 0.0;
    uint32_t negative_control_rejects = 0;
    uint32_t negative_control_trials = 0;
    double   negative_control_reject_rate = 0.0;
    bool     negative_control_ok = false;
    std::string decision_verdict; /* HELD | KILLED | NODATA:... */
    std::string decision_reason;
    bool        ok = false;
    std::string status; /* SEQUENTIAL_EV_VALID | RED:... | NODATA:... */
    std::string detail;
    std::string result_sha256;
};
EvSequentialValidation run_ev13_sequential_evalue_validation(
    const EvSequentialConfig& cfg = {});
void seal_ev_sequential_validation(EvSequentialValidation& result);
std::string serialize_ev_sequential_validation_json(
    const EvSequentialValidation& result);
bool verify_ev_sequential_validation_json(std::string_view json,
                                          EvSequentialValidation* parsed,
                                          std::string* reason);

/* Decision-rule observation.  Every field is optional; a field the rule needs
 * but the run did not measure stays NaN/false and the evaluator returns
 * NODATA:observation-absent:<field> instead of guessing. */
struct EvObservation {
    uint32_t seeds_present = 0;
    uint32_t contamination_leaks = 0;
    double metric_on = experiment::kNoExperimentMeasurement;
    double metric_off = experiment::kNoExperimentMeasurement;
    double metric_delta = experiment::kNoExperimentMeasurement;
    double ci_lo = experiment::kNoExperimentMeasurement;
    double ci_hi = experiment::kNoExperimentMeasurement;
    double harness_variance = experiment::kNoExperimentMeasurement;
    double model_variance = experiment::kNoExperimentMeasurement;
    double miscoverage = experiment::kNoExperimentMeasurement;
    double miscoverage_delta = experiment::kNoExperimentMeasurement;
    double miscoverage_ci_lo = experiment::kNoExperimentMeasurement;
    double miscoverage_ci_hi = experiment::kNoExperimentMeasurement;
    double token_savings = experiment::kNoExperimentMeasurement;
    double auc = experiment::kNoExperimentMeasurement;
    double time_ratio = experiment::kNoExperimentMeasurement;
    double min_ablation_drop = experiment::kNoExperimentMeasurement;
    bool   rho_measured = false;
    bool   pooled_only = false;
    uint32_t gates_passed = 0;
    uint32_t gates_total = 0;
    std::vector<double> per_class_deltas;
};

struct EvDecision {
    bool        ok = false; /* true only for HELD */
    std::string verdict;    /* HELD | KILLED | NODATA:<reason> | RED:<reason> */
    std::string reason;
};

/* Evaluates the pre-registered decision rule.  Contamination is checked
 * before any rule: a leaked run is RED:contaminated-run, never scored. */
EvDecision evaluate_ev_decision(const EvDesign& design, const EvObservation& obs);

/* ----------------------------------------------------------------------------
 * 2. Five-level proof ladder (Plan 38 section 4)
 *
 * The enum lives in experiment_receipt.hpp so the experiment receipt and the
 * replication receipt share one definition and one parser/ranker.
 * ------------------------------------------------------------------------- */
using ProofLevel = experiment::ProofLevel;
using experiment::parse_proof_level;
using experiment::proof_level_name;
using experiment::proof_level_rank;

/* ----------------------------------------------------------------------------
 * 3. Eight-property validation receipt
 * ------------------------------------------------------------------------- */
struct ValidationReceipt {
    std::string schema{kValidationReceiptSchema};
    /* 1. Pre-sealed claim */
    std::string experiment_id;
    std::string prereg_digest;
    int64_t     seal_ts_ns = 0;
    int64_t     run_ts_ns = 0;
    int64_t     grade_ts_ns = 0;
    /* 2. Producer != judge */
    std::string producer_plane;
    std::string judge_plane;
    /* 3. Matched control */
    std::string matched_baseline_id;
    /* 4. Full seed distribution */
    std::vector<uint64_t> seeds;
    uint32_t    seeds_expected = 0;
    uint32_t    seeds_present = 0;
    /* 5. Provenance & REFORMS */
    std::string code_sha256;
    std::string config_sha256;
    std::string model_sha256;
    std::string harness_sha256;
    std::string training_cutoff;
    std::string contamination_probe;
    ProofLevel  proof_level = ProofLevel::SchemaOnly;
    /* 6. Surface honesty (separate fields, nullable when not measured) */
    std::optional<bool> surface_a_accepted;
    std::optional<bool> surface_b_bound;
    std::optional<bool> surface_c_hidden_tests_passed;
    /* 7. Correction honesty */
    std::string correction_tag; /* MODEL | EXTERNALLY_CORRECTED | NONE */
    /* 8. Fresh-process persistence */
    std::string artifact_path;
    bool        fresh_process_verified = false;
    /* Probe result metadata (paired statistics) */
    std::string probe_knob;
    std::string holm_family;
    uint32_t    holm_cells = 1;
    double      metric_on = experiment::kNoExperimentMeasurement;
    double      metric_off = experiment::kNoExperimentMeasurement;
    double      metric_delta = experiment::kNoExperimentMeasurement;
    double      ci_lo = experiment::kNoExperimentMeasurement;
    double      ci_hi = experiment::kNoExperimentMeasurement;
    double      p_value = experiment::kNoExperimentMeasurement;
    double      holm_adjusted_alpha = experiment::kNoExperimentMeasurement;
    std::string verdict;        /* HELD | KILLED | NODATA:<reason> */
    std::string verdict_reason;
    std::string label;          /* MODEL | CANARY | EXTERNAL */
    std::string detail;
    std::string payload_sha256;
    std::string receipt_sha256;
};

struct ValidationCheck {
    bool        ok = false;
    std::string reason; /* RED:... or NODATA:... when !ok */
    explicit operator bool() const noexcept { return ok; }
};

std::string validation_receipt_payload_json(const ValidationReceipt& receipt);
void seal_validation_receipt(ValidationReceipt& receipt);
std::string serialize_validation_receipt_json(const ValidationReceipt& receipt);
ValidationCheck validate_validation_receipt(const ValidationReceipt& receipt);
/* Fresh-process verifier: parses only the persisted JSON, recomputes both
 * hashes, then enforces the 8-property validator. */
ValidationCheck verify_validation_receipt_json(std::string_view json,
                                               ValidationReceipt* parsed = nullptr);
/* Fresh-process file verifier: reads persisted bytes, recomputes hashes and
 * runs the 8-property validator. artifact_sha256 is the digest of the exact
 * bytes read from disk. */
struct ValidationReceiptFileCheck {
    bool              ok = false;
    std::string       reason;
    std::string       artifact_sha256;
    ValidationReceipt receipt;
};
ValidationReceiptFileCheck verify_validation_receipt_file(const std::string& path);

/* ----------------------------------------------------------------------------
 * 4. Deterministic probes E-V1..E-V16
 * ------------------------------------------------------------------------- */
bool experiment_supported(std::string_view experiment_id) noexcept;
std::vector<std::string> supported_experiments();

struct PairedStats {
    double mean_on = experiment::kNoExperimentMeasurement;
    double mean_off = experiment::kNoExperimentMeasurement;
    double mean_delta = experiment::kNoExperimentMeasurement;
    double sd_delta = experiment::kNoExperimentMeasurement;
    double ci_lo = experiment::kNoExperimentMeasurement;
    double ci_hi = experiment::kNoExperimentMeasurement;
    double p_value = experiment::kNoExperimentMeasurement;
};

PairedStats paired_statistics(const std::vector<double>& on,
                              const std::vector<double>& off);
/* Holm-Bonferroni helpers: alpha/cells and adjusted p-values (step-down). */
double holm_adjusted_alpha(double alpha, std::size_t cells);
std::vector<double> holm_adjust_pvalues(const std::vector<double>& p_values);

struct ValidationRunResult {
    bool               ok = false;
    std::string        reason; /* typed reason when !ok */
    ValidationReceipt  receipt;
    std::vector<double> on_by_seed;
    std::vector<double> off_by_seed;
};

/* Runs the deterministic probe for every seed in prereg (or the Plan 38
 * default seeds {101,202,303} when the prereg carries none), computes paired
 * statistics, and builds a sealed receipt. `artifact_path` is recorded as
 * the persistence target; fresh_process_verified is set only when it names a
 * non-NODATA target. The caller must persist and re-verify the artifact. */
ValidationRunResult run_validation_experiment(const std::string& experiment_id,
                                              const PreregSpec& prereg,
                                              const std::string& artifact_path);

/* ----------------------------------------------------------------------------
 * 5. Canary battery CW_38_01..14
 * ------------------------------------------------------------------------- */
struct CanaryResult {
    std::string schema{kCanarySchema};
    std::string canary_id;
    std::string injection;
    std::string expected_token;
    std::string observed_token;
    bool        tripped_as_expected = false;
    std::string detail;
    std::string build_sha256;
    std::string receipt_sha256;
};

std::vector<CanaryResult> run_canary_battery();
bool run_canary(std::string_view canary_id, CanaryResult* out, std::string* err);
std::string serialize_canary_json(const CanaryResult& result);
/* Structural + SHA verification for canary results (persisted or in-memory).
 * tripped_as_expected must agree with observed_token == expected_token. */
ValidationCheck validate_canary_result(const CanaryResult& result);
ValidationCheck verify_canary_result_json(std::string_view json,
                                          CanaryResult* parsed = nullptr);

/* ----------------------------------------------------------------------------
 * 5b. Real production gates invoked by the canary battery
 *
 * Every canary calls the real production gate function on an injected fault
 * AND on a clean/invariant-restored negative control through the same gate.
 * No test-seam switch substitutes a different input for the gate: the canary
 * only trips when the injected input produces the expected rejection token
 * and the clean control is accepted with a distinct non-rejection token.
 * Source-level mutation of every guarded invariant is exercised separately by
 * scripts/verify/run_plan38_canary_mutations.py (private copies, real
 * compile+run, no repo edits).  A canary that trips on the clean control, or
 * that stops tripping when its guarded invariant is mutated, is reported
 * RED/never counted as a bitten canary.
 * ------------------------------------------------------------------------- */
struct ConditionMatchSpec {
    std::vector<uint64_t> treatment_seeds;
    std::vector<uint64_t> control_seeds;
    std::string treatment_model_sha256;
    std::string control_model_sha256;
    std::string treatment_harness_sha256;
    std::string control_harness_sha256;
    uint32_t treatment_budget_tokens = 0;
    uint32_t control_budget_tokens = 0;
};
struct ConditionMatchResult {
    bool        matched = false;
    std::string token; /* MATCHED | RED:... | NODATA:... */
    std::string detail;
};
ConditionMatchResult check_matched_conditions(const ConditionMatchSpec& spec);

struct RunLedgerSpec {
    std::vector<std::string> expected_run_ids;
    std::vector<std::string> recorded_run_ids;
};
struct RunLedgerResult {
    bool        complete = false;
    std::string token; /* OK | RED:deleted-failure | ... */
    std::string detail;
};
RunLedgerResult check_run_ledger_completeness(const RunLedgerSpec& spec);

struct DifferentialKnobPair {
    std::string exp_id;
    std::string knob;
    bool        on_present = false;
    bool        off_present = false;
    double      on_metric = experiment::kNoExperimentMeasurement;
    double      off_metric = experiment::kNoExperimentMeasurement;
    bool        clamped = false;
    double      min_abs_delta = 1e-6;
};
struct DifferentialKnobDecision {
    bool        ok = false;
    std::string verdict; /* MOVED_EXPECTED | RED:dead-knob | NODATA:... */
    std::string reason;
    double      delta = experiment::kNoExperimentMeasurement;
};
DifferentialKnobDecision validate_differential_knob(const DifferentialKnobPair& pair);

struct CanaryGateDecision {
    std::string injection;
    std::string expected_token;
    std::string observed_token;
    bool        tripped = false;
    /* Result of the clean/invariant-restored negative control through the same
     * production gate.  It must be accepted (not equal expected_token). */
    std::string clean_control_token;
    bool        clean_control_passed = false;
    std::string clean_control_detail;
    std::string detail;
};
CanaryGateDecision probe_canary_gate(std::string_view canary_id);

/* ----------------------------------------------------------------------------
 * 5c. Non-tautology proof for every canary
 *
 * A canary is only evidence when it BOTH trips on the injected fault through
 * the real production gate AND the same gate accepts a clean control with a
 * distinct token.  A canary that compares local literals, ignores the clean
 * control, or still returns its expected token with the gate cut is
 * tautological and is reported RED, never counted as a bitten canary.
 * ------------------------------------------------------------------------- */
inline constexpr char kCanaryNonTautologySchema[] = "cyber.canary_nontautology.v2";

struct CanaryNonTautologyProof {
    std::string schema{kCanaryNonTautologySchema};
    std::string canary_id;
    std::string expected_token;
    std::string normal_token;          /* injected fault with production gate */
    std::string clean_control_token;   /* clean input through same gate */
    bool        gate_active_trips = false;
    bool        clean_control_passed = false;
    bool        nontautological = false;
    std::string status; /* NON_TAUTOLOGICAL | RED:canary-tautology:<id> | NODATA:... */
    std::string proof_sha256;
};

CanaryNonTautologyProof prove_canary_nontautology(std::string_view canary_id);
std::vector<CanaryNonTautologyProof> run_canary_nontautology_battery();
std::string serialize_canary_nontautology_json(const CanaryNonTautologyProof& proof);
bool verify_canary_nontautology_json(std::string_view json,
                                    CanaryNonTautologyProof* parsed,
                                    std::string* reason);

/* ----------------------------------------------------------------------------
 * 6. Independent replication ladder
 * ------------------------------------------------------------------------- */
struct ReplicationEvidence {
    std::string parent_run_sha256;
    std::string producer_id;
    std::string replicator_id;
    std::string parent_host_id;
    std::string host_id;
    std::string parent_build_sha256;
    std::string build_sha256;
    std::string parent_judge_sha256;
    std::string judge_sha256;
    bool        fresh_process_verify_pass = false;
    bool        agrees_in_ci = false;
    bool        external_tasks_post_cutoff = false;
    uint32_t    external_task_count = 0;
    bool        mechanism_check_pass = false;
    bool        negative_results_logged = false;
};

struct ReplicationReceipt {
    std::string schema{kReplicationReceiptSchema};
    std::string parent_run_sha256;
    std::string producer_id;
    std::string replicator_id;
    std::string parent_host_id;
    std::string host_id;
    std::string parent_build_sha256;
    std::string build_sha256;
    std::string parent_judge_sha256;
    std::string judge_sha256;
    ProofLevel  requested_level = ProofLevel::SchemaOnly;
    ProofLevel  awarded_level = ProofLevel::SchemaOnly;
    bool        agrees_in_ci = false;
    bool        fresh_process_verify_pass = false;
    bool        external_tasks_post_cutoff = false;
    uint32_t    external_task_count = 0;
    bool        mechanism_check_pass = false;
    bool        negative_results_logged = false;
    std::string status; /* PROMOTED:<level> | NODATA:... | RED:... */
    int64_t     ts_ns = 0;
    std::string replication_sha256;
};

ReplicationReceipt evaluate_replication(const ReplicationEvidence& evidence,
                                        ProofLevel requested = ProofLevel::SchemaOnly,
                                        int64_t ts_ns = 0);
std::string replication_receipt_payload_json(const ReplicationReceipt& receipt);
void seal_replication_receipt(ReplicationReceipt& receipt);
std::string serialize_replication_receipt_json(const ReplicationReceipt& receipt);
bool verify_replication_receipt_json(std::string_view json,
                                     ReplicationReceipt* parsed,
                                     std::string* reason);
/* Writer: atomic-enough deterministic file write (temp + rename in the same
 * directory) so a reader never observes a partial replication receipt. */
bool write_replication_receipt_file(const std::string& path,
                                    const ReplicationReceipt& receipt,
                                    std::string* err = nullptr);

/* ----------------------------------------------------------------------------
 * 7. Frontier WAL persistence helpers (generic receipt-chain tables)
 * ------------------------------------------------------------------------- */
bool persist_prereg_record(storage::FrontierWalStore& wal,
                           const PreregSpec& spec,
                           std::string* out_wal_sha = nullptr,
                           std::string* err = nullptr);
bool persist_validation_receipt(storage::FrontierWalStore& wal,
                                const ValidationReceipt& receipt,
                                std::string* out_wal_sha = nullptr,
                                std::string* err = nullptr);
bool persist_canary_result(storage::FrontierWalStore& wal,
                           const CanaryResult& result,
                           std::string* out_wal_sha = nullptr,
                           std::string* err = nullptr);
bool persist_replication_receipt(storage::FrontierWalStore& wal,
                                 const ReplicationReceipt& receipt,
                                 std::string* out_wal_sha = nullptr,
                                 std::string* err = nullptr);

/* Post-persist verification: replays the table SHA-256 chain, reads rows back
 * from SQLite, re-verifies the persisted payload JSON and matches it to the
 * expected sealed receipt. Returns the row's WAL chain SHA on success. */
bool verify_persisted_validation_receipt(storage::FrontierWalStore& wal,
                                         const ValidationReceipt& receipt,
                                         std::string* out_row_sha = nullptr,
                                         std::string* err = nullptr);
bool verify_persisted_canary_result(storage::FrontierWalStore& wal,
                                    const CanaryResult& result,
                                    std::string* out_row_sha = nullptr,
                                    std::string* err = nullptr);
bool verify_persisted_replication_receipt(storage::FrontierWalStore& wal,
                                          const ReplicationReceipt& receipt,
                                          std::string* out_row_sha = nullptr,
                                          std::string* err = nullptr);

} // namespace cyber::validation
