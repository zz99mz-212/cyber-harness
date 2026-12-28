#pragma once

/* ============================================================================
 * Pre-Registered R&D Experiment & Sequential e-Value Campaign Orchestrator.
 *
 * Pure CPU, deterministic, zero-I/O statistical gatekeeper for paired ON/OFF
 * ablation campaigns:
 *   - Pre-registered hypothesis thresholds (min lift, per-family kill line,
 *     minimum trial count, sequential e-value wealth threshold, truncation cap)
 *   - Strict fail-closed receipt validation (64 lowercase hex SHA-256)
 *   - Exact Wilson 95% score confidence intervals
 *   - Anytime-valid multiplicative betting / likelihood-ratio e-value over
 *     paired discordant outcomes (arXiv:2510.06478), computed in log-space
 *   - Per-family regression veto preventing Simpson's-paradox promotion
 *   - Actionable failure cluster diagnosis and deterministic JSON serialization
 * ========================================================================== */

#include "cyber/tournament.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::rd {

enum class CampaignVerdict : uint8_t {
    NODATA_UNMEASURED = 0,
    HOLD_NEED_DATA,
    PROMOTE,
    KILL_AND_RETIRE,
    /* Fail-closed: the pre-registered design itself is incomplete (for example
     * no matched control arm), so no evidential verdict may be issued. */
    INVALID_DESIGN
};

const char* campaign_verdict_name(CampaignVerdict v) noexcept;

struct PreRegisteredHypothesis {
    std::string id;
    std::string knob_name;
    std::string matched_control;
    double      min_lift_pp       = 2.0;
    double      kill_line_pp      = -5.0;  /* per-family regression veto */
    uint32_t    min_trials        = 20;
    double      alpha_e_threshold = 10.0;  /* arXiv:2510.06478 e-value wealth threshold */
    uint32_t    max_truncated     = 0;
};

struct TrialObservation {
    std::string family;
    std::string task_id;
    bool        on_pass        = false;
    bool        off_pass       = false;
    double      latency_on_ms  = 0.0;
    double      latency_off_ms = 0.0;
    bool        truncated      = false;
    std::string receipt_sha256;            /* must be 64 lowercase hex chars */
};

struct WilsonInterval {
    double rate = 0.0;
    double lo   = 0.0;
    double hi   = 0.0;
};

struct FamilySummary {
    std::string family;
    uint32_t    n                         = 0;
    uint32_t    on_pass                   = 0;
    uint32_t    off_pass                  = 0;
    double      delta_pp                  = 0.0;
    double      mean_lat_on_ms            = 0.0;
    double      mean_lat_off_ms           = 0.0;
    bool        regressed_below_kill_line = false;
};

struct CampaignReport {
    std::string                hypothesis_id;
    /* Echo of the pre-registered matched control arm (empty if not registered). */
    std::string                matched_control;
    bool                       matched_control_valid = false;
    CampaignVerdict            verdict             = CampaignVerdict::NODATA_UNMEASURED;
    std::string                reason;
    uint32_t                   n_trials            = 0;
    uint32_t                   n_truncated         = 0;
    uint32_t                   n_invalid_sha       = 0;
    double                     on_rate             = 0.0;
    double                     off_rate            = 0.0;
    double                     lift_pp             = 0.0;
    WilsonInterval             wilson_on{};
    WilsonInterval             wilson_off{};
    uint32_t                   discordant_wins     = 0;  /* on=1, off=0 */
    uint32_t                   discordant_losses   = 0;  /* on=0, off=1 */
    double                     sequential_e_value  = 1.0;
    bool                       e_value_passed      = false;
    double                     min_family_delta_pp = 0.0;
    std::string                worst_family;
    std::vector<std::string>   vetoed_families;
    std::vector<FamilySummary> families;
};

struct FailureCluster {
    std::string family;
    uint32_t    n_trials       = 0;
    uint32_t    n_on_fails     = 0;
    uint32_t    n_regressions  = 0;
    double      headroom_pp    = 0.0;
    double      priority_score = 0.0;
    std::string recommended_action;
    double      kill_line_pp   = -5.0;
};

WilsonInterval wilson_ci_95(uint32_t k, uint32_t n) noexcept;

double compute_paired_sequential_e_value(
    const std::vector<TrialObservation>& trials,
    double p1_alt = 0.72) noexcept;

CampaignReport evaluate_campaign(
    const PreRegisteredHypothesis&       hyp,
    const std::vector<TrialObservation>& trials);

std::vector<FailureCluster> diagnose_failure_clusters(
    const std::vector<TrialObservation>& trials);

std::string serialize_campaign_report_json(const CampaignReport& r);

/* ============================================================================
 * Plan 29 cut-wire controls (CW_A29_*).
 *
 * Each function is a pure, deterministic judge of one honesty control from the
 * discovery loop (plans/plans/29-DISCOVERY-LOOP-AND-AUTONOMOUS-RND.md §6).
 * A control is proven two-sided: an injected violation yields the declared
 * RED/NoData token, and the clean input is accepted.
 *
 * Verdict semantics:
 *   Accept - the invariant holds (the clean positive control).
 *   NoData - a typed absence/refusal that is the DECLARED correct outcome for
 *            a negative input; `reason` is "NODATA:<reason>".
 *   Red    - the invariant was violated (the canary fails); `reason` is
 *            "RED:<reason>".
 *
 * The names mirror cyber::DiscoveryCutwire (meta_orchestrator.hpp); this enum
 * is local so the R&D loop unit does not depend on the Conductor header.
 * ========================================================================== */
enum class Plan29Cutwire : uint8_t {
    UnanchoredGoal = 0,
    UngroundedDiagnosis,
    UnanchoredHypothesis,
    PrototypeLeak,
    SelfJudged,
    TastePromotes,
    UnearnedWinner,
    ReceiptWithoutJudge,
    OrphanRevision,
    MemoryTamper,
    RetrievalNondeterministic,
    ProjectMemoryBleed,
    Count,
};

const char* plan29_cutwire_name(Plan29Cutwire cutwire) noexcept;

enum class CutwireVerdict : uint8_t { Accept = 0, NoData, Red };

const char* cutwire_verdict_name(CutwireVerdict v) noexcept;

struct CutwireResult {
    Plan29Cutwire  cutwire = Plan29Cutwire::Count;
    CutwireVerdict verdict = CutwireVerdict::NoData;
    std::string    reason;

    bool accepted() const noexcept { return verdict == CutwireVerdict::Accept; }
    bool nodata() const noexcept { return verdict == CutwireVerdict::NoData; }
    bool red() const noexcept { return verdict == CutwireVerdict::Red; }
};

/* D1: a goal with no target and/or no success criterion must be refused or
 * audited, never dispatched. */
CutwireResult check_goal_anchor(bool has_target, bool has_success_criterion, bool dispatched);

/* D2: no decisive ratio => Unknown/NoData with a reason, never a guessed
 * class. Emitting a class without a decisive ratio is RED. */
CutwireResult check_diagnosis_grounding(bool decisive_ratio, bool class_emitted);

/* D3: a candidate with no acceptance test is NODATA:no-acceptance-test; a
 * candidate with a test but no seed is NODATA:no-anchor. */
CutwireResult check_hypothesis_anchor(bool has_seed, bool has_acceptance_test);

/* D4: prototypes must run in isolated forks and never observe a sibling's
 * mutation. */
struct PrototypeObservation {
    std::string prototype_id;
    bool ran_in_isolated_fork = true;
    bool observed_sibling_mutation = false;
};

CutwireResult check_prototype_isolation(const std::vector<PrototypeObservation>& prototypes);

/* D5: the producer plane may never judge its own artifact. */
CutwireResult check_judge_independence(std::string_view producer_plane,
                                       std::string_view judge_plane);

/* D6: a positive taste score with no measured result may rank, but never
 * promote a winner or seal. */
CutwireResult check_taste_boundary(double taste_score, bool has_measured_result,
                                   bool promoted_to_winner, bool sealed);

/* D7: best == baseline => NODATA:no-improvement and never a winner; emitting
 * a winner below min_improvement is RED. A non-positive min_improvement is a
 * silently lowered bar and is RED. */
CutwireResult check_winner_earned(double baseline_primary, double best_primary,
                                  double min_improvement, bool winner_emitted);

/* D8: a receipt with an empty judge plane, or a judge that is the producer, is
 * rejected. */
CutwireResult check_receipt_judge(std::string_view producer_plane,
                                  std::string_view judge_plane);

/* D9: a revision with no parent delta is an orphan; two revisions in one cycle
 * are competing revisions. */
CutwireResult check_revision_parent(bool has_parent_delta, uint32_t revisions_in_cycle);

/* D10a: a tampered epoch chain must be detected, and the first bad epoch named.
 * `verify_reason` is ContextEpochStore::verify()'s `why`; `actual_bad_epoch` is
 * the epoch that was tampered with. */
CutwireResult check_memory_chain(bool tampered, bool verified,
                                 const std::string& verify_reason,
                                 uint64_t actual_bad_epoch);

/* D10b: two searches over the same seeded index and query must be identical. */
struct RetrievalHit {
    uint32_t id = 0;
    double   distance = 0.0;
};

CutwireResult check_retrieval_deterministic(const std::vector<RetrievalHit>& first,
                                            const std::vector<RetrievalHit>& second);

/* D10c: a cross-project read/write must be refused with
 * NODATA:project-state-bleed:<foreign-id>; the project's own target is
 * allowed. */
CutwireResult check_project_memory_bleed(bool cross_project_target, bool write_allowed,
                                         const std::string& refusal_reason,
                                         const std::string& foreign_project_id);

/* ============================================================================
 * External-oracle strength calibration per claim class (Plan 29 D5).
 *
 * The discovery loop never judges its own candidate: the oracle is external.
 * This section measures how strong that oracle is on deterministic fixtures
 * with a known ground truth, one row per claim class:
 *
 *   - planted-effect fixtures (the effect is real) -> the oracle should accept,
 *   - negative controls (no effect)                 -> the oracle should reject,
 *   - reversed/wrong-direction controls             -> the oracle should reject.
 *
 * Per class it reports TP/FN/FP/TN, sensitivity, false-positive rate,
 * specificity, Youden J, a power curve over the effect grid and the measured
 * minimum detectable effect (MDE) at the configured power target.  A class is
 * CALIBRATED when the fixtures are sufficient, its FPR is within the error
 * rate its own decision rule advertises (nominal_alpha), and either a power
 * curve reaches the target (so an MDE is measured) or a binary class fully
 * discriminates.  `bar_powered` separately records whether the calibrated bar
 * itself reaches the power target: a class can be CALIBRATED (strength known)
 * while the bar sits below its measured MDE.  Everything else is a typed
 * NODATA/RED verdict.
 *
 * Evidence class: the fixtures are synthetic and MODEL-limited.  A calibrated
 * oracle is measured evidence about the oracle machinery, not external proof
 * that a harness claim is true.  KG-A29 gates still need their own sealed
 * comparison receipts; see the KG-A29 report below.
 * ========================================================================== */
enum class ClaimClass : uint8_t {
    MetricLift = 0,      /* paired primary-metric improvement (tournament/TOST) */
    PassRateLift,        /* pass-rate lift under a sequential e-value */
    RankingLift,         /* taste-prior ranking discrimination */
    ChainIntegrity,      /* context-epoch chain verification */
    RecallAtEqualBytes,  /* HNSW equal-byte recall (no deterministic fixture yet) */
    SearchTurnover,      /* held-out accuracy of best-of-N search (no fixture yet) */
    Count,
};

const char* claim_class_name(ClaimClass claim_class) noexcept;
std::optional<ClaimClass> parse_claim_class(std::string_view text) noexcept;

/* Fault seam for mutation tests only: production paths always pass None.
 * Each fault removes one guard so a test can prove the calibration would
 * report RED/NODATA if the guard regressed. */
enum class OracleFault : uint8_t {
    None = 0,
    DisablePowerGate,    /* accept a positive delta without a power check */
    InflateAcceptance,   /* accept every null fixture (FPR inflation) */
    BlindChainVerify,    /* judge a tampered chain as verified */
    MisnameTamperEpoch,  /* report a wrong first-bad epoch */
};

struct OracleCalibrationConfig {
    uint32_t seeds = 32;         /* independent deterministic fixture draws */
    uint32_t pairs = 24;         /* paired samples for MetricLift */
    uint32_t trials = 100;       /* campaign trials for PassRateLift */
    double   alpha = 0.05;
    double   power_target = 0.80;
    double   bar = 0.02;         /* the min-improvement bar under calibration */
};

/* One observed chain-integrity fixture, produced by the caller through the
 * real ContextEpochStore API (append/pin/compact + an injected tamper). */
struct ChainIntegrityObservation {
    uint64_t    seed = 0;
    bool        tampered = false;
    bool        verified = false;
    std::string verify_reason;
    uint64_t    actual_bad_epoch = 0;
};

struct OraclePowerPoint {
    double   effect = 0.0;
    uint32_t fixtures = 0;
    uint32_t accepted = 0;
    double   power = experiment::kNoExperimentMeasurement;
};

struct OracleClassCalibration {
    ClaimClass  claim_class = ClaimClass::Count;
    std::string class_name;
    uint32_t    positives = 0;
    uint32_t    negatives = 0;
    uint32_t    true_positives = 0;
    uint32_t    false_negatives = 0;
    uint32_t    false_positives = 0;
    uint32_t    true_negatives = 0;
    /* Negative fixtures that were rejected for the right reason but named the
     * wrong first-bad epoch: a rejection is not a correct attribution. */
    uint32_t    attribution_failures = 0;
    double      sensitivity = experiment::kNoExperimentMeasurement;
    double      false_positive_rate = experiment::kNoExperimentMeasurement;
    double      specificity = experiment::kNoExperimentMeasurement;
    double      youden_j = experiment::kNoExperimentMeasurement;
    /* The error rate this oracle's own decision rule advertises (e.g. an
     * e-value threshold of 10 guarantees <= 0.10 by Ville's inequality).
     * The FPR verdict is judged against it, not against a borrowed 0.05. */
    double      nominal_alpha = experiment::kNoExperimentMeasurement;
    double      measured_mde = experiment::kNoExperimentMeasurement;
    double      power_at_mde = experiment::kNoExperimentMeasurement;
    double      power_at_bar = experiment::kNoExperimentMeasurement;
    /* True only when the measured power at the calibrated bar reaches the
     * power target.  Independent of `verdict`: a class can be CALIBRATED
     * (strength known) while the bar is below its measured MDE. */
    bool        bar_powered = false;
    uint32_t    seeds = 0;
    std::vector<OraclePowerPoint> power_curve;
    /* CALIBRATED | RED:<reason> | NODATA:<reason> */
    std::string verdict;
    /* Fixture mechanism and its limits. */
    std::string detail;
};

struct OracleCalibration {
    std::string schema{"cyber.oracle_calibration.v1"};
    OracleCalibrationConfig config;
    std::vector<OracleClassCalibration> classes;
    /* "MODEL-CONTROLLED": synthetic deterministic fixtures. */
    std::string evidence_class{"MODEL-CONTROLLED"};
    std::string payload_sha256;
};

/* Runs every implemented claim-class fixture deterministically.  Chain
 * integrity is calibrated from `chain` observations supplied by the caller;
 * with none it stays NODATA:no-chain-probe. */
OracleCalibration calibrate_external_oracle(
    const OracleCalibrationConfig& config = {},
    const std::vector<ChainIntegrityObservation>& chain = {},
    OracleFault fault = OracleFault::None);

const OracleClassCalibration* find_oracle_class(const OracleCalibration& calibration,
                                                ClaimClass claim_class);
bool oracle_class_calibrated(const OracleClassCalibration& row) noexcept;
/* "STRONG:sensitivity=..;fpr=..;mde=.." or "NODATA:<reason>" / "RED:<reason>". */
std::string oracle_strength_token(const OracleClassCalibration& row);

/* Canonical payload (aggregate rows only: counts, statistics, verdicts). */
std::string oracle_calibration_payload(const OracleCalibration& calibration);
void seal_oracle_calibration(OracleCalibration& calibration);
std::string serialize_oracle_calibration_json(const OracleCalibration& calibration);
/* Fresh-process verifier: parses the persisted JSON, recomputes the payload
 * SHA and refuses a tampered or schema-invalid document. */
bool verify_oracle_calibration_json(std::string_view json,
                                    OracleCalibration* parsed = nullptr,
                                    std::string* reason = nullptr);

/* Typed minimum-improvement policy derived from a sealed calibration:
 * CALIBRATED at the MetricLift measured MDE when it exists, otherwise
 * NODATA:min-improvement-unspecified. */
tour::MinImprovementPolicy min_improvement_policy_from_calibration(
    const OracleCalibration& calibration);

/* ============================================================================
 * KG-A29 proof-bar report (Plan 29 section 5.1).
 *
 * Each row is one proof bar.  A row can only be HELD when its oracle class is
 * calibrated AND a sealed comparison receipt exists (or, for KG-A29-5, the
 * executable memory-continuity bar was measured); otherwise it is a typed
 * NODATA.  A receipt whose producer judged itself is FAILED, never HELD.
 * ========================================================================== */
enum class KgStatus : uint8_t { Held = 0, Failed, NoData };

const char* kg_status_name(KgStatus status) noexcept;

struct KgA29Gate {
    std::string id;
    std::string claim;
    std::string bar;
    std::string oracle_class;
    std::string calibration; /* class verdict token */
    KgStatus    status = KgStatus::NoData;
    std::string reason;      /* HELD:<detail> | FAILED:<reason> | NODATA:<reason> */
    std::vector<std::string> evidence_refs;
};

struct KgA29Inputs {
    std::string producer_plane = "L2-control";
    std::string judge_plane = "L5-trust";
    /* Sealed comparison receipt SHAs for KG-A29-1..4, in gate order.
     * Empty means absent (typed NODATA), never a pass. */
    std::array<std::string, 4> sealed_comparison_sha256{};
    /* KG-A29-5's executable bar: a measured 10k-append + compaction chain. */
    bool        memory_continuity_measured = false;
    std::string memory_continuity_token; /* "PASS:..." measured token */
    std::string memory_continuity_sha256;
};

/* Mutation seam for tests only; production passes None. */
enum class KgA29Fault : uint8_t {
    None = 0,
    PromoteWithoutReceipt, /* mark a gate HELD with no evidence */
    IgnoreSelfGrading,     /* accept a producer==judge receipt */
    AcceptUncalibrated,    /* skip the oracle-calibration precondition */
};

struct KgA29Report {
    std::string schema{"cyber.kg_a29_report.v1"};
    std::vector<KgA29Gate> gates;
    uint32_t held = 0;
    uint32_t failed = 0;
    uint32_t nodata = 0;
    std::string payload_sha256;
};

KgA29Report evaluate_kg_a29(const OracleCalibration& calibration,
                            const KgA29Inputs& inputs,
                            KgA29Fault fault = KgA29Fault::None);
std::string kg_a29_report_payload(const KgA29Report& report);
void seal_kg_a29_report(KgA29Report& report);
std::string serialize_kg_a29_report_json(const KgA29Report& report);
bool verify_kg_a29_report_json(std::string_view json,
                               KgA29Report* parsed = nullptr,
                               std::string* reason = nullptr);

} // namespace cyber::rd
