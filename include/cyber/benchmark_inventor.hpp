#pragma once

/* ============================================================================
 * W22 - Autonomous scientific & mathematical conjecture-to-benchmark
 *       invention loop.
 *
 * Plan 31 §7.9, lane P31-L12.6.  Bridges the discovery loop (Plan 25/30) to
 * reproducible, hostile, out-of-sample benchmark suites:
 *
 *   ConjectureOrAlgorithmAdmitted (W6)
 *     -> MatchedControlAndDistractorSpec
 *     -> BenchmarkBinarySynthesized
 *     -> ControlCalibration (U02 + negative controls)
 *     -> BlindHoldoutRun
 *     -> PublishToArchiveOrKill
 *
 * A candidate is a plain function pointer over a BenchmarkTrial.  The trial
 * carries the held-out label and a non-causal distractor channel *on purpose*:
 * a benchmark that hides them cannot prove the candidate ignores them.  The
 * harness therefore runs three counterfactual controls before it looks at the
 * effect:
 *
 *   1. label rotation     - permute labels; an honest candidate's predictions
 *                           must not change (it may not read the answer),
 *   2. distractor swap    - permute the distractor; an honest candidate's
 *                           predictions must not change,
 *   3. null dataset       - on the label-permuted holdout the candidate must
 *                           not beat the matched control by the pre-registered
 *                           MDE (a benchmark that wins on noise is broken).
 *
 * A candidate that fails (1) or (3) is `HELD:GOODHART_OVERFIT`; one that fails
 * (2) is `RED:distractor-leak`.  This is what catches a "miracle" algorithm
 * that echoes the label or the distractor.
 *
 * Pre-registration is binding: `preregistered_n` holdout trials are used,
 * `preregistered_mde` is the effect floor, `preregistered_power` fixes the
 * power of the design, and `kill_line_expr` is parsed (never guessed) into a
 * KillLine.  An unparsed expression is `NODATA:kill-line-unparsed`.  The
 * achieved MDE of the holdout (from its paired standard deviation) must not
 * exceed the pre-registered MDE, otherwise the design is
 * `NODATA:underpowered`.
 *
 * A typed `Preregistration` may carry the same design explicitly (hypothesis,
 * metric, decision rule, seeds, baseline, ablations, retire condition).  It is
 * validated against the card, and its canonical digest is sealed into the
 * receipt BEFORE the holdout result; `preregistration_matches` re-derives it
 * afterwards, so a post-hoc edit to the decision rule is RED, never a pass.
 *
 * Evidence is an e-value (cyber::stats::e_value_mean) whose sigma is
 * calibrated on the calibration split, never on the holdout.  Sealing needs
 * e >= 1/alpha (Ville).  The e-value is evidence, never an adoption: the
 * verdict is the pre-registered kill line plus the MDE.
 *
 * Every double that was not measured is NaN, never 0.0.
 * ========================================================================== */

#include "cyber/experiment_receipt.hpp"

#include <cstdint>
#include <filesystem>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::cognitive {

inline constexpr double kNoBenchmarkMeasurement =
    std::numeric_limits<double>::quiet_NaN();

/* One trial.  `features` is the only causal channel; `label` is the held-out
 * answer and `distractor` is a non-causal channel that a cheating candidate
 * might echo. */
struct BenchmarkTrial {
    std::vector<double> features;
    double              label{0.0};
    double              distractor{0.0};
};

struct BenchmarkDataset {
    std::vector<BenchmarkTrial> calibration;
    std::vector<BenchmarkTrial> holdout;
};

/* Candidate prediction.  A deterministic function pointer: no capture, so
 * the harness can re-run it on counterfactual copies of the same trial. */
using PredictFn = double (*)(const BenchmarkTrial&) noexcept;

struct BenchmarkCandidate {
    std::string name;
    PredictFn   predict{nullptr};
    PredictFn   matched_control{nullptr};
};

/* Claim classes, strongest first.  A free-form string outside this set is a
 * typed NODATA, never silently coerced. */
enum class ClaimClass : std::uint8_t {
    ProvedRestricted = 0,
    MeasuredCandidate,
    Model,
};

const char* claim_class_name(ClaimClass claim_class) noexcept;
std::optional<ClaimClass> parse_claim_class(std::string_view text) noexcept;

/* Typed pre-registration.  Every design choice that could otherwise be tuned
 * after seeing the result lives here: the hypothesis, the metric, the decision
 * rule, the effect floor (MDE), the power, the sample size, the counterfactual
 * seeds, the baseline/control, the named ablations, the kill line and the
 * retire condition.
 *
 * The canonical serialization of this struct is hashed and written into the
 * receipt BEFORE the holdout effect is computed (see
 * `preregistration_digest`).  A post-hoc edit to any field - most importantly
 * the decision rule - changes the digest, so `preregistration_matches` turns
 * RED instead of silently accepting the new rule. */
struct Preregistration {
    std::string               hypothesis;      // falsifiable claim
    std::string               metric;          // what is measured, e.g. "paired score difference"
    std::string               decision_rule;   // prose form of the executable rule
    double                    mde{0.02};       // smallest effect of interest
    double                    power{0.80};     // target power of the design
    std::uint32_t             n{30};           // preregistered holdout trials
    std::vector<std::uint64_t> seeds;           // [0] label rotation, [1] distractor swap, rest null repeats
    std::string               baseline;        // matched control / baseline description
    std::vector<std::string>  ablations;        // named ablations that must be run
    std::string               kill_line;       // parsed into a KillLine, never guessed
    std::string               retire_condition; // when to abandon the line for good
};

/* Pre-registered benchmark card.  Field set from the Plan 31 §7.9 sketch.
 * `preregistration`, when set, is the binding typed design: its mde/power/n/
 * kill line must agree with the legacy fields below, otherwise the run is
 * `RED:preregistration-drift` (a post-hoc change is never accepted). */
struct InventedBenchmarkSpec {
    std::string                  discovery_id;
    std::string                  claim_class; // "PROVED_RESTRICTED" | "MEASURED_CANDIDATE" | "MODEL"
    std::string                  matched_control_desc;
    double                       preregistered_mde{0.02};
    double                       preregistered_power{0.80};
    std::uint32_t                preregistered_n{30};
    std::string                  kill_line_expr;
    std::filesystem::path        benchmark_cpp_path;
    std::optional<Preregistration> preregistration;
};

/* Summary of the same design evaluated across several seeds.  Every condition
 * sees the same seed set; the interval is a normal-approximation 95% interval
 * over the per-seed effects.  It is reported, never an adoption gate on its
 * own: the pre-registered MDE and kill line remain the decision.  `valid` is
 * false (and the interval NaN) below two finite seeds - typed absence, never a
 * zero-width interval. */
struct SeedSummary {
    std::size_t n{0};
    double      mean{kNoBenchmarkMeasurement};
    double      sd{kNoBenchmarkMeasurement};
    double      lower{kNoBenchmarkMeasurement};
    double      upper{kNoBenchmarkMeasurement};
    bool        valid{false};
};

SeedSummary summarize_seeds(const std::vector<double>& effects) noexcept;

/* True when a SeedSummary's interval is finite and lies entirely on one side
 * of zero.  Reported for every design; a gate only when pre-registered. */
bool interval_excludes_zero(const SeedSummary& summary) noexcept;

/* The multi-seed stability clause a decision rule may pre-register.  Only the
 * literal forms "interval excludes zero" and "interval includes zero"
 * (case-insensitive, surrounding prose free) are recognised.  Anything else is
 * None: the interval is reported, never silently turned into a gate. */
enum class StabilityRule : std::uint8_t { None = 0, ExcludesZero, IncludesZero };
StabilityRule parse_stability_rule(std::string_view decision_rule) noexcept;

/* One pre-registered ablation, executed against the same holdout data.
 *
 * An ablation deterministically removes one channel or component of the
 * design, re-runs the paired effect and records the change relative to the
 * full design:
 *
 *   effect = ablated_effect - full_effect
 *
 * so a positive effect means the ablated design scored higher (the removed
 * component was not helping) and a negative one means removing it hurt.  The
 * verdict is decided by the pre-registered MDE, never by a fresh threshold:
 *
 *   KEPT     - effect <= -MDE : removing the component hurt; keep it.
 *   DROPPED  - effect >= +MDE : removing the component helped; drop it.
 *   REJECTED - |effect| < MDE : no evidence the component matters.
 *   NODATA:<reason>          : the ablation could not run (unknown name,
 *                              non-finite prediction, ...).  It is recorded
 *                              in the receipt, never silently omitted.
 *
 * `interval` is the per-seed summary of the delta; it is invalid (NaN) when
 * fewer than two seeds produce a finite delta.
 */
struct AblationResult {
    std::string id;
    double      effect{kNoBenchmarkMeasurement};
    SeedSummary interval;
    std::string verdict;
};

struct BenchmarkInventionReceipt {
    bool   negative_controls_passed{false};
    bool   distractor_resistance_ok{false};
    bool   beats_control_by_mde{false};
    double observed_effect{0.0};
    double e_value{1.0}; // 1.0 == no evidence; NaN == NODATA.  Never a pass.
    /* BENCHMARK_SEALED | KILLED_AT_LINE | RED:control-failed |
     * RED:distractor-leak | HELD:GOODHART_OVERFIT | NODATA:<reason>. */
    std::string verdict;
    std::string receipt_sha256;
    /* Extension: exact token that produced the verdict (empty when sealed). */
    std::string rejection_reason;
    /* Digest of the canonical pre-registration, written before the result. */
    std::string preregistration_sha256;
    /* True only when the design was re-derived from the spec after the result
     * and matched the digest recorded before it. */
    bool        preregistration_checked{false};
    /* Multi-seed summary of the null-dataset control (one effect per seed). */
    SeedSummary null_effect;
    /* Every pre-registered ablation, executed in the sealed order.  A failed
     * or unrunnable ablation is a NODATA record here, never an omission. */
    std::vector<AblationResult> ablations;
    /* Multi-seed stability.  `stability_gate_preregistered` is true only when
     * the sealed decision rule asks for it (parse_stability_rule).  When it is
     * false the interval is reported and `post_hoc_observation` may propose
     * the gate - a proposal with a flag, never a silent gate. */
    bool        stability_gate_preregistered{false};
    bool        stability_gate_passed{false};
    std::string post_hoc_observation;
    /* Unified experiment receipt (carried beside the W22 receipt; it is not
     * part of receipt_sha256, so the W22 content address is unchanged). */
    cyber::experiment::ExperimentReceipt experiment;
};

/* Canonical digest of a pre-registration.  Deterministic, order-stable for
 * seeds (they are semantically ordered: [0] label, [1] distractor) and stable
 * across platforms (doubles use the shortest round-trip form).  Two designs
 * that differ in any field - including the decision rule - hash differently. */
std::string preregistration_digest(const Preregistration& prereg);

/* Post-hoc audit: does the receipt's recorded digest still match `prereg`?
 * A caller that edits the decision rule, MDE, seeds or kill line after the run
 * gets `false` (RED), never a silent pass. */
bool preregistration_matches(const Preregistration& prereg,
                             const BenchmarkInventionReceipt& receipt);

/* Kill line: a parsed comparison over the receipt's own numbers.  Supported
 * metrics are `effect` and `e_value`; operators are < <= > >=.  Example:
 * "effect < 0.02".  Anything else is a typed absence, not a default. */
enum class KillMetric : std::uint8_t { Effect = 0, EValue };
enum class KillOp : std::uint8_t { Lt = 0, Le, Gt, Ge };

struct KillLine {
    KillMetric metric{KillMetric::Effect};
    KillOp     op{KillOp::Lt};
    double     threshold{0.0};
};

std::optional<KillLine> parse_kill_line(std::string_view expr);
bool kill_line_triggered(const KillLine& line, double effect, double e_value) noexcept;

struct BenchmarkInventionPolicy {
    double alpha{0.05};
    /* Exact (0.0) by default: an honest candidate is invariant to the
     * counterfactual channels bit for bit. */
    double invariance_tolerance{0.0};
    /* Optional calibration strictness: the matched control must beat the
     * constant null predictor on the calibration split.  Off by default
     * because a null baseline is a legitimate matched control; turn it on to
     * reject a benchmark that manufactures a win against a strawman. */
    bool require_control_beats_null{false};
};

/* Invent the benchmark card audit and run it on the holdout.  See the file
 * header for the verdict ordering. */
BenchmarkInventionReceipt invent_and_seal(const InventedBenchmarkSpec& spec,
                                          const BenchmarkDataset& data,
                                          const BenchmarkCandidate& candidate,
                                          const BenchmarkInventionPolicy& policy = {});

/* Deterministic self-contained C++23 benchmark skeleton for the card: the
 * pre-registered MDE/power/n, the claim class and the kill line are embedded
 * verbatim so the emitted binary cannot drift from the pre-registration.
 * Returns the source text; writing it to benchmark_cpp_path is the caller's
 * (parent lane's) job. */
std::string render_benchmark_source(const InventedBenchmarkSpec& spec);

/* -------------------------------------------------------------------------
 * Registration hook
 * ---------------------------------------------------------------------- */

struct BenchmarkInventorDescriptor {
    std::string_view engine_id;
    std::string_view lane;
    std::string_view requirement;
    std::string_view red_verdict;
    std::string_view oracle_case;
};

BenchmarkInventorDescriptor w22_descriptor() noexcept;

/* Deterministic in-process canary: an honest improvement seals and a
 * label-leaking miracle is caught.  Shared build-system registration is
 * owned by the parent lane. */
bool w22_canary();

} // namespace cyber::cognitive
