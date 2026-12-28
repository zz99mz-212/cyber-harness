#pragma once

/* ============================================================================
 * Plan 32 REQ-32-12 / REQ-32-24: crossed {model, harness, task} variance
 * decomposition and model-replacement guard (E-V1).
 *
 * This module is deterministic and classical CPU-native:
 *   - balanced three-way crossed ANOVA (model x harness x task) with
 *     finite-value and finite-df guards;
 *   - method-of-moments variance components (clamped at zero), variance
 *     shares, eta^2 / partial eta^2 effect sizes and dominance attribution;
 *   - 95% intervals: Student-t marginal/grand mean intervals plus a seeded
 *     parametric bootstrap percentile interval for every variance share;
 *   - reverse-ANOVA style sample-count validation and a required-replicate
 *     helper for a target mean margin;
 *   - a model-replacement guard: recorded {provider_id, model_id,
 *     model_digest, harness_binary_sha256, config_sha256} must match the run
 *     evidence; a swap without a completed re-run returns the typed
 *     "NODATA:model-replaced-unverified";
 *   - independent judge/plane identity enforcement when identity fields are
 *     supplied;
 *   - a canonical JSON receipt with a payload SHA-256 and receipt SHA-256.
 *
 * Honesty rules:
 *   - The built-in fixture path is labelled "MODEL" and synthetic; this API
 *     never fabricates a real benchmark result and never emits GREEN.
 *   - Missing/insufficient observations return typed NODATA:<reason>.
 *   - Non-finite observations, tampered mappings and judge collisions return
 *     typed RED:<reason>.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::crossed {

inline constexpr char kCrossedVarianceSchema[] = "cyber.crossed_variance.receipt.v1";
inline constexpr char kCrossedVarianceLabel[] = "MODEL";
inline constexpr double kCrossedNaN = std::numeric_limits<double>::quiet_NaN();

/* One observed score for a (model, harness, task) cell.  `model_sha256` is
 * required and must be a 64-hex digest; all observations for one model_id
 * must carry the same digest, and must match declared model bindings. */
struct Observation {
    std::string model_id;
    std::string harness_id;
    std::string task_id;
    double      score = kCrossedNaN;
    std::string model_sha256;
    std::string harness_sha256;
    std::string observation_sha256; /* optional evidence digest */
};

struct FactorBinding {
    std::string id;
    std::string sha256;
};

struct SampleRequirements {
    std::size_t min_models = 2;
    std::size_t min_harnesses = 2;
    std::size_t min_tasks = 2;
    std::size_t min_replicates = 2;
    std::size_t min_observations = 16;
};

struct DesignBindings {
    std::string dataset_label = "MODEL:synthetic-balanced-fixture";
    std::vector<FactorBinding> models;
    std::vector<FactorBinding> harnesses;
    std::string producer_plane;
    std::string judge_plane;
    std::string producer_agent_sha256;
    std::string judge_agent_sha256;
};

struct DecompositionOptions {
    double confidence = 0.95;
    std::uint32_t bootstrap_samples = 256;
    std::uint64_t bootstrap_seed = 0xC0FFEE123456789ULL;
    SampleRequirements requirements;
    DesignBindings bindings;
};

struct TermEstimate {
    std::string term;
    double      ss = kCrossedNaN;
    std::uint64_t df = 0;
    double      ms = kCrossedNaN;
    double      variance_component_raw = kCrossedNaN;
    double      variance_component = kCrossedNaN; /* clamped >= 0 */
    double      variance_share = kCrossedNaN;
    double      variance_share_ci_lo = kCrossedNaN;
    double      variance_share_ci_hi = kCrossedNaN;
    double      eta_squared = kCrossedNaN;
    double      partial_eta_squared = kCrossedNaN;
    bool        valid = false;
};

struct FactorMean {
    std::string id;
    std::string sha256; /* empty for tasks */
    double      mean = kCrossedNaN;
    double      ci_lo = kCrossedNaN;
    double      ci_hi = kCrossedNaN;
    std::uint64_t n = 0;
    bool        valid = false;
};

struct CrossedVarianceResult {
    bool        ok = false;
    std::string status; /* MODEL:decomposition-computed or typed NODATA:/RED: */
    std::string reason;
    std::string label{kCrossedVarianceLabel};
    bool        synthetic = true;
    std::string dataset_label;
    std::string fixture_sha256;
    std::string interval_method;
    std::uint64_t n_observations = 0;
    std::uint64_t n_models = 0;
    std::uint64_t n_harnesses = 0;
    std::uint64_t n_tasks = 0;
    std::uint64_t n_replicates = 0;
    std::uint64_t residual_df = 0;
    double confidence = 0.95;
    double grand_mean = kCrossedNaN;
    double grand_ci_lo = kCrossedNaN;
    double grand_ci_hi = kCrossedNaN;
    std::vector<TermEstimate> terms;
    std::vector<FactorMean> model_means;
    std::vector<FactorMean> harness_means;
    std::vector<FactorMean> task_means;
    std::string dominant_term;
    double dominant_variance_share = kCrossedNaN;
    double variance_total = kCrossedNaN;
    double model_share = kCrossedNaN;
    double harness_share = kCrossedNaN;
    double task_share = kCrossedNaN;
    double model_x_harness_share = kCrossedNaN;
    double residual_share = kCrossedNaN;
    bool        judge_identity_checked = false;
    std::string judge_identity_status;
    std::vector<FactorBinding> model_bindings;
    std::vector<FactorBinding> harness_bindings;
};

struct CrossedVarianceReceipt {
    std::string schema{kCrossedVarianceSchema};
    std::string experiment_id = "E-V1";
    std::string label{kCrossedVarianceLabel};
    bool        synthetic = true;
    std::string dataset_label;
    std::string status;
    std::string reason;
    std::string verdict; /* MODEL or typed NODATA:/RED:; never GREEN */
    std::string interval_method;
    std::uint64_t n_observations = 0;
    std::uint64_t n_models = 0;
    std::uint64_t n_harnesses = 0;
    std::uint64_t n_tasks = 0;
    std::uint64_t n_replicates = 0;
    double confidence = 0.95;
    double grand_mean = kCrossedNaN;
    double grand_ci_lo = kCrossedNaN;
    double grand_ci_hi = kCrossedNaN;
    std::string dominant_term;
    double dominant_variance_share = kCrossedNaN;
    double model_share = kCrossedNaN;
    double harness_share = kCrossedNaN;
    double task_share = kCrossedNaN;
    double model_x_harness_share = kCrossedNaN;
    double residual_share = kCrossedNaN;
    std::vector<TermEstimate> terms;
    std::vector<FactorBinding> model_bindings;
    std::vector<FactorBinding> harness_bindings;
    std::string fixture_sha256;
    std::string producer_plane;
    std::string judge_plane;
    std::string producer_agent_sha256;
    std::string judge_agent_sha256;
    std::string judge_identity_status;
    std::string payload_sha256;
    std::string receipt_sha256;
};

struct CrossedVarianceCheck {
    bool        ok = false;
    std::string reason; /* typed RED:/NODATA: when !ok */
    explicit operator bool() const noexcept { return ok; }
};

/* Model-replacement guard types. */
struct SlotBinding {
    std::string provider_id;
    std::string model_id;
    std::string model_digest; /* digest or revision, non-empty */
    std::string harness_binary_sha256;
    std::string config_sha256;
};

struct SlotClaim {
    std::string slot_id;
    SlotBinding binding;
    std::string evidence_receipt_sha256;
};

struct RunEvidence {
    std::string provider_id;
    std::string model_id;
    std::string model_digest;
    std::string harness_binary_sha256;
    std::string config_sha256;
    std::string run_receipt_sha256;
};

struct ReplacementCheck {
    bool        ok = false;
    bool        model_swapped = false;
    bool        binding_matched = false;
    bool        rerun_verified = false;
    std::string status;
    std::string reason;
    std::string effective_receipt_sha256;
};

struct IdentityCheck {
    bool        ok = false;
    std::string status;
    std::string reason;
};

bool is_sha256_hex(std::string_view text) noexcept;
std::string observation_digest(const Observation& observation);

/* Independent producer/judge identity.  When both plane fields are empty the
 * check reports ok=true with "NODATA:producer-judge-absent" (no identity was
 * supplied); supplying only one plane, equal planes, or equal agent SHAs is
 * refused. */
IdentityCheck check_judge_independence(std::string_view producer_plane,
                                       std::string_view judge_plane,
                                       std::string_view producer_agent_sha256 = {},
                                       std::string_view judge_agent_sha256 = {});

/* Sample-count validation.  Returns false with typed `*reason` when any
 * requirement is not met. */
bool validate_sample_requirements(std::size_t models, std::size_t harnesses,
                                  std::size_t tasks, std::size_t replicates,
                                  std::size_t observations,
                                  const SampleRequirements& requirements,
                                  std::string* reason = nullptr);

/* Minimum replicates (>=2) so the Student-t 95% half-width for a mean is
 * <= margin, by deterministic fixed-point search on t_{1-alpha/2,n-1}.  Returns
 * 0 for invalid inputs (NODATA). */
std::size_t required_replicates_for_mean_margin(double sd, double margin,
                                                double confidence = 0.95);

/* Balanced crossed ANOVA decomposition.  Input order is irrelevant (records
 * are canonicalised and sorted); returns typed NODATA/RED on failure. */
CrossedVarianceResult decompose_crossed_variance(
    const std::vector<Observation>& observations,
    const DecompositionOptions& options = {});

/* Model-replacement guard.  A binding mismatch without a completed re-run
 * whose receipt matches the run's receipt returns
 * "NODATA:model-replaced-unverified". */
ReplacementCheck check_model_replacement(
    const SlotClaim& prior, const RunEvidence& run,
    bool rerun_completed = false,
    const std::string& rerun_receipt_sha256 = {});

CrossedVarianceReceipt make_crossed_variance_receipt(
    const CrossedVarianceResult& result,
    const DecompositionOptions& options,
    std::string experiment_id = "E-V1");

void seal_crossed_variance_receipt(CrossedVarianceReceipt& receipt);
std::string serialize_crossed_variance_receipt_json(
    const CrossedVarianceReceipt& receipt);

/* Fresh-process verifier over persisted JSON: checks canonical payload hash,
 * receipt hash, schema, MODEL label and absence of GREEN verdicts. */
CrossedVarianceCheck verify_crossed_variance_receipt_json(
    std::string_view json);

} // namespace cyber::crossed
