#pragma once

/* ============================================================================
 * P2-SPEC1 — next-generation inference-efficiency primitives
 * (deterministic, classical CPU arithmetic only; no quantum/physical claim).
 *
 * This is a NEW owned module built for Phase-2 R&D on:
 *   - exact greedy speculative decoding (linear draft window, fixed/adaptive k,
 *     collapse retire, tree/parallel greedy verification),
 *   - exact distribution-preserving speculative sampling (single-token
 *     rejection sampling and batched top-b parallel verification),
 *   - certification helpers for residual-bounded early exit / token-level
 *     compute allocation,
 *   - explicit FLOPs / weight-byte / KV-byte cost accounting from per-round
 *     logs (incremental cache vs naive prefix recompute; batched vs sequential
 *     verification),
 *   - self-contained SHA-256 content identity for token streams and receipts.
 *
 * Honesty rules:
 *   - Counters are actual calls/proposals/nodes, never estimates.
 *   - Exact-equivalence arms must emit the identical greedy target stream; a
 *     mismatch is RED (RedMismatch), never silently accepted.
 *   - Sampling helpers preserve the target distribution by rejection sampling;
 *     a naive-draft control helper exists only to demonstrate the negative.
 *   - Invalid configs / non-finite or negative distributions fail closed with
 *     typed NODATA status; empty target output emits nothing (never fabricates).
 *   - Cost accounting is MODELED (FLOPs proxy / bytes formulas) unless a caller
 *     supplies measured wall time separately. This module has no production
 *     call path and is not wired into Make/CMake by this R&D lane.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::spec::nextgen {

inline constexpr size_t kHardMaxDraftK = 64;
inline constexpr size_t kHardMaxTreeBranches = 16;
inline constexpr size_t kHardMaxWindow = 256;

enum class Status : int32_t {
    Ok = 0,
    NoDataInvalidConfig = -1,
    NoDataEmpty = -2,
    NoDataNonFinite = -3,
    RedMismatch = -4,
    RedTamper = -5,
};

const char * status_token(Status status) noexcept;
bool status_is_ok(Status status) noexcept;

/* ---- Content identity ---------------------------------------------------- */
/* Self-contained FIPS 180-4 SHA-256, lowercase hex. */
std::string sha256_hex(std::string_view data);
/* SHA-256 over uint32 token stream little-endian plus token count. */
std::string tokens_digest(const std::vector<uint32_t>& tokens);

/* ---- Deterministic PRNG (splitmix64) ------------------------------------ */
class SplitMix64 {
  public:
    explicit SplitMix64(uint64_t seed = 0x9e3779b97f4a7c15ull) noexcept;
    uint64_t next_u64() noexcept;
    double uniform01() noexcept;                 // in [0, 1)
    uint32_t uniform_bounded(uint32_t bound) noexcept; // in [0, bound), bound > 0
    uint64_t state() const noexcept { return state_; }

  private:
    uint64_t state_;
};

/* ---- Draft / target seams ------------------------------------------------ */
/* Draft proposes up to n tokens continuing prefix. */
using DraftFn = std::function<std::vector<uint32_t>(const std::vector<uint32_t>& prefix,
                                                   size_t n)>;
/* Draft proposes up to max_branches independent candidate branches, each up to
 * max_len tokens. */
using TreeDraftFn = std::function<std::vector<std::vector<uint32_t>>(
    const std::vector<uint32_t>& prefix, size_t max_len, size_t max_branches)>;
/* Target greedy continuation: returns up to n target greedy next tokens for
 * prefix. The function must be a pure deterministic greedy continuation (the
 * verification invariant relies on it). */
using TargetContFn = std::function<std::vector<uint32_t>(const std::vector<uint32_t>& prefix,
                                                        size_t n)>;
/* Optional draft confidence in [0, 1] for confidence-gated compute allocation. */
using ConfidenceFn = std::function<double(const std::vector<uint32_t>& prefix)>;

/* ---- Greedy speculative decoding ---------------------------------------- */
enum class AdaptiveMode : int32_t {
    None = 0,        // fixed draft_k
    Aimd = 1,        // windowed acceptance AIMD draft length
    Confidence = 2,  // confidence-gated: skip drafting below threshold, else
                     // k = clamp(round(confidence * max_k), min_k, max_k)
};

struct SpecOptions {
    size_t draft_k = 4;
    AdaptiveMode adaptive = AdaptiveMode::None;
    size_t min_k = 1;
    size_t max_k = 8;
    size_t init_k = 2;
    size_t window = 8;
    double aimd_increase_threshold = 0.85;
    double aimd_decrease_threshold = 0.35;
    double aimd_decrease_factor = 0.5;
    double confidence_threshold = 0.5;
    bool collapse_retire = false;
    size_t retire_min_proposals = 12;
    double retire_draft_cost_ratio = 0.1;
    // Tree verification (greedy): branch count; 1 means linear.
    bool tree = false;
    size_t tree_branches = 1;
};

/* Validates option bounds and ordering; fail closed on invalid config. */
Status validate_options(const SpecOptions & options) noexcept;

struct RoundLog {
    size_t round = 0;
    size_t seq_len_before = 0;
    size_t draft_requested = 0;   // linear k or tree max_len
    size_t draft_proposed = 0;    // tokens/branch relative to window (linear)
    size_t draft_nodes = 0;       // total candidate nodes evaluated (tree)
    size_t accepted = 0;          // tokens accepted this round
    size_t target_calls = 0;
    size_t target_positions = 0;  // new/modeled target positions this round
    size_t tokens_emitted = 0;
    size_t draft_tokens_emitted = 0; // accepted draft tokens emitted
    bool target_correction = false;  // correction/bonus token emitted
    bool drafted = false;
    bool retired_now = false;
};

struct SpecCounters {
    uint64_t rounds = 0;
    uint64_t draft_calls = 0;
    uint64_t draft_proposed = 0;
    uint64_t draft_nodes = 0;
    uint64_t draft_accepted = 0;
    uint64_t draft_rejected = 0;
    uint64_t target_calls = 0;
    uint64_t target_positions = 0;
    uint64_t tokens_emitted = 0;
    uint64_t no_draft_rounds = 0;
    uint64_t retired_rounds = 0;
    bool retired = false;

    double acceptance_rate() const noexcept; // accepted / proposed (linear)
    double node_acceptance_rate() const noexcept; // accepted / draft_nodes
    double tokens_per_target_call() const noexcept;
    double tokens_per_target_position() const noexcept;
    double target_call_reduction() const noexcept; // tokens_emitted / target_calls
};

struct SpecRunResult {
    Status status = Status::Ok;
    std::vector<uint32_t> tokens;
    std::string sha256;
    SpecCounters counters;
    std::vector<RoundLog> rounds;
    std::vector<size_t> draft_k_schedule;
};

/* Analytic steady-state speedup model for acceptance a and draft cost r. */
double expected_speedup(double acceptance_rate, double draft_cost_ratio) noexcept;
double expected_speedup_finite(double acceptance_rate, double draft_cost_ratio,
                               size_t draft_k) noexcept;

/* Runs exact greedy speculative decoding. Output must be identical to
 * greedy_reference() for a consistent target continuation. */
SpecRunResult run_greedy_spec(const std::vector<uint32_t>& prompt, size_t max_new,
                              const DraftFn& draft, const TargetContFn& target,
                              const SpecOptions& options,
                              const ConfidenceFn& confidence = nullptr);

/* Tree/parallel greedy verification (independent branches; exact greedy
 * output). With tree_branches == 1 this is linear fixed-k behavior but tree
 * node accounting is explicit. */
SpecRunResult run_tree_greedy_spec(const std::vector<uint32_t>& prompt, size_t max_new,
                                   const TreeDraftFn& draft, const TargetContFn& target,
                                   const SpecOptions& options);

/* Plain greedy target reference: one target forward per emitted token. */
SpecRunResult greedy_reference(const std::vector<uint32_t>& prompt, size_t max_new,
                               const TargetContFn& target);

/* Equivalence guard/cutwire: compares a speculative run against the greedy
 * reference (tokens + SHA-256). RedMismatch on any difference, RedTamper on an
 * empty/mismatched digest, NODATA propagation otherwise. */
struct EquivalenceReport {
    Status status = Status::Ok;
    bool identical = false;
    std::string spec_sha256;
    std::string ref_sha256;
};
EquivalenceReport verify_greedy_equivalence(const SpecRunResult& spec,
                                            const SpecRunResult& reference);

/* ---- Distribution-preserving speculative sampling ----------------------- */
/* Normalizes non-negative finite weights in place. False on empty, negative,
 * non-finite or all-zero weights. */
bool normalize_distribution(std::vector<double> * p);
bool distribution_valid(const std::vector<double>& p) noexcept;
uint32_t sample_from(const std::vector<double>& normalized_p, SplitMix64 & rng);

struct SampleCounters {
    uint64_t steps = 0;
    uint64_t draft_samples = 0;
    uint64_t accepted = 0;
    uint64_t rejected = 0;
    uint64_t residual_samples = 0;
    uint64_t target_positions_modeled = 0;
    uint64_t draft_positions_modeled = 0;
};

struct SampleStep {
    Status status = Status::Ok;
    uint32_t token = 0;
    bool accepted = false;
    bool resampled = false;
};

/* One exact speculative sampling step: sample x ~ q; accept with probability
 * min(1, p(x)/q(x)); otherwise draw from normalized max(p - q, 0). Preserves
 * target distribution p exactly when p and q are valid normalized
 * distributions of equal length. Counters are incremented on return. */
SampleStep speculative_sample_step(const std::vector<double>& target_p,
                                   const std::vector<double>& draft_q,
                                   SplitMix64 & rng, SampleCounters & counters);

/* Negative control ONLY: draws from draft q and does NOT correct. The output
 * distribution is q, not p (used to show the correction/rejection is what
 * preserves the target distribution). */
SampleStep naive_draft_sample_step(const std::vector<double>& draft_q,
                                   SplitMix64 & rng, SampleCounters & counters);

/* Batched top-b parallel verification with rejection sampling.
 *
 * Candidate support c[0..b-1] is chosen deterministically (the caller passes
 * indices, e.g. top-b of draft q). One batched target evaluation is modeled as
 * b target positions (the target probabilities for the candidate tokens).
 * If the sampled draft token is in the candidate set, its target probability is
 * available from the batch; otherwise (or when the residual needs full target
 * support) a full target evaluation (+1 modeled target position) supplies the
 * required distribution. Exactness is preserved because the acceptance test
 * always uses the true p(x)/q(x) and the residual is max(p - q, 0). */
struct TreeSampleStep {
    Status status = Status::Ok;
    uint32_t token = 0;
    bool accepted = false;
    bool resampled = false;
    bool used_batch_candidate = false;
    bool fallback_full_target = false;
    size_t candidates_evaluated = 0;
    size_t target_positions_modeled = 0;
};

TreeSampleStep tree_speculative_sample_step(const std::vector<double>& target_p,
                                            const std::vector<double>& draft_q,
                                            const std::vector<size_t>& candidates,
                                            SplitMix64 & rng, SampleCounters & counters);

/* ---- Residual-bounded early exit / compute allocation helpers ----------- */
/* Rigorous a-posteriori bound for a contraction with Lipschitz L in (0,1):
 *   ||h_d - h*|| <= L^d / (1 - L) * ||h_1 - h_0||
 * Returns +inf for L >= 1 or invalid inputs (never certifies). */
double contraction_residual_bound(double init_step_norm, double lipschitz, int depth) noexcept;
/* Certifies top1 == fixed-point top1 when margin(top1-top2) > 2*||V||*bound. */
bool certify_top1_margin(double margin, double readout_op_norm,
                         double residual_bound) noexcept;

/* Calibrated threshold selection helper (e.g. smallest threshold satisfying a
 * target acceptance constraint on DEV). Returns false on empty/invalid input. */
struct ThresholdCalibration {
    bool ok = false;
    double threshold = 0.0;
    double dev_quality = 0.0;
    size_t selected_count = 0;
};
ThresholdCalibration calibrate_threshold(const std::vector<double>& scores,
                                         const std::vector<bool>& good,
                                         double min_good_rate,
                                         bool higher_is_safer) noexcept;

/* ---- Cost accounting (MODELED) ------------------------------------------ */
struct CostModelConfig {
    double target_params = 1.2e9;
    double draft_params = 0.15e9;
    double weight_bytes_per_param = 1.0; // e.g. Q8-ish
    double kv_bytes_per_token = 65536.0; // K+V per token, e.g. 16 layers GQA f16
    bool incremental_cache = true;       // false = naive prefix recompute each round
    bool batched_verify = true;          // false = sequential per-position target calls
};

struct CostEstimate {
    double target_positions = 0.0;      // modeled target positions computed
    double target_calls = 0.0;          // target forward invocations
    double draft_tokens = 0.0;          // draft tokens/nodes proposed
    double draft_calls = 0.0;
    double target_linear_flops = 0.0;   // 2 * P_target * target_positions
    double draft_linear_flops = 0.0;    // 2 * P_draft * draft_tokens
    double total_linear_flops = 0.0;
    double target_weight_bytes_read = 0.0;
    double draft_weight_bytes_read = 0.0;
    double target_kv_bytes_read = 0.0;
    double target_kv_bytes_written = 0.0;
    double total_bytes = 0.0;
    double tokens_emitted = 0.0;
    double flops_per_token = 0.0;
    double bytes_per_token = 0.0;
};

/* Recomputes exact modeled cost from per-round logs. When incremental_cache is
 * false, each target call re-prefills the full current sequence + new positions
 * (positions and KV bytes grow accordingly). When batched_verify is false, each
 * verified position is its own target call (weight bytes read amortize worse)
 * while positions stay the same. */
CostEstimate estimate_cost_from_rounds(const std::vector<RoundLog>& rounds,
                                       const CostModelConfig& config);

} // namespace cyber::spec::nextgen
