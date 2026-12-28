#pragma once

// -----------------------------------------------------------------------------
// frontier_p2_conditional_experts.hpp - P2-W2 Phase-2 R&D primitives for robust
// conditional computation: OOD-aware routing, parameter-efficient conditional
// capacity (LoRA / quantization / pruning), and extended distillation.
//
// Clean-room, classical CPU, deterministic (SplitMix64 only), C++17 standard
// library. R&D module only: tiny trained MLP testbench, not a live-LLM claim and
// not wired into a production loader. No filesystem/network/time/thread/GPU or
// secret access. Reuses P2-W1 primitives read-only.
// -----------------------------------------------------------------------------

#include "cyber/frontier_p2_weight_transfer.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2w2 {

namespace p2w1 = ::cyber::frontier::p2w1;

// ---------------------------------------------------------------------------
// Frozen Gaussian-prototype / Mahalanobis router (diagonal covariance)
// ---------------------------------------------------------------------------
struct GaussianRouter {
    int dim = 0;
    int classes = 0;
    std::vector<std::vector<double>> mean; // classes x dim
    std::vector<double> var;               // dim, floored diagonal variance
    double var_floor = 1e-4;
};

GaussianRouter fit_gaussian_router(const std::vector<std::vector<double>> & X,
                                   const std::vector<int> & y, int classes);
// Quadratic discriminant score: -0.5 * sum_d (x_d - mu_cd)^2 / var_d
std::vector<double> gaussian_scores(const GaussianRouter & r,
                                    const std::vector<double> & x);
// Minimum Mahalanobis distance sqrt(sum_d (x_d - mu_cd)^2 / var_d) over classes;
// writes the argmin class to route_out if non-null.
double min_gaussian_distance(const GaussianRouter & r,
                             const std::vector<double> & x,
                             int * route_out = nullptr);
std::vector<double> gaussian_probs(const GaussianRouter & r,
                                   const std::vector<double> & x);

// Euclidean nearest-centroid frozen router control (unit diagonal variance).
std::vector<double> centroid_euclid_scores(const GaussianRouter & r,
                                           const std::vector<double> & x);

// ---------------------------------------------------------------------------
// Learned multinomial linear gate (softmax regression)
// ---------------------------------------------------------------------------
struct LinearGate {
    int in = 0;
    int classes = 0;
    std::vector<double> W; // classes x in row-major
    std::vector<double> b; // classes
};

LinearGate make_linear_gate(int in, int classes, std::uint64_t seed);
std::vector<double> linear_gate_logits(const LinearGate & g,
                                       const std::vector<double> & x);
LinearGate train_linear_gate(LinearGate gate,
                             const std::vector<p2w1::Sample> & data,
                             const p2w1::TrainConfig & cfg);

// ---------------------------------------------------------------------------
// Generic input augmentation for gate training (labels preserved)
// ---------------------------------------------------------------------------
struct AugConfig {
    int copies = 4;
    double scale_lo = 0.5;
    double scale_hi = 1.5;
    double noise_lo = 0.0;
    double noise_hi = 0.8;
    std::uint64_t seed = 0;
};

// Returns original data followed by `copies` augmented copies: a ~ U(lo,hi),
// x' = a*x + N(0, sigma^2 I), sigma ~ U(noise_lo, noise_hi) per example.
std::vector<p2w1::Sample> augment_gate_data(
    const std::vector<p2w1::Sample> & base, const AugConfig & cfg);

// ---------------------------------------------------------------------------
// Gate calibration scores / threshold selection
// ---------------------------------------------------------------------------
// Label-smoothed NLL grid minimizer (T in [0.25, 5.0], step 0.05); smoothing
// avoids degenerate T->lower-bound when a held-out DEV split is separable.
double fit_temperature(const std::vector<std::vector<double>> & logits,
                       const std::vector<int> & labels,
                       double label_smoothing = 0.05);
double confidence_max_prob(const std::vector<double> & logits, double T);
double predictive_entropy(const std::vector<double> & logits, double T);
double energy_score(const std::vector<double> & logits, double T);
// Deterministic linear-interpolation quantile on a copy of values (q in [0,1]).
double quantile_linear(std::vector<double> values, double q);

// ---------------------------------------------------------------------------
// Quantization (per-row symmetric) and magnitude pruning
// ---------------------------------------------------------------------------
struct QuantStats {
    int bits = 0;
    std::uint64_t weight_rows = 0;
    std::uint64_t weight_count = 0;
    double weight_bytes = 0.0; // packed bits/8
    double scale_bytes = 0.0;  // fp64 per row
    double bias_bytes = 0.0;   // fp64 biases
    double total_bytes = 0.0;
};

// Quantize all layer weight matrices per output row with symmetric levels
// max_level = 2^(bits-1)-1; biases kept fp64. Returns dequantized Mlp.
p2w1::Mlp quantize_mlp_rowwise(const p2w1::Mlp & m, int bits,
                               QuantStats * stats = nullptr);

// Quantize LoRA A and B factors per row (A rank x in per rank row; B out x rank
// per out row); returns dequantized Lora + honest packed-weight+scale bytes.
p2w1::Lora quantize_lora_rowwise(const p2w1::Lora & lora, int bits,
                                 QuantStats * stats = nullptr);

// Zero the smallest `fraction` of weight entries by global magnitude (biases
// untouched). Reports resulting nonzero fraction over all weights.
p2w1::Mlp prune_mlp_magnitude(const p2w1::Mlp & m, double fraction,
                              double * nonzero_weight_fraction = nullptr);
p2w1::Lora prune_lora_magnitude(const p2w1::Lora & lora, double fraction,
                                double * nonzero_fraction = nullptr);

// Exact forward MACs for a runtime LoRA application (A then B path) in addition
// to base; equals trainable_params() for the library layers.
std::uint64_t lora_delta_macs(const p2w1::Lora & lora) noexcept;

// ---------------------------------------------------------------------------
// Extended distillation
// ---------------------------------------------------------------------------
std::vector<std::vector<double>> teacher_target_probs_T(
    const p2w1::Mlp & teacher,
    const std::vector<std::vector<double>> & features, double T);
std::vector<std::vector<double>> multi_teacher_target_probs_T(
    const std::vector<p2w1::Mlp> & teachers,
    const std::vector<std::vector<double>> & features, double T);

struct ExtendedKdConfig {
    p2w1::TrainConfig base{};
    double temperature = 2.0;
    double alpha = 0.5; // soft KD weight, hard CE weight = 1-alpha
};

// KD with caller-supplied temperature-softmax target probabilities (length =
// features, each summing to 1 over classes). labels[i] < 0 masks hard CE.
// Optional input-noise consistency on the first `consistency_anchors` features:
// KL(stopgrad(clean) || noisy) weighted by consistency_lambda * mean over
// anchors; deterministic Gaussian noise from noise_seed.
p2w1::TrainStats train_kd_targets(
    p2w1::Mlp & student,
    const std::vector<std::vector<double>> & features,
    const std::vector<int> & labels,
    const std::vector<std::vector<double>> & target_probs_T,
    const ExtendedKdConfig & cfg, int consistency_anchors = 0,
    double consistency_sigma = 0.0, double consistency_lambda = 0.0,
    std::uint64_t noise_seed = 0);

struct RelationalConfig {
    p2w1::TrainConfig base{};
    double lambda = 0.5;
    int max_anchors = 64;
};

// Hard CE on labeled rows + relational structural distillation: MSE between
// dim-normalized Gram matrices of student vs teacher last hidden activations
// over up to max_anchors probe features. Cross-architecture safe (no dim match).
p2w1::TrainStats train_relational_gram(
    p2w1::Mlp & student, const p2w1::Mlp & teacher,
    const std::vector<p2w1::Sample> & labeled,
    const std::vector<std::vector<double>> & probe_features,
    const RelationalConfig & cfg);

// LoRA training with hard labels masked + soft teacher targets over all
// features (same objective as train_kd_targets, base frozen, only A/B trained).
p2w1::TrainStats train_lora_kd(
    const p2w1::Mlp & base, p2w1::Lora & lora,
    const std::vector<std::vector<double>> & features,
    const std::vector<int> & labels,
    const std::vector<std::vector<double>> & target_probs_T,
    const ExtendedKdConfig & cfg);

} // namespace p2w2
} // namespace frontier
} // namespace cyber
