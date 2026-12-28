#pragma once

// -----------------------------------------------------------------------------
// frontier_p2_weight_transfer.hpp - P2-W1 Phase-2 R&D primitives for
// cross-model weight/geometry transfer and model composition.
//
// Clean-room, classical CPU, deterministic (SplitMix64 only), C++17 standard
// library. This is an R&D module: a synthetic/trained tiny-model testbench is
// not a live-LLM quality claim and is not wired into a production loader.
// No filesystem, network, wall-clock, thread, GPU or secret access.
//
// Primitives:
//   * tiny fully connected MLP (tanh/relu) with deterministic init, forward,
//     backprop (curriculum-free), full-batch Adam trainer, cross-entropy and
//     optional distillation/feature-bridge hooks;
//   * LoRA-style low-rank adapters on frozen base weights (A/B factors),
//     trainable with Adam, exact merged-weight materialization;
//   * weight arithmetic: flatten/unflatten, task vectors, weighted task
//     arithmetic, TIES-like trim/sign-election merge, DARE-like sparse drop/
//     rescale merge, spherical interpolation, deterministic coordinate
//     shuffle negative control;
//   * permutation symmetry alignment: activation-correlation Hungarian
//     matching between hidden units with exact function-preserving
//     permutation application, plus random-permutation control;
//   * deterministic ridge/Procrustes linear geometry bridge fitting.
// -----------------------------------------------------------------------------

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2w1 {

// Deterministic SplitMix64; no std::random, no OS entropy, no time seed.
struct Rng {
    std::uint64_t state;
    explicit Rng(std::uint64_t seed);
    std::uint64_t next() noexcept;
    double unit() noexcept;
    double signed_unit() noexcept;
    double normal() noexcept;
};

struct Sample {
    std::vector<double> x;
    int label = 0;
};

struct Dataset {
    int dim = 0;
    int classes = 0;
    std::vector<Sample> train;
    std::vector<Sample> test;
    std::vector<Sample> ood;
};

enum class Act : std::uint8_t { Tanh = 0, Relu = 1 };

struct Layer {
    int in = 0;
    int out = 0;
    std::vector<double> W; // out x in row-major
    std::vector<double> b; // out
};

struct Mlp {
    std::vector<int> sizes;
    Act act = Act::Tanh;
    std::vector<Layer> layers;

    std::uint64_t param_count() const noexcept;
};

Mlp make_mlp(const std::vector<int> & sizes, Act act, std::uint64_t init_seed);
std::vector<double> flatten(const Mlp & model);
Mlp unflatten_like(const Mlp & like, const std::vector<double> & params);
double param_l2_norm(const Mlp & model);
std::uint64_t forward_macs(const Mlp & model) noexcept;

struct FwdCache {
    std::vector<std::vector<double>> pre; // pre-activation per layer
    std::vector<std::vector<double>> act; // hidden post-activation; last = logits
};

void forward_cache(const Mlp & model, const std::vector<double> & x, FwdCache & cache);
std::vector<double> forward_logits(const Mlp & model, const std::vector<double> & x);
std::vector<std::vector<double>> hidden_activations(const Mlp & model,
                                                    const std::vector<double> & x);
// Softmax of logits; stable.
std::vector<double> softmax(std::vector<double> logits);
int argmax(const std::vector<double> & v);
double cross_entropy_from_logits(const std::vector<double> & logits, int label);

// Gradient container with same layer layout as model.
struct Grads {
    std::vector<Layer> layers;
};
Grads zero_grads(const Mlp & model);

// Backpropagation from an arbitrary dL/dlogits, adding any auxiliary
// gradients wrt hidden post-activations (aux_grad_act[layer_index] sized to
// the hidden width; layer_index indexes hidden outputs, i.e. 0..layers-2).
// Accumulates into `grads` (does not zero it).
void backward(const Mlp & model, const std::vector<double> & x,
              const FwdCache & cache, const std::vector<double> & dlogits,
              const std::vector<std::vector<double>> & aux_grad_act, Grads & grads);

struct TrainConfig {
    int epochs = 200;
    double lr = 0.01;
    double weight_decay = 1e-4;
    double beta1 = 0.9;
    double beta2 = 0.999;
    double eps = 1e-8;
};

struct TrainStats {
    int epochs = 0;
    double final_loss = 0.0;
    double final_accuracy = 0.0;
};

void adam_update(Mlp & model, const Grads & grads,
                 std::vector<std::vector<double>> & mW,
                 std::vector<std::vector<double>> & vW,
                 std::vector<std::vector<double>> & mb,
                 std::vector<std::vector<double>> & vb,
                 long long step, const TrainConfig & cfg);

// Full-batch deterministic Adam cross-entropy training.
TrainStats train_supervised(Mlp & model, const std::vector<Sample> & data,
                            const TrainConfig & cfg);

// Logit distillation (soft teacher targets + hard labels), full batch.
// Uses all examples in `features` (unlabeled teacher-accessible inputs) and
// hard labels where `label >= 0`; label mask controls CE weight.
struct KdConfig {
    TrainConfig base{};
    double temperature = 2.0;
    double alpha = 0.5; // soft KD weight, hard CE weight = 1-alpha
};
TrainStats train_kd(Mlp & student, const Mlp & teacher,
                    const std::vector<std::vector<double>> & features,
                    const std::vector<int> & labels, const KdConfig & cfg);

// Cross-architecture feature bridge training: student hidden (last hidden
// layer) is mapped by a learned linear bridge P (teacher_hidden x student_hidden,
// no bias) to match teacher hidden activations on probe inputs; objective is
// CE hard labels + lambda * mean MSE(P h_s, h_t). The bridge is training-only
// (student inference does not need P); returns fitted P in `bridge_out`.
struct FeatureBridgeConfig {
    TrainConfig base{};
    double lambda = 0.5;
};
TrainStats train_feature_bridge(Mlp & student, const Mlp & teacher,
                                const std::vector<Sample> & labeled,
                                const std::vector<std::vector<double>> & probe_features,
                                const FeatureBridgeConfig & cfg,
                                std::vector<double> & bridge_out, int & bridge_rows,
                                int & bridge_cols);

// ---------------------------------------------------------------------------
// LoRA-style adapters
// ---------------------------------------------------------------------------
struct LoraLayer {
    int in = 0;
    int out = 0;
    int rank = 0;
    std::vector<double> A; // rank x in, row-major
    std::vector<double> B; // out x rank, row-major
};

struct Lora {
    int rank = 0;
    std::vector<LoraLayer> layers; // one per base layer (last layer may rank 0)
    std::uint64_t trainable_params() const noexcept;
};

// Init: A ~ N(0, 1/sqrt(in)), B = 0. Last layer included when rank>0.
Lora make_lora(const Mlp & base, int rank, std::uint64_t seed);
// Exact effective weights base + B*A.
Mlp merge_lora(const Mlp & base, const Lora & lora);
// Sum of several adapters (higher effective rank): delta = sum_i B_i*A_i.
std::vector<double> lora_delta_vector(const Mlp & base, const Lora & lora);
Mlp apply_lora_deltas(const Mlp & base, const std::vector<std::vector<double>> & deltas);
TrainStats train_lora(const Mlp & base, Lora & lora,
                      const std::vector<Sample> & data, const TrainConfig & cfg);

// ---------------------------------------------------------------------------
// Weight arithmetic / merging (all on flat parameter vectors unless noted)
// ---------------------------------------------------------------------------
std::vector<double> task_vector(const Mlp & target, const Mlp & base);
std::vector<double> task_arithmetic(const Mlp & base,
                                    const std::vector<std::vector<double>> & deltas,
                                    const std::vector<double> & weights);
std::vector<double> weighted_model_average(const std::vector<Mlp> & models,
                                           const std::vector<double> & weights);
// TIES-like: trim each task vector to top (1-trim_fraction) by magnitude per
// coordinate, elect sign by summed kept values, average values agreeing with
// the elected sign, add scale*delta to base.
std::vector<double> ties_merge(const Mlp & base,
                               const std::vector<std::vector<double>> & deltas,
                               double trim_fraction, double scale);
// DARE-like: deterministic Bernoulli(density) drop per coordinate per delta,
// rescale kept entries by 1/density, sum across deltas, add to base.
std::vector<double> dare_merge(const Mlp & base,
                               const std::vector<std::vector<double>> & deltas,
                               double density, double rescale, std::uint64_t seed);
// Elementwise spherical interpolation between two models (flat params).
std::vector<double> slerp(const Mlp & a, const Mlp & b, double t);
// Deterministic coordinate shuffle of flat params (negative control).
std::vector<double> coordinate_shuffle(const std::vector<double> & params,
                                       std::uint64_t seed);

// ---------------------------------------------------------------------------
// Permutation symmetry alignment
// ---------------------------------------------------------------------------
// Hungarian algorithm maximizing sum of score[i][j]; returns assignment
// row -> col, for square n x n (n>=1).
std::vector<int> hungarian_max(const std::vector<std::vector<double>> & score);
// Hidden-layer activation correlation score between two models on probes:
// score[ref_unit][target_unit] = Pearson correlation over probe examples.
std::vector<std::vector<double>> activation_correlation(
    const std::vector<std::vector<double>> & ref_act,
    const std::vector<std::vector<double>> & tgt_act);

// Function-preserving permutation of hidden units of `model` according to a
// per-hidden-layer mapping perm[l][old_unit] = new_unit.
void apply_hidden_permutation(Mlp & model,
                              const std::vector<std::vector<int>> & perm);

// Align target to reference layer-by-layer using activation matching on
// probes. Returns per-layer permutations that were applied. If random_control
// is true, applies deterministic random permutations instead of Hungarian
// (same architecture/function-preserving but no semantic matching).
std::vector<std::vector<int>> align_permutation(
    Mlp & target, const Mlp & reference,
    const std::vector<std::vector<double>> & probes,
    bool random_control, std::uint64_t rand_seed);

// ---------------------------------------------------------------------------
// Geometry bridge fitting (ridge regression / orthogonal Procrustes)
// ---------------------------------------------------------------------------
// Fits W (out_dim x in_dim) minimizing ||X W^T - Y||^2 + ridge ||W||^2, with
// optional intercept. X rows = inputs, Y rows = targets. Deterministic.
std::vector<double> fit_ridge(const std::vector<std::vector<double>> & X,
                              const std::vector<std::vector<double>> & Y,
                              double ridge, bool fit_intercept,
                              std::vector<double> * bias_out = nullptr);
// Evaluate mean R^2 (variance explained) of linear prediction X W^T (+b) -> Y.
double ridge_r2(const std::vector<std::vector<double>> & X,
                const std::vector<std::vector<double>> & Y,
                const std::vector<double> & W, const std::vector<double> & b);
// Orthogonal Procrustes rotation R (d x d) adapting X to Y (same dims),
// column-major? row-major d x d, via polar decomposition of X^T Y.
std::vector<double> fit_procrustes(const std::vector<std::vector<double>> & X,
                                   const std::vector<std::vector<double>> & Y);

} // namespace p2w1
} // namespace frontier
} // namespace cyber
