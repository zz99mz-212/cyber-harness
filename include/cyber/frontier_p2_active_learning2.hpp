#pragma once

// -----------------------------------------------------------------------------
// frontier_p2_active_learning2.hpp - P2-AL2 Phase-2 R&D extension of active
// data curation: harder/real corpora, hybrid selectors, alternative tiny
// student models (linear, embedding-centroid, tiny transformer) and
// diagnostics for curriculum/self-training/KD. Deterministic classical CPU
// arithmetic only (SplitMix64), C++23 standard library, no I/O/time/threads.
//
// Reuses the sealed P2-AL1 primitives (MLP trainer, metrics, uncertainty,
// k-means, curation plan) read-only and adds new owned primitives. This is an
// R&D module: no production capability is claimed by its presence.
// -----------------------------------------------------------------------------

#include "cyber/frontier_p2_active_learning.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2al2 {

using p2al::EvalMetrics;
using p2al::ForwardResult;
using p2al::LabeledSet;
using p2al::Rng;
using p2al::SelectionInput;
using p2al::TrainConfig;

// ---------------------------------------------------------------------------
// Extended selector registry (P2-AL1 anchors + P2-AL2 hybrids/curriculum)
// ---------------------------------------------------------------------------
enum class Selector2 : std::uint8_t {
    // P2-AL1 anchor/control selectors (delegated to p2al::select_indices)
    Random = 0,
    Stratified = 1,
    ShuffledLabels = 2,
    WorstCase = 3,
    DiversityCoreset = 4,
    UncertaintyMargin = 5,
    ClassBalanced = 6,
    DataPruning = 7,
    CurriculumEasyFirst = 8,
    CurriculumHardFirst = 9,
    SelfTrainVerified = 10,
    KdTeacherSoft = 11,
    // P2-AL2 hybrid diversity x uncertainty/class/curriculum selectors
    HybridCoresetEntropy = 12,
    HybridCoresetMargin = 13,
    HybridCoresetBalance = 14,
    HybridCoresetSwitch = 15,
    HybridMarginCoresetSwitch = 16,
    HybridCoresetPruning = 17,
    // P2-AL2 curriculum variants (diagnose easy-first negative)
    CurriculumEasyFirstBalanced = 18,
    CurriculumEasyToHardDiverse = 19,
    // P2-AL2 self-training / KD variant anchors (pipeline handled in driver)
    VerifiedDistillDiverse = 20,
    VerifiedDistillSoft = 21,
    UnlabeledOnlyDistill = 22,
};

const char* selector2_name(Selector2 sel) noexcept;
bool parse_selector2(const std::string& name, Selector2& out) noexcept;
bool selector2_is_control(Selector2 sel) noexcept;
bool selector2_is_mechanism(Selector2 sel) noexcept;
bool selector2_uses_teacher(Selector2 sel) noexcept;

// Deterministic limited greedy farthest-first k-center ranking. First
// `limit` entries are exactly the prefix of p2al::coreset_ranking when the
// same available/seed sets are supplied (covered by unit cutwire).
std::vector<int> coreset_ranking_limited(
    const std::vector<std::vector<double>>& X,
    const std::vector<bool>& available,
    const std::vector<int>& seed_indices,
    int limit);

// Extended selector entry point. Never reads ground-truth candidate labels;
// enforces max_items and max_tokens via p2al::greedy_fill.
std::vector<int> select_indices2(Selector2 sel, const SelectionInput& in);

// ---------------------------------------------------------------------------
// Linear softmax student (no hidden layer)
// ---------------------------------------------------------------------------
struct LinearModel {
    int din = 0;
    int classes = 0;
    std::vector<double> W; // classes x din row-major
    std::vector<double> b; // classes
};

std::size_t linear_param_count(const LinearModel& m) noexcept;
double linear_macs(const LinearModel& m) noexcept;
LinearModel make_linear(int din, int classes, std::uint64_t init_seed);
ForwardResult linear_forward(const LinearModel& m, const std::vector<double>& x,
                             double temperature = 1.0);
LinearModel train_linear(const LabeledSet& data, int din, int classes,
                         std::uint64_t init_seed, const TrainConfig& cfg);
EvalMetrics evaluate_linear(const LinearModel& m,
                            const std::vector<std::vector<double>>& X,
                            const std::vector<int>& y, double temperature = 1.0);

// ---------------------------------------------------------------------------
// Embedding-centroid student: L2-normalized feature/prototype model (no
// gradient training; class prototypes are weighted means of labeled
// embeddings). Deterministic and cheap; used as an embedding-family baseline.
// ---------------------------------------------------------------------------
struct CentroidModel {
    int dim = 0;
    int classes = 0;
    double temperature = 12.0;
    std::vector<std::vector<double>> prototypes; // classes x dim (unit norm)
    std::vector<int> counts;                      // labeled count/class
};

std::size_t centroid_param_count(const CentroidModel& m) noexcept;
double centroid_macs(const CentroidModel& m) noexcept;
CentroidModel fit_centroid(const LabeledSet& data, int dim, int classes,
                           double temperature = 12.0);
ForwardResult centroid_forward(const CentroidModel& m,
                               const std::vector<double>& x,
                               double temperature = 1.0);
EvalMetrics evaluate_centroid(const CentroidModel& m,
                              const std::vector<std::vector<double>>& X,
                              const std::vector<int>& y, double temperature = 1.0);

// ---------------------------------------------------------------------------
// Tiny transformer student: 1-block single-head self-attention over feature
// tokens (D split into seq chunks), residual tanh, mean pool, linear head.
// Full-batch deterministic Adam. Backprop verified by finite-difference
// gradient cutwire in tests.
// ---------------------------------------------------------------------------
struct TinyTransformer {
    int din = 0;
    int classes = 0;
    int seq = 8;
    int token_dim = 0;
    int dmodel = 16;
    std::vector<double> We;   // dmodel x token_dim (shared across positions)
    std::vector<double> be;   // dmodel
    std::vector<double> pos;  // seq x dmodel
    std::vector<double> Wq;   // dmodel x dmodel
    std::vector<double> Wk;
    std::vector<double> Wv;
    std::vector<double> Wo;
    std::vector<double> Wc;   // classes x dmodel
    std::vector<double> bc;   // classes
};

std::size_t transformer_param_count(const TinyTransformer& m) noexcept;
double transformer_macs(const TinyTransformer& m) noexcept;
TinyTransformer make_transformer(int din, int classes, int seq, int dmodel,
                                 std::uint64_t init_seed);
ForwardResult transformer_forward(const TinyTransformer& m,
                                  const std::vector<double>& x,
                                  double temperature = 1.0);
TinyTransformer train_transformer(const LabeledSet& data, int din, int classes,
                                  int seq, int dmodel, std::uint64_t init_seed,
                                  const TrainConfig& cfg);
EvalMetrics evaluate_transformer(const TinyTransformer& m,
                                 const std::vector<std::vector<double>>& X,
                                 const std::vector<int>& y, double temperature = 1.0);

// Finite-difference gradient check for one transformer training step; returns
// max relative error between analytic and numeric gradient on sampled params.
double transformer_gradient_check(const TinyTransformer& m, const LabeledSet& data,
                                  int samples = 12);

// Generic probability-row evaluator (NLL/ECE/accuracy) for any model family.
EvalMetrics evaluate_prob_rows(const std::vector<std::vector<double>>& probs,
                               const std::vector<int>& y);

} // namespace p2al2
} // namespace frontier
} // namespace cyber
