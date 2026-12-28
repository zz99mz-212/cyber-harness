#pragma once

// -----------------------------------------------------------------------------
// frontier_p2_active_learning.hpp - P2-AL1 Phase-2 R&D primitives for active
// learning, data curation, curriculum ordering and verified self-training.
//
// Clean-room, classical CPU, deterministic (SplitMix64 only), C++23 standard
// library, no filesystem/network/wall-clock/thread/GPU/secret access.
// This is an R&D module: a tiny synthetic/owned-corpus benchmark is NOT a
// live-LLM training claim and is NOT registered in production build/wiring.
//
// Primitives:
//   * deterministic tiny MLP trainer (full-batch Adam, cross-entropy, optional
//     soft targets / sample weights) for small student/teacher models;
//   * entropy / margin / least-confidence uncertainty, ensemble BALD mutual
//     information, expected-error-reduction proxy (uncertainty x hidden-feature
//     leverage), greedy k-center core-set, deterministic k-means cluster cover;
//   * stratified, uniform-stride, class-balanced, curriculum easy/hard/easy-to-
//     hard, data-pruning (clean + diverse), worst-case/anti-active and random
//     batch selectors with strict label/token budget enforcement;
//   * calibration metrics (accuracy, NLL, 10-bin ECE) and temperature fit;
//   * curation-plan manifest seam for workspace distillation/data plane with
//     fail-closed RED/NODATA states and budget/duplicate/digest cutwires.
//
// Selector API deliberately receives only features, current-model outputs and
// pool metadata - never the ground-truth labels of unlabeled candidates. The
// driver computes the separate oracle reference outside this API.
// -----------------------------------------------------------------------------

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2al {

// Deterministic SplitMix64; no std::random, no OS entropy, no time seed.
struct Rng {
    std::uint64_t state;
    explicit Rng(std::uint64_t seed);
    std::uint64_t next() noexcept;
    double unit() noexcept;
    double normal() noexcept;
};

// ---------------------------------------------------------------------------
// Tiny MLP model and deterministic full-batch trainer
// ---------------------------------------------------------------------------
struct Mlp {
    int din = 0;
    int hidden = 0;
    int classes = 0;
    // W1: hidden x din row-major; b1: hidden; W2: classes x hidden; b2: classes
    std::vector<double> W1;
    std::vector<double> b1;
    std::vector<double> W2;
    std::vector<double> b2;
};

struct ForwardResult {
    std::vector<double> hidden; // tanh features
    std::vector<double> logits;
    std::vector<double> probs;
};

std::size_t mlp_param_count(const Mlp& m) noexcept;
double mlp_macs(const Mlp& m) noexcept; // multiply-accumulates per sample

Mlp make_mlp(int din, int hidden, int classes, std::uint64_t init_seed);

// Forward pass (softmax over logits / temperature). temperature must be > 0.
ForwardResult mlp_forward(const Mlp& m, const std::vector<double>& x,
                          double temperature = 1.0);

struct TrainConfig {
    int epochs = 60;
    double lr = 0.02;
    double weight_decay = 1e-4;
    double label_smoothing = 0.0;
};

// A labeled/soft-labeled training set. `soft` is either empty or same size as
// X with K-length target distributions; `weight` is either empty or per-item.
struct LabeledSet {
    std::vector<std::vector<double>> X;
    std::vector<int> y;
    std::vector<std::vector<double>> soft;
    std::vector<double> weight;
};

Mlp train_mlp(const LabeledSet& data, int din, int hidden, int classes,
              std::uint64_t init_seed, const TrainConfig& cfg);

// Deterministic temperature scaling grid fit on (X, y); returns T in [0.25, 4].
double fit_temperature(const Mlp& m, const std::vector<std::vector<double>>& X,
                       const std::vector<int>& y);

// ---------------------------------------------------------------------------
// Metrics and uncertainty scores
// ---------------------------------------------------------------------------
struct EvalMetrics {
    double acc = 0.0;
    double nll = 0.0;
    double ece = 0.0;
    double mean_conf = 0.0;
    int n = 0;
};

int argmax_of(const std::vector<double>& v) noexcept;
double softmax_ce(const std::vector<double>& probs, int label) noexcept;
double predictive_entropy(const std::vector<double>& probs) noexcept;
double margin_score(const std::vector<double>& probs) noexcept; // top1 - top2
double least_confidence(const std::vector<double>& probs) noexcept; // 1 - max

EvalMetrics evaluate_mlp(const Mlp& m,
                         const std::vector<std::vector<double>>& X,
                         const std::vector<int>& y, double temperature = 1.0);

// Mutual information (BALD) per item over E ensemble member distributions.
// ensemble_probs[member][item][class]; returns vector of length n_items.
double bald_score(const std::vector<std::vector<double>>& member_probs) noexcept;
std::vector<double> bald_scores(
    const std::vector<std::vector<std::vector<double>>>& ensemble_probs);

// Expected-error-reduction proxy: sum_c p_c(1-p_c) * ||h||^2/(1+||h||^2).
// Larger = more expected model error reduction from a label query.
double eer_proxy_score(const std::vector<double>& probs,
                       const std::vector<double>& hidden) noexcept;

// ---------------------------------------------------------------------------
// Clustering / diversity primitives
// ---------------------------------------------------------------------------
struct KMeans {
    int k = 0;
    int dim = 0;
    std::vector<std::vector<double>> centers; // k x dim
    std::vector<int> assignment;              // n items
};

KMeans kmeans_fit(const std::vector<std::vector<double>>& X, int k,
                  std::uint64_t seed, int iters = 12);

double euclid_sq(const std::vector<double>& a, const std::vector<double>& b) noexcept;

// Ranking by greedy farthest-first k-center from seed_indices (or the pool mean
// when seed_indices is empty). Returns all available item indices ordered by
// selection priority.
std::vector<int> coreset_ranking(const std::vector<std::vector<double>>& X,
                                 const std::vector<bool>& available,
                                 const std::vector<int>& seed_indices);

// Deterministic RNG shuffle of candidate indices.
void shuffle_indices(std::vector<int>& indices, Rng& rng);

// ---------------------------------------------------------------------------
// Selectors
// ---------------------------------------------------------------------------
enum class Selector : std::uint8_t {
    Random = 0,
    Uniform = 1,
    Stratified = 2,
    UncertaintyEntropy = 3,
    UncertaintyMargin = 4,
    LeastConfidence = 5,
    DiversityCoreset = 6,
    DiversityCluster = 7,
    ExpectedErrorReductionProxy = 8,
    BaldEnsemble = 9,
    CurriculumEasyFirst = 10,
    CurriculumHardFirst = 11,
    CurriculumEasyToHard = 12,
    DataPruning = 13,
    ClassBalanced = 14,
    SelfTrainVerified = 15,
    SelfTrainUnverified = 16,
    SelfTrainVerifiedRandom = 17,
    NoReplay = 18,
    WorstCase = 19,
    ShuffledLabels = 20,
    KdTeacherSoft = 21,
    OracleUtility = 22,
};

const char* selector_name(Selector sel) noexcept;
bool parse_selector(const std::string& name, Selector& out) noexcept;
bool selector_is_reference(Selector sel) noexcept;
bool selector_is_control(Selector sel) noexcept;

struct SelectionInput {
    int n_pool = 0;
    int classes = 0;
    int hidden = 0;
    const std::vector<std::vector<double>>* features = nullptr;   // N x D
    const std::vector<bool>* labeled = nullptr;                   // N
    const std::vector<double>* token_cost = nullptr;              // N
    const std::vector<std::vector<double>>* model_probs = nullptr;  // N x K
    const std::vector<std::vector<double>>* model_hidden = nullptr; // N x H
    const std::vector<std::vector<std::vector<double>>>* ensemble_probs = nullptr;
    const std::vector<int>* predicted_class = nullptr;            // N
    const std::vector<double>* difficulty = nullptr;              // N
    const std::vector<int>* cluster_id = nullptr;                 // N
    int round = 0;
    int total_rounds = 1;
    int max_items = 0;
    double max_tokens = 0.0;
    Rng* rng = nullptr;
};

// Returns selected unlabeled pool indices (selection order). Never reads ground
// truth labels; enforces both max_items and max_tokens (each selected item's
// token_cost must fit in the remaining token budget). Deterministic for a
// given input/selector/seed.
std::vector<int> select_indices(Selector sel, const SelectionInput& in);

// Fill selection from a ranking, skipping labeled/duplicate/over-budget items.
std::vector<int> greedy_fill(const std::vector<int>& ranking,
                             const std::vector<bool>& labeled,
                             const std::vector<double>& token_cost,
                             int max_items, double max_tokens);

// ---------------------------------------------------------------------------
// Curation-plan manifest seam (workspace distillation / data plane)
// ---------------------------------------------------------------------------
struct CurationRow {
    std::string item_id;
    std::string source_sha256; // 64-hex
    int round = 0;
    std::string reason;
    double token_cost = 0.0;
};

struct CurationPlan {
    // "PASS:curation-plan" | "RED:budget-exceeded" | "RED:invalid-sha256" |
    // "RED:duplicate-item" | "RED:invalid-row" | "NODATA:empty-selection"
    std::string state = "NODATA:not-run";
    std::string policy;
    int label_queries = 0;
    double total_tokens = 0.0;
    int max_queries = 0;
    double max_tokens = 0.0;
    std::vector<CurationRow> rows;
    std::string to_json() const;
    bool ok() const noexcept { return state.rfind("PASS:", 0) == 0; }
};

bool is_sha256_hex(const std::string& s) noexcept;

CurationPlan build_curation_plan(const std::string& policy,
                                 const std::vector<CurationRow>& rows,
                                 int max_queries, double max_tokens);

} // namespace p2al
} // namespace frontier
} // namespace cyber
