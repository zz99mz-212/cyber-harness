#pragma once

// -----------------------------------------------------------------------------
// frontier_p2_continual_learning2.hpp - P2-CL2 Phase-2 R&D additions for
// task-agnostic continual adaptation and harder realistic streams.
//
// Reuses the deterministic P2-CL1 tiny-model primitives (SplitMix64 RNG, MLP,
// LoRA, prompt, replay buffers, losses, Adam) and adds:
//   * PrototypeModel: per-task input mean/variance prototypes with diagonal
//     Gaussian (Mahalanobis) and Euclidean routing scores;
//   * KeyBankRouter: per-task stored input keys with deterministic kNN routing;
//   * BoundaryDetector: unsupervised sliding-window change-point detector for
//     automatic sequence-boundary discovery (input-distribution shift);
//   * GenerativeReplayModel: per-task class-conditional / joint diagonal
//     Gaussian summary used to synthesize pseudo-replay samples;
//   * hard-stream helpers: same-domain suite (identical input marginal,
//     different label functions), deterministic label-noise corruption, and a
//     real text/code corpus feature extractor + task builder.
//
// Classical CPU arithmetic only; deterministic; no network/time/thread/GPU/
// secret access. Only the explicit load_corpus_tsv helper reads a caller-given
// corpus file; all other helpers are pure. Private R&D; not production-wired.
// -----------------------------------------------------------------------------

#include "cyber/frontier_p2_continual_learning.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2cl2 {

using p2cl1::Dataset;
using p2cl1::LossKind;
using p2cl1::Rng;
using p2cl1::Task;
using p2cl1::TaskSpec;
using p2cl1::kNumTasks;
using p2cl1::kTaskDim;
using p2cl1::kTaskOut;

// ---------------------------------------------------------------------------
// Input-output prototype router (task-agnostic; observes only x at eval)
// ---------------------------------------------------------------------------
class PrototypeModel {
public:
    PrototypeModel() = default;

    // Online sufficient statistics for one task input distribution.
    void observe(int task, const double * x);
    void observe_dataset(int task, const Dataset & ds);

    bool has_task(int task) const;
    int count(int task) const;
    // Copies the running input centroid (kTaskDim values) if observed.
    bool centroid(int task, double * out) const;

    // Lower is better. Diagonal Gaussian NLL-like score:
    //   sum_d ((x_d - mu_d)^2 / (var_d + var_floor) + log(var_d + var_floor))
    double gaussian_score(int task, const double * x, double var_floor) const;
    // Lower is better. Squared Euclidean distance to task centroid.
    double euclid_score(int task, const double * x) const;

    int predict_gaussian(const double * x, const std::vector<int> & seen,
                         double var_floor) const;
    int predict_euclid(const double * x, const std::vector<int> & seen) const;

    // Fixed storage: per task mean + variance (16 fp64) = 128 B/task.
    std::size_t bytes() const;

private:
    struct Stats {
        int n = 0;
        std::array<double, kTaskDim> mean{};
        std::array<double, kTaskDim> m2{};
    };
    std::array<Stats, kNumTasks> stats_{};
};

// ---------------------------------------------------------------------------
// Key-bank retrieval router (per-task stored x keys; deterministic kNN)
// ---------------------------------------------------------------------------
class KeyBankRouter {
public:
    KeyBankRouter() = default;

    void add_key(int task, const double * x);
    void add_keys_from_dataset(int task, const Dataset & ds, int num_keys, Rng & rng);
    void clear();

    int keys_for_task(int task) const;
    int total_keys() const;
    int predict(const double * x, const std::vector<int> & seen, int k) const;

    // Exact fp64 stored keys: total_keys * kTaskDim * 8 bytes.
    std::size_t bytes() const;

private:
    std::array<std::vector<std::array<double, kTaskDim>>, kNumTasks> keys_{};
};

// ---------------------------------------------------------------------------
// Automatic sequence-boundary detector (unsupervised input-shift statistic)
// ---------------------------------------------------------------------------
class BoundaryDetector {
public:
    BoundaryDetector(int window = 16, int hop = 4, double threshold = 20.0,
                     int min_segment = 24);

    void reset();

    // Feed one observation. Returns true on a newly detected boundary; the
    // estimated boundary index (0-based, in the fed stream) is written to
    // boundary_at or boundary_index(). The detection event fires after a
    // trailing window of new-segment samples has accrued.
    bool observe(const double * x);

    int boundary_index() const { return last_boundary_; }
    double last_statistic() const { return last_stat_; }
    int detections() const { return detections_; }
    int seen() const { return seen_; }
    int window() const { return window_; }
    int hop() const { return hop_; }
    double threshold() const { return threshold_; }
    int min_segment() const { return min_segment_; }

    // ~ window * dim fp64 + segment sufficient stats + metadata.
    std::size_t bytes() const;

private:
    void reset_segment_from_window();

    int window_ = 16;
    int hop_ = 4;
    double threshold_ = 20.0;
    int min_segment_ = 24;

    int seen_ = 0;
    int detections_ = 0;
    int last_boundary_ = -1;
    double last_stat_ = 0.0;

    // Segment sufficient stats (from segment start, including current window).
    int seg_n_ = 0;
    std::array<double, kTaskDim> seg_sum_{};
    std::array<double, kTaskDim> seg_sumsq_{};

    // Trailing window ring buffer.
    std::vector<std::array<double, kTaskDim>> ring_;
    int ring_pos_ = 0;
    int ring_n_ = 0;
    std::array<double, kTaskDim> win_sum_{};
    std::array<double, kTaskDim> win_sumsq_{};
    int since_detect_ = 0;
};

// Convenience: run detector over an offline stream and return boundary indices.
std::vector<int> detect_boundaries(
    const std::vector<std::array<double, kTaskDim>> & stream, int window,
    int hop, double threshold, int min_segment);

// ---------------------------------------------------------------------------
// Generative replay summary (class-conditional / joint diagonal Gaussian)
// ---------------------------------------------------------------------------
class GenerativeReplayModel {
public:
    GenerativeReplayModel() = default;

    void observe(int task, const TaskSpec & spec, const double * x,
                 const double * y);

    bool has_task(int task) const { return count_[static_cast<std::size_t>(task)] > 0; }
    int count(int task) const { return count_[static_cast<std::size_t>(task)]; }

    // Draw one pseudo-sample with deterministic rng. Classification: one-hot
    // label from an observed class; regression: joint diag Gaussian (x,y).
    void sample(int task, const TaskSpec & spec, Rng & rng, double * x,
                double * y) const;

    // Conservative fixed accounting for the allocated summary arrays (fp64).
    std::size_t bytes() const;

private:
    static constexpr int kMaxCls = kTaskOut;
    static constexpr int kJoint = kTaskDim + kTaskOut;

    std::array<int, kNumTasks> count_{};
    std::array<std::array<int, kMaxCls>, kNumTasks> cls_n_{};
    std::array<std::array<std::array<double, kTaskDim>, kMaxCls>, kNumTasks>
        cls_mean_{};
    std::array<std::array<std::array<double, kTaskDim>, kMaxCls>, kNumTasks>
        cls_m2_{};
    // Regression joint [x(8), y(8)] first/second moments.
    std::array<std::array<double, kJoint>, kNumTasks> reg_sum_{};
    std::array<std::array<double, kJoint>, kNumTasks> reg_sumsq_{};
};

// ---------------------------------------------------------------------------
// Harder-stream suite helpers
// ---------------------------------------------------------------------------
// Same input marginal across tasks (task mean shifts removed from x; labels
// unchanged -> task-specific label-function/threshold shifts with identical
// N(0,1) input distribution). Used to test input-only routing limits.
std::vector<Task> generate_same_domain_suite(std::uint64_t seed,
                                             int n_train = 128, int n_test = 128,
                                             int n_ood = 128);

// Deterministic label corruption on train split only:
//   classification: with prob rate replace label by a different active class
//   regression:     add N(0, (rate * 3.0)^2) noise to active outputs
std::vector<Task> corrupt_suite_labels(const std::vector<Task> & suite,
                                       double noise_rate, std::uint64_t seed);

// Real text/code corpus feature extraction: deterministic 8-d bounded features
// from raw snippet text (length, whitespace, case, digits, code/markdown
// punctuation, C++ keyword density, prose keyword density).
void extract_text_features(const std::string & text,
                           std::array<double, kTaskDim> & feat);

struct CorpusRow {
    int task = 0;
    int label = 0;
    int split = 0;  // 0 train, 1 test, 2 ood
    std::string text;
};

// Build Task objects from real-corpus rows (classification only; active classes
// inferred as max label + 1 per task, capped at kTaskOut). Empty tasks skipped.
std::vector<Task> build_real_corpus_tasks(const std::vector<CorpusRow> & rows);

// Parse the corpus TSV format (task_id\tlabel_id\tsplit\ttext; # comments).
// Returns false and sets err on malformed lines or missing file.
bool load_corpus_tsv(const std::string & path, std::vector<CorpusRow> & rows,
                     std::string & err);

}  // namespace p2cl2
}  // namespace frontier
}  // namespace cyber
