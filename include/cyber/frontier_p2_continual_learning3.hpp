#pragma once

// -----------------------------------------------------------------------------
// frontier_p2_continual_learning3.hpp - P2-CL3 Phase-2 R&D additions targeting
// the P2-CL2 negatives (real corpus, interleaved streams, same-domain guard) and
// the balanced-mixture assumption:
//
//   * AdaptiveBoundaryDetector: scale-invariant online change-point detector
//     (per-feature global standardization before the reference/window score);
//   * MixtureShiftRouter: EM estimation of a shared covariate shift plus task
//     mixture weights (relaxes the equal-mixture assumption of P2-CL2);
//   * FullCovGenerativeReplay: class-conditional/regression full-covariance
//     (shrunk) Gaussian summary sampler with deterministic Cholesky draws;
//   * feature-TSV loader/builder for real embedding/feature corpora prepared by
//     the owned deterministic Python prep script (P2-CL3 only).
//
// Classical CPU arithmetic only; deterministic; no network/time/thread/GPU/
// secret access. Only the explicit loader reads a caller-given TSV file.
// Private R&D; not production-wired. Reuses P2-CL1/P2-CL2 primitives unchanged.
// -----------------------------------------------------------------------------

#include "cyber/frontier_p2_continual_learning2.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2cl3 {

using p2cl1::Dataset;
using p2cl1::LossKind;
using p2cl1::Rng;
using p2cl1::Task;
using p2cl1::TaskSpec;
using p2cl2::PrototypeModel;
using p2cl1::kNumTasks;
using p2cl1::kTaskDim;
using p2cl1::kTaskOut;

// ---------------------------------------------------------------------------
// AdaptiveBoundaryDetector
// ---------------------------------------------------------------------------
// Same sliding-window reference/window statistic as P2CL2 BoundaryDetector, but
// each dimension is standardized by the running global mean/variance of the
// observed stream before scoring. This makes the threshold invariant to
// per-feature scale (real embeddings/features) while keeping the exact
// deterministic arithmetic and streaming memory shape.
class AdaptiveBoundaryDetector {
public:
    AdaptiveBoundaryDetector(int window = 24, int hop = 4, double threshold = 14.0,
                             int min_segment = 24, double var_floor = 0.25);

    void reset();
    bool observe(const double * x);

    int boundary_index() const { return last_boundary_; }
    double last_statistic() const { return last_stat_; }
    int detections() const { return detections_; }
    int seen() const { return seen_; }
    int window() const { return window_; }
    int hop() const { return hop_; }
    double threshold() const { return threshold_; }
    double var_floor() const { return var_floor_; }
    int min_segment() const { return min_segment_; }

    // Ring window fp64 + segment/window sums (4 vectors) + global Welford
    // stats (2 vectors) + metadata.
    std::size_t bytes() const;

private:
    void reset_segment_from_window();

    int window_ = 24;
    int hop_ = 4;
    double threshold_ = 14.0;
    int min_segment_ = 24;
    double var_floor_ = 0.25;

    int seen_ = 0;
    int detections_ = 0;
    int last_boundary_ = -1;
    double last_stat_ = 0.0;

    // Global running mean/m2 (Welford) used for per-feature standardization.
    int gn_ = 0;
    std::array<double, kTaskDim> gmean_{};
    std::array<double, kTaskDim> gm2_{};

    // Segment sufficient stats (raw feature space, from segment start).
    int seg_n_ = 0;
    std::array<double, kTaskDim> seg_sum_{};
    std::array<double, kTaskDim> seg_sumsq_{};

    // Trailing window raw ring buffer and sums.
    std::vector<std::array<double, kTaskDim>> ring_;
    int ring_pos_ = 0;
    int ring_n_ = 0;
    std::array<double, kTaskDim> win_sum_{};
    std::array<double, kTaskDim> win_sumsq_{};
    int since_detect_ = 0;
};

// ---------------------------------------------------------------------------
// MixtureShiftRouter
// ---------------------------------------------------------------------------
struct MixtureShiftFit {
    std::array<double, kTaskDim> shift{};
    std::array<double, kNumTasks> weights{};
    double loglik = 0.0;
    int iters = 0;
    bool valid = false;
};

class MixtureShiftRouter {
public:
    MixtureShiftRouter() = default;

    // EM over segment means y_j (computed from a transductive unlabeled stream)
    // with observed segment sizes n_j and prototype centroids mu_t. Model:
    //   y_j = shift + mu_{t_j} + eps,  eps ~ N(0, (sigma2/n_j) I)
    // Estimates the shared shift and sample-level task mixture weights without
    // assuming an equal mixture. segment means with n_j<=0 are ignored.
    MixtureShiftFit fit(const PrototypeModel & proto,
                        const std::vector<int> & seen,
                        const std::vector<std::array<double, kTaskDim>> & seg_means,
                        const std::vector<int> & seg_sizes,
                        double sigma2 = 1.0, int max_iters = 30,
                        double tol = 1e-9,
                        const std::array<double, kTaskDim> * feature_scale = nullptr) const;

    // Posterior argmax for one segment mean. Optional confidence (posterior
    // probability) and distance margin (d2 - d1)/(d2 + d1) in [0,1].
    int predict(const PrototypeModel & proto, const MixtureShiftFit & fit,
                const std::vector<int> & seen, const double * seg_mean,
                int seg_size, double sigma2 = 1.0,
                double * confidence = nullptr, double * margin = nullptr,
                const std::array<double, kTaskDim> * feature_scale = nullptr) const;

    // Fitted shift (kTaskDim) + weights (kNumTasks) fp64 state.
    std::size_t bytes() const {
        return static_cast<std::size_t>(kTaskDim + kNumTasks) * sizeof(double);
    }
};

// ---------------------------------------------------------------------------
// FullCovGenerativeReplay
// ---------------------------------------------------------------------------
class FullCovGenerativeReplay {
public:
    FullCovGenerativeReplay() = default;

    void observe(int task, const TaskSpec & spec, const double * x,
                 const double * y);

    bool has_task(int task) const;
    int count(int task) const;

    // Draw one pseudo-sample with deterministic Rng. Classification: empirical
    // class selection + shrunk full-covariance Gaussian x and one-hot label.
    // Regression: joint [x,y] shrunk full-covariance Gaussian.
    void sample(int task, const TaskSpec & spec, Rng & rng, double * x,
                double * y) const;

    // Conservative fixed accounting of all allocated moment arrays/classes.
    std::size_t bytes() const;

private:
    static constexpr int kMaxCls = kTaskOut;
    static constexpr int kJoint = kTaskDim + kTaskOut;

    struct ClsStats {
        int n = 0;
        std::array<double, kTaskDim> mean{};
        // Co-moment C = sum_i (x_i - mean)(x_i - mean)^T; divided by n-1.
        std::array<std::array<double, kTaskDim>, kTaskDim> cov{};
    };
    struct RegStats {
        int n = 0;
        std::array<double, kJoint> mean{};
        std::array<std::array<double, kJoint>, kJoint> cov{};
    };

    static void welford_update(int & n, std::array<double, kTaskDim> & mean,
                               std::array<std::array<double, kTaskDim>, kTaskDim> & cov,
                               const double * x);
    static void welford_update_joint(int & n, std::array<double, kJoint> & mean,
                                     std::array<std::array<double, kJoint>, kJoint> & cov,
                                     const double * v);

    std::array<int, kNumTasks> count_{};
    std::array<std::array<ClsStats, kMaxCls>, kNumTasks> cls_{};
    std::array<RegStats, kNumTasks> reg_{};
};

// ---------------------------------------------------------------------------
// Feature TSV corpus loader (owned P2-CL3 real-embedding/feature corpora)
// ---------------------------------------------------------------------------
struct FeatureRow {
    int task = 0;
    int label = 0;
    int split = 0;  // 0 train, 1 test, 2 ood
    std::array<double, kTaskDim> feat{};
};

// Format: task_id\tlabel_id\tsplit\tf0\t...\tf7 (split: train|test|ood or
// 0|1|2; blank/# lines ignored). Returns false and sets err on malformed data
// or missing file; all feature values must be finite.
bool load_feature_tsv(const std::string & path, std::vector<FeatureRow> & rows,
                      std::string & err);

// Build Task objects from feature rows (classification; active classes inferred
// as max label + 1 per task, capped at kTaskOut). Tasks without rows skipped.
std::vector<Task> build_feature_tasks(const std::vector<FeatureRow> & rows);

}  // namespace p2cl3
}  // namespace frontier
}  // namespace cyber
