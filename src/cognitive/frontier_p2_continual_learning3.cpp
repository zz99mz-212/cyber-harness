#include "cyber/frontier_p2_continual_learning3.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2cl3 {

namespace {

bool valid_task(int task) { return task >= 0 && task < kNumTasks; }
double sq(double v) { return v * v; }

bool parse_double_strict(const std::string & s, double & out) {
    if (s.empty()) return false;
    char * end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (end == s.c_str()) return false;
    while (*end != '\0') {
        if (*end != ' ' && *end != '\t' && *end != '\r') return false;
        ++end;
    }
    if (!std::isfinite(v)) return false;
    out = v;
    return true;
}

bool parse_int_strict(const std::string & s, int & out) {
    if (s.empty()) return false;
    char * end = nullptr;
    const long v = std::strtol(s.c_str(), &end, 10);
    if (end == s.c_str()) return false;
    while (*end != '\0') {
        if (*end != ' ' && *end != '\t' && *end != '\r') return false;
        ++end;
    }
    out = static_cast<int>(v);
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// AdaptiveBoundaryDetector
// ---------------------------------------------------------------------------
AdaptiveBoundaryDetector::AdaptiveBoundaryDetector(int window, int hop,
                                                   double threshold,
                                                   int min_segment,
                                                   double var_floor)
    : window_(std::max(2, window)),
      hop_(std::max(1, hop)),
      threshold_(threshold),
      min_segment_(std::max(4, min_segment)),
      var_floor_(std::max(1e-6, var_floor)),
      ring_(static_cast<std::size_t>(std::max(2, window))) {
    reset();
}

void AdaptiveBoundaryDetector::reset() {
    seen_ = 0;
    detections_ = 0;
    last_boundary_ = -1;
    last_stat_ = 0.0;
    gn_ = 0;
    gmean_.fill(0.0);
    gm2_.fill(0.0);
    seg_n_ = 0;
    seg_sum_.fill(0.0);
    seg_sumsq_.fill(0.0);
    for (auto & r : ring_) r.fill(0.0);
    ring_pos_ = 0;
    ring_n_ = 0;
    win_sum_.fill(0.0);
    win_sumsq_.fill(0.0);
    since_detect_ = 0;
}

void AdaptiveBoundaryDetector::reset_segment_from_window() {
    // Trailing window becomes the start of the new segment (raw space).
    seg_n_ = ring_n_;
    seg_sum_ = win_sum_;
    seg_sumsq_ = win_sumsq_;
    for (auto & r : ring_) r.fill(0.0);
    ring_pos_ = 0;
    ring_n_ = 0;
    win_sum_.fill(0.0);
    win_sumsq_.fill(0.0);
    since_detect_ = 0;
}

bool AdaptiveBoundaryDetector::observe(const double * x) {
    if (x == nullptr) return false;
    const int idx = seen_;
    ++seen_;

    // Online global mean/variance (raw space) for scale invariance.
    ++gn_;
    const double ginv = 1.0 / static_cast<double>(gn_);
    for (int d = 0; d < kTaskDim; ++d) {
        const std::size_t di = static_cast<std::size_t>(d);
        const double delta = x[d] - gmean_[di];
        gmean_[di] += delta * ginv;
        gm2_[di] += delta * (x[d] - gmean_[di]);
    }

    // Segment raw sufficient statistics.
    seg_n_ += 1;
    for (int d = 0; d < kTaskDim; ++d) {
        const std::size_t di = static_cast<std::size_t>(d);
        seg_sum_[di] += x[d];
        seg_sumsq_[di] += x[d] * x[d];
    }

    // Trailing raw window ring.
    if (ring_n_ < window_) {
        std::array<double, kTaskDim> row{};
        for (int d = 0; d < kTaskDim; ++d)
            row[static_cast<std::size_t>(d)] = x[d];
        ring_[static_cast<std::size_t>(ring_pos_)] = row;
        ring_pos_ = (ring_pos_ + 1) % window_;
        ring_n_ += 1;
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t di = static_cast<std::size_t>(d);
            win_sum_[di] += x[d];
            win_sumsq_[di] += x[d] * x[d];
        }
    } else {
        const auto & old = ring_[static_cast<std::size_t>(ring_pos_)];
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t di = static_cast<std::size_t>(d);
            win_sum_[di] -= old[di];
            win_sumsq_[di] -= old[di] * old[di];
            win_sum_[di] += x[d];
            win_sumsq_[di] += x[d] * x[d];
        }
        std::array<double, kTaskDim> row{};
        for (int d = 0; d < kTaskDim; ++d)
            row[static_cast<std::size_t>(d)] = x[d];
        ring_[static_cast<std::size_t>(ring_pos_)] = row;
        ring_pos_ = (ring_pos_ + 1) % window_;
    }

    if (ring_n_ < window_) return false;
    ++since_detect_;
    if ((idx + 1) % hop_ != 0) return false;
    const int n_ref = seg_n_ - ring_n_;
    if (n_ref < min_segment_ || since_detect_ < min_segment_) return false;

    double stat = 0.0;
    const double win_frac = 1.0 / static_cast<double>(ring_n_);
    const double ref_frac = 1.0 / static_cast<double>(n_ref);
    for (int d = 0; d < kTaskDim; ++d) {
        const std::size_t di = static_cast<std::size_t>(d);
        const double ref_sum = seg_sum_[di] - win_sum_[di];
        const double ref_sumsq = seg_sumsq_[di] - win_sumsq_[di];
        const double ref_mean = ref_sum / static_cast<double>(n_ref);
        const double ref_var =
            std::max(0.0, ref_sumsq / static_cast<double>(n_ref) - sq(ref_mean));
        const double win_mean = win_sum_[di] / static_cast<double>(ring_n_);
        const double gvar = gn_ > 1 ? gm2_[di] / static_cast<double>(gn_ - 1) : 0.0;
        const double gvar_safe = std::max(gvar, 1e-12);
        const double gscale = std::sqrt(gvar_safe);
        const double ref_mean_z = (ref_mean - gmean_[di]) / gscale;
        const double win_mean_z = (win_mean - gmean_[di]) / gscale;
        const double ref_var_z = ref_var / gvar_safe;
        const double v = ref_var_z + var_floor_;
        stat += sq(win_mean_z - ref_mean_z) /
                (v * (win_frac + ref_frac) + 1e-9);
    }
    last_stat_ = stat;
    if (stat > threshold_) {
        detections_ += 1;
        last_boundary_ = std::max(0, idx - ring_n_ + 1);
        reset_segment_from_window();
        return true;
    }
    return false;
}

std::size_t AdaptiveBoundaryDetector::bytes() const {
    return ring_.size() * kTaskDim * sizeof(double) +
           static_cast<std::size_t>(6 * kTaskDim) * sizeof(double) + 128;
}

// ---------------------------------------------------------------------------
// MixtureShiftRouter
// ---------------------------------------------------------------------------
MixtureShiftFit MixtureShiftRouter::fit(
    const PrototypeModel & proto, const std::vector<int> & seen,
    const std::vector<std::array<double, kTaskDim>> & seg_means,
    const std::vector<int> & seg_sizes, double sigma2, int max_iters,
    double tol, const std::array<double, kTaskDim> * feature_scale) const {
    MixtureShiftFit fit;
    std::vector<int> tasks;
    for (int t : seen)
        if (valid_task(t) && proto.has_task(t) &&
            std::find(tasks.begin(), tasks.end(), t) == tasks.end())
            tasks.push_back(t);
    if (tasks.empty() || seg_means.empty()) return fit;
    if (sigma2 <= 1e-9 || !std::isfinite(sigma2)) sigma2 = 1.0;
    const int K = static_cast<int>(tasks.size());
    std::vector<std::array<double, kTaskDim>> mu(static_cast<std::size_t>(K));
    for (int k = 0; k < K; ++k) {
        double c[kTaskDim] = {0};
        if (!proto.centroid(tasks[static_cast<std::size_t>(k)], c)) return fit;
        for (int d = 0; d < kTaskDim; ++d)
            mu[static_cast<std::size_t>(k)][static_cast<std::size_t>(d)] = c[d];
    }
    struct Seg {
        std::array<double, kTaskDim> y{};
        int n = 0;
    };
    std::vector<Seg> segs;
    for (std::size_t j = 0; j < seg_means.size(); ++j) {
        const int n = j < seg_sizes.size() ? seg_sizes[j] : 1;
        if (n <= 0) continue;
        segs.push_back(Seg{seg_means[j], n});
    }
    if (segs.empty()) return fit;

    std::array<double, kTaskDim> sc{};
    for (int d = 0; d < kTaskDim; ++d) {
        const double s = feature_scale ? (*feature_scale)[static_cast<std::size_t>(d)] : 1.0;
        sc[static_cast<std::size_t>(d)] = (std::isfinite(s) && s > 1e-9) ? s : 1.0;
    }
    for (int k = 0; k < K; ++k)
        for (int d = 0; d < kTaskDim; ++d)
            mu[static_cast<std::size_t>(k)][static_cast<std::size_t>(d)] /=
                sc[static_cast<std::size_t>(d)];
    for (auto & s : segs)
        for (int d = 0; d < kTaskDim; ++d)
            s.y[static_cast<std::size_t>(d)] /= sc[static_cast<std::size_t>(d)];

    fit.shift.fill(0.0);
    double total_n = 0.0;
    for (const auto & s : segs) total_n += static_cast<double>(s.n);
    if (total_n <= 0.0) return fit;
    // Initialize the shared shift from the sample-weighted stream mean minus
    // the equal-weight centroid mean (P2-CL2's balanced estimate). EM then
    // corrects both shift and mixture weights away from equal weighting.
    for (const auto & s : segs)
        for (int d = 0; d < kTaskDim; ++d)
            fit.shift[static_cast<std::size_t>(d)] +=
                static_cast<double>(s.n) *
                s.y[static_cast<std::size_t>(d)] / total_n;
    for (int k = 0; k < K; ++k)
        for (int d = 0; d < kTaskDim; ++d)
            fit.shift[static_cast<std::size_t>(d)] -=
                mu[static_cast<std::size_t>(k)][static_cast<std::size_t>(d)] /
                static_cast<double>(K);
    fit.weights.fill(0.0);
    for (int k = 0; k < K; ++k)
        fit.weights[static_cast<std::size_t>(tasks[static_cast<std::size_t>(k)])] =
            1.0 / static_cast<double>(K);

    const int J = static_cast<int>(segs.size());
    std::vector<double> resp(static_cast<std::size_t>(J) * static_cast<std::size_t>(K), 0.0);
    int iters_done = 0;
    for (int it = 0; it < std::max(1, max_iters); ++it) {
        iters_done = it + 1;
        std::vector<double> wsum(static_cast<std::size_t>(K), 0.0);
        std::array<double, kTaskDim> num{};
        num.fill(0.0);
        double loglik = 0.0;
        for (int j = 0; j < J; ++j) {
            const Seg & s = segs[static_cast<std::size_t>(j)];
            std::vector<double> logits(static_cast<std::size_t>(K), 0.0);
            double maxlog = -std::numeric_limits<double>::infinity();
            for (int k = 0; k < K; ++k) {
                const int tid = tasks[static_cast<std::size_t>(k)];
                const double w = std::max(fit.weights[static_cast<std::size_t>(tid)], 1e-300);
                double dd = 0.0;
                for (int d = 0; d < kTaskDim; ++d) {
                    const std::size_t di = static_cast<std::size_t>(d);
                    const double z = s.y[di] - fit.shift[di] -
                                     mu[static_cast<std::size_t>(k)][di];
                    dd += z * z;
                }
                const double lp = std::log(w) -
                                  (static_cast<double>(s.n) / (2.0 * sigma2)) * dd;
                logits[static_cast<std::size_t>(k)] = lp;
                if (lp > maxlog) maxlog = lp;
            }
            double ssum = 0.0;
            for (int k = 0; k < K; ++k) {
                const double e = std::exp(logits[static_cast<std::size_t>(k)] - maxlog);
                resp[static_cast<std::size_t>(j) * static_cast<std::size_t>(K) +
                     static_cast<std::size_t>(k)] = e;
                ssum += e;
            }
            const double inv_sum = ssum > 0.0 ? 1.0 / ssum : 0.0;
            loglik += maxlog + std::log(std::max(ssum, 1e-300));
            for (int k = 0; k < K; ++k) {
                const std::size_t ri =
                    static_cast<std::size_t>(j) * static_cast<std::size_t>(K) +
                    static_cast<std::size_t>(k);
                resp[ri] *= inv_sum;
                wsum[static_cast<std::size_t>(k)] +=
                    static_cast<double>(s.n) * resp[ri];
            }
            for (int d = 0; d < kTaskDim; ++d) {
                const std::size_t di = static_cast<std::size_t>(d);
                double expected_mu = 0.0;
                for (int k = 0; k < K; ++k) {
                    const std::size_t ri =
                        static_cast<std::size_t>(j) * static_cast<std::size_t>(K) +
                        static_cast<std::size_t>(k);
                    expected_mu += resp[ri] * mu[static_cast<std::size_t>(k)][di];
                }
                num[di] += static_cast<double>(s.n) * (s.y[di] - expected_mu);
            }
        }
        std::array<double, kTaskDim> new_shift{};
        for (int d = 0; d < kTaskDim; ++d)
            new_shift[static_cast<std::size_t>(d)] =
                num[static_cast<std::size_t>(d)] / total_n;
        std::array<double, kNumTasks> new_weights{};
        new_weights.fill(0.0);
        for (int k = 0; k < K; ++k) {
            const int tid = tasks[static_cast<std::size_t>(k)];
            new_weights[static_cast<std::size_t>(tid)] =
                wsum[static_cast<std::size_t>(k)] / total_n;
        }
        double change = 0.0;
        for (int d = 0; d < kTaskDim; ++d)
            change = std::max(change,
                              std::abs(new_shift[static_cast<std::size_t>(d)] -
                                       fit.shift[static_cast<std::size_t>(d)]));
        for (int k = 0; k < K; ++k) {
            const int tid = tasks[static_cast<std::size_t>(k)];
            change = std::max(
                change, std::abs(new_weights[static_cast<std::size_t>(tid)] -
                                 fit.weights[static_cast<std::size_t>(tid)]));
        }
        fit.shift = new_shift;
        fit.weights = new_weights;
        fit.loglik = loglik;
        if (change < tol) break;
    }
    fit.iters = iters_done;
    fit.valid = true;
    return fit;
}

int MixtureShiftRouter::predict(const PrototypeModel & proto,
                                const MixtureShiftFit & fit,
                                const std::vector<int> & seen,
                                const double * seg_mean, int seg_size,
                                double sigma2, double * confidence,
                                double * margin,
                                const std::array<double, kTaskDim> * feature_scale) const {
    if (confidence) *confidence = 0.0;
    if (margin) *margin = 0.0;
    if (!fit.valid || seg_mean == nullptr) return -1;
    if (sigma2 <= 1e-9 || !std::isfinite(sigma2)) sigma2 = 1.0;
    std::array<double, kTaskDim> sc{};
    for (int d = 0; d < kTaskDim; ++d) {
        const double s = feature_scale ? (*feature_scale)[static_cast<std::size_t>(d)] : 1.0;
        sc[static_cast<std::size_t>(d)] = (std::isfinite(s) && s > 1e-9) ? s : 1.0;
    }
    std::vector<int> tasks;
    for (int t : seen)
        if (valid_task(t) && proto.has_task(t) &&
            std::find(tasks.begin(), tasks.end(), t) == tasks.end())
            tasks.push_back(t);
    if (tasks.empty()) return -1;
    double best_d2 = std::numeric_limits<double>::infinity();
    double second_d2 = std::numeric_limits<double>::infinity();
    int best = -1;
    for (int t : tasks) {
        double c[kTaskDim] = {0};
        if (!proto.centroid(t, c)) continue;
        double d2 = 0.0;
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t di = static_cast<std::size_t>(d);
            const double z = seg_mean[di] / sc[di] - fit.shift[di] -
                             c[di] / sc[di];
            d2 += z * z;
        }
        if (d2 < best_d2 - 1e-15 ||
            (std::abs(d2 - best_d2) <= 1e-15 && (best < 0 || t < best))) {
            second_d2 = best_d2;
            best_d2 = d2;
            best = t;
        } else if (d2 < second_d2) {
            second_d2 = d2;
        }
    }
    if (best < 0) return -1;
    if (margin) {
        if (std::isfinite(second_d2))
            *margin = (second_d2 - best_d2) / (second_d2 + best_d2 + 1e-12);
        else
            *margin = 1.0;
    }
    // Posterior confidence among the seen tasks using fitted weights.
    const double n = static_cast<double>(std::max(1, seg_size));
    double maxlog = -std::numeric_limits<double>::infinity();
    std::vector<double> logits(static_cast<std::size_t>(tasks.size()), 0.0);
    for (std::size_t k = 0; k < tasks.size(); ++k) {
        const int t = tasks[k];
        double c[kTaskDim] = {0};
        proto.centroid(t, c);
        double d2 = 0.0;
        for (int d = 0; d < kTaskDim; ++d) {
            const std::size_t di = static_cast<std::size_t>(d);
            const double z = seg_mean[di] / sc[di] - fit.shift[di] -
                             c[di] / sc[di];
            d2 += z * z;
        }
        const double w = std::max(fit.weights[static_cast<std::size_t>(t)], 1e-300);
        const double lp = std::log(w) - (n / (2.0 * sigma2)) * d2;
        logits[k] = lp;
        if (lp > maxlog) maxlog = lp;
    }
    double ssum = 0.0;
    for (double lp : logits) ssum += std::exp(lp - maxlog);
    double bestpost = 0.0;
    for (std::size_t k = 0; k < tasks.size(); ++k) {
        if (tasks[k] == best) {
            bestpost = std::exp(logits[k] - maxlog) / std::max(ssum, 1e-300);
            break;
        }
    }
    if (confidence) *confidence = bestpost;
    return best;
}

// ---------------------------------------------------------------------------
// FullCovGenerativeReplay
// ---------------------------------------------------------------------------
void FullCovGenerativeReplay::welford_update(
    int & n, std::array<double, kTaskDim> & mean,
    std::array<std::array<double, kTaskDim>, kTaskDim> & cov,
    const double * x) {
    ++n;
    const double inv = 1.0 / static_cast<double>(n);
    std::array<double, kTaskDim> delta{};
    std::array<double, kTaskDim> delta2{};
    for (int i = 0; i < kTaskDim; ++i) {
        const std::size_t ii = static_cast<std::size_t>(i);
        delta[ii] = x[i] - mean[ii];
        mean[ii] += delta[ii] * inv;
    }
    for (int i = 0; i < kTaskDim; ++i)
        delta2[static_cast<std::size_t>(i)] =
            x[i] - mean[static_cast<std::size_t>(i)];
    for (int i = 0; i < kTaskDim; ++i)
        for (int j = 0; j < kTaskDim; ++j)
            cov[static_cast<std::size_t>(i)][static_cast<std::size_t>(j)] +=
                delta[static_cast<std::size_t>(i)] *
                delta2[static_cast<std::size_t>(j)];
}

void FullCovGenerativeReplay::welford_update_joint(
    int & n, std::array<double, kJoint> & mean,
    std::array<std::array<double, kJoint>, kJoint> & cov,
    const double * v) {
    ++n;
    const double inv = 1.0 / static_cast<double>(n);
    std::array<double, kJoint> delta{};
    std::array<double, kJoint> delta2{};
    for (int i = 0; i < kJoint; ++i) {
        const std::size_t ii = static_cast<std::size_t>(i);
        delta[ii] = v[i] - mean[ii];
        mean[ii] += delta[ii] * inv;
    }
    for (int i = 0; i < kJoint; ++i)
        delta2[static_cast<std::size_t>(i)] =
            v[i] - mean[static_cast<std::size_t>(i)];
    for (int i = 0; i < kJoint; ++i)
        for (int j = 0; j < kJoint; ++j)
            cov[static_cast<std::size_t>(i)][static_cast<std::size_t>(j)] +=
                delta[static_cast<std::size_t>(i)] *
                delta2[static_cast<std::size_t>(j)];
}

void FullCovGenerativeReplay::observe(int task, const TaskSpec & spec,
                                      const double * x, const double * y) {
    if (!valid_task(task) || x == nullptr || y == nullptr)
        throw std::invalid_argument("FullCovGenerativeReplay::observe bad args");
    const std::size_t ti = static_cast<std::size_t>(task);
    count_[ti] += 1;
    if (spec.loss == LossKind::Classification) {
        int cls = 0;
        for (int c = 1; c < spec.active; ++c)
            if (y[c] > y[cls]) cls = c;
        if (cls < 0 || cls >= kMaxCls) cls = 0;
        ClsStats & st = cls_[ti][static_cast<std::size_t>(cls)];
        welford_update(st.n, st.mean, st.cov, x);
    } else {
        std::array<double, kJoint> v{};
        for (int d = 0; d < kTaskDim; ++d)
            v[static_cast<std::size_t>(d)] = x[d];
        for (int d = 0; d < kTaskOut; ++d)
            v[static_cast<std::size_t>(kTaskDim + d)] = y[d];
        RegStats & st = reg_[ti];
        welford_update_joint(st.n, st.mean, st.cov, v.data());
    }
}

bool FullCovGenerativeReplay::has_task(int task) const {
    return valid_task(task) && count_[static_cast<std::size_t>(task)] > 0;
}

int FullCovGenerativeReplay::count(int task) const {
    return valid_task(task) ? count_[static_cast<std::size_t>(task)] : 0;
}

namespace {

template <int D>
void cholesky_solve_dir(const std::array<std::array<double, D>, D> & a,
                        std::array<std::array<double, D>, D> & l) {
    for (int i = 0; i < D; ++i) l[static_cast<std::size_t>(i)].fill(0.0);
    for (int i = 0; i < D; ++i) {
        for (int j = 0; j <= i; ++j) {
            double s = a[static_cast<std::size_t>(i)][static_cast<std::size_t>(j)];
            for (int k = 0; k < j; ++k)
                s -= l[static_cast<std::size_t>(i)][static_cast<std::size_t>(k)] *
                     l[static_cast<std::size_t>(j)][static_cast<std::size_t>(k)];
            if (i == j)
                l[static_cast<std::size_t>(i)][static_cast<std::size_t>(j)] =
                    std::sqrt(std::max(s, 1e-9));
            else
                l[static_cast<std::size_t>(i)][static_cast<std::size_t>(j)] =
                    s / l[static_cast<std::size_t>(j)][static_cast<std::size_t>(j)];
        }
    }
}

}  // namespace

void FullCovGenerativeReplay::sample(int task, const TaskSpec & spec, Rng & rng,
                                     double * x, double * y) const {
    if (x == nullptr || y == nullptr) return;
    for (int d = 0; d < kTaskDim; ++d) x[d] = 0.0;
    for (int d = 0; d < kTaskOut; ++d) y[d] = 0.0;
    if (!valid_task(task)) return;
    const std::size_t ti = static_cast<std::size_t>(task);
    if (count_[ti] <= 0) return;
    const double floor_var = 0.25;
    const double shrink = 0.5;
    if (spec.loss == LossKind::Classification) {
        std::vector<int> classes;
        for (int c = 0; c < std::min(spec.active, kMaxCls); ++c)
            if (cls_[ti][static_cast<std::size_t>(c)].n > 0) classes.push_back(c);
        if (classes.empty()) return;
        const int cls = classes[static_cast<std::size_t>(
            rng.uniform_int(static_cast<int>(classes.size())))];
        const ClsStats & st = cls_[ti][static_cast<std::size_t>(cls)];
        std::array<std::array<double, kTaskDim>, kTaskDim> c{};
        for (int i = 0; i < kTaskDim; ++i) {
            for (int j = 0; j < kTaskDim; ++j) {
                const std::size_t ii = static_cast<std::size_t>(i);
                const std::size_t jj = static_cast<std::size_t>(j);
                const double emp =
                    st.n > 1 ? st.cov[ii][jj] / static_cast<double>(st.n - 1) : 0.0;
                double v = shrink * emp;
                if (i == j) v += shrink * std::max(0.0, emp) + floor_var;
                c[ii][jj] = v;
            }
        }
        std::array<std::array<double, kTaskDim>, kTaskDim> l{};
        cholesky_solve_dir<kTaskDim>(c, l);
        std::array<double, kTaskDim> z{};
        for (int i = 0; i < kTaskDim; ++i)
            z[static_cast<std::size_t>(i)] = rng.normal();
        for (int i = 0; i < kTaskDim; ++i) {
            double v = st.mean[static_cast<std::size_t>(i)];
            for (int j = 0; j <= i; ++j)
                v += l[static_cast<std::size_t>(i)][static_cast<std::size_t>(j)] *
                     z[static_cast<std::size_t>(j)];
            x[i] = v;
        }
        if (cls >= 0 && cls < kTaskOut) y[cls] = 1.0;
    } else {
        const RegStats & st = reg_[ti];
        std::array<std::array<double, kJoint>, kJoint> c{};
        for (int i = 0; i < kJoint; ++i) {
            for (int j = 0; j < kJoint; ++j) {
                const std::size_t ii = static_cast<std::size_t>(i);
                const std::size_t jj = static_cast<std::size_t>(j);
                const double emp =
                    st.n > 1 ? st.cov[ii][jj] / static_cast<double>(st.n - 1) : 0.0;
                double v = shrink * emp;
                if (i == j) v += shrink * std::max(0.0, emp) + 0.05;
                c[ii][jj] = v;
            }
        }
        std::array<std::array<double, kJoint>, kJoint> l{};
        cholesky_solve_dir<kJoint>(c, l);
        std::array<double, kJoint> z{};
        for (int i = 0; i < kJoint; ++i)
            z[static_cast<std::size_t>(i)] = rng.normal();
        std::array<double, kJoint> v{};
        for (int i = 0; i < kJoint; ++i) {
            double val = st.mean[static_cast<std::size_t>(i)];
            for (int j = 0; j <= i; ++j)
                val += l[static_cast<std::size_t>(i)][static_cast<std::size_t>(j)] *
                       z[static_cast<std::size_t>(j)];
            v[static_cast<std::size_t>(i)] = val;
        }
        for (int d = 0; d < kTaskDim; ++d) x[d] = v[static_cast<std::size_t>(d)];
        for (int c = 0; c < kTaskOut; ++c)
            y[c] = v[static_cast<std::size_t>(kTaskDim + c)];
    }
}

std::size_t FullCovGenerativeReplay::bytes() const {
    const std::size_t cls_arr =
        static_cast<std::size_t>(kNumTasks) * kMaxCls *
        (kTaskDim + kTaskDim * kTaskDim) * sizeof(double);
    const std::size_t cls_cnt =
        static_cast<std::size_t>(kNumTasks) * kMaxCls * sizeof(int);
    const std::size_t reg_arr =
        static_cast<std::size_t>(kNumTasks) *
        (kJoint + kJoint * kJoint) * sizeof(double);
    const std::size_t reg_cnt = static_cast<std::size_t>(kNumTasks) * sizeof(int);
    const std::size_t total_cnt = static_cast<std::size_t>(kNumTasks) * sizeof(int);
    return cls_arr + cls_cnt + reg_arr + reg_cnt + total_cnt;
}

// ---------------------------------------------------------------------------
// Feature TSV loader
// ---------------------------------------------------------------------------
bool load_feature_tsv(const std::string & path, std::vector<FeatureRow> & rows,
                      std::string & err) {
    rows.clear();
    std::ifstream f(path);
    if (!f) {
        err = "cannot open feature file: " + path;
        return false;
    }
    std::string line;
    int line_no = 0;
    while (std::getline(f, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> cols;
        std::size_t start = 0;
        while (true) {
            const std::size_t tab = line.find('\t', start);
            if (tab == std::string::npos) {
                cols.push_back(line.substr(start));
                break;
            }
            cols.push_back(line.substr(start, tab - start));
            start = tab + 1;
        }
        if (cols.size() != static_cast<std::size_t>(3 + kTaskDim)) {
            err = "malformed feature line " + std::to_string(line_no) +
                  " (expected 3+8 tab fields)";
            return false;
        }
        FeatureRow r;
        if (!parse_int_strict(cols[0], r.task) ||
            !parse_int_strict(cols[1], r.label)) {
            err = "bad numeric task/label at line " + std::to_string(line_no);
            return false;
        }
        if (r.task < 0 || r.task >= kNumTasks) {
            err = "task out of range at line " + std::to_string(line_no);
            return false;
        }
        if (r.label < 0 || r.label >= kTaskOut) {
            err = "label out of range at line " + std::to_string(line_no);
            return false;
        }
        const std::string & sp = cols[2];
        if (sp == "train" || sp == "0")
            r.split = 0;
        else if (sp == "test" || sp == "1")
            r.split = 1;
        else if (sp == "ood" || sp == "2")
            r.split = 2;
        else {
            err = "bad split at line " + std::to_string(line_no);
            return false;
        }
        for (int d = 0; d < kTaskDim; ++d) {
            double v = 0.0;
            if (!parse_double_strict(cols[static_cast<std::size_t>(3 + d)], v)) {
                err = "bad feature at line " + std::to_string(line_no);
                return false;
            }
            r.feat[static_cast<std::size_t>(d)] = v;
        }
        rows.push_back(r);
    }
    if (rows.empty()) {
        err = "feature file has no rows";
        return false;
    }
    return true;
}

std::vector<Task> build_feature_tasks(const std::vector<FeatureRow> & rows) {
    std::array<int, kNumTasks> max_label{};
    max_label.fill(-1);
    for (const auto & r : rows) {
        if (!valid_task(r.task) || r.label < 0 || r.label >= kTaskOut) continue;
        if (r.split < 0 || r.split > 2) continue;
        max_label[static_cast<std::size_t>(r.task)] =
            std::max(max_label[static_cast<std::size_t>(r.task)], r.label);
    }
    std::vector<Task> tasks(static_cast<std::size_t>(kNumTasks));
    for (int t = 0; t < kNumTasks; ++t) {
        Task & task = tasks[static_cast<std::size_t>(t)];
        task.spec.id = t;
        task.spec.name = "feature_corpus_" + std::to_string(t);
        task.spec.loss = LossKind::Classification;
        task.spec.active = std::min(kTaskOut, max_label[static_cast<std::size_t>(t)] + 1);
        task.spec.mean.fill(0.0);
        if (task.spec.active <= 0) task.spec.active = 0;
    }
    auto append = [&](Dataset & ds, const FeatureRow & r) {
        const std::size_t off = static_cast<std::size_t>(ds.n) * kTaskDim;
        ds.x.resize(off + kTaskDim);
        for (int d = 0; d < kTaskDim; ++d)
            ds.x[off + static_cast<std::size_t>(d)] =
                r.feat[static_cast<std::size_t>(d)];
        const std::size_t yoff = static_cast<std::size_t>(ds.n) * kTaskOut;
        ds.y.resize(yoff + kTaskOut, 0.0);
        if (r.label >= 0 && r.label < kTaskOut)
            ds.y[yoff + static_cast<std::size_t>(r.label)] = 1.0;
        ds.n += 1;
    };
    for (const auto & r : rows) {
        if (!valid_task(r.task) || r.label < 0 || r.label >= kTaskOut) continue;
        if (r.split < 0 || r.split > 2) continue;
        Task & task = tasks[static_cast<std::size_t>(r.task)];
        if (r.split == 0) append(task.train, r);
        else if (r.split == 1) append(task.test, r);
        else append(task.ood, r);
    }
    return tasks;
}

}  // namespace p2cl3
}  // namespace frontier
}  // namespace cyber
