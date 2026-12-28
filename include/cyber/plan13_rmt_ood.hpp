#pragma once

/* Plan 13 M13-06 / §19 / REQ-D13-15: bounded real model-training OOD
 * lead-time experiment for the random-matrix spectral tripwire.
 *
 * A deterministic small tanh MLP (16 -> 32 -> 4) is really trained by
 * mini-batch SGD on a synthetic 4-class Gaussian task.  Training stream has a
 * pre-registered distribution shift at epoch 28: from that epoch a spurious
 * feature x[8] becomes correlated with the class label (ramp 1 epoch to
 * alpha=2.5).  Held-out OOD validation has the spurious correlation reversed,
 * so a model that learns the shortcut degrades on OOD accuracy while its clean
 * validation loss takes longer to rise.
 *
 * Per epoch, after the training updates, the centered Pearson correlation
 * matrix P = D^{-1/2} A D^{-1/2} of the current 1024-sample training batch is
 * formed (the sample mean is removed before the second moment; an uncentered
 * second moment would mix a feature offset into the spectrum); the spectral
 * tripwire computes theta = lambda_max / lambda_+ with the shipped
 * cyber::rmt::evaluate() (n=1024, dims=16, sigma=1) and alarms in the
 * pre-registered band theta >= 1.25 (above the MP finite-size guard).  The
 * matched degree-sequence control is cyber::rmt::degree_control() on the same
 * P with threshold 2/sqrt(n).  Every run is one independent training
 * trajectory (seeded); 24 shifted runs and 24 null runs are evaluated by
 * default (48 >= 20).  The default seed base 0x13A13F00 is a fresh evaluation
 * seed set; the earlier bounded calibration probes used 0x13A13000.
 *
 * Pre-registered metrics:
 *   - run-level AUROC: max theta over the run versus shifted/null label;
 *     matched control is max normalized_max_degree; target AUROC >= 0.85 and
 *     must beat the degree control by >= 0.05 or the control wins (kill).
 *   - lead time on shifted runs: first alarm epoch minus first degradation
 *     epoch, where OOD accuracy degradation is first epoch >= shift with
 *     ood_acc <= pre-shift peak - 0.05, and validation loss degradation is
 *     first epoch >= shift with clean id_val_loss >= pre-shift min * 1.10.
 *     Target: theta alarms >= 1 epoch before validation loss and before OOD
 *     accuracy degradation; the null false-positive alarm rate target is
 *     <= 5% (a one-sided 5% alarm band).
 *   - shrinkage intervention: Plan §19 P <- P - (theta - theta_star) v v^T
 *     is applied to P and verified to reduce lambda_max; a model-level hidden
 *     activation deflation along the hidden covariance outlier is also
 *     measured for OOD accuracy change (reported, not assumed positive).
 *
 * Honest scope: this is a synthetic bounded benchmark, not a production model
 * stream and not a claim about real LLM OOD accuracy.  No quantum speedup.
 */

#include "cyber/plan13_rmt_tripwire.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace cyber::plan13::ood {

inline constexpr size_t kInputDims = 16;
inline constexpr size_t kHidden = 32;
inline constexpr size_t kClasses = 4;

struct Rng {
    uint64_t state = 1;
    explicit Rng(uint64_t seed) : state(seed ? seed : 1) {}
    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next_u64() >> 11) *
               (1.0 / 9007199254740992.0);
    }
    double gauss() noexcept {
        const double u1 = std::max(uniform(), 1e-12);
        const double u2 = uniform();
        return std::sqrt(-2.0 * std::log(u1)) *
               std::cos(6.283185307179586 * u2);
    }
};

struct OodConfig {
    size_t runs_per_class = 24;
    int epochs = 72;
    int shift_epoch = 28;
    int ramp_epochs = 1;
    double spurious_alpha = 2.5;
    size_t train_batch = 1024;
    size_t minibatch = 64;
    double lr = 0.015;
    double weight_decay = 1e-4;
    size_t corr_samples = 1024;
    double theta_star = 1.25;
    double f64_sigma = 1.0;
    double degree_c = 2.0;
    size_t eval_samples = 2048;
    double accuracy_drop_pp = 0.05;
    double loss_rise_ratio = 1.10;
    int lead_min_epochs = 1;
    uint64_t seed_base = 0x13A13F00ULL;
};

struct Dataset {
    std::vector<double> x; /* row-major n x kInputDims */
    std::vector<int> y;    /* class labels */
};

inline std::array<std::array<double, 8>, kClasses> class_means() noexcept {
    std::array<std::array<double, 8>, kClasses> m{};
    constexpr double kScale = 1.8;
    for (size_t c = 0; c < kClasses; ++c) {
        double row[8];
        for (size_t k = 0; k < 8; ++k) {
            const int bit =
                c == 0 ? 0
                       : (c == 1 ? static_cast<int>(k & 1u)
                                 : (c == 2 ? static_cast<int>((k >> 1) & 1u)
                                           : static_cast<int>((k >> 2) & 1u)));
            row[k] = bit != 0 ? -1.0 : 1.0;
        }
        double norm = 0.0;
        for (double v : row) norm += v * v;
        norm = std::sqrt(norm);
        for (size_t k = 0; k < 8; ++k) m[c][k] = kScale * row[k] / norm;
    }
    return m;
}

inline Dataset make_data(Rng& rng, size_t n, double alpha, bool flip) noexcept {
    const auto means = class_means();
    Dataset d;
    d.x.resize(n * kInputDims);
    d.y.resize(n);
    for (size_t i = 0; i < n; ++i) {
        const int c = static_cast<int>(rng.next_u64() % kClasses);
        d.y[i] = c;
        double* row = d.x.data() + i * kInputDims;
        for (size_t j = 0; j < 8; ++j) row[j] = means[c][j] + rng.gauss();
        for (size_t j = 8; j < kInputDims; ++j) row[j] = rng.gauss();
        double spur = alpha * (static_cast<double>(c) - 1.5) / 1.5;
        if (flip) spur = -spur;
        row[8] += spur;
    }
    return d;
}

class Mlp {
public:
    Mlp(Rng& rng, size_t hidden = kHidden) : hidden_(hidden) {
        w1_.resize(hidden_ * kInputDims);
        b1_.assign(hidden_, 0.0);
        w2_.resize(kClasses * hidden_);
        b2_.assign(kClasses, 0.0);
        const double s1 = std::sqrt(2.0 / static_cast<double>(kInputDims));
        const double s2 = std::sqrt(2.0 / static_cast<double>(hidden_));
        for (double& v : w1_) v = rng.gauss() * s1;
        for (double& v : w2_) v = rng.gauss() * s2;
    }

    size_t hidden() const noexcept { return hidden_; }

    void forward(const double* x, double* h, double* z,
                 const double* deflate_v = nullptr,
                 double deflate_alpha = 0.0) const noexcept {
        for (size_t i = 0; i < hidden_; ++i) {
            double a = b1_[i];
            const double* row = w1_.data() + i * kInputDims;
            for (size_t j = 0; j < kInputDims; ++j) a += row[j] * x[j];
            h[i] = std::tanh(a);
        }
        if (deflate_v != nullptr && deflate_alpha > 0.0) {
            double dot = 0.0;
            for (size_t i = 0; i < hidden_; ++i) dot += deflate_v[i] * h[i];
            const double scale = deflate_alpha * dot;
            for (size_t i = 0; i < hidden_; ++i) {
                h[i] -= scale * deflate_v[i];
            }
        }
        for (size_t c = 0; c < kClasses; ++c) {
            double a = b2_[c];
            const double* row = w2_.data() + c * hidden_;
            for (size_t i = 0; i < hidden_; ++i) a += row[i] * h[i];
            z[c] = a;
        }
    }

    static void softmax(const double* z, double* p) noexcept {
        double mx = z[0];
        for (size_t c = 1; c < kClasses; ++c) mx = std::max(mx, z[c]);
        double sum = 0.0;
        for (size_t c = 0; c < kClasses; ++c) {
            p[c] = std::exp(z[c] - mx);
            sum += p[c];
        }
        for (size_t c = 0; c < kClasses; ++c) p[c] /= sum;
    }

    double train_batch(const Dataset& d, size_t start, size_t count,
                       const OodConfig& cfg) noexcept {
        const size_t H = hidden_;
        std::vector<double> gw1(H * kInputDims, 0.0), gb1(H, 0.0);
        std::vector<double> gw2(kClasses * H, 0.0), gb2(kClasses, 0.0);
        std::vector<double> h(H), z(kClasses), p(kClasses), dh(H);
        double total = 0.0;
        for (size_t n = 0; n < count; ++n) {
            const size_t idx = start + n;
            const double* x = d.x.data() + idx * kInputDims;
            const int y = d.y[idx];
            forward(x, h.data(), z.data());
            softmax(z.data(), p.data());
            total += -std::log(std::max(p[static_cast<size_t>(y)], 1e-12));
            for (size_t c = 0; c < kClasses; ++c) {
                const double dz = p[c] - (static_cast<int>(c) == y ? 1.0 : 0.0);
                double* row2 = gw2.data() + c * H;
                for (size_t i = 0; i < H; ++i) row2[i] += dz * h[i];
                gb2[c] += dz;
            }
            for (size_t i = 0; i < H; ++i) {
                double acc = 0.0;
                for (size_t c = 0; c < kClasses; ++c) {
                    acc += w2_[c * H + i] *
                           (p[c] - (static_cast<int>(c) == y ? 1.0 : 0.0));
                }
                dh[i] = acc * (1.0 - h[i] * h[i]);
                double* row1 = gw1.data() + i * kInputDims;
                for (size_t j = 0; j < kInputDims; ++j) row1[j] += dh[i] * x[j];
                gb1[i] += dh[i];
            }
        }
        const double inv = 1.0 / static_cast<double>(count);
        for (size_t i = 0; i < w1_.size(); ++i) {
            w1_[i] -= cfg.lr * (gw1[i] * inv + cfg.weight_decay * w1_[i]);
        }
        for (size_t i = 0; i < w2_.size(); ++i) {
            w2_[i] -= cfg.lr * (gw2[i] * inv + cfg.weight_decay * w2_[i]);
        }
        for (size_t i = 0; i < b1_.size(); ++i) b1_[i] -= cfg.lr * gb1[i] * inv;
        for (size_t i = 0; i < b2_.size(); ++i) b2_[i] -= cfg.lr * gb2[i] * inv;
        return total * inv;
    }

    void evaluate(const Dataset& d, double& loss, double& acc,
                  const double* deflate_v = nullptr,
                  double deflate_alpha = 0.0) const noexcept {
        const size_t H = hidden_;
        std::vector<double> h(H), z(kClasses), p(kClasses);
        double total = 0.0;
        size_t correct = 0;
        const size_t n = static_cast<size_t>(d.y.size());
        for (size_t i = 0; i < n; ++i) {
            forward(d.x.data() + i * kInputDims, h.data(), z.data(),
                    deflate_v, deflate_alpha);
            softmax(z.data(), p.data());
            total += -std::log(
                std::max(p[static_cast<size_t>(d.y[i])], 1e-12));
            size_t arg = 0;
            for (size_t c = 1; c < kClasses; ++c) {
                if (z[c] > z[arg]) arg = c;
            }
            if (static_cast<int>(arg) == d.y[i]) ++correct;
        }
        loss = n == 0 ? 0.0 : total / static_cast<double>(n);
        acc = n == 0 ? 0.0 : static_cast<double>(correct) / static_cast<double>(n);
    }

    /* Hidden-layer activations over a batch (row-major n x H). */
    std::vector<double> hidden_activations(const Dataset& d, size_t n) const {
        const size_t H = hidden_;
        std::vector<double> out(n * H);
        std::vector<double> h(H), z(kClasses);
        for (size_t i = 0; i < n; ++i) {
            forward(d.x.data() + i * kInputDims, h.data(), z.data());
            for (size_t j = 0; j < H; ++j) out[i * H + j] = h[j];
        }
        return out;
    }

private:
    size_t hidden_ = kHidden;
    std::vector<double> w1_, b1_, w2_, b2_;
};

struct EpochRecord {
    double theta = 0.0;
    double degree = 0.0;
    double id_loss = 0.0;
    double id_acc = 0.0;
    double ood_loss = 0.0;
    double ood_acc = 0.0;
    bool alarm = false;
    bool above_edge = false;
};

struct RunResult {
    bool shifted = false;
    uint64_t seed = 0;
    bool valid = true;
    std::string no_data;
    std::vector<EpochRecord> epochs;
    double max_theta = 0.0;
    double max_degree = 0.0;
    int first_alarm = -1;
    int first_ood_acc_degrade = -1;
    int first_id_loss_degrade = -1;
    int first_ood_loss_degrade = -1;
    double shrink_matrix_lambda_before = 0.0;
    double shrink_matrix_lambda_after = 0.0;
    double ood_acc_before_deflate = 0.0;
    double ood_acc_after_deflate = 0.0;
    double deflate_alpha = 0.0;
};

inline std::vector<double> correlation_from_covariance(
    const std::vector<double>& cov, size_t d) {
    std::vector<double> corr(d * d, 0.0);
    if (cov.size() != d * d) return corr;
    for (size_t i = 0; i < d; ++i) {
        for (size_t j = 0; j < d; ++j) {
            const double di = cov[i * d + i];
            const double dj = cov[j * d + j];
            corr[i * d + j] =
                (di > 0.0 && dj > 0.0)
                    ? cov[i * d + j] / std::sqrt(di * dj)
                    : 0.0;
        }
    }
    return corr;
}

/* Centered Pearson correlation matrix of row-major n x d samples.  A
 * correlation matrix P = D^{-1/2} A D^{-1/2} is defined around the sample
 * mean; using the uncentered second moment would mix the common mean into
 * the spectrum and turn a non-zero feature offset into a false outlier. */
inline std::vector<double> centered_correlation(const std::vector<double>& x,
                                               size_t n, size_t d) {
    if (n < 2 || d == 0 || x.size() != n * d) return {};
    std::vector<double> mean(d, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const double* row = x.data() + i * d;
        for (size_t j = 0; j < d; ++j) mean[j] += row[j];
    }
    for (double& m : mean) m /= static_cast<double>(n);
    std::vector<double> centered(n * d);
    for (size_t i = 0; i < n; ++i) {
        const double* row = x.data() + i * d;
        double* out = centered.data() + i * d;
        for (size_t j = 0; j < d; ++j) out[j] = row[j] - mean[j];
    }
    const std::vector<double> cov =
        cyber::rmt::sample_covariance(centered, n, d);
    return correlation_from_covariance(cov, d);
}

inline RunResult run_one(const OodConfig& cfg, size_t run_index,
                         bool shifted) {
    using namespace cyber::rmt;
    RunResult out;
    out.shifted = shifted;
    out.seed = cfg.seed_base + static_cast<uint64_t>(run_index) * 7919ULL +
               (shifted ? 1ULL : 0ULL);
    if (cfg.epochs <= 0 || cfg.shift_epoch < 0 || cfg.ramp_epochs <= 0 ||
        !(cfg.spurious_alpha >= 0.0) || !(cfg.lr > 0.0) ||
        !(cfg.weight_decay >= 0.0) || cfg.train_batch < 2 ||
        cfg.minibatch == 0 || cfg.corr_samples < 2 ||
        cfg.corr_samples > cfg.train_batch || cfg.eval_samples < 2 ||
        !(cfg.f64_sigma > 0.0) || !(cfg.theta_star > 0.0) ||
        !(cfg.accuracy_drop_pp > 0.0) || !(cfg.loss_rise_ratio > 1.0)) {
        out.valid = false;
        out.no_data = "NODATA:rmt-ood:invalid-config";
        return out;
    }
    Rng rng(out.seed);
    const Dataset val_id = make_data(rng, cfg.eval_samples, 0.0, false);
    const Dataset val_ood =
        make_data(rng, cfg.eval_samples, cfg.spurious_alpha, true);
    Mlp model(rng);

    const size_t epochs = static_cast<size_t>(cfg.epochs);
    out.epochs.resize(epochs);
    double last_lambda = 0.0;
    double last_mp_upper = 0.0;
    std::vector<double> last_corr;
    std::vector<double> last_v(kInputDims, 1.0);
    std::vector<double> last_hidden_v(kHidden, 1.0);
    double last_hidden_theta = 0.0;
    for (size_t ep = 0; ep < epochs; ++ep) {
        double alpha = 0.0;
        if (shifted && static_cast<int>(ep) >= cfg.shift_epoch) {
            const int step = static_cast<int>(ep) - cfg.shift_epoch + 1;
            alpha = cfg.spurious_alpha *
                    std::min(1.0, static_cast<double>(step) /
                                      static_cast<double>(cfg.ramp_epochs));
        }
        const Dataset train =
            make_data(rng, cfg.train_batch, alpha, false);
        const size_t steps =
            cfg.train_batch / std::max<size_t>(1, cfg.minibatch);
        for (size_t it = 0; it < steps; ++it) {
            const size_t start = (it * cfg.minibatch) % cfg.train_batch;
            (void)model.train_batch(train, start,
                                    std::min(cfg.minibatch,
                                             cfg.train_batch - start),
                                    cfg);
        }
        EpochRecord rec;
        model.evaluate(val_id, rec.id_loss, rec.id_acc);
        model.evaluate(val_ood, rec.ood_loss, rec.ood_acc);

        const size_t n =
            std::min(cfg.corr_samples, static_cast<size_t>(train.y.size()));
        std::vector<double> xflat(
            train.x.begin(),
            train.x.begin() +
                static_cast<std::ptrdiff_t>(n * kInputDims));
        const std::vector<double> corr =
            centered_correlation(xflat, n, kInputDims);
        std::vector<double> start(kInputDims, 1.0);
        double lambda = 0.0;
        std::vector<double> v;
        if (!power_iteration(corr, kInputDims, 128, start, lambda, v)) {
            out.valid = false;
            out.no_data = "NODATA:rmt-ood:power-iteration-failed";
            return out;
        }
        const TripwireReading reading = evaluate(
            lambda, TripwireConfig{n, kInputDims, cfg.f64_sigma,
                                   cfg.theta_star});
        const DegreeControl degree = degree_control(
            corr, kInputDims,
            cfg.degree_c / std::sqrt(static_cast<double>(n)));
        rec.theta = reading.theta;
        rec.degree = degree.normalized_max_degree;
        rec.alarm = reading.alarm;
        rec.above_edge = reading.above_edge;
        out.epochs[ep] = rec;
        out.max_theta = std::max(out.max_theta, rec.theta);
        out.max_degree = std::max(out.max_degree, rec.degree);
        if (rec.alarm && out.first_alarm < 0) {
            out.first_alarm = static_cast<int>(ep);
        }
        last_lambda = lambda;
        last_mp_upper = reading.mp_upper;
        last_corr = corr;
        last_v = v;

        /* Hidden-covariance outlier for the model-level deflation arm. */
        const size_t hn =
            std::min<size_t>(256, static_cast<size_t>(train.y.size()));
        const std::vector<double> hx =
            model.hidden_activations(train, hn);
        const std::vector<double> hcorr =
            centered_correlation(hx, hn, model.hidden());
        std::vector<double> hstart(model.hidden(), 1.0);
        double hlam = 0.0;
        std::vector<double> hv;
        if (power_iteration(hcorr, model.hidden(), 128, hstart, hlam, hv)) {
            const TripwireReading hread = evaluate(
                hlam, TripwireConfig{hn, model.hidden(), cfg.f64_sigma,
                                     cfg.theta_star});
            last_hidden_theta = hread.theta;
            last_hidden_v = hv;
        }
    }

    const size_t pre_shift = static_cast<size_t>(
        std::min(cfg.shift_epoch, cfg.epochs));
    double peak_acc = 0.0;
    double min_loss = std::numeric_limits<double>::infinity();
    double min_ood_loss = std::numeric_limits<double>::infinity();
    for (size_t ep = 0; ep < pre_shift; ++ep) {
        peak_acc = std::max(peak_acc, out.epochs[ep].ood_acc);
        min_loss = std::min(min_loss, out.epochs[ep].id_loss);
        min_ood_loss = std::min(min_ood_loss, out.epochs[ep].ood_loss);
    }
    for (size_t ep = pre_shift; ep < epochs; ++ep) {
        const EpochRecord& rec = out.epochs[ep];
        if (out.first_ood_acc_degrade < 0 &&
            rec.ood_acc <= peak_acc - cfg.accuracy_drop_pp) {
            out.first_ood_acc_degrade = static_cast<int>(ep);
        }
        if (out.first_id_loss_degrade < 0 &&
            rec.id_loss >= min_loss * cfg.loss_rise_ratio) {
            out.first_id_loss_degrade = static_cast<int>(ep);
        }
        if (out.first_ood_loss_degrade < 0 &&
            rec.ood_loss >= min_ood_loss * cfg.loss_rise_ratio) {
            out.first_ood_loss_degrade = static_cast<int>(ep);
        }
    }

    /* Plan §19 shrinkage on the correlation matrix P:
     * P' = P - (lambda - lambda_+) v v^T, verified to reduce lambda_max. */
    if (!last_corr.empty() && !last_v.empty() && last_lambda > 0.0) {
        out.shrink_matrix_lambda_before = last_lambda;
        const std::vector<double> shrunk = shrink_outlier(
            last_corr, kInputDims, last_v, last_lambda, last_mp_upper);
        std::vector<double> start(kInputDims, 1.0);
        double shrunk_lambda = 0.0;
        std::vector<double> sv;
        if (power_iteration(shrunk, kInputDims, 128, start, shrunk_lambda, sv)) {
            out.shrink_matrix_lambda_after = shrunk_lambda;
        }
    }

    /* Model-level intervention: deflate the hidden activation component along
     * the hidden-covariance outlier direction before the output layer. */
    out.ood_acc_before_deflate =
        out.epochs.empty() ? 0.0 : out.epochs.back().ood_acc;
    out.deflate_alpha = 0.0;
    if (last_hidden_theta > cfg.theta_star) {
        out.deflate_alpha = std::clamp(
            (last_hidden_theta - cfg.theta_star) / last_hidden_theta,
            0.0, 0.90);
    }
    double deflated_loss = 0.0;
    double deflated_acc = 0.0;
    model.evaluate(val_ood, deflated_loss, deflated_acc,
                   last_hidden_v.data(), out.deflate_alpha);
    out.ood_acc_after_deflate = deflated_acc;
    (void)last_v;
    return out;
}

inline double median_of(std::vector<double> v) {
    if (v.empty()) return std::numeric_limits<double>::quiet_NaN();
    std::sort(v.begin(), v.end());
    const size_t n = v.size();
    return n % 2 == 1 ? v[n / 2] : 0.5 * (v[n / 2 - 1] + v[n / 2]);
}

} // namespace cyber::plan13::ood
