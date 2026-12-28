#pragma once

/* Plan 13 M13-06/§19: random-matrix spectral tripwire (classical, CPU-only).
 *
 * Builds on the existing Marchenko-Pastur edge already shipped in
 * cyber/science.hpp (`marchenko_pastur_edge`) instead of duplicating it.
 *
 * What this header adds:
 *  - a deterministic symmetric power iteration (O(d^2) per step) for the top
 *    eigenvalue of a sample covariance / Jacobian sketch;
 *  - a tripwire reading theta = lambda_max / lambda_+, the finite-size guard
 *    (1 + 3 n^{-2/3}), and a pre-registered alarm band [theta_star, edge];
 *  - the matched degree-sequence control on a threshold correlation graph;
 *  - Mann-Whitney AUROC with average ranks for ties;
 *  - the shrinkage intervention P <- P - (theta - theta*) v v^T.
 *
 * Honest scope: predicting OOD accuracy degradation at least one epoch before
 * validation loss requires a trained model stream; that arm is
 * NODATA:requires-model-training here.  This header only proves the spectral
 * statistic and its control are computable and separable on synthetic spikes.
 * No quantum speedup is claimed.
 */

#include "cyber/science.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace cyber::rmt {

struct TripwireConfig {
    size_t samples = 128;
    size_t dims = 32;
    double sigma = 1.0;
    double theta_star = 1.0; /* pre-registered alarm band start */
};

struct TripwireReading {
    bool valid = false;
    double mp_upper = 0.0;
    double observed_max = 0.0;
    double theta = 0.0;
    double guard = 0.0;
    bool above_edge = false;
    bool alarm = false;
    const char* no_data = ""; /* typed absence when !valid */
};

inline TripwireReading invalid_reading(const char* reason) noexcept {
    TripwireReading r;
    r.valid = false;
    r.mp_upper = std::numeric_limits<double>::quiet_NaN();
    r.observed_max = std::numeric_limits<double>::quiet_NaN();
    r.theta = std::numeric_limits<double>::quiet_NaN();
    r.no_data = reason;
    return r;
}

inline TripwireReading evaluate(double observed_max,
                                const TripwireConfig& config) noexcept {
    if (config.samples == 0 || config.dims == 0) {
        return invalid_reading("NODATA:empty-spectrum");
    }
    if (!(config.sigma > 0.0) || !std::isfinite(config.sigma)) {
        return invalid_reading("NODATA:invalid-sigma");
    }
    if (!std::isfinite(observed_max) || observed_max < 0.0) {
        return invalid_reading("NODATA:non-finite-eigenvalue");
    }
    const cyber::science::RmtEdge edge = cyber::science::marchenko_pastur_edge(
        config.samples, config.dims, config.sigma, observed_max);
    TripwireReading r;
    r.valid = true;
    r.mp_upper = edge.mp_upper;
    r.observed_max = observed_max;
    r.theta = edge.mp_upper > 0.0 ? observed_max / edge.mp_upper : 0.0;
    r.guard = 1.0 + 3.0 * std::pow(static_cast<double>(config.samples),
                                  -2.0 / 3.0);
    r.above_edge = edge.above_noise;
    r.alarm = r.above_edge && r.theta >= config.theta_star;
    return r;
}

/* Deterministic power iteration on a row-major d x d symmetric matrix.
 * The start vector is caller-provided (fixed) so runs are reproducible. */
inline bool power_iteration(const std::vector<double>& matrix, size_t d,
                            int iterations, std::vector<double>& start,
                            double& eigenvalue,
                            std::vector<double>& eigenvector) noexcept {
    eigenvalue = 0.0;
    eigenvector.clear();
    if (d == 0 || matrix.size() != d * d || start.size() != d ||
        iterations <= 0) {
        return false;
    }
    for (double v : matrix) {
        if (!std::isfinite(v)) return false;
    }
    std::vector<double> v = start;
    double norm = 0.0;
    for (double x : v) norm += x * x;
    norm = std::sqrt(norm);
    if (!(norm > 0.0)) return false;
    for (double& x : v) x /= norm;

    std::vector<double> w(d, 0.0);
    for (int it = 0; it < iterations; ++it) {
        std::fill(w.begin(), w.end(), 0.0);
        for (size_t row = 0; row < d; ++row) {
            double acc = 0.0;
            const double* row_data = matrix.data() + row * d;
            for (size_t col = 0; col < d; ++col) acc += row_data[col] * v[col];
            w[row] = acc;
        }
        double n2 = 0.0;
        for (double x : w) n2 += x * x;
        n2 = std::sqrt(n2);
        if (!(n2 > 0.0)) return false;
        for (size_t i = 0; i < d; ++i) v[i] = w[i] / n2;
    }
    /* Rayleigh quotient. */
    double rayleigh = 0.0;
    for (size_t row = 0; row < d; ++row) {
        double acc = 0.0;
        const double* row_data = matrix.data() + row * d;
        for (size_t col = 0; col < d; ++col) acc += row_data[col] * v[col];
        rayleigh += v[row] * acc;
    }
    eigenvalue = rayleigh;
    eigenvector = v;
    return std::isfinite(eigenvalue);
}

/* Row-major n x d observations -> row-major d x d sample covariance
 * (1/n sum_i x_i x_i^T, no mean subtraction: the caller decides centering). */
inline std::vector<double> sample_covariance(const std::vector<double>& x,
                                            size_t n, size_t d) noexcept {
    std::vector<double> covariance(d * d, 0.0);
    if (n == 0 || d == 0 || x.size() != n * d) return covariance;
    for (size_t i = 0; i < n; ++i) {
        const double* row = x.data() + i * d;
        for (size_t a = 0; a < d; ++a) {
            for (size_t b = a; b < d; ++b) {
                covariance[a * d + b] += row[a] * row[b];
            }
        }
    }
    const double inv_n = 1.0 / static_cast<double>(n);
    for (size_t a = 0; a < d; ++a) {
        for (size_t b = a; b < d; ++b) {
            const double value = covariance[a * d + b] * inv_n;
            covariance[a * d + b] = value;
            covariance[b * d + a] = value;
        }
    }
    return covariance;
}

struct DegreeControl {
    size_t nodes = 0;
    size_t edges = 0;
    uint32_t max_degree = 0;
    double mean_degree = 0.0;
    double normalized_max_degree = 0.0;
};

/* Degree-sequence baseline on the threshold graph over features:
 * edge (i,j) iff |corr(i,j)| > threshold. */
inline DegreeControl degree_control(const std::vector<double>& covariance,
                                    size_t d, double threshold) noexcept {
    DegreeControl out;
    out.nodes = d;
    if (d == 0 || covariance.size() != d * d || !(threshold >= 0.0)) {
        return out;
    }
    std::vector<uint32_t> degree(d, 0);
    for (size_t i = 0; i < d; ++i) {
        for (size_t j = i + 1; j < d; ++j) {
            const double dii = covariance[i * d + i];
            const double djj = covariance[j * d + j];
            const double denom = std::sqrt(std::max(dii, 0.0) *
                                          std::max(djj, 0.0));
            if (!(denom > 0.0)) continue;
            const double corr = covariance[i * d + j] / denom;
            if (std::abs(corr) > threshold) {
                ++degree[i];
                ++degree[j];
                ++out.edges;
            }
        }
    }
    double sum = 0.0;
    for (uint32_t value : degree) {
        out.max_degree = std::max(out.max_degree, value);
        sum += value;
    }
    out.mean_degree = d == 0 ? 0.0 : sum / static_cast<double>(d);
    out.normalized_max_degree =
        d <= 1 ? 0.0 : static_cast<double>(out.max_degree) /
                           static_cast<double>(d - 1);
    return out;
}

/* Mann-Whitney AUROC with average ranks for ties.  labels: 1 = signal. */
inline double auroc(const std::vector<double>& scores,
                    const std::vector<uint8_t>& labels) noexcept {
    if (scores.size() != labels.size() || scores.empty()) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    size_t positives = 0;
    for (uint8_t label : labels) positives += label != 0 ? 1 : 0;
    const size_t negatives = labels.size() - positives;
    if (positives == 0 || negatives == 0) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    std::vector<size_t> order(scores.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        return scores[a] < scores[b];
    });
    std::vector<double> ranks(scores.size());
    size_t i = 0;
    while (i < order.size()) {
        size_t j = i;
        while (j + 1 < order.size() &&
               scores[order[j + 1]] == scores[order[i]]) {
            ++j;
        }
        const double rank = 0.5 * (static_cast<double>(i + 1) +
                                  static_cast<double>(j + 1));
        for (size_t k = i; k <= j; ++k) ranks[order[k]] = rank;
        i = j + 1;
    }
    double rank_sum = 0.0;
    for (size_t k = 0; k < labels.size(); ++k) {
        if (labels[k] != 0) rank_sum += ranks[k];
    }
    const double u = rank_sum -
                     static_cast<double>(positives) *
                         static_cast<double>(positives + 1) / 2.0;
    return u / (static_cast<double>(positives) * static_cast<double>(negatives));
}

/* Plan 13 §19 intervention: P <- P - (theta - theta*) v v^T. */
inline std::vector<double> shrink_outlier(const std::vector<double>& matrix,
                                         size_t d,
                                         const std::vector<double>& v,
                                         double theta,
                                         double theta_star) noexcept {
    std::vector<double> out = matrix;
    if (d == 0 || matrix.size() != d * d || v.size() != d ||
        !std::isfinite(theta) || !std::isfinite(theta_star)) {
        return out;
    }
    const double amount = theta - theta_star;
    if (amount <= 0.0) return out;
    for (size_t a = 0; a < d; ++a) {
        for (size_t b = 0; b < d; ++b) {
            out[a * d + b] -= amount * v[a] * v[b];
        }
    }
    return out;
}

} // namespace cyber::rmt
