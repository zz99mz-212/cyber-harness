/* cyber::geometry implementation - deterministic classical numerical geometry.
 * Standard library only; no fast-math; deterministic cyclic Jacobi, no RNG. */

#include "cyber/dimensionality_geometry.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace cyber::geometry {

namespace {

constexpr double kPi = 3.141592653589793238462643383279502884;
constexpr double kDefaultSweeps = 100;

void set_error(std::string* err, const char* msg) {
    if (err != nullptr) *err = msg;
}

bool finite_all(const double* p, size_t count) {
    if (count == 0) return true;
    if (p == nullptr) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!std::isfinite(p[i])) return false;
    }
    return true;
}

bool work_within_bound(size_t a, size_t b) {
    if (a == 0 || b == 0) return false;
    if (a > kMaxWorkEntries / b) return false;
    return true;
}

inline double clamp01(double x) {
    if (x < 0.0) return 0.0;
    if (x > 1.0) return 1.0;
    return x;
}

/* Deterministic cyclic Jacobi eigensolver for a symmetric m x m row-major
 * matrix.  Returns evals sorted descending (ties by original index) and evecs
 * m x m row-major whose columns are the corresponding eigenvectors. */
bool jacobi_eigen_symmetric(const std::vector<double>& a_in, size_t m,
                            uint32_t max_sweeps, std::vector<double>& evals,
                            std::vector<double>& evecs, std::string& nodata) {
    if (m == 0 || a_in.size() != m * m) {
        nodata = "NODATA:empty-input";
        return false;
    }
    if (m > kMaxJacobiDim) {
        nodata = "NODATA:dimension-exceeds-bound";
        return false;
    }
    if (!finite_all(a_in.data(), a_in.size())) {
        nodata = "NODATA:non-finite-input";
        return false;
    }
    if (max_sweeps == 0) max_sweeps = static_cast<uint32_t>(kDefaultSweeps);

    std::vector<double> a = a_in;
    evecs.assign(m * m, 0.0);
    for (size_t i = 0; i < m; ++i) evecs[i * m + i] = 1.0;

    if (m > 1) {
        for (uint32_t sweep = 0; sweep < max_sweeps; ++sweep) {
            double off_max = 0.0;
            double diag_max = 0.0;
            for (size_t i = 0; i < m; ++i) {
                diag_max = std::max(diag_max, std::fabs(a[i * m + i]));
                for (size_t j = i + 1; j < m; ++j) {
                    off_max = std::max(off_max, std::fabs(a[i * m + j]));
                }
            }
            const double scale = std::max(1.0, diag_max);
            if (off_max <= 1e-14 * scale) break;

            for (size_t p = 0; p < m; ++p) {
                for (size_t q = p + 1; q < m; ++q) {
                    const double apq = a[p * m + q];
                    if (apq == 0.0) continue;
                    if (!std::isfinite(apq)) {
                        nodata = "NODATA:numerical-overflow";
                        return false;
                    }
                    const double app = a[p * m + p];
                    const double aqq = a[q * m + q];
                    const double tau = (aqq - app) / (2.0 * apq);
                    double t;
                    if (tau == 0.0) {
                        t = 1.0;
                    } else {
                        const double denom = std::fabs(tau) + std::hypot(1.0, tau);
                        t = (tau > 0.0 ? 1.0 : -1.0) / denom;
                    }
                    const double c = 1.0 / std::sqrt(1.0 + t * t);
                    const double s = t * c;

                    for (size_t k = 0; k < m; ++k) {
                        if (k == p || k == q) continue;
                        const double akp = a[k * m + p];
                        const double akq = a[k * m + q];
                        const double np = c * akp - s * akq;
                        const double nq = s * akp + c * akq;
                        a[k * m + p] = np;
                        a[p * m + k] = np;
                        a[k * m + q] = nq;
                        a[q * m + k] = nq;
                    }
                    a[p * m + p] = c * c * app - 2.0 * s * c * apq + s * s * aqq;
                    a[q * m + q] = s * s * app + 2.0 * s * c * apq + c * c * aqq;
                    a[p * m + q] = 0.0;
                    a[q * m + p] = 0.0;

                    for (size_t k = 0; k < m; ++k) {
                        const double vkp = evecs[k * m + p];
                        const double vkq = evecs[k * m + q];
                        evecs[k * m + p] = c * vkp - s * vkq;
                        evecs[k * m + q] = s * vkp + c * vkq;
                    }
                }
            }
        }
    }

    std::vector<double> raw(m, 0.0);
    for (size_t i = 0; i < m; ++i) {
        raw[i] = a[i * m + i];
        if (!std::isfinite(raw[i])) {
            nodata = "NODATA:numerical-overflow";
            return false;
        }
    }
    std::vector<size_t> order(m);
    for (size_t i = 0; i < m; ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t x, size_t y) {
        if (raw[x] != raw[y]) return raw[x] > raw[y];
        return x < y;
    });
    evals.assign(m, 0.0);
    std::vector<double> sorted_vecs(m * m, 0.0);
    for (size_t new_col = 0; new_col < m; ++new_col) {
        const size_t old_col = order[new_col];
        evals[new_col] = raw[old_col];
        for (size_t row = 0; row < m; ++row) {
            sorted_vecs[row * m + new_col] = evecs[row * m + old_col];
        }
    }
    evecs.swap(sorted_vecs);
    return true;
}

/* Center columns of x (n x d) into out. */
bool build_centered(const double* x, size_t n, size_t d, bool center,
                    std::vector<double>& out, std::string& nodata) {
    if (x == nullptr || n == 0 || d == 0) {
        nodata = "NODATA:empty-input";
        return false;
    }
    if (!work_within_bound(n, d)) {
        nodata = "NODATA:input-too-large";
        return false;
    }
    if (!finite_all(x, n * d)) {
        nodata = "NODATA:non-finite-input";
        return false;
    }
    if (!center) {
        out.clear();
        return true;
    }
    out.assign(x, x + n * d);
    std::vector<double> mean(d, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const double* row = out.data() + i * d;
        for (size_t j = 0; j < d; ++j) mean[j] += row[j];
    }
    for (size_t j = 0; j < d; ++j) {
        mean[j] /= static_cast<double>(n);
        if (!std::isfinite(mean[j])) {
            nodata = "NODATA:numerical-overflow";
            return false;
        }
    }
    for (size_t i = 0; i < n; ++i) {
        double* row = out.data() + i * d;
        for (size_t j = 0; j < d; ++j) row[j] -= mean[j];
    }
    return true;
}

/* Symmetric m x m Gram-like product accumulation helpers. */
bool covariance_spectrum(const double* data, size_t n, size_t d,
                         uint32_t max_sweeps, std::vector<double>& evals,
                         std::vector<double>& evecs, size_t& eigen_dim,
                         std::string& nodata) {
    eigen_dim = std::min(n, d);
    if (eigen_dim == 0) {
        nodata = "NODATA:empty-input";
        return false;
    }
    if (eigen_dim > kMaxJacobiDim) {
        nodata = "NODATA:dimension-exceeds-bound";
        return false;
    }
    std::vector<double> gram(eigen_dim * eigen_dim, 0.0);
    if (d <= n) {
        for (size_t i = 0; i < n; ++i) {
            const double* row = data + i * d;
            for (size_t a = 0; a < d; ++a) {
                const double va = row[a];
                for (size_t b = a; b < d; ++b) {
                    gram[a * d + b] += va * row[b];
                }
            }
        }
    } else {
        for (size_t i = 0; i < n; ++i) {
            const double* ri = data + i * d;
            for (size_t j = i; j < n; ++j) {
                const double* rj = data + j * d;
                double acc = 0.0;
                for (size_t c = 0; c < d; ++c) acc += ri[c] * rj[c];
                gram[i * n + j] = acc;
            }
        }
    }
    const size_t m = eigen_dim;
    const double inv_n = 1.0 / static_cast<double>(n);
    for (size_t a = 0; a < m; ++a) {
        for (size_t b = a; b < m; ++b) {
            const double v = gram[a * m + b] * inv_n;
            if (!std::isfinite(v)) {
                nodata = "NODATA:numerical-overflow";
                return false;
            }
            gram[a * m + b] = v;
            gram[b * m + a] = v;
        }
    }
    return jacobi_eigen_symmetric(gram, m, max_sweeps, evals, evecs, nodata);
}

/* Subsample coordinates deterministically (uniform stride) for intrinsic-dim
 * estimators. */
bool collect_points(const double* x, size_t n, size_t d, size_t max_points,
                    std::vector<double>& pts, size_t& m, std::string& nodata) {
    if (x == nullptr || n == 0 || d == 0) {
        nodata = "NODATA:empty-input";
        return false;
    }
    if (!work_within_bound(n, d)) {
        nodata = "NODATA:input-too-large";
        return false;
    }
    if (!finite_all(x, n * d)) {
        nodata = "NODATA:non-finite-input";
        return false;
    }
    if (max_points == 0) {
        nodata = "NODATA:insufficient-points";
        return false;
    }
    size_t limit = std::min(max_points, kMaxIntrinsicPoints);
    m = std::min(n, limit);
    if (m < 3) {
        nodata = "NODATA:insufficient-points";
        return false;
    }
    if (!work_within_bound(m, d)) {
        nodata = "NODATA:input-too-large";
        return false;
    }
    pts.resize(m * d);
    if (m == n) {
        std::copy(x, x + n * d, pts.begin());
    } else {
        for (size_t t = 0; t < m; ++t) {
            const size_t idx = (static_cast<unsigned long long>(t) *
                                static_cast<unsigned long long>(n)) /
                               static_cast<unsigned long long>(m);
            std::copy(x + idx * d, x + (idx + 1) * d, pts.begin() + t * d);
        }
    }
    return true;
}

/* ============================================================================
 * SVD helpers for Procrustes.
 * ========================================================================== */

/* Compute optimal orthogonal Procrustes rotation R = U V^T for M (k x k). */
bool polar_orthogonal(const std::vector<double>& m, size_t k,
                      std::vector<double>& r_out, std::string& nodata) {
    std::vector<double> s(k * k, 0.0);
    for (size_t a = 0; a < k; ++a) {
        for (size_t b = a; b < k; ++b) {
            double acc = 0.0;
            for (size_t t = 0; t < k; ++t) acc += m[t * k + a] * m[t * k + b];
            if (!std::isfinite(acc)) {
                nodata = "NODATA:numerical-overflow";
                return false;
            }
            s[a * k + b] = acc;
            s[b * k + a] = acc;
        }
    }
    std::vector<double> evals, vmat;
    if (!jacobi_eigen_symmetric(s, k, static_cast<uint32_t>(kDefaultSweeps),
                                evals, vmat, nodata)) {
        return false;
    }
    std::vector<double> sigma(k, 0.0);
    for (size_t i = 0; i < k; ++i) {
        sigma[i] = std::sqrt(std::max(0.0, evals[i]));
    }
    const double smax = (k > 0) ? sigma[0] : 0.0;
    const double tol = std::max(1e-12, smax * 1e-9);

    std::vector<double> u(k * k, 0.0);
    std::vector<uint8_t> filled(k, 0);
    for (size_t i = 0; i < k; ++i) {
        if (sigma[i] <= tol) continue;
        std::vector<double> col(k, 0.0);
        for (size_t row = 0; row < k; ++row) {
            double acc = 0.0;
            for (size_t t = 0; t < k; ++t) acc += m[row * k + t] * vmat[t * k + i];
            col[row] = acc;
        }
        /* Reorthogonalize against previously filled columns for numerical
         * stability (mathematically already orthogonal). */
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t c = 0; c < k; ++c) {
                if (!filled[c]) continue;
                double dot = 0.0;
                for (size_t row = 0; row < k; ++row) dot += col[row] * u[row * k + c];
                for (size_t row = 0; row < k; ++row) col[row] -= dot * u[row * k + c];
            }
        }
        double nrm = 0.0;
        for (size_t row = 0; row < k; ++row) nrm += col[row] * col[row];
        nrm = std::sqrt(nrm);
        if (!(nrm > 1e-14) || !std::isfinite(nrm)) {
            continue; /* will be completed deterministically below */
        }
        for (size_t row = 0; row < k; ++row) u[row * k + i] = col[row] / nrm;
        filled[i] = 1;
    }

    /* Complete any null-space / dropped columns with a deterministic
     * orthonormal completion from the standard basis. */
    for (size_t i = 0; i < k; ++i) {
        if (filled[i]) continue;
        bool placed = false;
        for (size_t e = 0; e < k && !placed; ++e) {
            std::vector<double> col(k, 0.0);
            col[e] = 1.0;
            for (int pass = 0; pass < 2; ++pass) {
                for (size_t c = 0; c < k; ++c) {
                    if (!filled[c]) continue;
                    double dot = 0.0;
                    for (size_t row = 0; row < k; ++row) dot += col[row] * u[row * k + c];
                    for (size_t row = 0; row < k; ++row) col[row] -= dot * u[row * k + c];
                }
            }
            double nrm = 0.0;
            for (size_t row = 0; row < k; ++row) nrm += col[row] * col[row];
            nrm = std::sqrt(nrm);
            if (nrm > 1e-8) {
                for (size_t row = 0; row < k; ++row) u[row * k + i] = col[row] / nrm;
                filled[i] = 1;
                placed = true;
            }
        }
        if (!placed) {
            nodata = "NODATA:svd-failed";
            return false;
        }
    }

    r_out.assign(k * k, 0.0);
    for (size_t row = 0; row < k; ++row) {
        for (size_t col = 0; col < k; ++col) {
            double acc = 0.0;
            for (size_t i = 0; i < k; ++i) {
                acc += u[row * k + i] * vmat[col * k + i];
            }
            if (!std::isfinite(acc)) {
                nodata = "NODATA:numerical-overflow";
                return false;
            }
            r_out[row * k + col] = acc;
        }
    }
    return true;
}

double collective_rotation_angle(const std::vector<double>& r, size_t k) {
    if (k == 1) {
        const double c = std::max(-1.0, std::min(1.0, r[0]));
        return std::acos(c);
    }
    double trace = 0.0;
    for (size_t i = 0; i < k; ++i) trace += r[i * k + i];
    const double c = (trace - static_cast<double>(k) + 2.0) * 0.5;
    return std::acos(std::max(-1.0, std::min(1.0, c)));
}

void matmul_square(const std::vector<double>& a, const std::vector<double>& b,
                   size_t k, std::vector<double>& out) {
    out.assign(k * k, 0.0);
    for (size_t i = 0; i < k; ++i) {
        for (size_t t = 0; t < k; ++t) {
            const double av = a[i * k + t];
            if (av == 0.0) continue;
            for (size_t j = 0; j < k; ++j) {
                out[i * k + j] += av * b[t * k + j];
            }
        }
    }
}

/* Row-space orthonormal basis of W (d_out x d_act), deterministic MGS, skipping
 * zero and dependent rows.  Each returned vector has length d_act. */
bool row_space_basis(const double* w, size_t d_out, size_t d_act,
                     std::vector<std::vector<double>>& basis,
                     std::string& nodata) {
    basis.clear();
    for (size_t r = 0; r < d_out; ++r) {
        std::vector<double> v(w + r * d_act, w + (r + 1) * d_act);
        double orig = 0.0;
        for (double val : v) orig += val * val;
        if (!std::isfinite(orig)) {
            nodata = "NODATA:numerical-overflow";
            return false;
        }
        orig = std::sqrt(orig);
        if (!(orig > 1e-14)) continue;
        for (int pass = 0; pass < 2; ++pass) {
            for (const auto& b : basis) {
                double dot = 0.0;
                for (size_t c = 0; c < d_act; ++c) dot += v[c] * b[c];
                for (size_t c = 0; c < d_act; ++c) v[c] -= dot * b[c];
            }
        }
        double nrm = 0.0;
        for (double val : v) nrm += val * val;
        nrm = std::sqrt(nrm);
        if (!(nrm > 1e-10 * orig)) continue;
        for (double& val : v) val /= nrm;
        basis.push_back(std::move(v));
    }
    return true;
}

} // namespace

/* ============================================================================
 * 1. Spectral summary.
 * ========================================================================== */

SpectralSummary compute_spectral_summary(const double* x, size_t n, size_t d,
                                         uint32_t max_dirs,
                                         const SpectralOptions* opts) {
    SpectralSummary out;
    SpectralOptions options;
    if (opts != nullptr) options = *opts;
    if (!std::isfinite(options.rank_rel_tol) || options.rank_rel_tol <= 0.0 ||
        options.max_sweeps == 0) {
        out.nodata = "NODATA:invalid-options";
        return out;
    }

    std::vector<double> centered;
    std::string nodata;
    if (!build_centered(x, n, d, options.center, centered, nodata)) {
        out.nodata = nodata;
        return out;
    }
    const double* data = options.center ? centered.data() : x;

    std::vector<double> evals, evecs;
    size_t eigen_dim = 0;
    if (!covariance_spectrum(data, n, d, options.max_sweeps, evals, evecs,
                             eigen_dim, nodata)) {
        out.nodata = nodata;
        return out;
    }
    for (double& v : evals) v = std::max(0.0, v);
    const size_t m = evals.size();

    double total = 0.0;
    double sumsq = 0.0;
    for (size_t i = 0; i < m; ++i) {
        total += evals[i];
        sumsq += evals[i] * evals[i];
    }
    if (!std::isfinite(total) || !std::isfinite(sumsq)) {
        out.nodata = "NODATA:numerical-overflow";
        return out;
    }

    out.valid = true;
    out.rows = n;
    out.cols = d;
    out.total_variance = total;
    if (options.include_spectrum) out.spectrum = evals;

    const double lmax = (m > 0) ? evals[0] : 0.0;
    if (total > 0.0 && lmax > 0.0) {
        out.rank = 0;
        for (size_t i = 0; i < m; ++i) {
            if (evals[i] > lmax * options.rank_rel_tol) ++out.rank;
        }
        out.stable_rank = total / lmax;
        out.participation_ratio = (sumsq > 0.0) ? (total * total) / sumsq : 0.0;
        double entropy = 0.0;
        for (size_t i = 0; i < m; ++i) {
            const double p = evals[i] / total;
            if (p > 0.0) entropy -= p * std::log(p);
        }
        out.effective_rank = std::exp(entropy);
    }

    const size_t dirs = std::min(static_cast<size_t>(max_dirs), m);
    out.top_energy_fractions.assign(dirs, 0.0);
    if (total > 0.0) {
        for (size_t i = 0; i < dirs; ++i) {
            out.top_energy_fractions[i] = evals[i] / total;
            out.explained_energy += out.top_energy_fractions[i];
        }
    }
    if (!std::isfinite(out.stable_rank) || !std::isfinite(out.participation_ratio) ||
        !std::isfinite(out.effective_rank) || !std::isfinite(out.explained_energy)) {
        out = SpectralSummary{};
        out.nodata = "NODATA:numerical-overflow";
        return out;
    }
    return out;
}

/* ============================================================================
 * 2. Intrinsic dimension.
 * ========================================================================== */

IntrinsicDimensionResult intrinsic_dimension_twonn(const double* x, size_t n,
                                                   size_t d, size_t max_points) {
    IntrinsicDimensionResult out;
    std::vector<double> pts;
    size_t m = 0;
    std::string nodata;
    if (!collect_points(x, n, d, max_points, pts, m, nodata)) {
        out.nodata = nodata;
        return out;
    }
    double max_abs = 0.0;
    for (double v : pts) max_abs = std::max(max_abs, std::fabs(v));
    const double dup_eps = 1e-14 * std::max(1.0, max_abs);

    std::vector<std::pair<double, size_t>> neigh;
    neigh.reserve(m - 1);
    std::vector<double> log_ratios;
    log_ratios.reserve(m);
    for (size_t i = 0; i < m; ++i) {
        const double* pi = pts.data() + i * d;
        neigh.clear();
        for (size_t j = 0; j < m; ++j) {
            if (j == i) continue;
            const double* pj = pts.data() + j * d;
            double acc = 0.0;
            for (size_t c = 0; c < d; ++c) {
                const double diff = pi[c] - pj[c];
                acc += diff * diff;
            }
            if (!std::isfinite(acc)) {
                out.nodata = "NODATA:numerical-overflow";
                return out;
            }
            neigh.emplace_back(acc, j);
        }
        std::sort(neigh.begin(), neigh.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first < b.first;
            return a.second < b.second;
        });
        const double r1 = std::sqrt(neigh[0].first);
        const double r2 = std::sqrt(neigh[1].first);
        if (!(r1 > dup_eps)) continue; /* duplicate nearest neighbor */
        if (!(r2 > r1)) continue;      /* exact tie / degenerate */
        const double lr = std::log(r2 / r1);
        if (!std::isfinite(lr) || lr <= 0.0) continue;
        log_ratios.push_back(lr);
    }
    if (log_ratios.size() < 3) {
        out.nodata = "NODATA:degenerate";
        return out;
    }
    double sum = 0.0;
    for (double v : log_ratios) sum += v;
    const double mean = sum / static_cast<double>(log_ratios.size());
    if (!(mean > 0.0) || !std::isfinite(mean)) {
        out.nodata = "NODATA:degenerate";
        return out;
    }
    double var = 0.0;
    for (double v : log_ratios) {
        const double dv = v - mean;
        var += dv * dv;
    }
    var /= static_cast<double>(log_ratios.size() - 1);
    const double sd = std::sqrt(std::max(0.0, var));
    const double estimate = 1.0 / mean;
    if (!std::isfinite(estimate)) {
        out.nodata = "NODATA:degenerate";
        return out;
    }
    out.valid = true;
    out.estimate = estimate;
    out.std_error = (sd / std::sqrt(static_cast<double>(log_ratios.size()))) /
                    (mean * mean);
    out.points_used = log_ratios.size();
    out.k = 2;
    return out;
}

IntrinsicDimensionResult intrinsic_dimension_mle(const double* x, size_t n,
                                                 size_t d, uint32_t k,
                                                 size_t max_points) {
    IntrinsicDimensionResult out;
    if (k < 2 || k > kMaxIntrinsicK) {
        out.nodata = "NODATA:invalid-k";
        return out;
    }
    std::vector<double> pts;
    size_t m = 0;
    std::string nodata;
    if (!collect_points(x, n, d, max_points, pts, m, nodata)) {
        out.nodata = nodata;
        return out;
    }
    if (static_cast<size_t>(k) >= m) {
        out.nodata = "NODATA:k-out-of-range";
        return out;
    }
    double max_abs = 0.0;
    for (double v : pts) max_abs = std::max(max_abs, std::fabs(v));
    const double dup_eps = 1e-14 * std::max(1.0, max_abs);

    std::vector<std::pair<double, size_t>> neigh;
    neigh.reserve(m - 1);
    std::vector<double> local_dims;
    local_dims.reserve(m);
    for (size_t i = 0; i < m; ++i) {
        const double* pi = pts.data() + i * d;
        neigh.clear();
        for (size_t j = 0; j < m; ++j) {
            if (j == i) continue;
            const double* pj = pts.data() + j * d;
            double acc = 0.0;
            for (size_t c = 0; c < d; ++c) {
                const double diff = pi[c] - pj[c];
                acc += diff * diff;
            }
            if (!std::isfinite(acc)) {
                out.nodata = "NODATA:numerical-overflow";
                return out;
            }
            neigh.emplace_back(acc, j);
        }
        std::sort(neigh.begin(), neigh.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first < b.first;
            return a.second < b.second;
        });
        const double rk = std::sqrt(neigh[static_cast<size_t>(k) - 1].first);
        if (!(rk > dup_eps)) continue;
        double sum_log = 0.0;
        bool ok = true;
        for (size_t j = 0; j < static_cast<size_t>(k) - 1; ++j) {
            const double rj = std::sqrt(neigh[j].first);
            if (!(rj > dup_eps)) {
                ok = false;
                break;
            }
            const double ratio = rk / rj;
            if (!(ratio > 0.0) || !std::isfinite(ratio)) {
                ok = false;
                break;
            }
            sum_log += std::log(ratio);
        }
        if (!ok) continue;
        const double mean_log = sum_log / static_cast<double>(k - 1);
        if (!(mean_log > 0.0) || !std::isfinite(mean_log)) continue;
        const double dim = 1.0 / mean_log;
        if (std::isfinite(dim) && dim > 0.0) local_dims.push_back(dim);
    }
    if (local_dims.size() < 3) {
        out.nodata = "NODATA:degenerate";
        return out;
    }
    double sum = 0.0;
    for (double v : local_dims) sum += v;
    const double mean = sum / static_cast<double>(local_dims.size());
    double var = 0.0;
    for (double v : local_dims) {
        const double dv = v - mean;
        var += dv * dv;
    }
    var /= static_cast<double>(local_dims.size() - 1);
    const double sd = std::sqrt(std::max(0.0, var));
    if (!std::isfinite(mean) || !(mean > 0.0)) {
        out.nodata = "NODATA:degenerate";
        return out;
    }
    out.valid = true;
    out.estimate = mean;
    out.std_error = sd / std::sqrt(static_cast<double>(local_dims.size()));
    out.points_used = local_dims.size();
    out.k = k;
    return out;
}

IntrinsicDimensionResult intrinsic_dimension_correlation(const double* x,
                                                          size_t n, size_t d,
                                                          size_t max_points) {
    IntrinsicDimensionResult out;
    std::vector<double> pts;
    size_t m = 0;
    std::string nodata;
    if (!collect_points(x, n, d, max_points, pts, m, nodata)) {
        out.nodata = nodata;
        return out;
    }
    const size_t pairs = m * (m - 1) / 2;
    std::vector<double> dist;
    dist.reserve(pairs);
    for (size_t i = 0; i < m; ++i) {
        const double* pi = pts.data() + i * d;
        for (size_t j = i + 1; j < m; ++j) {
            const double* pj = pts.data() + j * d;
            double acc = 0.0;
            for (size_t c = 0; c < d; ++c) {
                const double diff = pi[c] - pj[c];
                acc += diff * diff;
            }
            if (!std::isfinite(acc)) {
                out.nodata = "NODATA:numerical-overflow";
                return out;
            }
            dist.push_back(std::sqrt(acc));
        }
    }
    std::sort(dist.begin(), dist.end());

    /* Radius window [0.1%, 10%] of the sorted pairwise distances; the scaling
     * region of C(r) ~ r^nu sits well below saturation (~2/m).  Skip any zero
     * radii caused by duplicate points. */
    size_t lo = pairs / 1000;
    const size_t hi = pairs / 10;
    while (lo < hi && !(dist[lo] > 0.0)) ++lo;
    if (lo >= hi || !(dist[hi] > dist[lo])) {
        out.nodata = "NODATA:degenerate";
        return out;
    }
    const double r_lo = dist[lo];
    const double r_hi = dist[hi];
    if (!std::isfinite(r_lo) || !std::isfinite(r_hi)) {
        out.nodata = "NODATA:numerical-overflow";
        return out;
    }

    constexpr size_t kRadii = 16;
    double sx = 0.0, sy = 0.0, sxx = 0.0, sxy = 0.0, syy = 0.0;
    size_t kfit = 0;
    for (size_t t = 0; t < kRadii; ++t) {
        const double frac = static_cast<double>(t) /
                            static_cast<double>(kRadii - 1);
        const double r = r_lo * std::pow(r_hi / r_lo, frac);
        if (!(r > 0.0) || !std::isfinite(r)) continue;
        const size_t count = static_cast<size_t>(
            std::upper_bound(dist.begin(), dist.end(), r) - dist.begin());
        const double c = static_cast<double>(count) / static_cast<double>(pairs);
        if (!(c > 0.0) || !(c < 1.0)) continue;
        const double lx = std::log(r);
        const double ly = std::log(c);
        if (!std::isfinite(lx) || !std::isfinite(ly)) continue;
        sx += lx;
        sy += ly;
        sxx += lx * lx;
        sxy += lx * ly;
        syy += ly * ly;
        ++kfit;
    }
    if (kfit < 4) {
        out.nodata = "NODATA:insufficient-samples";
        return out;
    }
    const double inv = 1.0 / static_cast<double>(kfit);
    const double sxx_c = sxx - sx * sx * inv;
    const double sxy_c = sxy - sx * sy * inv;
    const double syy_c = syy - sy * sy * inv;
    if (!(sxx_c > 0.0) || !std::isfinite(sxx_c) || !std::isfinite(sxy_c)) {
        out.nodata = "NODATA:degenerate";
        return out;
    }
    const double slope = sxy_c / sxx_c;
    if (!(slope > 0.0) || !std::isfinite(slope)) {
        out.nodata = "NODATA:degenerate";
        return out;
    }
    double se = 0.0;
    if (kfit > 2) {
        const double ssr = std::max(0.0, syy_c - slope * sxy_c);
        se = std::sqrt(ssr / static_cast<double>(kfit - 2) / sxx_c);
    }
    if (!std::isfinite(se)) se = 0.0;
    out.valid = true;
    out.estimate = slope;
    out.std_error = se;
    out.points_used = m;
    out.k = 0;
    return out;
}

PcaDimensionResult intrinsic_dimension_pca(const double* x, size_t n, size_t d,
                                           double target_energy) {
    PcaDimensionResult out;
    if (!std::isfinite(target_energy) || target_energy <= 0.0 ||
        target_energy > 1.0) {
        out.nodata = "NODATA:invalid-options";
        return out;
    }
    SpectralOptions opts;
    opts.center = true;
    opts.include_spectrum = true;
    const SpectralSummary s = compute_spectral_summary(x, n, d, 0, &opts);
    if (!s.valid) {
        out.nodata = s.nodata;
        return out;
    }
    out.valid = true;
    out.samples = n;
    out.ambient_dim = d;
    out.target_energy = target_energy;
    out.participation_dimension = s.participation_ratio;
    out.entropy_dimension = s.effective_rank;
    out.cumulative_energy.assign(s.spectrum.size(), 0.0);
    if (!(s.total_variance > 0.0)) {
        /* Zero-variance point cloud: 0-dimensional, not an error. */
        return out;
    }
    double cumulative = 0.0;
    bool reached = false;
    for (size_t i = 0; i < s.spectrum.size(); ++i) {
        cumulative += s.spectrum[i];
        const double frac = clamp01(cumulative / s.total_variance);
        out.cumulative_energy[i] = frac;
        if (!reached && frac >= target_energy) {
            out.components = i + 1;
            out.explained_energy = frac;
            reached = true;
        }
    }
    if (!reached) {
        /* Round-off: the full spectrum must reach 1. */
        out.components = s.spectrum.size();
        out.explained_energy = out.cumulative_energy.empty()
                                   ? 0.0
                                   : out.cumulative_energy.back();
    }
    out.projection_residual = clamp01(1.0 - out.explained_energy);
    if (!std::isfinite(out.explained_energy) ||
        !std::isfinite(out.participation_dimension) ||
        !std::isfinite(out.entropy_dimension)) {
        out = PcaDimensionResult{};
        out.nodata = "NODATA:numerical-overflow";
    }
    return out;
}

/* ============================================================================
 * 3. Principal angles and orthonormalization.
 * ========================================================================== */
bool orthonormalize_columns(const double* a, size_t d, size_t k,
                            std::vector<double>& q_out, std::string* error) {
    q_out.clear();
    if (a == nullptr || d == 0 || k == 0) {
        set_error(error, "NODATA:empty-input");
        return false;
    }
    if (!work_within_bound(d, k)) {
        set_error(error, "NODATA:input-too-large");
        return false;
    }
    if (!finite_all(a, d * k)) {
        set_error(error, "NODATA:non-finite-input");
        return false;
    }
    std::vector<double> q(d * k, 0.0);
    std::vector<double> v(d, 0.0);
    for (size_t col = 0; col < k; ++col) {
        double orig = 0.0;
        for (size_t row = 0; row < d; ++row) {
            v[row] = a[row * k + col];
            orig += v[row] * v[row];
        }
        if (!std::isfinite(orig)) {
            set_error(error, "NODATA:numerical-overflow");
            return false;
        }
        orig = std::sqrt(orig);
        if (!(orig > 0.0)) {
            set_error(error, "NODATA:rank-deficient");
            return false;
        }
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t c = 0; c < col; ++c) {
                double dot = 0.0;
                for (size_t row = 0; row < d; ++row) dot += v[row] * q[row * k + c];
                for (size_t row = 0; row < d; ++row) v[row] -= dot * q[row * k + c];
            }
        }
        double nrm = 0.0;
        for (size_t row = 0; row < d; ++row) nrm += v[row] * v[row];
        nrm = std::sqrt(nrm);
        if (!std::isfinite(nrm) || !(nrm > 1e-10 * orig)) {
            set_error(error, "NODATA:rank-deficient");
            return false;
        }
        for (size_t row = 0; row < d; ++row) q[row * k + col] = v[row] / nrm;
    }
    q_out.swap(q);
    return true;
}

PrincipalAngles principal_angles(const double* q1, size_t d, size_t k1,
                                 const double* q2, size_t k2,
                                 bool assume_orthonormal) {
    PrincipalAngles out;
    if (q1 == nullptr || q2 == nullptr || d == 0 || k1 == 0 || k2 == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (!work_within_bound(d, std::max(k1, k2))) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    if (!finite_all(q1, d * k1) || !finite_all(q2, d * k2)) {
        out.nodata = "NODATA:non-finite-input";
        return out;
    }
    std::vector<double> a1, a2;
    const double* p1 = q1;
    const double* p2 = q2;
    if (!assume_orthonormal) {
        std::string err;
        if (!orthonormalize_columns(q1, d, k1, a1, &err)) {
            out.nodata = err;
            return out;
        }
        if (!orthonormalize_columns(q2, d, k2, a2, &err)) {
            out.nodata = err;
            return out;
        }
        p1 = a1.data();
        p2 = a2.data();
    }
    const size_t m = std::min(k1, k2);
    if (m > kMaxJacobiDim) {
        out.nodata = "NODATA:dimension-exceeds-bound";
        return out;
    }
    std::vector<double> cross(k1 * k2, 0.0);
    for (size_t r = 0; r < d; ++r) {
        for (size_t a = 0; a < k1; ++a) {
            const double va = p1[r * k1 + a];
            for (size_t b = 0; b < k2; ++b) {
                cross[a * k2 + b] += va * p2[r * k2 + b];
            }
        }
    }
    for (double v : cross) {
        if (!std::isfinite(v)) {
            out.nodata = "NODATA:numerical-overflow";
            return out;
        }
    }
    std::vector<double> gram(m * m, 0.0);
    if (k1 <= k2) {
        for (size_t a = 0; a < m; ++a) {
            for (size_t b = a; b < m; ++b) {
                double acc = 0.0;
                for (size_t t = 0; t < k2; ++t) {
                    acc += cross[a * k2 + t] * cross[b * k2 + t];
                }
                gram[a * m + b] = acc;
                gram[b * m + a] = acc;
            }
        }
    } else {
        for (size_t a = 0; a < m; ++a) {
            for (size_t b = a; b < m; ++b) {
                double acc = 0.0;
                for (size_t t = 0; t < k1; ++t) {
                    acc += cross[t * k2 + a] * cross[t * k2 + b];
                }
                gram[a * m + b] = acc;
                gram[b * m + a] = acc;
            }
        }
    }
    std::vector<double> evals, evecs;
    std::string nodata;
    if (!jacobi_eigen_symmetric(gram, m, static_cast<uint32_t>(kDefaultSweeps),
                                evals, evecs, nodata)) {
        out.nodata = nodata;
        return out;
    }
    out.valid = true;
    out.dim = d;
    out.k1 = k1;
    out.k2 = k2;
    out.k = m;
    out.cosines.resize(m);
    out.angles.resize(m);
    double grass2 = 0.0;
    double chordal2 = 0.0;
    for (size_t i = 0; i < m; ++i) {
        double c = std::sqrt(std::max(0.0, evals[i]));
        c = clamp01(c);
        /* acos has infinite slope at 1; snap round-off at the endpoints so
         * identical subspaces report exactly zero angle. */
        if (c > 1.0 - 1e-12) c = 1.0;
        if (c < 1e-12) c = 0.0;
        out.cosines[i] = c;
        const double theta = std::acos(c);
        out.angles[i] = theta;
        grass2 += theta * theta;
        chordal2 += (1.0 - c * c);
    }
    out.grassmann_distance = std::sqrt(grass2);
    out.max_principal_angle = out.angles.back();
    out.chordal_distance = std::sqrt(std::max(0.0, chordal2));
    if (!std::isfinite(out.grassmann_distance) || !std::isfinite(out.chordal_distance)) {
        out = PrincipalAngles{};
        out.nodata = "NODATA:numerical-overflow";
        return out;
    }
    return out;
}

/* ============================================================================
 * 4. Bivector coupling.
 * ========================================================================== */

BivectorCoupling bivector_coupling(const double* a, size_t k) {
    BivectorCoupling out;
    if (a == nullptr || k == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (!work_within_bound(k, k)) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    if (!finite_all(a, k * k)) {
        out.nodata = "NODATA:non-finite-input";
        return out;
    }
    out.valid = true;
    out.k = k;
    out.skew.assign(k * k, 0.0);
    const size_t planes = k * (k - 1) / 2;
    out.pairwise_plane_energy.assign(planes, 0.0);
    double skew2 = 0.0;
    double sym2 = 0.0;
    double total2 = 0.0;
    for (size_t i = 0; i < k; ++i) {
        for (size_t j = 0; j < k; ++j) {
            const double aij = a[i * k + j];
            const double aji = a[j * k + i];
            const double s = 0.5 * (aij - aji);
            out.skew[i * k + j] = s;
            skew2 += s * s;
        }
    }
    for (size_t i = 0; i < k; ++i) {
        for (size_t j = i; j < k; ++j) {
            const double aij = a[i * k + j];
            const double aji = a[j * k + i];
            const double sym = 0.5 * (aij + aji);
            if (i == j) {
                sym2 += sym * sym;
                total2 += aij * aij;
            } else {
                sym2 += 2.0 * sym * sym;
                total2 += aij * aij + aji * aji;
                const double s = out.skew[i * k + j];
                out.pairwise_plane_energy[bivector_plane_index(k, i, j)] = 2.0 * s * s;
            }
        }
    }
    out.skew_frobenius = std::sqrt(std::max(0.0, skew2));
    out.symmetric_frobenius = std::sqrt(std::max(0.0, sym2));
    out.total_frobenius = std::sqrt(std::max(0.0, total2));
    out.skew_fraction = (out.total_frobenius > 0.0)
                            ? (out.skew_frobenius / out.total_frobenius)
                            : 0.0;
    if (!std::isfinite(out.skew_frobenius) ||
        !std::isfinite(out.symmetric_frobenius) ||
        !std::isfinite(out.total_frobenius) ||
        !std::isfinite(out.skew_fraction)) {
        out = BivectorCoupling{};
        out.nodata = "NODATA:numerical-overflow";
        return out;
    }
    return out;
}

/* ============================================================================
 * 5. Procrustes transport and holonomy.
 * ========================================================================== */

bool procrustes_rotation(const double* from_basis, const double* to_basis,
                         size_t d, size_t k, std::vector<double>& r_out,
                         std::string* error) {
    r_out.clear();
    if (from_basis == nullptr || to_basis == nullptr || d == 0 || k == 0) {
        set_error(error, "NODATA:empty-input");
        return false;
    }
    if (!work_within_bound(d, k)) {
        set_error(error, "NODATA:input-too-large");
        return false;
    }
    if (!finite_all(from_basis, d * k) || !finite_all(to_basis, d * k)) {
        set_error(error, "NODATA:non-finite-input");
        return false;
    }
    if (k > kMaxJacobiDim) {
        set_error(error, "NODATA:dimension-exceeds-bound");
        return false;
    }
    /* M = from^T * to  (k x k), not symmetric in general. */
    std::vector<double> m(k * k, 0.0);
    for (size_t a = 0; a < k; ++a) {
        for (size_t b = 0; b < k; ++b) {
            double acc = 0.0;
            for (size_t r = 0; r < d; ++r) {
                acc += from_basis[r * k + a] * to_basis[r * k + b];
            }
            if (!std::isfinite(acc)) {
                set_error(error, "NODATA:numerical-overflow");
                return false;
            }
            m[a * k + b] = acc;
        }
    }
    std::string nodata;
    if (!polar_orthogonal(m, k, r_out, nodata)) {
        set_error(error, nodata.c_str());
        r_out.clear();
        return false;
    }
    return true;
}

LayerTransportResult layer_transport_holonomy(const double* bases, size_t layers,
                                              size_t d, size_t k,
                                              bool closed_loop) {
    LayerTransportResult out;
    if (bases == nullptr || layers == 0 || d == 0 || k == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (k > d) {
        out.nodata = "NODATA:rank-deficient";
        return out;
    }
    if (!work_within_bound(layers, d * k)) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    if (!finite_all(bases, layers * d * k)) {
        out.nodata = "NODATA:non-finite-input";
        return out;
    }
    if (k > kMaxJacobiDim) {
        out.nodata = "NODATA:dimension-exceeds-bound";
        return out;
    }

    out.valid = true;
    out.layers = layers;
    out.dim = d;
    out.k = k;
    out.closed_loop = closed_loop;
    out.composite_rotation.assign(k * k, 0.0);
    for (size_t i = 0; i < k; ++i) out.composite_rotation[i * k + i] = 1.0;

    const size_t steps = closed_loop ? layers : (layers > 1 ? layers - 1 : 0);
    if (steps == 0) return out;

    std::vector<double> composite = out.composite_rotation;
    double sum_drift = 0.0;
    double max_drift = 0.0;
    double max_resid = 0.0;
    for (size_t s = 0; s < steps; ++s) {
        const size_t from_layer = s;
        const size_t to_layer = (s + 1 < layers) ? (s + 1) : 0;
        const double* from = bases + from_layer * d * k;
        const double* to = bases + to_layer * d * k;
        std::vector<double> r;
        std::string err;
        if (!procrustes_rotation(from, to, d, k, r, &err)) {
            out = LayerTransportResult{};
            out.nodata = err;
            return out;
        }
        out.step_rotations.insert(out.step_rotations.end(), r.begin(), r.end());
        out.step_angles.push_back(collective_rotation_angle(r, k));

        /* Procrustes residual ||to - from * R||_F / sqrt(k). */
        double resid2 = 0.0;
        for (size_t row = 0; row < d; ++row) {
            for (size_t col = 0; col < k; ++col) {
                double pred = 0.0;
                for (size_t t = 0; t < k; ++t) {
                    pred += from[row * k + t] * r[t * k + col];
                }
                const double diff = to[row * k + col] - pred;
                resid2 += diff * diff;
            }
        }
        max_resid = std::max(max_resid, std::sqrt(resid2 / static_cast<double>(k)));

        PrincipalAngles pa = principal_angles(from, d, k, to, k, true);
        if (!pa.valid) {
            out = LayerTransportResult{};
            out.nodata = pa.nodata;
            return out;
        }
        max_drift = std::max(max_drift, pa.grassmann_distance);
        sum_drift += pa.grassmann_distance;

        std::vector<double> next;
        matmul_square(composite, r, k, next);
        composite.swap(next);
    }

    out.composite_rotation = composite;
    out.holonomy_angle = collective_rotation_angle(composite, k);
    double frob2 = 0.0;
    for (size_t i = 0; i < k; ++i) {
        for (size_t j = 0; j < k; ++j) {
            const double target = (i == j) ? 1.0 : 0.0;
            const double diff = composite[i * k + j] - target;
            frob2 += diff * diff;
        }
    }
    out.holonomy_frobenius = std::sqrt(std::max(0.0, frob2));
    out.subspace_drift = max_drift;
    out.mean_subspace_drift = sum_drift / static_cast<double>(steps);
    out.procrustes_residual = max_resid;
    if (!std::isfinite(out.holonomy_angle) ||
        !std::isfinite(out.holonomy_frobenius) ||
        !std::isfinite(out.subspace_drift) ||
        !std::isfinite(out.mean_subspace_drift) ||
        !std::isfinite(out.procrustes_residual)) {
        out = LayerTransportResult{};
        out.nodata = "NODATA:numerical-overflow";
        return out;
    }
    return out;
}

/* ============================================================================
 * 6. Causal cone.
 * ========================================================================== */

bool causal_cone(const double* adj, size_t n, const size_t* seeds,
                 size_t seed_count, std::vector<uint8_t>& out_reachable) {
    out_reachable.clear();
    if (adj == nullptr || n == 0 || seeds == nullptr || seed_count == 0) {
        return false;
    }
    if (n > kMaxCausalNodes) return false;
    if (n > std::numeric_limits<size_t>::max() / n) return false;
    const size_t entries = n * n;
    if (!finite_all(adj, entries)) return false;
    for (size_t s = 0; s < seed_count; ++s) {
        if (seeds[s] >= n) return false;
    }
    std::vector<uint8_t> visited(n, 0);
    std::vector<size_t> queue;
    queue.reserve(n);
    for (size_t s = 0; s < seed_count; ++s) {
        const size_t seed = seeds[s];
        if (!visited[seed]) {
            visited[seed] = 1;
            queue.push_back(seed);
        }
    }
    size_t head = 0;
    while (head < queue.size()) {
        const size_t u = queue[head++];
        const double* row = adj + u * n;
        for (size_t v = 0; v < n; ++v) {
            if (!visited[v] && row[v] > 0.0) {
                visited[v] = 1;
                queue.push_back(v);
            }
        }
    }
    out_reachable.assign(visited.begin(), visited.end());
    return true;
}

bool causal_cone(const double* adj, size_t n, size_t seed,
                 std::vector<uint8_t>& out_reachable) {
    return causal_cone(adj, n, &seed, 1, out_reachable);
}

/* ============================================================================
 * 7. DOF budget.
 * ========================================================================== */

DofBudget compute_dof_budget(const double* x, size_t n, size_t d_act,
                             const double* w, size_t d_out) {
    DofBudget out;
    if (x == nullptr || w == nullptr || n == 0 || d_act == 0 || d_out == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (!work_within_bound(n, d_act) || !work_within_bound(d_out, d_act)) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    if (!finite_all(x, n * d_act) || !finite_all(w, d_out * d_act)) {
        out.nodata = "NODATA:non-finite-input";
        return out;
    }
    std::string nodata;
    std::vector<std::vector<double>> basis;
    if (!row_space_basis(w, d_out, d_act, basis, nodata)) {
        out.nodata = nodata;
        return out;
    }

    /* Center X columns and compute total / active energies directly. */
    std::vector<double> mean(d_act, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const double* row = x + i * d_act;
        for (size_t j = 0; j < d_act; ++j) mean[j] += row[j];
    }
    for (size_t j = 0; j < d_act; ++j) {
        mean[j] /= static_cast<double>(n);
        if (!std::isfinite(mean[j])) {
            out.nodata = "NODATA:numerical-overflow";
            return out;
        }
    }
    std::vector<double> xc(d_act, 0.0);
    double total_sq = 0.0;
    double active_sq = 0.0;
    for (size_t i = 0; i < n; ++i) {
        const double* row = x + i * d_act;
        double row_norm2 = 0.0;
        for (size_t j = 0; j < d_act; ++j) {
            xc[j] = row[j] - mean[j];
            row_norm2 += xc[j] * xc[j];
        }
        total_sq += row_norm2;
        for (const auto& b : basis) {
            double dot = 0.0;
            for (size_t j = 0; j < d_act; ++j) dot += xc[j] * b[j];
            active_sq += dot * dot;
        }
    }
    const double total = total_sq / static_cast<double>(n);
    double active = active_sq / static_cast<double>(n);
    if (!std::isfinite(total) || !std::isfinite(active)) {
        out.nodata = "NODATA:numerical-overflow";
        return out;
    }
    if (active > total && active - total <= 1e-9 * std::max(1.0, total)) {
        active = total;
    }
    if (active > total) active = total;
    const double gauge = std::max(0.0, total - active);

    SpectralOptions opts;
    opts.center = true;
    opts.include_spectrum = true;
    SpectralSummary summary = compute_spectral_summary(x, n, d_act, 0, &opts);
    if (!summary.valid) {
        out.nodata = summary.nodata;
        return out;
    }

    out.valid = true;
    out.samples = n;
    out.ambient_dim = d_act;
    out.readout_dim = d_out;
    out.active_dim = basis.size();
    out.total_variance = total;
    out.active_variance = active;
    out.gauge_variance = gauge;
    out.active_fraction = (total > 0.0) ? clamp01(active / total) : 0.0;
    out.gauge_fraction = (total > 0.0) ? clamp01(gauge / total) : 0.0;
    out.effective_rank = summary.effective_rank;
    out.covariance_eigenvalues = summary.spectrum;
    return out;
}

/* ============================================================================
 * 8. Forensic top-k directions and bivector projection.
 * ========================================================================== */

TopKGeometry select_top_k_directions(const double* x, size_t n, size_t d,
                                     uint32_t k, bool center) {
    TopKGeometry out;
    if (x == nullptr || n == 0 || d == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (k == 0 || static_cast<size_t>(k) > d || k > kMaxTopKDirections) {
        out.nodata = "NODATA:k-out-of-range";
        return out;
    }
    if (!work_within_bound(n, d)) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    if (!finite_all(x, n * d)) {
        out.nodata = "NODATA:non-finite-input";
        return out;
    }
    std::vector<double> centered;
    std::string nodata;
    if (!build_centered(x, n, d, center, centered, nodata)) {
        out.nodata = nodata;
        return out;
    }
    const double* data = center ? centered.data() : x;
    const size_t want = static_cast<size_t>(k);

    if (d <= n && d <= kMaxJacobiDim) {
        std::vector<double> evals, evecs;
        size_t eigen_dim = 0;
        if (!covariance_spectrum(data, n, d, static_cast<uint32_t>(kDefaultSweeps),
                                 evals, evecs, eigen_dim, nodata)) {
            out.nodata = nodata;
            return out;
        }
        for (double& v : evals) v = std::max(0.0, v);
        double total = 0.0;
        for (double v : evals) total += v;
        double top_sum = 0.0;
        out.directions.assign(d * want, 0.0);
        out.eigenvalues.assign(want, 0.0);
        for (size_t j = 0; j < want; ++j) {
            out.eigenvalues[j] = evals[j];
            top_sum += evals[j];
            for (size_t row = 0; row < d; ++row) {
                out.directions[row * want + j] = evecs[row * d + j];
            }
        }
        double explained = (total > 0.0) ? clamp01(top_sum / total) : 0.0;
        out.valid = true;
        out.k = want;
        out.ambient_dim = d;
        out.total_variance = total;
        out.explained_energy = explained;
        out.projection_residual = (total > 0.0) ? (1.0 - explained) : 0.0;
        if (!std::isfinite(total) || !std::isfinite(explained)) {
            out = TopKGeometry{};
            out.nodata = "NODATA:numerical-overflow";
        }
        return out;
    }

    /* Otherwise work in sample space (n must fit the bound): handles both
     * d > kMaxJacobiDim and n < d (where the d x d covariance is avoided or
     * cannot be formed within the Jacobi cap). */
    if (n > kMaxJacobiDim) {
        out.nodata = "NODATA:dimension-exceeds-bound";
        return out;
    }
    std::vector<double> gram(n * n, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const double* ri = data + i * d;
        for (size_t j = i; j < n; ++j) {
            const double* rj = data + j * d;
            double acc = 0.0;
            for (size_t c = 0; c < d; ++c) acc += ri[c] * rj[c];
            if (!std::isfinite(acc)) {
                out.nodata = "NODATA:numerical-overflow";
                return out;
            }
            gram[i * n + j] = acc;
            gram[j * n + i] = acc;
        }
    }
    const double inv_n = 1.0 / static_cast<double>(n);
    for (double& v : gram) v *= inv_n;
    std::vector<double> evals, evecs;
    if (!jacobi_eigen_symmetric(gram, n, static_cast<uint32_t>(kDefaultSweeps),
                                evals, evecs, nodata)) {
        out.nodata = nodata;
        return out;
    }
    for (double& v : evals) v = std::max(0.0, v);
    double total = 0.0;
    for (double v : evals) total += v;

    out.directions.assign(d * want, 0.0);
    out.eigenvalues.assign(want, 0.0);
    std::vector<uint8_t> filled(want, 0);
    const double lmax = evals.empty() ? 0.0 : evals[0];
    const double rel_tol = std::max(1e-12, lmax * 1e-12);
    for (size_t j = 0; j < want; ++j) {
        if (j < n) out.eigenvalues[j] = evals[j];
        if (j >= n || !(evals[j] > rel_tol)) continue;
        std::vector<double> dir(d, 0.0);
        for (size_t row = 0; row < n; ++row) {
            const double coeff = evecs[row * n + j];
            const double* xrow = data + row * d;
            for (size_t c = 0; c < d; ++c) dir[c] += xrow[c] * coeff;
        }
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t c = 0; c < want; ++c) {
                if (!filled[c]) continue;
                double dot = 0.0;
                for (size_t row = 0; row < d; ++row) {
                    dot += dir[row] * out.directions[row * want + c];
                }
                for (size_t row = 0; row < d; ++row) {
                    dir[row] -= dot * out.directions[row * want + c];
                }
            }
        }
        double nrm = 0.0;
        for (double val : dir) nrm += val * val;
        nrm = std::sqrt(nrm);
        if (!(nrm > 1e-12) || !std::isfinite(nrm)) continue;
        for (size_t row = 0; row < d; ++row) {
            out.directions[row * want + j] = dir[row] / nrm;
        }
        filled[j] = 1;
    }
    /* Complete any missing directions deterministically in ambient space. */
    for (size_t j = 0; j < want; ++j) {
        if (filled[j]) continue;
        bool placed = false;
        for (size_t e = 0; e < d && !placed; ++e) {
            std::vector<double> dir(d, 0.0);
            dir[e] = 1.0;
            for (int pass = 0; pass < 2; ++pass) {
                for (size_t c = 0; c < want; ++c) {
                    if (!filled[c]) continue;
                    double dot = 0.0;
                    for (size_t row = 0; row < d; ++row) {
                        dot += dir[row] * out.directions[row * want + c];
                    }
                    for (size_t row = 0; row < d; ++row) {
                        dir[row] -= dot * out.directions[row * want + c];
                    }
                }
            }
            double nrm = 0.0;
            for (double val : dir) nrm += val * val;
            nrm = std::sqrt(nrm);
            if (nrm > 1e-8) {
                for (size_t row = 0; row < d; ++row) {
                    out.directions[row * want + j] = dir[row] / nrm;
                }
                filled[j] = 1;
                placed = true;
            }
        }
        if (!placed) {
            out = TopKGeometry{};
            out.nodata = "NODATA:svd-failed";
            return out;
        }
    }
    double top_sum = 0.0;
    for (size_t j = 0; j < want; ++j) {
        if (j < n) top_sum += std::max(0.0, evals[j]);
    }
    const double explained = (total > 0.0) ? clamp01(top_sum / total) : 0.0;
    out.valid = true;
    out.k = want;
    out.ambient_dim = d;
    out.total_variance = total;
    out.explained_energy = explained;
    out.projection_residual = (total > 0.0) ? (1.0 - explained) : 0.0;
    if (!std::isfinite(total) || !std::isfinite(explained)) {
        out = TopKGeometry{};
        out.nodata = "NODATA:numerical-overflow";
    }
    return out;
}

TopKBivector bivector_for_top_k(const double* x, size_t n, size_t d,
                                const double* op, size_t op_dim, uint32_t k,
                                bool center) {
    TopKBivector out;
    if (x == nullptr || op == nullptr || n == 0 || d == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (op_dim != d) {
        out.nodata = "NODATA:operator-dim-mismatch";
        return out;
    }
    if (!work_within_bound(d, d)) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    if (!finite_all(op, d * d)) {
        out.nodata = "NODATA:non-finite-input";
        return out;
    }
    TopKGeometry top = select_top_k_directions(x, n, d, k, center);
    if (!top.valid) {
        out.nodata = top.nodata;
        return out;
    }
    const size_t kk = top.k;
    const double* q = top.directions.data();
    /* AQ (d x k), then C = Q^T A Q (k x k). */
    std::vector<double> aq(d * kk, 0.0);
    for (size_t row = 0; row < d; ++row) {
        const double* arow = op + row * d;
        for (size_t col = 0; col < kk; ++col) {
            double acc = 0.0;
            for (size_t t = 0; t < d; ++t) acc += arow[t] * q[t * kk + col];
            if (!std::isfinite(acc)) {
                out.nodata = "NODATA:numerical-overflow";
                return out;
            }
            aq[row * kk + col] = acc;
        }
    }
    std::vector<double> c(kk * kk, 0.0);
    for (size_t a = 0; a < kk; ++a) {
        for (size_t b = 0; b < kk; ++b) {
            double acc = 0.0;
            for (size_t row = 0; row < d; ++row) {
                acc += q[row * kk + a] * aq[row * kk + b];
            }
            if (!std::isfinite(acc)) {
                out.nodata = "NODATA:numerical-overflow";
                return out;
            }
            c[a * kk + b] = acc;
        }
    }
    BivectorCoupling bc = bivector_coupling(c.data(), kk);
    if (!bc.valid) {
        out.nodata = bc.nodata;
        return out;
    }
    double op_norm2 = 0.0;
    for (size_t i = 0; i < d * d; ++i) op_norm2 += op[i] * op[i];
    double c_norm2 = 0.0;
    for (double v : c) c_norm2 += v * v;
    if (!std::isfinite(op_norm2) || !std::isfinite(c_norm2)) {
        out.nodata = "NODATA:numerical-overflow";
        return out;
    }
    double op_resid = 0.0;
    if (op_norm2 > 0.0) {
        const double rem = std::max(0.0, op_norm2 - c_norm2);
        op_resid = std::sqrt(rem / op_norm2);
        if (op_resid > 1.0) op_resid = 1.0;
    }
    bc.projection_residual = op_resid;

    out.valid = true;
    out.k = kk;
    out.ambient_dim = d;
    out.directions = std::move(top.directions);
    out.pairwise_plane_energy = bc.pairwise_plane_energy;
    out.coupling = std::move(bc);
    out.explained_energy = top.explained_energy;
    out.projection_residual = top.projection_residual;
    out.operator_residual = op_resid;
    return out;
}

/* ============================================================================
 * 9. Aggregated hidden-state probe and per-layer stack analyzer.
 * ========================================================================== */

namespace {

bool probe_config_valid(const GeometryProbeConfig& cfg) {
    if (cfg.forensic_k == 0 || cfg.forensic_k > kMaxTopKDirections) return false;
    if (cfg.intrinsic_k < 2 || cfg.intrinsic_k > kMaxIntrinsicK) return false;
    if (cfg.max_intrinsic_points == 0) return false;
    if (!std::isfinite(cfg.pca_target_energy) || cfg.pca_target_energy <= 0.0 ||
        cfg.pca_target_energy > 1.0) {
        return false;
    }
    if (!std::isfinite(cfg.rank_rel_tol) || cfg.rank_rel_tol <= 0.0) return false;
    if (cfg.max_sweeps == 0) return false;
    return true;
}

double median_of(std::vector<double>& values) {
    if (values.empty()) return 0.0;
    std::sort(values.begin(), values.end());
    const size_t half = values.size() / 2;
    if (values.size() % 2 == 1) return values[half];
    return 0.5 * (values[half - 1] + values[half]);
}

bool convert_f32_matrix(const float* src, size_t entries,
                        std::vector<double>& out, std::string& nodata) {
    if (src == nullptr) {
        nodata = "NODATA:empty-input";
        return false;
    }
    out.resize(entries);
    for (size_t i = 0; i < entries; ++i) {
        if (!std::isfinite(src[i])) {
            out.clear();
            nodata = "NODATA:non-finite-input";
            return false;
        }
        out[i] = static_cast<double>(src[i]);
    }
    return true;
}

void push_if_valid(std::vector<double>& v, const IntrinsicDimensionResult& r) {
    if (r.valid && std::isfinite(r.estimate) && r.estimate > 0.0) {
        v.push_back(r.estimate);
    }
}

} // namespace

GeometryProbe probe_hidden_states(const double* x, size_t n, size_t d,
                                  const GeometryProbeConfig* cfg) {
    GeometryProbe out;
    GeometryProbeConfig config;
    if (cfg != nullptr) config = *cfg;
    if (!probe_config_valid(config)) {
        out.nodata = "NODATA:invalid-options";
        return out;
    }
    SpectralOptions opts;
    opts.center = config.center;
    opts.rank_rel_tol = config.rank_rel_tol;
    opts.max_sweeps = config.max_sweeps;
    opts.include_spectrum = config.include_spectrum;
    out.spectral = compute_spectral_summary(x, n, d, config.forensic_k, &opts);
    if (!out.spectral.valid) {
        out.nodata = out.spectral.nodata;
        return out;
    }
    out.valid = true;
    out.samples = n;
    out.ambient_dim = d;
    out.effective_dim = out.spectral.effective_rank;

    out.twonn = intrinsic_dimension_twonn(x, n, d, config.max_intrinsic_points);
    out.mle = intrinsic_dimension_mle(x, n, d, config.intrinsic_k,
                                      config.max_intrinsic_points);
    out.correlation = intrinsic_dimension_correlation(
        x, n, d, config.max_intrinsic_points);
    out.pca = intrinsic_dimension_pca(x, n, d, config.pca_target_energy);
    out.forensic = select_top_k_directions(x, n, d, config.forensic_k,
                                           config.center);

    std::vector<double> estimates;
    push_if_valid(estimates, out.twonn);
    push_if_valid(estimates, out.mle);
    push_if_valid(estimates, out.correlation);
    if (estimates.empty()) {
        out.intrinsic_nodata = "NODATA:no-intrinsic-estimator";
    } else {
        out.intrinsic_estimators_used = estimates.size();
        out.intrinsic_dim = median_of(estimates);
    }
    if (!std::isfinite(out.effective_dim) || !std::isfinite(out.intrinsic_dim)) {
        out = GeometryProbe{};
        out.nodata = "NODATA:numerical-overflow";
    }
    return out;
}

GeometryProbe probe_hidden_states_f32(const float* x, size_t n, size_t d,
                                      const GeometryProbeConfig* cfg) {
    GeometryProbe out;
    if (x == nullptr || n == 0 || d == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (!work_within_bound(n, d)) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    std::vector<double> converted;
    std::string nodata;
    if (!convert_f32_matrix(x, n * d, converted, nodata)) {
        out.nodata = nodata;
        return out;
    }
    return probe_hidden_states(converted.data(), n, d, cfg);
}

HiddenStackGeometry analyze_hidden_layer_stack(const double* hidden,
                                               size_t layers, size_t n,
                                               size_t d,
                                               const GeometryProbeConfig* cfg) {
    HiddenStackGeometry out;
    GeometryProbeConfig config;
    if (cfg != nullptr) config = *cfg;
    if (hidden == nullptr || layers == 0 || n == 0 || d == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (!probe_config_valid(config)) {
        out.nodata = "NODATA:invalid-options";
        return out;
    }
    if (!work_within_bound(n, d) || !work_within_bound(layers, n * d)) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    if (!finite_all(hidden, layers * n * d)) {
        out.nodata = "NODATA:non-finite-input";
        return out;
    }
    out.layers = layers;
    out.samples = n;
    out.ambient_dim = d;
    out.per_layer.resize(layers);
    bool all_valid = true;
    for (size_t l = 0; l < layers; ++l) {
        LayerGeometryProbe& lp = out.per_layer[l];
        lp.layer = l;
        lp.probe = probe_hidden_states(hidden + l * n * d, n, d, &config);
        if (!lp.probe.valid) {
            if (all_valid) out.nodata = lp.probe.nodata;
            all_valid = false;
        }
        if (l == 0) {
            lp.drift_nodata = "NODATA:no-previous-layer";
            continue;
        }
        const TopKGeometry& prev = out.per_layer[l - 1].probe.forensic;
        const TopKGeometry& cur = lp.probe.forensic;
        if (!prev.valid || !cur.valid) {
            lp.drift_nodata = !prev.valid ? prev.nodata : cur.nodata;
            continue;
        }
        const PrincipalAngles pa = principal_angles(
            prev.directions.data(), d, prev.k, cur.directions.data(), cur.k,
            true);
        if (!pa.valid) {
            lp.drift_nodata = pa.nodata;
            continue;
        }
        lp.drift_valid = true;
        lp.grassmann_drift = pa.grassmann_distance;
        lp.max_principal_angle = pa.max_principal_angle;
    }
    if (!all_valid) {
        out.valid = false;
        return out;
    }
    out.valid = true;

    double sum_drift = 0.0;
    double max_drift = 0.0;
    size_t drift_steps = 0;
    for (size_t l = 1; l < layers; ++l) {
        if (!out.per_layer[l].drift_valid) continue;
        sum_drift += out.per_layer[l].grassmann_drift;
        max_drift = std::max(max_drift, out.per_layer[l].grassmann_drift);
        ++drift_steps;
    }
    out.mean_layer_drift = (drift_steps > 0)
                               ? sum_drift / static_cast<double>(drift_steps)
                               : 0.0;
    out.max_layer_drift = max_drift;

    /* Holonomy over the per-layer forensic bases (own fail-closed status). */
    const uint32_t k = config.forensic_k;
    bool bases_ready = true;
    std::string basis_nodata;
    if (layers > kMaxWorkEntries / (d * static_cast<size_t>(k))) {
        bases_ready = false;
        basis_nodata = "NODATA:input-too-large";
    }
    std::vector<double> bases;
    if (bases_ready) {
        bases.reserve(layers * d * k);
        for (size_t l = 0; l < layers; ++l) {
            const TopKGeometry& f = out.per_layer[l].probe.forensic;
            if (!f.valid || f.k != static_cast<size_t>(k)) {
                bases_ready = false;
                basis_nodata = f.valid ? "NODATA:k-out-of-range" : f.nodata;
                break;
            }
            bases.insert(bases.end(), f.directions.begin(), f.directions.end());
        }
    }
    if (!bases_ready) {
        out.holonomy.nodata = basis_nodata;
    } else {
        out.holonomy = layer_transport_holonomy(bases.data(), layers, d, k,
                                               config.closed_loop);
    }
    return out;
}

HiddenStackGeometry analyze_hidden_layer_stack_f32(const float* hidden,
                                                   size_t layers, size_t n,
                                                   size_t d,
                                                   const GeometryProbeConfig* cfg) {
    HiddenStackGeometry out;
    if (hidden == nullptr || layers == 0 || n == 0 || d == 0) {
        out.nodata = "NODATA:empty-input";
        return out;
    }
    if (!work_within_bound(n, d) || !work_within_bound(layers, n * d)) {
        out.nodata = "NODATA:input-too-large";
        return out;
    }
    std::vector<double> converted;
    std::string nodata;
    if (!convert_f32_matrix(hidden, layers * n * d, converted, nodata)) {
        out.nodata = nodata;
        return out;
    }
    return analyze_hidden_layer_stack(converted.data(), layers, n, d, cfg);
}

} // namespace cyber::geometry
