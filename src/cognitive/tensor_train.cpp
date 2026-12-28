#include "cyber/tensor_train.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <numeric>
#include <vector>

namespace cyber::tt {

const char* to_string(TtStatus status) noexcept {
    switch (status) {
        case TtStatus::Ok: return "Ok";
        case TtStatus::InvalidShape: return "InvalidShape";
        case TtStatus::ShapeMismatch: return "ShapeMismatch";
        case TtStatus::NonFinite: return "NonFinite";
        case TtStatus::InvalidTolerance: return "InvalidTolerance";
        case TtStatus::InvalidRankCap: return "InvalidRankCap";
        case TtStatus::RankCapExceeded: return "RankCapExceeded";
        case TtStatus::SizeCapExceeded: return "SizeCapExceeded";
        case TtStatus::EmptyInput: return "EmptyInput";
        case TtStatus::NumericalFailure: return "NumericalFailure";
    }
    return "Unknown";
}

namespace {

bool checked_product(const std::vector<size_t>& shape, size_t* product, bool cap) noexcept {
    if (shape.empty() || shape.size() > kMaxDims) return false;
    size_t p = 1;
    for (size_t d : shape) {
        if (d == 0) return false;
        if (p > std::numeric_limits<size_t>::max() / d) return false;
        p *= d;
        if (cap && p > kMaxDenseElements) return false;
    }
    *product = p;
    return true;
}

TtStatus dense_status(const DenseTensor& dense) noexcept {
    if (dense.shape.empty()) return TtStatus::InvalidShape;
    if (dense.shape.size() > kMaxDims) return TtStatus::InvalidShape;
    size_t product = 0;
    if (!checked_product(dense.shape, &product, false)) return TtStatus::InvalidShape;
    if (product > kMaxDenseElements) return TtStatus::SizeCapExceeded;
    if (dense.data.size() != product) return TtStatus::ShapeMismatch;
    for (float v : dense.data) {
        if (!std::isfinite(v)) return TtStatus::NonFinite;
    }
    return TtStatus::Ok;
}

struct SvdSmall {
    TtStatus status = TtStatus::Ok;
    size_t rows = 0;
    size_t cols = 0;
    size_t count = 0; /* min(rows, cols) */
    std::vector<double> sigma; /* descending, length count */
    std::vector<double> u;     /* column-major rows x count */
    std::vector<double> v;     /* column-major cols x count */
};

/* One-sided Jacobi SVD, deterministic, double precision, small matrices only. */
SvdSmall svd_small(const std::vector<double>& a, size_t rows, size_t cols) {
    SvdSmall out;
    out.rows = rows;
    out.cols = cols;
    out.count = std::min(rows, cols);
    if (rows == 0 || cols == 0) {
        out.status = TtStatus::InvalidShape;
        return out;
    }

    const bool transposed = rows < cols;
    const size_t p = transposed ? cols : rows; /* >= q */
    const size_t q = transposed ? rows : cols;

    /* B columns: b[j * p + i] = B(i, j). B = A or A^T so B is p x q. */
    std::vector<double> b(q * p, 0.0);
    for (size_t j = 0; j < q; ++j) {
        for (size_t i = 0; i < p; ++i) {
            const double val = transposed ? a[j * cols + i] : a[i * cols + j];
            b[j * p + i] = val;
        }
    }
    /* V columns: v[j * q + i] = V(i, j), starts as identity. */
    std::vector<double> v(q * q, 0.0);
    for (size_t j = 0; j < q; ++j) v[j * q + j] = 1.0;

    constexpr int kMaxSweeps = 100;
    for (int sweep = 0; sweep < kMaxSweeps; ++sweep) {
        bool rotated = false;
        for (size_t i = 0; i < q; ++i) {
            for (size_t j = i + 1; j < q; ++j) {
                double alpha = 0.0, beta = 0.0, gamma = 0.0;
                for (size_t r = 0; r < p; ++r) {
                    const double x = b[i * p + r];
                    const double y = b[j * p + r];
                    alpha += x * x;
                    beta += y * y;
                    gamma += x * y;
                }
                if (alpha == 0.0 || beta == 0.0) continue;
                const double scale = std::sqrt(alpha * beta);
                if (std::fabs(gamma) <= 1e-15 * scale) continue;
                const double tau = (beta - alpha) / (2.0 * gamma);
                const double sign = (tau >= 0.0) ? 1.0 : -1.0;
                const double t = sign / (std::fabs(tau) + std::sqrt(1.0 + tau * tau));
                const double c = 1.0 / std::sqrt(1.0 + t * t);
                const double s = c * t;
                for (size_t r = 0; r < p; ++r) {
                    const double x = b[i * p + r];
                    const double y = b[j * p + r];
                    b[i * p + r] = c * x - s * y;
                    b[j * p + r] = s * x + c * y;
                }
                for (size_t r = 0; r < q; ++r) {
                    const double x = v[i * q + r];
                    const double y = v[j * q + r];
                    v[i * q + r] = c * x - s * y;
                    v[j * q + r] = s * x + c * y;
                }
                rotated = true;
            }
        }
        if (!rotated) break;
    }

    std::vector<double> raw_sigma(q, 0.0);
    for (size_t j = 0; j < q; ++j) {
        double sum = 0.0;
        for (size_t i = 0; i < p; ++i) {
            const double x = b[j * p + i];
            sum += x * x;
        }
        raw_sigma[j] = std::sqrt(sum);
    }
    std::vector<size_t> order(q);
    std::iota(order.begin(), order.end(), 0);
    std::stable_sort(order.begin(), order.end(), [&](size_t lhs, size_t rhs) {
        return raw_sigma[lhs] > raw_sigma[rhs];
    });

    const double max_sigma = raw_sigma[order[0]];
    const double zero_tol = max_sigma * 1e-12;
    out.sigma.assign(q, 0.0);
    out.u.assign(rows * q, 0.0);
    out.v.assign(cols * q, 0.0);
    for (size_t k = 0; k < q; ++k) {
        const size_t j = order[k];
        const double sig = (raw_sigma[j] <= zero_tol) ? 0.0 : raw_sigma[j];
        out.sigma[k] = sig;
        if (sig <= 0.0) continue;
        if (!transposed) {
            for (size_t i = 0; i < rows; ++i) out.u[k * rows + i] = b[j * p + i] / sig;
            for (size_t i = 0; i < cols; ++i) out.v[k * cols + i] = v[j * q + i];
        } else {
            for (size_t i = 0; i < rows; ++i) out.u[k * rows + i] = v[j * q + i];
            for (size_t i = 0; i < cols; ++i) out.v[k * cols + i] = b[j * p + i] / sig;
        }
    }
    if (rows > kMaxDenseElements || cols > kMaxDenseElements) out.status = TtStatus::SizeCapExceeded;
    return out;
}

/* Build a dense tensor from a float matrix and truncate via dense SVD. */
SvdTruncation svd_truncate_impl(const DenseTensor& matrix, size_t max_rank, bool keep_approx) {
    SvdTruncation out;
    const TtStatus st = dense_status(matrix);
    if (st != TtStatus::Ok) {
        out.status = st;
        return out;
    }
    if (matrix.shape.size() != 2) {
        out.status = TtStatus::InvalidShape;
        return out;
    }
    if (max_rank == 0 || max_rank > kMaxRankCap) {
        out.status = TtStatus::InvalidRankCap;
        return out;
    }
    const size_t rows = matrix.shape[0];
    const size_t cols = matrix.shape[1];
    out.rows = rows;
    out.cols = cols;

    std::vector<double> a(matrix.data.size());
    for (size_t i = 0; i < matrix.data.size(); ++i) a[i] = static_cast<double>(matrix.data[i]);
    SvdSmall svd = svd_small(a, rows, cols);
    if (svd.status != TtStatus::Ok) {
        out.status = svd.status;
        return out;
    }
    out.singular_values = svd.sigma;
    const size_t keep = std::min({max_rank, svd.count, rows, cols});
    out.kept_rank = keep;

    double total = 0.0;
    for (double s : svd.sigma) total += s * s;
    double prefix = 0.0;
    for (size_t i = 0; i < keep; ++i) prefix += svd.sigma[i] * svd.sigma[i];
    const double tail_sq = std::max(0.0, total - prefix);
    out.tail_bound = std::sqrt(tail_sq);

    if (keep_approx) {
        out.approximation.shape = {rows, cols};
        out.approximation.data.assign(rows * cols, 0.0f);
        for (size_t k = 0; k < keep; ++k) {
            const double sig = svd.sigma[k];
            if (sig <= 0.0) continue;
            for (size_t i = 0; i < rows; ++i) {
                const double ui = svd.u[k * rows + i];
                for (size_t j = 0; j < cols; ++j) {
                    const double vj = svd.v[k * cols + j];
                    const size_t idx = i * cols + j;
                    const double acc = static_cast<double>(out.approximation.data[idx]) +
                                       sig * ui * vj;
                    out.approximation.data[idx] = static_cast<float>(acc);
                }
            }
        }
        double err_sq = 0.0;
        for (size_t i = 0; i < rows * cols; ++i) {
            const double d = static_cast<double>(matrix.data[i]) -
                             static_cast<double>(out.approximation.data[i]);
            err_sq += d * d;
        }
        out.measured_error = std::sqrt(err_sq);
    }
    out.status = TtStatus::Ok;
    return out;
}

} // namespace

TtStatus validate_dense(const DenseTensor& dense) noexcept { return dense_status(dense); }

DenseResult reshape_dense(const DenseTensor& src, const std::vector<size_t>& new_shape) {
    DenseResult out;
    const TtStatus st = dense_status(src);
    if (st != TtStatus::Ok) {
        out.status = st;
        return out;
    }
    size_t new_count = 0;
    if (new_shape.empty() || new_shape.size() > kMaxDims) {
        out.status = TtStatus::InvalidShape;
        return out;
    }
    if (!checked_product(new_shape, &new_count, false)) {
        out.status = TtStatus::InvalidShape;
        return out;
    }
    if (new_count > kMaxDenseElements) {
        out.status = TtStatus::SizeCapExceeded;
        return out;
    }
    if (new_count != src.data.size()) {
        out.status = TtStatus::ShapeMismatch;
        return out;
    }
    out.tensor.shape = new_shape;
    out.tensor.data = src.data;
    out.status = TtStatus::Ok;
    return out;
}

double frobenius_norm(const DenseTensor& dense) noexcept {
    if (dense_status(dense) != TtStatus::Ok) return std::numeric_limits<double>::quiet_NaN();
    double sum = 0.0;
    for (float v : dense.data) {
        const double d = static_cast<double>(v);
        sum += d * d;
    }
    return std::sqrt(sum);
}

SvdSpectrum singular_values_2d(const DenseTensor& matrix) {
    SvdSpectrum out;
    const TtStatus st = dense_status(matrix);
    if (st != TtStatus::Ok) {
        out.status = st;
        return out;
    }
    if (matrix.shape.size() != 2) {
        out.status = TtStatus::InvalidShape;
        return out;
    }
    out.rows = matrix.shape[0];
    out.cols = matrix.shape[1];
    std::vector<double> a(matrix.data.size());
    for (size_t i = 0; i < matrix.data.size(); ++i) a[i] = static_cast<double>(matrix.data[i]);
    SvdSmall svd = svd_small(a, out.rows, out.cols);
    out.status = svd.status;
    if (out.status == TtStatus::Ok) out.singular_values = svd.sigma;
    return out;
}

SvdTruncation svd_truncate_2d(const DenseTensor& matrix, size_t max_rank) {
    return svd_truncate_impl(matrix, max_rank, true);
}

Int8Quantized quantize_int8(const DenseTensor& dense) {
    Int8Quantized out;
    const TtStatus st = dense_status(dense);
    if (st != TtStatus::Ok) {
        out.status = st;
        return out;
    }
    out.shape = dense.shape;
    const size_t cols = dense.shape.back();
    const size_t rows = dense.data.size() / cols;
    out.rows = rows;
    out.cols = cols;
    out.data.assign(dense.data.size(), 0);
    out.scales.assign(rows, 0.0f);
    for (size_t r = 0; r < rows; ++r) {
        const size_t base = r * cols;
        float max_abs = 0.0f;
        for (size_t c = 0; c < cols; ++c) {
            const float v = dense.data[base + c];
            const float av = std::fabs(v);
            if (av > max_abs) max_abs = av;
        }
        const float scale = (max_abs > 0.0f) ? (max_abs / 127.0f) : 0.0f;
        out.scales[r] = scale;
        for (size_t c = 0; c < cols; ++c) {
            const float v = dense.data[base + c];
            long q = 0;
            if (scale > 0.0f) {
                q = std::lround(static_cast<double>(v / scale));
            }
            if (q > 127) q = 127;
            if (q < -127) q = -127;
            out.data[base + c] = static_cast<int8_t>(q);
        }
    }
    out.status = TtStatus::Ok;
    return out;
}

DenseTensor Int8Quantized::dequantize() const {
    DenseTensor out;
    if (status != TtStatus::Ok) return out;
    if (rows == 0 || cols == 0 || data.size() != rows * cols || scales.size() != rows) return out;
    out.shape = shape;
    out.data.resize(rows * cols);
    for (size_t r = 0; r < rows; ++r) {
        const size_t base = r * cols;
        for (size_t c = 0; c < cols; ++c) {
            out.data[base + c] = static_cast<float>(static_cast<double>(data[base + c]) *
                                                    static_cast<double>(scales[r]));
        }
    }
    return out;
}

TtStatus TensorTrain::validate() const noexcept {
    if (status != TtStatus::Ok) return status;
    if (shape.empty() || shape.size() > kMaxDims) return TtStatus::InvalidShape;
    size_t dense_count = 0;
    if (!checked_product(shape, &dense_count, false)) return TtStatus::InvalidShape;
    if (dense_count > kMaxDenseElements) return TtStatus::SizeCapExceeded;
    if (cores.size() != shape.size()) return TtStatus::ShapeMismatch;
    if (!std::isfinite(analytic_bound) || analytic_bound < 0.0) return TtStatus::NonFinite;
    size_t left = 1;
    size_t total = 0;
    for (size_t k = 0; k < cores.size(); ++k) {
        const TtCore& c = cores[k];
        const size_t rl = c.dims[0];
        const size_t phys = c.dims[1];
        const size_t rr = c.dims[2];
        if (c.dims[3] != 0) return TtStatus::InvalidShape;
        if (rl == 0 || rr == 0 || phys != shape[k]) return TtStatus::ShapeMismatch;
        if (rl != left) return TtStatus::ShapeMismatch;
        if (rl > kMaxRankCap || rr > kMaxRankCap) return TtStatus::RankCapExceeded;
        if (rl > std::numeric_limits<size_t>::max() / phys) return TtStatus::SizeCapExceeded;
        const size_t elems = rl * phys;
        if (elems > std::numeric_limits<size_t>::max() / rr) return TtStatus::SizeCapExceeded;
        if (elems * rr != c.data.size()) return TtStatus::ShapeMismatch;
        if (total > std::numeric_limits<size_t>::max() - c.data.size()) {
            return TtStatus::SizeCapExceeded;
        }
        total += c.data.size();
        if (total > 4 * kMaxDenseElements) return TtStatus::SizeCapExceeded;
        for (float v : c.data) {
            if (!std::isfinite(v)) return TtStatus::NonFinite;
        }
        left = rr;
    }
    if (left != 1) return TtStatus::ShapeMismatch;
    return TtStatus::Ok;
}

TensorTrain TensorTrain::from_data(const std::vector<size_t>& shape_in,
                                   const std::vector<float>& data,
                                   size_t max_rank,
                                   double eps) {
    DenseTensor dense;
    dense.shape = shape_in;
    dense.data = data;
    return from_dense(dense, max_rank, eps);
}

TensorTrain TensorTrain::from_dense(const DenseTensor& dense, size_t max_rank, double eps) {
    TensorTrain out;
    out.rank_cap = max_rank;
    out.target_eps = eps;
    if (!(eps > 0.0) || !std::isfinite(eps)) {
        out.status = TtStatus::InvalidTolerance;
        return out;
    }
    if (max_rank == 0 || max_rank > kMaxRankCap) {
        out.status = TtStatus::InvalidRankCap;
        return out;
    }
    const TtStatus st = dense_status(dense);
    if (st != TtStatus::Ok) {
        out.status = st;
        return out;
    }
    out.shape = dense.shape;
    const size_t d = dense.shape.size();
    if (d == 1) {
        TtCore core;
        core.dims = {1, dense.shape[0], 1, 0};
        core.data = dense.data;
        out.cores.push_back(std::move(core));
        out.analytic_bound = 0.0;
        out.status = TtStatus::Ok;
        return out;
    }

    double norm_sq = 0.0;
    for (float v : dense.data) {
        const double x = static_cast<double>(v);
        norm_sq += x * x;
    }
    const double norm = std::sqrt(norm_sq);
    const double per_bond = eps * norm / std::sqrt(static_cast<double>(d - 1));
    const double budget_sq = per_bond * per_bond;

    std::vector<double> mat(dense.data.size());
    for (size_t i = 0; i < dense.data.size(); ++i) mat[i] = static_cast<double>(dense.data[i]);

    size_t r_prev = 1;
    double discarded_sq = 0.0;
    for (size_t k = 0; k + 1 < d; ++k) {
        const size_t rows = r_prev * dense.shape[k];
        size_t rest = 1;
        for (size_t j = k + 1; j < d; ++j) rest *= dense.shape[j];
        const size_t cols = rest;
        if (mat.size() != rows * cols || rows > kMaxDenseElements || cols > kMaxDenseElements) {
            out.status = TtStatus::SizeCapExceeded;
            out.cores.clear();
            return out;
        }
        SvdSmall svd = svd_small(mat, rows, cols);
        if (svd.status != TtStatus::Ok) {
            out.status = svd.status;
            out.cores.clear();
            return out;
        }
        const size_t q = svd.count;
        const size_t limit = std::min(max_rank, q);
        double total = 0.0;
        std::vector<double> prefix(q + 1, 0.0);
        for (size_t i = 0; i < q; ++i) {
            total += svd.sigma[i] * svd.sigma[i];
            prefix[i + 1] = total;
        }
        size_t keep = limit;
        for (size_t r = 1; r <= limit; ++r) {
            const double tail = std::max(0.0, total - prefix[r]);
            if (tail <= budget_sq) {
                keep = r;
                break;
            }
        }
        if (keep == 0) keep = 1;
        const double tail_sq = std::max(0.0, total - prefix[keep]);
        discarded_sq += tail_sq;

        TtCore core;
        core.dims = {r_prev, dense.shape[k], keep, 0};
        core.data.assign(r_prev * dense.shape[k] * keep, 0.0f);
        const size_t phys = dense.shape[k];
        for (size_t a = 0; a < r_prev; ++a) {
            for (size_t i = 0; i < phys; ++i) {
                const size_t row = a * phys + i;
                const size_t base = (a * phys + i) * keep;
                for (size_t b = 0; b < keep; ++b) {
                    const double uval = svd.sigma[b] > 0.0 ? svd.u[b * rows + row] : 0.0;
                    core.data[base + b] = static_cast<float>(uval);
                }
            }
        }
        out.cores.push_back(std::move(core));

        /* Next matrix: diag(S_keep) * V^T, layout (keep, cols). */
        std::vector<double> next(keep * cols, 0.0);
        for (size_t b = 0; b < keep; ++b) {
            const double sig = svd.sigma[b];
            if (sig <= 0.0) continue;
            for (size_t j = 0; j < cols; ++j) {
                next[b * cols + j] = sig * svd.v[b * cols + j];
            }
        }
        mat.swap(next);
        r_prev = keep;
    }

    TtCore last;
    last.dims = {r_prev, dense.shape[d - 1], 1, 0};
    last.data.resize(mat.size());
    for (size_t i = 0; i < mat.size(); ++i) last.data[i] = static_cast<float>(mat[i]);
    out.cores.push_back(std::move(last));
    out.analytic_bound = std::sqrt(discarded_sq);
    out.status = TtStatus::Ok;
    return out;
}

TensorTrain TensorTrain::round(size_t max_rank, double eps) const {
    TensorTrain out;
    const TtStatus st = validate();
    if (st != TtStatus::Ok) {
        out.status = st;
        return out;
    }
    if (!(eps > 0.0) || !std::isfinite(eps)) {
        out.status = TtStatus::InvalidTolerance;
        return out;
    }
    if (max_rank == 0 || max_rank > kMaxRankCap) {
        out.status = TtStatus::InvalidRankCap;
        return out;
    }
    DenseResult dense = to_dense_checked();
    if (!dense.ok()) {
        out.status = dense.status;
        return out;
    }
    return from_dense(dense.tensor, max_rank, eps);
}

DenseResult TensorTrain::to_dense_checked() const noexcept {
    DenseResult out;
    const TtStatus st = validate();
    if (st != TtStatus::Ok) {
        out.status = st;
        return out;
    }
    const size_t d = shape.size();
    size_t total = 0;
    if (!checked_product(shape, &total, false)) {
        out.status = TtStatus::InvalidShape;
        return out;
    }
    if (d == 1) {
        out.tensor.shape = shape;
        out.tensor.data = cores[0].data;
        out.status = TtStatus::Ok;
        return out;
    }
    /* M is row_count x rank matrix, row-major. */
    size_t row_count = 1;
    size_t rank = 1;
    std::vector<double> m = {1.0};
    for (size_t k = 0; k < d; ++k) {
        const TtCore& c = cores[k];
        const size_t rl = c.dims[0];
        const size_t phys = c.dims[1];
        const size_t rr = c.dims[2];
        const size_t new_rows = row_count * phys;
        std::vector<double> nm(new_rows * rr, 0.0);
        for (size_t p = 0; p < row_count; ++p) {
            for (size_t i = 0; i < phys; ++i) {
                const size_t out_row = p * phys + i;
                for (size_t b = 0; b < rr; ++b) {
                    double acc = 0.0;
                    for (size_t a = 0; a < rl; ++a) {
                        const double mv = m[p * rank + a];
                        const size_t cidx = (a * phys + i) * rr + b;
                        acc += mv * static_cast<double>(c.data[cidx]);
                    }
                    nm[out_row * rr + b] = acc;
                }
            }
        }
        m.swap(nm);
        row_count = new_rows;
        rank = rr;
    }
    out.tensor.shape = shape;
    out.tensor.data.resize(total);
    for (size_t i = 0; i < total; ++i) {
        out.tensor.data[i] = static_cast<float>(m[i]);
    }
    out.status = TtStatus::Ok;
    return out;
}

DenseTensor TensorTrain::to_dense() const noexcept {
    DenseResult r = to_dense_checked();
    if (!r.ok()) return DenseTensor{};
    return r.tensor;
}

double TensorTrain::measured_error(const DenseTensor& original) const noexcept {
    if (validate() != TtStatus::Ok) return std::numeric_limits<double>::quiet_NaN();
    if (dense_status(original) != TtStatus::Ok) return std::numeric_limits<double>::quiet_NaN();
    if (original.shape != shape) return std::numeric_limits<double>::quiet_NaN();
    DenseResult r = to_dense_checked();
    if (!r.ok()) return std::numeric_limits<double>::quiet_NaN();
    double sum = 0.0;
    for (size_t i = 0; i < original.data.size(); ++i) {
        const double diff = static_cast<double>(original.data[i]) -
                            static_cast<double>(r.tensor.data[i]);
        sum += diff * diff;
    }
    return std::sqrt(sum);
}

bool TensorTrain::bound_holds(const DenseTensor& original, double rel_slack) const noexcept {
    if (validate() != TtStatus::Ok) return false;
    if (dense_status(original) != TtStatus::Ok) return false;
    if (original.shape != shape) return false;
    const double err = measured_error(original);
    if (!std::isfinite(err)) return false;
    const double norm = frobenius_norm(original);
    if (!std::isfinite(norm)) return false;
    return err <= analytic_bound + rel_slack * norm + 1e-7;
}

size_t TensorTrain::storage_floats() const noexcept {
    size_t total = 0;
    for (const TtCore& c : cores) total += c.data.size();
    return total;
}

size_t TensorTrain::storage_bytes() const noexcept { return storage_floats() * sizeof(float); }

size_t TensorTrain::dense_bytes() const noexcept {
    size_t total = 0;
    if (!checked_product(shape, &total, false)) return 0;
    return total * sizeof(float);
}

double TensorTrain::compression_ratio() const noexcept {
    const size_t sb = storage_bytes();
    if (sb == 0) return 0.0;
    return static_cast<double>(dense_bytes()) / static_cast<double>(sb);
}

} // namespace cyber::tt
