#pragma once

/* Plan 13 M13-04 (audit task 6): classical tensor-train / MPS compression.
 *
 * Classical CPU algorithm only. No quantum speedup is claimed: the TT-SVD is
 * deterministic linear algebra over small unfoldings (one-sided Jacobi SVD),
 * with the standard analytic truncation bound
 *   ||A - A_hat||_F <= sqrt(sum_k sum_{i > r_k} sigma_{k,i}^2).
 * The bound is stored as `analytic_bound` and is NOT a measured claim.
 *
 * Every entry point is fail-closed: invalid shapes, non-finite data,
 * non-positive tolerance, and rank/size cap violations return a typed
 * TtStatus instead of a tensor. Storage is float32 per the plan's TtCore.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber::tt {

enum class TtStatus : uint8_t {
    Ok = 0,
    InvalidShape,
    ShapeMismatch,
    NonFinite,
    InvalidTolerance,
    InvalidRankCap,
    RankCapExceeded,
    SizeCapExceeded,
    EmptyInput,
    NumericalFailure,
};

const char* to_string(TtStatus status) noexcept;

inline constexpr size_t kMaxRankCap = 64;
inline constexpr size_t kMaxDims = 8;
inline constexpr size_t kMaxDenseElements = (1u << 20); /* 4 MiB float32 */

struct DenseTensor {
    std::vector<size_t> shape;
    std::vector<float> data;

    bool empty() const noexcept { return data.empty(); }
    size_t element_count() const noexcept { return data.size(); }
};

struct DenseResult {
    TtStatus status = TtStatus::Ok;
    DenseTensor tensor;

    bool ok() const noexcept { return status == TtStatus::Ok; }
};

/* Plan 13 TtCore: data layout is row-major [r_left, phys, r_right].
 * dims = {r_left, phys, r_right, 0}; the fourth slot is reserved. */
struct TtCore {
    std::vector<float> data;
    std::array<size_t, 4> dims{};

    size_t left_rank() const noexcept { return dims[0]; }
    size_t physical_dim() const noexcept { return dims[1]; }
    size_t right_rank() const noexcept { return dims[2]; }
    size_t element_count() const noexcept { return dims[0] * dims[1] * dims[2]; }
    size_t bytes() const noexcept { return element_count() * sizeof(float); }
};

/* Validate a dense tensor's shape/product/data/finiteness without copying. */
TtStatus validate_dense(const DenseTensor& dense) noexcept;

/* 1D -> ND (or general) reshape helper. Fails closed on size mismatch/caps. */
DenseResult reshape_dense(const DenseTensor& src, const std::vector<size_t>& new_shape);

double frobenius_norm(const DenseTensor& dense) noexcept;

/* Deterministic one-sided Jacobi SVD of a 2D dense tensor.
 * `singular_values` is sorted descending and has length min(rows, cols). */
struct SvdSpectrum {
    TtStatus status = TtStatus::Ok;
    size_t rows = 0;
    size_t cols = 0;
    std::vector<double> singular_values;

    bool ok() const noexcept { return status == TtStatus::Ok; }
};

SvdSpectrum singular_values_2d(const DenseTensor& matrix);

/* Truncated rank-chi dense-SVD control for 2D tensors. Reports measured
 * reconstruction error and the analytic spectral tail bound. */
struct SvdTruncation {
    TtStatus status = TtStatus::Ok;
    size_t rows = 0;
    size_t cols = 0;
    size_t kept_rank = 0;
    std::vector<double> singular_values;
    DenseTensor approximation;
    double tail_bound = 0.0; /* sqrt(sum_{i > kept_rank} sigma_i^2) */
    double measured_error = 0.0;

    bool ok() const noexcept { return status == TtStatus::Ok; }
};

SvdTruncation svd_truncate_2d(const DenseTensor& matrix, size_t max_rank);

/* Per-row symmetric int8 quantisation, a byte-matched classical control. */
struct Int8Quantized {
    TtStatus status = TtStatus::Ok;
    std::vector<size_t> shape;
    std::vector<int8_t> data;
    std::vector<float> scales; /* one scale per flattened row */
    size_t rows = 0;
    size_t cols = 0;

    bool ok() const noexcept { return status == TtStatus::Ok; }
    size_t bytes() const noexcept {
        return data.size() * sizeof(int8_t) + scales.size() * sizeof(float);
    }
    DenseTensor dequantize() const;
};

Int8Quantized quantize_int8(const DenseTensor& dense);

class TensorTrain {
public:
    TtStatus status = TtStatus::Ok;
    std::vector<size_t> shape;
    std::vector<TtCore> cores;

    /* Analytic truncation certificate from the sequential SVDs (double SVD,
     * float32 cores): sqrt(sum of discarded singular-value energy). */
    double analytic_bound = 0.0;
    double target_eps = 0.0;
    size_t rank_cap = 0;

    bool ok() const noexcept { return status == TtStatus::Ok && validate() == TtStatus::Ok; }

    /* Validate the stored cores against their declared shape and caps. */
    TtStatus validate() const noexcept;

    static TensorTrain from_dense(const DenseTensor& dense, size_t max_rank, double eps);
    static TensorTrain from_data(const std::vector<size_t>& shape,
                                 const std::vector<float>& data,
                                 size_t max_rank,
                                 double eps);

    /* TT-SVD re-rounding: densify (float32), reshape, re-decompose with the
     * new bond rank cap and relative Frobenius tolerance eps > 0. */
    TensorTrain round(size_t max_rank, double eps) const;

    DenseResult to_dense_checked() const noexcept;
    DenseTensor to_dense() const noexcept;

    double measured_error(const DenseTensor& original) const noexcept;
    bool bound_holds(const DenseTensor& original, double rel_slack = 1e-5) const noexcept;

    size_t storage_floats() const noexcept;
    size_t storage_bytes() const noexcept;
    size_t dense_bytes() const noexcept;
    double compression_ratio() const noexcept;
};

inline constexpr const char* kClassicalExecutionClass = "classical_cpu_deterministic";
inline constexpr const char* kQuantumClaim = "no_quantum_speedup_claimed";

} // namespace cyber::tt
