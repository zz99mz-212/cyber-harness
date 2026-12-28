#pragma once

/* ============================================================================
 * Frontier balanced-ternary (trit) weight matrix and matvec kernel.
 *
 * Candidate next-generation classical CPU inference primitive.  This module is
 * new R&D (no Plan 34/37 requirement names a ternary kernel yet) and makes no
 * priority or production-wiring claim.
 *
 * Closed-form operator:
 *   W in {-1, 0, +1}^{R x C} stored column-major as int8_t (exact trits), plus
 *   one fp32 row_scale[r] (standard TWN row scaling; 1.0 for exact trits):
 *
 *       y[r] = row_scale[r] * sum_{c=0}^{C-1} W[r,c] * x[c]
 *
 * The 2-bit wire codec stores four trits per byte:
 *   code 0 => -1, code 1 => 0, code 2 => +1, code 3 => invalid (fails closed).
 *
 * AVX2 discipline (ADR-0004): per-function __attribute__((target("avx2"))),
 * runtime CPUID dispatch through cyber::cognitive::avx2_attested(), never a
 * compile-time __AVX2__ guard.  The vector body processes 8 rows at a time in
 * column-major order; each lane accumulates columns c = 0..C-1 in the same
 * strictly increasing order as the scalar oracle with separate mul and add
 * (no FMA contraction), then multiplies by row_scale.  Hence the AVX2 and
 * scalar float outputs are bit-identical by construction.
 *
 * Classical CPU arithmetic only.  No quantum state, quantum hardware or
 * quantum speedup is claimed.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace cyber::frontier {

enum class TernaryStatus : std::uint8_t {
    Ok = 0,
    NullBuffer,
    EmptyInput,
    InvalidShape,
    InvalidTolerance,
    NonFinite,
    ValueOutOfRange,
    BufferTooSmall,
    Avx2Unavailable,
    InvalidPacked,
    Overflow,
};

const char* ternary_status_name(TernaryStatus status) noexcept;

struct TernaryMatrix {
    std::size_t rows{0};
    std::size_t cols{0};
    /* Column-major trits: data[col * rows + row] in {-1, 0, +1}. */
    std::vector<std::int8_t> data;
    /* One fp32 row scale; size == rows. */
    std::vector<float> row_scale;

    std::size_t weight_bytes_int8() const noexcept {
        return data.size() * sizeof(std::int8_t);
    }
    std::size_t weight_bytes_packed_2bit() const noexcept {
        return (data.size() * 2u + 7u) / 8u;
    }
    std::size_t equivalent_fp32_bytes() const noexcept {
        return static_cast<std::size_t>(rows) * cols * sizeof(float);
    }
    std::size_t scale_bytes() const noexcept {
        return row_scale.size() * sizeof(float);
    }
};

struct TernaryPacked {
    std::size_t rows{0};
    std::size_t cols{0};
    std::vector<std::uint8_t> bytes;
    std::vector<float> row_scale;
};

/* Runtime dispatch counters. */
struct TernaryDispatchCounters {
    std::uint64_t avx2_calls{0};
    std::uint64_t scalar_calls{0};
    std::uint64_t avx2_fallback_calls{0};
};

TernaryDispatchCounters ternary_dispatch_counters() noexcept;
void ternary_reset_dispatch_counters() noexcept;
bool ternary_avx2_available() noexcept;

/* Struct/data contract validation (shape, trits in {-1,0,1}, finite scales). */
TernaryStatus ternary_validate(const TernaryMatrix& m) noexcept;

/* Copy a row-major int8 {-1,0,+1} matrix into column-major form with all
 * row_scale = 1.0.  Any out-of-range entry is NODATA:value-out-of-range. */
TernaryStatus ternary_from_row_major_int8(std::size_t rows, std::size_t cols,
                                         const std::int8_t* row_major,
                                         TernaryMatrix& out);

/* Deterministic TWN quantization:
 *   delta_r = alpha * mean_c |W[r,c]| ; row_scale[r] = delta_r
 *   trit = +1 if W > delta_r, -1 if W < -delta_r, else 0.
 * An all-zero row keeps row_scale = 0.0 and all-zero trits.  alpha must be
 * finite and > 0 (InvalidTolerance).  Non-finite input fails closed. */
TernaryStatus ternary_quantize_row_major(const float* row_major,
                                         std::size_t rows, std::size_t cols,
                                         double alpha, TernaryMatrix& out);

/* y[r] = row_scale[r] * sum_c W[r,c] * x[c].  y is written only on Ok.
 * Scalar oracle and AVX2 twin are bit-identical (memcmp). */
TernaryStatus ternary_matvec_scalar(const TernaryMatrix& m, const float* x,
                                   float* y) noexcept;
TernaryStatus ternary_matvec_avx2(const TernaryMatrix& m, const float* x,
                                 float* y) noexcept;
TernaryStatus ternary_matvec(const TernaryMatrix& m, const float* x, float* y,
                             bool use_avx2 = true);

/* Exact integer dot for one row with int8 inputs: sum_c W[r,c] * x[c]. */
TernaryStatus ternary_dot_row_int_exact(const TernaryMatrix& m, std::size_t row,
                                        const std::int8_t* x,
                                        std::int64_t& out) noexcept;

/* 2-bit packed wire codec (exact; no loss, scales preserved). */
TernaryStatus ternary_pack_2bit(const TernaryMatrix& m, TernaryPacked& out);
TernaryStatus ternary_unpack_2bit(const TernaryPacked& packed,
                                  TernaryMatrix& out);

/* Exact bit-compare of two matrices (shape, trits, row scales). */
bool ternary_matrices_bit_equal(const TernaryMatrix& a,
                                const TernaryMatrix& b) noexcept;

} // namespace cyber::frontier
