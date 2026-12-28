#pragma once

// Plan 37 T1 - Split-Radix SoA Complex FFT (scalar / AVX2 twins).
//
// Closed-form operator (forward, unnormalised):
//     X[k] = sum_{j=0}^{n-1} x[j] e^{-2 pi i j k / n}
// realised with the split-radix decimation-in-time L-shaped butterfly:
//     X[k]     = E[k] + W_n^k O1[k] + W_n^{3k} O3[k]
//     X[k+2m]  = E[k] - W_n^k O1[k] - W_n^{3k} O3[k]
//     X[k+m]   = E[k+m] - i (W_n^k O1[k] - W_n^{3k} O3[k])
//     X[k+3m]  = E[k+m] + i (W_n^k O1[k] - W_n^{3k} O3[k])
// with m = n/4, E = FFT_{n/2}(x[2j]), O1 = FFT_{n/4}(x[4j+1]),
// O3 = FFT_{n/4}(x[4j+3]).  Input is binary bit-reversed in place first, so the
// three sub-transforms are contiguous blocks and every L-butterfly reads and
// writes the same four positions (k, k+m, k+2m, k+3m), which makes the
// in-place combine unconditionally safe.
//
// Real multiplication count for the split-radix recurrence (two complex
// multiplies = 8 real multiplies per L-butterfly, n/4 butterflies):
//     M(1) = M(2) = 0,  M(n) = M(n/2) + 2 M(n/4) + 2n   (n >= 4)
// is exposed as split_radix_real_mul_count(n) for a matched-work comparison
// against the radix-2 count (2 n log2 n real multiplies) - it is an analytic
// count, not a measured speedup.
//
// AVX2 discipline (ADR-0004): the vector body is a separate function carrying
// __attribute__((target("avx2"))) and is chosen at runtime from CPUID; there is
// no #ifdef dispatch.  No FMA contraction is used, so the AVX2 twin performs
// the identical IEEE mul/add sequence as the scalar twin and the two are
// bit-identical.
//
// Scratch: a SplitRadixPlan owns the per-level twiddle tables (contiguous, so
// the vector body never gathers) and is reusable across calls; the transform
// itself allocates nothing.  n must be a power of two.

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber::frontier {

// Runtime dispatch counters (ADR-0004).
struct SplitRadixDispatchCounters {
    std::uint64_t avx2_calls = 0;
    std::uint64_t scalar_calls = 0;
};

SplitRadixDispatchCounters split_radix_dispatch_counters() noexcept;
void split_radix_reset_dispatch_counters() noexcept;

// Compile-time AVX2 availability of this translation unit.
bool split_radix_avx2_available() noexcept;

// Analytic real-multiply count of the split-radix recurrence.  Returns 0 for
// n < 4 or n not a power of two (typed no-work, never a guess).
std::uint64_t split_radix_real_mul_count(std::size_t n) noexcept;

// Real-multiply count of a radix-2 DIT FFT: 2 n log2 n (n >= 2).
std::uint64_t radix2_real_mul_count(std::size_t n) noexcept;

// Pre-planned split-radix transform for one size and direction.
class SplitRadixPlan {
public:
    // n must be a power of two (n >= 1).  `inverse` uses conjugated twiddles and
    // the +i branch; the caller divides by n.
    explicit SplitRadixPlan(std::size_t n, bool inverse = false);

    bool valid() const noexcept { return valid_; }
    std::size_t size() const noexcept { return n_; }
    bool inverse() const noexcept { return inverse_; }

    // Dispatched transform (AVX2 when available and n >= 16, else scalar).
    // Returns false for an invalid plan or null buffers, leaving them untouched.
    bool run(float* re, float* im) const noexcept;

    // Scalar twin, always available.
    bool run_scalar(float* re, float* im) const noexcept;

    // AVX2 twin.  Returns false (no work) when AVX2 is not compiled/available.
    bool run_avx2(float* re, float* im) const noexcept;

private:
    std::size_t n_{1};
    bool inverse_{false};
    bool valid_{true};
    // Per-level contiguous twiddle tables; level for transform size m starts at
    // offset(m) = n/2 - m/2 and has m/4 entries.
    std::vector<float> w1r_, w1i_, w3r_, w3i_;
};

// max_k |FFT(x)[k] - DFT(x)[k]| against a double-precision O(n^2) oracle,
// using the scalar twin.  Returns 0 for n == 0 and quiet NaN when n is not a
// power of two or a pointer is null.
double split_radix_max_abs_error_vs_dft(const float* re, const float* im,
                                       std::size_t n) noexcept;

// max_k |FFT(FFT^{-1}(x) * n)[k] - x[k]| (round-trip residual, scalar twin).
// Quiet NaN for invalid shape/pointers.
double split_radix_roundtrip_error(const float* re, const float* im,
                                  std::size_t n) noexcept;

} // namespace cyber::frontier
