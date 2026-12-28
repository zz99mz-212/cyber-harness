#pragma once

/* ============================================================================
 * Exact 16-point Walsh-Hadamard transform over the Q4 hypercube.
 *
 * The tesseract substrate's minimal geometry is the 4-dimensional hypercube:
 * 16 vertices, 32 edges. H16 is the character table of (Z/2)^4, so it
 * diagonalizes the Q4 graph Laplacian (eigenvalue 2|S| for character S with
 * multiplicities 1,4,6,4,1) and satisfies Parseval: ||H16 x||^2 = 16 ||x||^2.
 *
 * The integer butterfly is exact modulo 2^64 (unsigned arithmetic, never
 * signed-overflow UB). The f64 butterfly performs the identical add/sub pair
 * sequence, and the AVX2 twin is required to agree with the scalar oracle
 * bit-for-bit rather than approximately.
 *
 * Implementations live in src/kg/tesseract_root.cpp.
 * ========================================================================== */

#include <array>
#include <cstdint>

namespace cyber::tesseract {

void fwht16_scalar_i64(const std::int64_t in[16], std::int64_t out[16]) noexcept;
void fwht16_scalar_f64(const double in[16], double out[16]) noexcept;

// Runtime-dispatched f64 entry point: uses the AVX2 butterfly only when
// cyber::cognitive::avx2_attested() holds, otherwise the scalar oracle.
void fwht16_avx2_f64(const double in[16], double out[16]) noexcept;

struct Fwht16Receipt {
    double norm_in = 0.0;
    double norm_out = 0.0;
    double parseval_residual = 0.0;  // |norm_out - 16 * norm_in|
    bool parseval_exact = false;
    std::array<double, 5> band_energy{};  // sum_{|S|=s} out[S]^2 / 16
    double dirichlet_spectral = 0.0;      // sum_s 2s * band_energy[s]
    double dirichlet_direct = 0.0;        // sum_{u~v} (x[u] - x[v])^2
    bool dirichlet_consistent = false;
};

// Exact-integer receipt: Parseval is compared in unsigned __int128.
Fwht16Receipt fwht16_receipt_i64(const std::int64_t in[16]) noexcept;
// IEEE receipt: residuals are compared against a relative 1e-12 tolerance.
Fwht16Receipt fwht16_receipt_f64(const double in[16]) noexcept;

} // namespace cyber::tesseract
